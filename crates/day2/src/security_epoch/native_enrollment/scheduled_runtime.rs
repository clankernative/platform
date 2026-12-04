//! A separate request-only Job observer. It never calls or relaxes the native
//! role workload/namespace matcher and returns only current comparison DATA.
//! Persisted protected CREATE provenance and all higher admission remain
//! mandatory; current Pod/Job/VAP responses alone authorize no source read.
use crate::security_epoch::native_enrollment::{
    issuer_costs::{Costs, Operation, Subject},
    policy::EnrollmentPolicy,
    process::MessageProcess,
    protocol::{ProcessData, RuntimeBinding},
    runtime, runtime_reads,
};
use crate::security_epoch::{
    credential_material::CredentialMaterial,
    identity_protocol::{self, ReviewedSubject},
    native_clock::NativeAcquisition,
    scheduled_backup::requester::{
        WorkloadData, WorkloadResponses, validate_workload_data, validate_workload_observation_data,
    },
    transport::{NativeHttp, Route},
};
use anyhow::{Context, Result, ensure};
use serde_json::Value;
use std::{io::Read, os::unix::net::UnixStream};
use zeroize::Zeroizing;

pub(super) struct ScheduledRuntimeData {
    pub runtime: RuntimeBinding,
    pub workload: WorkloadData,
}

/// Private fixed issuer purposes. Neither variant carries an expected Source
/// selection, claimed owner, role or callback. Only actual runtime-selected
/// workload responses below supply the observation. This is not a test mode.
pub(super) enum WorkloadPurpose<'intent> {
    FinalIntent(&'intent [u8]),
    BeforeSource,
}

pub(super) fn current(
    policy: &EnrollmentPolicy,
    peer: &mut MessageProcess,
    purpose: WorkloadPurpose<'_>,
    original: &mut NativeAcquisition,
    costs: &Costs,
) -> Result<ScheduledRuntimeData> {
    policy.validate()?;
    let selected = policy
        .scheduled_backup
        .as_ref()
        .context("native_backup_requester_disabled")?;
    runtime::require_kernel(policy, original)?;
    peer.check_identity(original, &costs.hashes(Subject::Requester))?;
    // This new purpose does not reuse require_common's host-PID exception.
    // The fixed trusted runtime still owns every container/CRI RPC below.
    let socket = rustix::net::socket_with(
        rustix::net::AddressFamily::UNIX,
        rustix::net::SocketType::STREAM,
        rustix::net::SocketFlags::CLOEXEC | rustix::net::SocketFlags::NONBLOCK,
        None,
    )?;
    rustix::net::connect(
        &socket,
        &rustix::net::SocketAddrUnix::new("/run/containerd/containerd.sock")?,
    )?;
    let stream = UnixStream::from(socket);
    original.remaining()?;
    let mut runtime = MessageProcess::runtime_peer(
        &stream,
        &policy.runtime.containerd_code,
        original,
        &costs.hashes(Subject::Containerd),
    )?;
    require_job_namespace(peer.data(), runtime.data())?;
    let executor = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let observed = costs.measure(Operation::ContainerdRpcGroup, || {
        executor.block_on(async {
            let socket = tokio::net::UnixStream::from_std(stream)?;
            let mut socket = Some(socket);
            let endpoint = tonic::transport::Endpoint::from_static("http://[::1]:50051");
            let connecting = endpoint.connect_with_connector(tower::service_fn(move |_| {
                let socket = socket.take();
                async move {
                    socket.map(hyper_util::rt::TokioIo::new).ok_or_else(|| {
                        std::io::Error::other("native_backup_runtime_reconnect_refused")
                    })
                }
            }));
            let channel = tokio::time::timeout(original.remaining()?, connecting).await??;
            runtime_reads::observe(channel, &policy.runtime, peer.data().process, original).await
        })
    });
    let runtime_checked = runtime.check_identity(original, &costs.hashes(Subject::Containerd));
    let peer_checked = peer.check_identity(original, &costs.hashes(Subject::Requester));
    if observed.is_err() || runtime_checked.is_err() || peer_checked.is_err() {
        original.refuse();
    }
    let (container, cri) = observed?;
    runtime_checked?;
    peer_checked?;
    let label = |key: &str| -> Result<String> {
        ensure!(
            container.labels.len() <= 128,
            "native_backup_runtime_label_bound"
        );
        let value = container
            .labels
            .get(key)
            .context("native_backup_runtime_label")?;
        ensure!(
            !value.is_empty() && value.len() <= 253,
            "native_backup_runtime_label_bound"
        );
        Ok(value.clone())
    };
    ensure!(
        label("io.kubernetes.pod.namespace")? == selected.namespace.name
            && label("io.kubernetes.container.name")? == selected.container,
        "native_backup_runtime_selection"
    );
    let subject = ReviewedSubject {
        pod_name: label("io.kubernetes.pod.name")?,
        pod_uid: label("io.kubernetes.pod.uid")?,
    };
    let requested: Result<_> = costs.measure(Operation::KubernetesGroup, || {
        let mut ca = Vec::new();
        let file = std::fs::File::open("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt")?;
        ensure!(file.metadata()?.is_file(), "native_backup_ca_regular");
        file.take(65_537).read_to_end(&mut ca)?;
        original.remaining()?;
        let mut http = NativeHttp::new(&policy.store, &policy.bootstrap.cluster, &ca)?;
        let source = CredentialMaterial::metadata_source(original)?;
        identity_protocol::project(
            &policy.store,
            &http.request(Route::Project, &source.authorization()?, None, original)?,
        )?;
        http.verify_cluster(&ca, &source.authorization()?, original)?;
        let api = CredentialMaterial::kubernetes_api(original)?;
        let authorization = api.authorization()?;
        let ns = &selected.namespace.name;
        let namespace =
            Zeroizing::new(http.request(Route::Namespace(ns), &authorization, None, original)?);
        let account = Zeroizing::new(http.request(
            Route::ServiceAccount {
                namespace: ns,
                name: &selected.service_account.name,
            },
            &authorization,
            None,
            original,
        )?);
        identity_protocol::google_service_account(
            &selected.uploader,
            &policy.bootstrap.cluster.project,
            &http.request(
                Route::GoogleAccount(&selected.uploader),
                &source.authorization()?,
                None,
                original,
            )?,
        )?;
        let pod = Zeroizing::new(http.request(
            Route::Pod {
                namespace: ns,
                name: &subject.pod_name,
            },
            &authorization,
            None,
            original,
        )?);
        // Route the next fixed GET from this actual runtime-selected Pod, not
        // a Job name supplied by the requester or a received artifact.
        let pod_data: Value = crate::json::decode(&pod)?;
        let owners = pod_data
            .pointer("/metadata/ownerReferences")
            .and_then(Value::as_array)
            .context("native_backup_job_owner")?;
        ensure!(owners.len() == 1, "native_backup_job_owner_count");
        let job_name = owners[0]
            .get("name")
            .and_then(Value::as_str)
            .context("native_backup_job_owner_name")?;
        ensure!(
            !job_name.is_empty()
                && job_name.len() <= 253
                && job_name.bytes().all(|b| b.is_ascii_lowercase()
                    || b.is_ascii_digit()
                    || b == b'-'
                    || b == b'.'),
            "native_backup_job_name"
        );
        let job = Zeroizing::new(http.request(
            Route::ScheduledJob {
                namespace: ns,
                name: job_name,
            },
            &authorization,
            None,
            original,
        )?);
        let cron = Zeroizing::new(http.request(
            Route::ScheduledCronJob {
                namespace: ns,
                name: &selected.cron_job.name,
            },
            &authorization,
            None,
            original,
        )?);
        let admission = Zeroizing::new(http.request(
            Route::BackupAdmissionPolicy(&selected.admission.name),
            &authorization,
            None,
            original,
        )?);
        let binding = Zeroizing::new(http.request(
            Route::BackupAdmissionBinding(&selected.binding.name),
            &authorization,
            None,
            original,
        )?);
        let responses = WorkloadResponses {
            namespace: &namespace,
            service_account: &account,
            cron_job: &cron,
            job: &job,
            pod: &pod,
            admission: &admission,
            binding: &binding,
        };
        let workload = match purpose {
            WorkloadPurpose::FinalIntent(intent) => {
                validate_workload_data(selected, policy.revision, &subject, intent, responses)?
            }
            WorkloadPurpose::BeforeSource => {
                validate_workload_observation_data(selected, policy.revision, &subject, responses)?
            }
        };
        ensure!(
            workload.container_id == format!("containerd://{}", container.id)
                && container
                    .image
                    .ends_with(&format!("@{}", selected.image.as_str())),
            "native_backup_container_join"
        );
        let metadata = cri
            .metadata
            .as_ref()
            .context("native_backup_cri_metadata")?;
        ensure!(
            cri.id == container.id
                && cri.state == 1
                && metadata.name == selected.container
                && u64::from(metadata.attempt) == workload.restart_count
                && (cri.image_ref == selected.image.as_str()
                    || cri
                        .image_ref
                        .ends_with(&format!("@{}", selected.image.as_str()))),
            "native_backup_cri_join"
        );
        for key in [
            "io.kubernetes.pod.namespace",
            "io.kubernetes.pod.name",
            "io.kubernetes.pod.uid",
            "io.kubernetes.container.name",
        ] {
            ensure!(
                cri.labels.get(key) == container.labels.get(key),
                "native_backup_cri_label_join"
            );
        }
        let node: Value = crate::json::decode(&http.request(
            Route::Node(&policy.runtime.node_name),
            &authorization,
            None,
            original,
        )?)?;
        ensure!(
            node.get("apiVersion").and_then(Value::as_str) == Some("v1")
                && node.get("kind").and_then(Value::as_str) == Some("Node")
                && node.pointer("/metadata/name").and_then(Value::as_str)
                    == Some(policy.runtime.node_name.as_str())
                && node.pointer("/metadata/uid").and_then(Value::as_str)
                    == Some(policy.runtime.node_uid.as_str())
                && node
                    .pointer("/metadata/deletionTimestamp")
                    .is_none_or(Value::is_null),
            "native_backup_node_selection"
        );
        for (path, expected) in [
            ("/status/nodeInfo/bootID", peer.data().boot.as_str()),
            (
                "/status/nodeInfo/kernelVersion",
                policy.runtime.kernel_release.as_str(),
            ),
            (
                "/status/nodeInfo/architecture",
                policy.runtime.architecture.as_str(),
            ),
            ("/status/nodeInfo/operatingSystem", "linux"),
        ] {
            ensure!(
                node.pointer(path).and_then(Value::as_str) == Some(expected),
                "native_backup_node_profile"
            );
        }
        Ok(ScheduledRuntimeData {
            runtime: RuntimeBinding {
                container: crate::security_epoch::runtime_profile::ContainerFacts {
                    pod_name: workload.pod_name.clone(),
                    pod_uid: workload.pod_uid.clone(),
                    node_name: policy.runtime.node_name.clone(),
                    container_name: selected.container.clone(),
                    container_id: workload.container_id.clone(),
                    image: selected.image.clone(),
                    restart_count: workload.restart_count,
                },
                node_uid: policy.runtime.node_uid.clone(),
                boot: peer.data().boot.clone(),
            },
            workload,
        })
    });
    let runtime_checked = runtime.check_identity(original, &costs.hashes(Subject::Containerd));
    let peer_checked = peer.check_identity(original, &costs.hashes(Subject::Requester));
    if requested.is_err() || runtime_checked.is_err() || peer_checked.is_err() {
        original.refuse();
    }
    let value = requested?;
    runtime_checked?;
    peer_checked?;
    original.remaining()?;
    Ok(value)
}

fn require_job_namespace(job: &ProcessData, node: &ProcessData) -> Result<()> {
    ensure!(job.boot == node.boot, "native_backup_common_boot");
    for name in ["time", "time_for_children", "user"] {
        ensure!(
            job.namespaces.contains_key(name)
                && job.namespaces.get(name) == node.namespaces.get(name),
            "native_backup_common_namespace"
        );
    }
    for name in ["pid", "mnt"] {
        ensure!(
            job.namespaces.contains_key(name)
                && node.namespaces.contains_key(name)
                && job.namespaces.get(name) != node.namespaces.get(name),
            "native_backup_private_sandbox"
        );
    }
    Ok(())
}

#[cfg(test)]
mod fixed_requester_source_tests {
    use quote::ToTokens;
    const SOURCE: &str = include_str!("scheduled_runtime.rs");
    const ANCHORS: &str = include_str!("process/backup_anchor.rs");

    fn selected_function(source: &str) -> syn::ItemFn {
        let found = syn::parse_file(source)
            .unwrap()
            .items
            .into_iter()
            .filter_map(|item| match item {
                syn::Item::Fn(f) if f.sig.ident == "current" => Some(f),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(found.len(), 1);
        found.into_iter().next().unwrap()
    }

    fn workload_choice_is_fixed(source: &str) -> bool {
        struct Find {
            found: Vec<syn::Local>,
        }
        impl<'a> syn::visit::Visit<'a> for Find {
            fn visit_local(&mut self, item: &'a syn::Local) {
                if matches!(&item.pat, syn::Pat::Ident(p) if p.ident == "workload") {
                    self.found.push(item.clone());
                }
                syn::visit::visit_local(self, item);
            }
        }
        let mut find = Find { found: Vec::new() };
        syn::visit::Visit::visit_block(&mut find, &selected_function(source).block);
        let [actual] = find.found.as_slice() else {
            return false;
        };
        let expected: syn::Stmt = syn::parse_quote! {
            let workload = match purpose {
                WorkloadPurpose::FinalIntent(intent) => {
                    validate_workload_data(selected, policy.revision, &subject, intent, responses)?
                }
                WorkloadPurpose::BeforeSource => {
                    validate_workload_observation_data(selected, policy.revision, &subject, responses)?
                }
            };
        };
        syn::Stmt::Local(actual.clone())
            .to_token_stream()
            .to_string()
            == expected.to_token_stream().to_string()
    }

    fn anchor_method(source: &str, name: &str) -> syn::ImplItemFn {
        let mut found = Vec::new();
        for item in syn::parse_file(source).unwrap().items {
            if let syn::Item::Impl(item) = item
                && matches!(&*item.self_ty, syn::Type::Path(p) if p.path.is_ident("ForwardedJobAnchors"))
            {
                for item in item.items {
                    if let syn::ImplItem::Fn(f) = item
                        && f.sig.ident == name
                    {
                        found.push(f);
                    }
                }
            }
        }
        assert_eq!(found.len(), 1);
        found.remove(0)
    }

    fn sourcefree_anchor_is_fixed(source: &str) -> bool {
        let selected = anchor_method(source, "observe_before_source");
        let expected: syn::Block = syn::parse_quote!({
            let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.check(original, &costs.hashes(Subject::Requester))?;
                scheduled_runtime::current(
                    policy,
                    &mut self.process,
                    scheduled_runtime::WorkloadPurpose::BeforeSource,
                    original,
                    costs,
                )
            }));
            let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.check(original, &costs.hashes(Subject::Requester))
            }));
            if !matches!(&requested, Ok(Ok(_))) || !matches!(&checked, Ok(Ok(()))) {
                self.refused = true;
                original.refuse();
            }
            match requested {
                Err(panic) => std::panic::resume_unwind(panic),
                Ok(result) => {
                    let value = result?;
                    match checked {
                        Err(panic) => std::panic::resume_unwind(panic),
                        Ok(result) => {
                            result?;
                            Ok(value)
                        }
                    }
                }
            }
        });
        selected.sig.inputs.len() == 4
            && selected.block.to_token_stream().to_string()
                == expected.to_token_stream().to_string()
    }

    #[test]
    fn actual_workload_purposes_share_runtime_reads_without_a_fabricated_intent() {
        let source = SOURCE.split("#[cfg(test)]").next().unwrap();
        assert!(workload_choice_is_fixed(source));
        for (old, new) in [
            (
                "validate_workload_observation_data(selected, policy.revision, &subject, responses)?",
                "validate_workload_data(selected, policy.revision, &subject, fake, responses)?",
            ),
            (
                "validate_workload_data(selected, policy.revision, &subject, intent, responses)?",
                "validate_workload_observation_data(selected, policy.revision, &subject, responses)?",
            ),
            ("match purpose", "match untrusted_purpose"),
            (
                "validate_workload_data(selected, policy.revision, &subject, intent, responses)?",
                "validate_workload_data(selected, untrusted_revision, &subject, intent, responses)?",
            ),
        ] {
            assert_eq!(source.matches(old).count(), 1);
            assert!(
                !workload_choice_is_fixed(&source.replacen(old, new, 1)),
                "mutated {old}"
            );
        }
        let final_body = anchor_method(ANCHORS, "observe_runtime")
            .block
            .to_token_stream()
            .to_string();
        let expected: syn::Expr = syn::parse_quote!(scheduled_runtime::current(
            policy,
            &mut self.process,
            scheduled_runtime::WorkloadPurpose::FinalIntent(intent),
            original,
            costs,
        ));
        assert_eq!(
            final_body
                .matches(&expected.to_token_stream().to_string())
                .count(),
            1
        );
    }

    #[test]
    fn actual_pre_source_runtime_borrows_retained_anchors_and_posts_before_any_settlement() {
        assert!(sourcefree_anchor_is_fixed(ANCHORS));
        let actual = anchor_method(ANCHORS, "observe_before_source");
        let body = actual.block.to_token_stream().to_string();
        for (old, new) in [
            (
                "scheduled_runtime :: WorkloadPurpose :: BeforeSource",
                "scheduled_runtime::WorkloadPurpose::FinalIntent(fake)",
            ),
            ("& mut self . process", "&mut replacement"),
            (
                "let checked = std :: panic :: catch_unwind",
                "let checked = unrelated",
            ),
            ("original . refuse ()", "unrelated()"),
            ("self . refused = true", "self.refused=false"),
            ("let value = result ?", "let value = Ok(fake)?"),
        ] {
            assert_eq!(body.matches(old).count(), 1);
            let mut file = syn::parse_file(ANCHORS).unwrap();
            let changed = body.replacen(old, new, 1);
            let mut count = 0;
            for item in &mut file.items {
                if let syn::Item::Impl(item) = item
                    && matches!(&*item.self_ty, syn::Type::Path(p) if p.path.is_ident("ForwardedJobAnchors"))
                {
                    for item in &mut item.items {
                        if let syn::ImplItem::Fn(f) = item
                            && f.sig.ident == actual.sig.ident
                        {
                            f.block = syn::parse_str(&changed).unwrap();
                            count += 1;
                        }
                    }
                }
            }
            assert_eq!(count, 1);
            assert!(
                !sourcefree_anchor_is_fixed(&file.to_token_stream().to_string()),
                "mutated {old}"
            );
        }
    }
}
