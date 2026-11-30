//! Purpose-closed statements from the actual retained key and ORIGINAL stage.
//! Parsed DATA cannot replace a stage clock, process handle or key owner.

use super::super::scheduled_backup_action::ScheduledBackupOfferLoan;
use super::EnrolledStorageStage;
use crate::security_epoch::native_clock::NativeAcquisition;
use crate::security_epoch::native_enrollment::{
    NativeRole,
    protocol::{BackupObserverIdentityData, ProcessData},
    storage_peer_wire::{Body, Message, StageStatement},
};
#[cfg(target_os = "linux")]
use crate::security_epoch::native_enrollment::{runtime, storage_peer_wire::OriginalInterval};
use anyhow::{Result, ensure};
use day2_capabilities::Digest;

// Ordinary storage signing cannot fabricate restore/source-close progress
// from public comparison DATA. Each requires its actual closed supplier.
fn require_ordinary_storage_body(body: &Body) -> Result<()> {
    ensure!(
        !matches!(
            body,
            Body::Restore { .. }
                | Body::BackupSourceClosed { .. }
                | Body::BackupSourceStopped { .. }
                | Body::BackupAppDisposed { .. }
        ),
        "restore_peer_requires_owning_supplier"
    );
    Ok(())
}

impl EnrolledStorageStage<'_, '_> {
    /// Fixed source-close body only, from the actual captured-source short
    /// loan. No caller-built Body or general key operation is accepted.
    pub(in crate::security_epoch::native_enrollment) fn sign_backup_source_closed(
        &mut self,
        closing: &mut crate::security_epoch::native_backup::SourceCloseSigningLoan<'_>,
        exchange: &Digest,
    ) -> Result<Message> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            closing.begin_signing()?;
            self.stage.require_current_role()?;
            ensure!(
                self.stage.owner.role == NativeRole::EpochController,
                "backup_source_close_controller_required"
            );
            let sender = self.storage_statement_data()?.digest()?;
            closing.check(self.stage, &sender, exchange)?;
            let body = Body::BackupSourceClosed {
                exchange: exchange.clone(),
            };
            self.stage.check()?;
            let signature = self
                .stage
                .owner
                .key
                .sign("initial-storage-message", &(&sender, &body))?;
            self.stage.check()?;
            Ok(Message {
                sender,
                body,
                signature,
            })
        }));
        let post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let sender = self.storage_statement_data()?.digest()?;
            closing.check(self.stage, &sender, exchange)
        }));
        if !matches!(&requested, Ok(Ok(_))) || !matches!(&post, Ok(Ok(()))) {
            closing.refuse();
            self.stage.refuse_serving();
        }
        match requested {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(Err(error)) => Err(error),
            Ok(Ok(message)) => match post {
                Err(panic) => std::panic::resume_unwind(panic),
                Ok(result) => result.map(|()| message),
            },
        }
    }

    /// Only the genuine same-peer stopped-source short loan selects this
    /// exact App body. A caller-built Body or transfer digest is not accepted.
    pub(in crate::security_epoch::native_enrollment) fn sign_backup_app_disposed(
        &mut self,
        signing: &mut super::super::storage_peer::AppDisposedSigningLoan<'_>,
    ) -> Result<Message> {
        let requested: std::thread::Result<Result<Message>> =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                signing.begin_signing()?;
                self.stage.require_current_role()?;
                ensure!(
                    self.stage.owner.role == NativeRole::AppHost,
                    "backup_app_disposal_signer_role"
                );
                let (sender, exchange, stopped) = signing.prepare_data(self.stage)?;
                let body = Body::BackupAppDisposed { exchange, stopped };
                self.stage.check()?;
                let signature = self
                    .stage
                    .owner
                    .key
                    .sign("initial-storage-message", &(&sender, &body))?;
                self.stage.check()?;
                Ok(Message {
                    sender,
                    body,
                    signature,
                })
            }));
        let post =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| signing.check(self.stage)));
        if !matches!(&requested, Ok(Ok(_))) || !matches!(&post, Ok(Ok(()))) {
            signing.refuse();
            self.stage.refuse_serving();
        }
        match requested {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(Err(error)) => Err(error),
            Ok(Ok(message)) => match post {
                Err(panic) => std::panic::resume_unwind(panic),
                Ok(result) => result.map(|()| message),
            },
        }
    }

    /// Fixed public key-lineage producer on the SAME actual Controller stage
    /// and accepted Job/original. No key, stage, callback or generic signer is
    /// lent. Its output remains DATA, not Job recipient/source permission.
    pub(in crate::security_epoch::native_enrollment) fn sign_backup_controller_offer(
        &mut self,
        offer_loan: &mut ScheduledBackupOfferLoan<'_>,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<()> {
            offer_loan.check_storage(self)?;
            self.stage.require_current_role()?;
            let scope = self.scheduled_backup_root_selection()?.scope;
            self.stage.check_for(&scope, NativeRole::EpochController)?;
            let offer = offer_loan.prepare_data(self.stage)?;
            let identity = offer_loan.identity_data(self)?;
            #[cfg(target_os = "linux")]
            {
                use super::super::protocol::backup_handoff::{
                    CONTROLLER_OFFER_PURPOSE, ControllerOfferData, SignedControllerOfferData,
                };
                let data = ControllerOfferData {
                    offer: offer.offer,
                    roots: offer.roots,
                    certificate: self.stage.owner.certificate.clone(),
                    controller_admission: self.stage.owner.admission.clone(),
                };
                ensure!(
                    data.certificate == identity.certificate
                        && data.controller_admission.data.public_key == identity.public_key
                        && data.controller_admission.data.process == identity.controller
                        && data.offer.issuer == data.certificate.digest()?
                        && data.offer.controller
                            == Digest::of(&(
                                "day2-scheduled-backup-controller-v1",
                                &identity.public_key,
                                &identity.controller,
                            ))?,
                    "backup_offer_signer_changed"
                );
                let signature = self.stage.owner.key.sign(CONTROLLER_OFFER_PURPOSE, &data)?;
                offer_loan.retain_data(
                    SignedControllerOfferData { data, signature },
                    &self.stage.owner.policy,
                )
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (offer, identity);
                anyhow::bail!("native_backup_offer_platform_unsupported");
            }
        }));
        // The actual sender post is independent even if signing errors or
        // unwinds before the value retainer runs. Preserve the first primary.
        let actor_post =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| offer_loan.post_actor()));
        let native_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            offer_loan.check_storage(self)
        }));
        let posts = crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
            actor_post,
            native_post,
        ]);
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&posts, Ok(Ok(()))) {
            offer_loan.refuse();
            self.stage.refuse_serving();
        }
        match crate::security_epoch::bootstrap::settle_scheduled_backup_posts([requested, posts]) {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }

    /// Fixed scheduled-observer comparison DATA only. This returns no actual
    /// owner, stage, original, private key or descriptor. Absence disables it.
    pub(in crate::security_epoch::native_enrollment) fn backup_observer_identity_data(
        &mut self,
        original: &mut NativeAcquisition,
    ) -> Result<BackupObserverIdentityData> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
            || -> Result<BackupObserverIdentityData> {
                self.check_storage_acquisition(original)?;
                self.scheduled_backup_root_selection()?;
                #[cfg(target_os = "linux")]
                {
                    let controller = self
                        .stage
                        .owner
                        .current
                        .try_borrow()
                        .map_err(|_| anyhow::anyhow!("native_enrollment_resource_busy"))?
                        .data
                        .clone();
                    Ok(BackupObserverIdentityData {
                        policy: self.stage.owner.policy.clone(),
                        certificate: self.stage.owner.certificate.clone(),
                        controller,
                        public_key: self.stage.owner.key.public(),
                    })
                }
                #[cfg(not(target_os = "linux"))]
                anyhow::bail!("native_backup_platform_unsupported")
            },
        ));
        let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check_storage_acquisition(original)
        }));
        if !matches!(&requested, Ok(Ok(_))) || !matches!(&checked, Ok(Ok(()))) {
            self.stage.refuse_serving();
            original.refuse();
        }
        match requested {
            Err(payload) => std::panic::resume_unwind(payload),
            Ok(Err(error)) => Err(error),
            Ok(Ok(value)) => match checked {
                Err(payload) => std::panic::resume_unwind(payload),
                Ok(result) => {
                    result?;
                    Ok(value)
                }
            },
        }
    }

    /// One bounded identity Bind statement, never a signer capability or
    /// source/handoff signature. Its domain/body cannot be selected by callers.
    pub(in crate::security_epoch::native_enrollment) fn sign_backup_observer_bind(
        &mut self,
        expected: &BackupObserverIdentityData,
        intent: &[u8],
        nonces: (&Digest, &Digest),
        original: &mut NativeAcquisition,
    ) -> Result<String> {
        let requested =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<String> {
                let current = self.backup_observer_identity_data(original)?;
                ensure!(current == *expected, "backup_observer_controller_changed");
                #[cfg(target_os = "linux")]
                {
                    let intent =
                        crate::security_epoch::scheduled_backup::requester::intent_digest_data(
                            intent,
                        )?;
                    self.stage.owner.key.sign(
                        "scheduled-backup-observe-bind",
                        &(
                            &current.policy.digest()?,
                            &current.public_key,
                            nonces.0,
                            nonces.1,
                            &intent,
                        ),
                    )
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let _ = (intent, nonces);
                    anyhow::bail!("native_backup_platform_unsupported")
                }
            }));
        let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check_storage_acquisition(original)
        }));
        if !matches!(&requested, Ok(Ok(_))) || !matches!(&checked, Ok(Ok(()))) {
            self.stage.refuse_serving();
            original.refuse();
        }
        match requested {
            Err(payload) => std::panic::resume_unwind(payload),
            Ok(Err(error)) => Err(error),
            Ok(Ok(value)) => match checked {
                Err(payload) => std::panic::resume_unwind(payload),
                Ok(result) => {
                    result?;
                    Ok(value)
                }
            },
        }
    }

    /// Configured scope DATA for the exact canonical operation filename.
    /// No enable switch, native owner, path/FD or source permission is returned.
    pub(in crate::security_epoch) fn scheduled_backup_operation_selection_data(
        &mut self,
    ) -> Result<Option<(day2_capabilities::security_epoch::AuthorityScope, String)>> {
        let requested = (|| {
            self.stage.require_current_role()?;
            let scope = self.stage.owner.policy.bootstrap.scope.clone();
            let role = self.stage.owner.role;
            ensure!(
                matches!(role, NativeRole::EpochController | NativeRole::AppHost),
                "backup_operation_scope_role"
            );
            self.stage.check_for(&scope, role)?;
            let Some(selected) = &self.stage.owner.policy.scheduled_backup else {
                return Ok(None);
            };
            selected.validate_data()?;
            ensure!(selected.scope == scope, "scheduled_backup_scope_changed");
            let name = crate::deployment::operation_file_name_data(scope.app.as_str())?;
            Ok(Some((scope, name)))
        })();
        let checked = self.stage.check();
        if requested.is_err() || checked.is_err() {
            self.stage.refuse_serving();
        }
        let scope = requested?;
        checked?;
        Ok(scope)
    }

    /// Selection from THIS checked enrolled Controller, never an incoming DTO.
    /// This is metadata preparation only, not protected requester provenance.
    pub(in crate::security_epoch) fn scheduled_backup_root_selection(
        &mut self,
    ) -> Result<crate::security_epoch::scheduled_backup::requester::RequesterPolicy> {
        let requested: Result<crate::security_epoch::scheduled_backup::requester::RequesterPolicy> =
            (|| {
                self.stage.require_current_role()?;
                let scope = self.stage.owner.policy.bootstrap.scope.clone();
                self.stage.check_for(&scope, NativeRole::EpochController)?;
                let selected = self
                    .stage
                    .owner
                    .policy
                    .scheduled_backup
                    .clone()
                    .ok_or_else(|| anyhow::anyhow!("scheduled_backup_policy_absent"))?;
                selected.validate_data()?;
                ensure!(selected.scope == scope, "scheduled_backup_scope_changed");
                Ok(selected)
            })();
        let checked = self.stage.check();
        if requested.is_err() || checked.is_err() {
            self.stage.owner.refused = true;
            self.stage.acquisition.refuse();
        }
        let selected = requested?;
        checked?;
        Ok(selected)
    }

    pub(in crate::security_epoch::native_enrollment) fn begin_initial_holder_attempt(
        &mut self,
    ) -> Result<()> {
        let result = (|| {
            self.stage.require_current_role()?;
            ensure!(
                self.stage.owner.role == NativeRole::AppHost,
                "storage_peer_app_role_required"
            );
            ensure!(
                !self.stage.owner.initial_holder_attempted,
                "storage_peer_initial_attempt_already_started"
            );
            // One-way refusal gate BEFORE connection, naming or packet I/O.
            self.stage.owner.initial_holder_attempted = true;
            Ok(())
        })();
        if result.is_err() {
            self.stage.owner.refused = true;
            self.stage.acquisition.refuse();
        }
        result
    }

    pub(in crate::security_epoch::native_enrollment) fn storage_statement(
        &mut self,
    ) -> Result<StageStatement> {
        let result = (|| {
            self.require_storage_peer_purpose()?;
            let statement = self.storage_statement_data()?;
            self.stage.check()?;
            Ok(statement)
        })();
        if result.is_err() {
            self.stage.owner.refused = true;
            self.stage.acquisition.refuse();
        }
        result
    }

    // Private DATA assembly within a checked operation. This never leaves the
    // facade or returns a permission; standalone statements and signing retain
    // fresh pre/post handle/authority checks around their consuming boundary.
    fn storage_statement_data(&mut self) -> Result<StageStatement> {
        ensure!(
            matches!(
                self.stage.owner.role,
                NativeRole::EpochController | NativeRole::AppHost
            ),
            "storage_peer_shell_role_refused"
        );
        #[cfg(not(target_os = "linux"))]
        anyhow::bail!("storage_peer_platform_unsupported");
        #[cfg(target_os = "linux")]
        {
            let (origin, deadline) = self.stage.acquisition.as_mut().interval_data()?;
            let sample = self.stage.acquisition.as_mut().sample()?;
            Ok(StageStatement {
                certificate: self.stage.owner.certificate.clone(),
                stage: self.stage.owner.admission.clone(),
                original: OriginalInterval {
                    purpose: self.stage.purpose,
                    domain: sample.domain,
                    origin_ns: origin.as_nanos().try_into()?,
                    deadline_ns: deadline.min(self.stage.deadline).as_nanos().try_into()?,
                },
            })
        }
    }

    pub(in crate::security_epoch::native_enrollment) fn sign_storage_message(
        &mut self,
        body: Body,
    ) -> Result<Message> {
        let result = (|| {
            self.require_storage_peer_purpose()?;
            require_ordinary_storage_body(&body)?;
            body.require_stage_purpose(self.stage.purpose)?;
            ensure!(
                body.sender_role() == self.stage.owner.role,
                "storage_peer_local_sender_role"
            );
            let sender = self.storage_statement_data()?.digest()?;
            // Fresh actual-owner checks remain immediately before the key
            // operation and after signing, on the same request original.
            self.stage.check()?;
            let signature = self
                .stage
                .owner
                .key
                .sign("initial-storage-message", &(&sender, &body))?;
            self.stage.check()?;
            Ok(Message {
                sender,
                body,
                signature,
            })
        })();
        if result.is_err() {
            self.stage.owner.refused = true;
            self.stage.acquisition.refuse();
        }
        result
    }

    pub(in crate::security_epoch::native_enrollment) fn check_storage_acquisition(
        &mut self,
        acquisition: &mut NativeAcquisition,
    ) -> Result<()> {
        let result = (|| {
            self.require_storage_peer_purpose()?;
            if self.stage.purpose == super::StagePurpose::StorageBootstrap {
                acquisition.require_storage_bootstrap()?;
            }
            let current = self.stage.acquisition.as_mut().sample()?;
            let child = acquisition.sample()?;
            let (origin, deadline) = self.stage.acquisition.as_mut().interval_data()?;
            let (child_origin, child_deadline) = acquisition.interval_data()?;
            ensure!(
                child.domain == current.domain
                    && child_origin == origin
                    && child_deadline <= deadline.min(self.stage.deadline),
                "storage_peer_original_stage_replaced"
            );
            self.stage.check()
        })();
        if result.is_err() {
            self.stage.owner.refused = true;
            self.stage.acquisition.refuse();
            acquisition.refuse();
        }
        result
    }

    pub(in crate::security_epoch::native_enrollment) fn storage_peer_role(
        &mut self,
    ) -> Result<NativeRole> {
        self.require_storage_peer_purpose()?;
        match self.stage.owner.role {
            NativeRole::EpochController => Ok(NativeRole::AppHost),
            NativeRole::AppHost => Ok(NativeRole::EpochController),
            NativeRole::SecurityShell => anyhow::bail!("storage_peer_shell_role_refused"),
        }
    }

    pub(in crate::security_epoch::native_enrollment) fn storage_peer_code(
        &mut self,
    ) -> Result<Digest> {
        let expected = self.storage_peer_role()?;
        Ok(self.stage.owner.policy.code(expected).clone())
    }

    /// The private receiver retains/checks the ACTUAL privileged sender pidfd;
    /// issuer observations replace App-side privileged proc/containerd reads.
    /// This validator alone returns no native peer or storage authority.
    pub(in crate::security_epoch::native_enrollment) fn check_storage_controller_statement(
        &mut self,
        statement: &StageStatement,
        kernel_process: u32,
        acquisition: &mut NativeAcquisition,
    ) -> Result<()> {
        let result = (|| {
            self.check_storage_acquisition(acquisition)?;
            ensure!(
                self.stage.owner.role == NativeRole::AppHost,
                "storage_peer_controller_receipt_role"
            );
            statement.validate_attested_controller(
                &self.stage.owner.policy,
                &self.stage.owner.certificate,
                kernel_process,
                acquisition.sample()?.elapsed,
                self.stage.purpose,
            )?;
            #[cfg(not(target_os = "linux"))]
            anyhow::bail!("storage_peer_platform_unsupported");
            #[cfg(target_os = "linux")]
            {
                runtime::require_common(
                    &statement.stage.data.process,
                    &self.stage.owner.self_data,
                )?;
                self.check_storage_runtime_selection(statement, NativeRole::EpochController)?;
                self.check_storage_acquisition(acquisition)
            }
        })();
        if result.is_err() {
            self.stage.owner.refused = true;
            self.stage.acquisition.refuse();
            acquisition.refuse();
        }
        result
    }

    /// Validate DATA from the caller's retained actual MessageProcess. Before a
    /// Peer escapes, its closed factory must freshly check that owner's original
    /// pidfd/code/namespaces after this comparison; a caller PID cannot adopt it.
    pub(in crate::security_epoch::native_enrollment) fn check_storage_app_statement(
        &mut self,
        statement: &StageStatement,
        observed: &ProcessData,
        acquisition: &mut NativeAcquisition,
    ) -> Result<()> {
        let result = (|| {
            self.check_storage_acquisition(acquisition)?;
            ensure!(
                self.stage.owner.role == NativeRole::EpochController,
                "storage_peer_app_receipt_role"
            );
            statement.validate(
                &self.stage.owner.policy,
                &self.stage.owner.certificate,
                NativeRole::AppHost,
                observed,
                acquisition.sample()?.elapsed,
                self.stage.purpose,
            )?;
            #[cfg(not(target_os = "linux"))]
            anyhow::bail!("storage_peer_platform_unsupported");
            #[cfg(target_os = "linux")]
            {
                runtime::require_common(observed, &self.stage.owner.self_data)?;
                self.check_storage_runtime_selection(statement, NativeRole::AppHost)?;
                self.check_storage_acquisition(acquisition)
            }
        })();
        if result.is_err() {
            self.stage.owner.refused = true;
            self.stage.acquisition.refuse();
            acquisition.refuse();
        }
        result
    }

    /// Request validation behind an actual retained native peer. The caller
    /// must check that peer and the newly received sender before publication;
    /// these statement comparisons alone supply no native authority.
    pub(in crate::security_epoch::native_enrollment) fn check_admitted_storage_statement(
        &mut self,
        statement: &StageStatement,
        admitted: &StageStatement,
        acquisition: &mut NativeAcquisition,
    ) -> Result<()> {
        let result = (|| {
            self.check_storage_acquisition(acquisition)?;
            ensure!(
                statement.stage.data.role == self.storage_peer_role()?,
                "storage_peer_request_role_changed"
            );
            statement.validate_request(
                admitted,
                acquisition.sample()?.elapsed,
                self.stage.purpose,
            )?;
            self.check_storage_runtime_selection(statement, statement.stage.data.role)?;
            self.check_storage_acquisition(acquisition)
        })();
        if result.is_err() {
            self.stage.owner.refused = true;
            self.stage.acquisition.refuse();
            acquisition.refuse();
        }
        result
    }

    fn check_storage_runtime_selection(
        &mut self,
        statement: &StageStatement,
        role: NativeRole,
    ) -> Result<()> {
        let runtime = &statement.stage.data.runtime;
        let selected = self.stage.owner.policy.workload(role);
        ensure!(
            runtime.node_uid == self.stage.owner.policy.runtime.node_uid
                && runtime.boot == statement.stage.data.process.boot
                && runtime.container.node_name == self.stage.owner.policy.runtime.node_name
                && runtime.container.container_name == selected.container.name.as_str()
                && runtime.container.image == selected.container.image,
            "storage_peer_runtime_selection"
        );
        Ok(())
    }

    fn require_storage_peer_purpose(&mut self) -> Result<()> {
        let result = (|| {
            ensure!(
                matches!(
                    self.stage.purpose,
                    super::StagePurpose::CurrentRole
                        | super::StagePurpose::InitialFirstHolder
                        | super::StagePurpose::StorageBootstrap
                ),
                "storage_peer_stage_purpose_refused"
            );
            self.stage.check()
        })();
        if result.is_err() {
            self.stage.owner.refused = true;
            self.stage.acquisition.refuse();
        }
        result
    }
}

#[cfg(test)]
mod restore_signer_exclusion_tests {
    use super::*;
    use crate::security_epoch::native_enrollment::restore_peer_wire::RestoreBody;
    use quote::ToTokens;

    #[test]
    fn generic_signer_refuses_restore_acceptance_data_and_preserves_ordinary_storage() {
        let digest = Digest::new(b"public-restore-comparison");
        let restore = Body::Restore {
            payload: RestoreBody::PreparedAccepted {
                exchange: digest.clone(),
                confirmation: digest.clone(),
                cohort: digest.clone(),
                effective_deadline_ns: 100,
            },
        };
        assert!(require_ordinary_storage_body(&restore).is_err());
        assert!(
            require_ordinary_storage_body(&Body::BackupSourceClosed {
                exchange: digest.clone()
            })
            .is_err()
        );
        for body in [
            Body::BackupSourceStopped {
                exchange: digest.clone(),
                transfer: digest.clone(),
            },
            Body::BackupAppDisposed {
                exchange: digest.clone(),
                stopped: digest.clone(),
            },
        ] {
            assert!(require_ordinary_storage_body(&body).is_err());
        }
        for body in [
            Body::Complete {
                exchange: digest.clone(),
            },
            Body::CurrentReady {
                exchange: digest.clone(),
            },
            Body::Accepted { exchange: digest },
        ] {
            require_ordinary_storage_body(&body).unwrap();
        }
    }

    fn guarded_before_key(source: &str) -> bool {
        let file = syn::parse_file(source).unwrap();
        let signer = file
            .items
            .iter()
            .find_map(|item| {
                let syn::Item::Impl(item) = item else {
                    return None;
                };
                item.items.iter().find_map(|item| match item {
                    syn::ImplItem::Fn(method) if method.sig.ident == "sign_storage_message" => {
                        Some(method)
                    }
                    _ => None,
                })
            })
            .unwrap();
        let tokens = signer.block.to_token_stream().to_string();
        let Some(guard) = tokens.find("require_ordinary_storage_body (& body) ?") else {
            return false;
        };
        let Some(statement) = tokens.find("self . storage_statement_data () ?") else {
            return false;
        };
        let Some(sign) = tokens.find(". sign (") else {
            return false;
        };
        guard < statement
            && statement < sign
            && tokens.contains("self . stage . owner . refused = true")
            && tokens.contains("self . stage . acquisition . refuse ()")
    }

    #[test]
    fn actual_generic_signer_cannot_bypass_the_closed_restore_supplier() {
        let source = include_str!("storage.rs");
        assert!(guarded_before_key(source));
        let file = syn::parse_file(source).unwrap();
        let actual = file
            .items
            .iter()
            .find_map(|item| {
                let syn::Item::Impl(item) = item else {
                    return None;
                };
                item.items.iter().find_map(|item| match item {
                    syn::ImplItem::Fn(method) if method.sig.ident == "sign_storage_message" => {
                        Some(method.to_token_stream().to_string())
                    }
                    _ => None,
                })
            })
            .unwrap();
        let wrap = |body: &str| format!("impl EnrolledStorageStage<'_, '_> {{ {body} }}");
        let target = "require_ordinary_storage_body (& body) ? ;";
        assert_eq!(actual.matches(target).count(), 1);
        assert!(guarded_before_key(&wrap(&actual)));
        let removed = actual.replacen(target, "", 1);
        assert!(!guarded_before_key(&wrap(&removed)));
        let start = removed.find("let sender =").unwrap();
        let after_statement = start + removed[start..].find(';').unwrap() + 1;
        assert!(removed[start..after_statement].contains("self . storage_statement_data () ?"));
        let mut moved = removed;
        moved.insert_str(after_statement, &format!(" {target}"));
        assert!(!guarded_before_key(&wrap(&moved)));
        // Actual production classifier and call-site controls only; no stage,
        // private key, native owner or restore permission is manufactured.
    }
}
