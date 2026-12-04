//! Portable mutation checks of the actual fixed Linux service. No native owner
//! is fabricated here; real kernel/resource conformance is Linux-only.
use quote::ToTokens;

fn copy_post_inputs(method: &syn::ImplItemFn, name: &str) -> Option<Vec<String>> {
    method.block.stmts.iter().find_map(|statement| {
        let syn::Stmt::Local(local) = statement else {
            return None;
        };
        if !matches!(&local.pat, syn::Pat::Ident(p) if p.ident == name) {
            return None;
        }
        let syn::Expr::Call(call) = &*local.init.as_ref()?.expr else {
            return None;
        };
        if call.func.to_token_stream().to_string()
            != "crate :: security_epoch :: bootstrap :: settle_scheduled_backup_posts"
            || call.args.len() != 1
        {
            return None;
        }
        let syn::Expr::Array(array) = &call.args[0] else {
            return None;
        };
        Some(
            array
                .elems
                .iter()
                .map(|value| canonical(value.to_token_stream()).to_string())
                .collect(),
        )
    })
}

fn copy_creator_move_contract(service: &str) -> bool {
    let method = outer_selected_method(service, "IssuerState", "move_copy_creator_into");
    let body = canonical(method.block.to_token_stream()).to_string();
    let expected: syn::Block = syn::parse_quote!({
        ensure!(
            !entry.backup_spent
                && entry.backup_anchors.is_some()
                && entry.backup_intent.is_some()
                && courier.copy_anchors.is_none()
                && courier.copy_intent.is_none()
                && courier.copy_key.is_none()
                && courier.copy_controller.is_none()
                && courier.copy_runtime.is_none(),
            "backup_copy_creator_spent_or_occupied"
        );
        entry.backup_spent = true;
        let key = entry.public_key.clone();
        let controller = entry.process.clone();
        let runtime = entry.runtime.clone();
        courier.copy_key = Some(key);
        courier.copy_controller = Some(controller);
        courier.copy_runtime = Some(runtime);
        courier.copy_intent = entry.backup_intent.take();
        courier.copy_anchors = entry.backup_anchors.take();
        Ok(())
    });
    method.block.stmts.len() >= expected.stmts.len()
        && method.block.stmts[method.block.stmts.len() - expected.stmts.len()..]
            .iter()
            .zip(&expected.stmts)
            .all(|(a, b)| {
                canonical(a.to_token_stream()).to_string()
                    == canonical(b.to_token_stream()).to_string()
            })
        && body.contains(&fragment(
            "self.require_issuer(issuer)?; self.issuance.require_open()?;",
        ))
        && body.contains(&fragment(
            "nix::sys::socket::getsockopt(endpoint, nix::sys::socket::sockopt::PeerCredentials)?",
        ))
        && body.contains(&fragment("let pid = u32::try_from(credentials.pid())?;"))
        && body.contains(&fragment(
            ".filter(|(process, _, role)| *process == pid && *role == NativeRole::EpochController)",
        ))
        && body.contains(&fragment("identities.next().is_none()"))
        && body.contains(&fragment("self.enrolled.get_mut(&identity)"))
        && !body.contains(&fragment("entry.backup_spent = false"))
}

#[test]
fn actual_creator_move_spends_before_allocations_and_keeps_old_owners_until_inert_moves() {
    let source = include_str!("service.rs");
    assert!(copy_creator_move_contract(source));
    for (from, to) in [
        ("entry.backup_spent = true;", ""),
        ("entry.backup_spent = true;", "entry.backup_spent = false;"),
        ("!entry.backup_spent", "true"),
        ("entry.backup_anchors.is_some()", "true"),
        ("entry.backup_intent.is_some()", "true"),
        ("courier.copy_anchors.is_none()", "true"),
        ("courier.copy_intent.is_none()", "true"),
        ("courier.copy_key.is_none()", "true"),
        ("courier.copy_controller.is_none()", "true"),
        ("courier.copy_runtime.is_none()", "true"),
        ("entry.public_key.clone()", "unrelated.public_key.clone()"),
        (
            "entry.backup_anchors.take()",
            "unrelated.backup_anchors.take()",
        ),
        (
            "u32::try_from(credentials.pid())?",
            "courier.copy_controller.as_ref().unwrap().process",
        ),
        ("identities.next().is_none()", "true"),
    ] {
        let changed =
            outer_mutate_method(source, "IssuerState", "move_copy_creator_into", from, to);
        assert!(!copy_creator_move_contract(&changed), "{from}");
    }
    let changed = outer_mutate_method(
        source,
        "IssuerState",
        "move_copy_creator_into",
        "entry.backup_spent = true; let key = entry.public_key.clone();",
        "let key = entry.public_key.clone(); entry.backup_spent = true;",
    );
    assert!(!copy_creator_move_contract(&changed));
}

fn copy_boundary_calls(method: &syn::ImplItemFn) -> bool {
    let expected: [(&str, syn::Expr); 6] = [
        (
            "issuer_post",
            syn::parse_quote!(self.post_ready_boundary(issuer, native, original, costs)),
        ),
        (
            "generation",
            syn::parse_quote!({
                state.require_issuer(issuer)?;
                state.issuance.require_open()
            }),
        ),
        (
            "creator",
            syn::parse_quote!(
                self.copy_anchors
                    .as_mut()
                    .context("backup_copy_creator_missing")?
                    .check_copy_actors(
                        self.capture_sender
                            .as_mut()
                            .context("backup_copy_sender_missing")?,
                        (
                            self.copy_endpoint
                                .as_ref()
                                .context("backup_copy_endpoint_missing")?,
                            self.copy_endpoint_root
                                .as_ref()
                                .context("backup_copy_endpoint_root_missing")?
                        ),
                        original,
                        costs
                    )
            ),
        ),
        (
            "exclusion",
            syn::parse_quote!(
                self.copy_anchors
                    .as_mut()
                    .context("backup_copy_creator_missing")?
                    .check_copy_exclusion(
                        self.copy_exclusion
                            .as_ref()
                            .context("backup_copy_exclusion_missing")?,
                        &issuer.policy.bootstrap.scope,
                        original
                    )
            ),
        ),
        (
            "resources",
            syn::parse_quote!(self.post_copy_resources(original)),
        ),
        (
            "comparisons",
            syn::parse_quote!(self.check_copy_comparisons(issuer, original)),
        ),
    ];
    expected.iter().all(|(name, expression)| {
        let actual = method
            .block
            .stmts
            .iter()
            .filter_map(|s| warm_source_caught_body(s, name))
            .collect::<Vec<_>>();
        actual.len() == 1
            && canonical(actual[0].to_token_stream()).to_string()
                == canonical(expression.to_token_stream()).to_string()
    })
}

fn copy_signature_custody_contract(service: &str) -> bool {
    let code = selected_method(
        service,
        "CourierAttempt",
        "sign_received_introduction_fixed",
    );
    let method = outer_selected_method(
        service,
        "CourierAttempt",
        "sign_received_introduction_fixed",
    );
    let Some(syn::Expr::Block(requested)) = method
        .block
        .stmts
        .iter()
        .find_map(|s| warm_source_caught_body(s, "requested"))
    else {
        return false;
    };
    let body = canonical(requested.to_token_stream()).to_string();
    let needles = [
        "!std::mem::replace(&mut self.copy_signing_attempted, true)",
        "self.post_copy_boundary(issuer, state, native, original, costs)?;",
        "self.copy_comparison = Some",
        "comparison.validate_signing_data()?;",
        "self.copy_comparison_signature = Some",
        "self.copy_comparison.as_mut().expect(\"same comparison\").signature = self.copy_comparison_signature.as_ref().expect(\"retained actual signature\").clone();",
        "self.copy_introduction_nonce = Some",
        "self.copy_introduction = Some",
        "introduction.validate_signing_data()?;",
        "self.copy_introduction_signature = Some",
        "self.copy_introduction.as_mut().expect(\"retained whole introduction\").signature = self.copy_introduction_signature.as_ref().expect(\"retained actual introduction signature\").clone();",
        "self.copy_introduction_wire = Some",
    ];
    let positions = needles
        .iter()
        .map(|n| body.find(&fragment(n)))
        .collect::<Option<Vec<_>>>();
    positions.is_some_and(|p| p.windows(2).all(|pair| pair[0] < pair[1]))
        && body.contains(&fragment("backup_handoff::controller_process_commitment_data(self.copy_key.as_ref().expect(\"same enrolled key\"), self.copy_controller.as_ref().expect(\"same actual controller\"),)"))
        && body.contains(&fragment("day2_capabilities::Digest::new(self.copy_intent.as_ref().expect(\"same authenticated Intent\").as_bytes(),)"))
        && body.contains(&fragment("self.copy_page_envelope.as_ref().expect(\"same actual private issuer page\").clone()"))
        && body.contains(&fragment("issuer.key.sign(backup_handoff::COMPARISON_PURPOSE, &comparison.data)"))
        && body.contains(&fragment("issuer.key.sign(backup_handoff::ISSUER_CONTROLLER_CHALLENGE_PURPOSE, &introduction.data,)"))
        && method.block.stmts.iter().any(|s| warm_source_caught_body(s, "posts").is_some())
        && code.contains(&fragment("self.refuse(); native.refuse_exchange(None, original);"))
        && code.contains(&fragment("settle_scheduled_backup_posts([requested, posts])"))
}

#[test]
fn actual_copy_signer_retains_payload_and_signatures_before_fallible_work_and_independent_posts() {
    let source = include_str!("service.rs");
    assert!(copy_signature_custody_contract(source));
    for (from, to) in [
        (
            "!std::mem::replace(&mut self.copy_signing_attempted, true)",
            "true",
        ),
        ("comparison.validate_signing_data()?;", ""),
        ("introduction.validate_signing_data()?;", ""),
        (
            "self.copy_key.as_ref().expect(\"same enrolled key\")",
            "unrelated_key",
        ),
        (
            "self.copy_controller.as_ref().expect(\"same actual controller\")",
            "unrelated_process",
        ),
        (
            "self.copy_intent.as_ref().expect(\"same authenticated Intent\")",
            "unrelated_intent",
        ),
        (
            "self.copy_page_envelope.as_ref().expect(\"same actual private issuer page\").clone()",
            "unrelated_page()",
        ),
        ("&comparison.data", "&unrelated.data"),
        ("&introduction.data", "&unrelated.data"),
        ("self.refuse();", ""),
    ] {
        let changed = outer_mutate_method(
            source,
            "CourierAttempt",
            "sign_received_introduction_fixed",
            from,
            to,
        );
        assert!(!copy_signature_custody_contract(&changed), "{from}");
    }
}

fn issuer_copy_pipeline_contract(service: &str, anchors: &str, reader: &str) -> bool {
    let prepare = selected_method(service, "CourierAttempt", "prepare_received_page_fixed");
    let page = selected_method(service, "CourierAttempt", "prepare_private_page_fixed");
    let closed = selected_method(service, "CourierAttempt", "serve_closed");
    let binding = selected_method(reader, "ValidatedContainerData", "binding_for_intent_data");
    let exclusion = canonical(
        outer_selected_method(anchors, "ForwardedJobAnchors", "check_copy_exclusion")
            .block
            .to_token_stream(),
    )
    .to_string();
    let method = outer_selected_method(service, "CourierAttempt", "prepare_received_page_fixed");
    let guard_method = outer_selected_method(service, "CourierAttempt", "post_copy_boundary");
    let copied = method
        .block
        .stmts
        .iter()
        .find_map(|s| warm_source_caught_body(s, "copied"));
    let Some(syn::Expr::Block(copied)) = copied else {
        return false;
    };
    let loops = copied
        .block
        .stmts
        .iter()
        .filter_map(|s| match s {
            syn::Stmt::Expr(syn::Expr::Loop(v), _) => Some(v),
            _ => None,
        })
        .collect::<Vec<_>>();
    if loops.len() != 1 || loops[0].body.stmts.len() != 5 {
        return false;
    }
    let statements = &loops[0].body.stmts;
    let is_post = |expression: &syn::Expr| {
        let expression = if let syn::Expr::Try(t) = expression {
            &*t.expr
        } else {
            expression
        };
        let syn::Expr::MethodCall(call) = expression else {
            return false;
        };
        call.method == "post_copy_boundary"
            && canonical(call.receiver.to_token_stream()).to_string() == fragment("self")
            && call
                .args
                .iter()
                .map(|arg| fragment(&arg.to_token_stream().to_string()))
                .collect::<Vec<_>>()
                == ["issuer", "state", "native", "original", "costs"]
    };
    let first_post = matches!(&statements[0], syn::Stmt::Expr(syn::Expr::Try(t), _)
        if is_post(&t.expr));
    let read = warm_source_caught_body(&statements[1], "read");
    let post = warm_source_caught_body(&statements[2], "post");
    let step = read.is_some_and(|read| {
        canonical(read.to_token_stream()).to_string()
            == fragment("self.copy_reader.as_mut().expect(\"same image reader\").step_data()")
    });
    let after = post.as_ref().is_some_and(&is_post);
    let ordered = |code: &str, needles: &[&str]| {
        let positions = needles
            .iter()
            .map(|needle| code.find(&fragment(needle)))
            .collect::<Option<Vec<_>>>();
        positions.is_some_and(|positions| positions.windows(2).all(|p| p[0] < p[1]))
    };
    first_post
        && step
        && after
        && prepare.matches("step_data").count() == 1
        && ordered(
            &prepare,
            &[
                "receive_copy_capture_once",
                "admit_copy_controller",
                "check_copy_actors",
                "prepare_copy_exclusion",
                "check_copy_pending_creator_data",
                "observe_copy_source_envelope_data",
                "check_copy_comparisons",
                "self.copy_context_checked = true",
                "begin_data",
                "validate_complete_data",
                "into_validated_data",
                "binding_for_intent_data",
                "prepare_private_page_fixed",
                "sign_received_introduction_fixed",
            ],
        )
        && ordered(
            &page,
            &[
                "self.copy_page_attempted",
                "post_copy_boundary",
                "self.copy_binding",
                "validate_data",
                "state_data",
                "FreshPage::create",
                "self.copy_page_envelope = Some",
            ],
        )
        && page.contains(&fragment("self.copy_context_checked"))
        && page.contains(&fragment(
            "self.copy_validated.as_ref().is_some_and(Result::is_ok)",
        ))
        && ordered(
            &binding,
            &[
                "!self.owner.refused && self.owner.validated",
                "check_complete_data",
                "completion_binding_data",
            ],
        )
        && binding.contains(&fragment("intent, &reader.expected"))
        && binding.contains(&fragment(
            "if checked.is_err() { self.owner.refuse_data(); }",
        ))
        && copy_post_inputs(&guard_method, "result").as_deref()
            == Some(
                [
                    "issuer_post",
                    "generation",
                    "creator",
                    "exclusion",
                    "resources",
                    "comparisons",
                ]
                .map(str::to_owned)
                .as_slice(),
            )
        && copy_boundary_calls(&guard_method)
        && [
            "issuer_post",
            "generation",
            "creator",
            "exclusion",
            "resources",
            "comparisons",
        ]
        .iter()
        .all(|name| {
            guard_method
                .block
                .stmts
                .iter()
                .any(|s| warm_source_caught_body(s, name).is_some())
        })
        && exclusion.contains(&fragment("ns::open_task(&self.proc, original)"))
        && exclusion.contains(&fragment("exclusion.as_raw_fd().to_string()"))
        && exclusion.contains(&fragment(
            "namespace_protocol::require_backup_exclusion_fdinfo_data",
        ))
        && !exclusion.contains("try_lock")
        && !exclusion.contains("flock")
        && !exclusion.contains("unlock")
        && closed.contains(&fragment(
            "anyhow::bail!(\"native_backup_issuer_ready_unavailable\")",
        ))
        && closed.matches("prepare_received_page_fixed").count() == 1
        && !closed.contains(&fragment("net::send"))
        && !closed.contains("send_pending")
}

#[test]
fn actual_issuer_copy_guard_precedes_each_read_and_full_validation_precedes_private_page() {
    let service = include_str!("service.rs");
    let anchors = include_str!("process/backup_anchor.rs");
    let reader = include_str!("../native_backup/archive/container_reader.rs");
    assert!(issuer_copy_pipeline_contract(service, anchors, reader));
    for (method, from, to) in [
        (
            "prepare_received_page_fixed",
            "self.copy_context_checked = true;",
            "",
        ),
        (
            "prepare_received_page_fixed",
            "self.copy_reader.as_mut().expect(\"same image reader\").step_data()",
            "unrelated.step_data()",
        ),
        (
            "prepare_private_page_fixed",
            "self.copy_context_checked",
            "true",
        ),
        (
            "prepare_private_page_fixed",
            "self.copy_validated.as_ref().is_some_and(Result::is_ok)",
            "true",
        ),
    ] {
        let changed = outer_mutate_method(service, "CourierAttempt", method, from, to);
        assert!(
            !issuer_copy_pipeline_contract(&changed, anchors, reader),
            "{method}: {from}"
        );
    }
    let target = outer_actual_call_target(
        service,
        "CourierAttempt",
        "post_copy_boundary",
        "crate::security_epoch::bootstrap::settle_scheduled_backup_posts",
    );
    let changed = outer_mutate_method(
        service,
        "CourierAttempt",
        "post_copy_boundary",
        &target,
        "crate::security_epoch::bootstrap::settle_scheduled_backup_posts([issuer_post, generation, creator, exclusion, resources])",
    );
    assert!(!issuer_copy_pipeline_contract(&changed, anchors, reader));
    let selected = outer_selected_method(service, "CourierAttempt", "post_copy_boundary");
    for (name, from, to) in [
        ("issuer_post", "native", "unrelated_native"),
        (
            "generation",
            "state.require_issuer",
            "unrelated_state.require_issuer",
        ),
        ("creator", "self.copy_anchors", "unrelated_anchors"),
        (
            "exclusion",
            "&issuer.policy.bootstrap.scope",
            "&unrelated_scope",
        ),
        ("resources", "original", "unrelated_original"),
        ("comparisons", "issuer", "unrelated_issuer"),
    ] {
        let statement = selected
            .block
            .stmts
            .iter()
            .find(|statement| warm_source_caught_body(statement, name).is_some())
            .unwrap();
        let mut removed = statement.clone();
        let syn::Stmt::Local(local) = &mut removed else {
            unreachable!()
        };
        *local.init.as_mut().unwrap().expr = syn::parse_quote!(Ok(Ok(())));
        let changed = outer_mutate_method(
            service,
            "CourierAttempt",
            "post_copy_boundary",
            &statement.to_token_stream().to_string(),
            &removed.to_token_stream().to_string(),
        );
        assert!(
            !issuer_copy_pipeline_contract(&changed, anchors, reader),
            "removed {name}"
        );
        let mut targets = 0;
        let foreign = outer_replace_tokens(
            statement.to_token_stream(),
            &from.parse().unwrap(),
            &to.parse().unwrap(),
            &mut targets,
        );
        assert_eq!(targets, 1, "foreign operand target {name}");
        let changed = outer_mutate_method(
            service,
            "CourierAttempt",
            "post_copy_boundary",
            &statement.to_token_stream().to_string(),
            &foreign.to_string(),
        );
        assert!(
            !issuer_copy_pipeline_contract(&changed, anchors, reader),
            "foreign {name}"
        );
    }
    for (from, to) in [
        (
            "!self.owner.refused && self.owner.validated",
            "self.owner.validated",
        ),
        (
            "!self.owner.refused && self.owner.validated",
            "!self.owner.refused",
        ),
        ("reader.check_complete_data(&self.owner.file)?;", ""),
        ("&reader.expected", "&other.expected"),
        ("if checked.is_err() { self.owner.refuse_data(); }", ""),
    ] {
        let changed = outer_mutate_method(
            reader,
            "ValidatedContainerData",
            "binding_for_intent_data",
            from,
            to,
        );
        assert!(
            !issuer_copy_pipeline_contract(service, anchors, &changed),
            "{from}"
        );
    }
    let wrong_table = outer_mutate_method(
        anchors,
        "ForwardedJobAnchors",
        "check_copy_exclusion",
        "ns::open_task(&self.proc, original)",
        "ns::open_task(&self.forwarder.process, original)",
    );
    assert!(!issuer_copy_pipeline_contract(
        service,
        &wrong_table,
        reader
    ));
    // Inspect executable body tokens, not the doc attribute explaining why
    // flock/unlock are forbidden; actual mutating calls must still fail.
    for effect in [
        "exclusion.try_lock()?;",
        "exclusion.unlock()?;",
        "rustix::fs::flock(exclusion, rustix::fs::FlockOperation::LockExclusive)?;",
    ] {
        let changed = outer_mutate_method(
            anchors,
            "ForwardedJobAnchors",
            "check_copy_exclusion",
            "let checked =",
            &format!("{effect} let checked ="),
        );
        assert!(!issuer_copy_pipeline_contract(service, &changed, reader));
    }
}

fn settled_observer_anchor_contract(service: &str, root: &str) -> bool {
    struct Uses {
        methods: usize,
        paths: usize,
    }
    impl<'ast> syn::visit::Visit<'ast> for Uses {
        fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
            if call.method == "retain_backup_observer_after_posts" {
                self.methods += 1;
            }
            syn::visit::visit_expr_method_call(self, call);
        }
        fn visit_expr_path(&mut self, path: &'ast syn::ExprPath) {
            if path
                .path
                .segments
                .last()
                .is_some_and(|s| s.ident == "retain_backup_observer_after_posts")
            {
                self.paths += 1;
            }
            syn::visit::visit_expr_path(self, path);
        }
    }
    let uses = |source: &str| {
        let mut uses = Uses {
            methods: 0,
            paths: 0,
        };
        syn::visit::Visit::visit_file(&mut uses, &syn::parse_file(source).unwrap());
        (uses.methods, uses.paths)
    };
    let retain = selected_method(service, "IssuerState", "retain_backup_observer_after_posts");
    let run = selected_method(root, "IssuerRequestRoot < 'issuer >", "run_once");
    let tail = fragment(
        r#"
        original.remaining()?;
        entry.backup_intent = attempt.observer_intent.take();
        entry.backup_anchors = attempt.anchors.take();
        attempt.observer_entry = None;
        Ok(())
    "#,
    );
    let conditional = fragment(
        r#"
        let retained = if !request_failed && !health_failed {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                state.retain_backup_observer_after_posts(
                    self.issuer, &mut self.native,
                    self.original.as_mut().expect("same request original"),
                )
            }))
        } else { Ok(Ok(())) };
    "#,
    );
    let posts = fragment("let posts = self.posts(&costs);");
    let health = fragment("let health_failed = !matches!(&checked, Ok(Ok(())));");
    let position = |needle: &str| run.find(needle).unwrap_or(usize::MAX);
    uses(service) == (0, 0)
        && uses(root) == (1, 0)
        && retain.contains(&tail)
        && retain.matches("take").count() == 2
        && retain.matches("remaining").count() == 1
        && [
            "self.require_issuer(issuer)?;",
            "identity.2 == NativeRole::EpochController",
            "entry.process == *peer.data()",
            "attempt.observer_intent.is_some()",
            "attempt.anchors.is_some()",
            "entry.backup_intent.is_none()",
            "entry.backup_anchors.is_none()",
            "!entry.backup_spent",
        ]
        .iter()
        .all(|needle| {
            let needle = fragment(needle);
            retain
                .find(&needle)
                .is_some_and(|at| at < retain.find(&tail).unwrap())
        })
        && !retain.contains("NativeAcquisition :: begin")
        && run.matches("retain_backup_observer_after_posts").count() == 1
        && run.contains(&conditional)
        && position(&posts) < position(&health)
        && position(&health) < position(&conditional)
        && run.contains(&fragment(
            "let request_failed = request_failed || !matches!(&retained, Ok(Ok(())));",
        ))
        && copy_post_inputs(
            &outer_selected_method(root, "IssuerRequestRoot < 'issuer >", "run_once"),
            "settled",
        )
        .as_deref()
            == Some(
                ["served", "posts", "checked", "retained"]
                    .map(str::to_owned)
                    .as_slice(),
            )
}

#[test]
fn actual_observer_anchor_moves_only_after_whole_root_posts_health_and_same_old_clock() {
    let service = include_str!("service.rs");
    let root = include_str!("channel/issuer_request.rs");
    assert!(settled_observer_anchor_contract(service, root));
    for (from, to) in [
        ("self.require_issuer(issuer)?;", ""),
        ("identity.2 == NativeRole::EpochController", "true"),
        ("entry.process == *peer.data()", "true"),
        ("attempt.observer_intent.is_some()", "true"),
        ("attempt.anchors.is_some()", "true"),
        ("entry.backup_intent.is_none()", "true"),
        ("entry.backup_anchors.is_none()", "true"),
        ("!entry.backup_spent", "true"),
        ("original.remaining()?;", ""),
        (
            "entry.backup_anchors = attempt.anchors.take();",
            "entry.backup_anchors = unrelated();",
        ),
        (
            "entry.backup_intent = attempt.observer_intent.take();",
            "entry.backup_intent = unrelated();",
        ),
    ] {
        let changed = outer_mutate_method(
            service,
            "IssuerState",
            "retain_backup_observer_after_posts",
            from,
            to,
        );
        assert!(!settled_observer_anchor_contract(&changed, root), "{from}");
    }
    for (from, to) in [
        (
            "state.retain_backup_observer_after_posts",
            "unrelated.retain_backup_observer_after_posts",
        ),
        ("&mut self.native", "&mut unrelated"),
        (
            "request_failed || !matches!(&retained, Ok(Ok(())))",
            "request_failed",
        ),
    ] {
        let changed =
            outer_mutate_method(root, "IssuerRequestRoot < 'issuer >", "run_once", from, to);
        assert!(
            !settled_observer_anchor_contract(service, &changed),
            "{from}"
        );
    }
    let selected = outer_selected_method(root, "IssuerRequestRoot < 'issuer >", "run_once");
    let retained = selected.block.stmts.iter().find(|statement| matches!(statement,
        syn::Stmt::Local(local) if matches!(&local.pat, syn::Pat::Ident(p) if p.ident == "retained"))).unwrap();
    for replacement in ["!request_failed", "!health_failed", "true"] {
        let mut targets = 0;
        let changed = outer_replace_tokens(
            retained.to_token_stream(),
            &"!request_failed && !health_failed".parse().unwrap(),
            &replacement.parse().unwrap(),
            &mut targets,
        );
        assert_eq!(targets, 1);
        let changed = outer_mutate_method(
            root,
            "IssuerRequestRoot < 'issuer >",
            "run_once",
            &retained.to_token_stream().to_string(),
            &changed.to_string(),
        );
        assert!(!settled_observer_anchor_contract(service, &changed));
    }
    let call = selected.block.stmts.iter().find_map(|statement| match statement {
        syn::Stmt::Local(local) if matches!(&local.pat, syn::Pat::Ident(p) if p.ident == "settled") =>
            Some(local.init.as_ref().unwrap().expr.to_token_stream().to_string()),
        _ => None,
    }).unwrap();
    let changed = outer_mutate_method(
        root,
        "IssuerRequestRoot < 'issuer >",
        "run_once",
        &call,
        "crate::security_epoch::bootstrap::settle_scheduled_backup_posts([served, posts, checked])",
    );
    assert!(!settled_observer_anchor_contract(service, &changed));
}

fn warm_source_caught_body(statement: &syn::Stmt, name: &str) -> Option<syn::Expr> {
    let syn::Stmt::Local(local) = statement else {
        return None;
    };
    if !matches!(&local.pat, syn::Pat::Ident(p) if p.ident == name) {
        return None;
    }
    let syn::Expr::Call(caught) = &*local.init.as_ref()?.expr else {
        return None;
    };
    if fragment("std::panic::catch_unwind") != canonical(caught.func.to_token_stream()).to_string()
        || caught.args.len() != 1
    {
        return None;
    }
    let syn::Expr::Call(safe) = &caught.args[0] else {
        return None;
    };
    if fragment("std::panic::AssertUnwindSafe")
        != canonical(safe.func.to_token_stream()).to_string()
        || safe.args.len() != 1
    {
        return None;
    }
    let syn::Expr::Closure(body) = &safe.args[0] else {
        return None;
    };
    if !body.inputs.is_empty() || body.asyncness.is_some() {
        return None;
    }
    if let syn::Expr::Block(block) = &*body.body
        && let [syn::Stmt::Expr(expression, None)] = block.block.stmts.as_slice()
    {
        return Some(expression.clone());
    }
    Some((*body.body).clone())
}

fn warm_source_tail(method: &syn::ImplItemFn, names: &[&str; 3], refuse: &str) -> bool {
    if method.block.stmts.len() != 5 {
        return false;
    }
    let syn::Stmt::Expr(syn::Expr::If(negative), _) = &method.block.stmts[3] else {
        return false;
    };
    let expected = fragment(&format!(
        "!matches!(&{}, Ok(Ok(()))) || !matches!(&{}, Ok(Ok(()))) || !matches!(&{}, Ok(Ok(())))",
        names[0], names[1], names[2]
    ));
    if canonical(negative.cond.to_token_stream()).to_string() != expected
        || negative.else_branch.is_some()
        || canonical(negative.then_branch.to_token_stream()).to_string() != fragment(refuse)
    {
        return false;
    }
    let syn::Stmt::Expr(syn::Expr::Match(settled), None) = &method.block.stmts[4] else {
        return false;
    };
    let syn::Expr::Call(call) = &*settled.expr else {
        return false;
    };
    if canonical(call.func.to_token_stream()).to_string()
        != fragment("crate::security_epoch::bootstrap::settle_scheduled_backup_posts")
        || call.args.len() != 1
        || settled.arms.len() != 2
    {
        return false;
    }
    let syn::Expr::Array(posts) = &call.args[0] else {
        return false;
    };
    posts
        .elems
        .iter()
        .map(|v| canonical(v.to_token_stream()).to_string())
        .collect::<Vec<_>>()
        == names.iter().map(|v| fragment(v)).collect::<Vec<_>>()
        && canonical(settled.arms[0].pat.to_token_stream()).to_string() == fragment("Err(panic)")
        && canonical(settled.arms[0].body.to_token_stream()).to_string()
            == fragment("std::panic::resume_unwind(panic)")
        && canonical(settled.arms[1].pat.to_token_stream()).to_string() == fragment("Ok(result)")
        && canonical(settled.arms[1].body.to_token_stream()).to_string() == fragment("result")
        && settled.arms.iter().all(|arm| arm.guard.is_none())
}

fn warm_backup_source_provenance_contract(creator: &str, file: &str, volume: &str) -> bool {
    use syn::parse::Parser as _;
    const METHOD: &str = "require_scheduled_backup_warm_source";
    let creator = outer_selected_method(
        creator,
        "CurrentControllerStoragePhase < 'storage , 'role >",
        "begin_scheduled_backup_source",
    );
    if canonical(creator.block.stmts[0].to_token_stream()).to_string()
        != fragment("self.file.require_scheduled_backup_warm_source()?;")
    {
        return false;
    }
    let file = outer_selected_method(file, "CurrentPhysicalFilePhase < '_ , 'role >", METHOD);
    let volume = outer_selected_method(volume, "CurrentVolumePhase < '_ , '_ >", METHOD);
    let expected: syn::Signature =
        syn::parse_quote! { fn require_scheduled_backup_warm_source(&mut self) -> Result<()> };
    for method in [&file, &volume] {
        if canonical(method.sig.to_token_stream()).to_string()
            != canonical(expected.to_token_stream()).to_string()
        {
            return false;
        }
    }
    for (index, name, body) in [
        (0, "before", "self.check()"),
        (
            1,
            "volume",
            "self.inner.phase.require_scheduled_backup_warm_source()",
        ),
        (2, "after", "self.check()"),
    ] {
        let Some(actual) = warm_source_caught_body(&file.block.stmts[index], name) else {
            return false;
        };
        if canonical(actual.to_token_stream()).to_string() != fragment(body) {
            return false;
        }
    }
    if !warm_source_tail(
        &file,
        &["before", "volume", "after"],
        "{ self.refuse(); self.inner.phase.refuse(); }",
    ) || !warm_source_tail(
        &volume,
        &["requested", "owner", "native"],
        "{ self.refuse(); }",
    ) {
        return false;
    }
    let Some(syn::Expr::Block(requested)) =
        warm_source_caught_body(&volume.block.stmts[0], "requested")
    else {
        return false;
    };
    let [predicate, retained, same_owner, selection] = requested.block.stmts.as_slice() else {
        return false;
    };
    let syn::Stmt::Macro(predicate) = predicate else {
        return false;
    };
    if !predicate.mac.path.is_ident("ensure") {
        return false;
    }
    let parser = syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated;
    let Ok(arguments) = parser.parse2(predicate.mac.tokens.clone()) else {
        return false;
    };
    if arguments.len() != 2 {
        return false;
    }
    let syn::Expr::Macro(provenance) = &arguments[0] else {
        return false;
    };
    if !provenance.mac.path.is_ident("matches") {
        return false;
    }
    let Ok(arguments) = parser.parse2(provenance.mac.tokens.clone()) else {
        return false;
    };
    if arguments.len() != 2
        || canonical(arguments[0].to_token_stream()).to_string()
            != fragment("self.reader.authentication")
        || canonical(arguments[1].to_token_stream()).to_string()
            != fragment("ProviderAuthentication::ConnectionRequest")
        || canonical(retained.to_token_stream()).to_string()
            != fragment(
                "let CurrentVolumeOwnerBinding::Retained(owner) = &mut self.owner.binding else { anyhow::bail!(\"backup_source_actual_retained_volume_required\"); };",
            )
        || canonical(same_owner.to_token_stream()).to_string()
            != fragment("owner.check(&mut self.reader.stage)?;")
    {
        return false;
    }
    let syn::Stmt::Expr(syn::Expr::MethodCall(selection), None) = selection else {
        return false;
    };
    if selection.method != "check_current_selection"
        || canonical(selection.receiver.to_token_stream()).to_string()
            != fragment("self.reader.stage")
        || selection
            .args
            .iter()
            .map(|v| canonical(v.to_token_stream()).to_string())
            .collect::<Vec<_>>()
            != [
                "&self.reader.policy",
                "&self.reader.store",
                "NativeRole::EpochController",
            ]
            .map(fragment)
    {
        return false;
    }
    for (index, name, body) in [
        (1, "owner", "self.post_retained_owner()"),
        (2, "native", "self.reader.stage.check()"),
    ] {
        let Some(actual) = warm_source_caught_body(&volume.block.stmts[index], name) else {
            return false;
        };
        if canonical(actual.to_token_stream()).to_string() != fragment(body) {
            return false;
        }
    }
    true
}

#[test]
fn actual_backup_source_requires_both_real_warm_provenances_before_source_work() {
    let creator = include_str!("../storage_authority/initial/backup_source.rs");
    let file = include_str!("../storage_authority/preparation/continuity.rs");
    let volume = include_str!("../storage_authority/native_volume/scheduled_backup.rs");
    assert!(warm_backup_source_provenance_contract(
        creator, file, volume
    ));
    for (from, to) in [
        ("self.file.require_scheduled_backup_warm_source()?;", ""),
        (
            "self.file.require_scheduled_backup_warm_source()?; self.check()?;",
            "self.check()?; self.file.require_scheduled_backup_warm_source()?;",
        ),
    ] {
        let changed = outer_mutate_method(
            creator,
            "CurrentControllerStoragePhase < 'storage , 'role >",
            "begin_scheduled_backup_source",
            from,
            to,
        );
        assert!(
            !warm_backup_source_provenance_contract(&changed, file, volume),
            "creator: {from}"
        );
    }
    for (from, to) in [
        (
            "self.inner.phase.require_scheduled_backup_warm_source()",
            "Ok(())",
        ),
        (
            "let before = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check()));",
            "let before = Ok(Ok(()));",
        ),
        (
            "let after = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check()));",
            "let after = Ok(Ok(()));",
        ),
        ("self.inner.phase.refuse();", ""),
        ("before, volume", "volume, before"),
    ] {
        let changed = outer_mutate_method(
            file,
            "CurrentPhysicalFilePhase < '_ , 'role >",
            "require_scheduled_backup_warm_source",
            from,
            to,
        );
        assert!(
            !warm_backup_source_provenance_contract(creator, &changed, volume),
            "file: {from}"
        );
    }
    for (from, to) in [
        (
            "ProviderAuthentication::ConnectionRequest",
            "ProviderAuthentication::Acquired(_)",
        ),
        (
            "ProviderAuthentication::ConnectionRequest",
            "ProviderAuthentication::Retained(_)",
        ),
        (
            "CurrentVolumeOwnerBinding::Retained(owner)",
            "CurrentVolumeOwnerBinding::Initial",
        ),
        (
            "owner.check(&mut self.reader.stage)?;",
            "replacement_owner.check(&mut self.reader.stage)?;",
        ),
        ("NativeRole::EpochController", "NativeRole::AppHost"),
        ("self.post_retained_owner()", "Ok(())"),
        ("self.reader.stage.check()", "Ok(())"),
        ("self.refuse();", ""),
        ("requested, owner", "owner, requested"),
    ] {
        let changed = outer_mutate_method(
            volume,
            "CurrentVolumePhase < '_ , '_ >",
            "require_scheduled_backup_warm_source",
            from,
            to,
        );
        assert!(
            !warm_backup_source_provenance_contract(creator, file, &changed),
            "volume: {from}"
        );
    }
}

#[test]
fn actual_submit_clock_join_rejects_a_renewed_request_on_the_same_connection() {
    use super::owner::BackupSubmitOriginal;
    use crate::security_epoch::native_clock::{NativeAcquisition, fixture_observe_at};
    use day2_capabilities::Digest;
    use std::time::Duration;
    let fixture = |name: &[u8], at: u64| {
        NativeAcquisition::fixture(
            Digest::new(name),
            std::process::id(),
            Duration::from_secs(at),
            Duration::from_secs(5),
        )
    };
    let admission = fixture(b"connection", 100);
    let mut connection = admission.into_connection_clock().unwrap();
    let mut first = connection
        .bind_captured_current(fixture(b"first", 102))
        .unwrap();
    let mut captured = BackupSubmitOriginal::capture(&mut first).unwrap();
    captured.check(&mut first).unwrap();
    let connection_identity = first.identity_domain().unwrap();
    let mut second = connection
        .bind_captured_current(fixture(b"second", 103))
        .unwrap();
    assert_eq!(connection_identity, second.identity_domain().unwrap());
    assert_ne!(
        first.historical_interval_observation().0,
        second.historical_interval_observation().0
    );
    assert!(captured.check(&mut second).is_err());
    assert!(first.remaining().is_err());
    assert!(second.remaining().is_err());
    fixture_observe_at(&mut first, Duration::from_secs(103));
    assert!(captured.check(&mut first).is_err());

    for cut in 0..4 {
        let mut original = fixture(b"original", 100);
        let mut captured = BackupSubmitOriginal::capture(&mut original).unwrap();
        captured.check(&mut original).unwrap();
        match cut {
            0 => fixture_observe_at(&mut original, Duration::from_secs(99)),
            1 => fixture_observe_at(&mut original, Duration::from_secs(105)),
            2 => fixture_observe_at(&mut original, Duration::from_secs(106)),
            _ => original.refuse(),
        }
        assert!(captured.check(&mut original).is_err());
        fixture_observe_at(&mut original, Duration::from_secs(101));
        assert!(captured.check(&mut original).is_err());
    }
    let mut first = fixture(b"equal", 100);
    let mut copy = fixture(b"equal", 100);
    let mut captured = BackupSubmitOriginal::capture(&mut first).unwrap();
    assert!(captured.check(&mut copy).is_err());
}

#[test]
fn actual_submit_clock_guard_keeps_narrower_ceiling_and_refuses_retirement() {
    use super::owner::BackupSubmitOriginal;
    use crate::security_epoch::native_clock::{NativeAcquisition, fixture_observe_at};
    use day2_capabilities::Digest;
    use std::time::Duration;
    let fixture = || {
        NativeAcquisition::fixture(
            Digest::new(b"request"),
            std::process::id(),
            Duration::from_secs(100),
            Duration::from_secs(5),
        )
    };
    for cut in [100, 102] {
        let mut root = fixture();
        let mut short = root.narrow(1, Duration::from_secs(105)).unwrap();
        let mut captured = BackupSubmitOriginal::capture(&mut short).unwrap();
        captured.check(&mut short).unwrap();
        fixture_observe_at(&mut root, Duration::from_secs(cut));
        assert!(captured.check(&mut root).is_err());
        fixture_observe_at(&mut short, Duration::from_secs(100));
        assert!(captured.check(&mut short).is_err());
    }
    // A legitimate narrowing may proceed, but no later wider view can undo it.
    let mut root = fixture();
    let mut captured = BackupSubmitOriginal::capture(&mut root).unwrap();
    let mut short = root.narrow(1, Duration::from_secs(105)).unwrap();
    captured.check(&mut short).unwrap();
    assert!(captured.check(&mut root).is_err());
    let admission = NativeAcquisition::fixture(
        Digest::new(b"retire-connection"),
        std::process::id(),
        Duration::from_secs(100),
        Duration::from_secs(5),
    );
    let mut connection = admission.into_connection_clock().unwrap();
    let mut request = connection.bind_captured_current(fixture()).unwrap();
    let mut request_guard = BackupSubmitOriginal::capture(&mut request).unwrap();
    connection.retire_checked(&mut request).unwrap();
    assert!(request_guard.check(&mut request).is_err());
}

fn socket_resource_source(source: &str) -> String {
    let mut file = syn::parse_file(source).unwrap();
    let mut removed = 0;
    let mut admission_removed = 0;
    file.items.retain_mut(|item| {
        let syn::Item::Impl(item) = item else { return true; };
        if matches!(&*item.self_ty, syn::Type::Path(ty) if ty.path.is_ident("AdmittedScheduledBackupRequest")) {
            admission_removed += 1; return false;
        }
        if matches!(&*item.self_ty, syn::Type::Path(ty) if ty.path.is_ident("ObservedScheduledBackupSubmit")) {
            removed += 1; return false;
        }
        if matches!(&*item.self_ty, syn::Type::Path(ty) if ty.path.is_ident("CapturedScheduledBackupSubmit")) {
            item.items.retain(|member| {
                let remove = matches!(member, syn::ImplItem::Fn(method) if method.sig.ident=="observe_issuer");
                removed += usize::from(remove); !remove
            });
        }
        true
    });
    assert_eq!(removed, 3, "exact separately checked client/check/drop");
    assert_eq!(
        admission_removed, 2,
        "exact independently checked request impl/drop"
    );
    canonical(file.to_token_stream()).to_string()
}

fn socket_resource_contract(socket: &str, directory: &str, birth: &str) -> bool {
    [
        "const PATH: &str = \"/run/day2-native-enrollment/scheduled-backup/request.sock\";",
        "stage.storage()?.scheduled_backup_root_selection()?;",
        "ScheduledBackupSocketDirectory::observe(&root)?",
        "net::bind(&socket, &net::SocketAddrUnix::new(PATH)?)?;",
        "net::accept_with(&self.socket, SocketFlags::CLOEXEC | SocketFlags::NONBLOCK)?",
        "let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { stage.check_serving_acquisition(original) }));",
        "stage.refuse_serving(); original.refuse();",
        "finish_checked(requested, checked)",
        "self.directory.check(&self.root)?;",
        "let held = self.name.metadata()?; require_socket_name(&held)?;",
        "(held.dev(), held.ino()) == self.identity",
        "let named = std::fs::symlink_metadata(PATH)?; require_socket_name(&named)?;",
        "(named.dev(), named.ino()) == self.identity",
        "metadata.uid() == 10001 && metadata.gid() == 10001 && metadata.mode() & 0o7777 == 0o600",
        "!self.refused.get() && self.process == std::process::id() && self.thread == std::thread::current().id()",
        "net::sockopt::socket_passcred(&self.socket)? && net::sockopt::socket_passpidfd(&self.socket)?",
    ].iter().enumerate().all(|(index, required)| {
        let found = socket.contains(&fragment(required));
        if !found { eprintln!("socket required index {index}"); }
        found
    })
        && socket.matches(&fragment("finish_checked(requested, checked)")).count() == 2
        && socket.matches(&fragment("stage.storage()?.scheduled_backup_root_selection()?;")).count() == 3
        // Two listener/accept refusals, three spent phase gates, and the
        // send-post and whole-post refusals. The checked-whole return now
        // refuses its own Pending; the saved action refuses stage/original.
        && socket.matches(&fragment("stage.refuse_serving(); original.refuse();")).count() == 7
        && socket.matches(&fragment("let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { stage.check_serving_acquisition(original) })); ")).count() == 2
        && socket.contains(&fragment("let stage_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { stage.check_serving_acquisition(original) }));"))
        && socket.contains(&fragment("let posts = crate::security_epoch::bootstrap::settle_scheduled_backup_posts([ original_post, resource_post, hello_post, sender_post, whole_post, stage_post, controller_post, hello_receive_post, submit_receive_post, ]);"))
        && socket.contains(&fragment("if ready.is_err() { self.refuse(); }"))
        && !["remove_file", "unlink", "receive_issuer", "ProtectedRestoreAdmission", "SignedStage"].iter().any(|forbidden| socket.contains(forbidden))
        && !socket.contains(&fragment("NativeAcquisition::begin"))
        && [
            "Self::Storage => CHILD",
            "Self::ScheduledBackup => \"scheduled-backup\"",
            "Self::observe_selected(root, Child::Storage)",
            "Self::prepare_selected(root, Child::Storage)",
            "StorageSocketDirectory::observe_selected(root, Child::ScheduledBackup)?",
            "StorageSocketDirectory::prepare_selected(root, Child::ScheduledBackup)?",
            "fn observe_selected(root: &File, selected: Child) -> Result<Self>",
            "fn prepare_selected(root: &File, child: Child) -> Result<Self>",
            "child_identity(&open_child(reference, self.child)?)? == self.identity",
            "child_identity(&open_mounted_child(root, self.child)?)? == self.identity",
            "ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS | ResolveFlags::NO_XDEV",
        ].iter().enumerate().all(|(index, required)| {
            let found = directory.contains(&fragment(required));
            if !found { eprintln!("directory required index {index}"); }
            found
        })
        && birth.contains(&fragment("let scheduled_backup = if policy.scheduled_backup.is_some() { Some(ScheduledBackupSocketDirectory::prepare(&directory)?) } else { None };"))
        && birth.contains(&fragment("if let Some(directory) = &self.birth.scheduled_backup { directory.check(&self.directory)?; }"))
}

#[test]
fn dedicated_socket_keeps_fixed_child_actual_name_original_posts_and_no_permission_factory() {
    let socket = socket_resource_source(include_str!("channel/scheduled_backup.rs"));
    let directory = canonical(
        syn::parse_file(include_str!("storage_socket_directory.rs"))
            .unwrap()
            .to_token_stream(),
    )
    .to_string();
    let birth = canonical(
        syn::parse_file(include_str!("birth.rs"))
            .unwrap()
            .to_token_stream(),
    )
    .to_string();
    assert!(socket_resource_contract(&socket, &directory, &birth));
    for (from, to) in [
        (
            "\"/run/day2-native-enrollment/scheduled-backup/request.sock\"",
            "\"/run/day2-native-enrollment/storage/request.sock\"",
        ),
        ("ScheduledBackupSocketDirectory::observe(&root)?", "Ok(())?"),
        ("self.directory.check(&self.root)?;", ""),
        ("(held.dev(), held.ino()) == self.identity", "true"),
        ("(named.dev(), named.ino()) == self.identity", "true"),
        ("metadata.mode() & 0o7777 == 0o600", "true"),
        ("stage.refuse_serving();", ""),
        (
            "finish_checked(requested, checked)",
            "finish_checked(requested, Ok(Ok(())))",
        ),
        (
            "let stage_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { stage.check_serving_acquisition(original) }));",
            "let stage_post = Ok(Ok(()));",
        ),
        ("whole_post, stage_post,", "whole_post,"),
        ("controller_post, hello_receive_post,", "controller_post,"),
        (
            "hello_receive_post, submit_receive_post,",
            "hello_receive_post,",
        ),
        ("if ready.is_err()", "if false"),
    ] {
        let from = fragment(from);
        let to = fragment(to);
        assert!(socket.contains(&from), "mutation target");
        assert!(!socket_resource_contract(
            &socket.replacen(&from, &to, 1),
            &directory,
            &birth
        ));
    }
    for (from, to) in [
        (
            "Self::ScheduledBackup => \"scheduled-backup\"",
            "Self::ScheduledBackup => CHILD",
        ),
        (
            "open_child(reference, self.child)",
            "open_child(reference, Child::Storage)",
        ),
        ("| ResolveFlags::NO_XDEV", ""),
    ] {
        let from = fragment(from);
        let to = fragment(to);
        assert_eq!(directory.matches(&from).count(), 1, "mutation target");
        assert!(!socket_resource_contract(
            &socket,
            &directory.replacen(&from, &to, 1),
            &birth
        ));
    }
    let from = fragment("if policy.scheduled_backup.is_some()");
    assert_eq!(birth.matches(&from).count(), 1);
    assert!(!socket_resource_contract(
        &socket,
        &directory,
        &birth.replacen(&from, &fragment("if true"), 1)
    ));
}

fn selected_method(source: &str, owner: &str, name: &str) -> String {
    let file = syn::parse_file(source).unwrap();
    let mut matches = file
        .items
        .iter()
        .filter_map(|item| match item {
            syn::Item::Impl(item) if item.self_ty.to_token_stream().to_string() == owner => {
                Some(item)
            }
            _ => None,
        })
        .flat_map(|item| &item.items)
        .filter_map(|item| match item {
            syn::ImplItem::Fn(item) if item.sig.ident == name => Some(item),
            _ => None,
        });
    let found = canonical(matches.next().unwrap().to_token_stream()).to_string();
    assert!(matches.next().is_none());
    found
}

fn offer_hello_method(source: &str) -> syn::ImplItemFn {
    let file = syn::parse_file(source).unwrap();
    let mut found = file
        .items
        .iter()
        .filter_map(|item| match item {
            syn::Item::Impl(item)
                if item.self_ty.to_token_stream().to_string() == "PendingBackupSubmit" =>
            {
                Some(item)
            }
            _ => None,
        })
        .flat_map(|item| &item.items)
        .filter_map(|item| match item {
            syn::ImplItem::Fn(method) if method.sig.ident == "prepare_hello" => Some(method),
            _ => None,
        });
    let method = found.next().unwrap().clone();
    assert!(found.next().is_none());
    method
}

fn offer_cohort_comes_from_the_actual_held_owner(source: &str) -> bool {
    let method = offer_hello_method(source);
    let code = canonical(method.to_token_stream()).to_string();
    #[derive(Default)]
    struct Offers {
        calls: usize,
        installed: usize,
    }
    impl<'ast> syn::visit::Visit<'ast> for Offers {
        fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
            if call.func.to_token_stream().to_string() == "requester :: SubmitOfferData :: new_data"
            {
                self.calls += 1;
            }
            syn::visit::visit_expr_call(self, call);
        }
        fn visit_expr_assign(&mut self, assignment: &'ast syn::ExprAssign) {
            if assignment.left.to_token_stream().to_string() == "self . offer"
                && let syn::Expr::Call(some) = &*assignment.right
                && some.func.to_token_stream().to_string() == "Some"
                && some.args.len() == 1
                && let syn::Expr::Try(tried) = &some.args[0]
                && let syn::Expr::Call(call) = &*tried.expr
                && call.func.to_token_stream().to_string()
                    == "requester :: SubmitOfferData :: new_data"
                && call.args.len() == 6
                && call.args[1].to_token_stream().to_string()
                    == "identity . certificate . digest () ?"
            {
                self.installed += 1;
            }
            syn::visit::visit_expr_assign(self, assignment);
        }
    }
    let mut observed = Offers::default();
    syn::visit::Visit::visit_impl_item_fn(&mut observed, &method);
    let declared = canonical(quote::quote!(
        let identity = stage.storage()?.backup_observer_identity_data(original)?;
    ))
    .to_string();
    observed.calls == 1
        && observed.installed == 1
        && code.matches(&declared).count() == 1
        && code.matches("let identity =").count() == 1
        && code.find(&declared).unwrap() < code.find("self . offer =").unwrap()
}

#[test]
fn actual_offer_cohort_is_the_whole_same_owner_certificate_before_capture() {
    let source = include_str!("channel/scheduled_backup.rs");
    assert!(offer_cohort_comes_from_the_actual_held_owner(source));
    let method = offer_hello_method(source).to_token_stream().to_string();
    let whole = syn::parse_file(source)
        .unwrap()
        .to_token_stream()
        .to_string();
    let target = "identity . certificate . digest () ?";
    assert_eq!(method.matches(target).count(), 1);
    assert_eq!(whole.matches(&method).count(), 1);
    for replacement in [
        "day2_capabilities::Digest::of(&identity.certificate.data.public_key)?",
        "day2_capabilities::Digest::of(&identity.certificate.data.process)?",
        "identity.policy.digest()?",
    ] {
        let replacement: syn::Expr = syn::parse_str(replacement).unwrap();
        let changed = method.replacen(target, &replacement.to_token_stream().to_string(), 1);
        let changed = whole.replacen(&method, &changed, 1);
        assert!(!offer_cohort_comes_from_the_actual_held_owner(&changed));
    }
    let original = "backup_observer_identity_data (original)";
    assert_eq!(method.matches(original).count(), 1);
    let changed = method.replacen(
        original,
        "backup_observer_identity_data (&mut NativeAcquisition::begin(5)?)",
        1,
    );
    assert!(!offer_cohort_comes_from_the_actual_held_owner(
        &whole.replacen(&method, &changed, 1),
    ));
}

fn admission_post(source: &str, owner: &str, method: &str, local: &str, expected: &str) -> bool {
    let file = syn::parse_file(source).unwrap();
    let mut bodies = file
        .items
        .iter()
        .filter_map(|item| match item {
            syn::Item::Impl(item) if item.self_ty.to_token_stream().to_string() == owner => {
                Some(item)
            }
            _ => None,
        })
        .flat_map(|item| &item.items)
        .filter_map(|item| match item {
            syn::ImplItem::Fn(item) if item.sig.ident == method => Some(&item.block),
            _ => None,
        });
    let Some(body) = bodies.next() else {
        return false;
    };
    if bodies.next().is_some() {
        return false;
    }
    let Some(init) = body.stmts.iter().find_map(|statement| match statement {
        syn::Stmt::Local(item) if matches!(&item.pat, syn::Pat::Ident(p) if p.ident == local) => {
            item.init.as_ref()
        }
        _ => None,
    }) else {
        return false;
    };
    let syn::Expr::Call(catch) = init.expr.as_ref() else {
        return false;
    };
    if catch.func.to_token_stream().to_string() != "std :: panic :: catch_unwind"
        || catch.args.len() != 1
    {
        return false;
    }
    let Some(syn::Expr::Call(safe)) = catch.args.first() else {
        return false;
    };
    if safe.func.to_token_stream().to_string() != "std :: panic :: AssertUnwindSafe"
        || safe.args.len() != 1
    {
        return false;
    }
    let Some(syn::Expr::Closure(closure)) = safe.args.first() else {
        return false;
    };
    if !closure.inputs.is_empty() {
        return false;
    }
    let mut actual = closure.body.as_ref();
    while let syn::Expr::Block(block) = actual {
        if !block.attrs.is_empty() || block.label.is_some() {
            return false;
        }
        let [syn::Stmt::Expr(inner, None)] = block.block.stmts.as_slice() else {
            return false;
        };
        actual = inner;
    }
    canonical(actual.to_token_stream()).to_string() == fragment(expected)
}

fn closed_admission_contract(source: &str) -> bool {
    let file = syn::parse_file(source).unwrap();
    for (name, fields) in [
        (
            "ProtectedScheduledCreate",
            vec![
                ("_unavailable", "std::convert::Infallible"),
                ("_local", "std::marker::PhantomData<Rc<()>>"),
            ],
        ),
        (
            "AdmittedScheduledBackupRequest",
            vec![
                ("observation", "ObservedScheduledBackupSubmit"),
                ("create", "ProtectedScheduledCreate"),
                ("refused", "bool"),
                ("page_attempted", "bool"),
                ("capture_completed", "bool"),
                ("capture_attempted", "bool"),
                ("issuer_receive", "net::PidfdReceiveAttempt"),
                ("issuer_packet", "Option<net::ReceivedPidfdTransferPacket>"),
                (
                    "issuer_wire",
                    "[u8; super::super::protocol::backup_handoff::MAX_DATA_BYTES]",
                ),
                (
                    "issuer_challenge",
                    "Option<super::super::protocol::backup_handoff::SignedIssuerControllerChallengeData>",
                ),
                ("issuer_receive_attempted", "bool"),
                ("issuer_challenge_checked", "bool"),
                ("response_signing_attempted", "bool"),
                (
                    "response_expected",
                    "Option<super::super::protocol::backup_handoff::ControllerSourceDescriptorData>",
                ),
                (
                    "response_signed",
                    "Option<super::super::protocol::backup_handoff::SignedControllerSourceData>",
                ),
                ("response_wire", "Option<Vec<u8>>"),
                ("response_sending_attempted", "bool"),
                ("ack_attempted", "bool"),
                ("ack", "Option<PendingScheduledBackupAck>"),
            ],
        ),
    ] {
        let structs = file
            .items
            .iter()
            .filter_map(|item| match item {
                syn::Item::Struct(item) if item.ident == name => Some(item),
                _ => None,
            })
            .collect::<Vec<_>>();
        if structs.len() != 1
            || structs[0].fields.len() != fields.len()
            || structs[0]
                .attrs
                .iter()
                .any(|attribute| !attribute.path().is_ident("doc"))
        {
            return false;
        }
        if structs[0]
            .fields
            .iter()
            .zip(fields)
            .any(|(actual, (name, ty))| {
                !matches!(actual.vis, syn::Visibility::Inherited)
                    || !actual.attrs.is_empty()
                    || actual.ident.as_ref().is_none_or(|id| id != name)
                    || canonical(actual.ty.to_token_stream()).to_string() != fragment(ty)
            })
        {
            return false;
        }
    }
    let refused = "Err(anyhow::anyhow!(\"scheduled_backup_create_source_unqualified\"))";
    let acquire = selected_method(source, "ProtectedScheduledCreate", "acquire");
    let proof_check = selected_method(source, "ProtectedScheduledCreate", "check");
    if acquire != fragment(&format!("fn acquire() -> Result<Self> {{ {refused} }}"))
        || proof_check != fragment(&format!("fn check(&self) -> Result<()> {{ {refused} }}"))
    {
        return false;
    }
    let factory = selected_method(source, "ObservedScheduledBackupSubmit", "try_admit_request");
    let check = selected_method(source, "AdmittedScheduledBackupRequest", "check");
    let ordered = |text: &str, pieces: &[&str]| {
        let mut tail = text;
        for piece in pieces {
            let token = fragment(piece);
            let Some((_, rest)) = tail.split_once(&token) else {
                return false;
            };
            tail = rest;
        }
        true
    };
    ordered(
        &factory,
        &[
            "self.check(stage, original)?;",
            "ProtectedScheduledCreate::acquire()",
            "let checked",
            "let stage_checked",
            "self.refuse();",
            "stage.refuse_serving();",
            "original.refuse();",
            "finish_checked(requested, checked)",
            "finish_checked(Ok(create), stage_checked)?",
            "AdmittedScheduledBackupRequest { observation: self, create, refused: false, page_attempted: false, capture_completed: false, capture_attempted: false, issuer_receive: net::PidfdReceiveAttempt::new(), issuer_packet: None, issuer_wire: [0; super::super::protocol::backup_handoff::MAX_DATA_BYTES], issuer_challenge: None, issuer_receive_attempted: false, issuer_challenge_checked: false, response_signing_attempted: false, response_expected: None, response_signed: None, response_wire: None, response_sending_attempted: false, ack_attempted: false, ack: None }",
        ],
    ) && admission_post(
        source,
        "ObservedScheduledBackupSubmit",
        "try_admit_request",
        "checked",
        "self.check(stage, original)",
    ) && admission_post(
        source,
        "ObservedScheduledBackupSubmit",
        "try_admit_request",
        "stage_checked",
        "stage.check_serving_acquisition(original)",
    ) && ordered(
        &check,
        &[
            "self.observation.check(stage, original)?;",
            "self.create.check()?;",
            "self.observation.check(stage, original)",
            "let checked",
            "self.refuse();",
            "stage.refuse_serving();",
            "original.refuse();",
            "finish_checked(requested, checked)",
        ],
    ) && admission_post(
        source,
        "AdmittedScheduledBackupRequest",
        "check",
        "checked",
        "stage.check_serving_acquisition(original)",
    ) && !factory.contains(&fragment("NativeAcquisition::begin"))
        && !factory.contains(&fragment("BackupSubmitOriginal::capture"))
        && !factory.contains(&fragment("identity_domain"))
        && selected_method(source, "AdmittedScheduledBackupRequest", "refuse")
            == fragment(
                "pub(in crate::security_epoch::native_enrollment) fn refuse(&mut self) { self.refused = true; self.issuer_receive.refuse(); self.observation.refuse(); if let Some(ack) = &mut self.ack { ack.refuse(); } }",
            )
        && selected_method(source, "AdmittedScheduledBackupRequest", "drop")
            == fragment(
                "fn drop(&mut self) { self.refused=true; self.issuer_receive.refuse(); self.observation.refuse_on_abandonment(); if let Some(ack) = &mut self.ack { ack.refuse(); } }",
            )
}

#[test]
fn actual_request_admission_has_an_uninhabited_create_gate_and_same_whole_observation() {
    let source = include_str!("channel/scheduled_backup.rs")
        .split("#[cfg(test)]")
        .next()
        .unwrap();
    assert!(closed_admission_contract(source));
    for (old, new) in [
        (
            "_unavailable: std::convert::Infallible",
            "_unavailable: bool",
        ),
        ("_local: std::marker::PhantomData<Rc<()>>", "_local: ()"),
        (
            "observation: ObservedScheduledBackupSubmit",
            "observation: NativeOriginalRefusal",
        ),
        ("observation: self", "observation: fresh_request()"),
        ("page_attempted: false", "page_attempted: true"),
        ("capture_completed: false", "capture_completed: true"),
        ("capture_attempted: false", "capture_attempted: true"),
        (
            "issuer_receive: net::PidfdReceiveAttempt::new()",
            "issuer_receive: fabricated_receiver()",
        ),
        (
            "issuer_packet: None",
            "issuer_packet: Some(fabricated_packet())",
        ),
        (
            "issuer_challenge: None",
            "issuer_challenge: Some(fabricated_challenge())",
        ),
        (
            "issuer_receive_attempted: false",
            "issuer_receive_attempted: true",
        ),
        (
            "issuer_challenge_checked: false",
            "issuer_challenge_checked: true",
        ),
        (
            "response_signing_attempted: false",
            "response_signing_attempted: true",
        ),
        (
            "response_expected: None",
            "response_expected: Some(foreign())",
        ),
        ("response_signed: None", "response_signed: Some(foreign())"),
        ("response_wire: None", "response_wire: Some(foreign())"),
        (
            "response_sending_attempted: false",
            "response_sending_attempted: true",
        ),
        ("ack_attempted: false", "ack_attempted: true"),
        ("ack: None", "ack: fabricated_ack()"),
    ] {
        assert_eq!(source.matches(old).count(), 1);
        assert!(!closed_admission_contract(&source.replacen(old, new, 1)));
    }
    let mut wider = syn::parse_file(source).unwrap();
    let mut count = 0;
    for item in &mut wider.items {
        if let syn::Item::Impl(i) = item
            && i.self_ty.to_token_stream().to_string() == "AdmittedScheduledBackupRequest"
        {
            for member in &mut i.items {
                if let syn::ImplItem::Fn(f) = member
                    && f.sig.ident == "refuse"
                {
                    f.vis = syn::parse_quote!(pub);
                    count += 1;
                }
            }
        }
    }
    assert_eq!(count, 1);
    assert!(!closed_admission_contract(
        &wider.to_token_stream().to_string()
    ));
    for method in ["acquire", "check"] {
        let mut file = syn::parse_file(source).unwrap();
        let mut changed = 0;
        for item in &mut file.items {
            if let syn::Item::Impl(item) = item
                && item.self_ty.to_token_stream().to_string() == "ProtectedScheduledCreate"
            {
                for item in &mut item.items {
                    if let syn::ImplItem::Fn(item) = item
                        && item.sig.ident == method
                    {
                        item.block = syn::parse_quote!({ Ok(unqualified_value()) });
                        changed += 1;
                    }
                }
            }
        }
        assert_eq!(changed, 1);
        assert!(!closed_admission_contract(
            &file.to_token_stream().to_string()
        ));
    }
    for (owner, method, local) in [
        (
            "ObservedScheduledBackupSubmit",
            "try_admit_request",
            "checked",
        ),
        (
            "ObservedScheduledBackupSubmit",
            "try_admit_request",
            "stage_checked",
        ),
        ("AdmittedScheduledBackupRequest", "check", "checked"),
    ] {
        let mut file = syn::parse_file(source).unwrap();
        let mut changed = 0;
        for item in &mut file.items {
            if let syn::Item::Impl(item) = item
                && item.self_ty.to_token_stream().to_string() == owner
            {
                for member in &mut item.items {
                    if let syn::ImplItem::Fn(member) = member
                        && member.sig.ident == method
                    {
                        for statement in &mut member.block.stmts {
                            if let syn::Stmt::Local(statement) = statement
                                && matches!(&statement.pat, syn::Pat::Ident(id) if id.ident == local)
                            {
                                *statement.init.as_mut().unwrap().expr =
                                    syn::parse_quote!(Ok(Ok(())));
                                changed += 1;
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(changed, 1);
        assert!(!closed_admission_contract(
            &file.to_token_stream().to_string()
        ));
    }
    let bypass = outer_mutate_method(
        source,
        "AdmittedScheduledBackupRequest",
        "drop",
        "self.observation.refuse_on_abandonment();",
        "",
    );
    assert!(!closed_admission_contract(&bypass));
}

fn submit_accept_contract(accept: &str) -> bool {
    let mut tail = accept;
    for text in [
        "BackupSubmitOriginal::capture(original)",
        "scheduled_backup_root_selection",
        "check_serving_acquisition",
        "net::accept_with",
        "original: Some(captured)",
        "connection.check_resources",
        "self.check",
    ] {
        let token = fragment(text);
        let Some((_, remaining)) = tail.split_once(&token) else {
            return false;
        };
        tail = remaining;
    }
    true
}

fn controller_self_root_contract(source: &str) -> bool {
    let prepare = selected_method(source, "PendingBackupSubmit", "prepare_hello");
    let transfer = selected_method(source, "PendingBackupSubmit", "prepare_submit");
    let check = selected_method(source, "CapturedScheduledBackupSubmit", "check");
    let posts = selected_method(source, "PendingBackupSubmit", "post_submit_all");
    let ordered = |body: &str, expected: &[&str]| {
        let mut rest = body;
        for required in expected {
            let required = fragment(required);
            let Some((_, next)) = rest.split_once(&required) else {
                return false;
            };
            rest = next;
        }
        true
    };
    ordered(
        &prepare,
        &[
            "self.original.as_mut().ok_or_else(|| anyhow::anyhow!(\"backup_submit_original_missing\"))?.check(original)?;",
            "self.controller_self = Some(File::from(rustix::process::pidfd_open(rustix::process::getpid(), rustix::process::PidfdFlags::empty())?));",
            "self.controller_self_data = Some(pidfs_data(self.controller_self.as_ref().expect(\"installed actual Controller self root\").as_fd(), original)?);",
            "wait(&self.connection.as_ref().expect(\"captured actual connection\").socket, PollFlags::IN, original)?;",
        ],
    ) && prepare
        .matches(&fragment("rustix::process::pidfd_open"))
        .count()
        == 1
        && ordered(
            &transfer,
            &[
                "self.connection.is_some() && self.original.is_some() && self.controller_self.is_some() && self.controller_self_data.is_some()",
                "let controller_self = self.controller_self.take().expect(\"prevalidated actual Controller self root\");",
                "let controller_self_data = self.controller_self_data.take().expect(\"prevalidated actual Controller self data\");",
                "self.submit = Some(CapturedScheduledBackupSubmit { connection, sender, hello_sender, offer, offer_proof, offer_proof_wire, intent, original: original_guard, controller_self, controller_self_data, prepared_roots, refused: false });",
            ],
        )
        && ordered(
            &check,
            &[
                "self.original.check(original)?;",
                "let root = pidfs_data(self.controller_self.as_fd(), original)?;",
                "ensure!(root == self.controller_self_data && root == self.prepared_roots.controller_self && self.offer_proof.data.roots == self.prepared_roots, \"backup_controller_self_root_changed\");",
                "self.connection.check_resources()?;",
            ],
        )
        && ordered(
            &posts,
            &[
                "let stage_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { stage.check_serving_acquisition(original) }));",
                "let controller_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { self.post_controller_self(original).map(|_| ()) }));",
                "settle_scheduled_backup_posts([original_post, resource_post, hello_post, sender_post, whole_post, stage_post, controller_post, hello_receive_post, submit_receive_post])",
                "ensure!(eligible, \"backup_submit_not_prepared\"); self.posts_checked = true;",
            ],
        )
        && submit_post_contract(
            "post_controller_self",
            &selected_method(source, "PendingBackupSubmit", "post_controller_self"),
        )
}

#[test]
fn actual_controller_self_root_survives_hello_partial_failure_whole_move_and_all_posts() {
    let source = include_str!("channel/scheduled_backup.rs");
    assert!(controller_self_root_contract(source));
    for (owner, method, from, to) in [
        (
            "PendingBackupSubmit",
            "prepare_hello",
            "rustix::process::getpid()",
            "foreign_pid()",
        ),
        (
            "PendingBackupSubmit",
            "prepare_hello",
            "self.controller_self = Some",
            "let discarded = Some",
        ),
        (
            "PendingBackupSubmit",
            "prepare_submit",
            "self.controller_self.is_some() && self.controller_self_data.is_some()",
            "true",
        ),
        (
            "PendingBackupSubmit",
            "prepare_submit",
            "self.controller_self.take()",
            "unrelated_root()",
        ),
        (
            "PendingBackupSubmit",
            "post_submit_all",
            "self.post_controller_self(original).map(|_| ())",
            "Ok(())",
        ),
        (
            "PendingBackupSubmit",
            "post_submit_all",
            "stage_post, controller_post",
            "stage_post",
        ),
        (
            "PendingBackupSubmit",
            "post_controller_self",
            "pidfs_data(root.as_fd(), original)?",
            "unrelated_root_data()",
        ),
        (
            "PendingBackupSubmit",
            "post_controller_self",
            "Some(&submit.controller_self)",
            "self.controller_self.as_ref()",
        ),
        (
            "CapturedScheduledBackupSubmit",
            "check",
            "root == self.controller_self_data",
            "true",
        ),
    ] {
        let mutant = outer_mutate_method(source, owner, method, from, to);
        assert!(!controller_self_root_contract(&mutant), "{owner}::{method}");
    }
}

fn retained_pidfs_pair_contract(source: &str) -> bool {
    let actual = outer_selected_method(source, "ScheduledJobSender", "pidfs_comparison_data");
    let expected: syn::ImplItemFn = syn::parse_quote! {
        pub(in crate::security_epoch::native_enrollment) fn pidfs_comparison_data(
            &mut self, original: &mut NativeAcquisition,
        ) -> Result<[super::super::protocol::PidfsComparisonData; 2]> {
            let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<[super::super::protocol::PidfsComparisonData; 2]> {
                self.check(original)?;
                let message = pidfs_data(self.process.pidfd.as_fd(), original)?;
                let connection = pidfs_data(self.connector.pidfd.as_fd(), original)?;
                ensure!(message == connection, "backup_hello_pidfs_roots_differ");
                Ok([message, connection])
            }));
            let message_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                pidfs_data(self.process.pidfd.as_fd(), original).map(|_| ())
            }));
            let connection_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                pidfs_data(self.connector.pidfd.as_fd(), original).map(|_| ())
            }));
            let native_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check(original)));
            let posts = crate::security_epoch::bootstrap::settle_scheduled_backup_posts([message_post, connection_post, native_post]);
            if !matches!(&requested, Ok(Ok(_))) || !matches!(&posts, Ok(Ok(()))) {
                self.refused = true;
                original.refuse();
            }
            match requested {
                Err(panic) => std::panic::resume_unwind(panic),
                Ok(Err(error)) => Err(error),
                Ok(Ok(data)) => match posts {
                    Err(panic) => std::panic::resume_unwind(panic),
                    Ok(result) => { result?; Ok(data) }
                },
            }
        }
    };
    canonical(actual.sig.to_token_stream()).to_string()
        == canonical(expected.sig.to_token_stream()).to_string()
        && canonical(actual.block.to_token_stream()).to_string()
            == canonical(expected.block.to_token_stream()).to_string()
        && canonical(actual.vis.to_token_stream()).to_string()
            == canonical(expected.vis.to_token_stream()).to_string()
}

#[test]
fn actual_hello_comparison_projects_both_held_roots_with_separate_posts_and_first_primary() {
    let source = include_str!("process/backup_anchor.rs");
    assert!(retained_pidfs_pair_contract(source));
    for (from, to) in [
        ("self.check(original)?;", ""),
        ("message == connection", "true"),
        (
            "let message = pidfs_data(self.process.pidfd.as_fd(), original)?;",
            "let message = pidfs_data(self.connector.pidfd.as_fd(), original)?;",
        ),
        (
            "let message_post = std::panic::catch_unwind",
            "let message_post = skipped",
        ),
        (
            "let connection_post = std::panic::catch_unwind",
            "let connection_post = skipped",
        ),
        (
            "message_post, connection_post, native_post",
            "message_post, native_post",
        ),
        ("self.refused = true;", ""),
        ("original.refuse();", ""),
        ("Ok(Err(error)) => Err(error)", "Ok(Err(error)) => Ok([])"),
    ] {
        let mutant = outer_mutate_method(
            source,
            "ScheduledJobSender",
            "pidfs_comparison_data",
            from,
            to,
        );
        assert!(!retained_pidfs_pair_contract(&mutant));
    }
}

#[test]
fn controller_root_custody_schedule_posts_all_seven_before_disposal_and_keeps_primary() {
    // DATA-only lifetime schedule using the real result settler. Held markers
    // are not descriptors, native stages, signed actors or accepting owners.
    use std::{cell::RefCell, rc::Rc};
    struct Held(Rc<RefCell<Vec<usize>>>, usize);
    impl Drop for Held {
        fn drop(&mut self) {
            self.0.borrow_mut().push(self.1);
        }
    }
    for replay in 0..2 {
        for entered in 0..=3 {
            for failure in 0..=7 {
                for panic in [false, true] {
                    let events = Rc::new(RefCell::new(Vec::new()));
                    let partial = (0..entered)
                        .map(|id| Held(Rc::clone(&events), 100 + id))
                        .collect::<Vec<_>>();
                    // Whole transfer moves every held marker; no replacement,
                    // duplication or early disposal can be hidden by DATA.
                    let (partial, whole) = if entered == 3 {
                        (Vec::new(), Some(partial))
                    } else {
                        (partial, None)
                    };
                    let step = |id: usize| {
                        events.borrow_mut().push(id);
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                            || -> anyhow::Result<()> {
                                if failure == id {
                                    if panic {
                                        std::panic::panic_any(id);
                                    }
                                    return Err(anyhow::Error::new(
                                        std::io::Error::from_raw_os_error(id as i32 + 1),
                                    ));
                                }
                                Ok(())
                            },
                        ))
                    };
                    let requested = step(0);
                    let posts = std::array::from_fn::<_, 7, _>(|at| step(at + 1));
                    let posts =
                        crate::security_epoch::bootstrap::settle_scheduled_backup_posts(posts);
                    let result = crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
                        requested, posts,
                    ]);
                    if panic {
                        assert_eq!(
                            *result.unwrap_err().downcast::<usize>().unwrap(),
                            failure,
                            "replay {replay}"
                        );
                    } else {
                        assert_eq!(
                            result
                                .unwrap()
                                .unwrap_err()
                                .downcast_ref::<std::io::Error>()
                                .unwrap()
                                .raw_os_error(),
                            Some(failure as i32 + 1),
                            "replay {replay}"
                        );
                    }
                    assert_eq!(*events.borrow(), [0, 1, 2, 3, 4, 5, 6, 7]);
                    drop(whole);
                    drop(partial);
                    assert_eq!(
                        &events.borrow()[8..],
                        &(100..100 + entered).collect::<Vec<_>>()
                    );
                }
            }
        }
    }
}

fn submit_post_contract(name: &str, body: &str) -> bool {
    let expected = match name {
        "post_original" => {
            "fn post_original(&mut self, original: &mut NativeAcquisition) -> Result<()> { let saved = match &mut self.submit { Some(submit) => Some(&mut submit.original), None => self.original.as_mut() }; saved.ok_or_else(|| anyhow::anyhow!(\"backup_submit_original_missing\"))?.check(original) }"
        }
        "post_resources" => {
            "fn post_resources(&mut self) -> Result<()> { let connection = self.submit.as_ref().map(|submit| &submit.connection).or(self.connection.as_ref()); connection.ok_or_else(|| anyhow::anyhow!(\"backup_submit_connection_missing\"))?.check_resources() }"
        }
        "post_hello" => {
            "fn post_hello(&mut self, original: &mut NativeAcquisition) -> Result<SubmitPostData> { let sender = match &mut self.submit { Some(submit) => Some(&mut submit.hello_sender), None => self.hello_sender.as_mut() }; let Some(sender) = sender else { return Ok(SubmitPostData::NotEntered); }; let pair = sender.pidfs_comparison_data(original)?; let expected = match &self.submit { Some(submit) => Some(&submit.prepared_roots), None => self.prepared_roots.as_ref() }; if let Some(expected) = expected { ensure!(pair == [expected.hello_message.clone(), expected.hello_connection.clone()], \"backup_hello_roots_changed\"); } Ok(SubmitPostData::ActorChecked) }"
        }
        "post_sender" => {
            "fn post_sender(&mut self, original: &mut NativeAcquisition) -> Result<SubmitPostData> { let sender = match &mut self.submit { Some(submit) => Some(&mut submit.sender), None => self.sender.as_mut() }; let Some(sender) = sender else { return Ok(SubmitPostData::NotEntered); }; sender.check(original)?; Ok(SubmitPostData::ActorChecked) }"
        }
        "post_whole" => {
            "fn post_whole(&mut self, original: &mut NativeAcquisition) -> Result<SubmitPostData> { let Some(submit) = &mut self.submit else { return Ok(SubmitPostData::NotEntered); }; submit.check(original)?; Ok(SubmitPostData::WholeChecked) }"
        }
        "post_controller_self" => {
            "fn post_controller_self(&mut self, original: &mut NativeAcquisition) -> Result<SubmitPostData> { let (root, expected) = match &self.submit { Some(submit) => (Some(&submit.controller_self), Some(&submit.controller_self_data)), None => (self.controller_self.as_ref(), self.controller_self_data.as_ref()) }; let Some(root) = root else { return Ok(SubmitPostData::NotEntered); }; let actual = pidfs_data(root.as_fd(), original)?; ensure!(expected == Some(&actual), \"backup_controller_self_root_changed\"); Ok(SubmitPostData::ActorChecked) }"
        }
        _ => return false,
    };
    body == fragment(expected)
}

fn submit_exchange_source(source: &str) -> String {
    if ![
        "post_original",
        "post_resources",
        "post_hello",
        "post_sender",
        "post_whole",
        "post_controller_self",
    ]
    .iter()
    .all(|name| submit_post_contract(name, &selected_method(source, "PendingBackupSubmit", name)))
    {
        return String::new();
    }
    [
        ("PendingBackupSubmit", "capture"),
        ("ScheduledBackupConnection", "capture_submit"),
        ("PendingBackupSubmit", "prepare_hello"),
        ("PendingBackupSubmit", "prepare_submit"),
        ("PendingBackupSubmit", "post_submit_all"),
        ("PendingBackupSubmit", "finish_checked"),
        ("PendingBackupSubmit", "post_original"),
        ("PendingBackupSubmit", "post_resources"),
        ("PendingBackupSubmit", "post_hello"),
        ("PendingBackupSubmit", "post_sender"),
        ("PendingBackupSubmit", "post_whole"),
        ("PendingBackupSubmit", "post_controller_self"),
        ("PendingBackupSubmit", "require_checked"),
        ("PendingBackupSubmit", "move_checked"),
        ("PendingBackupSubmit", "refuse"),
        ("PendingBackupSubmit", "drop"),
    ]
    .into_iter()
    .map(|(owner, name)| selected_method(source, owner, name))
    .chain(std::iter::once(format!(
        " __ACTUAL_PARENT__ {}",
        canonical(
            outer_selected_method(
                include_str!("scheduled_backup_action.rs"),
                "PendingScheduledBackupAction < 'controller >",
                "receive"
            )
            .block
            .to_token_stream()
        )
    )))
    .collect::<Vec<_>>()
    .join(" ")
}

fn parent_submit_contract(parent: &str) -> bool {
    let mut tail = parent;
    for required in [
        "self.check()?;",
        "self.controller.borrow_current_request(&mut self.request)?",
        "listener.native.accept(&mut stage, &mut self.original)?",
        "let mut pending = connection.capture_submit();",
        "let requested = std::panic::catch_unwind",
        "pending.prepare_hello(&mut stage, &mut self.original)?;",
        "ScheduledBackupOfferLoan { pending: &mut pending, original: &mut self.original, local: std::marker::PhantomData }",
        "stage.storage()?.sign_backup_controller_offer(&mut offer)?;",
        "pending.prepare_submit(&mut stage, &mut self.original)",
        "let posts = std::panic::catch_unwind",
        "pending.post_submit_all(&mut stage, &mut self.original)",
        "pending.refuse(); stage.refuse_serving(); self.original.refuse();",
        "settle_scheduled_backup_posts([requested, posts])",
        "pending.finish_checked()",
        "submitted.observe_issuer(&mut stage, &mut self.original)?",
        "observed.try_admit_request(&mut stage, &mut self.original)",
        "let checked = std::panic::catch_unwind",
        "self.check_native()",
        "self.refuse();",
        "settle(requested, checked)?",
    ] {
        let required = fragment(required);
        let Some(at) = tail.find(&required) else {
            return false;
        };
        tail = &tail[at + required.len()..];
    }
    [
        "connection.capture_submit()",
        "pending.prepare_hello",
        "pending.prepare_submit",
        "sign_backup_controller_offer",
        "pending.post_submit_all",
        "pending.finish_checked",
    ]
    .iter()
    .all(|call| parent.matches(&fragment(call)).count() == 1)
        && !parent.contains(&fragment("NativeAcquisition::begin"))
}

fn submit_contract(
    accept: &str,
    receive: &str,
    check: &str,
    sender_receive: &str,
    sender_check: &str,
) -> bool {
    let Some((receive, parent)) = receive.split_once("__ACTUAL_PARENT__") else {
        return false;
    };
    let mut next = 0;
    for required in [
        "let original = connection.original.take();",
        "Self { connection: Some(connection), original, hello_packet: None, hello_receive: None, hello_sender: None, submit_packet: None, submit_receive: None, sender: None, offer: None, selected: None, controller_self: None, controller_self_data: None, prepared_roots: None, offer_signing_attempted: false, submit_attempted: false, posts_attempted: false, posts_checked: false, offer_proof: None, offer_proof_wire: None, intent: None, submit: None, attempted: false, checked: false, transferred: false, refused: false }",
        "self.attempted || self.refused || self.checked || self.transferred",
        "self.attempted = true;",
        "self.original.as_mut().ok_or_else(|| anyhow::anyhow!(\"backup_submit_original_missing\"))?.check(original)?;",
        "let selected = stage.storage()?.scheduled_backup_root_selection()?;",
        "stage.check_serving_acquisition(original)?;",
        "self.post_resources()?;",
        "self.controller_self = Some(File::from(rustix::process::pidfd_open(rustix::process::getpid(), rustix::process::PidfdFlags::empty())?));",
        "self.controller_self_data = Some(pidfs_data(self.controller_self.as_ref().expect(\"installed actual Controller self root\").as_fd(), original)?);",
        "wait(&self.connection.as_ref().expect(\"captured actual connection\").socket, PollFlags::IN, original)?;",
        "original.remaining()?;",
        "self.hello_packet = Some(net::recv_pidfd_packet(&self.connection.as_ref().expect(\"captured actual connection\").socket, &mut [IoSliceMut::new(&mut hello_bytes)])?);",
        "self.hello_sender = Some(ScheduledJobSender::receive(self.hello_packet.take().expect(\"installed actual Hello packet\"), &selected.executable, original, self.hello_receive.as_mut().expect(\"installed actual Hello receive\"))?);",
        "requester::decode_hello_data(&hello_bytes[..hello_count])?",
        "stage.storage()?.backup_observer_identity_data(original)?",
        "self.hello_sender.as_mut().expect(\"installed actual Hello sender\").commitment_data(original)?",
        "protocol::nonce(\"scheduled-backup-submit-offer\")?",
        "self.post_original(original)?;",
        "original.historical_interval_observation().0",
        "SubmitOfferData::new_data",
        "net::sockopt::socket_cookie(&self.connection.as_ref().expect(\"captured actual connection\").socket)?",
        "self.selected = Some(selected);",
        "!std::mem::replace(&mut self.submit_attempted, true)",
        "self.selected.take().expect(\"retained same Hello policy\")",
        "self.post_original(original)?;",
        "self.post_resources()?;",
        "self.post_hello(original)?;",
        "stage.check_serving_acquisition(original)?;",
        "let offer_bytes = self.offer_proof_wire.as_ref().expect(\"retained fixed Controller offer proof\");",
        "net::send(&self.connection.as_ref().expect(\"captured actual connection\").socket, offer_bytes, SendFlags::DONTWAIT | SendFlags::NOSIGNAL)",
        "ensure!(count == offer_bytes.len(), \"backup_offer_partial_send\")",
        "let send_hello_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { self.post_hello(original).map(|_| ()) }));",
        "let send_stage_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { stage.check_serving_acquisition(original) }));",
        "settle_scheduled_backup_posts([send_hello_post, send_stage_post])",
        "self.refuse(); stage.refuse_serving(); original.refuse();",
        "settle_scheduled_backup_posts([sent, posts])",
        "wait(&self.connection.as_ref().expect(\"captured actual connection\").socket, PollFlags::IN, original)?;",
        "original.remaining()?;",
        "self.submit_packet = Some(net::recv_pidfd_packet(&self.connection.as_ref().expect(\"captured actual connection\").socket, &mut [IoSliceMut::new(&mut bytes)])?);",
        "ScheduledJobSender::receive(self.submit_packet.take().expect(\"installed actual Submit packet\"), &selected.executable, original, self.submit_receive.as_mut().expect(\"installed actual Submit receive\"))?",
        "self.hello_sender.as_mut().expect(\"installed actual Hello sender\").check_same_submit_actor(self.sender.as_mut().expect(\"installed actual Submit sender\"), original)?;",
        "self.intent = Some(requester::decode_submit_data(&bytes[..count])?);",
        "requester::require_submit_offer_data(self.intent.as_ref().expect(\"installed actual intent\"), self.offer.as_ref().expect(\"installed actual offer\"))?;",
        "self.submit = Some(CapturedScheduledBackupSubmit { connection, sender, hello_sender, offer, offer_proof, offer_proof_wire, intent, original: original_guard, controller_self, controller_self_data, prepared_roots, refused: false });",
        "self.submit.as_mut().expect(\"installed actual whole Submit\").check(original)?;",
        "self.checked = true;",
        "std::mem::replace(&mut self.posts_attempted, true)",
        "let eligible = self.require_checked().is_ok();",
        "let original_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { self.post_original(original) }));",
        "let resource_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.post_resources()));",
        "let hello_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { self.post_hello(original).map(|_| ()) }));",
        "let sender_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { self.post_sender(original).map(|_| ()) }));",
        "let whole_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { self.post_whole(original).map(|_| ()) }));",
        "let stage_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { stage.check_serving_acquisition(original) }));",
        "let controller_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { self.post_controller_self(original).map(|_| ()) }));",
        "settle_scheduled_backup_posts([original_post, resource_post, hello_post, sender_post, whole_post, stage_post, controller_post, hello_receive_post, submit_receive_post])",
        "if !eligible || !matches!(&posts, Ok(Ok(()))) { self.refuse(); stage.refuse_serving(); original.refuse(); }",
        "match posts { Err(panic) => std::panic::resume_unwind(panic), Ok(result) => result?, }",
        "ensure!(eligible, \"backup_submit_not_prepared\");",
        "self.posts_checked = true;",
        "self.posts_attempted && self.posts_checked",
        "self.require_checked()",
        "ready?; Ok(self.move_checked())",
    ] {
        let required = fragment(required);
        let Some(position) = receive[next..].find(&required) else {
            eprintln!("submit required before position {next}");
            return false;
        };
        next += position + required.len();
    }
    [
        "self.original.check(original)?;",
        "let root = pidfs_data(self.controller_self.as_fd(), original)?;",
        "ensure!(root == self.controller_self_data && root == self.prepared_roots.controller_self && self.offer_proof.data.roots == self.prepared_roots, \"backup_controller_self_root_changed\");",
        "self.connection.check_resources()?; self.sender.check(original)?;",
        "self.hello_sender.check_same_submit_actor(&mut self.sender, original)?;",
        "self.offer.require_connection_data(net::sockopt::socket_cookie(&self.connection.socket)?)?;",
        "requester::require_submit_offer_data(&self.intent, &self.offer)?;",
        "self.original.check_intent(original, &self.intent)?;",
        "self.refused = true; self.original.refuse(); self.sender.refuse(); self.hello_sender.refuse(); self.connection.refused.set(true); original.refuse();",
    ].iter().all(|needle| check.contains(&fragment(needle)))
        && submit_accept_contract(accept)
        && accept.matches(&fragment("BackupSubmitOriginal::capture(original)")).count() == 1
        && !receive.contains(&fragment("BackupSubmitOriginal::capture(original)"))
        && receive.matches(&fragment("net::recv_pidfd_packet")).count() == 2
        && receive.matches(&fragment("requester::decode_hello_data")).count() == 1
        && receive.matches(&fragment("requester::decode_submit_data")).count() == 1
        && [
            "self.prepare_actor(expected_code, original)",
            "if let Some(packet) = self.packet.take()",
            "MessageProcess::receive(packet, expected_code, original, &costs)?",
            "self.proc = Some(require_proc_view(original)?);",
            "pid.get() == self.process.as_ref().expect(\"installed actual sender\").data.process && credentials.uid() == 10001 && credentials.gid() == 10001",
            "require_pidfd(self.proc.as_ref().expect(\"installed actual proc\"), &self.process.as_ref().expect(\"installed actual sender\").pidfd, pid, original)?;",
            "require_pidfd(self.proc.as_ref().expect(\"installed actual proc\"), self.connector_input.as_ref().expect(\"installed actual connector input\"), pid, original)?;",
            "self.connector.as_mut().expect(\"installed actual connector\").pidfd = self.connector_input.take().expect(\"checked actual connector input\");",
            "MessageProcess::check_same_actor(&mut [self.process.as_mut().expect(\"installed actual sender\"), self.connector.as_mut().expect(\"installed actual connector\")], original, &costs)?;",
            "self.sender.as_mut().expect(\"installed whole actual sender\").check(original)?;",
        ].iter().all(|needle| sender_receive.contains(&fragment(needle)))
        && [
            "require_process_views(&self.proc, &self.process, &self.connector, original)?;",
            "require_pidfd(&self.proc, &self.process.pidfd, pid, original)?;",
            "require_pidfd(&self.proc, &self.connector.pidfd, pid, original)?;",
            "rustix::net::sockopt::socket_cookie(&self.socket)? == self.cookie",
            "MessageProcess::check_same_actor(&mut [&mut self.process, &mut self.connector], original, &HashCosts::disabled())?;",
            "self.refused = true; original.refuse();",
        ].iter().all(|needle| sender_check.contains(&fragment(needle)))
        && !receive.contains(&fragment("NativeAcquisition::begin"))
        && !receive.contains("recv_pidfd_rights_packet")
        && !receive.contains("receive_issuer")
        && [
            "let original = connection.original.take();",
            "self.attempted = true;",
            "saved.ok_or_else(|| anyhow::anyhow!(\"backup_submit_original_missing\"))?.check(original)",
            "connection.ok_or_else(|| anyhow::anyhow!(\"backup_submit_connection_missing\"))?.check_resources()",
            "Some(submit) => Some(&mut submit.hello_sender)",
            "None => self.hello_sender.as_mut()",
            "Some(submit) => Some(&mut submit.sender)",
            "None => self.sender.as_mut()",
            "sender.check(original)?;",
            "Ok(SubmitPostData::ActorChecked)",
            "return Ok(SubmitPostData::NotEntered)",
            "self.attempted && self.submit_attempted && self.selected.is_none() && self.checked && !self.refused && !self.transferred && self.submit.is_some()",
            "self.connection.is_none() && self.original.is_none() && self.controller_self.is_none() && self.controller_self_data.is_none() && self.prepared_roots.is_none() && self.hello_sender.is_none() && self.sender.is_none() && self.offer.is_none() && self.offer_proof.is_none() && self.offer_proof_wire.is_none() && self.offer_signing_attempted && self.intent.is_none() && self.hello_packet.is_none() && self.submit_packet.is_none()",
            "self.transferred = true; self.submit.take().expect(\"prevalidated actual whole Submit\")",
            "if !self.transferred { self.refuse(); }",
        ].iter().all(|required| receive.contains(&fragment(required)))
        && parent_submit_contract(parent)
}

#[test]
fn actual_submit_consumes_connection_and_keeps_same_original_and_kernel_sender() {
    let socket = include_str!("channel/scheduled_backup.rs");
    let sender = include_str!("process/backup_anchor.rs");
    let accept = selected_method(socket, "ScheduledBackupSocketResource", "accept");
    let receive = submit_exchange_source(socket);
    let check = selected_method(socket, "CapturedScheduledBackupSubmit", "check");
    let sender_receive = format!(
        "{} {} {} {}",
        selected_method(sender, "ScheduledJobSender", "receive"),
        selected_method(sender, "PendingJobSender", "prepare"),
        selected_method(sender, "PendingJobSender", "prepare_actor"),
        selected_method(sender, "PendingJobSender", "post_retained")
    );
    let sender_check = selected_method(sender, "ScheduledJobSender", "check");
    assert!(submit_contract(
        &accept,
        &receive,
        &check,
        &sender_receive,
        &sender_check
    ));
    for (before, after) in [
        (
            "let captured = BackupSubmitOriginal::capture(original)?;",
            "let captured = untrusted_original();",
        ),
        ("original: Some(captured)", "original: None"),
    ] {
        let before = fragment(before);
        assert_eq!(accept.matches(&before).count(), 1);
        assert!(!submit_contract(
            &accept.replacen(&before, &fragment(after), 1),
            &receive,
            &check,
            &sender_receive,
            &sender_check
        ));
    }
    let changed = receive.replacen(
        &fragment("self.post_resources()?;"),
        &fragment("self.check_resources()?; channel.receive_issuer(original)?;"),
        1,
    );
    assert_ne!(changed, receive);
    assert!(!submit_contract(
        &accept,
        &changed,
        &check,
        &sender_receive,
        &sender_check
    ));
    for (from, to) in [
        (
            "stage.storage()?.sign_backup_controller_offer(&mut offer)?;",
            "",
        ),
        (
            "self.offer_proof_wire.as_ref().expect(\"retained fixed Controller offer proof\")",
            "unrelated_wire",
        ),
        (
            "let original = connection.original.take();",
            "let original = Some(untrusted_original());",
        ),
        (
            "ScheduledJobSender::receive(self.submit_packet.take().expect(\"installed actual Submit packet\"), &selected.executable, original, self.submit_receive.as_mut().expect(\"installed actual Submit receive\"))?",
            "untrusted_sender_data()?",
        ),
        ("original: original_guard", "original: untrusted_original()"),
        (
            "let send_hello_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { self.post_hello(original).map(|_| ()) }));",
            "let send_hello_post = Ok(Ok(()));",
        ),
        (
            "let stage_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { stage.check_serving_acquisition(original) }));",
            "let stage_post = Ok(Ok(()));",
        ),
    ] {
        let from = fragment(from);
        let to = fragment(to);
        assert_eq!(receive.matches(&from).count(), 1, "mutation target");
        assert!(!submit_contract(
            &accept,
            &receive.replacen(&from, &to, 1),
            &check,
            &sender_receive,
            &sender_check
        ));
    }
    for (from, to) in [
        ("self.original.check(original)?;", ""),
        ("self.sender.check(original)?;", ""),
        ("self.sender.refuse();", ""),
        (
            "self.hello_sender.check_same_submit_actor(&mut self.sender, original)?;",
            "",
        ),
        (
            "requester::require_submit_offer_data(&self.intent, &self.offer)?;",
            "",
        ),
        ("self.original.check_intent(original, &self.intent)?;", ""),
    ] {
        let from = fragment(from);
        let to = fragment(to);
        assert_eq!(check.matches(&from).count(), 1, "mutation target");
        assert!(!submit_contract(
            &accept,
            &receive,
            &check.replacen(&from, &to, 1),
            &sender_receive,
            &sender_check
        ));
    }
    for (from, to) in [
        ("self.prepare_actor(expected_code, original)", "Ok(())"),
        (
            "if let Some(packet) = self.packet.take()",
            "if let Some(packet) = unrelated()",
        ),
        (
            "MessageProcess::receive(packet, expected_code, original, &costs)?",
            "process_from_numeric_pid()?",
        ),
        (
            "require_pidfd(self.proc.as_ref().expect(\"installed actual proc\"), self.connector_input.as_ref().expect(\"installed actual connector input\"), pid, original)?;",
            "",
        ),
        (
            "pid.get() == self.process.as_ref().expect(\"installed actual sender\").data.process",
            "true",
        ),
    ] {
        let from = fragment(from);
        let to = fragment(to);
        assert_eq!(sender_receive.matches(&from).count(), 1, "mutation target");
        assert!(!submit_contract(
            &accept,
            &receive,
            &check,
            &sender_receive.replacen(&from, &to, 1),
            &sender_check
        ));
    }
    let from = fragment("require_pidfd(&self.proc, &self.process.pidfd, pid, original)?;");
    assert_eq!(sender_check.matches(&from).count(), 1);
    assert!(!submit_contract(
        &accept,
        &receive,
        &check,
        &sender_receive,
        &sender_check.replacen(&from, "", 1)
    ));
    for (from, to) in [
        (
            "let original_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { self.post_original(original) }));",
            "let original_post = Ok(Ok(()));",
        ),
        (
            "let resource_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.post_resources()));",
            "let resource_post = Ok(Ok(()));",
        ),
        (
            "let hello_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { self.post_hello(original).map(|_| ()) }));",
            "let hello_post = Ok(Ok(()));",
        ),
        (
            "let sender_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { self.post_sender(original).map(|_| ()) }));",
            "let sender_post = Ok(Ok(()));",
        ),
        (
            "let whole_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { self.post_whole(original).map(|_| ()) }));",
            "let whole_post = Ok(Ok(()));",
        ),
        (
            "let stage_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { stage.check_serving_acquisition(original) }));",
            "let stage_post = Ok(Ok(()));",
        ),
        (
            "let controller_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { self.post_controller_self(original).map(|_| ()) }));",
            "let controller_post = Ok(Ok(()));",
        ),
        (
            "ensure!(self.posts_attempted && self.posts_checked, \"backup_submit_posts_missing\");",
            "();",
        ),
        ("self.attempted = true;", "unrelated();"),
        ("if !self.transferred { self.refuse(); }", "{}"),
    ] {
        let from = fragment(from);
        let to = fragment(to);
        assert_eq!(
            receive.matches(&from).count(),
            1,
            "actual unique exchange mutation: {from}"
        );
        assert!(!submit_contract(
            &accept,
            &receive.replacen(&from, &to, 1),
            &check,
            &sender_receive,
            &sender_check
        ));
    }
}

fn two_message_sender_contract(commitment: &str, joined: &str) -> bool {
    let ordered_tokens = |text: &str, expected: &[&str]| {
        let mut tail = text;
        for needle in expected {
            let needle = fragment(needle);
            let Some((_, rest)) = tail.split_once(&needle) else {
                return false;
            };
            tail = rest;
        }
        true
    };
    ordered_tokens(
        commitment,
        &[
            "self.check(original)?;",
            "Digest::of(&(\"day2-scheduled-backup-process-v1\", &self.process.data))",
            "let checked = self.check(original)",
            "self.refuse()",
            "original.refuse()",
            "let commitment = requested?",
            "checked?",
            "Ok(commitment)",
        ],
    ) && ordered_tokens(
        joined,
        &[
            "self.check(original)?",
            "other.check(original)?",
            "Rc::ptr_eq(&self.socket, &other.socket)",
            "self.cookie == other.cookie",
            "MessageProcess::check_same_actor(&mut [&mut self.process, &mut self.connector, &mut other.process, &mut other.connector], original, &HashCosts::disabled())",
            "let first = std::panic::catch_unwind",
            "let second = std::panic::catch_unwind",
            "self.refuse()",
            "other.refuse()",
            "original.refuse()",
            "match requested",
            "match first",
            "match second",
        ],
    ) && joined.matches(&fragment("self.check(original)")).count() == 2
        && joined.matches(&fragment("other.check(original)")).count() == 2
        && !joined.contains(&fragment("NativeAcquisition::begin"))
}

#[test]
fn actual_hello_submit_join_keeps_both_kernel_actors_and_independent_posts() {
    let source = include_str!("process/backup_anchor.rs");
    let commitment = selected_method(source, "ScheduledJobSender", "commitment_data");
    let join = selected_method(source, "ScheduledJobSender", "check_same_submit_actor");
    assert!(two_message_sender_contract(&commitment, &join));
    for (before, after) in [
        ("Rc::ptr_eq(&self.socket, &other.socket)", "true"),
        ("self.cookie == other.cookie", "true"),
        (
            "MessageProcess::check_same_actor(&mut [&mut self.process, &mut self.connector, &mut other.process, &mut other.connector], original, &HashCosts::disabled())",
            "Ok(())",
        ),
        (
            "let first = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check(original)));",
            "let first = Ok(Ok(()));",
        ),
        (
            "let second = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| other.check(original)));",
            "let second = Ok(Ok(()));",
        ),
        ("other.refuse();", ""),
    ] {
        let before = fragment(before);
        assert_eq!(
            join.matches(&before).count(),
            1,
            "actual join mutation target"
        );
        assert!(!two_message_sender_contract(
            &commitment,
            &join.replacen(&before, &fragment(after), 1)
        ));
    }
    let before =
        fragment("Digest::of(&(\"day2-scheduled-backup-process-v1\", &self.process.data))");
    assert_eq!(commitment.matches(&before).count(), 1);
    assert!(!two_message_sender_contract(
        &commitment.replacen(&before, &fragment("Digest::new(b\"untrusted\")"), 1),
        &join
    ));
}

fn canonical(stream: proc_macro2::TokenStream) -> proc_macro2::TokenStream {
    stream
        .into_iter()
        .filter_map(|token| match token {
            proc_macro2::TokenTree::Punct(p) if p.as_char() == ',' => None,
            proc_macro2::TokenTree::Punct(p) if p.as_char() == '?' => {
                Some(proc_macro2::TokenTree::Punct(proc_macro2::Punct::new(
                    '?',
                    proc_macro2::Spacing::Alone,
                )))
            }
            proc_macro2::TokenTree::Group(g) => Some(proc_macro2::TokenTree::Group(
                proc_macro2::Group::new(g.delimiter(), canonical(g.stream())),
            )),
            proc_macro2::TokenTree::Punct(p) => Some(proc_macro2::TokenTree::Punct(
                proc_macro2::Punct::new(p.as_char(), proc_macro2::Spacing::Alone),
            )),
            other => Some(other),
        })
        .collect()
}

fn observer_source() -> String {
    let file = syn::parse_file(include_str!("service.rs")).unwrap();
    let mut functions = file.items.iter().filter_map(|item| match item {
        syn::Item::Fn(function) if function.sig.ident == "backup_observe" => Some(function),
        _ => None,
    });
    let function = functions.next().unwrap();
    assert!(functions.next().is_none());
    canonical(function.to_token_stream()).to_string()
}

fn fragment(source: &str) -> String {
    canonical(source.parse::<proc_macro2::TokenStream>().unwrap()).to_string()
}

fn controller_offer_producer_contract(
    signer: &str,
    prepare: &str,
    retain: &str,
    sender_post: &str,
) -> bool {
    let ordered = |text: &str, required: &[&str]| {
        let mut tail = text;
        for value in required {
            let value = fragment(value);
            let Some(at) = tail.find(&value) else {
                return false;
            };
            tail = &tail[at + value.len()..];
        }
        true
    };
    ordered(
        signer,
        &[
            "offer_loan.check_storage(self)?;",
            "self.stage.require_current_role()?;",
            "let scope = self.scheduled_backup_root_selection()?.scope;",
            "self.stage.check_for(&scope, NativeRole::EpochController)?;",
            "offer_loan.prepare_data(self.stage)?",
            "offer_loan.identity_data(self)?",
            "offer: offer.offer",
            "roots: offer.roots",
            "certificate: self.stage.owner.certificate.clone()",
            "controller_admission: self.stage.owner.admission.clone()",
            "data.certificate == identity.certificate",
            "data.controller_admission.data.public_key == identity.public_key",
            "data.controller_admission.data.process == identity.controller",
            "self.stage.owner.key.sign(CONTROLLER_OFFER_PURPOSE, &data)?",
            "offer_loan.retain_data(SignedControllerOfferData { data, signature }, &self.stage.owner.policy)",
            "let actor_post = std::panic::catch_unwind",
            "offer_loan.post_actor()",
            "let native_post = std::panic::catch_unwind",
            "offer_loan.check_storage(self)",
            "[actor_post, native_post]",
            "offer_loan.refuse(); self.stage.refuse_serving();",
            "[requested, posts]",
        ],
    ) && signer
        .matches(&fragment("self.stage.owner.key.sign"))
        .count()
        == 1
        && ordered(
            prepare,
            &[
                "!std::mem::replace(&mut self.offer_signing_attempted, true)",
                "self.offer_proof.is_none() && self.offer_proof_wire.is_none()",
                "self.post_original(original)?;",
                "self.post_resources()?;",
                "self.post_hello(original)?;",
                "stage.check_serving_acquisition(original)?;",
                "let controller_self = pidfs_data(self.controller_self.as_ref().ok_or_else(|| anyhow::anyhow!(\"backup_controller_self_root_missing\"))?.as_fd(), original)?;",
                "self.controller_self_data.as_ref() == Some(&controller_self)",
                "self.hello_sender.as_mut().ok_or_else(|| anyhow::anyhow!(\"backup_hello_sender_missing\"))?.pidfs_comparison_data(original)?",
                "let roots = ControllerRootData { controller_self, hello_message, hello_connection };",
                "roots.validate_data()?;",
                "self.prepared_roots = Some(roots);",
                "self.offer.as_ref().ok_or_else(|| anyhow::anyhow!(\"backup_offer_missing\"))?.clone()",
                "self.prepared_roots.as_ref().expect(\"retained actual root comparisons\").clone()",
            ],
        )
        && ordered(
            retain,
            &[
                "self.offer_proof = Some(signed);",
                "self.offer.as_ref() == Some(&proof.data.offer) && self.prepared_roots.as_ref() == Some(&proof.data.roots)",
                "proof.verify_key_lineage_data(policy, &self.offer.as_ref().expect(\"same actual offer\").requester_nonce)?;",
                "self.offer_proof_wire = Some(proof.encode_data()?);",
            ],
        )
        && ordered(
            sender_post,
            &[
                "let hello = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { self.post_hello(original).map(|_| ()) }));",
                "let controller = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { self.post_controller_self(original).map(|_| ()) }));",
                "settle_scheduled_backup_posts([hello, controller])",
                "self.refuse(); original.refuse();",
                "match posts { Err(panic) => std::panic::resume_unwind(panic), Ok(result) => result }",
            ],
        )
        && ![signer, prepare, retain, sender_post]
            .iter()
            .any(|body| body.contains(&fragment("NativeAcquisition::begin")))
}

#[test]
fn actual_offer_root_cache_cannot_be_substituted_at_prepare_sign_retain_or_actor_post() {
    let socket = include_str!("channel/scheduled_backup.rs");
    let storage = include_str!("owner/storage.rs");
    let signer = selected_method(
        storage,
        "EnrolledStorageStage < '_ , '_ >",
        "sign_backup_controller_offer",
    );
    let prepare = selected_method(
        socket,
        "PendingBackupSubmit",
        "prepare_controller_offer_data",
    );
    let retain = selected_method(
        socket,
        "PendingBackupSubmit",
        "retain_controller_offer_data",
    );
    let post = selected_method(
        socket,
        "PendingBackupSubmit",
        "post_controller_offer_sender",
    );
    assert!(controller_offer_producer_contract(
        &signer, &prepare, &retain, &post
    ));
    for (part, from, to) in [
        (0, "roots: offer.roots", "roots: unrelated_roots()"),
        (
            1,
            "controller_self_data.as_ref() == Some(&controller_self)",
            "controller_self_data.as_ref() != Some(&controller_self)",
        ),
        (
            1,
            "ControllerRootData { controller_self, hello_message, hello_connection }",
            "ControllerRootData { controller_self: hello_message.clone(), hello_message, hello_connection }",
        ),
        (
            1,
            "self.prepared_roots = Some(roots);",
            "self.prepared_roots = Some(unrelated_roots());",
        ),
        (
            2,
            "self.prepared_roots.as_ref() == Some(&proof.data.roots)",
            "true",
        ),
        (
            3,
            "self.post_controller_self(original).map(|_| ())",
            "Ok(())",
        ),
        (3, "[hello, controller]", "[hello]"),
    ] {
        let mut parts = [
            signer.clone(),
            prepare.clone(),
            retain.clone(),
            post.clone(),
        ];
        let from = fragment(from);
        assert_eq!(
            parts[part].matches(&from).count(),
            1,
            "unique actual root join target"
        );
        parts[part] = parts[part].replacen(&from, &fragment(to), 1);
        assert!(!controller_offer_producer_contract(
            &parts[0], &parts[1], &parts[2], &parts[3]
        ));
    }
}

#[test]
fn actual_controller_offer_producer_uses_same_native_stage_sender_original_and_fixed_key() {
    let socket = include_str!("channel/scheduled_backup.rs");
    let signer = selected_method(
        include_str!("owner/storage.rs"),
        "EnrolledStorageStage < '_ , '_ >",
        "sign_backup_controller_offer",
    );
    let prepare = selected_method(
        socket,
        "PendingBackupSubmit",
        "prepare_controller_offer_data",
    );
    let retain = selected_method(
        socket,
        "PendingBackupSubmit",
        "retain_controller_offer_data",
    );
    let sender_post = selected_method(
        socket,
        "PendingBackupSubmit",
        "post_controller_offer_sender",
    );
    assert!(controller_offer_producer_contract(
        &signer,
        &prepare,
        &retain,
        &sender_post
    ));
    for (part, before, after) in [
        (0, "self.stage.require_current_role()?;", ""),
        (
            0,
            "self.stage.check_for(&scope, NativeRole::EpochController)?;",
            "",
        ),
        (
            0,
            "offer_loan.prepare_data(self.stage)?",
            "unrelated_data()?",
        ),
        (
            0,
            "self.stage.owner.certificate.clone()",
            "reply_certificate.clone()",
        ),
        (
            0,
            "self.stage.owner.admission.clone()",
            "reply_admission.clone()",
        ),
        (
            0,
            "self.stage.owner.key.sign(CONTROLLER_OFFER_PURPOSE, &data)?",
            "unrelated_key.sign(CONTROLLER_OFFER_PURPOSE, &data)?",
        ),
        (0, "offer_loan.post_actor()", "Ok(())"),
        (0, "[requested, posts]", "[posts, requested]"),
        (0, "offer_loan.refuse(); self.stage.refuse_serving();", ""),
        (
            1,
            "!std::mem::replace(&mut self.offer_signing_attempted, true)",
            "true",
        ),
        (1, "self.post_original(original)?;", ""),
        (1, "self.post_hello(original)?;", ""),
        (2, "self.offer_proof = Some(signed);", "let proof = signed;"),
        (
            2,
            "&self.offer.as_ref().expect(\"same actual offer\").requester_nonce",
            "&proof.data.offer.requester_nonce",
        ),
        (2, "self.offer_proof_wire = Some(proof.encode_data()?);", ""),
        (3, "self.post_hello(original).map(|_| ())", "Ok(())"),
    ] {
        let mut fields = [
            signer.clone(),
            prepare.clone(),
            retain.clone(),
            sender_post.clone(),
        ];
        let before = fragment(before);
        assert_eq!(fields[part].matches(&before).count(), 1);
        fields[part] = fields[part].replacen(&before, &fragment(after), 1);
        assert!(!controller_offer_producer_contract(
            &fields[0], &fields[1], &fields[2], &fields[3]
        ));
    }
}

#[test]
fn actual_offer_send_has_one_frozen_proof_binding_and_no_unsigned_or_shadow_payload() {
    use syn::visit::Visit;
    fn guarded(method: &syn::ImplItemFn, parent: &syn::ImplItemFn) -> bool {
        #[derive(Default)]
        struct Actual {
            bindings: Vec<syn::Local>,
            sends: Vec<syn::ExprCall>,
        }
        impl<'ast> Visit<'ast> for Actual {
            fn visit_local(&mut self, local: &'ast syn::Local) {
                if matches!(&local.pat, syn::Pat::Ident(p) if p.ident == "offer_bytes") {
                    self.bindings.push(local.clone());
                }
                syn::visit::visit_local(self, local);
            }
            fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
                if call.func.to_token_stream().to_string() == "net :: send" {
                    self.sends.push(call.clone());
                }
                syn::visit::visit_expr_call(self, call);
            }
        }
        let mut actual = Actual::default();
        actual.visit_block(&method.block);
        actual.bindings.len() == 1
            && actual.sends.len() == 1
            && canonical(actual.bindings[0].to_token_stream()).to_string()
                == fragment(
                    "let offer_bytes = self.offer_proof_wire.as_ref().expect(\"retained fixed Controller offer proof\");",
                )
            && actual.sends[0].args.get(1).is_some_and(|arg| {
                canonical(arg.to_token_stream()).to_string() == fragment("offer_bytes")
            })
            && parent_submit_contract(&canonical(parent.block.to_token_stream()).to_string())
    }
    let file = syn::parse_file(include_str!("channel/scheduled_backup.rs")).unwrap();
    let methods = file
        .items
        .iter()
        .filter_map(|item| match item {
            syn::Item::Impl(item)
                if item.self_ty.to_token_stream().to_string() == "PendingBackupSubmit" =>
            {
                Some(item)
            }
            _ => None,
        })
        .flat_map(|item| &item.items)
        .filter_map(|item| match item {
            syn::ImplItem::Fn(method) if method.sig.ident == "prepare_submit" => Some(method),
            _ => None,
        })
        .collect::<Vec<_>>();
    let [method] = methods.as_slice() else {
        panic!("unique actual preparation");
    };
    let parent = outer_selected_method(
        include_str!("scheduled_backup_action.rs"),
        "PendingScheduledBackupAction < 'controller >",
        "receive",
    );
    assert!(guarded(method, &parent));
    let raw = method.to_token_stream().to_string();
    let binding = quote::quote!(let offer_bytes = self.offer_proof_wire.as_ref().expect("retained fixed Controller offer proof");).to_string();
    assert_eq!(raw.matches(&binding).count(), 1);
    for replacement in [
        quote::quote!(let offer_bytes = unrelated_wire;).to_string(),
        format!(
            "{binding} {}",
            quote::quote!(let offer_bytes = unsigned_offer;)
        ),
    ] {
        let mutant: syn::ImplItemFn =
            syn::parse_str(&raw.replacen(&binding, &replacement, 1)).unwrap();
        assert!(!guarded(&mutant, &parent));
    }
    let signing =
        quote::quote!(stage.storage()?.sign_backup_controller_offer(&mut offer)?;).to_string();
    let parent_raw = parent.to_token_stream().to_string();
    assert_eq!(parent_raw.matches(&signing).count(), 1);
    assert!(!guarded(
        method,
        &syn::parse_str(&parent_raw.replacen(&signing, "", 1)).unwrap()
    ));
}

fn offer_loan_contract(common: &str, socket: &str, storage: &str) -> bool {
    use syn::visit::Visit;
    let Ok(file) = syn::parse_file(common) else {
        return false;
    };
    let declarations = file
        .items
        .iter()
        .filter_map(|item| match item {
            syn::Item::Struct(item) if item.ident == "ScheduledBackupOfferLoan" => Some(item),
            _ => None,
        })
        .collect::<Vec<_>>();
    let [declaration] = declarations.as_slice() else {
        return false;
    };
    let expected: syn::ItemStruct = syn::parse_quote! {
        pub(in crate::security_epoch::native_enrollment) struct ScheduledBackupOfferLoan<'offer> {
            #[cfg(target_os = "linux")]
            pending: &'offer mut super::channel::PendingBackupSubmit,
            #[cfg(not(target_os = "linux"))]
            unavailable: std::convert::Infallible,
            original: &'offer mut crate::security_epoch::native_clock::NativeAcquisition,
            local: std::marker::PhantomData<&'offer mut std::rc::Rc<()>>,
        }
    };
    if canonical(declaration.vis.to_token_stream()).to_string()
        != canonical(expected.vis.to_token_stream()).to_string()
        || declaration.attrs.iter().any(|a| !a.path().is_ident("doc"))
        || canonical(declaration.fields.to_token_stream()).to_string()
            != canonical(expected.fields.to_token_stream()).to_string()
    {
        return false;
    }
    let methods = file
        .items
        .iter()
        .filter_map(|item| match item {
            syn::Item::Impl(item)
                if item.self_ty.to_token_stream().to_string()
                    == "ScheduledBackupOfferLoan < '_ >" =>
            {
                Some(item)
            }
            _ => None,
        })
        .flat_map(|item| &item.items)
        .filter_map(|item| match item {
            syn::ImplItem::Fn(method) => Some(method),
            _ => None,
        })
        .collect::<Vec<_>>();
    if methods
        .iter()
        .map(|m| m.sig.ident.to_string())
        .collect::<Vec<_>>()
        != [
            "check_storage",
            "identity_data",
            "prepare_data",
            "retain_data",
            "post_actor",
            "refuse",
        ]
        || methods.iter().any(|m| {
            canonical(m.vis.to_token_stream()).to_string()
                != canonical(expected.vis.to_token_stream()).to_string()
                || m.attrs.iter().any(|a| !a.path().is_ident("doc"))
        })
    {
        return false;
    }
    for (name, call) in [
        (
            "check_storage",
            "storage.check_storage_acquisition(self.original)",
        ),
        (
            "identity_data",
            "storage.backup_observer_identity_data(self.original)",
        ),
        (
            "prepare_data",
            "self.pending.prepare_controller_offer_data(stage, self.original)",
        ),
        (
            "retain_data",
            "self.pending.retain_controller_offer_data(signed, policy)",
        ),
        (
            "post_actor",
            "self.pending.post_controller_offer_sender(self.original)",
        ),
        ("refuse", "self.original.refuse();"),
        ("refuse", "self.pending.refuse();"),
    ] {
        let body = selected_method(common, "ScheduledBackupOfferLoan < '_ >", name);
        if !body.contains(&fragment(call)) {
            return false;
        }
    }
    #[derive(Default)]
    struct Literals(Vec<syn::ExprStruct>);
    impl<'ast> Visit<'ast> for Literals {
        fn visit_expr_struct(&mut self, value: &'ast syn::ExprStruct) {
            if value
                .path
                .segments
                .last()
                .is_some_and(|s| s.ident == "ScheduledBackupOfferLoan")
            {
                self.0.push(value.clone());
            }
            syn::visit::visit_expr_struct(self, value);
        }
    }
    let Ok(socket_file) = syn::parse_file(common) else {
        return false;
    };
    let mut all = Literals::default();
    all.visit_file(&socket_file);
    let prepare = outer_selected_method(
        common,
        "PendingScheduledBackupAction < 'controller >",
        "receive",
    );
    let mut within = Literals::default();
    within.visit_block(&prepare.block);
    let expected_literal: syn::ExprStruct = syn::parse_quote!(ScheduledBackupOfferLoan {
        pending: &mut pending,
        original: &mut self.original,
        local: std::marker::PhantomData,
    });
    if all.0.len() != 1
        || within.0.len() != 1
        || canonical(within.0[0].to_token_stream()).to_string()
            != canonical(expected_literal.to_token_stream()).to_string()
    {
        return false;
    }
    let signer = outer_selected_method(
        storage,
        "EnrolledStorageStage < '_ , '_ >",
        "sign_backup_controller_offer",
    );
    let expected_args: syn::ImplItemFn = syn::parse_quote!(
        fn sign_backup_controller_offer(
            &mut self,
            offer_loan: &mut ScheduledBackupOfferLoan<'_>,
        ) -> Result<()> {
        }
    );
    let storage_file = syn::parse_file(storage).unwrap();
    let expected_import: syn::ItemUse = syn::parse_quote!(
        use super::super::scheduled_backup_action::ScheduledBackupOfferLoan;
    );
    let imports = storage_file
        .items
        .iter()
        .filter(|item| {
            matches!(item,
                syn::Item::Use(item) if canonical(item.to_token_stream()).to_string()
                    == canonical(expected_import.to_token_stream()).to_string()
            )
        })
        .count();
    signer.attrs.iter().all(|a| a.path().is_ident("doc"))
        && canonical(signer.sig.inputs.to_token_stream()).to_string()
            == canonical(expected_args.sig.inputs.to_token_stream()).to_string()
        && canonical(signer.sig.output.to_token_stream()).to_string()
            == canonical(expected_args.sig.output.to_token_stream()).to_string()
        && signer.sig.generics.params.is_empty()
        && imports == 1
        && socket.contains("fn post_submit_all(")
        && socket.contains("fn finish_checked(")
}

#[test]
fn actual_offer_loan_retains_only_same_pending_and_original_with_no_parts_factory_or_getter() {
    use syn::visit::Visit;
    fn loan_method<'a>(file: &'a mut syn::File, name: &str) -> &'a mut syn::ImplItemFn {
        let methods = file
            .items
            .iter_mut()
            .filter_map(|item| match item {
                syn::Item::Impl(item)
                    if item.self_ty.to_token_stream().to_string()
                        == "ScheduledBackupOfferLoan < '_ >" =>
                {
                    Some(item)
                }
                _ => None,
            })
            .flat_map(|item| &mut item.items)
            .filter_map(|item| match item {
                syn::ImplItem::Fn(item) if item.sig.ident == name => Some(item),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(methods.len(), 1);
        methods.into_iter().next().unwrap()
    }
    struct Calls {
        receiver: String,
        method: &'static str,
        found: Vec<syn::ExprMethodCall>,
    }
    impl<'ast> Visit<'ast> for Calls {
        fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
            if call.method == self.method
                && call.receiver.to_token_stream().to_string() == self.receiver
            {
                self.found.push(call.clone());
            }
            syn::visit::visit_expr_method_call(self, call);
        }
    }
    #[derive(Default)]
    struct Literals(Vec<syn::ExprStruct>);
    impl<'ast> Visit<'ast> for Literals {
        fn visit_expr_struct(&mut self, value: &'ast syn::ExprStruct) {
            if value
                .path
                .segments
                .last()
                .is_some_and(|p| p.ident == "ScheduledBackupOfferLoan")
            {
                self.0.push(value.clone());
            }
            syn::visit::visit_expr_struct(self, value);
        }
    }
    let common = include_str!("scheduled_backup_action.rs");
    let socket = include_str!("channel/scheduled_backup.rs");
    let storage = include_str!("owner/storage.rs");
    assert!(offer_loan_contract(common, socket, storage));
    for cut in 0..12 {
        let mut action = syn::parse_file(common).unwrap();
        let mut owner = syn::parse_file(storage).unwrap();
        match cut {
            0 | 1 => {
                let fields = action
                    .items
                    .iter_mut()
                    .find_map(|item| match item {
                        syn::Item::Struct(item) if item.ident == "ScheduledBackupOfferLoan" => {
                            Some(&mut item.fields)
                        }
                        _ => None,
                    })
                    .unwrap();
                let name = if cut == 0 { "unavailable" } else { "pending" };
                let field = fields
                    .iter_mut()
                    .find(|field| field.ident.as_ref().is_some_and(|id| id == name))
                    .unwrap();
                if cut == 0 {
                    field.ty = syn::parse_quote!(bool);
                } else {
                    field.vis = syn::parse_quote!(pub);
                }
            }
            2..=7 => {
                let (method, receiver, target) = [
                    ("check_storage", "storage", "check_storage_acquisition"),
                    ("identity_data", "storage", "backup_observer_identity_data"),
                    (
                        "prepare_data",
                        "self.pending",
                        "prepare_controller_offer_data",
                    ),
                    (
                        "retain_data",
                        "self.pending",
                        "retain_controller_offer_data",
                    ),
                    ("post_actor", "self.pending", "post_controller_offer_sender"),
                    ("refuse", "self.original", "refuse"),
                ][cut - 2];
                let receiver: syn::Expr = syn::parse_str(receiver).unwrap();
                let actual = loan_method(&mut action, method);
                let mut calls = Calls {
                    receiver: receiver.to_token_stream().to_string(),
                    method: target,
                    found: Vec::new(),
                };
                calls.visit_block(&actual.block);
                let [call] = calls.found.as_slice() else {
                    panic!("unique actual delegate {method}");
                };
                let body = actual.block.to_token_stream().to_string();
                let target = call.to_token_stream().to_string();
                assert_eq!(body.matches(&target).count(), 1);
                actual.block = syn::parse_str(&body.replacen(&target, "unrelated()", 1)).unwrap();
            }
            8 | 9 => {
                let mut found = Literals::default();
                found.visit_file(&action);
                let [literal] = found.0.as_slice() else {
                    panic!("unique actual loan constructor");
                };
                let target = literal.to_token_stream().to_string();
                let mut changed = literal.clone();
                let member = if cut == 8 { "pending" } else { "original" };
                let fields = changed
                    .fields
                    .iter_mut()
                    .filter(|f| matches!(&f.member, syn::Member::Named(n) if n == member))
                    .collect::<Vec<_>>();
                assert_eq!(fields.len(), 1);
                fields.into_iter().next().unwrap().expr = syn::parse_quote!(&mut unrelated_owner);
                let whole = action.to_token_stream().to_string();
                assert_eq!(whole.matches(&target).count(), 1);
                action = syn::parse_str(&whole.replacen(
                    &target,
                    &changed.to_token_stream().to_string(),
                    1,
                ))
                .unwrap();
            }
            10 | 11 => {
                let signer = owner
                    .items
                    .iter_mut()
                    .filter_map(|item| match item {
                        syn::Item::Impl(item)
                            if item.self_ty.to_token_stream().to_string()
                                == "EnrolledStorageStage < '_ , '_ >" =>
                        {
                            Some(item)
                        }
                        _ => None,
                    })
                    .flat_map(|item| &mut item.items)
                    .find_map(|item| match item {
                        syn::ImplItem::Fn(item)
                            if item.sig.ident == "sign_backup_controller_offer" =>
                        {
                            Some(item)
                        }
                        _ => None,
                    })
                    .unwrap();
                if cut == 10 {
                    signer
                        .attrs
                        .push(syn::parse_quote!(#[cfg(target_os = "linux")]));
                } else {
                    signer.sig.output = syn::parse_quote!(-> NativeAcquisition);
                }
            }
            _ => unreachable!(),
        }
        assert!(
            !offer_loan_contract(
                &action.to_token_stream().to_string(),
                socket,
                &owner.to_token_stream().to_string()
            ),
            "loan cut {cut}"
        );
    }
    let getter = format!(
        "{common}\nimpl ScheduledBackupOfferLoan<'_> {{ fn original(&mut self) -> &mut crate::security_epoch::native_clock::NativeAcquisition {{ self.original }} }}"
    );
    assert!(!offer_loan_contract(&getter, socket, storage));
}

fn observing_contract(source: &str) -> bool {
    // The caller normalizes once. Commas removed for token comparison must
    // never be reparsed as Rust (argument/field separators no longer exist).
    let actual = source;
    let required = [
        "issuance.require_open()?;",
        "let existing = enrolled.get(&key).context(\"native_backup_enrolled_controller_required\")?;",
        "existing.public_key == hello.public_key && existing.process == *controller.data()",
        "runtime::current(&issuer.policy, NativeRole::EpochController, controller, original, costs)",
        "actual == existing.runtime",
        "requester::intent_digest_data(hello.intent.as_bytes())?",
        "channel.send(&Packet::BackupObserveNonce {request:hello.request.clone(), challenge:challenge.clone()}, original)?;",
        "channel.receive_backup_anchors_into(attempt, &job_code, original, &costs.hashes(Subject::Requester))?",
        "protocol::verify(&hello.public_key, \"scheduled-backup-observe-bind\", &(&hello.policy, &hello.public_key, &hello.request, &challenge, &intent), &signature)?;",
        "requester::validate_process_commitments_data(hello.intent.as_bytes(), &job, &controller_commitment)? == intent",
        "anchors.observe_runtime(&issuer.policy, hello.intent.as_bytes(), original, costs)?",
        "let current_policy=birth::load_policy(original)?;",
        "issuer.policy.require_retained_revision_data(&current_policy)?;",
        "current_policy==issuer.policy",
        "issuer.certificate.verify(&issuer.policy)?;",
        "issuer.key.sign(\"scheduled-backup-observation\", &data)?",
        "channel.send(&Packet::BackupObserveGrant {observation:Box::new(observation)}, original)?;",
    ];
    let mut next = 0;
    for statement in required {
        let needle = fragment(statement);
        let Some(relative) = actual[next..].find(&needle) else {
            return false;
        };
        next += relative + needle.len();
    }
    let mut tail = &actual[next..];
    for required in [
        "anchors.check(original, &costs.hashes(Subject::Requester))?;",
        "controller.check_identity(original, &costs.hashes(Subject::Requester))?;",
        "current.check(original)?;",
        "issuer.parent.check_identity(original, &costs.hashes(Subject::ParentBefore))?;",
        "original.remaining()?;",
        "if requested.is_err() { channel.refuse(); original.refuse(); }",
    ] {
        let needle = fragment(required);
        let Some(position) = tail.find(&needle) else {
            return false;
        };
        tail = &tail[position + needle.len()..];
    }
    !actual.contains(&fragment("NativeAcquisition::begin")) && !actual.contains("SignedStage")
}

#[test]
fn actual_observation_requires_enrolled_current_controller_and_same_original_through_final_posts() {
    let source = observer_source();
    assert!(observing_contract(&source));
    let parent_post =
        fragment("issuer.parent.check_identity(original, &costs.hashes(Subject::ParentBefore))?;");
    let last = source.rfind(&parent_post).unwrap();
    let mut missing_parent_post = source.clone();
    missing_parent_post.replace_range(last..last + parent_post.len(), "");
    assert!(!observing_contract(&missing_parent_post));

    for (from, to) in [
        ("issuance.require_open()?;", ""),
        (
            "existing.public_key == hello.public_key && existing.process == *controller.data()",
            "true",
        ),
        ("actual == existing.runtime", "true"),
        (
            "&hello.request, &challenge, &intent",
            "&hello.request, &challenge",
        ),
        ("current_policy == issuer.policy", "true"),
        (
            "issuer.policy.require_retained_revision_data(&current_policy)?;",
            "",
        ),
        (
            "let current_policy=birth::load_policy(original)?;",
            "let current_policy=foreign_policy;",
        ),
        (
            "anchors.observe_runtime(&issuer.policy, hello.intent.as_bytes(), original, costs)?",
            "untrusted_runtime_data()",
        ),
        (
            "if requested.is_err() { channel.refuse(); original.refuse(); }",
            "",
        ),
    ] {
        let from = fragment(from);
        let to = fragment(to);
        assert_eq!(source.matches(&from).count(), 1, "mutation target");
        assert!(!observing_contract(&source.replacen(&from, &to, 1)));
    }
}

#[test]
fn rights_receiver_is_fixed_to_bind_and_two_anchors_with_no_general_mode() {
    let file = syn::parse_file(include_str!("channel.rs")).unwrap();
    let body = file
        .items
        .iter()
        .filter_map(|item| match item {
            syn::Item::Impl(item) => Some(item),
            _ => None,
        })
        .flat_map(|item| &item.items)
        .find_map(|item| match item {
            syn::ImplItem::Fn(item) if item.sig.ident == "receive_backup_anchors_into" => {
                Some(canonical(item.block.to_token_stream()).to_string())
            }
            _ => None,
        })
        .unwrap();
    for needle in [
        "net::PidfdRightsCount::Two",
        "attempt.begin_backup(&self.socket, acquisition)?;",
        "attempt.retain_backup(received);",
        "attempt.admit_received_backup(&bytes[..count], code, &self.socket, acquisition, costs)?",
        "self.refuse(); acquisition.refuse();",
    ] {
        assert!(body.contains(&fragment(needle)));
    }
    let admission = selected_method(
        include_str!("service.rs"),
        "IssuerConnectionAttempt",
        "admit_received_backup",
    );
    assert!(admission.contains(&fragment("Packet::BackupObserveBind { .. }")));
    assert!(admission.contains(&fragment("self.anchors = Some(ForwardedJobAnchors::receive(received, self.peer.as_mut().context(\"native_issuer_controller_missing\")?, code, original, costs)?);")));
    assert!(!body.contains(&fragment("NativeAcquisition::begin")));
    let ordinary = file
        .items
        .iter()
        .filter_map(|item| match item {
            syn::Item::Impl(item) => Some(item),
            _ => None,
        })
        .flat_map(|item| &item.items)
        .find_map(|item| match item {
            syn::ImplItem::Fn(item) if item.sig.ident == "receive_kernel" => {
                Some(canonical(item.block.to_token_stream()).to_string())
            }
            _ => None,
        })
        .unwrap();
    assert!(ordinary.contains(&fragment("net::recv_pidfd_packet")));
    assert!(!ordinary.contains("recv_pidfd_rights_packet"));
}

#[test]
fn optional_policy_is_disabled_without_changing_the_ordinary_policy_digest() -> anyhow::Result<()> {
    let root = super::protocol::KeyOwner::generate()?;
    let policy = super::tests::policy(&root);
    let value = serde_json::to_value(&policy)?;
    assert!(value.get("scheduled_backup").is_none());
    let decoded: super::policy::EnrollmentPolicy =
        crate::json::decode(&serde_json::to_vec(&value)?)?;
    assert_eq!(decoded, policy);
    assert_eq!(decoded.digest()?, policy.digest()?);
    let mut unknown = value;
    unknown["scheduled_backup"] = serde_json::json!({"enabled":true});
    assert!(
        crate::json::decode::<super::policy::EnrollmentPolicy>(&serde_json::to_vec(&unknown)?)
            .is_err()
    );
    Ok(())
}

#[test]
fn new_wire_is_closed_comparison_data_without_a_stage_or_clock_constructor() -> anyhow::Result<()> {
    use super::protocol::{self, Packet};
    use day2_capabilities::Digest;
    let packet = Packet::BackupObserveBind {
        request: Digest::new(b"request"),
        challenge: Digest::new(b"challenge"),
        signature: "opaque-fixture-not-authority".into(),
    };
    let encoded = serde_json::to_vec(&packet)?;
    assert!(matches!(
        protocol::decode(&encoded)?,
        Packet::BackupObserveBind { .. }
    ));
    let mut extra = serde_json::to_value(&packet)?;
    extra["role"] = serde_json::json!("app_host");
    assert!(protocol::decode(&serde_json::to_vec(&extra)?).is_err());
    assert!(
        protocol::decode(b"{\"kind\":\"backup_observe_bind\",\"kind\":\"stage_bind\"}").is_err()
    );
    assert!(protocol::decode(&vec![b' '; protocol::MAX_PACKET + 1]).is_err());
    Ok(())
}

#[test]
fn actual_linux_service_keeps_production_items_before_inline_test_modules() {
    fn ordered(file: &syn::File) -> bool {
        let mut test = false;
        for item in &file.items {
            let is_test = match item {
                syn::Item::Mod(m) => {
                    m.content.is_some()
                        && m.attrs.iter().any(|a| {
                            a.path().is_ident("cfg")
                                && a.meta.to_token_stream().to_string() == "cfg (test)"
                        })
                }
                _ => false,
            };
            if is_test {
                test = true;
            } else if test {
                return false;
            }
        }
        true
    }
    let mut actual = syn::parse_file(include_str!("service.rs")).unwrap();
    assert!(ordered(&actual));
    let mut moved = Vec::new();
    for name in ["BackupObservationHello", "backup_observe"] {
        let indices = actual
            .items
            .iter()
            .enumerate()
            .filter_map(|(i, item)| match item {
                syn::Item::Struct(s) if s.ident == name => Some(i),
                syn::Item::Fn(f) if f.sig.ident == name => Some(i),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(indices.len(), 1, "actual moved declaration {name}");
        moved.push(actual.items.remove(indices[0]));
    }
    actual.items.extend(moved);
    assert!(!ordered(&actual));
}

#[test]
fn completed_observer_cursor_is_same_original_and_has_no_later_transport_step() {
    use super::handshake::{Actor, Observation, Protocol, Transcript, Transport};
    use day2_capabilities::Digest;
    use std::time::Duration;
    let at = |now| Observation {
        domain: Digest::new(b"same-real-original-data"),
        origin: Duration::from_secs(100),
        deadline: Duration::from_secs(105),
        now: Duration::from_secs(now),
    };
    let mut complete = Transcript::new(Protocol::Enrollment, Actor::Client);
    for _ in 0..4 {
        let (direction, frame) = complete.next().unwrap();
        complete.begin(direction, at(100)).unwrap();
        complete.delivered(frame, at(100)).unwrap();
    }
    complete
        .require_completed_backup_observation_data(at(101))
        .unwrap();
    assert!(complete.complete());
    assert!(complete.next().is_none());
    // Ordinary peer EOF has no new frame. No poll/read/transport operation is
    // called by the completed comparison check, and it remains local DATA.
    complete
        .require_completed_backup_observation_data(at(102))
        .unwrap();
    for cut in 0..6 {
        let mut changed = complete.clone();
        let mut observed = at(103);
        match cut {
            0 => observed.domain = Digest::new(b"another-original"),
            1 => observed.origin = Duration::from_secs(99),
            2 => observed.deadline = Duration::from_secs(106),
            3 => observed.now = Duration::from_secs(105),
            4 => observed.now = Duration::from_secs(101),
            _ => changed.refuse(),
        }
        assert!(
            changed
                .require_completed_backup_observation_data(observed)
                .is_err()
        );
        assert!(
            changed
                .require_completed_backup_observation_data(at(103))
                .is_err()
        );
    }
    for count in 0..4 {
        let mut partial = Transcript::new(Protocol::Enrollment, Actor::Client);
        for _ in 0..count {
            let (direction, frame) = partial.next().unwrap();
            partial.begin(direction, at(100)).unwrap();
            partial.delivered(frame, at(100)).unwrap();
        }
        assert!(
            partial
                .require_completed_backup_observation_data(at(101))
                .is_err()
        );
    }
    let mut busy = Transcript::new(Protocol::Enrollment, Actor::Client);
    let (direction, _) = busy.next().unwrap();
    busy.begin(direction, at(100)).unwrap();
    busy.transport(Transport::WouldBlock, at(100)).unwrap();
    assert!(
        busy.require_completed_backup_observation_data(at(101))
            .is_err()
    );
}

fn completed_channel_contract(source: &str) -> bool {
    let mut cursor = 0;
    for expected in [
        "self.original.check(original)?;",
        "!self.channel.refused.get()",
        "require_idle_socket_profile(&self.channel.socket)?;",
        "net::sockopt::socket_passcred(&self.channel.socket)?",
        "net::sockopt::socket_passpidfd(&self.channel.socket)?",
        "fcntl_getfl(&self.channel.socket)?.contains(OFlags::NONBLOCK)",
        "require_completed_backup_observation_data(Channel::observation(original))?;",
        "original.remaining()?;",
        "self.refuse(); original.refuse();",
    ] {
        let expected = fragment(expected);
        let Some(at) = source[cursor..].find(&expected) else {
            return false;
        };
        cursor += at + expected.len();
    }
    ![
        "require_connected",
        "idle_open",
        "poll",
        "recv",
        "receive",
        "send",
        "wait",
        "connect",
    ]
    .iter()
    .any(|forbidden| source.contains(forbidden))
        && !source.contains(&fragment("NativeAcquisition::begin"))
}

#[test]
fn actual_completed_observation_channel_has_no_post_grant_io_or_hup_dependency() {
    let socket = include_str!("channel/scheduled_backup.rs");
    let checked = selected_method(socket, "CompletedBackupObservationChannel", "check");
    assert!(completed_channel_contract(&checked));
    for extra in [
        "super::require_connected(&self.channel.socket, original)?;",
        "super::idle_open(&self.channel.socket)?;",
        "rustix::event::poll(&mut fds, None)?;",
        "self.channel.receive_issuer(original)?;",
        "self.channel.send(packet, original)?;",
        "let _fresh = NativeAcquisition::begin(5)?;",
    ] {
        let changed = checked.replacen(
            &fragment("original.remaining()?;"),
            &fragment(&format!("{extra} original.remaining()?;")),
            1,
        );
        assert_ne!(changed, checked);
        assert!(!completed_channel_contract(&changed));
    }
    let ctor = selected_method(socket, "Channel", "complete_backup_observation");
    assert!(ctor.contains(&fragment("mut self, original: &mut NativeAcquisition")));
    assert!(ctor.contains(&fragment(
        "let mut guard = BackupSubmitOriginal::capture(original)?;"
    )));
    assert!(ctor.contains(&fragment(
        "require_completed_backup_observation_data(Self::observation(original))?;"
    )));
    assert!(ctor.contains(&fragment(
        "CompletedBackupObservationChannel { channel: self, original: guard }"
    )));
    assert!(!ctor.contains(&fragment("NativeAcquisition::begin")));
}

fn issuer_client_contract(client: &str, check: &str, sender: &str) -> bool {
    let mut next = 0;
    for required in [
        "self.check(original)?;",
        "let mut same = stage.capture_same_owner()?;",
        "same.meet_current_read_view(stage, original)?;",
        "let identity = stage.storage()?.backup_observer_identity_data(original)?;",
        "let intent = self.intent_data(original)?;",
        "protocol::nonce(\"scheduled-backup-observe-request\")?",
        "Channel::connect(original)?",
        "Packet::BackupObserveHello",
        "let (packet, mut nonce_peer) = channel.receive_issuer(original)?;",
        "nonce_peer.bind(&identity.certificate, &identity.policy, original)?;",
        "same.meet_current_read_view(stage, original)?;",
        "self.check(original)?;",
        "stage.storage()?.sign_backup_observer_bind(&identity, &intent, (&request, &challenge), original)?;",
        "channel.send_backup_observe_bind(&mut self, &Packet::BackupObserveBind { request: request.clone(), challenge: challenge.clone(), signature }, original)?;",
        "let (packet, mut grant_peer) = channel.receive_issuer(original)?;",
        "grant_peer.bind(&identity.certificate, &identity.policy, original)?;",
        "observation.data.request == request && observation.data.challenge == challenge",
        "let channel = channel.complete_backup_observation(original)?;",
        "observed.check(stage, original)?;",
        "stage.check_serving_acquisition(original)",
        "stage.refuse_serving(); original.refuse();",
    ] {
        let required = fragment(required);
        let Some(at) = client[next..].find(&required) else {
            return false;
        };
        next += at + required.len();
    }
    ["self.same.meet_current_read_view(stage, original)?;", "self.submit.check(original)?;", "let identity = stage.storage()?.backup_observer_identity_data(original)?;", "identity == self.identity", "self.nonce_peer.bind(&identity.certificate, &identity.policy, original)?;", "self.grant_peer.bind(&identity.certificate, &identity.policy, original)?;", "self.nonce_peer.check_live(original)?;", "self.grant_peer.check_live(original)?;", "self.observation.verify_data(&identity.policy, &identity.certificate, (&identity.controller, &identity.public_key), &intent, (&self.request, &self.challenge), original.sample()?.elapsed)?;", "self.submit.require_job_data(&self.observation.data.job, original)?;", "self.channel.check(original)?;", "stage.check_serving_acquisition(original)", "self.refuse(); stage.refuse_serving(); original.refuse();"]
        .iter().all(|required| check.contains(&fragment(required)))
        && ["self.check(original)?;", "Packet::BackupObserveBind { .. }", "bytes.len() <= MAX_PACKET", "let rights = [self.process.pidfd.as_fd(), self.socket.as_fd()];", "rustix::cmsg_space!(ScmRights(2))", "SendAncillaryMessage::ScmRights(&rights)", "count == bytes.len()", "let checked = self.check(original);"]
            .iter().all(|required| sender.contains(&fragment(required)))
        && client.matches(&fragment("channel.receive_issuer(original)?")).count() == 2
        && !["NativeAcquisition::begin", "sign_storage", "backup_source", "finish_known"].iter().any(|forbidden| client.contains(&fragment(forbidden)))
}

#[test]
fn actual_issuer_client_retains_submit_receipts_and_purpose_closed_rights() {
    let source = include_str!("channel/scheduled_backup.rs");
    let client = selected_method(source, "CapturedScheduledBackupSubmit", "observe_issuer");
    let check = selected_method(source, "ObservedScheduledBackupSubmit", "check");
    let sender = selected_method(
        include_str!("process/backup_anchor.rs"),
        "ScheduledJobSender",
        "send_observation_bind",
    );
    assert!(issuer_client_contract(&client, &check, &sender));
    for boundary in [
        "same.meet_current_read_view(stage, original)?;",
        "nonce_peer.bind(&identity.certificate, &identity.policy, original)?;",
        "grant_peer.bind(&identity.certificate, &identity.policy, original)?;",
        "observed.check(stage, original)?;",
    ] {
        let changed = client.replacen(&fragment(boundary), &fragment("unrelated()?;"), 1);
        assert_ne!(changed, client);
        assert!(!issuer_client_contract(&changed, &check, &sender));
    }
    for boundary in [
        "self.nonce_peer.check_live(original)?;",
        "self.grant_peer.check_live(original)?;",
        "identity == self.identity",
        "self.submit.require_job_data(&self.observation.data.job, original)?;",
        "self.channel.check(original)?;",
    ] {
        let changed = check.replacen(&fragment(boundary), &fragment("unrelated()?;"), 1);
        assert_ne!(changed, check);
        assert!(!issuer_client_contract(&client, &changed, &sender));
    }
    for (from, to) in [
        (
            "[self.process.pidfd.as_fd(), self.socket.as_fd()]",
            "[self.socket.as_fd(), self.process.pidfd.as_fd()]",
        ),
        ("ScmRights(2)", "ScmRights(1)"),
        (
            "[self.process.pidfd.as_fd(), self.socket.as_fd()]",
            "[self.process.pidfd.as_fd(), self.socket.as_fd(), issuer.as_fd()]",
        ),
        ("count == bytes.len()", "true"),
    ] {
        let changed = sender.replacen(&fragment(from), &fragment(to), 1);
        assert_ne!(changed, sender);
        assert!(!issuer_client_contract(&client, &check, &changed));
    }
}

fn fixed_observer_data_contract(identity: &str, signer: &str) -> bool {
    ["self.check_storage_acquisition(original)?;", "self.scheduled_backup_root_selection()?;", "self.stage.owner.current.try_borrow()", "BackupObserverIdentityData { policy: self.stage.owner.policy.clone(), certificate: self.stage.owner.certificate.clone(), controller, public_key: self.stage.owner.key.public() }", "self.stage.refuse_serving(); original.refuse();"]
        .iter().all(|required| identity.contains(&fragment(required)))
        && identity.matches(&fragment("self.check_storage_acquisition(original)")).count() == 2
        && ["let current = self.backup_observer_identity_data(original)?;", "current == *expected", "crate::security_epoch::scheduled_backup::requester::intent_digest_data(intent)?", "self.stage.owner.key.sign(\"scheduled-backup-observe-bind\", &(&current.policy.digest()?, &current.public_key, nonces.0, nonces.1, &intent))", "self.check_storage_acquisition(original)", "self.stage.refuse_serving(); original.refuse();"]
            .iter().all(|required| signer.contains(&fragment(required)))
        && !identity.contains(&fragment("NativeAcquisition::begin")) && !signer.contains(&fragment("NativeAcquisition::begin"))
}

#[test]
fn actual_observer_projection_and_signer_use_only_this_checked_controller_and_fixed_body() {
    let source = include_str!("owner/storage.rs");
    let owner = syn::parse_str::<syn::Type>("EnrolledStorageStage<'_, '_>")
        .unwrap()
        .to_token_stream()
        .to_string();
    let identity = selected_method(source, &owner, "backup_observer_identity_data");
    let signer = selected_method(source, &owner, "sign_backup_observer_bind");
    assert!(fixed_observer_data_contract(&identity, &signer));
    for (from, to) in [
        ("self.scheduled_backup_root_selection()?;", "unrelated()?;"),
        (
            "self.check_storage_acquisition(original)?;",
            "unrelated()?;",
        ),
        ("self.stage.owner.key.public()", "caller_key()"),
    ] {
        let changed = identity.replacen(&fragment(from), &fragment(to), 1);
        assert_ne!(changed, identity);
        assert!(!fixed_observer_data_contract(&changed, &signer));
    }
    for (from, to) in [
        ("current == *expected", "true"),
        ("intent_digest_data(intent)?", "unbounded_digest(intent)?"),
        ("\"scheduled-backup-observe-bind\"", "caller_purpose"),
        ("&current.public_key", "&expected.public_key"),
        ("self.check_storage_acquisition(original)", "unrelated()"),
    ] {
        let changed = signer.replacen(&fragment(from), &fragment(to), 1);
        assert_ne!(changed, signer);
        assert!(!fixed_observer_data_contract(&identity, &changed));
    }
}

fn outer_selected_method(source: &str, owner: &str, name: &str) -> syn::ImplItemFn {
    let file = syn::parse_file(source).unwrap();
    let selected = file
        .items
        .iter()
        .filter_map(|item| match item {
            syn::Item::Impl(item) if item.self_ty.to_token_stream().to_string() == owner => {
                Some(item)
            }
            _ => None,
        })
        .flat_map(|item| &item.items)
        .filter_map(|item| match item {
            syn::ImplItem::Fn(method) if method.sig.ident == name => Some(method.clone()),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(selected.len(), 1);
    let mut method = selected.into_iter().next().unwrap();
    if matches!(
        (owner, name),
        ("PendingScheduledBackupAction < 'controller >", "receive")
            | (
                "RetainedScheduledBackupAction < '_ >",
                "check" | "source_action_data"
            )
            | (
                "ScheduledBackupCaptureAttempt < 'controller , '_ >",
                "capture_fixed"
            )
    ) {
        method.block = super::linux_source_body(&method)
            .expect("exact closed platform topology")
            .clone();
    }
    method
}

fn outer_selected_function(source: &str, name: &str) -> syn::ItemFn {
    let file = syn::parse_file(source).unwrap();
    let selected = file
        .items
        .into_iter()
        .filter_map(|item| match item {
            syn::Item::Fn(function) if function.sig.ident == name => Some(function),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(selected.len(), 1);
    selected.into_iter().next().unwrap()
}

fn actual_backup_capture_attempt_root(source: &str) -> bool {
    let wrapper = outer_selected_method(
        source,
        "RetainedScheduledBackupAction < 'controller >",
        "capture_and_handoff",
    );
    let expected: syn::Block = syn::parse_quote!({
        ScheduledBackupCaptureAttempt {
            action: self,
            storage,
            root,
            metadata,
        }
        .capture_fixed()
    });
    let cleanup =
        outer_selected_method(source, "ScheduledBackupCaptureAttempt < '_ , '_ >", "drop");
    let negative: syn::Block = syn::parse_quote!({
        self.action.refuse();
        self.storage.refuse();
        self.root.refuse();
    });
    let file = syn::parse_file(source).unwrap();
    let structures = file
        .items
        .iter()
        .filter_map(|item| match item {
            syn::Item::Struct(item) if item.ident == "ScheduledBackupCaptureAttempt" => Some(item),
            _ => None,
        })
        .collect::<Vec<_>>();
    let [actual] = structures.as_slice() else {
        return false;
    };
    let shape: syn::ItemStruct = syn::parse_quote! {
        struct ScheduledBackupCaptureAttempt<'controller, 'input> {
            action: RetainedScheduledBackupAction<'controller>,
            storage: &'input mut crate::security_epoch::bootstrap::ActiveControllerStorageContinuity,
            root: &'input mut crate::security_epoch::bootstrap::KnownScheduledBackupRoot,
            metadata: &'input crate::store::InitialStoreMetadata,
        }
    };
    #[derive(Default)]
    struct Constructors(Vec<syn::ExprStruct>);
    impl<'ast> syn::visit::Visit<'ast> for Constructors {
        fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
            if item
                .attrs
                .iter()
                .any(|a| a.meta.to_token_stream().to_string() == "cfg (test)")
            {
                return;
            }
            syn::visit::visit_item_mod(self, item);
        }
        fn visit_expr_struct(&mut self, item: &'ast syn::ExprStruct) {
            if item.path.is_ident("ScheduledBackupCaptureAttempt") {
                self.0.push(item.clone());
            }
            syn::visit::visit_expr_struct(self, item);
        }
    }
    let mut constructors = Constructors::default();
    syn::visit::Visit::visit_file(&mut constructors, &file);
    wrapper.block.to_token_stream().to_string() == expected.to_token_stream().to_string()
        && actual.fields.to_token_stream().to_string() == shape.fields.to_token_stream().to_string()
        && matches!(actual.vis, syn::Visibility::Inherited)
        && actual.generics.to_token_stream().to_string()
            == shape.generics.to_token_stream().to_string()
        && constructors.0.len() == 1
        && cleanup.block.to_token_stream().to_string() == negative.to_token_stream().to_string()
}

#[test]
fn actual_whole_backup_attempt_keeps_independent_negative_duty_after_any_child_retirement() {
    let source = include_str!("scheduled_backup_action.rs");
    assert!(actual_backup_capture_attempt_root(source));
    for (from, to) in [
        ("action: self", "action: other"),
        ("storage,", "storage: other,"),
        ("root,", "root: other,"),
        ("metadata,", "metadata: other,"),
    ] {
        let changed = outer_mutate_method(
            source,
            "RetainedScheduledBackupAction < 'controller >",
            "capture_and_handoff",
            from,
            to,
        );
        assert!(
            !actual_backup_capture_attempt_root(&changed),
            "wrapper {from}"
        );
    }
    let mut wrapper = outer_selected_method(
        source,
        "RetainedScheduledBackupAction < 'controller >",
        "capture_and_handoff",
    );
    let before = wrapper.to_token_stream().to_string();
    let normalized = syn::parse_file(source)
        .unwrap()
        .to_token_stream()
        .to_string();
    assert_eq!(normalized.matches(&before).count(), 1);
    wrapper
        .block
        .stmts
        .insert(0, syn::parse_quote!(effect_or_wait()?;));
    assert!(!actual_backup_capture_attempt_root(&normalized.replacen(
        &before,
        &wrapper.to_token_stream().to_string(),
        1
    )));
    for (from, to) in [
        ("self.action.refuse();", ""),
        ("self.storage.refuse();", ""),
        ("self.root.refuse();", ""),
        (
            "self.action.refuse();",
            "if !self.action.parent.retired { self.action.refuse(); }",
        ),
        (
            "self.action.refuse();",
            "if self.action.parent.retired { return; } self.action.refuse();",
        ),
    ] {
        let changed = outer_mutate_method(
            source,
            "ScheduledBackupCaptureAttempt < '_ , '_ >",
            "drop",
            from,
            to,
        );
        assert!(!actual_backup_capture_attempt_root(&changed), "drop {to}");
    }
    let extra = format!(
        "{source} fn forged() {{ ScheduledBackupCaptureAttempt {{ action: other, storage: other, root: other, metadata: other }}; }}"
    );
    assert!(!actual_backup_capture_attempt_root(&extra));
}

fn actual_backup_handoff_saved_entry(source: &str) -> bool {
    let method = outer_selected_method(
        source,
        "ScheduledBackupCaptureAttempt < 'controller , '_ >",
        "capture_fixed",
    );
    let Some(syn::Stmt::Local(local)) = method.block.stmts.first() else {
        return false;
    };
    let Some(syn::LocalInit { expr, .. }) = &local.init else {
        return false;
    };
    let syn::Expr::Call(caught) = &**expr else {
        return false;
    };
    let Some(syn::Expr::Call(asserted)) = caught.args.first() else {
        return false;
    };
    let Some(syn::Expr::Closure(operation)) = asserted.args.first() else {
        return false;
    };
    let syn::Expr::Block(body) = &*operation.body else {
        return false;
    };
    let expected: syn::Block = syn::parse_quote!({
        self.action.parent.check()?;
        let mut stage = Some(
            self.action
                .parent
                .controller
                .borrow_saved_backup_request(&mut self.action.parent.request)?,
        );
        let current = stage
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("backup_attempt_stage_missing"))?;
    });
    let actual = body
        .block
        .stmts
        .iter()
        .take(3)
        .map(|statement| statement.to_token_stream().to_string())
        .collect::<Vec<_>>();
    let expected = expected
        .stmts
        .iter()
        .map(|statement| statement.to_token_stream().to_string())
        .collect::<Vec<_>>();
    let whole = method.block.to_token_stream().to_string();
    actual_backup_capture_attempt_root(source)
        && actual == expected
        && whole.matches("borrow_saved_backup_request").count() == 1
        && !whole.contains("borrow_current_request")
        && !whole.contains("begin_current_request")
        && whole
            .matches("pending . capture_and_handoff (self . metadata)")
            .count()
            == 1
}

#[test]
fn actual_backup_handoff_lends_its_same_whole_saved_request_before_source_entry() {
    let source = include_str!("scheduled_backup_action.rs");
    assert!(actual_backup_handoff_saved_entry(source));
    for (from, to) in [
        ("borrow_saved_backup_request", "borrow_current_request"),
        ("&mut self.action.parent.request", "&mut foreign_request"),
        ("self.action.parent.check()?;", "unrelated()?;"),
        ("stage.as_mut()", "other_stage.as_mut()"),
        (
            "self.action.parent.check()?;",
            "self.action.parent.check()?; effect_or_wait()?;",
        ),
        (
            "pending.capture_and_handoff(self.metadata)",
            "unrelated(self.metadata)",
        ),
    ] {
        let changed = outer_mutate_method(
            source,
            "ScheduledBackupCaptureAttempt < 'controller , '_ >",
            "capture_fixed",
            from,
            to,
        );
        assert!(!actual_backup_handoff_saved_entry(&changed), "{from}");
    }
}

fn outer_mutate_method(source: &str, owner: &str, name: &str, from: &str, to: &str) -> String {
    let mut file = syn::parse_file(source).unwrap();
    let mut count = 0;
    for item in &mut file.items {
        if let syn::Item::Impl(item) = item
            && item.self_ty.to_token_stream().to_string() == owner
        {
            for item in &mut item.items {
                if let syn::ImplItem::Fn(method) = item
                    && method.sig.ident == name
                {
                    let from: proc_macro2::TokenStream = from.parse().unwrap();
                    let to: proc_macro2::TokenStream = to.parse().unwrap();
                    let mut targets = 0;
                    let changed =
                        outer_replace_tokens(method.to_token_stream(), &from, &to, &mut targets);
                    assert_eq!(targets, 1, "{owner}::{name}: {from}");
                    *method = syn::parse2(changed).unwrap();
                    count += 1;
                }
            }
        }
    }
    assert_eq!(count, 1);
    file.to_token_stream().to_string()
}

// syn reconstructs operator spacing while macro bodies retain source spacing.
// Compare actual lexical tokens, retaining every delimiter/comma/literal, and
// ignore only Punct::spacing. Never remove commas and reparse the result.
/// Locate the actual call by its exact function path, retaining native-format
/// punctuation for a unique mutation. The contract still pins every argument.
fn outer_actual_call_target(source: &str, owner: &str, method: &str, function: &str) -> String {
    struct Calls<'a> {
        function: &'a str,
        targets: Vec<String>,
    }
    impl<'ast> syn::visit::Visit<'ast> for Calls<'_> {
        fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
            if canonical(call.func.to_token_stream()).to_string() == fragment(self.function) {
                self.targets.push(call.to_token_stream().to_string());
            }
            syn::visit::visit_expr_call(self, call);
        }
    }
    let actual = outer_selected_method(source, owner, method);
    let mut calls = Calls {
        function,
        targets: Vec::new(),
    };
    syn::visit::Visit::visit_block(&mut calls, &actual.block);
    assert_eq!(
        calls.targets.len(),
        1,
        "unique actual call {owner}::{method}::{function}"
    );
    calls.targets.pop().expect("one actual call")
}

#[test]
fn actual_call_mutation_lookup_refuses_absent_duplicate_and_qualified_lookalike_targets() {
    const TARGET: &str =
        "super::super::protocol::backup_handoff::controller_process_commitment_data";
    const CALL: &str = "super::super::protocol::backup_handoff::controller_process_commitment_data(&identity.public_key, &identity.controller,)";
    // Parsed syntax only: this fixture constructs no process, role or owner.
    let fixture =
        |body: &str| format!("impl AdmittedScheduledBackupRequest {{ fn probe() {{ {body} }} }}");
    let valid = fixture(&format!("{CALL};"));
    let actual =
        outer_actual_call_target(&valid, "AdmittedScheduledBackupRequest", "probe", TARGET);
    assert_eq!(fragment(&actual), fragment(CALL));
    for source in [
        fixture(""),
        fixture(&format!("{CALL}; {CALL};")),
        fixture(
            "other::protocol::backup_handoff::controller_process_commitment_data(&identity.public_key, &identity.controller);",
        ),
    ] {
        assert!(
            std::panic::catch_unwind(|| outer_actual_call_target(
                &source,
                "AdmittedScheduledBackupRequest",
                "probe",
                TARGET,
            ))
            .is_err()
        );
    }
}

fn outer_replace_tokens(
    source: proc_macro2::TokenStream,
    from: &proc_macro2::TokenStream,
    to: &proc_macro2::TokenStream,
    targets: &mut usize,
) -> proc_macro2::TokenStream {
    use proc_macro2::{Group, TokenTree};
    fn equal(left: &TokenTree, right: &TokenTree) -> bool {
        match (left, right) {
            (TokenTree::Group(a), TokenTree::Group(b)) => {
                let a_tokens = a.stream().into_iter().collect::<Vec<_>>();
                let b_tokens = b.stream().into_iter().collect::<Vec<_>>();
                a.delimiter() == b.delimiter()
                    && a_tokens.len() == b_tokens.len()
                    && a_tokens.iter().zip(&b_tokens).all(|(a, b)| equal(a, b))
            }
            (TokenTree::Punct(a), TokenTree::Punct(b)) => a.as_char() == b.as_char(),
            (TokenTree::Ident(a), TokenTree::Ident(b)) => a == b,
            (TokenTree::Literal(a), TokenTree::Literal(b)) => a.to_string() == b.to_string(),
            _ => false,
        }
    }
    let source = source.into_iter().collect::<Vec<_>>();
    let pattern = from.clone().into_iter().collect::<Vec<_>>();
    assert!(!pattern.is_empty());
    let mut result = proc_macro2::TokenStream::new();
    let mut index = 0;
    while index < source.len() {
        if source[index..].len() >= pattern.len()
            && source[index..index + pattern.len()]
                .iter()
                .zip(&pattern)
                .all(|(a, b)| equal(a, b))
        {
            result.extend(to.clone());
            *targets += 1;
            index += pattern.len();
            continue;
        }
        let token = match &source[index] {
            TokenTree::Group(group) => {
                let mut replacement = Group::new(
                    group.delimiter(),
                    outer_replace_tokens(group.stream(), from, to, targets),
                );
                replacement.set_span(group.span());
                TokenTree::Group(replacement)
            }
            token => token.clone(),
        };
        result.extend([token]);
        index += 1;
    }
    result
}

fn outer_caught_expression<'a>(statement: &'a syn::Stmt, name: &str) -> Option<&'a syn::Expr> {
    let syn::Stmt::Local(local) = statement else {
        return None;
    };
    let syn::Pat::Ident(binding) = &local.pat else {
        return None;
    };
    if binding.ident != name {
        return None;
    }
    let syn::Expr::Call(caught) = &*local.init.as_ref()?.expr else {
        return None;
    };
    if caught.func.to_token_stream().to_string() != "std :: panic :: catch_unwind"
        || caught.args.len() != 1
    {
        return None;
    }
    let syn::Expr::Call(safe) = caught.args.first()? else {
        return None;
    };
    if safe.func.to_token_stream().to_string() != "std :: panic :: AssertUnwindSafe"
        || safe.args.len() != 1
    {
        return None;
    }
    let syn::Expr::Closure(closure) = safe.args.first()? else {
        return None;
    };
    if !closure.inputs.is_empty() || closure.asyncness.is_some() {
        return None;
    }
    Some(&closure.body)
}

fn outer_post_expression(mut expression: &syn::Expr) -> &syn::Expr {
    while let syn::Expr::Block(block) = expression {
        if !block.attrs.is_empty() || block.label.is_some() {
            break;
        }
        let [syn::Stmt::Expr(value, None)] = block.block.stmts.as_slice() else {
            break;
        };
        expression = value;
    }
    expression
}

fn outer_post_contract(source: &str, owner: &str, name: &str, post: &str, unit: bool) -> bool {
    let method = outer_selected_method(source, owner, name);
    let Some(primary) = method
        .block
        .stmts
        .first()
        .and_then(|s| outer_caught_expression(s, "requested"))
    else {
        return false;
    };
    if !matches!(primary, syn::Expr::Block(_)) {
        return false;
    }
    let Some(observed) = method
        .block
        .stmts
        .get(1)
        .and_then(|s| outer_caught_expression(s, "checked"))
    else {
        return false;
    };
    if canonical(outer_post_expression(observed).to_token_stream()).to_string() != fragment(post) {
        return false;
    }
    let expected = if unit {
        "if !matches!(&requested,Ok(Ok(()))) || !matches!(&checked,Ok(Ok(()))) {self.refuse();}"
    } else {
        "if !matches!(&requested,Ok(Ok(_))) || !matches!(&checked,Ok(Ok(()))) {self.refuse();}"
    };
    method
        .block
        .stmts
        .get(2)
        .is_some_and(|s| canonical(s.to_token_stream()).to_string() == fragment(expected))
}

fn outer_retained_contract(source: &str) -> bool {
    let owner = "RetainedScheduledBackupAction < '_ >";
    if !outer_post_contract(source, owner, "check", "self.parent.check_native()", true) {
        return false;
    }
    let method = outer_selected_method(source, owner, "check");
    let primary = outer_caught_expression(&method.block.stmts[0], "requested").unwrap();
    canonical(primary.to_token_stream()).to_string()
        == fragment(
            "{self.parent.check()?;let mut stage=self.parent.controller.borrow_current_request(&mut self.parent.request)?;self.requester.check(&mut stage,&mut self.parent.original)}",
        )
        && canonical(method.block.stmts.last().unwrap().to_token_stream()).to_string()
            == fragment("settle(requested,checked)")
}

fn outer_bypass_primary_catch(source: &str, owner: &str, name: &str) -> String {
    let mut file = syn::parse_file(source).unwrap();
    let mut count = 0;
    for item in &mut file.items {
        if let syn::Item::Impl(item) = item
            && item.self_ty.to_token_stream().to_string() == owner
        {
            for item in &mut item.items {
                if let syn::ImplItem::Fn(method) = item
                    && method.sig.ident == name
                {
                    let native =
                        super::linux_source_body_mut(method).expect("actual closed platform body");
                    let body = outer_caught_expression(&native.stmts[0], "requested")
                        .unwrap()
                        .clone();
                    let syn::Stmt::Local(local) = &mut native.stmts[0] else {
                        unreachable!();
                    };
                    *local.init.as_mut().unwrap().expr = syn::parse_quote!(Ok((||#body)()));
                    count += 1;
                }
            }
        }
    }
    assert_eq!(count, 1);
    file.to_token_stream().to_string()
}

fn retained_action_contract(source: &str) -> bool {
    if !outer_post_contract(
        source,
        "PendingScheduledBackupAction < 'controller >",
        "receive",
        "self.check_native()",
        false,
    ) {
        return false;
    }
    let file = syn::parse_file(source).unwrap();
    let fields = |name: &str| {
        file.items
            .iter()
            .find_map(|item| match item {
                syn::Item::Struct(item) if item.ident == name => Some(
                    item.fields
                        .iter()
                        .map(|field| {
                            (
                                field.ident.as_ref().unwrap().to_string(),
                                field.ty.to_token_stream().to_string(),
                                matches!(field.vis, syn::Visibility::Inherited),
                            )
                        })
                        .collect::<Vec<_>>(),
                ),
                _ => None,
            })
            .unwrap()
    };
    if fields("PendingScheduledBackupAction")
        != [
            (
                "controller".into(),
                "& 'controller mut EnrolledProcessRoleOwner".into(),
                true,
            ),
            ("request".into(), "EnrolledCurrentRequest".into(), true),
            ("original".into(), "NativeAcquisition".into(), true),
            ("scope".into(), "AuthorityScope".into(), true),
            ("refused".into(), "bool".into(), true),
            ("retired".into(), "bool".into(), true),
            (
                "transfer_resources".into(),
                "crate :: security_epoch :: native_backup :: PendingTransferResources".into(),
                true,
            ),
        ]
        || fields("RetainedScheduledBackupAction")
            != [
                (
                    "parent".into(),
                    "PendingScheduledBackupAction < 'controller >".into(),
                    true,
                ),
                (
                    "requester".into(),
                    "super :: channel :: AdmittedScheduledBackupRequest".into(),
                    true,
                ),
                (
                    "unavailable".into(),
                    "std :: convert :: Infallible".into(),
                    true,
                ),
            ]
    {
        return false;
    }
    let capture_method = outer_selected_function(source, "capture_scheduled_backup_action");
    if canonical(capture_method.block.stmts[0].to_token_stream()).to_string()
        != fragment("let mut request=controller.begin_current_request()?;")
    {
        return false;
    }
    let capture = canonical(capture_method.block.to_token_stream()).to_string();
    let receive = canonical(
        outer_selected_method(
            source,
            "PendingScheduledBackupAction < 'controller >",
            "receive",
        )
        .block
        .to_token_stream(),
    )
    .to_string();
    let ordered = |body: &str, fragments: &[&str]| {
        let mut offset = 0;
        for statement in fragments {
            let selected = fragment(statement);
            let Some(index) = body[offset..].find(&selected) else {
                return false;
            };
            offset += index + selected.len();
        }
        true
    };
    struct Finishes(Vec<String>);
    impl<'ast> syn::visit::Visit<'ast> for Finishes {
        fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
            if call.method.to_string().starts_with("finish") {
                self.0.push(canonical(call.to_token_stream()).to_string());
            }
            syn::visit::visit_expr_method_call(self, call);
        }
        fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
            if matches!(&*call.func, syn::Expr::Path(path) if path.path.segments.last().is_some_and(|p| p.ident.to_string().starts_with("finish")))
            {
                self.0.push("forbidden associated finish".into());
            }
            syn::visit::visit_expr_call(self, call);
        }
    }
    let mut finishes = Finishes(Vec::new());
    syn::visit::Visit::visit_block(
        &mut finishes,
        &outer_selected_method(
            source,
            "PendingScheduledBackupAction < 'controller >",
            "receive",
        )
        .block,
    );
    ordered(
        &capture,
        &[
            "let mut request = controller.begin_current_request()?;",
            "let mut stage = controller.borrow_current_request(&mut request)?;",
            "let scope=stage.storage()?.scheduled_backup_root_selection()?.scope;",
            "stage.check_for(&scope,NativeRole::EpochController)?;",
            "let original=stage.narrow_io_acquisition(5)?;",
            "let mut pending=PendingScheduledBackupAction { controller,request,original,scope,refused:false,retired:false, transfer_resources:crate::security_epoch::native_backup::PendingTransferResources::capture_data() };",
            "pending.check()?;",
            "Ok(pending)",
        ],
    ) && capture.matches("begin_current_request").count() == 1
        && capture.matches("narrow_io_acquisition").count() == 1
        && ordered(
            &receive,
            &[
                "self.check()?;",
                "self.controller.borrow_current_request(&mut self.request)?;",
                "listener.native.accept(&mut stage,&mut self.original)?;",
                "connection.capture_submit();",
                "pending.prepare_hello(&mut stage, &mut self.original)?;",
                "stage.storage()?.sign_backup_controller_offer(&mut offer)?;",
                "pending.prepare_submit(&mut stage, &mut self.original)",
                "pending.post_submit_all(&mut stage, &mut self.original)",
                "settle_scheduled_backup_posts([requested, posts])",
                "pending.finish_checked()",
                "submitted.observe_issuer(&mut stage,&mut self.original)?;",
                "observed.try_admit_request(&mut stage,&mut self.original)",
                "let checked=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||self.check_native()));",
                "if !matches!(&requested,Ok(Ok(_))) || !matches!(&checked,Ok(Ok(()))) {self.refuse();}",
                "settle(requested,checked)?;",
                "parent:self",
                "retained.check()?;",
                "Ok(retained)",
            ],
        )
        && receive.matches(&fragment("self.check()")).count() == 1
        && receive.matches(&fragment("self.check_native()")).count() == 1
        && receive.matches("borrow_current_request").count() == 1
        && ![
            "begin_current",
            "NativeAcquisition ::",
            "Known",
            "source",
            "upload",
        ]
        .iter()
        .any(|name| receive.contains(name))
        && finishes.0 == [fragment("pending.finish_checked()")]
}

#[test]
fn actual_outer_backup_action_retains_the_saved_request_before_accept_and_never_renews_it() {
    let source = include_str!("scheduled_backup_action.rs");
    assert!(retained_action_contract(source));
    for (from, to) in [
        ("retired: false", "retired: true"),
        (
            "crate::security_epoch::native_backup::PendingTransferResources::capture_data()",
            "replacement_resources()",
        ),
        (
            "transfer_resources: crate::security_epoch::native_backup::PendingTransferResources,",
            "transfer_resources: (),",
        ),
        (
            "request: EnrolledCurrentRequest,",
            "request: NativeOriginalRefusal,",
        ),
        (
            "let mut request = controller.begin_current_request()?;",
            "let mut request = controller.begin_current_stage()?;",
        ),
        (
            "stage.narrow_io_acquisition(5)?",
            "stage.narrow_io_acquisition(10)?",
        ),
        (
            "listener.native.accept(&mut stage, &mut self.original)?",
            "listener.native.accept(&mut stage, &mut NativeAcquisition::capture()?)?",
        ),
        (
            "observed.try_admit_request(&mut stage, &mut self.original)",
            "observed.copy_receipt_data()",
        ),
        (
            "let requester = settle(requested, checked)?;",
            "let requester = unguarded(requested)?;",
        ),
    ] {
        assert_eq!(source.matches(from).count(), 1, "mutation target {from}");
        assert!(
            !retained_action_contract(&source.replacen(from, to, 1)),
            "accepted {from}"
        );
    }
    let replaced = outer_mutate_method(
        source,
        "PendingScheduledBackupAction < 'controller >",
        "receive",
        "self.controller.borrow_current_request(&mut self.request)?",
        "self.controller.borrow_current_request(&mut self.controller.begin_current_request()?)?",
    );
    assert!(!retained_action_contract(&replaced));
    let post = outer_mutate_method(
        source,
        "PendingScheduledBackupAction < 'controller >",
        "receive",
        "|| !matches!(&checked, Ok(Ok(())))",
        "|| false",
    );
    assert!(!retained_action_contract(&post));
    let injected = source.replacen(
        "let connection = listener.native.accept",
        "self.request = self.controller.begin_current_request()?; let connection = listener.native.accept",
        1,
    );
    assert_ne!(injected, source);
    assert!(!retained_action_contract(&injected));
}

#[test]
fn actual_outer_backup_action_drop_refuses_real_shared_inputs_and_exposes_no_finish_or_getter() {
    let source = include_str!("scheduled_backup_action.rs");
    let pending = selected_method(
        source,
        "PendingScheduledBackupAction < 'controller >",
        "refuse",
    );
    assert!(pending.contains(&fragment(
        "self.refused=true; self.original.refuse(); self.request.refuse();"
    )));
    let retained = selected_method(source, "RetainedScheduledBackupAction < '_ >", "refuse");
    assert!(retained.contains(&fragment("self.requester.refuse(); self.parent.refuse();")));
    for (owner, expected) in [
        (
            "PendingScheduledBackupAction < '_ >",
            "{if !self.retired {self.refuse();}}",
        ),
        (
            "RetainedScheduledBackupAction < '_ >",
            "{if !self.parent.retired {self.refuse();}}",
        ),
    ] {
        let function = outer_selected_method(source, owner, "drop");
        assert_eq!(
            canonical(function.block.to_token_stream()).to_string(),
            fragment(expected)
        );
    }
    let post = outer_selected_method(
        source,
        "PendingScheduledBackupAction < 'controller >",
        "check_native",
    );
    assert_eq!(
        canonical(post.block.to_token_stream()).to_string(),
        fragment(
            "{let mut stage=self.controller.borrow_current_request(&mut self.request)?;stage.check_for(&self.scope,NativeRole::EpochController)?;stage.check_serving_acquisition(&mut self.original)}"
        )
    );
    assert!(outer_post_contract(
        source,
        "RetainedScheduledBackupAction < '_ >",
        "check",
        "self.parent.check_native()",
        true
    ));
    let public_apis = |source: &str| {
        let file = syn::parse_file(source).unwrap();
        let mut methods = std::collections::BTreeMap::<String, Vec<String>>::new();
        let mut production = Vec::new();
        let mut parser_data = Vec::new();
        for item in &file.items {
            match item {
                syn::Item::Impl(i) => {
                    for member in &i.items {
                        if let syn::ImplItem::Fn(m) = member
                            && !matches!(m.vis, syn::Visibility::Inherited)
                        {
                            assert!(i.attrs.iter().all(|a| a.path().is_ident("doc")));
                            assert!(m.attrs.iter().all(|a| a.path().is_ident("doc")));
                            methods
                                .entry(i.self_ty.to_token_stream().to_string())
                                .or_default()
                                .push(m.sig.ident.to_string());
                        }
                    }
                }
                syn::Item::Fn(f) if !matches!(f.vis, syn::Visibility::Inherited) => {
                    let only_test = f
                        .attrs
                        .iter()
                        .any(|a| a.meta.to_token_stream().to_string() == "cfg (test)");
                    assert!(f.attrs.iter().all(|a| a.path().is_ident("doc")
                        || (only_test && a.meta.to_token_stream().to_string() == "cfg (test)")));
                    if only_test {
                        parser_data.push(f.sig.ident.to_string());
                    } else {
                        production.push(f.sig.ident.to_string());
                    }
                }
                _ => {}
            }
        }
        for names in methods.values_mut() {
            names.sort();
        }
        production.sort();
        parser_data.sort();
        (methods, production, parser_data)
    };
    let expected = std::collections::BTreeMap::from([
        (
            "PendingScheduledBackupAction < 'controller >".to_owned(),
            vec!["receive".to_owned()],
        ),
        (
            "RetainedScheduledBackupAction < '_ >".to_owned(),
            vec!["check".to_owned(), "source_action_data".to_owned()],
        ),
        (
            "RetainedScheduledBackupAction < 'controller >".to_owned(),
            vec!["capture_and_handoff".to_owned(), "retire".to_owned()],
        ),
        (
            "RootAttemptActionPermit < '_ >".to_owned(),
            vec![
                "check_retained".to_owned(),
                "refuse".to_owned(),
                "require_entry".to_owned(),
            ],
        ),
        (
            "ScheduledBackupOfferLoan < '_ >".to_owned(),
            vec![
                "check_storage".to_owned(),
                "identity_data".to_owned(),
                "post_actor".to_owned(),
                "prepare_data".to_owned(),
                "refuse".to_owned(),
                "retain_data".to_owned(),
            ],
        ),
        (
            "ScheduledBackupRequesterLoan < '_ >".to_owned(),
            vec![
                "capture_ack_attempt_fixed".to_owned(),
                "check".to_owned(),
                "frozen_intent_data".to_owned(),
                "post_issuer_challenge_actor".to_owned(),
                "prepare_controller_source_data".to_owned(),
                "receive_issuer_challenge_fixed".to_owned(),
                "refuse".to_owned(),
                "retain_controller_source_data".to_owned(),
                "send_capture_fixed".to_owned(),
                "send_controller_response_fixed".to_owned(),
                "send_page_fixed".to_owned(),
                "sign_controller_source_fixed".to_owned(),
                "sign_pending".to_owned(),
            ],
        ),
        (
            "ScheduledBackupSocketListener".to_owned(),
            vec!["admit_action".to_owned(), "bind".to_owned()],
        ),
    ]);
    let actual = public_apis(source);
    assert_eq!(actual.0, expected);
    assert_eq!(actual.1, ["capture_scheduled_backup_action"]);
    assert_eq!(actual.2, ["linux_source_body", "linux_source_body_mut"]);
    let extra = format!(
        "{source} impl RetainedScheduledBackupAction<'_> {{pub fn raw_parent(&mut self) {{}}}}"
    );
    assert_ne!(public_apis(&extra).0, expected);
    assert!(!source.contains("unsafe"));
    assert!(!source.contains(".finish("));
}

// A constructor control for the reviewed exception: select both actual fields
// from ONE whole native request, after the SAME owner/request binding check.
fn saved_backup_borrow_contract(owner: &str, frame: &str) -> bool {
    let constructor = outer_selected_method(frame, "EnrolledStageFrame < 'a >", "scheduled_backup");
    let signature: syn::ImplItemFn = syn::parse_quote!(
        pub(super) fn scheduled_backup(request: &'a mut EnrolledCurrentRequest) -> Result<Self> {
            unreachable!()
        }
    );
    super::tests::owned_request_borrow_shape(owner)
        && constructor.vis.to_token_stream().to_string()
            == signature.vis.to_token_stream().to_string()
        && constructor.sig.to_token_stream().to_string()
            == signature.sig.to_token_stream().to_string()
        && canonical(constructor.block.to_token_stream()).to_string()
            == fragment(
                r#"{
            let valid = !request.finished && request.role == NativeRole::EpochController
                && request.acquisition.as_ref().is_some_and(|frame| frame.inner.guard.is_none());
            if !valid {request.refuse(); anyhow::bail!("backup_saved_request_not_available");}
            let EnrolledCurrentRequest {acquisition, finished, ..} = request;
            Ok(Self {source: StageSource::ScheduledBackup {
                frame: acquisition.as_mut().expect("checked saved backup request"), finished,
            }})
        }"#,
            )
        && canonical(
            outer_selected_method(
                owner,
                "EnrolledProcessRoleOwner",
                "borrow_saved_backup_request",
            )
            .block
            .to_token_stream(),
        )
        .to_string()
            == fragment(
                r#"{
            if self.role != NativeRole::EpochController {
                self.refused = true; request.refuse(); anyhow::bail!("backup_saved_request_controller_required");
            }
            let deadline = self.check_saved_request(request)?;
            let acquisition = match EnrolledStageFrame::scheduled_backup(request) {
                Ok(frame) => frame,
                Err(error) => {self.refused = true; return Err(error);}
            };
            let mut stage = EnrolledRoleStage {owner: self, purpose: StagePurpose::CurrentRole, acquisition, deadline};
            stage.check()?;
            Ok(stage)
        }"#,
            )
}

#[test]
fn saved_backup_borrow_cannot_pair_a_foreign_completion_bit_or_skip_native_request_binding() {
    let owner = include_str!("owner.rs");
    let frame = include_str!("owner/request_frame.rs");
    assert!(saved_backup_borrow_contract(owner, frame));
    for (from, to) in [
        ("!request.finished", "true"),
        ("request.role == NativeRole::EpochController", "true"),
        ("frame.inner.guard.is_none()", "true"),
        (
            "let EnrolledCurrentRequest {acquisition, finished, ..} = request;",
            "let EnrolledCurrentRequest {acquisition, finished, ..} = foreign;",
        ),
        (
            "frame: acquisition.as_mut().expect(\"checked saved backup request\"), finished,",
            "frame: acquisition.as_mut().expect(\"checked saved backup request\"), finished: &mut unrelated,",
        ),
    ] {
        let changed = outer_mutate_method(
            frame,
            "EnrolledStageFrame < 'a >",
            "scheduled_backup",
            from,
            to,
        );
        assert!(
            !saved_backup_borrow_contract(owner, &changed),
            "whole-request mutant {from}"
        );
    }
    for (from, to) in [
        ("self.check_local()?;", ""),
        ("Rc::ptr_eq(&original, &self.identity)", "true"),
        ("request.incarnation == self.incarnation", "true"),
        ("request.role == self.role", "true"),
        ("request.process == std::process::id()", "true"),
        ("request.thread == std::thread::current().id()", "true"),
        (
            "request.original_mut()?.interval_data()?",
            "NativeAcquisition::begin(5)?.interval_data()?",
        ),
    ] {
        let changed = outer_mutate_method(
            owner,
            "EnrolledProcessRoleOwner",
            "check_saved_request",
            from,
            to,
        );
        assert!(
            !saved_backup_borrow_contract(&changed, frame),
            "shared binding mutant {from}"
        );
    }
    for (from, to) in [
        ("self.role != NativeRole::EpochController", "false"),
        ("self.check_saved_request(request)?", "unrelated()?"),
        (
            "EnrolledStageFrame::scheduled_backup(request)",
            "EnrolledStageFrame::scheduled_backup(foreign)",
        ),
        (
            "StagePurpose::CurrentRole",
            "StagePurpose::StorageBootstrap",
        ),
        ("stage.check()?;", ""),
    ] {
        let changed = outer_mutate_method(
            owner,
            "EnrolledProcessRoleOwner",
            "borrow_saved_backup_request",
            from,
            to,
        );
        assert!(
            !saved_backup_borrow_contract(&changed, frame),
            "native borrow mutant {from}"
        );
    }
}

fn nonretiring_saved_backup_binding_contract(owner: &str, frame: &str, outer: &str) -> bool {
    let actual = outer_selected_function(owner, "check_saved_backup_original_binding");
    let expected: syn::ItemFn = syn::parse_quote! {
        pub(in crate::security_epoch) fn check_saved_backup_original_binding(
            stage: &mut EnrolledRoleStage<'_>, original: &mut NativeAcquisition,
        ) -> Result<()> {
            let requested = (|| {
                ensure!(stage.purpose == StagePurpose::CurrentRole
                    && stage.owner.role == NativeRole::EpochController,
                    "backup_saved_request_binding_role_or_purpose");
                stage.acquisition.require_saved_backup_original(original)
            })();
            if requested.is_err() {stage.refuse(); original.refuse(); stage.owner.refused = true;}
            requested
        }
    };
    let mode = outer_selected_method(
        frame,
        "EnrolledStageFrame < 'a >",
        "require_saved_backup_original",
    );
    let expected_mode: syn::ImplItemFn = syn::parse_quote! {
        pub(super) fn require_saved_backup_original(&mut self, original: &mut NativeAcquisition) -> Result<()> {
            let requested = match &mut self.source {
                StageSource::ScheduledBackup {frame, finished} if !**finished => {
                    frame.require_backup_original(original)
                }
                _ => Err(anyhow::anyhow!("backup_saved_request_binding_required")),
            };
            if requested.is_err() {self.refuse(); original.refuse();}
            requested
        }
    };
    let entry = outer_selected_method(
        outer,
        "ScheduledBackupCaptureAttempt < 'controller , '_ >",
        "capture_fixed",
    );
    let Some(syn::Expr::Block(operation)) = entry
        .block
        .stmts
        .first()
        .and_then(|statement| outer_caught_expression(statement, "requested"))
    else {
        return false;
    };
    let expected_entry: syn::Block = syn::parse_quote!({
        let intent = self
            .action
            .requester
            .frozen_intent_data(current, &mut self.action.parent.original)?;
        let action = self
            .action
            .requester
            .source_action_data(current, &mut self.action.parent.original)?;
        super::owner::check_saved_backup_original_binding(
            current,
            &mut self.action.parent.original,
        )?;
        let original = std::ptr::from_ref(&self.action.parent.original);
    });
    let entry_matches = operation.block.stmts.get(3..7).is_some_and(|actual| {
        actual
            .iter()
            .map(|statement| canonical(statement.to_token_stream()).to_string())
            .collect::<Vec<_>>()
            == expected_entry
                .stmts
                .iter()
                .map(|statement| canonical(statement.to_token_stream()).to_string())
                .collect::<Vec<_>>()
    });
    let entry = entry.block.to_token_stream().to_string();
    canonical(actual.sig.to_token_stream()).to_string()
        == canonical(expected.sig.to_token_stream()).to_string()
        && canonical(actual.vis.to_token_stream()).to_string()
            == canonical(expected.vis.to_token_stream()).to_string()
        && canonical(actual.block.to_token_stream()).to_string()
            == canonical(expected.block.to_token_stream()).to_string()
        && canonical(mode.vis.to_token_stream()).to_string()
            == canonical(expected_mode.vis.to_token_stream()).to_string()
        && canonical(mode.sig.to_token_stream()).to_string()
            == canonical(expected_mode.sig.to_token_stream()).to_string()
        && canonical(mode.block.to_token_stream()).to_string()
            == canonical(expected_mode.block.to_token_stream()).to_string()
        && saved_backup_retirement_contract(owner, frame, outer)
        && entry_matches
        && entry.matches("check_saved_backup_original_binding").count() == 1
}

#[test]
fn actual_entry_binding_is_not_completion_and_final_retirement_rechecks_the_same_bounds() {
    let owner = include_str!("owner.rs");
    let frame = include_str!("owner/request_frame.rs");
    let outer = include_str!("scheduled_backup_action.rs");
    assert!(nonretiring_saved_backup_binding_contract(
        owner, frame, outer
    ));
    for (from, to) in [
        ("stage.purpose == StagePurpose::CurrentRole", "true"),
        ("stage.owner.role == NativeRole::EpochController", "true"),
        (
            "stage.acquisition.require_saved_backup_original(original)",
            "stage.acquisition.require_saved_backup_original(&mut foreign)",
        ),
        ("stage.refuse();", ""),
        ("original.refuse();", ""),
        ("stage.owner.refused = true;", ""),
        ("Result<()>", "Result<NativeOriginalRefusal>"),
    ] {
        let mut file = syn::parse_file(owner).unwrap();
        let mut functions = 0;
        for item in &mut file.items {
            if let syn::Item::Fn(function) = item
                && function.sig.ident == "check_saved_backup_original_binding"
            {
                let mut targets = 0;
                *function = syn::parse2(outer_replace_tokens(
                    function.to_token_stream(),
                    &from.parse().unwrap(),
                    &to.parse().unwrap(),
                    &mut targets,
                ))
                .unwrap();
                assert_eq!(targets, 1);
                functions += 1;
            }
        }
        assert_eq!(functions, 1);
        assert!(
            !nonretiring_saved_backup_binding_contract(
                &file.to_token_stream().to_string(),
                frame,
                outer
            ),
            "binding {from}"
        );
    }
    for (from, to) in [
        ("if !**finished", "if true"),
        (
            "frame.require_backup_original(original)",
            "{ **finished = true; frame.require_backup_original(original) }",
        ),
        (
            "frame.require_backup_original(original)",
            "frame.require_backup_original(&mut foreign)",
        ),
        (
            "_ => Err(anyhow::anyhow!(\"backup_saved_request_binding_required\"))",
            "_ => Ok(())",
        ),
        (
            "_ => Err(anyhow::anyhow!(\"backup_saved_request_binding_required\"))",
            "StageSource::App { .. } => Ok(()), _ => Err(anyhow::anyhow!(\"backup_saved_request_binding_required\"))",
        ),
        (
            "_ => Err(anyhow::anyhow!(\"backup_saved_request_binding_required\"))",
            "StageSource::Request(_) => Ok(()), _ => Err(anyhow::anyhow!(\"backup_saved_request_binding_required\"))",
        ),
        ("self.refuse();", ""),
        ("original.refuse();", ""),
    ] {
        let changed = outer_mutate_method(
            frame,
            "EnrolledStageFrame < 'a >",
            "require_saved_backup_original",
            from,
            to,
        );
        assert!(
            !nonretiring_saved_backup_binding_contract(owner, &changed, outer),
            "mode {from}"
        );
    }
    for (from, to) in [
        (
            "super::owner::check_saved_backup_original_binding(current, &mut self.action.parent.original,)?;",
            "",
        ),
        (
            "super::owner::check_saved_backup_original_binding(current, &mut self.action.parent.original,)?;",
            "super::owner::check_saved_backup_original_binding(current, &mut foreign,)?;",
        ),
    ] {
        let changed = outer_mutate_method(
            outer,
            "ScheduledBackupCaptureAttempt < 'controller , '_ >",
            "capture_fixed",
            from,
            to,
        );
        assert!(!nonretiring_saved_backup_binding_contract(
            owner, frame, &changed
        ));
    }
}

fn saved_backup_retirement_contract(owner: &str, frame: &str, outer: &str) -> bool {
    let terminal = canonical(
        outer_selected_function(owner, "retire_saved_backup_original")
            .block
            .to_token_stream(),
    )
    .to_string();
    let saved = canonical(
        outer_selected_method(frame, "EnrolledStageFrame < 'a >", "retire_saved_backup")
            .block
            .to_token_stream(),
    )
    .to_string();
    let owner = canonical(
        outer_selected_method(owner, "EnrolledCurrentRequest", "retire_scheduled_backup")
            .block
            .to_token_stream(),
    )
    .to_string();
    let binding = canonical(
        outer_selected_method(frame, "EnrolledRequestFrame", "require_backup_original")
            .block
            .to_token_stream(),
    )
    .to_string();
    let frame = canonical(
        outer_selected_method(frame, "EnrolledRequestFrame", "retire_scheduled_backup")
            .block
            .to_token_stream(),
    )
    .to_string();
    let outer = canonical(
        outer_selected_method(
            outer,
            "RetainedScheduledBackupAction < 'controller >",
            "retire",
        )
        .block
        .to_token_stream(),
    )
    .to_string();
    // Exact actual finalizer tail: no post, cleanup, allocation or callback can
    // be inserted after the real saved-request retirement by keeping a token.
    outer
        == fragment(
            "{self.check()?; self.parent.request.retire_scheduled_backup(self.parent.controller, &mut self.parent.original)?; self.parent.retired=true; Ok(RetiredScheduledBackupAction {_action:self})}",
        )
        && owner
            == fragment(
                r#"{
            let requested = (|| {
                let mut stage = owner.borrow_saved_backup_request(self)?;
                retire_saved_backup_original(&mut stage, original)
            })();
            if requested.is_err() {self.refuse(); original.refuse(); owner.refused = true;}
            requested
        }"#,
            )
        && terminal
            == fragment(
                r#"{
            let requested = (|| {
                stage.require_current_role()?;
                ensure!(stage.owner.role == NativeRole::EpochController, "backup_retirement_controller_required");
                stage.check_serving_acquisition(original)?;
                #[cfg(not(target_os = "linux"))]
                anyhow::bail!("backup_retirement_platform_unsupported");
                #[cfg(target_os = "linux")]
                {stage.acquisition.retire_saved_backup(&mut stage.owner.clock, original)}
            })();
            if requested.is_err() {stage.refuse(); original.refuse(); stage.owner.refused = true;}
            requested
        }"#,
            )
        && saved
            == fragment(
                r#"{
            let requested = match &mut self.source {
                StageSource::ScheduledBackup {frame, finished} if !**finished => {
                    let retired = frame.retire_scheduled_backup(clock, original);
                    if retired.is_ok() {**finished = true;}
                    retired
                }
                _ => Err(anyhow::anyhow!("backup_saved_request_retirement_required")),
            };
            if requested.is_err() {self.refuse(); original.refuse(); clock.refuse();}
            requested
        }"#,
            )
        && frame
            == fragment(
                r#"{
            let requested = (|| {
                self.require_backup_original(original)?;
                clock.retire_checked(original)
            })();
            if requested.is_err() {self.refuse(); original.refuse(); clock.refuse();}
            requested
        }"#,
            )
        && binding
            == fragment(
                r#"{
            let requested = (|| {
                ensure!(self.inner.guard.is_none(), "backup_retirement_protected_guard_present");
                self.inner.original.retained_refusal().require_same(&original.retained_refusal())?;
                let (domain, origin, deadline, _) = self.inner.original.historical_interval_observation();
                let (backup_domain, backup_origin, backup_deadline, _) = original.historical_interval_observation();
                ensure!(domain == backup_domain && origin == backup_origin && backup_deadline <= deadline
                    && backup_deadline.checked_sub(origin).is_some_and(|limit| limit <= Duration::from_secs(5)),
                    "backup_retirement_original_changed");
                Ok(())
            })();
            if requested.is_err() {self.refuse(); original.refuse();}
            requested
        }"#,
            )
}

#[test]
fn actual_saved_backup_retirement_keeps_the_whole_parent_and_final_narrowed_sample() {
    let owner = include_str!("owner.rs");
    let frame = include_str!("owner/request_frame.rs");
    let outer = include_str!("scheduled_backup_action.rs");
    assert!(saved_backup_retirement_contract(owner, frame, outer));
    // Preserve each old semantic cut at its ACTUAL new boundary: the whole
    // saved owner, same-stage role/original checks, then the exact final clock.
    for (from, to) in [
        (
            "owner.borrow_saved_backup_request(self)?",
            "owner.begin_current_role_stage()?",
        ),
        (
            "retire_saved_backup_original(&mut stage, original)",
            "retire_saved_backup_original(&mut stage, foreign)",
        ),
        ("original.refuse();", ""),
    ] {
        let changed = outer_mutate_method(
            owner,
            "EnrolledCurrentRequest",
            "retire_scheduled_backup",
            from,
            to,
        );
        assert!(
            !saved_backup_retirement_contract(&changed, frame, outer),
            "owner mutant {from}"
        );
    }
    for (from, to) in [
        ("stage.require_current_role()?;", ""),
        ("stage.owner.role == NativeRole::EpochController", "true"),
        ("stage.check_serving_acquisition(original)?;", ""),
        (
            "stage.acquisition.retire_saved_backup(&mut stage.owner.clock, original)",
            "stage.acquisition.retire_saved_backup(&mut stage.owner.clock, foreign)",
        ),
        ("original.refuse();", ""),
    ] {
        let mut file = syn::parse_file(owner).unwrap();
        let mut count = 0;
        for item in &mut file.items {
            if let syn::Item::Fn(function) = item
                && function.sig.ident == "retire_saved_backup_original"
            {
                let mut targets = 0;
                *function = syn::parse2(outer_replace_tokens(
                    function.to_token_stream(),
                    &from.parse().unwrap(),
                    &to.parse().unwrap(),
                    &mut targets,
                ))
                .unwrap();
                assert_eq!(targets, 1);
                count += 1;
            }
        }
        assert_eq!(count, 1);
        let changed = file.to_token_stream().to_string();
        assert!(
            !saved_backup_retirement_contract(&changed, frame, outer),
            "stage mutant {from}"
        );
    }
    for (from, to) in [
        ("if !**finished", "if true"),
        ("**finished = true;", ""),
        ("retired.is_ok()", "true"),
        (
            "let retired = frame.retire_scheduled_backup(clock, original);",
            "**finished = true; let retired = frame.retire_scheduled_backup(clock, original);",
        ),
        ("frame.retire_scheduled_backup(clock, original)", "Ok(())"),
        ("self.refuse();", ""),
        ("original.refuse();", ""),
        ("clock.refuse();", ""),
    ] {
        let changed = outer_mutate_method(
            frame,
            "EnrolledStageFrame < 'a >",
            "retire_saved_backup",
            from,
            to,
        );
        assert!(
            !saved_backup_retirement_contract(owner, &changed, outer),
            "saved-mode mutant {from}"
        );
    }
    for (from, to) in [
        ("self.inner.guard.is_none()", "true"),
        (
            ".require_same(&original.retained_refusal())?",
            ".require_same(&self.inner.original.retained_refusal())?",
        ),
        ("domain == backup_domain", "true"),
        ("origin == backup_origin", "true"),
        ("backup_deadline <= deadline", "true"),
        ("Duration::from_secs(5)", "Duration::from_secs(30)"),
        ("self.refuse();", ""),
        ("original.refuse();", ""),
    ] {
        let changed = outer_mutate_method(
            frame,
            "EnrolledRequestFrame",
            "require_backup_original",
            from,
            to,
        );
        assert!(
            !saved_backup_retirement_contract(owner, &changed, outer),
            "frame mutant {from}"
        );
    }
    for (from, to) in [
        ("self.require_backup_original(original)?;", ""),
        (
            "self.require_backup_original(original)?;",
            "self.require_backup_original(&mut foreign)?;",
        ),
        (
            "clock.retire_checked(original)",
            "clock.retire_checked(&mut self.inner.original)",
        ),
        ("clock.refuse();", ""),
        ("self.refuse();", ""),
        ("original.refuse();", ""),
    ] {
        let changed = outer_mutate_method(
            frame,
            "EnrolledRequestFrame",
            "retire_scheduled_backup",
            from,
            to,
        );
        assert!(
            !saved_backup_retirement_contract(owner, &changed, outer),
            "final frame mutant {from}"
        );
    }
    for (from, to) in [
        ("self.check()?;", ""),
        ("&mut self.parent.original", "&mut foreign"),
        ("self.parent.retired=true;", ""),
        (
            "Ok(RetiredScheduledBackupAction {_action:self})",
            "{drop(self); Ok(unrelated)}",
        ),
        (
            "self.parent.retired=true;",
            "self.parent.check_native()?; self.parent.retired=true;",
        ),
    ] {
        let changed = outer_mutate_method(
            outer,
            "RetainedScheduledBackupAction < 'controller >",
            "retire",
            from,
            to,
        );
        assert!(
            !saved_backup_retirement_contract(owner, frame, &changed),
            "outer mutant {from}"
        );
    }
    let parsed = syn::parse_file(outer).unwrap();
    let hold = parsed
        .items
        .iter()
        .find_map(|item| match item {
            syn::Item::Struct(item) if item.ident == "RetiredScheduledBackupAction" => Some(item),
            _ => None,
        })
        .unwrap();
    assert_eq!(hold.fields.len(), 1);
    assert_eq!(
        hold.fields
            .iter()
            .next()
            .unwrap()
            .ty
            .to_token_stream()
            .to_string(),
        "RetainedScheduledBackupAction < 'controller >"
    );
    assert!(
        hold.fields
            .iter()
            .all(|field| matches!(field.vis, syn::Visibility::Inherited))
    );
    assert!(!parsed.items.iter().any(|item| matches!(item, syn::Item::Impl(item) if item.self_ty.to_token_stream().to_string().starts_with("RetiredScheduledBackupAction"))));
}

fn backup_disposal_contract(clock: &str, frame: &str, socket: &str) -> bool {
    let body = |source: &str, owner: &str, name: &str| {
        canonical(
            outer_selected_method(source, owner, name)
                .block
                .to_token_stream(),
        )
        .to_string()
    };
    body(clock, "NativeOriginalRefusal", "refuse_abandoned_backup") == fragment(
        "{let observed=self.observation.get(); if observed.retired_at.is_none() || observed.refused || self.connection_observation.as_ref().is_some_and(|shared| shared.get().refused) {self.refuse();}}")
        && body(frame, "BackupSubmitOriginal", "refuse_on_abandonment") == fragment("{self.original.refuse_abandoned_backup();}")
        && body(frame, "BackupSubmitOriginal", "refuse") == fragment("{self.original.refuse();}")
        && body(socket, "CompletedBackupObservationChannel", "drop") == fragment("{self.refuse_on_abandonment();}")
        && body(socket, "ObservedScheduledBackupSubmit", "drop") == fragment("{self.refuse_on_abandonment();}")
        && body(socket, "AdmittedScheduledBackupRequest", "drop") == fragment("{self.refused=true; self.issuer_receive.refuse(); self.observation.refuse_on_abandonment(); if let Some(ack)=&mut self.ack {ack.refuse();}}")
        && body(socket, "CompletedBackupObservationChannel", "refuse_on_abandonment") == fragment("{self.original.refuse_on_abandonment(); self.channel.refuse();}")
        && body(socket, "ObservedScheduledBackupSubmit", "refuse_on_abandonment") == fragment("{
            self.refused=true; self.submit.refused=true; self.submit.original.refuse_on_abandonment();
            if let Some(original)=&self.submit.connection.original {original.refuse_on_abandonment();}
            self.submit.sender.refuse(); self.submit.hello_sender.refuse();
            self.submit.connection.refused.set(true); self.channel.refuse_on_abandonment();}")
        // Explicit failure propagation is deliberately NOT retirement cleanup.
        && body(socket, "CompletedBackupObservationChannel", "refuse") == fragment("{self.original.refuse(); self.channel.refuse();}")
        && body(socket, "ObservedScheduledBackupSubmit", "refuse") == fragment("{self.refused=true; self.submit.refuse(); self.channel.refuse();}")
        && body(socket, "AdmittedScheduledBackupRequest", "refuse") == fragment("{self.refused=true; self.issuer_receive.refuse(); self.observation.refuse(); if let Some(ack)=&mut self.ack {ack.refuse();}}")
        && body(clock, "NativeOriginalRefusal", "refuse") == fragment("{self.observation.set(OriginalObservation {refused:true,..self.observation.get()}); if let Some(shared)=&self.connection_observation {shared.set(OriginalObservation {refused:true,..shared.get()});}}")
}

#[test]
fn actual_backup_destructors_use_only_negative_cleanup_and_never_weaken_explicit_refusal() {
    let clock = include_str!("../native_clock.rs");
    let frame = include_str!("owner/request_frame.rs");
    let socket = include_str!("channel/scheduled_backup.rs");
    assert!(backup_disposal_contract(clock, frame, socket));
    for (from, to) in [
        ("observed.retired_at.is_none()", "false"),
        ("|| observed.refused", ""),
        (
            "|| self.connection_observation.as_ref().is_some_and(|shared| shared.get().refused)",
            "",
        ),
        ("self.refuse();", ""),
    ] {
        let changed = outer_mutate_method(
            clock,
            "NativeOriginalRefusal",
            "refuse_abandoned_backup",
            from,
            to,
        );
        assert!(
            !backup_disposal_contract(&changed, frame, socket),
            "cleanup mutant {from}"
        );
    }
    for owner in [
        "CompletedBackupObservationChannel",
        "ObservedScheduledBackupSubmit",
        "AdmittedScheduledBackupRequest",
    ] {
        let changed = outer_mutate_method(socket, owner, "drop", "refuse_on_abandonment", "refuse");
        assert!(
            !backup_disposal_contract(clock, frame, &changed),
            "Drop mutant {owner}"
        );
    }
    for method in ["drop", "refuse"] {
        let changed = outer_mutate_method(
            socket,
            "AdmittedScheduledBackupRequest",
            method,
            "if let Some(ack)=&mut self.ack {ack.refuse();}",
            "",
        );
        assert!(
            !backup_disposal_contract(clock, frame, &changed),
            "retained ACK negative duty: {method}"
        );
    }
    for (owner, from, to) in [
        (
            "CompletedBackupObservationChannel",
            "self.original.refuse();",
            "self.original.refuse_on_abandonment();",
        ),
        (
            "ObservedScheduledBackupSubmit",
            "self.channel.refuse();",
            "self.channel.refuse_on_abandonment();",
        ),
        (
            "AdmittedScheduledBackupRequest",
            "self.observation.refuse();",
            "self.observation.refuse_on_abandonment();",
        ),
    ] {
        let changed = outer_mutate_method(socket, owner, "refuse", from, to);
        assert!(
            !backup_disposal_contract(clock, frame, &changed),
            "explicit mutant {owner}"
        );
    }
    let changed = outer_mutate_method(
        frame,
        "BackupSubmitOriginal",
        "refuse",
        "self.original.refuse();",
        "self.original.refuse_abandoned_backup();",
    );
    assert!(!backup_disposal_contract(clock, &changed, socket));
    let changed = outer_mutate_method(
        socket,
        "ObservedScheduledBackupSubmit",
        "refuse_on_abandonment",
        "self.submit.original.refuse_on_abandonment();",
        "",
    );
    assert!(!backup_disposal_contract(clock, frame, &changed));
    let changed = outer_mutate_method(
        socket,
        "ObservedScheduledBackupSubmit",
        "refuse_on_abandonment",
        "if let Some(original)=&self.submit.connection.original {original.refuse_on_abandonment();}",
        "",
    );
    assert!(!backup_disposal_contract(clock, frame, &changed));
    let changed = outer_mutate_method(
        socket,
        "CompletedBackupObservationChannel",
        "refuse_on_abandonment",
        "self.original.refuse_on_abandonment();",
        "",
    );
    assert!(!backup_disposal_contract(clock, frame, &changed));
}

#[test]
fn actual_outer_backup_primary_panic_cannot_skip_either_independent_native_post() {
    let source = include_str!("scheduled_backup_action.rs");
    for (owner, name, post, unit) in [
        (
            "PendingScheduledBackupAction < 'controller >",
            "receive",
            "self.check_native()",
            false,
        ),
        (
            "RetainedScheduledBackupAction < '_ >",
            "check",
            "self.parent.check_native()",
            true,
        ),
    ] {
        assert!(outer_post_contract(source, owner, name, post, unit));
        assert!(!outer_post_contract(
            &outer_bypass_primary_catch(source, owner, name),
            owner,
            name,
            post,
            unit
        ));
        let removed = outer_mutate_method(source, owner, name, post, "Ok(())");
        assert!(!outer_post_contract(&removed, owner, name, post, unit));
        let guard = outer_mutate_method(
            source,
            owner,
            name,
            "|| !matches!(&checked, Ok(Ok(())))",
            "|| false",
        );
        assert!(!outer_post_contract(&guard, owner, name, post, unit));
    }
    assert!(outer_retained_contract(source));
    let retained = outer_selected_method(source, "RetainedScheduledBackupAction < '_ >", "check");
    let body = outer_caught_expression(&retained.block.stmts[0], "requested").unwrap();
    assert_eq!(
        canonical(body.to_token_stream()).to_string(),
        fragment(
            "{self.parent.check()?;let mut stage=self.parent.controller.borrow_current_request(&mut self.parent.request)?;self.requester.check(&mut stage,&mut self.parent.original)}"
        )
    );
    assert_eq!(
        canonical(retained.block.stmts.last().unwrap().to_token_stream()).to_string(),
        fragment("settle(requested,checked)")
    );
    let removed = outer_mutate_method(
        source,
        "RetainedScheduledBackupAction < '_ >",
        "check",
        "self.requester.check(&mut stage,&mut self.parent.original)",
        "Ok(())",
    );
    assert!(!outer_retained_contract(&removed));
    let settlement = outer_mutate_method(
        source,
        "RetainedScheduledBackupAction < '_ >",
        "check",
        "settle(requested,checked)",
        "Ok(())",
    );
    assert!(!outer_retained_contract(&settlement));
    let actual = outer_selected_method(&removed, "RetainedScheduledBackupAction < '_ >", "check");
    assert_ne!(
        canonical(
            outer_caught_expression(&actual.block.stmts[0], "requested")
                .unwrap()
                .to_token_stream()
        )
        .to_string(),
        canonical(body.to_token_stream()).to_string()
    );
}

#[test]
fn actual_backup_listener_captures_the_saved_action_before_accept_and_forwards_same_resource() {
    let source = include_str!("scheduled_backup_action.rs");
    let method = outer_selected_method(source, "ScheduledBackupSocketListener", "admit_action");
    let expected = fragment(
        "{let pending=capture_scheduled_backup_action(controller)?;pending.receive(self)}",
    );
    assert_eq!(
        canonical(method.block.to_token_stream()).to_string(),
        expected
    );
    let changed = outer_mutate_method(
        source,
        "ScheduledBackupSocketListener",
        "admit_action",
        "pending.receive(self)",
        "pending.receive(foreign)",
    );
    assert_ne!(
        canonical(
            outer_selected_method(&changed, "ScheduledBackupSocketListener", "admit_action")
                .block
                .to_token_stream()
        )
        .to_string(),
        expected
    );
}

fn job_sender_custody_contract(methods: &std::collections::BTreeMap<(&str, &str), String>) -> bool {
    let ordered = |text: &str, required: &[&str]| {
        let mut tail = text;
        for required in required {
            let needle = fragment(required);
            let Some((_, next)) = tail.split_once(&needle) else {
                return false;
            };
            tail = next;
        }
        true
    };
    let receive = &methods[&("ScheduledJobSender", "receive")];
    let prepare = &format!(
        "{} {}",
        methods[&("PendingJobSender", "prepare")],
        methods[&("PendingJobSender", "prepare_actor")]
    );
    let post = &methods[&("PendingJobSender", "post_retained")];
    let process = &methods[&("PendingJobSender", "post_process")];
    let connector = &methods[&("PendingJobSender", "post_connector")];
    let input = &methods[&("PendingJobSender", "post_connector_input")];
    let refusal = &methods[&("PendingJobSender", "refuse")];
    let drop = &methods[&("PendingJobSender", "drop")];
    let checked = &methods[&("PendingJobSender", "require_checked")];
    let transfer = &methods[&("PendingJobSender", "move_checked")];
    ordered(
        receive,
        &[
            "let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { pending.prepare(received, expected_code, original) }));",
            "let posts = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { pending.post_retained(original) }));",
            "if !matches!(&requested, Ok(Ok(()))) || !matches!(&posts, Ok(Ok(()))) { pending.refuse(); original.refuse(); }",
            "settle_scheduled_backup_posts([requested, posts])",
            "Err(panic) => std::panic::resume_unwind(panic)",
            "let ready = pending.require_checked();",
            "if ready.is_err() { pending.refuse(); original.refuse(); }",
            "ready?; Ok(pending.move_checked())",
        ],
    ) && receive
        .matches(&fragment("std::panic::catch_unwind"))
        .count()
        == 2
        && ordered(
            post,
            &[
                "let socket_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.post_socket(original)));",
                "let proc_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { self.post_proc(original).map(|_| ()) }));",
                "let process_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { self.post_process(original).map(|_| ()) }));",
                "let connector_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { self.post_connector(original).map(|_| ()) }));",
                "let raw_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { self.post_connector_input(original).map(|_| ()) }));",
                "let packet_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match &self.packet { Some(packet) => super::live_borrowed(packet.process.as_fd(), original), None => Ok(()), }));",
                "let courier_input_post = std::panic::catch_unwind",
                "pidfs_data(input.as_fd(), original).map(|_| ())",
                "settle_scheduled_backup_posts([socket_post, proc_post, process_post, connector_post, raw_post, packet_post, courier_input_post])",
                "if !matches!(&posts, Ok(Ok(()))) { self.refuse(); original.refuse(); }",
                "Err(panic) => std::panic::resume_unwind(panic)",
            ],
        )
        && post.matches(&fragment("std::panic::catch_unwind")).count() == 7
        && ordered(
            prepare,
            &[
                "self.progress == SenderProgress::Captured",
                "self.progress = SenderProgress::Preparing;",
                "self.packet = Some(received);",
                "let received = self.packet.as_ref().expect(\"installed actual sender packet\");",
                "received.credentials.user == 10001 && received.credentials.group == 10001",
                "self.prepare_actor(expected_code, original)",
                "self.proc = Some(require_proc_view(original)?);",
                "self.process = Some",
                "if let Some(packet) = self.packet.take()",
                "MessageProcess::receive(packet, expected_code, original, &costs)?",
                "let credentials = nix::sys::socket::getsockopt",
                "self.connector_input = Some(File::from(nix::sys::socket::getsockopt(&self.socket, nix::sys::socket::sockopt::PeerPidfd)?));",
                "require_pidfd",
                "self.connector = Some(self.process.as_mut().expect(\"installed actual sender\").retain_message_anchor(original, &costs)?);",
                "self.connector.as_mut().expect(\"installed actual connector\").pidfd = self.connector_input.take().expect(\"checked actual connector input\");",
                "MessageProcess::check_same_actor",
                "let cookie = rustix::net::sockopt::socket_cookie(&self.socket)?;",
                "self.sender = Some(ScheduledJobSender { process, connector, socket: Rc::clone(&self.socket), proc, cookie, refused: false });",
                "self.sender.as_mut().expect(\"installed whole actual sender\").check(original)?;",
                "self.progress = SenderProgress::Checked;",
            ],
        )
        && methods[&("PendingJobSender", "prepare")]
            .matches(&fragment("self.prepare_actor(expected_code, original)"))
            .count()
            == 1
        && prepare.contains(&fragment("self.packet.take()"))
        && [(process, "process"), (connector, "connector")]
            .iter()
            .all(|(text, field)| {
                text.contains(&fragment(&format!(
                    "Some(sender) => Some(&mut sender.{field})"
                ))) && text.contains(&fragment(&format!("None => self.{field}.as_mut()")))
                    && ordered(
                        text,
                        &[
                            "return Ok(SenderPostData::NotEntered)",
                            "actor.check_identity(original, &HashCosts::disabled())?;",
                            "Ok(SenderPostData::ActorChecked)",
                        ],
                    )
            })
        && input.contains(&fragment("require_pidfd(proc, input, pid, original)?;"))
        && input.contains(&fragment("SenderPostData::NotEntered"))
        && [
            "self.progress = SenderProgress::Refused;",
            "sender.refuse();",
            "sender.process.refused = true;",
            "sender.connector.refused = true;",
            "process.refused = true;",
            "connector.refused = true;",
        ]
        .iter()
        .all(|needle| refusal.contains(&fragment(needle)))
        && drop.contains(&fragment(
            "if self.progress != SenderProgress::Transferred { self.refuse(); }",
        ))
        && [
            "self.progress == SenderProgress::Checked",
            "self.sender.is_some()",
            "self.process.is_none()",
            "self.connector.is_none()",
            "self.connector_input.is_none()",
            "self.proc.is_none()",
            "self.courier_message_input.is_none()",
            "self.courier_message_visibility.is_none()",
        ]
        .iter()
        .all(|needle| checked.contains(&fragment(needle)))
        && ordered(
            transfer,
            &[
                "self.progress = SenderProgress::Transferred;",
                "self.sender.take().expect(\"prevalidated actual sender whole\")",
            ],
        )
        && ![receive, prepare, transfer]
            .iter()
            .any(|text| text.contains(&fragment("NativeAcquisition::begin")))
}

#[test]
fn actual_job_sender_installs_each_admitted_owner_before_later_work_and_posts_before_disposal() {
    let source = include_str!("process/backup_anchor.rs");
    let methods: std::collections::BTreeMap<_, _> = [
        ("ScheduledJobSender", "receive"),
        ("PendingJobSender", "post_retained"),
        ("PendingJobSender", "prepare"),
        ("PendingJobSender", "prepare_actor"),
        ("PendingJobSender", "post_process"),
        ("PendingJobSender", "post_connector"),
        ("PendingJobSender", "post_connector_input"),
        ("PendingJobSender", "refuse"),
        ("PendingJobSender", "drop"),
        ("PendingJobSender", "require_checked"),
        ("PendingJobSender", "move_checked"),
    ]
    .into_iter()
    .map(|(owner, name)| ((owner, name), selected_method(source, owner, name)))
    .collect();
    assert!(job_sender_custody_contract(&methods));
    // Mutate the actual parsed method tokens. Canonical comparison omits commas
    // (including formatter-only trailing commas), so mutants are never reparsed.
    for (owner, method, from, to) in [
        (
            "PendingJobSender",
            "prepare",
            "self.prepare_actor(expected_code, original)",
            "Ok(())",
        ),
        (
            "PendingJobSender",
            "post_retained",
            "self.post_proc(original).map(|_| ())",
            "Ok(())",
        ),
        (
            "PendingJobSender",
            "post_retained",
            "self.post_process(original).map(|_| ())",
            "Ok(())",
        ),
        (
            "PendingJobSender",
            "post_retained",
            "self.post_connector(original).map(|_| ())",
            "Ok(())",
        ),
        (
            "PendingJobSender",
            "post_retained",
            "self.post_connector_input(original).map(|_| ())",
            "Ok(())",
        ),
        (
            "ScheduledJobSender",
            "receive",
            "if !matches!(&requested, Ok(Ok(()))) || !matches!(&posts, Ok(Ok(()))) { pending.refuse(); original.refuse(); }",
            "if !matches!(&requested, Ok(Ok(()))) || !matches!(&posts, Ok(Ok(()))) { pending.refuse(); }",
        ),
        (
            "PendingJobSender",
            "prepare_actor",
            "self.process = Some",
            "let process = Some",
        ),
        (
            "PendingJobSender",
            "prepare_actor",
            "self.connector = Some(self.process.as_mut().expect(\"installed actual sender\").retain_message_anchor(original, &costs)?);",
            "let connector = self.process.as_mut().expect(\"installed actual sender\").retain_message_anchor(original, &costs)?;",
        ),
        (
            "PendingJobSender",
            "prepare_actor",
            "self.sender.as_mut().expect(\"installed whole actual sender\").check(original)?;",
            "Ok::<(), anyhow::Error>(())?;",
        ),
        (
            "ScheduledJobSender",
            "receive",
            "let ready = pending.require_checked();",
            "let ready = Ok::<(), anyhow::Error>(());",
        ),
        (
            "PendingJobSender",
            "drop",
            "if self.progress != SenderProgress::Transferred { self.refuse(); }",
            "{}",
        ),
    ] {
        let from = fragment(from);
        let to = fragment(to);
        let body = &methods[&(owner, method)];
        assert_eq!(
            body.matches(&from).count(),
            1,
            "actual unique mutation target: {owner}::{method}: {from}"
        );
        let mut changed = methods.clone();
        changed.insert((owner, method), body.replacen(&from, &to, 1));
        assert!(!job_sender_custody_contract(&changed));
    }
}

fn borrowed_courier_sender_contract(source: &str) -> bool {
    let admit = outer_selected_method(source, "PendingJobSender", "admit_courier_borrowed");
    let expected: syn::Signature = syn::parse_quote! {
        fn admit_courier_borrowed(&mut self, received: &rustix::net::ReceivedPidfdPacket,
            expected_code: &Digest, original: &mut NativeAcquisition) -> Result<()>
    };
    if canonical(admit.sig.to_token_stream()).to_string()
        != canonical(expected.to_token_stream()).to_string()
    {
        return false;
    }
    for (index, name, expected) in [
        (1, "retained_post", "self.post_retained(original)"),
        (
            2,
            "original_packet_post",
            "pidfs_data(received.process.as_fd(), original).map(|_| ())",
        ),
    ] {
        let Some(actual) = admit
            .block
            .stmts
            .get(index)
            .and_then(|s| outer_caught_expression(s, name))
        else {
            return false;
        };
        if canonical(outer_post_expression(actual).to_token_stream()).to_string()
            != fragment(expected)
        {
            return false;
        }
    }
    let prepare = outer_selected_method(source, "PendingJobSender", "prepare_courier_borrowed");
    let native = outer_selected_method(source, "PendingJobSender", "prepare_actor");
    let a = canonical(admit.block.to_token_stream()).to_string();
    let p = canonical(prepare.block.to_token_stream()).to_string();
    let n = canonical(native.block.to_token_stream()).to_string();
    let ordered = |body: &str, pieces: &[&str]| {
        let mut suffix = body;
        for piece in pieces {
            let expected = fragment(piece);
            let Some(at) = suffix.find(&expected) else {
                return false;
            };
            suffix = &suffix[at + expected.len()..];
        }
        true
    };
    ordered(
        &a,
        &[
            "let requested=std::panic::catch_unwind",
            "self.prepare_courier_borrowed(received, expected_code, original)?;",
            "self.require_checked()",
            "let retained_post=",
            "let original_packet_post=",
            "!matches!(&requested,Ok(Ok(()))) || !matches!(&retained_post,Ok(Ok(()))) || !matches!(&original_packet_post,Ok(Ok(())))",
            "self.refuse(); original.refuse();",
            "settle_scheduled_backup_posts([requested,retained_post,original_packet_post])",
            "Err(panic)=>std::panic::resume_unwind(panic)",
            "Ok(result)=>result",
        ],
    ) && a.matches(&fragment("std::panic::catch_unwind")).count() == 3
        && ordered(
            &p,
            &[
                "self.progress==SenderProgress::Captured && self.packet.is_none() && self.courier_message_input.is_none() && self.courier_message_visibility.is_none()",
                "self.progress=SenderProgress::Preparing;",
                "self.courier_message_input=Some(File::from(rustix::io::fcntl_dupfd_cloexec(received.process.as_fd(),0,)?));",
                "self.courier_message_visibility=Some(received.credentials.process);",
                "received.credentials.user==10001 && received.credentials.group==10001",
                "let actual=pidfs_data(received.process.as_fd(),original)?;",
                "let duplicate=pidfs_data(self.courier_message_input.as_ref().expect(\"installed actual courier duplicate\").as_fd(), original,)?;",
                "actual==duplicate",
                "self.prepare_actor(expected_code,original)",
            ],
        )
        && p.matches(&fragment("fcntl_dupfd_cloexec")).count() == 1
        && p.matches(&fragment("self.prepare_actor(expected_code,original)"))
            .count()
            == 1
        && ordered(
            &n,
            &[
                "socket_profile(&self.socket,original)?;",
                "self.proc=Some(require_proc_view(original)?);",
                "(self.packet.is_some() && self.courier_message_input.is_none() && self.courier_message_visibility.is_none()) || (self.packet.is_none() && self.courier_message_input.is_some() && self.courier_message_visibility.is_some())",
                "self.process=Some",
                "if let Some(packet)=self.packet.take()",
                "MessageProcess::receive(packet,expected_code,original,&costs)?",
                "MessageProcess::observe(self.courier_message_input.take().expect(\"installed actual courier duplicate\").into(),self.courier_message_visibility.take().expect(\"same received kernel visibility\"),expected_code,original,&costs,)?",
                "let credentials=nix::sys::socket::getsockopt",
                "self.connector_input=Some",
                "MessageProcess::check_same_actor",
                "self.sender=Some",
                "self.sender.as_mut().expect(\"installed whole actual sender\").check(original)?;",
            ],
        )
        && ![a, p, n].iter().any(|v| {
            v.contains(&fragment("NativeAcquisition::begin")) || v.contains("ReceivedPidfdPacket {")
        })
}

#[test]
fn actual_borrowed_courier_admission_retains_real_input_uses_shared_native_body_and_posts_original_independently()
 {
    let source = include_str!("process/backup_anchor.rs");
    assert!(borrowed_courier_sender_contract(source));
    let actual_duplicate = outer_actual_call_target(
        source,
        "PendingJobSender",
        "prepare_courier_borrowed",
        "rustix::io::fcntl_dupfd_cloexec",
    );
    let changed = outer_mutate_method(
        source,
        "PendingJobSender",
        "prepare_courier_borrowed",
        &actual_duplicate,
        "rustix::io::fcntl_dupfd_cloexec(foreign.as_fd(),0)",
    );
    assert!(!borrowed_courier_sender_contract(&changed));
    for (method, from, to) in [
        (
            "prepare_courier_borrowed",
            "self.progress=SenderProgress::Preparing;",
            "",
        ),
        (
            "prepare_courier_borrowed",
            "let actual=pidfs_data",
            "let actual=unrelated",
        ),
        (
            "prepare_courier_borrowed",
            "self.courier_message_visibility=Some(received.credentials.process);",
            "self.courier_message_visibility=Some(foreign);",
        ),
        (
            "prepare_courier_borrowed",
            "received.credentials.user==10001 && received.credentials.group==10001",
            "true",
        ),
        ("prepare_courier_borrowed", "actual==duplicate", "true"),
        (
            "prepare_courier_borrowed",
            "self.prepare_actor(expected_code,original)",
            "Ok(())",
        ),
        (
            "prepare_actor",
            "MessageProcess::receive(packet,expected_code,original,&costs)?",
            "unrelated()?",
        ),
        (
            "prepare_actor",
            "self.courier_message_input.take()",
            "foreign.take()",
        ),
        (
            "prepare_actor",
            "self.courier_message_visibility.take()",
            "foreign.take()",
        ),
        (
            "prepare_actor",
            "self.sender.as_mut().expect(\"installed whole actual sender\").check(original)?;",
            "",
        ),
        (
            "admit_courier_borrowed",
            "self.post_retained(original)",
            "Ok(())",
        ),
        (
            "admit_courier_borrowed",
            "pidfs_data(received.process.as_fd(),original)",
            "unrelated()",
        ),
        (
            "admit_courier_borrowed",
            "[requested,retained_post,original_packet_post,]",
            "[retained_post,requested,original_packet_post,]",
        ),
    ] {
        let changed = outer_mutate_method(source, "PendingJobSender", method, from, to);
        assert!(
            !borrowed_courier_sender_contract(&changed),
            "mutation escaped {method}/{from}"
        );
    }
}

fn same_message_admission_core_contract(process: &str, anchor: &str) -> bool {
    let receive = outer_selected_method(process, "MessageProcess", "receive");
    let expected: syn::Block = syn::parse_quote!({
        Self::observe(
            packet.process,
            packet.credentials.process,
            expected_code,
            acquisition,
            costs,
        )
    });
    canonical(receive.block.to_token_stream()).to_string()
        == canonical(expected.to_token_stream()).to_string()
        && borrowed_courier_sender_contract(anchor)
}

#[test]
fn actual_borrowed_courier_and_normal_message_admission_share_one_core_and_cannot_drift() {
    let process = include_str!("process.rs");
    let anchor = include_str!("process/backup_anchor.rs");
    assert!(same_message_admission_core_contract(process, anchor));
    for (from, to) in [
        ("packet.process", "foreign_process"),
        ("packet.credentials.process", "foreign_visibility"),
        ("expected_code", "foreign_code"),
        ("acquisition", "foreign_original"),
    ] {
        // Mutate only the actual call so parameter declarations remain exact.
        let call = outer_actual_call_target(process, "MessageProcess", "receive", "Self::observe");
        let from = fragment(from);
        let to = fragment(to);
        let mut expression: syn::ExprCall = syn::parse_str(&call).unwrap();
        let tokens = canonical(expression.to_token_stream()).to_string();
        assert_eq!(tokens.matches(&from).count(), 1);
        // Complete source call tokens retain delimiters and argument commas.
        let from_tokens: proc_macro2::TokenStream = from.parse().unwrap();
        let to_tokens: proc_macro2::TokenStream = to.parse().unwrap();
        let mut targets = 0;
        expression = syn::parse2(outer_replace_tokens(
            expression.to_token_stream(),
            &from_tokens,
            &to_tokens,
            &mut targets,
        ))
        .unwrap();
        assert_eq!(targets, 1);
        let changed = outer_mutate_method(
            process,
            "MessageProcess",
            "receive",
            &call,
            &expression.to_token_stream().to_string(),
        );
        assert!(!same_message_admission_core_contract(&changed, anchor));
    }
    let call = outer_actual_call_target(process, "MessageProcess", "receive", "Self::observe");
    let changed = outer_mutate_method(
        process,
        "MessageProcess",
        "receive",
        &call,
        &format!("{{ require_extra_check()?; {call} }}"),
    );
    assert!(!same_message_admission_core_contract(&changed, anchor));
}

fn retained_sender_attempt_contract(channel: &str, process: &str) -> bool {
    let receive = outer_selected_method(process, "ScheduledJobSender", "receive");
    let expected: syn::Signature = syn::parse_quote! {
        fn receive(received: rustix::net::ReceivedPidfdPacket, expected_code: &Digest,
            original: &mut NativeAcquisition, pending: &mut PendingJobSender) -> Result<Self>
    };
    if canonical(receive.sig.to_token_stream()).to_string()
        != canonical(expected.to_token_stream()).to_string()
        || receive
            .block
            .to_token_stream()
            .to_string()
            .contains("capture")
    {
        return false;
    }
    for (phase, field, sender) in [
        ("prepare_hello", "hello", "hello_sender"),
        ("prepare_submit", "submit", "sender"),
    ] {
        let actual = selected_method(channel, "PendingBackupSubmit", phase);
        let installed = fragment(&format!(
            "self.{field}_receive = Some(PendingJobSender::capture(Rc::clone(&self.connection.as_ref().expect(\"captured actual connection\").socket)));"
        ));
        let Some((_, after_install)) = actual.split_once(&installed) else {
            return false;
        };
        let Some((_, after_wait)) = after_install.split_once(&fragment(
            "wait(&self.connection.as_ref().expect(\"captured actual connection\").socket, PollFlags::IN, original)?;"
        )) else { return false; };
        let bytes = if field == "hello" {
            "hello_bytes"
        } else {
            "bytes"
        };
        let Some((_, after_packet)) = after_wait.split_once(&fragment(&format!(
            "self.{field}_packet = Some(net::recv_pidfd_packet(&self.connection.as_ref().expect(\"captured actual connection\").socket, &mut [IoSliceMut::new(&mut {bytes})])?);"
        ))) else { return false; };
        let word = if field == "hello" { "Hello" } else { "Submit" };
        let received = fragment(&format!(
            "self.{sender} = Some(ScheduledJobSender::receive(self.{field}_packet.take().expect(\"installed actual {word} packet\"), &selected.executable, original, self.{field}_receive.as_mut().expect(\"installed actual {word} receive\"))?);"
        ));
        if !after_packet.contains(&received) || actual.matches(&installed).count() != 1 {
            return false;
        }
    }
    let post = selected_method(channel, "PendingBackupSubmit", "post_submit_all");
    let refusal = selected_method(channel, "PendingBackupSubmit", "refuse");
    for field in ["hello", "submit"] {
        let actual = fragment(&format!(
            "let {field}_receive_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {{ match &mut self.{field}_receive {{ Some(pending) => pending.post_retained(original), None => Ok(()), }} }}));"
        ));
        if post.matches(&actual).count() != 1
            || !refusal.contains(&fragment(&format!(
                "if let Some(pending) = &mut self.{field}_receive {{ pending.refuse(); }}"
            )))
        {
            return false;
        }
    }
    post.contains(&fragment("settle_scheduled_backup_posts([original_post, resource_post, hello_post, sender_post, whole_post, stage_post, controller_post, hello_receive_post, submit_receive_post])"))
        && selected_method(process, "PendingJobSender", "prepare").contains(&fragment("self.packet = Some(received);"))
        && selected_method(process, "PendingJobSender", "require_checked").contains(&fragment("self.packet.is_none()"))
}

#[test]
fn actual_sender_attempt_is_owned_by_the_enclosing_submit_through_every_partial_post() {
    let channel = include_str!("channel/scheduled_backup.rs");
    let process = include_str!("process/backup_anchor.rs");
    assert!(retained_sender_attempt_contract(channel, process));
    for field in ["hello", "submit"] {
        let phase = if field == "hello" {
            "prepare_hello"
        } else {
            "prepare_submit"
        };
        let actual = outer_selected_method(channel, "PendingBackupSubmit", phase);
        let mut constructors = actual.block.stmts.iter().filter(|statement| {
            canonical(statement.to_token_stream())
                .to_string()
                .starts_with(&fragment(&format!("self.{field}_receive =")))
        });
        let constructor = constructors.next().unwrap().to_token_stream().to_string();
        assert!(constructors.next().is_none());
        for (method, from, to) in [
            (phase.to_owned(), constructor, "".to_owned()),
            (
                phase.to_owned(),
                format!("self.{field}_receive.as_mut()"),
                "foreign_receive.as_mut()".to_owned(),
            ),
            (
                "post_submit_all".to_owned(),
                format!(
                    "match &mut self.{field}_receive {{ Some(pending) => pending.post_retained(original), None => Ok(()), }}"
                ),
                "Ok(())".to_owned(),
            ),
            (
                "refuse".to_owned(),
                format!("if let Some(pending) = &mut self.{field}_receive {{ pending.refuse(); }}"),
                "".to_owned(),
            ),
        ] {
            let changed = outer_mutate_method(channel, "PendingBackupSubmit", &method, &from, &to);
            assert!(
                !retained_sender_attempt_contract(&changed, process),
                "{field}/{method}"
            );
        }
    }
    for (method, from, to) in [
        ("prepare", "self.packet = Some(received);", ""),
        ("require_checked", "&& self.packet.is_none()", ""),
    ] {
        let changed = outer_mutate_method(process, "PendingJobSender", method, from, to);
        assert!(!retained_sender_attempt_contract(channel, &changed));
    }
}

#[test]
fn partial_sender_outer_post_histories_keep_custody_and_the_first_error_until_all_posts_close() {
    // MODEL ONLY, joined to the actual fields/posts by the source controls.
    // No PIDFD, native role, stage, request or source owner is constructed.
    use crate::security_epoch::bootstrap::settle_scheduled_backup_posts;
    use std::{
        cell::{Cell, RefCell},
        rc::Rc,
        sync::Arc,
    };
    #[derive(Debug)]
    struct Cause(Arc<()>);
    impl std::fmt::Display for Cause {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("model sender refusal")
        }
    }
    impl std::error::Error for Cause {}
    struct Held {
        outer_closed: Rc<Cell<bool>>,
        dropped: Rc<Cell<usize>>,
    }
    impl Drop for Held {
        fn drop(&mut self) {
            assert!(self.outer_closed.get());
            self.dropped.set(self.dropped.get() + 1);
        }
    }
    for installed in 0..=4 {
        for unwind in [false, true] {
            let closed = Rc::new(Cell::new(false));
            let dropped = Rc::new(Cell::new(0));
            let held = (0..installed)
                .map(|_| Held {
                    outer_closed: Rc::clone(&closed),
                    dropped: Rc::clone(&dropped),
                })
                .collect::<Vec<_>>();
            let events = RefCell::new(Vec::new());
            let primary = Arc::new(());
            let received =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> anyhow::Result<()> {
                    events.borrow_mut().push(0);
                    if unwind {
                        std::panic::panic_any(191_u32);
                    }
                    Err(anyhow::Error::new(Cause(Arc::clone(&primary))))
                }));
            let posts: [_; 9] = std::array::from_fn(|index| {
                let step = index + 1;
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> anyhow::Result<()> {
                    assert_eq!(dropped.get(), 0);
                    events.borrow_mut().push(step);
                    if step == 7 {
                        anyhow::bail!("later_outer_post_refused");
                    }
                    Ok(())
                }))
            });
            let posts =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> anyhow::Result<()> {
                    settle_scheduled_backup_posts(posts)
                        .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
                }));
            let result = settle_scheduled_backup_posts([received, posts]);
            if unwind {
                assert_eq!(*result.unwrap_err().downcast::<u32>().unwrap(), 191);
            } else {
                let error = result.unwrap().unwrap_err();
                assert!(Arc::ptr_eq(
                    &error.downcast_ref::<Cause>().unwrap().0,
                    &primary
                ));
            }
            assert_eq!(*events.borrow(), (0..=9).collect::<Vec<_>>());
            closed.set(true);
            drop(held);
            assert_eq!(dropped.get(), installed);
        }
    }
}

fn ack_custody_contract(source: &str) -> bool {
    let actual = outer_selected_method(
        source,
        "AdmittedScheduledBackupRequest",
        "capture_ack_attempt_fixed",
    );
    let expected_signature: syn::Signature = syn::parse_quote! {
        fn capture_ack_attempt_fixed(&mut self, stage: &mut EnrolledRoleStage<'_>, original: &mut NativeAcquisition) -> Result<std::convert::Infallible>
    };
    let Some(syn::Expr::Block(entry)) = actual
        .block
        .stmts
        .first()
        .and_then(|stmt| outer_caught_expression(stmt, "requested"))
    else {
        return false;
    };
    let expected_entry: syn::Block = syn::parse_quote!({
        let spent = std::mem::replace(&mut self.ack_attempted, true);
        ensure!(
            !spent && self.ack.is_none() && self.capture_completed && self.page_attempted,
            "backup_ack_attempt_spent"
        );
        self.ack = Some(PendingScheduledBackupAck::capture(
            Rc::clone(&self.observation.submit.connection.socket),
            original,
        ));
        self.check(stage, original)?;
        let selected = stage.storage()?.scheduled_backup_root_selection()?;
        self.ack
            .as_mut()
            .expect("installed actual ACK custody")
            .receive_untrusted_data(&mut self.observation.submit, &selected.executable, original)?;
        anyhow::bail!("native_backup_recipient_supplier_unavailable")
    });
    if canonical(actual.sig.to_token_stream()).to_string()
        != canonical(expected_signature.to_token_stream()).to_string()
        || canonical(entry.block.to_token_stream()).to_string()
            != canonical(expected_entry.to_token_stream()).to_string()
        || actual.block.stmts.len() != 9
    {
        return false;
    }
    let expected_posts: syn::Block = syn::parse_quote!({
        let requester =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check(stage, original)));
        let native = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            stage.check_serving_acquisition(original)
        }));
        let ack = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match &mut self.ack {
            Some(ack) => ack.post_all(&mut self.observation.submit, original),
            None => Ok(()),
        }));
    });
    fn expression(mut value: &syn::Expr) -> String {
        while let syn::Expr::Block(block) = value {
            let [syn::Stmt::Expr(inner, None)] = block.block.stmts.as_slice() else {
                break;
            };
            value = inner;
        }
        canonical(value.to_token_stream()).to_string()
    }
    for (index, name) in ["requester", "native", "ack"].into_iter().enumerate() {
        let left = outer_caught_expression(&actual.block.stmts[index + 1], name);
        let right = outer_caught_expression(&expected_posts.stmts[index], name);
        if left.map(expression) != right.map(expression) {
            return false;
        }
    }
    let expected_tail: syn::Block = syn::parse_quote!({
        let posts = crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
            requester, native, ack,
        ]);
        self.refuse();
        stage.refuse_serving();
        original.refuse();
        finish_checked(requested, posts)
    });
    if actual.block.stmts[4..]
        .iter()
        .map(|stmt| canonical(stmt.to_token_stream()).to_string())
        .collect::<Vec<_>>()
        != expected_tail
            .stmts
            .iter()
            .map(|stmt| canonical(stmt.to_token_stream()).to_string())
            .collect::<Vec<_>>()
    {
        return false;
    }
    let receive = selected_method(
        source,
        "PendingScheduledBackupAck",
        "receive_untrusted_data",
    );
    let post = selected_method(source, "PendingScheduledBackupAck", "post_all");
    let expected_receive: syn::Block = syn::parse_quote!({
        ensure!(
            Rc::ptr_eq(&self.socket, &submit.connection.socket),
            "backup_ack_connection_changed"
        );
        wait(&self.socket, PollFlags::IN, original)?;
        original.remaining()?;
        self.receive.receive_once(
            &*self.socket,
            &mut [IoSliceMut::new(&mut self.bytes)],
            net::PidfdReceiveProfile::NoRights,
        )?;
        self.packet = self.receive.take_validated_data();
        let count = match self.packet.as_ref() {
            Some(net::ReceivedPidfdTransferPacket::NoRights(packet)) => packet.bytes,
            _ => anyhow::bail!("backup_ack_packet_profile"),
        };
        ensure!(
            count > 0 && count <= self.bytes.len(),
            "backup_ack_packet_bound"
        );
        let packet = match self.packet.take() {
            Some(net::ReceivedPidfdTransferPacket::NoRights(packet)) => packet,
            other => {
                self.packet = other;
                anyhow::bail!("backup_ack_packet_profile");
            }
        };
        self.sender = Some(ScheduledJobSender::receive(
            packet,
            expected_code,
            original,
            &mut self.sender_attempt,
        )?);
        let sender = self.sender.as_mut().expect("installed actual ACK sender");
        sender.check_same_submit_actor(&mut submit.sender, original)?;
        sender.check_same_submit_actor(&mut submit.hello_sender, original)?;
        self.data = Some(super::super::protocol::backup_handoff::decode_data(
            &self.bytes[..count],
        )?);
        Ok(())
    });
    let body = outer_selected_method(
        source,
        "PendingScheduledBackupAck",
        "receive_untrusted_data",
    )
    .block;
    if canonical(body.to_token_stream()).to_string()
        != canonical(expected_receive.to_token_stream()).to_string()
    {
        return false;
    }
    for (name, call) in [
        ("partial", "self.sender_attempt.post_retained(original)"),
        ("sender", "sender.check(original)"),
        (
            "submitted",
            "sender.check_same_submit_actor(&mut submit.sender, original)",
        ),
        (
            "hello",
            "sender.check_same_submit_actor(&mut submit.hello_sender, original)",
        ),
        ("socket", "submit.connection.check_resources()"),
        ("clock", "original.remaining().map(|_| ())"),
    ] {
        if !post.contains(&fragment(&format!("let {name} = std::panic::catch_unwind")))
            || post.matches(&fragment(call)).count() != 1
        {
            return false;
        }
    }
    let drop = selected_method(source, "PendingScheduledBackupAck", "drop");
    let refuse = selected_method(source, "PendingScheduledBackupAck", "refuse");
    let capture = selected_method(source, "PendingScheduledBackupAck", "capture");
    drop.contains(&fragment("self.refuse();"))
        && refuse
            == fragment(
                "fn refuse(&mut self) {
            self.original.refuse();
            self.receive.refuse();
            self.sender_attempt.refuse();
            if let Some(sender) = &mut self.sender { sender.refuse(); }
        }",
            )
        && capture.contains(&fragment("receive: net::PidfdReceiveAttempt::new()"))
        && capture.contains(&fragment("original: original.retained_refusal()"))
        && post.contains(&fragment(
            "settle_scheduled_backup_posts([partial, sender, submitted, hello, socket, clock])",
        ))
        && !receive.contains("NativeAcquisition :: begin")
}

#[test]
fn actual_ack_custody_spends_the_request_before_receive_and_always_refuses_completion() {
    let source = include_str!("channel/scheduled_backup.rs");
    assert!(ack_custody_contract(source));
    for (owner, method, from, to) in [
        (
            "AdmittedScheduledBackupRequest",
            "capture_ack_attempt_fixed",
            "std::mem::replace(&mut self.ack_attempted, true)",
            "self.ack_attempted",
        ),
        (
            "AdmittedScheduledBackupRequest",
            "capture_ack_attempt_fixed",
            "self.check(stage, original)?;",
            "",
        ),
        (
            "AdmittedScheduledBackupRequest",
            "capture_ack_attempt_fixed",
            "Result<std::convert::Infallible>",
            "Result<()>",
        ),
        (
            "AdmittedScheduledBackupRequest",
            "capture_ack_attempt_fixed",
            "self.refuse();",
            "",
        ),
        (
            "AdmittedScheduledBackupRequest",
            "capture_ack_attempt_fixed",
            "ack.post_all(&mut self.observation.submit, original)",
            "Ok(())",
        ),
        (
            "AdmittedScheduledBackupRequest",
            "capture_ack_attempt_fixed",
            "anyhow::bail!(\"native_backup_recipient_supplier_unavailable\")",
            "Ok(())",
        ),
        (
            "PendingScheduledBackupAck",
            "receive_untrusted_data",
            "net::PidfdReceiveProfile::NoRights",
            "net::PidfdReceiveProfile::TwoRights",
        ),
        (
            "PendingScheduledBackupAck",
            "receive_untrusted_data",
            "&*self.socket",
            "&*foreign",
        ),
        (
            "PendingScheduledBackupAck",
            "receive_untrusted_data",
            "sender.check_same_submit_actor(&mut submit.sender, original)?;",
            "",
        ),
        (
            "PendingScheduledBackupAck",
            "receive_untrusted_data",
            "sender.check_same_submit_actor(&mut submit.hello_sender, original)?;",
            "",
        ),
        (
            "PendingScheduledBackupAck",
            "receive_untrusted_data",
            "self.packet = self.receive.take_validated_data();",
            "",
        ),
        (
            "PendingScheduledBackupAck",
            "post_all",
            "self.sender_attempt.post_retained(original)",
            "Ok(())",
        ),
        (
            "PendingScheduledBackupAck",
            "refuse",
            "self.original.refuse();",
            "self.original.refuse(); self.sender = None;",
        ),
        (
            "PendingScheduledBackupAck",
            "refuse",
            "self.original.refuse();",
            "self.original.refuse(); self.packet = None;",
        ),
        (
            "PendingScheduledBackupAck",
            "refuse",
            "self.receive.refuse();",
            "self.receive = net::PidfdReceiveAttempt::new(); self.receive.refuse();",
        ),
        (
            "PendingScheduledBackupAck",
            "refuse",
            "self.sender_attempt.refuse();",
            "self.sender_attempt = PendingJobSender::capture(Rc::clone(&self.socket)); self.sender_attempt.refuse();",
        ),
        ("PendingScheduledBackupAck", "drop", "self.refuse();", ""),
    ] {
        let changed = outer_mutate_method(source, owner, method, from, to);
        assert!(!ack_custody_contract(&changed), "{owner}/{method}/{from}");
    }
}

#[test]
fn ack_custody_failure_histories_never_rearm_after_partial_receive_posts_or_holder_drop() {
    // MODEL ONLY: no socket, PIDFD, native request/original or recipient exists.
    // The actual source control above pins the same persistent request spend
    // and the uninhabited completion result; this model checks failure history.
    use crate::security_epoch::bootstrap::settle_scheduled_backup_posts;
    use std::{cell::Cell, rc::Rc};
    #[derive(Default)]
    struct ModelRequest {
        spent: bool,
        receives: usize,
    }
    struct ModelHandle {
        posts_done: Rc<Cell<bool>>,
        closed: Rc<Cell<usize>>,
    }
    impl Drop for ModelHandle {
        fn drop(&mut self) {
            assert!(self.posts_done.get());
            self.closed.set(self.closed.get() + 1);
        }
    }
    for cut in 0..=7 {
        for unwind in [false, true] {
            let mut previous = None;
            for _replay in 0..2 {
                let mut request = ModelRequest::default();
                assert!(!std::mem::replace(&mut request.spent, true));
                let done = Rc::new(Cell::new(false));
                let closed = Rc::new(Cell::new(0));
                let mut held = Vec::new();
                let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                    || -> anyhow::Result<()> {
                        for step in 0..=7 {
                            if step == 2 {
                                request.receives += 1;
                            }
                            if (2..=5).contains(&step) {
                                held.push(ModelHandle {
                                    posts_done: Rc::clone(&done),
                                    closed: Rc::clone(&closed),
                                });
                            }
                            if step == cut {
                                if unwind {
                                    std::panic::panic_any(cut);
                                }
                                return Err(std::io::Error::from_raw_os_error(200 + cut).into());
                            }
                        }
                        unreachable!("the closed model always refuses");
                    },
                ));
                let posted = Cell::new(0);
                let posts: [_; 12] = std::array::from_fn(|index| {
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                        || -> anyhow::Result<()> {
                            assert_eq!(closed.get(), 0);
                            posted.set(posted.get() + 1);
                            if index == 4 {
                                anyhow::bail!("secondary_post_refusal");
                            }
                            Ok(())
                        },
                    ))
                });
                let posts = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                    || -> anyhow::Result<()> {
                        settle_scheduled_backup_posts(posts)
                            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
                    },
                ));
                let result = settle_scheduled_backup_posts([requested, posts]);
                if unwind {
                    assert_eq!(*result.unwrap_err().downcast::<i32>().unwrap(), cut);
                } else {
                    assert_eq!(
                        result
                            .unwrap()
                            .unwrap_err()
                            .downcast_ref::<std::io::Error>()
                            .unwrap()
                            .raw_os_error(),
                        Some(200 + cut)
                    );
                }
                assert_eq!(posted.get(), 12);
                done.set(true);
                let expected_handles = (cut - 1).clamp(0, 4) as usize;
                drop(held);
                assert_eq!(closed.get(), expected_handles);
                let received = request.receives;
                assert_eq!(received, usize::from(cut >= 2));
                // Removing/replacing the local holder cannot reset the actual
                // request's spent opportunity. Neither an uncertain receive
                // nor a later post failure may send or wait again.
                assert!(std::mem::replace(&mut request.spent, true));
                assert_eq!(request.receives, received);
                let history = (request.spent, request.receives, posted.get(), closed.get());
                if let Some(previous) = previous {
                    assert_eq!(history, previous);
                }
                previous = Some(history);
            }
        }
    }
}

#[test]
fn job_sender_failure_schedule_model_retains_installed_owners_until_every_post_and_keeps_primary() {
    // MODEL ONLY. The actual source control above binds these installation and
    // post boundaries. No native process, stage, socket or permission is built.
    use crate::security_epoch::bootstrap::settle_scheduled_backup_posts;
    use std::{cell::Cell, rc::Rc};
    struct Owner {
        posted: bool,
        live: Rc<Cell<usize>>,
    }
    impl Drop for Owner {
        fn drop(&mut self) {
            assert!(self.posted);
            self.live.set(self.live.get() - 1);
        }
    }
    for admitted in 0..=2 {
        for unwind in [false, true] {
            let live = Rc::new(Cell::new(0));
            let mut owners = Vec::new();
            let primary =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> anyhow::Result<()> {
                    for _ in 0..admitted {
                        live.set(live.get() + 1);
                        owners.push(Owner {
                            posted: false,
                            live: Rc::clone(&live),
                        });
                    }
                    if unwind {
                        std::panic::panic_any(41_u8);
                    }
                    Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe).into())
                }));
            assert_eq!(live.get(), admitted);
            let attempts = Cell::new(0);
            let socket_post =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> anyhow::Result<()> {
                    attempts.set(attempts.get() + 1);
                    std::panic::panic_any(42_u8);
                }));
            let actor_posts =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> anyhow::Result<()> {
                    for owner in &mut owners {
                        assert_eq!(live.get(), admitted);
                        owner.posted = true;
                        attempts.set(attempts.get() + 1);
                    }
                    Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied).into())
                }));
            assert_eq!(attempts.get(), 1 + admitted);
            let posts = settle_scheduled_backup_posts([socket_post, actor_posts]);
            match settle_scheduled_backup_posts([primary, posts]) {
                Err(panic) => {
                    assert!(unwind);
                    assert_eq!(*panic.downcast::<u8>().unwrap(), 41);
                }
                Ok(Err(error)) => {
                    assert!(!unwind);
                    assert_eq!(
                        error.downcast_ref::<std::io::Error>().unwrap().kind(),
                        std::io::ErrorKind::BrokenPipe
                    );
                }
                Ok(Ok(())) => panic!("failed preparation cannot become an actor"),
            }
            assert_eq!(live.get(), admitted);
            drop(owners);
            assert_eq!(live.get(), 0);
        }
    }
}

fn forwarded_anchor_custody_contract(
    methods: &std::collections::BTreeMap<(&str, &str), String>,
) -> bool {
    let ordered = |body: &str, required: &[&str]| {
        let mut tail = body;
        for required in required {
            let needle = fragment(required);
            let Some((_, next)) = tail.split_once(&needle) else {
                return false;
            };
            tail = next;
        }
        true
    };
    let receive = &methods[&("ForwardedJobAnchors", "receive")];
    let prepare = &methods[&("PendingForwardedAnchors", "prepare")];
    let checked = &methods[&("PendingForwardedAnchors", "require_checked")];
    let refusal = &methods[&("PendingForwardedAnchors", "refuse")];
    let drop = &methods[&("PendingForwardedAnchors", "drop")];
    ordered(
        receive,
        &[
            "let mut pending = PendingForwardedAnchors::capture(received);",
            "let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { pending.prepare(admitted_forwarder, expected_job_code, original, costs) }));",
            "let parent_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { admitted_forwarder.check_identity(original, costs) }));",
            "let forwarder_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { pending.post_forwarder(original, costs).map(|_| ()) }));",
            "let socket_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { pending.post_socket(original).map(|_| ()) }));",
            "let proc_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { pending.post_proc(original).map(|_| ()) }));",
            "let process_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { pending.post_process(original, costs).map(|_| ()) }));",
            "let connector_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { pending.post_connector(original, costs).map(|_| ()) }));",
            "let process_input_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { pending.post_process_input(original).map(|_| ()) }));",
            "let connector_input_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { pending.post_connector_input(original).map(|_| ()) }));",
            "let posts = crate::security_epoch::bootstrap::settle_scheduled_backup_posts([parent_post, forwarder_post, socket_post, proc_post, process_post, connector_post, process_input_post, connector_input_post]);",
            "if !matches!(&requested, Ok(Ok(()))) || !matches!(&posts, Ok(Ok(()))) { pending.refuse(); admitted_forwarder.refused = true; original.refuse(); }",
            "settle_scheduled_backup_posts([requested, posts])",
            "Err(panic) => std::panic::resume_unwind(panic)",
            "let ready = pending.require_checked();",
            "if ready.is_err() { pending.refuse(); admitted_forwarder.refused = true; original.refuse(); }",
            "ready?; Ok(pending.move_checked())",
        ],
    ) && receive
        .matches(&fragment("std::panic::catch_unwind"))
        .count()
        == 9
        && ordered(
            prepare,
            &[
                "let packet = self.packet.take().context(\"backup_forwarded_packet_missing\")?;",
                "self.forwarder = Some(MessageProcess::receive_admitted(packet, admitted, original, costs)?);",
                "ensure!(matches!(&self.rights, Some(ReceivedPidfdRights::Two(_))), \"backup_forwarded_rights_count\");",
                "self.rights.take().expect(\"prevalidated actual rights\")",
                "self.process_input = Some(File::from(process));",
                "self.socket = Some(File::from(socket));",
                "socket_profile(self.socket.as_ref().expect(\"installed actual socket\"), original)?;",
                "let credentials = nix::sys::socket::getsockopt",
                "self.peer_pid = Some(pid);",
                "self.connector_input = Some(File::from(nix::sys::socket::getsockopt(self.socket.as_ref().expect(\"installed actual socket\"), nix::sys::socket::sockopt::PeerPidfd)?));",
                "self.proc = Some(require_proc_view(original)?);",
                "require_pidfd(self.proc.as_ref().expect(\"installed actual proc\"), self.process_input.as_ref().expect(\"installed actual process input\"), pid, original)?;",
                "require_pidfd(self.proc.as_ref().expect(\"installed actual proc\"), self.connector_input.as_ref().expect(\"installed actual connector input\"), pid, original)?;",
                "self.process = Some(MessageProcess::observe(self.process_input.take().expect(\"checked actual process input\").into(), KernelPidVisibility::Visible(pid), expected_code, original, costs)?);",
                "self.connector = Some(self.process.as_mut().expect(\"installed actual process\").retain_message_anchor(original, costs)?);",
                "self.connector.as_mut().expect(\"installed actual connector\").pidfd = self.connector_input.take().expect(\"checked actual connector input\");",
                "MessageProcess::check_same_actor",
                "require_process_views",
                "let cookie = rustix::net::sockopt::socket_cookie",
                "ensure!(cookie != 0, \"backup_forwarded_socket_cookie\");",
                "self.anchors = Some(ForwardedJobAnchors { forwarder, process, connector, socket, proc, cookie, user: credentials.uid(), group: credentials.gid(), copy_root: None, copy_volume: None, copy_directory: None, copy_directory_identity: None, copy_name: None, copy_exclusion_identity: None, copy_exclusion_attempted: false, refused: false });",
                "self.anchors.as_mut().expect(\"installed actual whole anchors\").check(original, costs)?;",
                "self.checked = true;",
            ],
        )
        && ["forwarder", "process", "connector"].iter().all(|field| {
            let body = &methods[&(
                "PendingForwardedAnchors",
                match *field {
                    "forwarder" => "post_forwarder",
                    "process" => "post_process",
                    _ => "post_connector",
                },
            )];
            body.contains(&fragment(&format!(
                "Some(anchors) => Some(&mut anchors.{field})"
            ))) && body.contains(&fragment(&format!("None => self.{field}.as_mut()")))
                && body.contains(&fragment("return Ok(SenderPostData::NotEntered)"))
                && ordered(
                    body,
                    &[
                        "actor.check_identity(original, costs)?;",
                        "Ok(SenderPostData::ActorChecked)",
                    ],
                )
        })
        && ["post_process_input", "post_connector_input"]
            .iter()
            .all(|name| {
                let body = &methods[&("PendingForwardedAnchors", *name)];
                ordered(
                    body,
                    &[
                        "(&self.proc, self.peer_pid)",
                        "return Ok(SenderPostData::NotEntered)",
                        "require_pidfd(proc, input, pid, original)?;",
                        "Ok(SenderPostData::ResourceChecked)",
                    ],
                )
            })
        && [
            "self.checked",
            "!self.refused",
            "!self.transferred",
            "self.anchors.is_some()",
            "self.packet.is_none()",
            "self.rights.is_none()",
            "self.process_input.is_none()",
            "self.connector_input.is_none()",
            "self.forwarder.is_none()",
            "self.process.is_none()",
            "self.connector.is_none()",
            "self.socket.is_none()",
            "self.proc.is_none()",
            "self.peer_pid.is_none()",
        ]
        .iter()
        .all(|needle| checked.contains(&fragment(needle)))
        && [
            "self.refused = true;",
            "anchors.refused = true;",
            "anchors.forwarder.refused = true;",
            "anchors.process.refused = true;",
            "anchors.connector.refused = true;",
            "if let Some(actor) = &mut self.forwarder { actor.refused = true; }",
            "if let Some(actor) = &mut self.process { actor.refused = true; }",
            "if let Some(actor) = &mut self.connector { actor.refused = true; }",
        ]
        .iter()
        .all(|needle| refusal.contains(&fragment(needle)))
        && drop.contains(&fragment("if !self.transferred { self.refuse(); }"))
        && ![receive, prepare]
            .iter()
            .any(|body| body.contains(&fragment("NativeAcquisition::begin")))
}

#[test]
fn actual_forwarded_anchor_admission_keeps_borrowed_parent_and_each_success_through_all_posts() {
    let source = include_str!("process/backup_anchor.rs");
    let methods: std::collections::BTreeMap<_, _> = [
        ("ForwardedJobAnchors", "receive"),
        ("PendingForwardedAnchors", "prepare"),
        ("PendingForwardedAnchors", "post_forwarder"),
        ("PendingForwardedAnchors", "post_process"),
        ("PendingForwardedAnchors", "post_connector"),
        ("PendingForwardedAnchors", "post_process_input"),
        ("PendingForwardedAnchors", "post_connector_input"),
        ("PendingForwardedAnchors", "require_checked"),
        ("PendingForwardedAnchors", "refuse"),
        ("PendingForwardedAnchors", "drop"),
    ]
    .into_iter()
    .map(|(owner, name)| ((owner, name), selected_method(source, owner, name)))
    .collect();
    assert!(forwarded_anchor_custody_contract(&methods));
    for (owner, name, from, to) in [
        (
            "ForwardedJobAnchors",
            "receive",
            "admitted_forwarder.check_identity(original, costs)",
            "Ok(())",
        ),
        (
            "ForwardedJobAnchors",
            "receive",
            "pending.post_forwarder(original, costs).map(|_| ())",
            "Ok(())",
        ),
        (
            "ForwardedJobAnchors",
            "receive",
            "pending.post_socket(original).map(|_| ())",
            "Ok(())",
        ),
        (
            "ForwardedJobAnchors",
            "receive",
            "pending.post_proc(original).map(|_| ())",
            "Ok(())",
        ),
        (
            "ForwardedJobAnchors",
            "receive",
            "pending.post_process(original, costs).map(|_| ())",
            "Ok(())",
        ),
        (
            "ForwardedJobAnchors",
            "receive",
            "pending.post_connector(original, costs).map(|_| ())",
            "Ok(())",
        ),
        (
            "ForwardedJobAnchors",
            "receive",
            "pending.post_process_input(original).map(|_| ())",
            "Ok(())",
        ),
        (
            "ForwardedJobAnchors",
            "receive",
            "pending.post_connector_input(original).map(|_| ())",
            "Ok(())",
        ),
        (
            "ForwardedJobAnchors",
            "receive",
            "if !matches!(&requested, Ok(Ok(()))) || !matches!(&posts, Ok(Ok(()))) { pending.refuse(); admitted_forwarder.refused = true; original.refuse(); }",
            "if !matches!(&requested, Ok(Ok(()))) || !matches!(&posts, Ok(Ok(()))) { pending.refuse(); original.refuse(); }",
        ),
        (
            "PendingForwardedAnchors",
            "prepare",
            "self.forwarder = Some(MessageProcess::receive_admitted(packet, admitted, original, costs)?);",
            "let forwarder = MessageProcess::receive_admitted(packet, admitted, original, costs)?;",
        ),
        (
            "PendingForwardedAnchors",
            "prepare",
            "self.process = Some(MessageProcess::observe(self.process_input.take().expect(\"checked actual process input\").into(), KernelPidVisibility::Visible(pid), expected_code, original, costs)?);",
            "let process = MessageProcess::observe(self.process_input.take().expect(\"checked actual process input\").into(), KernelPidVisibility::Visible(pid), expected_code, original, costs)?;",
        ),
        (
            "PendingForwardedAnchors",
            "prepare",
            "self.connector = Some(self.process.as_mut().expect(\"installed actual process\").retain_message_anchor(original, costs)?);",
            "let connector = self.process.as_mut().expect(\"installed actual process\").retain_message_anchor(original, costs)?;",
        ),
        (
            "PendingForwardedAnchors",
            "prepare",
            "self.anchors.as_mut().expect(\"installed actual whole anchors\").check(original, costs)?;",
            "unrelated()?;",
        ),
        (
            "PendingForwardedAnchors",
            "prepare",
            "require_process_views",
            "unrelated",
        ),
        (
            "PendingForwardedAnchors",
            "drop",
            "if !self.transferred { self.refuse(); }",
            "{}",
        ),
    ] {
        let from = fragment(from);
        let to = fragment(to);
        let body = &methods[&(owner, name)];
        assert_eq!(
            body.matches(&from).count(),
            1,
            "actual unique mutation target: {owner}::{name}: {from}"
        );
        let mut changed = methods.clone();
        changed.insert((owner, name), body.replacen(&from, &to, 1));
        assert!(!forwarded_anchor_custody_contract(&changed));
    }
}

fn submit_fixed_receive_frontiers(methods: &[syn::ImplItemFn; 2]) -> bool {
    use syn::visit::Visit;
    struct Calls(usize);
    impl<'ast> Visit<'ast> for Calls {
        fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
            if canonical(call.func.to_token_stream()).to_string()
                == fragment("net::recv_pidfd_packet")
            {
                self.0 += 1;
            }
            syn::visit::visit_expr_call(self, call);
        }
    }
    let mut calls = Calls(0);
    for method in methods {
        calls.visit_impl_item_fn(method);
    }
    if calls.0 != 2 {
        return false;
    }
    for (method, field, buffer) in [
        (&methods[0], "hello_packet", "hello_bytes"),
        (&methods[1], "submit_packet", "bytes"),
    ] {
        let expected = fragment(&format!(
            "self.{field} = Some(net::recv_pidfd_packet(&self.connection.as_ref().expect(\"captured actual connection\").socket, &mut [IoSliceMut::new(&mut {buffer})])?);"
        ));
        let positions = method
            .block
            .stmts
            .iter()
            .enumerate()
            .filter_map(|(i, statement)| {
                (canonical(statement.to_token_stream()).to_string() == expected).then_some(i)
            })
            .collect::<Vec<_>>();
        let [i] = positions.as_slice() else {
            return false;
        };
        if *i < 2
            || canonical(method.block.stmts[*i - 1].to_token_stream()).to_string()
                != fragment("original.remaining()?;")
            || canonical(method.block.stmts[*i - 2].to_token_stream()).to_string()
                != fragment(
                    "wait(&self.connection.as_ref().expect(\"captured actual connection\").socket, PollFlags::IN, original)?;",
                )
        {
            return false;
        }
    }
    true
}

#[test]
fn actual_submit_receives_once_after_wait_and_installs_each_packet_before_decode_or_retry() {
    let source = include_str!("channel/scheduled_backup.rs");
    let methods = ["prepare_hello", "prepare_submit"]
        .map(|name| outer_selected_method(source, "PendingBackupSubmit", name));
    assert!(submit_fixed_receive_frontiers(&methods));
    for (index, field) in ["hello_packet", "submit_packet"].into_iter().enumerate() {
        let method = &methods[index];
        let target = method.block.stmts.iter().position(|statement| {
            matches!(statement, syn::Stmt::Expr(syn::Expr::Assign(assign), _) if canonical(assign.left.to_token_stream()).to_string() == fragment(&format!("self.{field}")))
        }).unwrap();
        let actual = &method.block.stmts[target];
        let mut changed = methods.clone();
        changed[index].block.stmts[target] = syn::parse_quote! { loop { #actual } };
        assert!(!submit_fixed_receive_frontiers(&changed));
        let mut changed = methods.clone();
        changed[index].block.stmts.remove(target - 2);
        assert!(!submit_fixed_receive_frontiers(&changed));
        let mut changed = methods.clone();
        changed[index].block.stmts[target - 1] = syn::parse_quote! { fresh_original.remaining()?; };
        assert!(!submit_fixed_receive_frontiers(&changed));
    }
    for (owner, method, from, to) in [
        (
            "PendingBackupSubmit",
            "post_hello",
            "let pair = sender.pidfs_comparison_data(original)?;",
            "let pair = unrelated()?;",
        ),
        (
            "PendingBackupSubmit",
            "post_sender",
            "sender.check(original)?;",
            "unrelated()?;",
        ),
        (
            "PendingBackupSubmit",
            "post_original",
            "saved.ok_or_else(|| anyhow::anyhow!(\"backup_submit_original_missing\"))?.check(original)",
            "Ok(())",
        ),
        (
            "PendingBackupSubmit",
            "post_resources",
            "connection.ok_or_else(|| anyhow::anyhow!(\"backup_submit_connection_missing\"))?.check_resources()",
            "Ok(())",
        ),
    ] {
        let body = selected_method(source, owner, method);
        let needle = fragment(from);
        assert_eq!(body.matches(&needle).count(), 1);
        let changed = body.replacen(&needle, &fragment(to), 1);
        assert_ne!(changed, body);
        // Bind each individual helper, not an aggregate `contains` that could
        // accidentally find the other sender's unchanged post instead.
        assert!(submit_post_contract(method, &body));
        assert!(!submit_post_contract(method, &changed));
    }
}

fn issuer_source_function(source: &str, name: &str) -> String {
    let file = syn::parse_file(source).unwrap();
    let selected = file
        .items
        .iter()
        .filter_map(|item| match item {
            syn::Item::Fn(item) if item.sig.ident == name => Some(item),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(selected.len(), 1, "actual unique issuer function {name}");
    canonical(selected[0].to_token_stream()).to_string()
}

fn issuer_connection_sources() -> std::collections::BTreeMap<&'static str, String> {
    let service = include_str!("service.rs");
    let channel = include_str!("channel.rs");
    let process = include_str!("process.rs");
    let root = include_str!("channel/issuer_request.rs");
    let mut result = std::collections::BTreeMap::new();
    for name in [
        "capture",
        "wait_select",
        "accept_next",
        "parent_before",
        "serve_selected",
        "serve_courier_closed",
        "post_greeting",
        "post_capture",
        "post_resource",
        "posts",
        "refuse",
        "run_once",
    ] {
        result.insert(
            name,
            selected_method(root, "IssuerRequestRoot < 'issuer >", name),
        );
    }
    for name in [
        "empty",
        "capture_socket",
        "serve_closed",
        "post_greeting",
        "post_capture",
        "post_greeting_sender",
        "post_capture_sender",
        "refuse",
    ] {
        result.insert(
            match name {
                "empty" => "courier_empty",
                "capture_socket" => "courier_capture_socket",
                "serve_closed" => "courier_serve_closed",
                "post_greeting" => "courier_post_greeting",
                "post_capture" => "courier_post_capture",
                "post_greeting_sender" => "courier_post_greeting_sender",
                "post_capture_sender" => "courier_post_capture_sender",
                "refuse" => "courier_refuse",
                _ => unreachable!(),
            },
            selected_method(service, "CourierAttempt", name),
        );
    }
    for name in ["run", "serve", "backup_observe"] {
        result.insert(name, issuer_source_function(service, name));
    }
    for name in [
        "empty",
        "admit_issuer_prefix",
        "capture_courier_self_root",
        "post_courier_self_root",
        "compare_courier_self_fixed",
        "begin_hello",
        "retain_hello",
        "admit_received_hello",
        "begin_backup",
        "retain_backup",
        "admit_received_backup",
        "require_binding",
        "post_process",
        "post_namespace",
        "post_peer",
        "post_anchors",
        "post_original",
        "refuse_exchange",
        "drop",
    ] {
        result.insert(
            name,
            selected_method(service, "IssuerConnectionAttempt", name),
        );
    }
    for name in [
        "receive_role_into",
        "receive_backup_anchors_into",
        "post_issuer_resource",
    ] {
        result.insert(name, selected_method(channel, "Channel", name));
    }
    result.insert(
        "acquire",
        selected_method(process, "SelfSnapshot", "acquire"),
    );
    result.insert(
        "acquire_into",
        selected_method(process, "SelfSnapshot", "acquire_into"),
    );
    result
}

fn issuer_custody_contract(methods: &std::collections::BTreeMap<&str, String>) -> bool {
    let ordered = |name: &str, required: &[&str]| {
        let mut tail = methods[name].as_str();
        for required in required {
            let target = fragment(required);
            let Some(i) = tail.find(&target) else {
                return false;
            };
            tail = &tail[i + target.len()..];
        }
        true
    };
    ordered("run", &[
        "let mut issuer = IssuerOwner::born()?;",
        "let mut state = IssuerState::capture(&issuer);",
        "let mut recorder = Recorder::new(std::io::stderr());",
        "super::channel::IssuerRequestRoot::capture(&mut issuer).run_once(&mut state, &mut recorder)?;",
    ]) && !methods["run"].contains("NativeAcquisition")
    && methods["run"].matches("IssuerState").count()==1
    && methods["run"].matches("IssuerOwner").count()==1
    && methods["run"].matches("IssuerRequestRoot").count()==1
    && ordered("run_once", &[
        "let setup = std::panic::catch_unwind",
        "self.accept_next()",
        "let costs = recorder.connection();",
        "let before = std::panic::catch_unwind", "self.parent_before(&costs)",
        "let served = std::panic::catch_unwind",
        "costs.measure(Operation::Serve, || self.serve_selected(state, &costs))",
        "let posts = self.posts(&costs);",
        "let checked = std::panic::catch_unwind",
        "let mut health = NativeAcquisition::begin(5)?;",
        "self.issuer.parent.check_identity(&mut health, &costs.hashes(Subject::ParentAfter))",
        "let health_failed = !matches!(&checked, Ok(Ok(())));",
        "let request_failed = !matches!(&served, Ok(Ok(()))) || !matches!(&posts, Ok(Ok(())));",
        "let retained = if !request_failed && !health_failed",
        "state.retain_backup_observer_after_posts(self.issuer, &mut self.native, self.original.as_mut().expect(\"same request original\"))",
        "let request_failed = request_failed || !matches!(&retained, Ok(Ok(())));",
        "if health_failed || request_failed { self.refuse(); }",
        "let settled = crate::security_epoch::bootstrap::settle_scheduled_backup_posts([served, posts, checked, retained]);",
        "drop(self);", "let exported = recorder.emit(&costs, outcome);",
        "let primary = match settled { Err(panic) => std::panic::resume_unwind(panic), Ok(result) => result, };",
        "finish_request(if health_failed { LoopControl::Stop } else { LoopControl::Continue }, primary, exported)",
    ])
    && methods["run_once"].matches(&fragment("NativeAcquisition::begin(5)?")).count() == 1
    && !methods["run_once"][methods["run_once"].find(&fragment("let checked =")).unwrap_or(0)..].contains(&fragment("channel.send"))
    && ordered("posts", &[
        "let process = std::panic::catch_unwind", "self.native.post_process",
        "let namespace = std::panic::catch_unwind", "self.native.post_namespace",
        "let peer = std::panic::catch_unwind", "self.native.post_peer",
        "let anchors = std::panic::catch_unwind", "self.native.post_anchors",
        "let saved = std::panic::catch_unwind", "self.native.post_original",
        "let original = std::panic::catch_unwind", "remaining().map(|_| ())",
        "let resource = std::panic::catch_unwind", "self.post_resource()",
        "let greeting = std::panic::catch_unwind", "self.post_greeting().map(|_| ())",
        "let capture = std::panic::catch_unwind", "self.post_capture().map(|_| ())",
        "let greeting_sender = std::panic::catch_unwind", "self.courier.post_greeting_sender(&mut self.original)",
        "let capture_sender = std::panic::catch_unwind", "self.courier.post_capture_sender(&mut self.original)",
        "let unsigned_original = std::panic::catch_unwind", "self.courier.post_unsigned_original",
        "let final_original = std::panic::catch_unwind", "remaining().map(|_| ())",
        "crate::security_epoch::bootstrap::settle_scheduled_backup_posts([process,namespace,peer,anchors,saved,self_root,original,resource,greeting,capture,greeting_sender,capture_sender,unsigned_original,final_original])",
    ])
    && methods["post_resource"].contains(&fragment("return channel.post_issuer_resource();"))
    && ordered("serve_selected", &[
        "state.require_issuer(self.issuer)?;",
        "self.native.admit_issuer_prefix(self.issuer, original, costs)?;",
        "match self.purpose.context(\"native_issuer_purpose_missing\")?",
        "Purpose::Enrollment => service::serve(self.issuer,state,self.channel.as_mut().context(\"native_issuer_channel_missing\")?,self.original.as_mut().expect(\"same request original\"),costs,&mut self.native)",
    ])
    && methods["serve_selected"].matches("admit_issuer_prefix").count() == 1
    && ordered("admit_issuer_prefix", &[
        "let current_policy=super::birth::load_policy(acquisition)?;",
        "issuer.policy.require_retained_revision_data(&current_policy)?;",
        "current_policy==issuer.policy",
        "SelfSnapshot::acquire_into(&issuer.policy.issuer_code, acquisition, &costs.hashes(Subject::Issuer), &mut self.process, &mut self.namespace, &mut self.current)",
        "current.require_node_init(acquisition)?;",
        "current.data == issuer.certificate.data.process",
    ])
    && ordered("serve", &[
        "state.require_issuer(issuer)?;",
        "let IssuerState { enrolled, issuance, .. } = state;",
        "channel.receive_role_into(&issuer.policy, attempt, acquisition, &costs.hashes(Subject::Requester))",
        "let packet = attempt.hello_packet.take().context(\"native_issuer_hello_packet_missing\")?;",
    ])
    && !methods["serve"].contains("admit_issuer_prefix")
    && ordered("acquire", &[
        "let mut process = None;", "let mut namespace = None;", "let mut snapshot = None;",
        "let requested = std::panic::catch_unwind",
        "Self::acquire_into(code, acquisition, costs, &mut process, &mut namespace, &mut snapshot)",
        "let process_post = std::panic::catch_unwind", "snapshot.process.check(acquisition)?;",
        "let namespace_post = std::panic::catch_unwind", "snapshot.namespace.check(acquisition)?;",
        "[process_post, namespace_post]", "acquisition.refuse();",
        "[requested, posts]", "snapshot.take().expect(\"checked actual snapshot whole\")",
    ])
    && ordered("acquire_into", &[
        "process.is_none() && namespace.is_none() && snapshot.is_none()",
        "*process = Some(crate::security_epoch::NativeProcessObservation::acquire(code, acquisition, costs)?);",
        "*namespace = Some(crate::security_epoch::NativeNamespaceObservation::acquire(acquisition)?);",
        "let proc = ns::open_root(acquisition)?;",
        "process.is_some() && namespace.is_some() && snapshot.is_none()",
        "let process = process.take().expect(\"prevalidated actual process observation\");",
        "let namespace = namespace.take().expect(\"prevalidated actual namespace observation\");",
        "*snapshot = Some(Self { process, namespace, data });",
    ])
    && ordered("begin_hello", &[
        "!self.hello_attempted && !self.refused",
        "self.hello_attempted = true;", "self.socket = Some(std::rc::Rc::clone(socket));",
        "self.original = Some(super::owner::BackupSubmitOriginal::capture(original)?);",
    ])
    && methods["retain_hello"].contains(&fragment("self.hello_raw = Some(received);"))
    && methods["retain_backup"].contains(&fragment("self.backup_raw = Some(received);"))
    && ordered("begin_backup", &[
        "self.require_binding(socket, original)?;", "!self.backup_attempted && !self.refused",
        "self.anchors.is_none() && self.peer.is_some()", "self.backup_attempted = true;",
    ])
    && ordered("admit_received_hello", &[
        "self.require_binding(socket, original)?;", "let packet = protocol::decode(bytes)?;",
        "let received = self.hello_raw.take().context(\"native_issuer_hello_receipt_missing\")?;",
        "self.peer = Some(MessageProcess::receive(received, policy.code(role), original, costs)?);",
        "let frame = packet.frame();", "self.hello_packet = Some(packet);",
    ])
    && methods["admit_received_hello"].contains(&fragment("let role = match &packet { Packet::StageHello { role, .. } => *role, Packet::FreezeHello { .. } | Packet::BackupObserveHello { .. } | Packet::RestorePrepareHello { .. } | Packet::RestoreFinishHello { .. } | Packet::RestoreRoleHello { .. } => NativeRole::EpochController, Packet::RestoreAppHello { .. } | Packet::RestoreAppConfirmHello { .. } => { NativeRole::AppHost } _ => anyhow::bail!(\"native_enrollment_role_order\"), };"))
    && ordered("admit_received_backup", &[
        "self.require_binding(socket, original)?;", "let packet = protocol::decode(bytes)?;",
        "matches!(packet, Packet::BackupObserveBind { .. })",
        "let received = self.backup_raw.take().context(\"native_issuer_backup_receipt_missing\")?;",
        "self.anchors = Some(ForwardedJobAnchors::receive(received, self.peer.as_mut().context(\"native_issuer_controller_missing\")?, code, original, costs)?);",
        "self.backup_packet = Some(packet);",
    ])
    && methods["require_binding"].contains(&fragment("std::rc::Rc::ptr_eq(saved, socket)"))
    && methods["require_binding"].contains(&fragment("self.original.as_mut().context(\"native_issuer_attempt_original_missing\")?.check(original)"))
    && methods["post_process"].contains(&fragment("current.process.check(original)?;"))
    && methods["post_process"].contains(&fragment("else if let Some(process) = &mut self.process { process.check(original)?; }"))
    && methods["post_namespace"].contains(&fragment("current.namespace.check(original)?;"))
    && methods["post_namespace"].contains(&fragment("else if let Some(namespace) = &mut self.namespace { namespace.check(original)?; }"))
    && methods["post_peer"].contains(&fragment("peer.check_identity(original, &costs.hashes(Subject::Requester))?;"))
    && methods["post_anchors"].contains(&fragment("anchors.check(original, &costs.hashes(Subject::Requester))?;"))
    && methods["post_original"].contains(&fragment("saved.check(original)?;"))
    && methods["post_issuer_resource"].contains(&fragment("require_idle_socket_profile(&self.socket)"))
    && !methods["post_issuer_resource"].contains("idle_open")
    && !methods["post_issuer_resource"].contains("poll")
    && ordered("backup_observe", &[
        "channel.receive_backup_anchors_into(attempt, &job_code, original, &costs.hashes(Subject::Requester))?;",
        "let anchors = attempt.anchors.as_mut().context(\"native_issuer_anchors_missing\")?;",
        "anchors.observe_runtime(&issuer.policy, hello.intent.as_bytes(), original, costs)?",
        "channel.send(&Packet::BackupObserveGrant { observation: Box::new(observation) }, original)?;",
    ])
    && methods["drop"] == fragment("fn drop(&mut self) { self.refused = true; }")
    && methods["refuse_exchange"].contains(&fragment("self.refused = true; if let Some(channel) = channel { channel.refuse(); } original.refuse();"))
    && !methods["refuse_exchange"].contains("parent")
    && ["receive_role_into", "receive_backup_anchors_into"].iter().all(|name| {
        let body = &methods[name];
        !body.contains(" loop ") && !body.contains(&fragment("NativeAcquisition::begin"))
    })
}

#[test]
fn actual_issuer_attempt_keeps_partial_owners_through_posts_and_separate_fatal_health() {
    let actual = issuer_connection_sources();
    assert!(issuer_custody_contract(&actual));
    for (name, before, after) in [
        ("posts", "self.native.post_process", "unrelated_process"),
        ("posts", "self.native.post_namespace", "unrelated_namespace"),
        ("posts", "self.native.post_peer", "unrelated_peer"),
        ("posts", "self.native.post_anchors", "unrelated_anchors"),
        ("posts", "self.native.post_original", "unrelated_original"),
        (
            "post_resource",
            "return channel.post_issuer_resource();",
            "return Ok(());",
        ),
        (
            "run_once",
            "let checked = std::panic::catch_unwind",
            "let checked = unrelated",
        ),
        (
            "run_once",
            "NativeAcquisition::begin(5)?",
            "NativeAcquisition::begin(60)?",
        ),
        ("run_once", "!matches!(&checked, Ok(Ok(())))", "false"),
        (
            "run_once",
            "if health_failed { LoopControl::Stop } else { LoopControl::Continue }",
            "LoopControl::Continue",
        ),
        (
            "run_once",
            "[served, posts, checked, retained]",
            "[checked, posts, served, retained]",
        ),
        (
            "run_once",
            "drop(self); let exported = recorder.emit(&costs, outcome);",
            "let exported = recorder.emit(&costs, outcome);",
        ),
        (
            "serve_selected",
            "self.native.admit_issuer_prefix(self.issuer, original, costs)?;",
            "Ok::<(),anyhow::Error>(())?;",
        ),
        (
            "serve_selected",
            "self.native.admit_issuer_prefix(self.issuer, original, costs)?;",
            "self.native.admit_issuer_prefix(self.issuer, original, costs)?; self.native.admit_issuer_prefix(self.issuer, original, costs)?;",
        ),
        (
            "admit_issuer_prefix",
            "current_policy == issuer.policy",
            "true",
        ),
        (
            "admit_issuer_prefix",
            "current.require_node_init(acquisition)?;",
            "",
        ),
        (
            "admit_issuer_prefix",
            "current.data == issuer.certificate.data.process",
            "true",
        ),
        ("acquire", "snapshot.process.check(acquisition)?;", ""),
        ("acquire", "snapshot.namespace.check(acquisition)?;", ""),
        (
            "acquire",
            "[process_post, namespace_post]",
            "[process_post]",
        ),
        ("acquire", "[requested, posts]", "[requested]"),
        (
            "admit_issuer_prefix",
            "&mut self.process, &mut self.namespace, &mut self.current",
            "&mut None, &mut None, &mut None",
        ),
        (
            "serve",
            "channel.receive_role_into(&issuer.policy, attempt, acquisition, &costs.hashes(Subject::Requester))",
            "channel.receive_role(&issuer.policy, acquisition, &costs.hashes(Subject::Requester))",
        ),
        (
            "retain_hello",
            "self.hello_raw = Some(received);",
            "drop(received);",
        ),
        (
            "retain_backup",
            "self.backup_raw = Some(received);",
            "drop(received);",
        ),
        ("begin_backup", "self.backup_attempted = true;", ""),
        (
            "admit_received_hello",
            "self.peer = Some(MessageProcess::receive(received, policy.code(role), original, costs)?);",
            "let peer = MessageProcess::receive(received, policy.code(role), original, costs)?;",
        ),
        (
            "admit_received_hello",
            "NativeRole::EpochController",
            "NativeRole::AppHost",
        ),
        (
            "admit_received_hello",
            "NativeRole::AppHost",
            "NativeRole::EpochController",
        ),
        (
            "admit_received_backup",
            "Packet::BackupObserveBind { .. }",
            "Packet::StageBind { .. }",
        ),
        (
            "require_binding",
            "std::rc::Rc::ptr_eq(saved, socket)",
            "true",
        ),
        ("post_process", "current.process.check(original)?;", ""),
        (
            "post_process",
            "else if let Some(process) = &mut self.process { process.check(original)?; }",
            "",
        ),
        ("post_namespace", "current.namespace.check(original)?;", ""),
        (
            "post_namespace",
            "else if let Some(namespace) = &mut self.namespace { namespace.check(original)?; }",
            "",
        ),
        (
            "post_peer",
            "peer.check_identity(original, &costs.hashes(Subject::Requester))?;",
            "",
        ),
        (
            "post_anchors",
            "anchors.check(original, &costs.hashes(Subject::Requester))?;",
            "",
        ),
        ("post_original", "saved.check(original)?;", ""),
        (
            "post_issuer_resource",
            "require_idle_socket_profile(&self.socket)",
            "Ok(())",
        ),
        (
            "post_issuer_resource",
            "require_idle_socket_profile(&self.socket)",
            "idle_open(&self.socket)",
        ),
        (
            "drop",
            "self.refused = true;",
            "self.refused = true; original.refuse();",
        ),
    ] {
        let before = fragment(before);
        assert_eq!(
            actual[name].matches(&before).count(),
            1,
            "unique actual issuer mutation {name}: {before}"
        );
        let mut mutant = actual.clone();
        mutant.insert(name, actual[name].replacen(&before, &fragment(after), 1));
        assert!(
            !issuer_custody_contract(&mutant),
            "issuer mutation survived {name}: {before}"
        );
    }
}

fn issuer_receiver_frontier(method: &syn::ImplItemFn, backup: bool) -> bool {
    let signature = if backup {
        "fn receive_backup_anchors_into(&mut self, attempt: &mut super::service::IssuerConnectionAttempt, code: &Digest, acquisition: &mut NativeAcquisition, costs: &HashCosts) -> Result<()>"
    } else {
        "fn receive_role_into(&mut self, policy: &super::policy::EnrollmentPolicy, attempt: &mut super::service::IssuerConnectionAttempt, acquisition: &mut NativeAcquisition, costs: &HashCosts) -> Result<()>"
    };
    if canonical(method.sig.to_token_stream()).to_string() != fragment(signature)
        || canonical(method.vis.to_token_stream()).to_string() != fragment("pub(super)")
    {
        return false;
    }
    let syn::Stmt::Local(local) = &method.block.stmts[0] else {
        return false;
    };
    let Some(init) = &local.init else {
        return false;
    };
    let syn::Expr::Call(call) = &*init.expr else {
        return false;
    };
    let syn::Expr::Paren(closure) = &*call.func else {
        return false;
    };
    let syn::Expr::Closure(closure) = &*closure.expr else {
        return false;
    };
    let syn::Expr::Block(block) = &*closure.body else {
        return false;
    };
    let statements = &block.block.stmts;
    let receiving = if backup {
        "let received = net::recv_pidfd_rights_packet(&self.socket, &mut [IoSliceMut::new(&mut bytes)], net::PidfdRightsCount::Two)?;"
    } else {
        "let received = net::recv_pidfd_packet(&self.socket, &mut [IoSliceMut::new(&mut bytes)])?;"
    };
    let positions = statements
        .iter()
        .enumerate()
        .filter_map(|(i, stmt)| {
            (canonical(stmt.to_token_stream()).to_string() == fragment(receiving)).then_some(i)
        })
        .collect::<Vec<_>>();
    let [i] = positions.as_slice() else {
        return false;
    };
    *i >= 2
        && statements.len() > *i + 3
        && canonical(statements[*i - 2].to_token_stream()).to_string()
            == fragment("wait(&self.socket, PollFlags::IN, acquisition)?;")
        && canonical(statements[*i - 1].to_token_stream()).to_string()
            == fragment("acquisition.remaining()?;")
        && canonical(statements[*i + 2].to_token_stream()).to_string()
            == fragment(if backup {
                "attempt.retain_backup(received);"
            } else {
                "attempt.retain_hello(received);"
            })
        && !statements.iter().any(|stmt| {
            matches!(
                stmt,
                syn::Stmt::Expr(
                    syn::Expr::Loop(_) | syn::Expr::While(_) | syn::Expr::ForLoop(_),
                    _
                )
            )
        })
}

#[test]
fn actual_issuer_receivers_retain_one_receipt_before_decode_and_packet_delivery() {
    let file = syn::parse_file(include_str!("channel.rs")).unwrap();
    for (name, backup) in [
        ("receive_role_into", false),
        ("receive_backup_anchors_into", true),
    ] {
        let methods = file
            .items
            .iter()
            .filter_map(|item| match item {
                syn::Item::Impl(item)
                    if item.self_ty.to_token_stream().to_string() == "Channel" =>
                {
                    Some(item)
                }
                _ => None,
            })
            .flat_map(|item| &item.items)
            .filter_map(|item| match item {
                syn::ImplItem::Fn(item) if item.sig.ident == name => Some(item),
                _ => None,
            })
            .collect::<Vec<_>>();
        let [actual] = methods.as_slice() else {
            panic!("unique actual fixed receiver");
        };
        assert!(
            issuer_receiver_frontier(actual, backup),
            "actual receiver {name}"
        );
        let mut foreign = (*actual).clone();
        let argument = foreign.sig.inputs.iter_mut().find_map(|argument| match argument {
            syn::FnArg::Typed(argument) if matches!(&*argument.pat, syn::Pat::Ident(pattern) if pattern.ident == "attempt") => Some(argument),
            _ => None,
        }).unwrap();
        argument.ty = syn::parse_quote!(&mut ForeignConnectionAttempt);
        assert!(!issuer_receiver_frontier(&foreign, backup));
        let mut public = (*actual).clone();
        public.vis = syn::parse_quote!(pub);
        assert!(!issuer_receiver_frontier(&public, backup));
        let mut mutant = (*actual).clone();
        let syn::Stmt::Local(local) = &mut mutant.block.stmts[0] else {
            unreachable!()
        };
        let syn::Expr::Call(call) = &mut *local.init.as_mut().unwrap().expr else {
            unreachable!()
        };
        let syn::Expr::Paren(closure) = &mut *call.func else {
            unreachable!()
        };
        let syn::Expr::Closure(closure) = &mut *closure.expr else {
            unreachable!()
        };
        let syn::Expr::Block(block) = &mut *closure.body else {
            unreachable!()
        };
        let target = block
            .block
            .stmts
            .iter()
            .position(|stmt| {
                canonical(stmt.to_token_stream())
                    .to_string()
                    .starts_with(&fragment("let received = net::"))
            })
            .unwrap();
        let old = block.block.stmts[target].clone();
        block.block.stmts[target] = syn::parse_quote!(loop { #old });
        assert!(!issuer_receiver_frontier(&mutant, backup));
    }
}

#[test]
fn issuer_request_health_schedule_keeps_first_primary_but_never_advances_after_health_failure() {
    use std::{cell::RefCell, rc::Rc};
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Mark {
        Ok,
        Error(u8),
        Panic(u8),
    }
    struct Held(Rc<RefCell<Vec<usize>>>, usize);
    impl Drop for Held {
        fn drop(&mut self) {
            self.0.borrow_mut().push(self.1);
        }
    }
    let schedules = (0..=5)
        .flat_map(|entered| {
            (0..9).flat_map(move |failure| {
                (0..3).flat_map(move |kind| {
                    (0..3).map(move |health| (entered, failure, kind, health))
                })
            })
        })
        .collect::<Vec<_>>();
    for replay in 0..2 {
        for &(entered, failure, kind, health) in &schedules {
            let events = Rc::new(RefCell::new(Vec::new()));
            let mut owners = Vec::new();
            for owner in 0..entered {
                owners.push(Held(Rc::clone(&events), 100 + owner));
            }
            let event = |id: usize, failed: bool, kind: u8| {
                events.borrow_mut().push(id);
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> anyhow::Result<()> {
                    if failed && kind == 1 {
                        return Err(anyhow::Error::new(std::io::Error::from_raw_os_error(
                            id as i32 + 1,
                        )));
                    }
                    if failed && kind == 2 {
                        std::panic::panic_any(id as u8);
                    }
                    Ok(())
                }))
            };
            let requested = event(0, failure == 0, kind);
            let mut posts = Vec::new();
            for post in 1..=6 {
                posts.push(event(post, failure == post, kind));
            }
            let posts: [std::thread::Result<anyhow::Result<()>>; 6] = posts
                .try_into()
                .unwrap_or_else(|_| panic!("exact six post results"));
            let posts = crate::security_epoch::bootstrap::settle_scheduled_backup_posts(posts);
            let health_result = event(7, health != 0, health);
            let health_failed = !matches!(&health_result, Ok(Ok(())));
            let actual = crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
                requested,
                posts,
                health_result,
            ]);
            let actual = match actual {
                Ok(Ok(())) => Mark::Ok,
                Ok(Err(error)) => Mark::Error(
                    (error
                        .downcast_ref::<std::io::Error>()
                        .unwrap()
                        .raw_os_error()
                        .unwrap()
                        - 1) as u8,
                ),
                Err(panic) => Mark::Panic(*panic.downcast::<u8>().unwrap()),
            };
            let expected = if failure <= 6 && kind != 0 {
                if kind == 1 {
                    Mark::Error(failure as u8)
                } else {
                    Mark::Panic(failure as u8)
                }
            } else if health == 1 {
                Mark::Error(7)
            } else if health == 2 {
                Mark::Panic(7)
            } else {
                Mark::Ok
            };
            assert_eq!(actual, expected, "replay {replay}");
            // Model the next-loop edge separately from first-primary choice.
            let next_request = !health_failed && !matches!(actual, Mark::Panic(_));
            assert_eq!(
                next_request,
                health == 0 && !matches!(expected, Mark::Panic(_))
            );
            drop(owners);
            if next_request {
                events.borrow_mut().push(8);
            }
            let events = events.borrow();
            assert_eq!(&events[..8], &[0, 1, 2, 3, 4, 5, 6, 7]);
            assert!(
                events
                    .iter()
                    .position(|n| *n == 100)
                    .is_none_or(|drop| drop > 7)
            );
            assert_eq!(
                events.iter().filter(|n| **n == 8).count(),
                usize::from(next_request)
            );
        }
    }
}

// These controls bind existing temporal premises only. They cannot construct
// an enrolled owner or qualify the still-closed ACK/Source/terminal path.
fn backup_time_body(source: &str, owner: &str, method: &str) -> String {
    canonical(
        outer_selected_method(source, owner, method)
            .block
            .to_token_stream(),
    )
    .to_string()
}

fn backup_time_ordered(body: &str, required: &[&str]) -> bool {
    let mut tail = body;
    for value in required {
        let value = fragment(value);
        if body.matches(&value).count() != 1 {
            return false;
        }
        let Some(at) = tail.find(&value) else {
            return false;
        };
        tail = &tail[at + value.len()..];
    }
    true
}

// Close every actual use of this budget, not just the old calls' presence.
// Extra aliases, shadowing, field writes, context narrowing or arguments leave
// an unaccounted path/use. Parse macro expressions too; unknown macro syntax
// mentioning this variable cannot hide an extra mutable loan.
fn backup_budget_uses(
    block: &syn::Block,
    root: &str,
    bindings: usize,
    budget_fields: usize,
    expected: &[(&str, &str)],
) -> bool {
    use syn::parse::Parser;
    use syn::visit::Visit;
    struct Uses<'a> {
        root: &'a str,
        paths: usize,
        bindings: usize,
        budget_fields: usize,
        uses: Vec<(String, String)>,
        opaque: bool,
    }
    fn names(expression: &syn::Expr, root: &str) -> bool {
        matches!(expression, syn::Expr::Path(path) if path.qself.is_none() && path.path.is_ident(root))
    }
    fn mentions(tokens: proc_macro2::TokenStream, root: &str) -> bool {
        tokens.into_iter().any(|token| match token {
            proc_macro2::TokenTree::Ident(ident) => ident == root,
            proc_macro2::TokenTree::Group(group) => mentions(group.stream(), root),
            _ => false,
        })
    }
    impl<'ast> Visit<'ast> for Uses<'_> {
        fn visit_expr_path(&mut self, path: &'ast syn::ExprPath) {
            if path.qself.is_none() && path.path.is_ident(self.root) {
                self.paths += 1;
            }
            syn::visit::visit_expr_path(self, path);
        }
        fn visit_pat_ident(&mut self, pattern: &'ast syn::PatIdent) {
            if pattern.ident == self.root {
                self.bindings += 1;
            }
            syn::visit::visit_pat_ident(self, pattern);
        }
        fn visit_expr_field(&mut self, field: &'ast syn::ExprField) {
            if matches!(&field.member, syn::Member::Named(name) if name == "budget") {
                self.budget_fields += 1;
            }
            syn::visit::visit_expr_field(self, field);
        }
        fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
            if names(&call.receiver, self.root) {
                self.uses.push((
                    "method".into(),
                    canonical(call.to_token_stream()).to_string(),
                ));
            }
            if call.args.iter().any(|arg| names(arg, self.root)) {
                self.uses.push((
                    "argument".into(),
                    canonical(call.to_token_stream()).to_string(),
                ));
            }
            syn::visit::visit_expr_method_call(self, call);
        }
        fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
            if call.args.iter().any(|arg| names(arg, self.root)) {
                self.uses.push((
                    "argument".into(),
                    canonical(call.to_token_stream()).to_string(),
                ));
            }
            syn::visit::visit_expr_call(self, call);
        }
        fn visit_expr_struct(&mut self, value: &'ast syn::ExprStruct) {
            for field in &value.fields {
                if names(&field.expr, self.root) {
                    self.uses.push((
                        "field".into(),
                        canonical(value.path.to_token_stream()).to_string(),
                    ));
                }
            }
            syn::visit::visit_expr_struct(self, value);
        }
        fn visit_macro(&mut self, value: &'ast syn::Macro) {
            // The real read_once header refusal constructs this one fixed
            // error. No formatting, foreign value, alias or other macro path.
            if value.path.to_token_stream().to_string() == "anyhow :: anyhow"
                && syn::parse2::<syn::LitStr>(value.tokens.clone())
                    .is_ok_and(|text| text.value() == "security_epoch_transaction_header_fields")
            {
                return;
            }
            if !["ensure", "matches", "json"]
                .iter()
                .any(|name| value.path.is_ident(name))
            {
                self.opaque = true;
                return;
            }
            if let Ok(expressions) =
                syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated
                    .parse2(value.tokens.clone())
            {
                for expression in expressions {
                    self.visit_expr(&expression);
                }
            } else if mentions(value.tokens.clone(), self.root) {
                self.opaque = true;
            }
        }
    }
    let mut actual = Uses {
        root,
        paths: 0,
        bindings: 0,
        budget_fields: 0,
        uses: Vec::new(),
        opaque: false,
    };
    actual.visit_block(block);
    !actual.opaque
        && actual.paths == expected.len()
        && actual.bindings == bindings
        && actual.budget_fields == budget_fields
        && actual.uses
            == expected
                .iter()
                .map(|(kind, value)| ((*kind).to_owned(), fragment(value)))
                .collect::<Vec<_>>()
}

fn backup_read_budget_custody_contract(counter: &str, budgets: &str) -> bool {
    let read = outer_selected_method(counter, "CounterRequest < '_ >", "read_retained");
    let retained = outer_selected_function(budgets, "read_with_budget_retained");
    let once = outer_selected_function(budgets, "read_once");
    let rollback = outer_selected_method(budgets, "ReadTransaction", "rollback");
    let call = outer_selected_method(budgets, "Budget", "call");
    let post = outer_selected_method(counter, "CounterRequest < '_ >", "post");
    let port = outer_selected_method(counter, "CounterReadPort < '_ , '_ , '_ , '_ >", "post");
    let file = syn::parse_file(counter).unwrap();
    let methods = file
        .items
        .iter()
        .filter_map(|item| match item {
            syn::Item::Impl(block)
                if block.trait_.is_some()
                    && block.self_ty.to_token_stream().to_string()
                        == "CounterReadPort < '_ , '_ , '_ , '_ >" =>
            {
                Some(block)
            }
            _ => None,
        })
        .flat_map(|block| block.items.iter())
        .filter_map(|item| match item {
            syn::ImplItem::Fn(method) => Some(method.sig.ident.to_string()),
            _ => None,
        })
        .collect::<Vec<_>>();
    let file = syn::parse_file(budgets).unwrap();
    let decoding = file.items.iter().find_map(|item| match item {
        syn::Item::Trait(item) if item.ident == "Port" => {
            item.items.iter().find_map(|item| match item {
                syn::TraitItem::Fn(method) if method.sig.ident == "decoding_sample" => {
                    method.default.as_ref()
                }
                _ => None,
            })
        }
        _ => None,
    });
    // The whole mutable containers must not escape either. Keep these two
    // fixed existing envelopes closed, including every error/unwind post;
    // presence of the old budget calls alone would miss opaque_pending(pending).
    canonical(read.block.to_token_stream()).to_string()
        == fragment(
            r#"{
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            pending.enter(self)?;
            ensure!(self.connection.selection == Digest::of(selection)? && names.matches_selection(selection), "epoch_counter_request_selection_changed");
            self.check(stage)?;
            let budget = self.request.acquisition.budget()?;
            pending.read = Some(firestore::PendingEpochRead::new(budget));
            firestore::read_with_budget_retained(&mut CounterReadPort { request: self, stage }, names, pending.read.as_mut().expect("installed actual coherent read"))
        }));
        let posted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { self.post_retained_read(stage, pending) }));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&posted, Ok(Ok(()))) { self.refuse(); pending.refuse(); }
        settle_counter_read_result(requested, posted)?;
        pending.state = CounterReadState::Checked; Ok(())
    }"#,
        )
        && canonical(retained.block.to_token_stream()).to_string()
            == fragment(
                r#"{
            let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                ensure!(pending.state == PendingEpochReadState::Entered && pending.budget.is_some() && pending.observation.is_none(), "security_epoch_read_attempt_spent");
                let budget = pending.budget.as_mut().expect("installed actual read budget");
                let mut snapshot = read_once(port, budget, names)?;
                if names.activate.is_none() && let Some(Versioned { value: AuthorityRecord { phase: Phase::ActiveFirstHolder { completion }, .. }, .. }) = &snapshot.root {
                    let operation = completion.operation.clone();
                    let complete = Names::new(&names.selection, &names.bootstrap, Some(&operation))?;
                    snapshot = read_once(port, budget, &complete)?;
                    ensure!(matches!(&snapshot.root, Some(root) if matches!(&root.value.phase, Phase::ActiveFirstHolder { completion } if completion.operation == operation)), "security_epoch_discovery_state_changed");
                }
                kernel::reconcile(&names.selection, &Request::CreateInitialAuthority { bootstrap: names.bootstrap.clone() }, &snapshot)?;
                budget.remaining_decoding(port)?;
                let selection = Digest::of(&names.selection)?;
                let budget = pending.budget.take().expect("prevalidated actual read budget");
                pending.observation = Some(EpochObservation { selection, snapshot, budget, valid: true, local: PhantomData });
                pending.state = PendingEpochReadState::Ready; Ok(())
            }));
            if !matches!(&requested, Ok(Ok(()))) { pending.refuse(); }
            match requested { Err(panic) => std::panic::resume_unwind(panic), Ok(result) => result }
        }"#,
            )
        && backup_budget_uses(
            &read.block,
            "budget",
            1,
            0,
            &[("argument", "firestore::PendingEpochRead::new(budget)")],
        )
        && backup_budget_uses(
            &retained.block,
            "budget",
            2,
            3,
            &[
                ("argument", "read_once(port, budget, names)"),
                ("argument", "read_once(port, budget, &complete)"),
                ("method", "budget.remaining_decoding(port)"),
                ("field", "EpochObservation"),
            ],
        )
        && backup_time_ordered(
            &canonical(retained.block.to_token_stream()).to_string(),
            &[
                "ensure!(pending.state == PendingEpochReadState::Entered && pending.budget.is_some() && pending.observation.is_none(), \"security_epoch_read_attempt_spent\");",
                "let budget = pending.budget.as_mut().expect(\"installed actual read budget\");",
                "let mut snapshot = read_once(port, budget, names)?;",
                "snapshot = read_once(port, budget, &complete)?;",
                "budget.remaining_decoding(port)?;",
                "let budget = pending.budget.take().expect(\"prevalidated actual read budget\");",
                "pending.observation = Some(EpochObservation { selection, snapshot, budget, valid: true, local: PhantomData });",
                "pending.state = PendingEpochReadState::Ready;",
            ],
        )
        && backup_budget_uses(
            &once.block,
            "budget",
            0,
            0,
            &[
                (
                    "method",
                    "budget.call(port, &names.endpoint(\"batchGet\"), &names.read_body()?)",
                ),
                ("argument", "transaction.rollback(port, budget, names)"),
                ("method", "budget.remaining_decoding(port)"),
            ],
        )
        && backup_budget_uses(
            &rollback.block,
            "budget",
            0,
            0,
            &[
                (
                    "method",
                    "budget.call(port, &names.endpoint(\"rollback\"), &body)",
                ),
                ("method", "budget.remaining_decoding(port)"),
            ],
        )
        && backup_budget_uses(
            &call.block,
            "self",
            0,
            0,
            &[
                ("argument", "port.post(url, body, self, MAX_BYTES)"),
                ("method", "self.remaining_decoding(port)"),
            ],
        )
        && backup_budget_uses(
            &post.block,
            "budget",
            0,
            0,
            &[
                (
                    "method",
                    "budget.remaining_native(&mut self.request.acquisition)",
                ),
                (
                    "method",
                    "budget.remaining_native(&mut self.request.acquisition)",
                ),
            ],
        )
        && backup_budget_uses(
            &port.block,
            "budget",
            0,
            0,
            &[
                ("method", "budget.remaining(self)"),
                (
                    "argument",
                    "self.request.post(self.stage, url, body, budget, max_bytes)",
                ),
            ],
        )
        && methods == ["sample", "post", "refuse"]
        && decoding.is_some_and(|body| {
            canonical(body.to_token_stream()).to_string() == fragment("{ self.sample() }")
        })
        && backup_time_body(counter, "CounterReadPort < '_ , '_ , '_ , '_ >", "sample")
            == fragment("{ self.request.sample(self.stage) }")
        && backup_time_body(budgets, "Budget", "remaining")
            == fragment("{ let sample = port.sample()?; self.observe(sample) }")
        && backup_time_body(budgets, "Budget", "remaining_decoding")
            == fragment("{ self.observe(port.decoding_sample()?) }")
        && backup_time_body(budgets, "Budget", "remaining_native")
            == fragment("{ self.observe(acquisition.sample()?) }")
        && backup_time_body(budgets, "Budget", "observe")
            == fragment(
                r#"{
            ensure!(sample.domain == self.domain && sample.elapsed >= self.latest, "security_epoch_clock_domain_or_rewind");
            self.latest = sample.elapsed;
            let elapsed = sample.elapsed.checked_sub(self.start).context("security_epoch_clock_rewind")?;
            let remaining = self.limit.checked_sub(elapsed).context("security_epoch_acquisition_expired")?;
            ensure!(!remaining.is_zero(), "security_epoch_acquisition_expired"); Ok(remaining)
        }"#,
            )
        && backup_time_body(budgets, "PendingEpochRead", "new")
            == fragment(
                "{ Self { budget: Some(budget), observation: None, state: PendingEpochReadState::Entered } }",
            )
        && backup_time_body(budgets, "PendingEpochRead", "move_ready")
            == fragment(
                r#"{
            if self.state != PendingEpochReadState::Ready || self.observation.is_none() || self.budget.is_some() { self.refuse(); anyhow::bail!("security_epoch_retained_read_not_ready"); }
            let observed = self.observation.take().expect("prevalidated whole read observation");
            self.state = PendingEpochReadState::Transferred; Ok(observed)
        }"#,
            )
        && backup_time_body(counter, "PendingCounterRead", "move_checked")
            == fragment(
                r#"{
            if self.state != CounterReadState::Checked || self.read.is_none() { self.refuse(); anyhow::bail!("epoch_counter_read_not_checked"); }
            let result = self.read.as_mut().expect("prevalidated actual retained read").move_ready();
            if result.is_err() { self.refuse(); }
            let observed = result?; self.state = CounterReadState::Transferred; Ok(observed)
        }"#,
            )
}

fn backup_read_time_domination_contract(
    counter: &str,
    clock: &str,
    budgets: &str,
    owner: &str,
    stage: &str,
    frame: &str,
    outer: &str,
) -> bool {
    let read = backup_time_body(counter, "CounterRequest < '_ >", "read_retained");
    let sample = backup_time_body(counter, "CounterRequest < '_ >", "sample");
    let finish = backup_time_body(counter, "CounterRequest < '_ >", "finish");
    let budget = backup_time_body(clock, "NativeAcquisition", "budget");
    let original = backup_time_body(budgets, "Budget", "from_original_parts");
    let join = backup_time_body(clock, "NativeAcquisition", "join_view_retained");
    let meet = backup_time_body(owner, "SameEnrolledOwner", "meet_current_read_view");
    let exchange = backup_time_body(clock, "NativeAcquisition", "exchange_views");
    let storage = backup_time_body(
        stage,
        "EnrolledStorageStage < '_ , '_ >",
        "check_storage_acquisition",
    );
    let serving = backup_time_body(
        stage,
        "EnrolledRoleStage < '_ >",
        "check_serving_acquisition",
    );
    let retirement = backup_time_body(clock, "NativeConnectionClock", "retire_checked");
    let scope = backup_time_body(clock, "NativeAcquisition", "require_scope");
    let observe = backup_time_body(clock, "NativeAcquisition", "observe");
    backup_read_budget_custody_contract(counter, budgets)
        && backup_time_body(clock, "NativeAcquisition", "exchange_current_views") == fragment("{ self.exchange_views(other, AcquisitionScope::Current) }")
        && backup_time_body(clock, "NativeAcquisition", "join_current_view_retained") == fragment("{ self.join_view_retained(current, AcquisitionScope::Current) }")
        && backup_time_body(budgets, "Budget", "from_native_origin") == fragment("{ Self::from_original_parts(sample, origin, deadline, ACQUISITION_BUDGET) }")
        && backup_time_ordered(&read, &[
        "pending.enter(self)?;", "self.check(stage)?;",
        "let budget = self.request.acquisition.budget()?;",
        "pending.read = Some(firestore::PendingEpochRead::new(budget));",
        "request: self", "self.post_retained_read(stage, pending)",
        "pending.state = CounterReadState::Checked;",
    ])
        && ["Budget::begin", "for_context", "narrow_for_context", "constrain_to"]
            .iter().all(|path| !read.contains(&fragment(path)))
        && backup_time_ordered(&sample, &[
            "attempt.child = Some(stage.narrow_io_acquisition_retained(self.connection.store.max_lease_seconds, &mut attempt.narrow)?);",
            "self.request.acquisition.join_current_view_retained",
            "self.connection.credential.check(&mut self.request.acquisition, self.connection.store.max_lease_seconds)?;",
            "self.connection.owner.meet_current_read_view(stage, &mut self.request.acquisition)?;",
            "self.connection.owner.check(stage)?; let sample = self.request.acquisition.sample()?;",
        ])
        && finish == fragment("{ self.check(stage)?; self.request.completed = true; Ok(()) }")
        && budget.contains(&fragment("AcquisitionScope::Current | AcquisitionScope::InitialFirstHolder => { Budget::from_native_origin(self.sample()?, self.origin, self.deadline) }"))
        && original == fragment(r#"{
            ensure!(sample.elapsed >= origin && sample.elapsed < deadline && deadline > origin && deadline-origin <= maximum, "security_epoch_original_native_budget");
            Ok(Self { domain: sample.domain, start: origin, latest: sample.elapsed, limit: deadline-origin })
        }"#)
        && backup_time_ordered(&join, &[
            "Rc::ptr_eq(&self.observation, &current.observation)",
            "self.domain == current.domain", "self.process == current.process",
            "self.origin == current.origin", "self.deadline <= current.deadline",
            "let sample = current.sample()?; self.observe(sample.elapsed)?; self.sample()?;",
        ])
        && meet == fragment(r#"{
            let result = (|| { self.check(stage)?; stage.require_current_role()?; stage.acquisition.as_mut().exchange_current_views(actual)?; stage.check() })();
            if result.is_err() { self.refused=true; stage.owner.refused=true; stage.acquisition.refuse(); actual.refuse(); }
            result
        }"#)
        && backup_time_ordered(&exchange, &[
            "Rc::ptr_eq(&self.observation, &other.observation)",
            "self.domain == other.domain", "self.process == other.process",
            "self.origin == other.origin",
            "let ceiling = self.deadline.min(other.deadline);",
            "self.deadline = ceiling; other.deadline = ceiling;",
            "let incoming = other.sample()?; self.observe(incoming.elapsed)?;",
            "let outgoing = self.sample()?; other.observe(outgoing.elapsed)?;",
            "let checked = other.sample()?; self.observe(checked.elapsed)?;",
        ])
        && backup_time_ordered(&storage, &[
            "let current = self.stage.acquisition.as_mut().sample()?;",
            "let child = acquisition.sample()?;",
            "child.domain == current.domain", "child_origin == origin",
            "child_deadline <= deadline.min(self.stage.deadline)", "self.stage.check()",
        ])
        && serving == fragment("{ self.require_purpose(super::StagePurpose::CurrentRole)?; self.storage()?.check_storage_acquisition(acquisition) }")
        && backup_time_ordered(&retirement, &[
            "original.require_scope(AcquisitionScope::Current)?;",
            "let observed = original.observation.get();",
            "retired_at: Some(observed.latest)", "original.valid = false;",
        ])
        && backup_time_ordered(&scope, &["self.scope == scope", "self.sample().map(|_| ())"])
        && backup_time_ordered(&observe, &[
            "let original = self.observation.get();", "now < original.latest",
            "now < shared.get().latest", "now < self.origin", "now >= self.deadline",
            "self.refuse();", "self.observation.set(OriginalObservation { latest: now, ..original });",
        ])
        && saved_backup_retirement_contract(owner, frame, outer)
}

#[test]
fn actual_counter_read_time_bounds_dominate_only_under_the_same_saved_original() {
    let mut stage = syn::parse_file(include_str!("owner/storage.rs")).unwrap();
    stage.items.extend(
        syn::parse_file(include_str!("owner/serving.rs"))
            .unwrap()
            .items,
    );
    let stage = stage.to_token_stream().to_string();
    let inputs = [
        include_str!("../authenticated_reads/connection.rs"),
        include_str!("../native_clock.rs"),
        include_str!("../firestore.rs"),
        include_str!("owner.rs"),
        &stage,
        include_str!("owner/request_frame.rs"),
        include_str!("scheduled_backup_action.rs"),
    ];
    let accepts = |values: [&str; 7]| {
        backup_read_time_domination_contract(
            values[0], values[1], values[2], values[3], values[4], values[5], values[6],
        )
    };
    assert!(accepts(inputs));
    // This real port must use the actual trait default, not a new override
    // that silently supplies a cached or reconstructed decoding sample.
    let mut file = syn::parse_file(inputs[2]).unwrap();
    let mut selected = 0;
    for item in &mut file.items {
        if let syn::Item::Trait(item) = item
            && item.ident == "Port"
        {
            for item in &mut item.items {
                if let syn::TraitItem::Fn(method) = item
                    && method.sig.ident == "decoding_sample"
                {
                    method.default = Some(syn::parse_quote!({ Ok(cached) }));
                    selected += 1;
                }
            }
        }
    }
    assert_eq!(selected, 1);
    let changed = file.to_token_stream().to_string();
    let mut values = inputs;
    values[2] = &changed;
    assert!(!accepts(values));
    let mut file = syn::parse_file(inputs[0]).unwrap();
    let mut selected = 0;
    for item in &mut file.items {
        if let syn::Item::Impl(block) = item
            && block.trait_.is_some()
            && block.self_ty.to_token_stream().to_string()
                == "CounterReadPort < '_ , '_ , '_ , '_ >"
        {
            block.items.push(syn::parse_quote!(
                fn decoding_sample(&mut self) -> Result<Sample> {
                    Ok(cached)
                }
            ));
            selected += 1;
        }
    }
    assert_eq!(selected, 1);
    let changed = file.to_token_stream().to_string();
    let mut values = inputs;
    values[0] = &changed;
    assert!(!accepts(values));
    for (name, from, to) in [
        (
            "read_once",
            "anyhow::anyhow!(\"security_epoch_transaction_header_fields\")",
            "anyhow::anyhow!(foreign)",
        ),
        (
            "read_once",
            "anyhow::anyhow!(\"security_epoch_transaction_header_fields\")",
            "anyhow::anyhow!(\"other_error\")",
        ),
        (
            "read_once",
            "anyhow::anyhow!(\"security_epoch_transaction_header_fields\")",
            "other::anyhow!(\"security_epoch_transaction_header_fields\")",
        ),
        (
            "read_with_budget_retained",
            "read_once(port, budget, names)?",
            "{ budget.constrain_to(replacement, sample)?; read_once(port, budget, names)? }",
        ),
        (
            "read_with_budget_retained",
            "budget, valid: true",
            "budget: replacement, valid: true",
        ),
        (
            "read_with_budget_retained",
            "let budget = pending.budget.take()",
            "let budget = replacement.take()",
        ),
        (
            "read_once",
            "budget.remaining_decoding(port)?;",
            "budget.constrain_to(replacement, sample)?; budget.remaining_decoding(port)?;",
        ),
        (
            "read_once",
            "transaction.rollback(port, budget, names)?;",
            "transaction.rollback(port, replacement, names)?;",
        ),
        (
            "read_with_budget_retained",
            "let budget = pending.budget.as_mut()",
            "opaque_pending(pending)?; let budget = pending.budget.as_mut()",
        ),
        (
            "read_with_budget_retained",
            "let budget = pending.budget.as_mut()",
            "pending.replace_budget()?; let budget = pending.budget.as_mut()",
        ),
        (
            "read_with_budget_retained",
            "let budget = pending.budget.as_mut()",
            "opaque_pending!(pending); let budget = pending.budget.as_mut()",
        ),
        (
            "read_once",
            "budget.remaining_decoding(port)?;",
            "opaque_capture!(); budget.remaining_decoding(port)?;",
        ),
        (
            "read_once",
            "budget.remaining_decoding(port)?;",
            "let alias = &mut *budget; opaque(alias); budget.remaining_decoding(port)?;",
        ),
        (
            "read_once",
            "budget.remaining_decoding(port)?;",
            "opaque_budget!(budget => replacement); budget.remaining_decoding(port)?;",
        ),
        (
            "read_with_budget_retained",
            "let mut snapshot = read_once(port, budget, names)?;",
            "pending.budget = Some(replacement); let mut snapshot = read_once(port, budget, names)?;",
        ),
    ] {
        let mut file = syn::parse_file(inputs[2]).unwrap();
        let mut methods = 0;
        for item in &mut file.items {
            if let syn::Item::Fn(function) = item
                && function.sig.ident == name
            {
                let mut targets = 0;
                let changed = outer_replace_tokens(
                    function.to_token_stream(),
                    &from.parse().unwrap(),
                    &to.parse().unwrap(),
                    &mut targets,
                );
                assert_eq!(targets, 1, "{name}: {from}");
                *function = syn::parse2(changed).unwrap();
                methods += 1;
            }
        }
        assert_eq!(methods, 1);
        let changed = file.to_token_stream().to_string();
        let mut values = inputs;
        values[2] = &changed;
        assert!(
            !accepts(values),
            "real read callee mutation escaped: {name}: {from}"
        );
    }
    for (input, owner, method, from, to) in [
        (
            0,
            "CounterRequest < '_ >",
            "read_retained",
            "pending.enter(self)?;",
            "pending.enter(self)?; opaque_pending(pending)?;",
        ),
        (
            0,
            "CounterRequest < '_ >",
            "read_retained",
            "pending.enter(self)?;",
            "pending.enter(self)?; pending.replace_budget()?;",
        ),
        (
            0,
            "CounterRequest < '_ >",
            "read_retained",
            "pending.enter(self)?;",
            "pending.enter(self)?; opaque_capture!();",
        ),
        (
            1,
            "NativeAcquisition",
            "exchange_current_views",
            "self.exchange_views(other, AcquisitionScope::Current)",
            "Ok(())",
        ),
        (
            1,
            "NativeAcquisition",
            "join_current_view_retained",
            "self.join_view_retained(current, AcquisitionScope::Current)",
            "Ok(())",
        ),
        (
            2,
            "Budget",
            "from_native_origin",
            "deadline, ACQUISITION_BUDGET",
            "deadline + Duration::from_secs(1), ACQUISITION_BUDGET",
        ),
        (
            2,
            "Budget",
            "from_native_origin",
            "origin, deadline",
            "sample.elapsed, deadline",
        ),
        (
            2,
            "PendingEpochRead",
            "new",
            "Some(budget)",
            "Some(replacement)",
        ),
        (
            2,
            "PendingEpochRead",
            "move_ready",
            "self.observation.take()",
            "replacement.take()",
        ),
        (
            0,
            "PendingCounterRead",
            "move_checked",
            ".move_ready()",
            ".replace_budget_and_move()",
        ),
        (
            2,
            "ReadTransaction",
            "rollback",
            "budget.remaining_decoding(port)?;",
            "budget.constrain_to(replacement, sample)?; budget.remaining_decoding(port)?;",
        ),
        (
            2,
            "Budget",
            "call",
            "port.post(url, body, self, MAX_BYTES)?",
            "{ self.constrain_to(replacement, sample)?; port.post(url, body, self, MAX_BYTES)? }",
        ),
        (
            2,
            "Budget",
            "remaining_decoding",
            "self.observe(port.decoding_sample()?)",
            "Ok(Duration::from_secs(5))",
        ),
        (
            2,
            "Budget",
            "observe",
            "self.latest = sample.elapsed;",
            "self.latest = self.start;",
        ),
        (
            0,
            "CounterRequest < '_ >",
            "post",
            "let timeout = budget",
            "let budget = &mut replacement; let timeout = budget",
        ),
        (
            0,
            "CounterReadPort < '_ , '_ , '_ , '_ >",
            "post",
            "self.request.post(self.stage, url, body, budget, max_bytes)",
            "self.request.post(self.stage, url, body, replacement, max_bytes)",
        ),
        (
            0,
            "CounterRequest < '_ >",
            "read_retained",
            "self.check(stage)?;",
            "",
        ),
        (
            0,
            "CounterRequest < '_ >",
            "read_retained",
            "let budget = self.request.acquisition.budget()?;",
            "let budget = Budget::begin(port, 5)?;",
        ),
        (
            0,
            "CounterRequest < '_ >",
            "read_retained",
            "self.check(stage)?; let budget = self.request.acquisition.budget()?;",
            "let budget = self.request.acquisition.budget()?; self.check(stage)?;",
        ),
        (
            0,
            "CounterRequest < '_ >",
            "read_retained",
            "PendingEpochRead::new(budget)",
            "PendingEpochRead::new(replacement)",
        ),
        (
            0,
            "CounterRequest < '_ >",
            "sample",
            "self.connection.owner.meet_current_read_view(stage, &mut self.request.acquisition)?;",
            "",
        ),
        (
            0,
            "CounterRequest < '_ >",
            "finish",
            "self.check(stage)?;",
            "",
        ),
        (
            1,
            "NativeAcquisition",
            "budget",
            "self.origin, self.deadline",
            "self.deadline, self.origin",
        ),
        (
            2,
            "Budget",
            "from_original_parts",
            "sample.elapsed < deadline",
            "sample.elapsed <= deadline",
        ),
        (
            2,
            "Budget",
            "from_original_parts",
            "latest: sample.elapsed",
            "latest: origin",
        ),
        (
            1,
            "NativeAcquisition",
            "join_view_retained",
            "Rc::ptr_eq(&self.observation, &current.observation)",
            "true",
        ),
        (
            1,
            "NativeAcquisition",
            "join_view_retained",
            "self.deadline <= current.deadline",
            "self.deadline >= current.deadline",
        ),
        (
            1,
            "NativeAcquisition",
            "exchange_views",
            "Rc::ptr_eq(&self.observation, &other.observation)",
            "true",
        ),
        (
            1,
            "NativeAcquisition",
            "exchange_views",
            "self.domain == other.domain",
            "true",
        ),
        (
            1,
            "NativeAcquisition",
            "exchange_views",
            "self.process == other.process",
            "true",
        ),
        (
            1,
            "NativeAcquisition",
            "exchange_views",
            "self.origin == other.origin",
            "true",
        ),
        (
            1,
            "NativeAcquisition",
            "exchange_views",
            "self.deadline.min(other.deadline)",
            "self.deadline.max(other.deadline)",
        ),
        (
            1,
            "NativeAcquisition",
            "exchange_views",
            "self.deadline = ceiling;",
            "",
        ),
        (
            1,
            "NativeAcquisition",
            "exchange_views",
            "other.deadline = ceiling;",
            "",
        ),
        (
            1,
            "NativeAcquisition",
            "exchange_views",
            "other.observe(outgoing.elapsed)?;",
            "",
        ),
        (
            3,
            "SameEnrolledOwner",
            "meet_current_read_view",
            "stage.acquisition.as_mut().exchange_current_views(actual)?;",
            "",
        ),
        (
            4,
            "EnrolledStorageStage < '_ , '_ >",
            "check_storage_acquisition",
            "child_deadline <= deadline.min(self.stage.deadline)",
            "child_deadline >= deadline",
        ),
        (
            4,
            "EnrolledRoleStage < '_ >",
            "check_serving_acquisition",
            "self.storage()?.check_storage_acquisition(acquisition)",
            "Ok(())",
        ),
        (
            1,
            "NativeConnectionClock",
            "retire_checked",
            "original.require_scope(AcquisitionScope::Current)?;",
            "",
        ),
        (
            1,
            "NativeAcquisition",
            "require_scope",
            "self.sample().map(|_| ())",
            "Ok(())",
        ),
        (
            1,
            "NativeAcquisition",
            "observe",
            "now >= self.deadline",
            "now > self.deadline",
        ),
        (
            1,
            "NativeAcquisition",
            "observe",
            "now < original.latest",
            "false",
        ),
        (
            1,
            "NativeAcquisition",
            "observe",
            "now < shared.get().latest",
            "false",
        ),
        (
            5,
            "EnrolledRequestFrame",
            "require_backup_original",
            "backup_deadline <= deadline",
            "backup_deadline >= deadline",
        ),
        (
            5,
            "EnrolledRequestFrame",
            "retire_scheduled_backup",
            "clock.retire_checked(original)",
            "Ok(())",
        ),
        (
            6,
            "RetainedScheduledBackupAction < 'controller >",
            "retire",
            "self.parent.retired = true;",
            "self.parent.check()?; self.parent.retired = true;",
        ),
    ] {
        let changed = outer_mutate_method(inputs[input], owner, method, from, to);
        let mut values = inputs;
        values[input] = &changed;
        assert!(
            !accepts(values),
            "temporal premise mutation escaped: {owner}::{method}: {from}"
        );
    }
}

#[test]
fn four_old_budget_time_domination_is_strict_sticky_and_twice_replayable() {
    // Independent scalar histories only, not a native clock/owner constructor.
    // One observer carries the common high-water and narrow final bound; the
    // oracle observes each original budget independently at each actual step.
    let mut outcomes = [0_usize; 2];
    let mut earliest_cut = [false; 4];
    for encoded in 0..256_u32 {
        let deadlines =
            std::array::from_fn::<_, 4, _>(|i| 102 + u64::from((encoded >> (i * 2)) & 3));
        for stage in 101..=*deadlines.iter().min().unwrap() {
            for backup in 101..=stage {
                for first in 100..=106 {
                    for second in 100..=106 {
                        let history = [first, second, 100, backup];
                        let replay = || {
                            let initial = std::array::from_fn::<_, 4, _>(|i| {
                                100 + u64::from((encoded >> (i * 2)) & 3) % (backup - 100)
                            });
                            let mut shared_latest = *initial.iter().max().unwrap();
                            let mut refused = false;
                            let mut observed = initial;
                            let mut oracle_refused = false;
                            let mut results = Vec::new();
                            for now in history {
                                refused |= now < shared_latest || now >= backup;
                                if !refused {
                                    shared_latest = now;
                                }
                                for (latest, deadline) in observed.iter_mut().zip(deadlines) {
                                    oracle_refused |= now < *latest
                                        || now >= deadline
                                        || now >= stage
                                        || now >= backup;
                                    if !oracle_refused {
                                        *latest = now;
                                    }
                                }
                                assert_eq!(!refused, !oracle_refused);
                                results.push(!refused);
                            }
                            results
                        };
                        let observed = replay();
                        assert_eq!(observed, replay());
                        for allowed in &observed {
                            outcomes[usize::from(*allowed)] += 1;
                        }
                        if first == backup {
                            assert!(!observed[0], "equality must refuse");
                        }
                        if backup == stage && first == stage {
                            for (i, deadline) in deadlines.iter().enumerate() {
                                if *deadline == stage
                                    && deadlines
                                        .iter()
                                        .enumerate()
                                        .all(|(j, other)| i == j || other > deadline)
                                {
                                    earliest_cut[i] = true;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    assert!(outcomes.into_iter().all(|count| count > 0));
    assert!(earliest_cut.into_iter().all(|seen| seen));
}

fn fixed_issuer_challenge_receive_contract(source: &str) -> bool {
    let receive = outer_selected_method(
        source,
        "AdmittedScheduledBackupRequest",
        "receive_issuer_challenge_fixed",
    );
    let code = canonical(receive.block.to_token_stream()).to_string();
    let fragments = [
        "std::mem::replace(&mut self.issuer_receive_attempted,true)",
        "self.check(stage,original)?;",
        "stage.require_scheduled_backup_pending_data(pending,envelope)?;",
        "wait(&self.observation.submit.connection.socket,PollFlags::IN,original)?;",
        "self.check(stage,original)?;",
        "original.remaining()?;",
        "self.issuer_receive.receive_once(&*self.observation.submit.connection.socket,&mut[IoSliceMut::new(&mut self.issuer_wire)],net::PidfdReceiveProfile::NoRights,)?;",
        "self.issuer_packet=self.issuer_receive.take_validated_data();",
        "self.check_issuer_challenge_actor(original)?;",
        "self.issuer_challenge=Some(super::super::protocol::backup_handoff::decode_issuer_controller_challenge_data(&self.issuer_wire[..bytes],)?,);",
        "controller_process:super::super::protocol::backup_handoff::controller_process_commitment_data(&identity.public_key,&identity.controller)?",
        "intent:day2_capabilities::Digest::new(&self.observation.submit.intent)",
        "pending:pending.digest_data()?",
        ".verify_for_controller_data(&identity.policy,&identity.certificate,&local)?;",
        ".require_source_page_data(&super::super::protocol::backup_handoff::EnvelopeData::from_bytes_data(envelope))?;",
        "self.check(stage,original)",
        "let actor_post=",
        "let requester_post=",
        "let native_post=",
        "settle_scheduled_backup_posts([actor_post,requester_post,native_post,])",
        "self.issuer_receive.refuse();",
        "self.refuse();",
        "stage.refuse_serving();",
        "original.refuse();",
        "let result=finish_checked(requested,posts);",
        "if result.is_ok(){self.issuer_challenge_checked=true;}",
    ];
    let mut suffix = code.as_str();
    for expected in fragments {
        let expected = fragment(expected);
        let Some(at) = suffix.find(&expected) else {
            return false;
        };
        suffix = &suffix[at + expected.len()..];
    }
    code.matches(&fragment("self.check(stage,original)"))
        .count()
        == 4
        && code
            .matches(&fragment("self.check_issuer_challenge_actor(original)"))
            .count()
            == 2
        && ![
            "IssuerReceipt::receive",
            "NativeAcquisition::begin",
            "Channel::",
            "recv_pidfd_packet",
            "loop",
            "while",
        ]
        .iter()
        .any(|word| code.contains(&fragment(word)))
}

#[test]
fn actual_issuer_challenge_receive_roots_whole_packet_before_checks_and_never_renews_or_repairs() {
    let source = include_str!("channel/scheduled_backup.rs");
    assert!(fixed_issuer_challenge_receive_contract(source));
    let source_page = outer_actual_call_target(
        source,
        "AdmittedScheduledBackupRequest",
        "receive_issuer_challenge_fixed",
        "super::super::protocol::backup_handoff::EnvelopeData::from_bytes_data",
    );
    let wrong_page = outer_mutate_method(
        source,
        "AdmittedScheduledBackupRequest",
        "receive_issuer_challenge_fixed",
        &source_page,
        "foreign.clone()",
    );
    assert!(!fixed_issuer_challenge_receive_contract(&wrong_page));
    let actual_call = outer_actual_call_target(
        source,
        "AdmittedScheduledBackupRequest",
        "receive_issuer_challenge_fixed",
        "super::super::protocol::backup_handoff::controller_process_commitment_data",
    );
    let changed = outer_mutate_method(
        source,
        "AdmittedScheduledBackupRequest",
        "receive_issuer_challenge_fixed",
        &actual_call,
        "day2_capabilities::Digest::of(&identity.controller)",
    );
    assert!(!fixed_issuer_challenge_receive_contract(&changed));
    for (from, to) in [
        (
            "std::mem::replace(&mut self.issuer_receive_attempted,true)",
            "false",
        ),
        (
            "self.issuer_packet=self.issuer_receive.take_validated_data();",
            "let unrelated=self.issuer_receive.take_validated_data();",
        ),
        (
            "self.issuer_challenge=Some(super::super::protocol::backup_handoff::decode_issuer_controller_challenge_data(&self.issuer_wire[..bytes],)?,);",
            "let unrelated=Some(super::super::protocol::backup_handoff::decode_issuer_controller_challenge_data(&self.issuer_wire[..bytes],)?,);",
        ),
        (
            "intent:day2_capabilities::Digest::new(&self.observation.submit.intent)",
            "intent:foreign",
        ),
        ("pending:pending.digest_data()?", "pending:foreign"),
        (
            ".verify_for_controller_data(&identity.policy,&identity.certificate,&local)?;",
            ".unrelated(&identity.policy,&identity.certificate,&local)?;",
        ),
        ("let actor_post=", "let unrelated="),
        ("let requester_post=", "let unrelated="),
        ("let native_post=", "let unrelated="),
        ("self.issuer_receive.refuse();", "unrelated();"),
        (
            "if result.is_ok(){self.issuer_challenge_checked=true;}",
            "self.issuer_challenge_checked=true;",
        ),
    ] {
        let changed = outer_mutate_method(
            source,
            "AdmittedScheduledBackupRequest",
            "receive_issuer_challenge_fixed",
            from,
            to,
        );
        assert!(!fixed_issuer_challenge_receive_contract(&changed), "{from}");
    }
}

fn both_old_challenge_actor_anchors_contract(source: &str) -> bool {
    let method = outer_selected_method(
        source,
        "AdmittedScheduledBackupRequest",
        "check_issuer_challenge_actor",
    );
    let code = canonical(method.block.to_token_stream()).to_string();
    [
        "Some(whole)=self.issuer_packet.as_ref()",
        "net::ReceivedPidfdTransferPacket::NoRights(packet)",
        "let identity=&self.observation.identity;",
        "self.observation.nonce_peer.check_retained_packet(packet,&identity.certificate,&identity.policy,original,)",
        "self.observation.grant_peer.check_retained_packet(packet,&identity.certificate,&identity.policy,original,)",
        "settle_scheduled_backup_posts([nonce,grant])",
    ].iter().all(|part|code.contains(&fragment(part)))
        && code.matches("catch_unwind").count()==2
        && code.matches("check_retained_packet").count()==2
}

#[test]
fn actual_received_challenge_checks_both_original_issuer_anchors_independently_without_consuming_actor()
 {
    let source = include_str!("channel/scheduled_backup.rs");
    assert!(both_old_challenge_actor_anchors_contract(source));
    for (from, to) in [
        (
            "self.observation.nonce_peer.check_retained_packet",
            "self.observation.nonce_peer.unrelated",
        ),
        (
            "self.observation.grant_peer.check_retained_packet",
            "self.observation.grant_peer.unrelated",
        ),
        (
            "let identity=&self.observation.identity;",
            "let identity=foreign;",
        ),
        (
            "settle_scheduled_backup_posts([nonce,grant])",
            "settle_scheduled_backup_posts([nonce])",
        ),
    ] {
        let changed = outer_mutate_method(
            source,
            "AdmittedScheduledBackupRequest",
            "check_issuer_challenge_actor",
            from,
            to,
        );
        assert!(
            !both_old_challenge_actor_anchors_contract(&changed),
            "{from}"
        );
    }
}

fn closed_source_challenge_entry_contract(source: &str) -> bool {
    let method = outer_selected_method(
        source,
        "CapturedNativeBackupArchive < '_ , '_ , '_ , '_ , '_ , '_ , '_ >",
        "handoff_fixed",
    );
    let code = canonical(method.block.to_token_stream()).to_string();
    let sequence = [
        "source.loan.send_page_fixed(self.transfer)?;",
        "self.check_source()?;",
        "let source=&mut *self.source;",
        "source.loan.receive_issuer_challenge_fixed(self.transfer)?;",
        "self.check_source()?;",
        "source.loan.sign_controller_source_fixed(self.transfer)?;",
        "self.check_source()?;",
        "source.loan.send_controller_response_fixed(self.transfer)?;",
        "self.check_source()?;",
        "self.transfer.prepare_publication_fixed()?;",
        "self.check_source()?;",
        "self.source.loan.capture_ack_attempt_fixed(self.transfer)",
        "let source=catch_unwind",
        "let descriptor=catch_unwind",
        "let posts=settle_scheduled_backup_posts([source,descriptor]);",
    ];
    let mut suffix = code.as_str();
    for part in sequence {
        let expected = fragment(part);
        let Some(at) = suffix.find(&expected) else {
            return false;
        };
        suffix = &suffix[at + expected.len()..];
    }
    code.matches("receive_issuer_challenge_fixed").count() == 1
}

#[test]
fn actual_source_closes_and_posts_page_before_challenge_and_never_turns_comparison_into_recipient()
{
    let source = include_str!("../native_backup/source.rs");
    assert!(closed_source_challenge_entry_contract(source));
    for (from, to) in [
        (
            "source.loan.send_page_fixed(self.transfer)?;",
            "unrelated();",
        ),
        (
            "source.loan.receive_issuer_challenge_fixed(self.transfer)?;",
            "unrelated();",
        ),
        (
            "self.source.loan.capture_ack_attempt_fixed(self.transfer)",
            "unrelated()",
        ),
        ("let source=catch_unwind", "let unrelated=catch_unwind"),
        ("let descriptor=catch_unwind", "let unrelated=catch_unwind"),
    ] {
        let changed = outer_mutate_method(
            source,
            "CapturedNativeBackupArchive < '_ , '_ , '_ , '_ , '_ , '_ , '_ >",
            "handoff_fixed",
            from,
            to,
        );
        assert!(!closed_source_challenge_entry_contract(&changed), "{from}");
    }
}

fn controller_source_signing_contract(channel: &str, owner: &str) -> bool {
    let prepared = canonical(
        outer_selected_method(
            channel,
            "AdmittedScheduledBackupRequest",
            "prepare_controller_source_data",
        )
        .block
        .to_token_stream(),
    )
    .to_string();
    let retained = canonical(
        outer_selected_method(
            channel,
            "AdmittedScheduledBackupRequest",
            "retain_controller_source_data",
        )
        .block
        .to_token_stream(),
    )
    .to_string();
    let signer_method = outer_selected_function(owner, "sign_scheduled_backup_controller_source");
    let Some(actor) = signer_method
        .block
        .stmts
        .get(1)
        .and_then(|stmt| outer_caught_expression(stmt, "actor_post"))
    else {
        return false;
    };
    if canonical(outer_post_expression(actor).to_token_stream()).to_string()
        != fragment("requester.post_issuer_challenge_actor()")
    {
        return false;
    }
    let signer = canonical(signer_method.block.to_token_stream()).to_string();
    let ordered = |body: &str, parts: &[&str]| {
        let mut tail = body;
        for part in parts {
            let expected = fragment(part);
            let Some(at) = tail.find(&expected) else {
                return false;
            };
            tail = &tail[at + expected.len()..];
        }
        true
    };
    ordered(
        &prepared,
        &[
            "replace(&mut self.response_signing_attempted,true)",
            "self.check(stage,original)?;",
            "self.check_issuer_challenge_actor(original)?;",
            "stage.require_scheduled_backup_pending_data(pending,envelope)?;",
            "challenge.verify_for_controller_data",
            "challenge.require_source_page_data(&super::super::protocol::backup_handoff::EnvelopeData::from_bytes_data(envelope))?;",
            "let introduction_bytes=match self.issuer_packet.as_ref()",
            "introduction_bytes <= self.issuer_wire.len()",
            "let introduction=&self.issuer_wire[..introduction_bytes];",
            "super::super::protocol::backup_handoff::decode_issuer_controller_challenge_data(introduction)? == *challenge",
            "issuer:identity.certificate.digest()?",
            "policy:identity.policy.digest()?",
            "action:crate::security_epoch::scheduled_backup::requester::source_action_data(intent,&self.observation.submit.offer)?",
            "original:self.observation.submit.offer.original.clone()",
            "courier_request:challenge.data.courier_request.clone()",
            "receiver_challenge:challenge.data.receiver_challenge.clone()",
            "issuer_challenge:challenge.data.issuer_challenge.clone()",
            "intent_wire:day2_capabilities::Digest::new(intent)",
            "pending_wire:day2_capabilities::Digest::new(pending_wire)",
            "issuer_introduction:super::super::protocol::backup_handoff::issuer_introduction_commitment_data(introduction)?",
            "self.response_expected=Some(data.clone());",
            "let actor_post=",
            "let requester_post=",
            "let native_post=",
            "settle_scheduled_backup_posts([actor_post,requester_post,native_post])",
            "finish_checked(requested,posts)",
        ],
    ) && ordered(
        &retained,
        &[
            "self.response_signed=Some(signed);",
            "self.response_signing_attempted && self.issuer_challenge_checked",
            "self.response_expected.as_ref()==self.response_signed.as_ref().map(|signed| &signed.data)",
            "self.check(stage,original)?;",
            "self.check_issuer_challenge_actor(original)?;",
            "super::super::protocol::verify(&self.observation.identity.public_key,super::super::protocol::backup_handoff::CONTROLLER_RESPONSE_PURPOSE,&signed.data,&signed.signature)?;",
            "self.response_wire=Some",
            "encode_controller_response_data(&self.observation.submit.intent,pending_wire,signed)",
            "let actor_post=",
            "let requester_post=",
            "let native_post=",
            "settle_scheduled_backup_posts([actor_post,requester_post,native_post])",
            "finish_checked(requested,posts)",
        ],
    ) && ordered(
        &signer,
        &[
            "stage.require_current_role()?;",
            "stage.check_for(&scope,NativeRole::EpochController)?;",
            "requester.check(stage)?;",
            "transfer.response_pending_data()?;",
            "requester.prepare_controller_source_data(stage,&pending,&raw,envelope)?;",
            "data.issuer==stage.owner.certificate.digest()? && data.policy==stage.owner.policy.digest()?",
            "stage.owner.key.sign(super::protocol::backup_handoff::CONTROLLER_RESPONSE_PURPOSE,&data)?;",
            "requester.retain_controller_source_data(stage,super::protocol::backup_handoff::SignedControllerSourceData{data,signature},&raw)",
            "let actor_post=",
            "let requester_post=",
            "let native_post=",
            "settle_scheduled_backup_posts([actor_post,requester_post,native_post])",
        ],
    ) && [prepared, retained, signer].iter().all(|body| {
        !body.contains("NativeAcquisition :: begin")
            && !body.contains("finish_controller_known")
            && !body.contains("key . public")
    })
}

#[test]
fn actual_controller_response_signer_binds_same_source_original_challenges_and_retains_before_posts()
 {
    let channel = include_str!("channel/scheduled_backup.rs");
    let owner = include_str!("owner.rs");
    assert!(controller_source_signing_contract(channel, owner));
    for (function, replacement) in [
        (
            "super::super::protocol::backup_handoff::EnvelopeData::from_bytes_data",
            "foreign.clone()",
        ),
        (
            "super::super::protocol::backup_handoff::issuer_introduction_commitment_data",
            "super::super::protocol::backup_handoff::issuer_introduction_commitment_data(&challenge.encode_data()?)",
        ),
    ] {
        let actual = outer_actual_call_target(
            channel,
            "AdmittedScheduledBackupRequest",
            "prepare_controller_source_data",
            function,
        );
        let changed = outer_mutate_method(
            channel,
            "AdmittedScheduledBackupRequest",
            "prepare_controller_source_data",
            &actual,
            replacement,
        );
        assert!(
            !controller_source_signing_contract(&changed, owner),
            "{function}"
        );
    }
    for (method, from, to) in [
        (
            "prepare_controller_source_data",
            "replace(&mut self.response_signing_attempted,true)",
            "false",
        ),
        (
            "prepare_controller_source_data",
            "self.observation.submit.offer.original.clone()",
            "foreign.clone()",
        ),
        (
            "prepare_controller_source_data",
            "challenge.data.receiver_challenge.clone()",
            "challenge.data.issuer_challenge.clone()",
        ),
        (
            "prepare_controller_source_data",
            "challenge.data.courier_request.clone()",
            "foreign.clone()",
        ),
        (
            "prepare_controller_source_data",
            "Digest::new(pending_wire)",
            "Digest::new(&[])",
        ),
        (
            "prepare_controller_source_data",
            "let introduction=&self.issuer_wire[..introduction_bytes];",
            "let introduction=foreign;",
        ),
        (
            "prepare_controller_source_data",
            "decode_issuer_controller_challenge_data(introduction)? == *challenge",
            "true",
        ),
        (
            "prepare_controller_source_data",
            "introduction_bytes <= self.issuer_wire.len()",
            "true",
        ),
        (
            "retain_controller_source_data",
            "self.response_signed=Some(signed);",
            "unrelated();",
        ),
        (
            "retain_controller_source_data",
            "self.response_expected.as_ref()==self.response_signed.as_ref().map(|signed| &signed.data)",
            "true",
        ),
        (
            "retain_controller_source_data",
            "encode_controller_response_data(&self.observation.submit.intent,pending_wire,signed,)",
            "encode_controller_response_data(foreign,pending_wire,signed,)",
        ),
        (
            "retain_controller_source_data",
            "[actor_post,requester_post,native_post,]",
            "[actor_post,requester_post,requester_post,]",
        ),
    ] {
        let changed =
            outer_mutate_method(channel, "AdmittedScheduledBackupRequest", method, from, to);
        assert!(
            !controller_source_signing_contract(&changed, owner),
            "{method}/{from}"
        );
    }
    let changed = outer_mutate_function(
        owner,
        "sign_scheduled_backup_controller_source",
        "CONTROLLER_RESPONSE_PURPOSE",
        "PENDING_PURPOSE",
    );
    assert!(!controller_source_signing_contract(channel, &changed));
    for (from, to) in [
        ("requester.post_issuer_challenge_actor()", "unrelated()"),
        (
            "let actor_post=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||{requester.post_issuer_challenge_actor()}));",
            "let actor_post=if requested.is_ok(){std::panic::catch_unwind(std::panic::AssertUnwindSafe(||{requester.post_issuer_challenge_actor()}))}else{Ok(Ok(()))};",
        ),
        (
            "[actor_post,requester_post,native_post,]",
            "[requester_post,requester_post,native_post,]",
        ),
    ] {
        let changed =
            outer_mutate_function(owner, "sign_scheduled_backup_controller_source", from, to);
        assert!(
            !controller_source_signing_contract(channel, &changed),
            "outer post {from}"
        );
    }
}

fn controller_source_send_contract(source: &str) -> bool {
    let method = outer_selected_method(
        source,
        "AdmittedScheduledBackupRequest",
        "send_controller_response_fixed",
    );
    let Some(actor) = method
        .block
        .stmts
        .get(1)
        .and_then(|stmt| outer_caught_expression(stmt, "actor_post"))
    else {
        return false;
    };
    if canonical(outer_post_expression(actor).to_token_stream()).to_string()
        != fragment("self.check_issuer_challenge_actor(original)")
    {
        return false;
    }
    let code = canonical(method.block.to_token_stream()).to_string();
    let mut tail = code.as_str();
    for part in [
        "replace(&mut self.response_sending_attempted,true)",
        "self.response_signing_attempted && self.issuer_challenge_checked && self.response_signed.is_some() && self.response_wire.is_some()",
        "self.check(stage,original)?;",
        "self.check_issuer_challenge_actor(original)?;",
        "original.remaining()?;",
        "let bytes=self.response_wire.as_ref()",
        "bytes.len()<=super::super::protocol::backup_handoff::MAX_CONTROLLER_RESPONSE_BYTES",
        "net::send(&*self.observation.submit.connection.socket,bytes,SendFlags::DONTWAIT|SendFlags::NOSIGNAL)?;",
        "sent==bytes.len()",
        "let actor_post=",
        "let requester_post=",
        "let native_post=",
        "settle_scheduled_backup_posts([actor_post,requester_post,native_post])",
        "self.refuse();",
        "stage.refuse_serving();",
        "original.refuse();",
        "finish_checked(requested,posts)",
    ] {
        let expected = fragment(part);
        let Some(at) = tail.find(&expected) else {
            return false;
        };
        tail = &tail[at + expected.len()..];
    }
    code.matches(&fragment("net::send")).count() == 1
        && ![
            ". take (",
            ". clone (",
            "NativeAcquisition :: begin",
            "finish_controller_known",
            "loop {",
        ]
        .iter()
        .any(|part| code.contains(part))
}

#[test]
fn actual_controller_response_send_uses_same_retained_bytes_socket_original_and_independent_posts()
{
    let source = include_str!("channel/scheduled_backup.rs");
    assert!(controller_source_send_contract(source));
    for (from, to) in [
        (
            "replace(&mut self.response_sending_attempted,true)",
            "false",
        ),
        ("self.check(stage,original)?;", "unrelated();"),
        (
            "self.check_issuer_challenge_actor(original)?;",
            "unrelated();",
        ),
        ("original.remaining()?;", "unrelated();"),
        ("self.response_wire.as_ref()", "foreign.as_ref()"),
        ("&*self.observation.submit.connection.socket", "foreign"),
        (
            "SendFlags::DONTWAIT|SendFlags::NOSIGNAL",
            "SendFlags::NOSIGNAL",
        ),
        ("sent==bytes.len()", "true"),
        (
            "[actor_post,requester_post,native_post,]",
            "[requester_post,requester_post,native_post,]",
        ),
    ] {
        let changed = outer_mutate_method(
            source,
            "AdmittedScheduledBackupRequest",
            "send_controller_response_fixed",
            from,
            to,
        );
        assert!(!controller_source_send_contract(&changed), "{from}");
    }
}

fn outer_mutate_function(source: &str, name: &str, from: &str, to: &str) -> String {
    let mut file = syn::parse_file(source).unwrap();
    let mut count = 0;
    for item in &mut file.items {
        if let syn::Item::Fn(function) = item
            && function.sig.ident == name
        {
            let from: proc_macro2::TokenStream = from.parse().unwrap();
            let to: proc_macro2::TokenStream = to.parse().unwrap();
            let mut targets = 0;
            let changed =
                outer_replace_tokens(function.to_token_stream(), &from, &to, &mut targets);
            assert_eq!(targets, 1, "actual free-function mutation {name}");
            *function = syn::parse2(changed).unwrap();
            count += 1;
        }
    }
    assert_eq!(count, 1);
    file.to_token_stream().to_string()
}

fn joined_challenge_commitment_contract(source: &str) -> bool {
    #[derive(Default)]
    struct Locals {
        identities: Vec<String>,
        expected: Vec<String>,
    }
    impl<'ast> syn::visit::Visit<'ast> for Locals {
        fn visit_local(&mut self, local: &'ast syn::Local) {
            if matches!(&local.pat, syn::Pat::Ident(p) if p.ident == "identity") {
                self.identities.push(
                    local
                        .init
                        .as_ref()
                        .map(|v| canonical(v.expr.to_token_stream()).to_string())
                        .unwrap_or_default(),
                );
            }
            syn::visit::visit_local(self, local);
        }
        fn visit_expr_struct(&mut self, value: &'ast syn::ExprStruct) {
            if value
                .path
                .segments
                .last()
                .is_some_and(|s| s.ident == "ControllerChallengeLocalData")
            {
                self.expected
                    .push(canonical(value.to_token_stream()).to_string());
            }
            syn::visit::visit_expr_struct(self, value);
        }
    }
    let expected = fragment(
        "super::super::protocol::backup_handoff::ControllerChallengeLocalData {controller_process:super::super::protocol::backup_handoff::controller_process_commitment_data(&identity.public_key,&identity.controller)?,intent:day2_capabilities::Digest::new(&self.observation.submit.intent),pending:pending.digest_data()?}",
    );
    [
        "receive_issuer_challenge_fixed",
        "prepare_controller_source_data",
    ]
    .into_iter()
    .all(|name| {
        let actual = outer_selected_method(source, "AdmittedScheduledBackupRequest", name);
        let mut locals = Locals::default();
        syn::visit::Visit::visit_block(&mut locals, &actual.block);
        locals.identities == [fragment("&self.observation.identity")]
            && locals.expected == [expected.clone()]
    })
}

#[test]
fn actual_receive_and_response_revalidation_share_the_same_key_and_whole_process_commitment() {
    let source = include_str!("channel/scheduled_backup.rs");
    assert!(joined_challenge_commitment_contract(source));
    for method in [
        "receive_issuer_challenge_fixed",
        "prepare_controller_source_data",
    ] {
        let actual_call = outer_actual_call_target(
            source,
            "AdmittedScheduledBackupRequest",
            method,
            "super::super::protocol::backup_handoff::controller_process_commitment_data",
        );
        for replacement in [
            "day2_capabilities::Digest::of(&identity.controller)",
            "super::super::protocol::backup_handoff::controller_process_commitment_data(&foreign_key,&identity.controller)",
            "super::super::protocol::backup_handoff::controller_process_commitment_data(&identity.public_key,&foreign_process)",
        ] {
            let changed = outer_mutate_method(
                source,
                "AdmittedScheduledBackupRequest",
                method,
                &actual_call,
                replacement,
            );
            assert!(
                !joined_challenge_commitment_contract(&changed),
                "joined commitment mutation escaped"
            );
        }
        let changed = outer_mutate_method(
            source,
            "AdmittedScheduledBackupRequest",
            method,
            "let identity=&self.observation.identity",
            "let identity=&foreign_identity",
        );
        assert!(
            !joined_challenge_commitment_contract(&changed),
            "foreign held identity mutation escaped"
        );
    }
}

fn courier_two_packet_sender_contract(source: &str) -> bool {
    let capture =
        outer_selected_method(source, "PendingJobSender", "admit_courier_capture_borrowed");
    let join = outer_selected_method(source, "PendingJobSender", "check_same_courier_sender");
    let expected_capture: syn::Signature = syn::parse_quote!(
        fn admit_courier_capture_borrowed(&mut self,
            received: &rustix::net::ReceivedPidfdTransferPacket,
            expected_code: &Digest, original: &mut NativeAcquisition) -> Result<()>
    );
    let expected_join: syn::Signature = syn::parse_quote!(
        fn check_same_courier_sender(&mut self, other: &mut Self,
            original: &mut NativeAcquisition) -> Result<()>
    );
    if canonical(capture.sig.to_token_stream()).to_string()
        != canonical(expected_capture.to_token_stream()).to_string()
        || canonical(join.sig.to_token_stream()).to_string()
            != canonical(expected_join.to_token_stream()).to_string()
    {
        return false;
    }
    let expected_requested: syn::Expr = syn::parse_quote!({
        let rustix::net::ReceivedPidfdTransferPacket::FourRights { packet, .. } = received else {
            anyhow::bail!("backup_courier_capture_profile_changed");
        };
        self.admit_courier_borrowed(packet, expected_code, original)
    });
    let Some(requested) = capture
        .block
        .stmts
        .first()
        .and_then(|s| outer_caught_expression(s, "requested"))
    else {
        return false;
    };
    if canonical(requested.to_token_stream()).to_string()
        != canonical(expected_requested.to_token_stream()).to_string()
    {
        return false;
    }
    for (method, index, name, expected) in [
        (&capture, 1, "retained_post", "self.post_retained(original)"),
        (&join, 1, "first_post", "self.post_retained(original)"),
        (&join, 2, "second_post", "other.post_retained(original)"),
    ] {
        let Some(actual) = method
            .block
            .stmts
            .get(index)
            .and_then(|s| outer_caught_expression(s, name))
        else {
            return false;
        };
        if canonical(outer_post_expression(actual).to_token_stream()).to_string()
            != fragment(expected)
        {
            return false;
        }
    }
    let expected_packet_post: syn::Expr = syn::parse_quote!({
        let packet = match received {
            rustix::net::ReceivedPidfdTransferPacket::NoRights(packet)
            | rustix::net::ReceivedPidfdTransferPacket::FourRights { packet, .. } => packet,
            rustix::net::ReceivedPidfdTransferPacket::Rights(received) => &received.packet,
        };
        pidfs_data(packet.process.as_fd(), original).map(|_| ())
    });
    let Some(packet_post) = capture
        .block
        .stmts
        .get(2)
        .and_then(|s| outer_caught_expression(s, "original_packet_post"))
    else {
        return false;
    };
    if canonical(packet_post.to_token_stream()).to_string()
        != canonical(expected_packet_post.to_token_stream()).to_string()
    {
        return false;
    }
    let expected_joined: syn::Expr = syn::parse_quote!({
        self.require_checked()?;
        other.require_checked()?;
        self.sender
            .as_mut()
            .expect("checked first courier sender")
            .check_same_submit_actor(
                other
                    .sender
                    .as_mut()
                    .expect("checked second courier sender"),
                original,
            )
    });
    let Some(joined) = join
        .block
        .stmts
        .first()
        .and_then(|s| outer_caught_expression(s, "requested"))
    else {
        return false;
    };
    if canonical(joined.to_token_stream()).to_string()
        != canonical(expected_joined.to_token_stream()).to_string()
    {
        return false;
    }
    for (method, names, refusal) in [
        (
            &capture,
            ["requested", "retained_post", "original_packet_post"],
            "self.refuse();original.refuse();",
        ),
        (
            &join,
            ["requested", "first_post", "second_post"],
            "self.refuse();other.refuse();original.refuse();",
        ),
    ] {
        let refusal: syn::Stmt = syn::parse_str(&format!(
            "if !matches!(&{},Ok(Ok(()))) || !matches!(&{},Ok(Ok(()))) || !matches!(&{},Ok(Ok(()))) {{{refusal}}}", names[0], names[1], names[2],
        )).unwrap();
        if method
            .block
            .stmts
            .get(3)
            .map(|s| canonical(s.to_token_stream()).to_string())
            != Some(canonical(refusal.to_token_stream()).to_string())
        {
            return false;
        }
        let settled: syn::Expr = syn::parse_str(&format!(
            "match crate::security_epoch::bootstrap::settle_scheduled_backup_posts([{},{},{}]) {{Err(panic)=>std::panic::resume_unwind(panic),Ok(result)=>result}}",names[0],names[1],names[2],
        )).unwrap();
        if method.block.stmts.len() != 5
            || method
                .block
                .stmts
                .last()
                .map(|s| canonical(s.to_token_stream()).to_string())
                != Some(canonical(settled.to_token_stream()).to_string())
        {
            return false;
        }
    }
    two_message_sender_contract(
        &selected_method(source, "ScheduledJobSender", "commitment_data"),
        &selected_method(source, "ScheduledJobSender", "check_same_submit_actor"),
    )
}

#[test]
fn actual_courier_capture_borrows_only_real_four_rights_and_keeps_both_sender_roots() {
    let source = include_str!("process/backup_anchor.rs");
    assert!(courier_two_packet_sender_contract(source));
    for (method, from, to) in [
        (
            "admit_courier_capture_borrowed",
            "ReceivedPidfdTransferPacket::FourRights {packet,..} = received",
            "ReceivedPidfdTransferPacket::NoRights(packet) = received",
        ),
        (
            "admit_courier_capture_borrowed",
            "self.admit_courier_borrowed(packet,expected_code,original)",
            "Ok(())",
        ),
        (
            "admit_courier_capture_borrowed",
            "self.post_retained(original)",
            "Ok(())",
        ),
        (
            "admit_courier_capture_borrowed",
            "pidfs_data(packet.process.as_fd(),original)",
            "unrelated()",
        ),
        ("admit_courier_capture_borrowed", "self.refuse();", ""),
        (
            "admit_courier_capture_borrowed",
            "[requested,retained_post,original_packet_post,]",
            "[retained_post,requested,original_packet_post,]",
        ),
        ("check_same_courier_sender", "self.require_checked()?;", ""),
        ("check_same_courier_sender", "other.require_checked()?;", ""),
        (
            "check_same_courier_sender",
            "self.sender.as_mut()",
            "other.sender.as_mut()",
        ),
        (
            "check_same_courier_sender",
            "self.post_retained(original)",
            "Ok(())",
        ),
        (
            "check_same_courier_sender",
            "other.post_retained(original)",
            "Ok(())",
        ),
        ("check_same_courier_sender", "other.refuse();", ""),
        ("check_same_courier_sender", "original.refuse();", ""),
        (
            "check_same_courier_sender",
            "[requested,first_post,second_post,]",
            "[first_post,requested,second_post,]",
        ),
    ] {
        let changed = outer_mutate_method(source, "PendingJobSender", method, from, to);
        assert!(
            !courier_two_packet_sender_contract(&changed),
            "mutation escaped {method}/{from}"
        );
    }
}

fn fixed_issuer_prefix_contract(service: &str, root: &str) -> bool {
    let prefix = outer_selected_method(service, "IssuerConnectionAttempt", "admit_issuer_prefix");
    let signature: syn::Signature = syn::parse_quote!(
        fn admit_issuer_prefix(&mut self, issuer: &IssuerOwner,
            acquisition: &mut NativeAcquisition, costs: &Costs) -> Result<()>
    );
    let expected: syn::Block = syn::parse_quote!({
        let current_policy = super::birth::load_policy(acquisition)?;
        issuer
            .policy
            .require_retained_revision_data(&current_policy)?;
        ensure!(
            current_policy == issuer.policy,
            "native_enrollment_operator_selection_changed"
        );
        costs.measure(Operation::IssuerSnapshot, || {
            SelfSnapshot::acquire_into(
                &issuer.policy.issuer_code,
                acquisition,
                &costs.hashes(Subject::Issuer),
                &mut self.process,
                &mut self.namespace,
                &mut self.current,
            )
        })?;
        let current = self
            .current
            .as_mut()
            .context("native_issuer_snapshot_missing")?;
        current.require_node_init(acquisition)?;
        ensure!(
            current.data == issuer.certificate.data.process,
            "native_enrollment_issuer_identity_changed"
        );
        Ok(())
    });
    let file = syn::parse_file(service).unwrap();
    let functions = file
        .items
        .iter()
        .filter_map(|item| match item {
            syn::Item::Fn(f) if f.sig.ident == "serve" => Some(f),
            _ => None,
        })
        .collect::<Vec<_>>();
    if functions.len() != 1 {
        return false;
    }
    let serve = functions[0];
    let selected = outer_selected_method(root, "IssuerRequestRoot < 'issuer >", "serve_selected");
    let selected_body: syn::Block = syn::parse_quote!({
        state.require_issuer(self.issuer)?;
        {
            let original = self
                .original
                .as_mut()
                .context("native_issuer_request_not_entered")?;
            self.native
                .admit_issuer_prefix(self.issuer, original, costs)?;
        }
        match self.purpose.context("native_issuer_purpose_missing")? {
            Purpose::Enrollment => service::serve(
                self.issuer,
                state,
                self.channel
                    .as_mut()
                    .context("native_issuer_channel_missing")?,
                self.original.as_mut().expect("same request original"),
                costs,
                &mut self.native,
            ),
            Purpose::Courier => {
                self.native.capture_courier_self_root(
                    self.original.as_mut().expect("same request original"),
                )?;
                self.serve_courier_closed(state, costs)
                    .map(|never| match never {})
            }
        }
    });
    let visibility: syn::Visibility = syn::parse_quote!(pub(super));
    prefix.vis.to_token_stream().to_string() == visibility.to_token_stream().to_string()
        && canonical(prefix.sig.to_token_stream()).to_string()
            == canonical(signature.to_token_stream()).to_string()
        && canonical(prefix.block.to_token_stream()).to_string()
            == canonical(expected.to_token_stream()).to_string()
        && canonical(selected.block.to_token_stream()).to_string()
            == canonical(selected_body.to_token_stream()).to_string()
        && !serve
            .block
            .to_token_stream()
            .to_string()
            .contains("admit_issuer_prefix")
        && !serve
            .block
            .to_token_stream()
            .to_string()
            .contains(&fragment("NativeAcquisition::begin"))
}

#[test]
fn actual_issuer_prefix_keeps_all_native_checks_in_one_held_attempt_before_role_receive() {
    let service = include_str!("service.rs");
    let root = include_str!("channel/issuer_request.rs");
    assert!(fixed_issuer_prefix_contract(service, root));
    for (from, to) in [
        (
            "issuer.policy.require_retained_revision_data(&current_policy)?;",
            "",
        ),
        (
            "let current_policy=super::birth::load_policy(acquisition)?;",
            "let current_policy=foreign_policy;",
        ),
        ("current_policy == issuer.policy", "true"),
        ("&mut self.process", "&mut None"),
        ("&mut self.namespace", "&mut None"),
        ("&mut self.current", "&mut None"),
        ("current.require_node_init(acquisition)?;", ""),
        ("current.data == issuer.certificate.data.process", "true"),
        ("&issuer.policy.issuer_code", "&foreign_code"),
    ] {
        let changed = outer_mutate_method(
            service,
            "IssuerConnectionAttempt",
            "admit_issuer_prefix",
            from,
            to,
        );
        assert!(
            !fixed_issuer_prefix_contract(&changed, root),
            "prefix mutation escaped {from}"
        );
    }
    for (from, to) in [
        ("state.require_issuer(self.issuer)?;", ""),
        (
            "self.native.admit_issuer_prefix(self.issuer, original, costs)?;",
            "",
        ),
        (
            "self.native.admit_issuer_prefix(self.issuer, original, costs)?;",
            "self.native.admit_issuer_prefix(self.issuer, original, costs)?; self.native.admit_issuer_prefix(self.issuer, original, costs)?;",
        ),
        (
            "state.require_issuer(self.issuer)?;",
            "side_effect()?; state.require_issuer(self.issuer)?;",
        ),
        (
            "self.native.capture_courier_self_root",
            "self.native.unrelated",
        ),
    ] {
        let changed = outer_mutate_method(
            root,
            "IssuerRequestRoot < 'issuer >",
            "serve_selected",
            from,
            to,
        );
        assert!(
            !fixed_issuer_prefix_contract(service, &changed),
            "common entry mutation escaped {from}"
        );
    }
}

fn issuer_endpoint_birth_contract(birth: &str, endpoint: &str) -> bool {
    let born = outer_selected_method(birth, "IssuerOwner", "born");
    let prefix: syn::Block = syn::parse_quote!({
        let mut acquisition = NativeAcquisition::begin(5)?;
        let policy = load_policy(&mut acquisition)?;
        let mut courier = policy
            .scheduled_backup
            .as_ref()
            .map(|_| IssuerCourierListener::empty());
        if let Some(listener) = &mut courier {
            listener.prepare(&mut acquisition)?;
        }
    });
    let suffix: syn::Block = syn::parse_quote!({
        if let Some(listener) = &mut courier {
            listener.check(&mut acquisition)?;
        }
        current.check(&mut acquisition)?;
        parent.check_identity(&mut acquisition, &HashCosts::disabled())?;
        grant_parent.check_identity(&mut acquisition, &HashCosts::disabled())?;
        Ok(Self {
            policy,
            key,
            certificate,
            parent,
            listener,
            courier,
            _born: BornIssuer,
        })
    });
    let source = canonical(born.block.to_token_stream()).to_string();
    let prepare = outer_selected_method(endpoint, "IssuerCourierListener", "prepare");
    let fixed: syn::Block = syn::parse_quote!({ self.prepare_at(Path::new(ROOT), original) });
    let root: syn::ItemConst = syn::parse_quote!(
        const ROOT: &str = "/run/day2-native-enrollment";
    );
    let child: syn::ItemConst = syn::parse_quote!(
        const CHILD: &str = "backup-issuer.sock";
    );
    let file = syn::parse_file(endpoint).unwrap();
    born.block.stmts.len() >= prefix.stmts.len() + suffix.stmts.len()
        && prefix.stmts.iter().zip(&born.block.stmts).all(|(a, b)| {
            canonical(a.to_token_stream()).to_string() == canonical(b.to_token_stream()).to_string()
        })
        && suffix
            .stmts
            .iter()
            .zip(&born.block.stmts[born.block.stmts.len() - suffix.stmts.len()..])
            .all(|(a, b)| {
                canonical(a.to_token_stream()).to_string()
                    == canonical(b.to_token_stream()).to_string()
            })
        && source.contains(&fragment("courier,_born:BornIssuer"))
        && source
            .matches(&fragment("NativeAcquisition::begin"))
            .count()
            == 1
        && source.matches(&fragment("listener.prepare")).count() == 1
        && source.matches(&fragment("listener.check")).count() == 1
        && canonical(prepare.block.to_token_stream()).to_string()
            == canonical(fixed.to_token_stream()).to_string()
        && [root, child].iter().all(|expected| {
            file.items
                .iter()
                .filter(|item| {
                    canonical(item.to_token_stream()).to_string()
                        == canonical(expected.to_token_stream()).to_string()
                })
                .count()
                == 1
        })
}

#[test]
fn actual_issuer_endpoint_is_installed_before_birth_observations_and_keeps_the_same_original() {
    let birth = include_str!("birth.rs");
    let endpoint = include_str!("channel/issuer_request.rs");
    assert!(issuer_endpoint_birth_contract(birth, endpoint));
    for (from, to) in [
        ("listener.prepare(&mut acquisition)?;", ""),
        ("listener.check(&mut acquisition)?;", ""),
        ("courier,_born:BornIssuer", "courier:None,_born:BornIssuer"),
        (
            "NativeAcquisition::begin(5)?",
            "NativeAcquisition::begin(10)?",
        ),
        ("policy.scheduled_backup.as_ref()", "Some(&policy)"),
    ] {
        let changed = outer_mutate_method(birth, "IssuerOwner", "born", from, to);
        assert!(
            !issuer_endpoint_birth_contract(&changed, endpoint),
            "birth mutation escaped: {from}"
        );
    }
    let changed = outer_mutate_method(
        endpoint,
        "IssuerCourierListener",
        "prepare",
        "Path::new(ROOT)",
        "Path::new(\"/tmp/alternate\")",
    );
    assert!(!issuer_endpoint_birth_contract(birth, &changed));
    // Recreate the original gap with the ACTUAL resource-check statement:
    // moving it after the three final native posts must fail this same guard.
    let mut file = syn::parse_file(birth).unwrap();
    let method = file
        .items
        .iter_mut()
        .find_map(|item| match item {
            syn::Item::Impl(i) if i.self_ty.to_token_stream().to_string() == "IssuerOwner" => {
                i.items.iter_mut().find_map(|item| match item {
                    syn::ImplItem::Fn(f) if f.sig.ident == "born" => Some(f),
                    _ => None,
                })
            }
            _ => None,
        })
        .unwrap();
    let resource = method.block.stmts.remove(method.block.stmts.len() - 5);
    let before_publication = method.block.stmts.len() - 1;
    method.block.stmts.insert(before_publication, resource);
    assert!(!issuer_endpoint_birth_contract(
        &file.to_token_stream().to_string(),
        endpoint
    ));
}

fn issuer_endpoint_custody_contract(endpoint: &str) -> bool {
    let prepare = outer_selected_method(endpoint, "IssuerCourierListener", "prepare_at");
    let source = canonical(prepare.block.to_token_stream()).to_string();
    let ordered = [
        "self.state=Setup::Started;",
        "self.root=Some(File::from(fs::openat2(",
        "let root=self.root.as_ref()",
        "require_root(&stamp)?;",
        "self.root_identity=Some(identity(&stamp)?);",
        "self.socket=Some(File::from(net::socket_with(",
        "let socket=self.socket.as_ref()",
        "super::super::channel::configure(socket)?;",
        "net::bind(socket,&net::SocketAddrUnix::new(&self.path)?)?;",
        "let node=named_node(root)?;",
        "self.node=Some(identity(&node)?);",
        "fs::chownat(",
        "fs::chmodat(",
        "net::listen(socket,128)?;",
        "self.cookie=Some(net::sockopt::socket_cookie(socket)?);",
        "self.check_retained(original)?;",
        "self.state=Setup::Ready;",
    ];
    // Tokenize complete expressions where possible, and the exact open-call
    // prefixes separately (unbalanced token input is never a trusted predicate).
    let normalized = |text: &str| {
        text.chars()
            .filter(|c| !c.is_whitespace() && *c != ',')
            .collect::<String>()
    };
    let mut cursor = 0;
    let compact = normalized(&source);
    let in_order = ordered.iter().all(|text| {
        let needle = normalized(text);
        let Some(at) = compact[cursor..].find(&needle) else {
            return false;
        };
        cursor += at + needle.len();
        true
    });
    in_order
        && source.contains(&fragment(
            "ensure!(self.state==Setup::Fresh,\"backup_issuer_listener_spent\")",
        ))
        && source.contains(&fragment("self.state=Setup::Refused;"))
        && source.contains(&fragment("original.refuse();"))
        && !source.contains(&fragment("unlinkat"))
        && !source.contains(&fragment("NativeAcquisition::begin"))
}

#[test]
fn actual_issuer_endpoint_retains_each_partial_resource_and_never_replaces_an_existing_path() {
    let endpoint = include_str!("channel/issuer_request.rs");
    assert!(issuer_endpoint_custody_contract(endpoint));
    for (from, to) in [
        ("require_root(&stamp)?;", ""),
        ("self.root_identity=Some(identity(&stamp)?);", ""),
        ("self.node=Some(identity(&node)?);", ""),
        ("super::super::channel::configure(socket)?;", ""),
        ("self.check_retained(original)?;", ""),
        ("self.state=Setup::Refused;", ""),
        ("original.refuse();", ""),
    ] {
        let changed =
            outer_mutate_method(endpoint, "IssuerCourierListener", "prepare_at", from, to);
        assert!(
            !issuer_endpoint_custody_contract(&changed),
            "custody mutation escaped: {from}"
        );
    }
}

fn issuer_endpoint_isolated_tests_contract(endpoint: &str) -> bool {
    let file = syn::parse_file(endpoint).unwrap();
    let tests = file
        .items
        .iter()
        .find_map(|item| match item {
            syn::Item::Mod(module) if module.ident == "tests" => module.content.as_ref(),
            _ => None,
        })
        .unwrap();
    let mut actual = tests
        .1
        .iter()
        .filter_map(|item| match item {
            syn::Item::Fn(function) if function.attrs.iter().any(|a| a.path().is_ident("test")) => {
                Some(function)
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    actual.sort_by_key(|f| f.sig.ident.to_string());
    let expected = [
        "actual_bad_parent_and_original_refuse_without_a_reset_or_an_existing_node_cleanup",
        "actual_existing_file_symlink_and_socket_refuse_without_replacement_or_early_resource_loss",
        "actual_fixed_socket_keeps_filesystem_and_descriptor_facts_separate_and_cleans_its_node",
        "actual_replaced_socket_and_parent_refuse_and_preserve_the_preexisting_replacement",
        "actual_root_and_socket_mutations_permanently_refuse_even_after_restoration",
    ];
    let isolated: syn::Attribute = syn::parse_quote!(#[ignore = "isolated Linux UID/GID0 with CHOWN and SO_PASSPIDFD; mandatory F resource qualification"]);
    actual.len() == expected.len()
        && actual.iter().zip(expected).all(|(function, name)| {
            function.sig.ident == name
                && function
                    .attrs
                    .iter()
                    .filter(|a| a.path().is_ident("ignore"))
                    .map(|a| a.to_token_stream().to_string())
                    .collect::<Vec<_>>()
                    == [isolated.to_token_stream().to_string()]
        })
}

#[test]
fn actual_issuer_endpoint_requires_the_exact_five_explicit_isolated_resource_cases() {
    let endpoint = include_str!("channel/issuer_request.rs");
    assert!(issuer_endpoint_isolated_tests_contract(endpoint));
    let mut file = syn::parse_file(endpoint).unwrap();
    let tests = file
        .items
        .iter_mut()
        .find_map(|item| match item {
            syn::Item::Mod(module) if module.ident == "tests" => module.content.as_mut(),
            _ => None,
        })
        .unwrap();
    let function = tests
        .1
        .iter_mut()
        .find_map(|item| match item {
            syn::Item::Fn(function) if function.attrs.iter().any(|a| a.path().is_ident("test")) => {
                Some(function)
            }
            _ => None,
        })
        .unwrap();
    function.attrs.retain(|a| !a.path().is_ident("ignore"));
    assert!(!issuer_endpoint_isolated_tests_contract(
        &file.to_token_stream().to_string()
    ));
}

fn issuer_root_method(source: &str, name: &str) -> String {
    canonical(
        outer_selected_method(source, "IssuerRequestRoot < 'issuer >", name)
            .block
            .to_token_stream(),
    )
    .to_string()
}

fn issuer_root_accept_contract(source: &str) -> bool {
    let method = outer_selected_method(source, "IssuerRequestRoot < 'issuer >", "accept_next");
    let expected: syn::Block = syn::parse_quote!({
        ensure!(
            self.purpose.is_none()
                && self.original.is_none()
                && self.accepted_file.is_none()
                && self.accepted.is_none(),
            "native_issuer_accept_spent"
        );
        self.purpose = Some(self.wait_select()?);
        self.original = Some(NativeAcquisition::begin(5)?);
        let original = self.original.as_mut().expect("installed request original");
        let listener = match self.purpose.expect("actual selected listener") {
            Purpose::Enrollment => &self.issuer.listener.socket,
            Purpose::Courier => {
                let listener = self
                    .issuer
                    .courier
                    .as_mut()
                    .context("native_issuer_courier_disabled")?;
                listener.check(original)?;
                listener
                    .socket
                    .as_ref()
                    .context("backup_issuer_socket_missing")?
            }
        };
        self.accepted_file = Some(File::from(net::accept_with(
            listener,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        )?));
        ensure!(
            self.accepted_file.is_some() && self.accepted.is_none(),
            "native_issuer_accepted_destination_changed"
        );
        let raw = &mut self.accepted_file;
        self.accepted = Some(Rc::new_cyclic(|_| {
            raw.take().expect("prevalidated accepted file")
        }));
        let socket = self.accepted.as_ref().expect("installed accepted resource");
        configure(&**socket)?;
        original.remaining()?;
        match self.purpose.expect("actual selected listener") {
            Purpose::Enrollment => {
                self.channel = Some(Channel {
                    socket: Rc::clone(socket),
                    refused: Rc::new(std::cell::Cell::new(false)),
                    transcript: Some(super::Transcript::new(
                        super::Protocol::Enrollment,
                        super::Actor::Issuer,
                    )),
                    unprivileged_sender: None,
                    local: PhantomData,
                })
            }
            Purpose::Courier => {
                self.courier.capture_socket(Rc::clone(socket))?;
            }
        }
        Ok(())
    });
    let post: syn::Block = syn::parse_quote!({
        if let Some(channel) = &mut self.channel {
            return channel.post_issuer_resource();
        }
        match (&self.accepted_file, &self.accepted) {
            (Some(socket), None) => super::idle_open(socket),
            (None, Some(socket)) => super::idle_open(socket),
            _ => anyhow::bail!("native_issuer_resource_destination_changed"),
        }
    });
    canonical(method.block.to_token_stream()).to_string()
        == canonical(expected.to_token_stream()).to_string()
        && issuer_root_method(source, "post_resource")
            == canonical(post.to_token_stream()).to_string()
}

#[test]
fn actual_issuer_root_installs_raw_accept_before_allocation_and_all_partial_resource_posts() {
    let source = include_str!("channel/issuer_request.rs");
    let cyclic = outer_actual_call_target(
        source,
        "IssuerRequestRoot < 'issuer >",
        "accept_next",
        "Rc::new_cyclic",
    );
    assert!(issuer_root_accept_contract(source));
    for (method, from, to) in [
        (
            "accept_next",
            "self.purpose = Some(self.wait_select()?);",
            "self.purpose = Some(Purpose::Enrollment);",
        ),
        (
            "accept_next",
            "NativeAcquisition::begin(5)?",
            "NativeAcquisition::begin(60)?",
        ),
        (
            "accept_next",
            "self.accepted_file = Some(File::from(net::accept_with(listener,SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,)?));",
            "let accepted_file = Some(File::from(net::accept_with(listener,SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,)?));",
        ),
        (
            "accept_next",
            "self.accepted_file.is_some() && self.accepted.is_none()",
            "true",
        ),
        (
            "accept_next",
            cyclic.as_str(),
            "Rc::new(raw.take().expect(\"prevalidated accepted file\"))",
        ),
        (
            "accept_next",
            "raw.take().expect(\"prevalidated accepted file\")",
            "{ side_effect(); raw.take().expect(\"prevalidated accepted file\") }",
        ),
        ("accept_next", "configure(&**socket)?;", ""),
        ("accept_next", "original.remaining()?;", ""),
        (
            "accept_next",
            "self.courier.capture_socket(Rc::clone(socket))?;",
            "",
        ),
        (
            "post_resource",
            "(Some(socket),None)=>super::idle_open(socket)",
            "(Some(socket),None)=>Ok(())",
        ),
        (
            "post_resource",
            "(None,Some(socket))=>super::idle_open(socket)",
            "(None,Some(socket))=>Ok(())",
        ),
        (
            "post_resource",
            "_=>anyhow::bail!(\"native_issuer_resource_destination_changed\")",
            "_=>Ok(())",
        ),
    ] {
        let changed =
            outer_mutate_method(source, "IssuerRequestRoot < 'issuer >", method, from, to);
        assert!(
            !issuer_root_accept_contract(&changed),
            "custody mutation escaped {method}/{from}"
        );
    }
}

fn issuer_root_fatal_contract(source: &str) -> bool {
    let body = issuer_root_method(source, "run_once");
    let setup: syn::Expr = syn::parse_quote!(if !matches!(&setup, Ok(Ok(()))) {
        let posts = self.posts(&costs);
        self.refuse();
        let settled =
            crate::security_epoch::bootstrap::settle_scheduled_backup_posts([setup, posts]);
        drop(self);
        let primary = match settled {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        };
        return finish_request(LoopControl::Stop, primary, Ok(()));
    });
    let before: syn::Expr = syn::parse_quote!(if !matches!(&before, Ok(Ok(()))) {
        let posts = self.posts(&costs);
        self.refuse();
        work.finish(false);
        let settled =
            crate::security_epoch::bootstrap::settle_scheduled_backup_posts([before, posts]);
        drop(self);
        let exported = recorder.emit(&costs, Outcome::ParentBeforeError);
        let primary = match settled {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        };
        return finish_request(LoopControl::Stop, primary, exported);
    });
    [setup, before].iter().all(|expected| {
        body.matches(&canonical(expected.to_token_stream()).to_string())
            .count()
            == 1
    }) && body.matches("self . posts").count() == 3
        && body.matches(&fragment("Operation::ParentAfter")).count() == 1
        && body.matches(&fragment("Subject::ParentAfter")).count() == 1
        && body.matches("begin").count() == 2
        && !body.contains("retry")
}

#[test]
fn actual_issuer_root_setup_and_before_failures_are_fatal_after_posts_without_fresh_health() {
    let source = include_str!("channel/issuer_request.rs");
    assert!(issuer_root_fatal_contract(source));
    for (from, to) in [
        ("[setup,posts]", "[setup]"),
        ("[before,posts]", "[before]"),
        (
            "LoopControl::Stop,primary,Ok(())",
            "LoopControl::Continue,primary,Ok(())",
        ),
        (
            "LoopControl::Stop,primary,exported",
            "LoopControl::Continue,primary,exported",
        ),
        ("work.finish(false);", ""),
        ("Outcome::ParentBeforeError", "Outcome::RequestError"),
    ] {
        let changed = outer_mutate_method(
            source,
            "IssuerRequestRoot < 'issuer >",
            "run_once",
            from,
            to,
        );
        assert!(
            !issuer_root_fatal_contract(&changed),
            "fatal mutation escaped {from}"
        );
    }
}

fn issuer_root_owner_contract(birth: &str, service: &str, root: &str) -> bool {
    use syn::visit::Visit;
    struct Construction(usize);
    impl<'ast> Visit<'ast> for Construction {
        fn visit_expr_struct(&mut self, value: &'ast syn::ExprStruct) {
            if value.fields.iter().any(|f| {
                f.member
                    == syn::Member::Named(syn::Ident::new("_born", proc_macro2::Span::call_site()))
            }) {
                self.0 += 1;
            }
            syn::visit::visit_expr_struct(self, value);
        }
    }
    let birth_file = syn::parse_file(birth).unwrap();
    let owner = birth_file
        .items
        .iter()
        .find_map(|item| match item {
            syn::Item::Struct(s) if s.ident == "IssuerOwner" => Some(s),
            _ => None,
        })
        .unwrap();
    let seal = birth_file
        .items
        .iter()
        .find_map(|item| match item {
            syn::Item::Struct(s) if s.ident == "BornIssuer" => Some(s),
            _ => None,
        })
        .unwrap();
    let root_file = syn::parse_file(root).unwrap();
    let root_item = root_file
        .items
        .iter()
        .find_map(|item| match item {
            syn::Item::Struct(s) if s.ident == "IssuerRequestRoot" => Some(s),
            _ => None,
        })
        .unwrap();
    let held: syn::Field = syn::parse_quote!(issuer:&'issuer mut IssuerOwner);
    let sealed: syn::Field = syn::parse_quote!(_born:BornIssuer);
    let mut sites = Construction(0);
    for source in [birth, service, root] {
        sites.visit_file(&syn::parse_file(source).unwrap());
    }
    let capture = outer_selected_method(root, "IssuerRequestRoot < 'issuer >", "capture");
    let captured: syn::Block = syn::parse_quote!({
        Self {
            issuer,
            purpose: None,
            original: None,
            accepted_file: None,
            accepted: None,
            channel: None,
            native: IssuerConnectionAttempt::empty(),
            courier: CourierAttempt::empty(),
        }
    });
    let state = outer_selected_method(service, "IssuerState", "require_issuer");
    let expected: syn::Block = syn::parse_quote!({
        let checked = (|| {
            ensure!(
                !self.refused
                    && std::ptr::eq(self.issuer, std::ptr::from_ref(issuer))
                    && self.policy == issuer.policy
                    && self.certificate == issuer.certificate,
                "native_issuer_service_owner_changed"
            );
            Ok(())
        })();
        if checked.is_err() {
            self.refused = true;
        }
        checked
    });
    // Field selection is explicit; equal DATA cannot replace this pointer check.
    let seal_fields = owner
        .fields
        .iter()
        .filter(|f| matches!(&f.ident,Some(i) if i=="_born"))
        .collect::<Vec<_>>();
    canonical(capture.block.to_token_stream()).to_string()
        == canonical(captured.to_token_stream()).to_string()
        && sites.0 == 1
        && seal.attrs.is_empty()
        && matches!(seal.vis, syn::Visibility::Inherited)
        && matches!(seal.fields, syn::Fields::Unit)
        && seal_fields.len() == 1
        && seal_fields[0].to_token_stream().to_string() == sealed.to_token_stream().to_string()
        && root_item
            .fields
            .iter()
            .any(|f| f.to_token_stream().to_string() == held.to_token_stream().to_string())
        && root_item
            .fields
            .iter()
            .all(|f| matches!(f.vis, syn::Visibility::Inherited))
        && canonical(state.block.to_token_stream()).to_string()
            == canonical(expected.to_token_stream()).to_string()
}

#[test]
fn actual_issuer_root_borrows_the_whole_born_generation_and_never_adopts_equal_looking_state() {
    let birth = include_str!("birth.rs");
    let service = include_str!("service.rs");
    let root = include_str!("channel/issuer_request.rs");
    assert!(issuer_root_owner_contract(birth, service, root));
    for (from, to) in [
        (
            "std::ptr::eq(self.issuer,std::ptr::from_ref(issuer))",
            "true",
        ),
        ("!self.refused", "true"),
        ("self.policy==issuer.policy", "true"),
        ("self.certificate==issuer.certificate", "true"),
        ("self.refused=true;", ""),
    ] {
        let changed = outer_mutate_method(service, "IssuerState", "require_issuer", from, to);
        assert!(
            !issuer_root_owner_contract(birth, &changed, root),
            "state substitution escaped {from}"
        );
    }
    for (from, to) in [
        (
            "struct BornIssuer;",
            "#[derive(Default)] struct BornIssuer;",
        ),
        (
            "    _born: BornIssuer,\n}",
            "    pub(super) _born: BornIssuer,\n}",
        ),
    ] {
        assert_eq!(birth.matches(from).count(), 1);
        let changed = birth.replacen(from, to, 1);
        assert!(!issuer_root_owner_contract(&changed, service, root));
    }
    let changed = root.replacen(
        "issuer: &'issuer mut IssuerOwner,",
        "issuer: &'issuer IssuerOwner,",
        1,
    );
    assert_ne!(changed, root);
    assert!(!issuer_root_owner_contract(birth, service, &changed));
}

fn issuer_root_selector_contract(source: &str) -> bool {
    let body = issuer_root_method(source, "wait_select");
    let expected = [
        "PollFd::new(&self.issuer.listener.socket, PollFlags::IN)",
        "PollFd::new(courier, PollFlags::IN)",
        "flags.iter().all(|flags| *flags == PollFlags::empty() || *flags == PollFlags::IN)",
        "(flags[0] == PollFlags::IN, flags[1] == PollFlags::IN)",
        "fds[0].revents() == PollFlags::IN",
        "super::super::issuer_ingress::select_ready(enrollment,courier,preferred)?",
        "courier.preferred = next;",
        "return Ok(selected);",
    ];
    expected.iter().all(|value| body.contains(&fragment(value)))
        && body
            .matches(&fragment("rustix::event::poll(&mut fds,None)"))
            .count()
            == 2
        && body
            .matches(&fragment("Err(rustix::io::Errno::INTR)=>continue"))
            .count()
            == 2
        && !body.contains("NativeAcquisition")
        && !body.contains("accept_with")
        && !body.contains("configure")
        && !body.contains("receive")
}

#[test]
fn actual_issuer_selector_is_physical_fair_and_has_no_request_clock_or_data_purpose_input() {
    let source = include_str!("channel/issuer_request.rs");
    assert!(issuer_root_selector_contract(source));
    for (from, to) in [
        (
            "PollFd::new(courier, PollFlags::IN)",
            "PollFd::new(courier, PollFlags::OUT)",
        ),
        (
            "*flags == PollFlags::empty() || *flags == PollFlags::IN",
            "true",
        ),
        (
            "(flags[0] == PollFlags::IN, flags[1] == PollFlags::IN)",
            "(true, false)",
        ),
        ("fds[0].revents() == PollFlags::IN", "true"),
        (
            "super::super::issuer_ingress::select_ready(enrollment,courier,preferred)?",
            "super::super::issuer_ingress::select_ready(enrollment,courier,Purpose::Enrollment)?",
        ),
        ("courier.preferred = next;", ""),
        (
            "return Ok(selected);",
            "let _clock=NativeAcquisition::begin(5)?;return Ok(selected);",
        ),
    ] {
        let changed = outer_mutate_method(
            source,
            "IssuerRequestRoot < 'issuer >",
            "wait_select",
            from,
            to,
        );
        assert!(
            !issuer_root_selector_contract(&changed),
            "selector mutation escaped {from}"
        );
    }
}

fn issuer_courier_closed_contract(root: &str, source: &str) -> bool {
    let selected = outer_selected_method(source, "CourierAttempt", "serve_closed");
    let body = canonical(selected.block.to_token_stream()).to_string();
    let expected: syn::Block = syn::parse_quote!({
        let original = original
            .as_mut()
            .context("native_issuer_request_not_entered")?;
        let socket = self
            .socket
            .as_ref()
            .context("native_issuer_socket_missing")?;
        let selected = issuer
            .policy
            .scheduled_backup
            .as_ref()
            .context("native_issuer_courier_disabled")?;
        ensure!(
            !std::mem::replace(&mut self.greeting_attempted, true),
            "native_issuer_courier_greeting_spent"
        );
        super::channel::wait(socket, PollFlags::IN, original)?;
        original.remaining()?;
        self.greeting_receive.receive_once(
            &**socket,
            &mut [IoSliceMut::new(&mut self.greeting_wire)],
            net::PidfdReceiveProfile::NoRights,
        )?;
        self.greeting_packet = self.greeting_receive.take_validated_data();
        let packet = match self.greeting_packet.as_ref() {
            Some(net::ReceivedPidfdTransferPacket::NoRights(packet)) => packet,
            _ => anyhow::bail!("native_issuer_courier_greeting_profile"),
        };
        self.greeting_pidfs = Some(pidfs_data(packet.process.as_fd(), original)?);
        ensure!(
            packet.bytes > 0 && packet.bytes <= self.greeting_wire.len(),
            "native_issuer_courier_greeting_bound"
        );
        self.greeting = Some(backup_handoff::decode_courier_request_data(
            &self.greeting_wire[..packet.bytes],
        )?);
        self.greeting_sender
            .as_mut()
            .context("native_issuer_courier_sender_missing")?
            .admit_courier_borrowed(packet, &selected.executable, original)?;
        self.greeting_sender
            .as_mut()
            .context("native_issuer_courier_sender_missing")?
            .compare_issuer_self_borrowed(native, packet, original)?;
        self.greeting_sender
            .as_mut()
            .context("native_issuer_courier_sender_missing")?
            .observe_before_source_borrowed(packet, &issuer.policy, original, costs)?;
        self.prepare_unsigned_fixed(issuer, native, original)?;
        self.sign_ready_fixed(issuer, native, original, costs)?;
        self.prepare_received_page_fixed(issuer, state, native, original, costs)?;
        anyhow::bail!("native_backup_issuer_ready_unavailable")
    });
    let output: syn::ReturnType = syn::parse_quote!(-> Result<std::convert::Infallible>);
    let delegate: syn::Block = syn::parse_quote!({
        self.courier.serve_closed(
            self.issuer,
            state,
            &mut self.native,
            &mut self.original,
            costs,
        )
    });
    let actual_delegate = outer_selected_method(
        root,
        "IssuerRequestRoot < 'issuer >",
        "serve_courier_closed",
    );
    canonical(actual_delegate.block.to_token_stream()).to_string()
        == canonical(delegate.to_token_stream()).to_string()
        && body == canonical(expected.to_token_stream()).to_string()
        && selected.sig.output.to_token_stream().to_string() == output.to_token_stream().to_string()
        && !body.contains("FourRights")
        && !body.contains("NativeAcquisition")
        && !body.contains(". send")
        && closed_copy_prerequisite_contract(root, source)
}

fn closed_copy_prerequisite_contract(root: &str, source: &str) -> bool {
    let file = syn::parse_file(source).unwrap();
    let gates = file
        .items
        .iter()
        .filter_map(|item| match item {
            syn::Item::Fn(function)
                if function.sig.ident == "require_copy_prerequisites_closed" =>
            {
                Some(function)
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    if gates.len() != 1 {
        return false;
    }
    let gate = gates[0];
    let expected_gate: syn::Block =
        syn::parse_quote!({ anyhow::bail!("native_backup_issuer_ready_unavailable") });
    let producer = outer_selected_method(source, "CourierAttempt", "prepare_received_page_fixed");
    let first: syn::Stmt = syn::parse_quote! { require_copy_prerequisites_closed()?; };
    let selected = selected_method(root, "IssuerRequestRoot < 'issuer >", "serve_selected");
    let caller = selected_method(source, "CourierAttempt", "serve_closed");
    let call = fragment("self.prepare_received_page_fixed(issuer,state,native,original,costs)?;");
    canonical(gate.block.to_token_stream()).to_string()
        == canonical(expected_gate.to_token_stream()).to_string()
        && gate.sig.inputs.is_empty()
        && producer.block.stmts.first().is_some_and(|actual| {
            canonical(actual.to_token_stream()).to_string()
                == canonical(first.to_token_stream()).to_string()
        })
        && canonical(producer.block.to_token_stream())
            .to_string()
            .matches(&fragment("require_copy_prerequisites_closed()"))
            .count()
            == 1
        && selected
            .matches(&fragment("self.serve_courier_closed(state,costs)"))
            .count()
            == 1
        && caller.matches(&call).count() == 1
        && caller
            .find(&fragment(
                "self.sign_ready_fixed(issuer,native,original,costs)?;",
            ))
            .zip(caller.find(&call))
            .is_some_and(|(sign, call)| sign < call)
}

#[test]
fn actual_closed_copy_caller_keeps_same_state_and_refuses_before_first_capture_work() {
    let source = include_str!("service.rs");
    let root = include_str!("channel/issuer_request.rs");
    assert!(closed_copy_prerequisite_contract(root, source));
    let changed = source.replacen(
        "fn require_copy_prerequisites_closed() -> Result<()> {\n    anyhow::bail!(\"native_backup_issuer_ready_unavailable\")\n}",
        "fn require_copy_prerequisites_closed() -> Result<()> { Ok(()) }",
        1,
    );
    assert_ne!(changed, source);
    assert!(!closed_copy_prerequisite_contract(root, &changed));
    for replacement in [
        "Ok(())?;",
        "if false { require_copy_prerequisites_closed()?; }",
        "std::mem::replace(&mut self.copy_attempted,true); require_copy_prerequisites_closed()?;",
        "require_copy_prerequisites_closed()?; require_copy_prerequisites_closed()?;",
    ] {
        let changed = outer_mutate_method(
            source,
            "CourierAttempt",
            "prepare_received_page_fixed",
            "require_copy_prerequisites_closed()?;",
            replacement,
        );
        assert!(
            !closed_copy_prerequisite_contract(root, &changed),
            "{replacement}"
        );
    }
    let changed = outer_mutate_method(
        source,
        "CourierAttempt",
        "serve_closed",
        "self.prepare_received_page_fixed(issuer,state,native,original,costs)?;",
        "self.prepare_received_page_fixed(issuer,other_state,native,original,costs)?;",
    );
    assert!(!closed_copy_prerequisite_contract(root, &changed));
    let changed = outer_mutate_method(
        root,
        "IssuerRequestRoot < 'issuer >",
        "serve_selected",
        "self.serve_courier_closed(state,costs)",
        "self.serve_courier_closed(other_state,costs)",
    );
    assert!(!closed_copy_prerequisite_contract(&changed, source));
}

#[test]
fn actual_issuer_courier_captures_only_real_greeting_then_refuses_before_ready_create_and_capture()
{
    let root = include_str!("channel/issuer_request.rs");
    let source = include_str!("service.rs");
    assert!(issuer_courier_closed_contract(root, source));
    for (from, to) in [
        (
            "net::PidfdReceiveProfile::NoRights",
            "net::PidfdReceiveProfile::FourRights",
        ),
        (
            "self.greeting_packet=self.greeting_receive.take_validated_data();",
            "let packet=self.greeting_receive.take_validated_data();",
        ),
        ("&selected.executable", "&caller_code"),
        (
            "pidfs_data(packet.process.as_fd(),original)?",
            "pidfs_data(packet.process.as_fd(),&mut fresh)?",
        ),
        ("original.remaining()?;", ""),
        (
            "anyhow::bail!(\"native_backup_issuer_ready_unavailable\")",
            "Ok(())",
        ),
    ] {
        let changed = outer_mutate_method(source, "CourierAttempt", "serve_closed", from, to);
        assert!(
            !issuer_courier_closed_contract(root, &changed),
            "closed courier mutation escaped {from}"
        );
    }
    for (from, to) in [
        ("self.issuer", "other_issuer"),
        ("&mut self.native", "&mut other_native"),
        ("&mut self.original", "&mut fresh_original"),
        ("self.issuer,state,", "self.issuer,other_state,"),
        ("self.courier.serve_closed", "other.serve_closed"),
    ] {
        let changed = outer_mutate_method(
            root,
            "IssuerRequestRoot < 'issuer >",
            "serve_courier_closed",
            from,
            to,
        );
        assert!(
            !issuer_courier_closed_contract(&changed, source),
            "root operand mutation escaped {from}"
        );
    }
}

fn retained_courier_runtime_contract(source: &str) -> bool {
    let method =
        outer_selected_method(source, "PendingJobSender", "observe_before_source_borrowed");
    let expected: syn::Block = syn::parse_quote!({
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ensure!(
                !std::mem::replace(&mut self.observation_attempted, true)
                    && self.observation.is_none(),
                "backup_courier_observation_spent"
            );
            self.require_checked()?;
            let sender = self
                .sender
                .as_mut()
                .context("backup_courier_checked_sender_missing")?;
            sender.check(original)?;
            ensure!(
                pidfs_data(received.process.as_fd(), original)?
                    == pidfs_data(sender.process.pidfd.as_fd(), original)?,
                "backup_courier_observation_packet_changed"
            );
            self.observation = Some(scheduled_runtime::current(
                policy,
                &mut sender.process,
                scheduled_runtime::WorkloadPurpose::BeforeSource,
                original,
                costs,
            )?);
            Ok(())
        }));
        let retained_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.post_retained(original)
        }));
        let packet_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            pidfs_data(received.process.as_fd(), original).map(|_| ())
        }));
        let original_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            original.remaining().map(|_| ())
        }));
        if !matches!(&requested, Ok(Ok(())))
            || !matches!(&retained_post, Ok(Ok(())))
            || !matches!(&packet_post, Ok(Ok(())))
            || !matches!(&original_post, Ok(Ok(())))
        {
            self.refuse();
            original.refuse();
        }
        match crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
            requested,
            retained_post,
            packet_post,
            original_post,
        ]) {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    });
    let output: syn::ReturnType = syn::parse_quote!(->Result<()>);
    let moved = outer_selected_method(source, "PendingJobSender", "move_checked");
    let first: syn::Stmt = syn::parse_quote!(assert!(!self.observation_attempted&&!self.issuer_comparison_attempted&&self.observation.is_none(),"observed courier cannot transfer a normal sender"););
    canonical(method.block.to_token_stream()).to_string()
        == canonical(expected.to_token_stream()).to_string()
        && method.sig.output.to_token_stream().to_string() == output.to_token_stream().to_string()
        && moved
            .block
            .stmts
            .first()
            .map(|s| canonical(s.to_token_stream()).to_string())
            == Some(canonical(first.to_token_stream()).to_string())
}

#[test]
fn actual_courier_runtime_observation_keeps_real_sender_fixed_before_source_and_every_independent_post()
 {
    let source = include_str!("process/backup_anchor.rs");
    assert!(retained_courier_runtime_contract(source));
    let runtime = outer_actual_call_target(
        source,
        "PendingJobSender",
        "observe_before_source_borrowed",
        "scheduled_runtime::current",
    );
    let retention = format!("self.observation=Some({runtime}?);");
    let bypass = format!("let observation={runtime}?;");
    let settlement = outer_actual_call_target(
        source,
        "PendingJobSender",
        "observe_before_source_borrowed",
        "crate::security_epoch::bootstrap::settle_scheduled_backup_posts",
    );
    for (from, to) in [
        (
            "!std::mem::replace(&mut self.observation_attempted,true)",
            "true",
        ),
        ("self.require_checked()?;", ""),
        ("sender.check(original)?;", ""),
        ("&mut sender.process", "&mut claimed_process"),
        ("sender.process.pidfd.as_fd()", "received.process.as_fd()"),
        (
            "scheduled_runtime::WorkloadPurpose::BeforeSource",
            "scheduled_runtime::WorkloadPurpose::FinalIntent(intent)",
        ),
        (retention.as_str(), bypass.as_str()),
        ("self.post_retained(original)", "Ok(())"),
        (
            "pidfs_data(received.process.as_fd(),original).map(|_|())",
            "Ok(())",
        ),
        ("original.remaining().map(|_|())", "Ok(())"),
        (
            settlement.as_str(),
            "crate::security_epoch::bootstrap::settle_scheduled_backup_posts([requested,retained_post,original_post])",
        ),
        (
            settlement.as_str(),
            "crate::security_epoch::bootstrap::settle_scheduled_backup_posts([original_post,retained_post,packet_post,requested])",
        ),
        ("self.refuse();original.refuse();", ""),
    ] {
        let changed = outer_mutate_method(
            source,
            "PendingJobSender",
            "observe_before_source_borrowed",
            from,
            to,
        );
        assert!(
            !retained_courier_runtime_contract(&changed),
            "runtime mutation escaped {from}"
        );
    }
    let changed = outer_mutate_method(
        source,
        "PendingJobSender",
        "move_checked",
        "assert!(!self.observation_attempted&&!self.issuer_comparison_attempted&&self.observation.is_none(),\"observed courier cannot transfer a normal sender\");",
        "",
    );
    assert!(!retained_courier_runtime_contract(&changed));
}

fn courier_self_native_contract(service: &str, root: &str, anchor: &str, process: &str) -> bool {
    let body = |source: &str, owner: &str, name: &str| {
        canonical(
            outer_selected_method(source, owner, name)
                .block
                .to_token_stream(),
        )
        .to_string()
    };
    let ordered = |actual: &str, required: &[&str]| {
        let mut tail = actual;
        for required in required {
            let expected = fragment(required);
            let Some(at) = tail.find(&expected) else {
                return false;
            };
            tail = &tail[at + expected.len()..];
        }
        true
    };
    let capture = body(
        service,
        "IssuerConnectionAttempt",
        "capture_courier_self_root",
    );
    let post = body(service, "IssuerConnectionAttempt", "post_courier_self_root");
    let compare = body(
        service,
        "IssuerConnectionAttempt",
        "compare_courier_self_fixed",
    );
    let pending = body(anchor, "PendingJobSender", "compare_issuer_self_borrowed");
    let packet = body(process, "MessageProcess", "require_courier_packet_root");
    let posts = body(root, "IssuerRequestRoot < 'issuer >", "posts");
    let moved = body(anchor, "PendingJobSender", "move_checked");
    ordered(
        &capture,
        &[
            "!std::mem::replace(&mut self.courier_self_attempted,true)",
            "self.courier_self_original=Some(super::owner::BackupSubmitOriginal::capture(original)?);",
            "self.current.as_mut().context(\"native_issuer_snapshot_missing\")?.check(original)?;",
            "self.courier_self_root=Some(std::fs::File::from(rustix::process::pidfd_open(rustix::process::getpid(),rustix::process::PidfdFlags::empty(),)?));",
            "self.courier_self_data=Some(pidfs_data(self.courier_self_root.as_ref().expect(\"installed actual issuer self root\").as_fd(),original,)?);",
            "self.current.as_mut().expect(\"same actual request snapshot\").check(original)?;",
            "let resource=std::panic::catch_unwind",
            "self.post_courier_self_root(original)",
            "let original_post=std::panic::catch_unwind",
            "self.refused=true;original.refuse();",
            "crate::security_epoch::bootstrap::settle_scheduled_backup_posts([requested,resource,original_post])",
        ],
    ) && ordered(
        &post,
        &[
            "let binding=std::panic::catch_unwind",
            "self.courier_self_original.as_mut().context(\"native_issuer_courier_self_original_missing\")?.check(original)",
            "let resource=std::panic::catch_unwind",
            "let actual=pidfs_data(root.as_fd(),original)?;",
            "let expected=self.courier_self_data.as_ref().context(\"native_issuer_courier_self_baseline_missing\")?;",
            "ensure!(&actual==expected,\"native_issuer_courier_self_changed\");",
            "self.current.as_ref().context(\"native_issuer_snapshot_missing\")?.data==data.issuer",
            "self.refused=true;original.refuse();",
            "crate::security_epoch::bootstrap::settle_scheduled_backup_posts([binding,resource])",
        ],
    ) && !post.contains(&fragment("self.courier_self_data="))
        && !post.contains("get_or_insert")
        && ordered(
            &compare,
            &[
                "!std::mem::replace(&mut self.courier_comparison_attempted,true)",
                "self.post_courier_self_root(original)?;",
                "self.current.as_mut().context(\"native_issuer_snapshot_missing\")?.check(original)?;",
                "MessageProcess::check_same_actor(&mut [&mut *message,&mut *connector],original,&super::issuer_costs::HashCosts::disabled())?;",
                "message.require_courier_packet_root(received,original)?;",
                "connector.require_courier_packet_root(received,original)?;",
                "let current=self.current.as_ref().expect(\"same actual request snapshot\");",
                "let peer=message.data();",
                "compare_courier_clock_data(&current.data,peer)?;",
                "self.courier_comparison=",
                "let self_root=std::panic::catch_unwind",
                "self.post_courier_self_root(original)",
                "let process=std::panic::catch_unwind",
                "self.post_process(original)",
                "let namespace=std::panic::catch_unwind",
                "self.post_namespace(original)",
                "let message_post=std::panic::catch_unwind",
                "message.check_identity(original,&super::issuer_costs::HashCosts::disabled())",
                "let connector_post=std::panic::catch_unwind",
                "connector.check_identity(original,&super::issuer_costs::HashCosts::disabled())",
                "let packet=std::panic::catch_unwind",
                "pidfs_data(received.process.as_fd(),original).map(|_|())",
                "let original_post=std::panic::catch_unwind",
                "self.refused=true;original.refuse();",
                "crate::security_epoch::bootstrap::settle_scheduled_backup_posts([requested,self_root,process,namespace,message_post,connector_post,packet,original_post,])",
            ],
        )
        && ordered(
            &pending,
            &[
                "!std::mem::replace(&mut self.issuer_comparison_attempted,true)",
                "self.require_checked()?;",
                "sender.check(original)?;",
                "issuer_attempt.compare_courier_self_fixed(&mut sender.process,&mut sender.connector,received,original)",
                "let retained=std::panic::catch_unwind",
                "self.post_retained(original)",
                "let issuer=std::panic::catch_unwind",
                "issuer_attempt.post_courier_self_root(original)",
                "let packet=std::panic::catch_unwind",
                "let original_post=std::panic::catch_unwind",
                "self.refuse();original.refuse();",
                "crate::security_epoch::bootstrap::settle_scheduled_backup_posts([requested,retained,issuer,packet,original_post])",
            ],
        )
        && ordered(
            &packet,
            &[
                "!self.refused",
                "pidfs_data(self.pidfd.as_fd(),original)?==pidfs_data(received.process.as_fd(),original)?",
                "original.remaining().map(|_|())",
                "self.refused=true;original.refuse();",
            ],
        )
        && ordered(
            &posts,
            &[
                "let saved=std::panic::catch_unwind",
                "let self_root=std::panic::catch_unwind",
                "self.native.post_courier_self_root(self.original.as_mut().context(\"native_issuer_request_not_entered\")?)",
                "let original=std::panic::catch_unwind",
                "crate::security_epoch::bootstrap::settle_scheduled_backup_posts([process,namespace,peer,anchors,saved,self_root,original,resource,greeting,capture,greeting_sender,capture_sender,unsigned_original,final_original,])",
            ],
        )
        && moved.contains(&fragment("!self.issuer_comparison_attempted"))
        && fixed_issuer_prefix_contract(service, root)
        && issuer_courier_closed_contract(root, service)
}

#[test]
fn actual_courier_self_comparison_retains_native_roots_same_original_and_independent_posts() {
    let service = include_str!("service.rs");
    let root = include_str!("channel/issuer_request.rs");
    let anchor = include_str!("process/backup_anchor.rs");
    let process = include_str!("process.rs");
    assert!(courier_self_native_contract(service, root, anchor, process));
    for (method, from, to) in [
        (
            "capture_courier_self_root",
            "rustix::process::getpid()",
            "rustix::process::Pid::from_raw(1).unwrap()",
        ),
        (
            "capture_courier_self_root",
            "super::owner::BackupSubmitOriginal::capture(original)?",
            "super::owner::BackupSubmitOriginal::capture(&mut foreign)?",
        ),
        (
            "capture_courier_self_root",
            "self.current.as_mut().expect(\"same actual request snapshot\").check(original)?;",
            "",
        ),
        (
            "post_courier_self_root",
            "let expected=self.courier_self_data.as_ref().context(\"native_issuer_courier_self_baseline_missing\")?;",
            "let expected=&actual;",
        ),
        (
            "post_courier_self_root",
            ".check(original)",
            ".check(&mut foreign)",
        ),
        (
            "compare_courier_self_fixed",
            "compare_courier_clock_data(&current.data,peer)?;",
            "",
        ),
        (
            "compare_courier_self_fixed",
            "message.require_courier_packet_root(received,original)?;",
            "",
        ),
        (
            "compare_courier_self_fixed",
            "connector.require_courier_packet_root(received,original)?;",
            "",
        ),
        (
            "compare_courier_self_fixed",
            "self.post_namespace(original)",
            "Ok(())",
        ),
        (
            "compare_courier_self_fixed",
            "message.check_identity(original,&super::issuer_costs::HashCosts::disabled())",
            "Ok(())",
        ),
        (
            "compare_courier_self_fixed",
            "connector.check_identity(original,&super::issuer_costs::HashCosts::disabled())",
            "Ok(())",
        ),
    ] {
        let changed = outer_mutate_method(service, "IssuerConnectionAttempt", method, from, to);
        assert!(
            !courier_self_native_contract(&changed, root, anchor, process),
            "self mutation escaped {method}: {from}"
        );
    }
    for (from, to) in [
        ("&mut sender.process", "&mut foreign"),
        ("self.require_checked()?;", ""),
        ("self.post_retained(original)", "Ok(())"),
        ("issuer_attempt.post_courier_self_root(original)", "Ok(())"),
        ("self.refuse();original.refuse();", ""),
    ] {
        let changed = outer_mutate_method(
            anchor,
            "PendingJobSender",
            "compare_issuer_self_borrowed",
            from,
            to,
        );
        assert!(
            !courier_self_native_contract(service, root, &changed, process),
            "pending mutation escaped {from}"
        );
    }
    let changed = outer_mutate_method(
        process,
        "MessageProcess",
        "require_courier_packet_root",
        "self.pidfd.as_fd()",
        "received.process.as_fd()",
    );
    assert!(!courier_self_native_contract(
        service, root, anchor, &changed
    ));
}

fn courier_holder_contract(root: &str, service: &str) -> bool {
    let file = syn::parse_file(service).unwrap();
    let material = file
        .items
        .iter()
        .filter_map(|item| match item {
            syn::Item::Struct(item) if item.ident == "CourierAttempt" => Some(item),
            _ => None,
        })
        .collect::<Vec<_>>();
    if material.len() != 1
        || material[0]
            .fields
            .iter()
            .any(|f| !matches!(f.vis, syn::Visibility::Inherited))
        || material[0].attrs.iter().any(|a| !a.path().is_ident("doc"))
    {
        return false;
    }
    let implementations = file
        .items
        .iter()
        .filter_map(|item| match item {
            syn::Item::Impl(item)
                if item.self_ty.to_token_stream().to_string() == "CourierAttempt" =>
            {
                Some(item)
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    if implementations.iter().any(|i| i.trait_.is_some()) {
        return false;
    }
    let names = implementations
        .iter()
        .flat_map(|i| &i.items)
        .filter_map(|item| match item {
            syn::ImplItem::Fn(item) => Some(item.sig.ident.to_string()),
            _ => None,
        })
        .collect::<Vec<_>>();
    let expected = [
        "capture_socket",
        "check_copy_comparisons",
        "check_copy_pending_creator_data",
        "empty",
        "post_capture",
        "post_capture_sender",
        "post_copy_boundary",
        "post_copy_resources",
        "post_greeting",
        "post_greeting_actual",
        "post_greeting_sender",
        "post_ready_boundary",
        "post_unsigned_original",
        "prepare_private_page_fixed",
        "prepare_received_page_fixed",
        "prepare_unsigned_fixed",
        "receive_copy_capture_once",
        "refuse",
        "serve_closed",
        "sign_ready_fixed",
        "sign_received_introduction_fixed",
    ];
    let unique = names
        .iter()
        .map(String::as_str)
        .collect::<std::collections::BTreeSet<_>>();
    if names.len() != expected.len() || unique != expected.into_iter().collect() {
        return false;
    }
    let empty: syn::Block = syn::parse_quote!({
        Self {
            socket: None,
            greeting_attempted: false,
            greeting_receive: net::PidfdReceiveAttempt::new(),
            greeting_packet: None,
            greeting_wire: [0; backup_handoff::MAX_DATA_BYTES],
            greeting: None,
            greeting_pidfs: None,
            greeting_sender: None,
            preparation_attempted: false,
            preparation_parent: None,
            preparation_narrow: PendingNativeNarrow::empty(),
            preparation_child: None,
            preparation_child_guard: None,
            preparation_nonce: None,
            preparation_data: None,
            ready_signing_attempted: false,
            ready_statement: None,
            ready_signature: None,
            ready_wire: None,
            capture_attempted: false,
            capture_receive: net::PidfdReceiveAttempt::new(),
            capture_packet: None,
            _capture_wire: [0; backup_handoff::MAX_CAPTURE_BYTES],
            capture_sender: None,
            copy_attempted: false,
            copy_context_checked: false,
            copy_anchors: None,
            copy_intent: None,
            copy_key: None,
            copy_controller: None,
            copy_runtime: None,
            copy_endpoint: None,
            copy_endpoint_root: None,
            copy_endpoint_cookie: None,
            copy_exclusion: None,
            copy_source_page: None,
            copy_source_envelope: None,
            copy_packet_data: None,
            copy_expected_image: None,
            copy_reader: None,
            copy_validated: None,
            copy_binding: None,
            copy_page_attempted: false,
            #[cfg(all(target_arch = "x86_64", target_has_atomic = "8"))]
            copy_page: None,
            #[cfg(all(target_arch = "x86_64", target_has_atomic = "8"))]
            copy_source_received: None,
            copy_page_envelope: None,
            copy_signing_attempted: false,
            copy_comparison: None,
            copy_comparison_signature: None,
            copy_introduction_nonce: None,
            copy_introduction: None,
            copy_introduction_signature: None,
            copy_introduction_wire: None,
        }
    });
    let actual_empty = outer_selected_method(service, "CourierAttempt", "empty");
    let empty_signature: syn::Signature = syn::parse_quote!(fn empty() -> Self);
    if canonical(actual_empty.block.to_token_stream()).to_string()
        != canonical(empty.to_token_stream()).to_string()
        || canonical(actual_empty.sig.to_token_stream()).to_string()
            != canonical(empty_signature.to_token_stream()).to_string()
    {
        return false;
    }
    let capture: syn::Block = syn::parse_quote!({
        ensure!(
            self.socket.is_none()
                && self.greeting_sender.is_none()
                && self.capture_sender.is_none()
                && !self.greeting_attempted
                && !self.preparation_attempted
                && !self.ready_signing_attempted
                && !self.capture_attempted,
            "native_issuer_courier_socket_occupied"
        );
        self.socket = Some(socket);
        let socket = self
            .socket
            .as_ref()
            .expect("installed actual courier socket");
        self.greeting_sender = Some(PendingJobSender::capture(Rc::clone(socket)));
        self.capture_sender = Some(PendingJobSender::capture(Rc::clone(socket)));
        Ok(())
    });
    let capture_actual = outer_selected_method(service, "CourierAttempt", "capture_socket");
    if canonical(capture_actual.block.to_token_stream()).to_string()
        != canonical(capture.to_token_stream()).to_string()
    {
        return false;
    }
    for which in ["greeting", "capture"] {
        let method = format!("post_{which}_sender");
        let expected: syn::Block = syn::parse_str(&format!("{{ match &mut self.{which}_sender {{ Some(sender)=>sender.post_retained(original.as_mut().context(\"native_issuer_request_not_entered\")?), None=>Ok(()), }} }}")).unwrap();
        let actual = outer_selected_method(service, "CourierAttempt", &method);
        if canonical(actual.block.to_token_stream()).to_string()
            != canonical(expected.to_token_stream()).to_string()
        {
            return false;
        }
    }
    let greeting: syn::Block = syn::parse_quote!({
        if !self.greeting_attempted {
            return Ok(());
        }
        let original = original
            .as_mut()
            .context("native_issuer_request_not_entered")?;
        self.post_greeting_actual(original)
    });
    let greeting_actual: syn::Block = syn::parse_quote!({
        let packet = match self.greeting_packet.as_ref() {
            Some(net::ReceivedPidfdTransferPacket::NoRights(packet)) => packet,
            _ => anyhow::bail!("native_issuer_courier_packet_unvalidated"),
        };
        let actual = pidfs_data(packet.process.as_fd(), original)?;
        ensure!(
            Some(&actual) == self.greeting_pidfs.as_ref(),
            "native_issuer_courier_packet_changed"
        );
        Ok(())
    });
    let capture_post: syn::Block = syn::parse_quote!({
        if !self.capture_attempted && self.capture_packet.is_none() {
            return Ok(());
        }
        anyhow::bail!("native_issuer_courier_capture_unavailable")
    });
    let refuse: syn::Block = syn::parse_quote!({
        self.copy_context_checked = false;
        if let Some(anchors) = &mut self.copy_anchors {
            anchors.refuse_copy();
        }
        if let Some(reader) = &mut self.copy_reader {
            reader.refuse_data();
        }
        if let Some(whole) = &mut self.copy_validated {
            match whole {
                Ok(reader) => reader.refuse_data(),
                Err(reader) => reader.refuse_data(),
            }
        }
        self.greeting_receive.refuse();
        self.capture_receive.refuse();
        self.preparation_narrow.refuse();
        if let Some(parent) = &self.preparation_parent {
            parent.refuse();
        }
        if let Some(child) = &mut self.preparation_child {
            child.refuse();
        }
        if let Some(guard) = &self.preparation_child_guard {
            guard.refuse();
        }
        if let Some(sender) = &mut self.greeting_sender {
            sender.refuse();
        }
        if let Some(sender) = &mut self.capture_sender {
            sender.refuse();
        }
    });
    for (name, expected) in [
        ("post_greeting", greeting),
        ("post_greeting_actual", greeting_actual),
        ("post_capture", capture_post),
        ("refuse", refuse),
    ] {
        let actual = outer_selected_method(service, "CourierAttempt", name);
        if canonical(actual.block.to_token_stream()).to_string()
            != canonical(expected.to_token_stream()).to_string()
        {
            return false;
        }
    }
    let post_greeting: syn::Block =
        syn::parse_quote!({ self.courier.post_greeting(&mut self.original) });
    let post_capture: syn::Block = syn::parse_quote!({ self.courier.post_capture() });
    for (name, expected) in [
        ("post_greeting", post_greeting),
        ("post_capture", post_capture),
    ] {
        let actual = outer_selected_method(root, "IssuerRequestRoot < 'issuer >", name);
        if canonical(actual.block.to_token_stream()).to_string()
            != canonical(expected.to_token_stream()).to_string()
        {
            return false;
        }
    }
    true
}

#[test]
fn actual_issuer_courier_holder_keeps_closed_resources_and_all_independent_posts() {
    let root = include_str!("channel/issuer_request.rs");
    let service = include_str!("service.rs");
    assert!(courier_holder_contract(root, service));
    for (method, from, to) in [
        (
            "empty",
            "greeting_attempted: false",
            "greeting_attempted: true",
        ),
        (
            "empty",
            "capture_attempted: false",
            "capture_attempted: true",
        ),
        ("empty", "socket: None", "socket: Some(unrelated())"),
        ("empty", "copy_attempted: false", "copy_attempted: true"),
        (
            "empty",
            "copy_context_checked: false",
            "copy_context_checked: true",
        ),
        (
            "empty",
            "copy_anchors: None",
            "copy_anchors: Some(unrelated())",
        ),
        (
            "empty",
            "copy_reader: None",
            "copy_reader: Some(unrelated())",
        ),
        (
            "empty",
            "copy_validated: None",
            "copy_validated: Some(unrelated())",
        ),
        (
            "empty",
            "copy_introduction_wire: None",
            "copy_introduction_wire: Some(unrelated())",
        ),
        (
            "empty",
            "backup_handoff::MAX_CAPTURE_BYTES",
            "backup_handoff::MAX_DATA_BYTES",
        ),
        ("capture_socket", "self.socket.is_none()", "true"),
        ("capture_socket", "self.socket=Some(socket);", ""),
        (
            "capture_socket",
            "self.greeting_sender=Some(PendingJobSender::capture(Rc::clone(socket)));",
            "",
        ),
        (
            "capture_socket",
            "self.capture_sender=Some(PendingJobSender::capture(Rc::clone(socket)));",
            "",
        ),
        (
            "post_greeting_actual",
            "let actual=pidfs_data(packet.process.as_fd(),original)?;",
            "let actual=unrelated()?;",
        ),
        (
            "post_greeting_actual",
            "Some(&actual)==self.greeting_pidfs.as_ref()",
            "true",
        ),
        (
            "post_greeting",
            "self.post_greeting_actual(original)",
            "Ok(())",
        ),
        (
            "post_capture",
            "anyhow::bail!(\"native_issuer_courier_capture_unavailable\")",
            "Ok(())",
        ),
        (
            "post_greeting_sender",
            "sender.post_retained(original.as_mut().context(\"native_issuer_request_not_entered\")?,)",
            "Ok(())",
        ),
        (
            "post_capture_sender",
            "sender.post_retained(original.as_mut().context(\"native_issuer_request_not_entered\")?,)",
            "Ok(())",
        ),
        ("refuse", "self.greeting_receive.refuse();", ""),
        ("refuse", "self.capture_receive.refuse();", ""),
        ("refuse", "self.copy_context_checked = false;", ""),
        ("refuse", "anchors.refuse_copy();", ""),
        (
            "refuse",
            "if let Some(reader) = &mut self.copy_reader { reader.refuse_data(); }",
            "",
        ),
        (
            "refuse",
            "Err(reader) => reader.refuse_data(),",
            "Err(_) => (),",
        ),
    ] {
        let changed = outer_mutate_method(service, "CourierAttempt", method, from, to);
        assert!(
            !courier_holder_contract(root, &changed),
            "holder mutation escaped {method}/{from}"
        );
    }
    let mut file = syn::parse_file(service).unwrap();
    let field = file
        .items
        .iter_mut()
        .find_map(|item| match item {
            syn::Item::Struct(item) if item.ident == "CourierAttempt" => {
                item.fields.iter_mut().next()
            }
            _ => None,
        })
        .unwrap();
    field.vis = syn::parse_quote!(pub(super));
    assert!(!courier_holder_contract(
        root,
        &file.to_token_stream().to_string()
    ));
    let getter = format!(
        "{service}\nimpl CourierAttempt {{ fn socket(&self)->&Rc<File> {{ self.socket.as_ref().unwrap() }} }}"
    );
    assert!(!courier_holder_contract(root, &getter));
}

fn courier_unsigned_bound_contract(service: &str, root: &str) -> bool {
    let prepare = outer_selected_method(service, "CourierAttempt", "prepare_unsigned_fixed");
    let signature: syn::Signature = syn::parse_quote!(
        fn prepare_unsigned_fixed(&mut self, issuer: &mut IssuerOwner,
            native: &mut IssuerConnectionAttempt, original: &mut NativeAcquisition) -> Result<()>
    );
    if !matches!(prepare.vis, syn::Visibility::Inherited)
        || canonical(prepare.sig.to_token_stream()).to_string()
            != canonical(signature.to_token_stream()).to_string()
    {
        return false;
    }
    let body = canonical(prepare.block.to_token_stream()).to_string();
    let post = canonical(
        outer_selected_method(service, "CourierAttempt", "post_unsigned_original")
            .block
            .to_token_stream(),
    )
    .to_string();
    let posts = canonical(
        outer_selected_method(root, "IssuerRequestRoot < 'issuer >", "posts")
            .block
            .to_token_stream(),
    )
    .to_string();
    let ordered = |source: &str, required: &[&str]| {
        let mut tail = source;
        for required in required {
            let required = fragment(required);
            let Some(at) = tail.find(&required) else {
                return false;
            };
            tail = &tail[at + required.len()..];
        }
        true
    };
    ordered(
        &body,
        &[
            "let requested=std::panic::catch_unwind",
            "!std::mem::replace(&mut self.preparation_attempted,true)",
            "self.preparation_parent.is_none()",
            "self.preparation_child.is_none()",
            "self.preparation_child_guard.is_none()",
            "self.preparation_nonce.is_none()",
            "self.preparation_data.is_none()",
            "self.preparation_parent=Some(super::owner::BackupSubmitOriginal::capture(original)?);",
            "native.post_process(original)?;",
            "native.post_namespace(original)?;",
            "native.post_courier_self_root(original)?;",
            "self.post_greeting_actual(original)?;",
            "self.greeting_sender.as_mut().context(\"native_issuer_courier_sender_missing\")?.post_retained(original)?;",
            "let comparison=native.courier_comparison.as_ref().context(\"native_issuer_courier_comparison_missing\")?;",
            "compare_courier_clock_data(&comparison.issuer,&comparison.courier)?;",
            "let greeting=self.greeting.as_ref().context(\"native_issuer_courier_greeting_missing\")?;",
            "let sample=original.sample()?;",
            "std::time::Duration::from_nanos(greeting.original.sample_ns)<=sample.elapsed",
            "self.preparation_child=Some(original.narrow_retained(5,std::time::Duration::from_nanos(greeting.original.deadline_ns),&mut self.preparation_narrow)?);",
            "let child=self.preparation_child.as_mut().expect(\"installed actual negative child\");",
            "self.preparation_child_guard=Some(super::owner::BackupSubmitOriginal::capture(child)?);",
            "self.preparation_parent.as_mut().expect(\"retained actual parent guard\").check(original)?;",
            "self.preparation_nonce=Some(protocol::nonce(\"scheduled-backup-courier-ready-challenge\")?);",
            "original.remaining()?;",
            "let child_sample=child.sample()?;",
            "let (_,origin,deadline,_)=child.historical_interval_observation();",
            "origin_ns:u64::try_from(origin.as_nanos())",
            "sample_ns:u64::try_from(child_sample.elapsed.as_nanos())",
            "deadline_ns:u64::try_from(deadline.as_nanos())",
            "let packet=match self.greeting_packet.as_ref()",
            "Some(net::ReceivedPidfdTransferPacket::NoRights(packet))=>packet",
            "packet.bytes>0&&packet.bytes<=self.greeting_wire.len()",
            "self.preparation_data=Some",
            "backup_handoff::CourierReadyData",
            "policy:issuer.policy.digest()?",
            "issuer_generation:issuer.certificate.digest()?",
            "courier_request:backup_handoff::courier_request_commitment_data(&self.greeting_wire[..packet.bytes])?",
            "intent:greeting.intent.clone()",
            "pending:greeting.pending.clone()",
            "receiver_challenge:greeting.receiver_challenge.clone()",
            "issuer_challenge:self.preparation_nonce.as_ref().expect(\"retained actual nonce\").clone()",
            "issuer_self:comparison.issuer_self_root.clone()",
            "issuer:actor(&comparison.issuer)?",
            "job_message:comparison.courier_root.clone()",
            "job_connection:comparison.courier_root.clone()",
            "job:actor(&comparison.courier)?",
            "job_original:greeting.original.clone()",
            "issuer_original:interval",
            "self.preparation_data.as_ref().expect(\"retained unsigned DATA\").validate_data()?;",
            "let bound=std::panic::catch_unwind",
            "self.post_unsigned_original(original)",
            "self.refuse();native.refuse_exchange(None,original);",
            "crate::security_epoch::bootstrap::settle_scheduled_backup_posts([requested,bound])",
        ],
    ) && body.matches(&fragment("original.narrow_retained")).count() == 1
        && body.matches(&fragment("protocol::nonce")).count() == 1
        && ![
            "NativeAcquisition::begin",
            "NativeAcquisition::fixture",
            "issuer.key",
            "SignedCourierReadyData",
            "FourRights",
            ".sign",
            ".send",
        ]
        .iter()
        .any(|forbidden| body.contains(&fragment(forbidden)))
        && ordered(
            &post,
            &[
                "if !self.preparation_attempted {return Ok(());}",
                "let parent=std::panic::catch_unwind",
                "self.preparation_parent.as_mut().context(\"native_issuer_courier_parent_missing\")?.check(original)",
                "let child_guard=std::panic::catch_unwind",
                "match (&mut self.preparation_child,&mut self.preparation_child_guard)",
                "(Some(child),Some(guard))=>guard.check(child)",
                "(Some(child),None)",
                "let clock=std::panic::catch_unwind",
                "child.remaining().map(|_|())",
                "Ok(Err(anyhow::anyhow!(\"native_issuer_courier_child_guard_missing\")))",
                "(None,_)",
                "self.preparation_narrow.refuse();original.refuse();",
                "anyhow::bail!(\"native_issuer_courier_child_partial_or_missing\")",
                "let parent_clock=std::panic::catch_unwind",
                "original.remaining().map(|_|())",
                "self.refuse();original.refuse();",
                "crate::security_epoch::bootstrap::settle_scheduled_backup_posts([parent,child_guard,parent_clock])",
            ],
        )
        && ordered(
            &posts,
            &[
                "let capture_sender=std::panic::catch_unwind",
                "let unsigned_original=std::panic::catch_unwind",
                "self.courier.post_unsigned_original(self.original.as_mut().context(\"native_issuer_request_not_entered\")?)",
                "let final_original=std::panic::catch_unwind",
                "crate::security_epoch::bootstrap::settle_scheduled_backup_posts([process,namespace,peer,anchors,saved,self_root,original,resource,greeting,capture,greeting_sender,capture_sender,unsigned_original,final_original])",
            ],
        )
        && issuer_courier_closed_contract(root, service)
        && courier_holder_contract(root, service)
}

#[test]
fn actual_unsigned_courier_preparation_uses_only_held_native_data_and_retains_both_bounds() {
    let service = include_str!("service.rs");
    let root = include_str!("channel/issuer_request.rs");
    assert!(courier_unsigned_bound_contract(service, root));
    for (method, from, to) in [
        (
            "prepare_unsigned_fixed",
            "!std::mem::replace(&mut self.preparation_attempted,true)",
            "true",
        ),
        (
            "prepare_unsigned_fixed",
            "capture(original)",
            "capture(other)",
        ),
        (
            "prepare_unsigned_fixed",
            "native.post_namespace(original)?;",
            "",
        ),
        (
            "prepare_unsigned_fixed",
            "self.post_greeting_actual(original)?;",
            "",
        ),
        (
            "prepare_unsigned_fixed",
            "compare_courier_clock_data(&comparison.issuer,&comparison.courier)?;",
            "",
        ),
        (
            "prepare_unsigned_fixed",
            "original.narrow_retained",
            "other.narrow_retained",
        ),
        (
            "prepare_unsigned_fixed",
            "&mut self.preparation_narrow",
            "&mut temporary",
        ),
        (
            "prepare_unsigned_fixed",
            "capture(child)",
            "capture(original)",
        ),
        (
            "prepare_unsigned_fixed",
            "\"scheduled-backup-courier-ready-challenge\"",
            "\"another_nonce\"",
        ),
        (
            "prepare_unsigned_fixed",
            "child.historical_interval_observation()",
            "original.historical_interval_observation()",
        ),
        (
            "prepare_unsigned_fixed",
            "let child_sample=child.sample()?;",
            "let child_sample=original.sample()?;",
        ),
        (
            "prepare_unsigned_fixed",
            "child_sample.elapsed.as_nanos()",
            "sample.elapsed.as_nanos()",
        ),
        (
            "prepare_unsigned_fixed",
            "&self.greeting_wire[..packet.bytes]",
            "b\"other bytes\"",
        ),
        (
            "prepare_unsigned_fixed",
            "job_original:greeting.original.clone()",
            "job_original:interval.clone()",
        ),
        (
            "prepare_unsigned_fixed",
            "self.post_unsigned_original(original)",
            "Ok(())",
        ),
        ("post_unsigned_original", "guard.check(child)", "Ok(())"),
        (
            "post_unsigned_original",
            "self.preparation_narrow.refuse();",
            "",
        ),
        (
            "post_unsigned_original",
            "anyhow::bail!(\"native_issuer_courier_child_partial_or_missing\")",
            "return Ok(())",
        ),
        (
            "post_unsigned_original",
            "[parent,child_guard,parent_clock,]",
            "[parent,parent_clock]",
        ),
    ] {
        let changed = outer_mutate_method(service, "CourierAttempt", method, from, to);
        assert!(
            !courier_unsigned_bound_contract(&changed, root),
            "unsigned mutation escaped {method}: {from}"
        );
    }
    let changed = outer_mutate_method(
        root,
        "IssuerRequestRoot < 'issuer >",
        "posts",
        "self.courier.post_unsigned_original",
        "other.post_unsigned_original",
    );
    assert!(!courier_unsigned_bound_contract(service, &changed));
}

fn courier_ready_signing_contract(service: &str, root: &str, codec: &str) -> bool {
    let sign = outer_selected_method(service, "CourierAttempt", "sign_ready_fixed");
    let signature: syn::Signature = syn::parse_quote!(
        fn sign_ready_fixed(&mut self, issuer: &mut IssuerOwner,
            native: &mut IssuerConnectionAttempt, original: &mut NativeAcquisition, costs: &Costs) -> Result<()>
    );
    if !matches!(sign.vis, syn::Visibility::Inherited)
        || canonical(sign.sig.to_token_stream()).to_string()
            != canonical(signature.to_token_stream()).to_string()
    {
        return false;
    }
    let body = canonical(sign.block.to_token_stream()).to_string();
    let posts = canonical(
        outer_selected_method(service, "CourierAttempt", "post_ready_boundary")
            .block
            .to_token_stream(),
    )
    .to_string();
    let shape = canonical(
        outer_selected_method(codec, "SignedCourierReadyData", "validate_signing_data")
            .block
            .to_token_stream(),
    )
    .to_string();
    let full = canonical(
        outer_selected_method(codec, "SignedCourierReadyData", "validate_data")
            .block
            .to_token_stream(),
    )
    .to_string();
    let encode = canonical(
        outer_selected_method(codec, "SignedCourierReadyData", "encode_data")
            .block
            .to_token_stream(),
    )
    .to_string();
    let ordered = |source: &str, required: &[&str]| {
        let mut tail = source;
        for item in required {
            let item = fragment(item);
            let Some(at) = tail.find(&item) else {
                return false;
            };
            tail = &tail[at + item.len()..];
        }
        true
    };
    courier_unsigned_bound_contract(service, root)
        && ordered(
            &body,
            &[
                "let requested=std::panic::catch_unwind",
                "!std::mem::replace(&mut self.ready_signing_attempted,true)",
                "self.preparation_attempted",
                "self.ready_statement.is_none()",
                "self.ready_signature.is_none()",
                "self.ready_wire.is_none()",
                "self.ready_statement=Some(backup_handoff::SignedCourierReadyData{certificate:issuer.certificate.clone(),data:self.preparation_data.as_ref().context(\"native_issuer_courier_preparation_missing\")?.clone(),signature:String::new(),});",
                "self.post_ready_boundary(issuer,native,original,costs)?;",
                "let statement=self.ready_statement.as_ref().expect(\"installed payload\");",
                "statement.validate_signing_data()?;",
                "self.ready_signature=Some(issuer.key.sign(backup_handoff::COURIER_READY_PURPOSE,&statement.data)?);",
                "self.ready_statement.as_mut().expect(\"retained actual payload\").signature=self.ready_signature.as_ref().expect(\"retained actual signature\").clone();",
                "self.ready_wire=Some(self.ready_statement.as_ref().expect(\"retained actual signed payload\").encode_data()?);",
                "let posts=std::panic::catch_unwind",
                "self.post_ready_boundary(issuer,native,original,costs)",
                "self.refuse();native.refuse_exchange(None,original);",
                "crate::security_epoch::bootstrap::settle_scheduled_backup_posts([requested,posts])",
            ],
        )
        && body.matches(&fragment("issuer.key.sign")).count() == 1
        && body.matches(&fragment("self.post_ready_boundary")).count() == 2
        && ordered(
            &posts,
            &[
                "let policy=std::panic::catch_unwind",
                "let current_policy=birth::load_policy(original)?;",
                "issuer.policy.require_retained_revision_data(&current_policy)?;",
                "current_policy==issuer.policy",
                "let parent=std::panic::catch_unwind",
                "issuer.parent.check_identity(original,&costs.hashes(Subject::ParentBefore))",
                "let identity=std::panic::catch_unwind",
                "statement.certificate==issuer.certificate",
                "Some(&statement.data)==self.preparation_data.as_ref()",
                "issuer.key.public()==issuer.certificate.data.public_key",
                "Some(signature)=>&statement.signature==signature",
                "None=>statement.signature.is_empty()&&self.ready_wire.is_none()",
                "issuer.certificate.verify(&issuer.policy)?;",
                "statement.validate_signing_data()",
                "let process=std::panic::catch_unwind",
                "native.post_process(original)",
                "let namespace=std::panic::catch_unwind",
                "native.post_namespace(original)",
                "let self_root=std::panic::catch_unwind",
                "native.post_courier_self_root(original)",
                "let message=std::panic::catch_unwind",
                "self.post_greeting_actual(original)",
                "let sender=std::panic::catch_unwind",
                "self.greeting_sender.as_mut().context(\"native_issuer_courier_sender_missing\")?.post_retained(original)",
                "let clocks=std::panic::catch_unwind",
                "self.post_unsigned_original(original)",
                "let posts=crate::security_epoch::bootstrap::settle_scheduled_backup_posts([policy,parent,identity,process,namespace,self_root,message,sender,clocks])",
                "self.refuse();native.refuse_exchange(None,original);",
                "posts.unwrap_or_else(|panic|std::panic::resume_unwind(panic))",
            ],
        )
        && posts.matches(&fragment("std::panic::catch_unwind")).count() == 9
        && ordered(
            &shape,
            &[
                "self.data.validate_data()?;",
                "courier_signature_shape_data(&self.certificate.signature)?;",
                "courier_certificate_process_shape_data(&self.certificate.data.process)?;",
                "courier_certificate_process_shape_data(&self.certificate.data.provisioner)?;",
                "self.data.policy==self.certificate.data.policy",
                "self.data.issuer_generation==self.certificate.digest()?",
                "courier_ready_signature_frame_data(&self.data)?;",
            ],
        )
        && full
            == fragment(
                "{self.validate_signing_data()?;courier_signature_shape_data(&self.signature)}",
            )
        && ordered(
            &encode,
            &[
                "self.validate_data()?;",
                "let bytes=serde_json::to_vec(self)?;",
                "bytes.len()<=MAX_COURIER_READY_BYTES",
                "Ok(bytes)",
            ],
        )
        && ![
            "NativeAcquisition::begin",
            "NativeAcquisition::fixture",
            "FourRights",
            "net::send",
            ".send",
            ".retire",
            "Known",
        ]
        .iter()
        .any(|x| body.contains(&fragment(x)) || posts.contains(&fragment(x)))
}

#[test]
fn actual_ready_signer_retains_exact_payload_and_signature_before_encoding_and_all_posts() {
    let service = include_str!("service.rs");
    let root = include_str!("channel/issuer_request.rs");
    let codec = include_str!("protocol/backup_handoff.rs");
    assert!(courier_ready_signing_contract(service, root, codec));
    for (method, from, to) in [
        (
            "sign_ready_fixed",
            "!std::mem::replace(&mut self.ready_signing_attempted,true)",
            "true",
        ),
        ("sign_ready_fixed", "self.preparation_attempted", "true"),
        (
            "sign_ready_fixed",
            "certificate:issuer.certificate.clone()",
            "certificate:foreign.clone()",
        ),
        (
            "sign_ready_fixed",
            "self.preparation_data.as_ref()",
            "other.as_ref()",
        ),
        (
            "sign_ready_fixed",
            "self.post_ready_boundary(issuer,native,original,costs)?;",
            "",
        ),
        (
            "sign_ready_fixed",
            "statement.validate_signing_data()?;",
            "",
        ),
        (
            "sign_ready_fixed",
            "backup_handoff::COURIER_READY_PURPOSE",
            "\"other-purpose\"",
        ),
        ("sign_ready_fixed", "&statement.data", "&other"),
        (
            "sign_ready_fixed",
            "self.ready_signature=Some",
            "let signature=Some",
        ),
        (
            "sign_ready_fixed",
            "self.ready_signature.as_ref()",
            "other.as_ref()",
        ),
        ("sign_ready_fixed", "self.ready_wire=Some", "let wire=Some"),
        (
            "sign_ready_fixed",
            "let posts=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||{self.post_ready_boundary(issuer,native,original,costs)}));",
            "let posts=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||{self.post_ready_boundary(issuer,native,other,costs)}));",
        ),
        ("sign_ready_fixed", "[requested,posts]", "[requested]"),
        (
            "post_ready_boundary",
            "current_policy==issuer.policy",
            "true",
        ),
        (
            "post_ready_boundary",
            "issuer.policy.require_retained_revision_data(&current_policy)?;",
            "",
        ),
        (
            "post_ready_boundary",
            "let current_policy=birth::load_policy(original)?;",
            "let current_policy=foreign_policy;",
        ),
        (
            "post_ready_boundary",
            "issuer.parent.check_identity(original,&costs.hashes(Subject::ParentBefore))",
            "Ok(())",
        ),
        (
            "post_ready_boundary",
            "statement.certificate==issuer.certificate",
            "true",
        ),
        (
            "post_ready_boundary",
            "Some(&statement.data)==self.preparation_data.as_ref()",
            "true",
        ),
        (
            "post_ready_boundary",
            "issuer.key.public()==issuer.certificate.data.public_key",
            "true",
        ),
        (
            "post_ready_boundary",
            "issuer.certificate.verify(&issuer.policy)?;",
            "",
        ),
        (
            "post_ready_boundary",
            "native.post_process(original)",
            "Ok(())",
        ),
        (
            "post_ready_boundary",
            "native.post_namespace(original)",
            "Ok(())",
        ),
        (
            "post_ready_boundary",
            "native.post_courier_self_root(original)",
            "Ok(())",
        ),
        (
            "post_ready_boundary",
            "self.post_greeting_actual(original)",
            "Ok(())",
        ),
        (
            "post_ready_boundary",
            ".post_retained(original)",
            ".post_retained(other)",
        ),
        (
            "post_ready_boundary",
            "self.post_unsigned_original(original)",
            "Ok(())",
        ),
        (
            "post_ready_boundary",
            "[policy,parent,identity,process,namespace,self_root,message,sender,clocks,]",
            "[policy,parent,identity,process,namespace,self_root,message,sender,]",
        ),
    ] {
        let changed = outer_mutate_method(service, "CourierAttempt", method, from, to);
        assert!(
            !courier_ready_signing_contract(&changed, root, codec),
            "ready signing mutation escaped {method}: {from}"
        );
    }
    for (method, from, to) in [
        (
            "validate_signing_data",
            "courier_ready_signature_frame_data(&self.data)?;",
            "",
        ),
        ("validate_signing_data", "self.data.validate_data()?;", ""),
        ("validate_data", "self.validate_signing_data()?;", ""),
        (
            "validate_data",
            "courier_signature_shape_data(&self.signature)",
            "Ok(())",
        ),
        ("encode_data", "self.validate_data()?;", ""),
        (
            "encode_data",
            "bytes.len()<=MAX_COURIER_READY_BYTES",
            "true",
        ),
    ] {
        let changed = outer_mutate_method(codec, "SignedCourierReadyData", method, from, to);
        assert!(
            !courier_ready_signing_contract(service, root, &changed),
            "ready codec mutation escaped {method}: {from}"
        );
    }
}
