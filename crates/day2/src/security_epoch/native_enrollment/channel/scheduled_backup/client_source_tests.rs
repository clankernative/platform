//! Portable source controls only; no Job, native owner or socket fixture.
use quote::ToTokens;
use syn::{parse::Parser, visit::Visit};

const SOURCE: &str = include_str!("client.rs");
const ROOT_SOURCE: &str = include_str!("../../process.rs");

fn courier_free_function(source: &str, name: &str) -> Option<syn::ItemFn> {
    let file = syn::parse_file(source).ok()?;
    let mut selected = file.items.into_iter().filter_map(|item| match item {
        syn::Item::Fn(item) if item.sig.ident == name => Some(item),
        _ => None,
    });
    let actual = selected.next()?;
    if selected.next().is_some() {
        return None;
    }
    Some(actual)
}

fn mutation_fragment(source: &str) -> String {
    if source.is_empty() {
        return String::new();
    }
    if let Ok(expression) = syn::parse_str::<syn::Expr>(source) {
        return expression.to_token_stream().to_string();
    }
    if let Ok(block) = syn::parse_str::<syn::Block>(&format!("{{{source}}}")) {
        let statements = block.stmts;
        return quote::quote!(#(#statements)*).to_string();
    }
    syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated
        .parse_str(source)
        .expect("mutation fragment must be complete Rust syntax")
        .to_token_stream()
        .to_string()
}

fn closed_courier_receiver_contract(source: &str) -> bool {
    for (name, error) in [
        (
            "require_submit_send_closed",
            "backup_client_submit_send_unavailable",
        ),
        (
            "require_frozen_courier_submit_closed",
            "backup_courier_frozen_submit_unavailable",
        ),
        (
            "require_courier_clock_qualification_closed",
            "backup_courier_native_clock_qualification_unavailable",
        ),
    ] {
        let Some(gate) = courier_free_function(source, name) else {
            return false;
        };
        let expected: syn::Block = syn::parse_quote!({ anyhow::bail!(#error) });
        if !gate.sig.inputs.is_empty()
            || !matches!(gate.vis, syn::Visibility::Inherited)
            || root_tokens(gate.block.to_token_stream()) != root_tokens(expected.to_token_stream())
        {
            return false;
        }
    }
    let Some(root) = method(source, "receive_ready_and_handoff_closed") else {
        return false;
    };
    let Some(receive) = method(source, "receive_courier_ready_once") else {
        return false;
    };
    let Some(narrow) = method(source, "narrow_ready_original") else {
        return false;
    };
    let Some(handoff) = method(source, "handoff_capture_closed") else {
        return false;
    };
    let expected_requested = "{self.prepare_submit_data()?;require_submit_send_closed()?;require_frozen_courier_submit_closed()?;self.require_courier_context()?;self.receive_courier_ready_once()?;self.handoff_capture_closed()}";
    if caught_producer(&root, "requested", expected_requested).is_none() {
        return false;
    }
    let posts = [
        ("controller_socket", "self.check_socket()"),
        ("controller_message", "self.check_offer_packet()"),
        ("controller_connection", "self.check_connection_root()"),
        ("capture_packets", "self.post_courier_capture_packets()"),
        ("own_root", "self.check_self_root()"),
        ("job_inputs", "self.post_job_inputs()"),
        ("courier_socket", "self.post_courier_socket()"),
        ("courier_message", "self.post_courier_message()"),
        ("courier_connector", "self.post_courier_connector()"),
        ("courier_job", "self.post_courier_ready_job()"),
        ("originals", "self.post_courier_originals()"),
    ];
    if posts
        .iter()
        .any(|(name, call)| caught_producer(&root, name, call).is_none())
    {
        return false;
    }
    let root_body = root_tokens(root.block.to_token_stream());
    let parse = |text: &str| root_tokens(text.parse().unwrap());
    let expected_results = parse(
        "let results=[requested,controller_socket,controller_message,controller_connection,capture_packets,own_root,native_self,job_inputs,courier_socket,courier_message,courier_connector,courier_job,originals];",
    );
    if !root_body.contains(&expected_results)
        || !root_body.contains(&parse("let native_self=self.post_reviewed_self();"))
        || !root_body.contains(&parse("self.refuse();"))
    {
        return false;
    }
    let missing: syn::Stmt = syn::parse_quote! { require_frozen_courier_submit_closed()?; };
    let physical: syn::Stmt = syn::parse_quote! { require_courier_clock_qualification_closed()?; };
    if receive
        .block
        .stmts
        .first()
        .map(|s| root_tokens(s.to_token_stream()))
        != Some(root_tokens(missing.to_token_stream()))
        || narrow
            .block
            .stmts
            .first()
            .map(|s| root_tokens(s.to_token_stream()))
            != Some(root_tokens(physical.to_token_stream()))
    {
        return false;
    }
    let receive_body = root_tokens(receive.block.to_token_stream());
    let ordered_calls = [
        "std::mem::replace(&mut self.courier_receive_attempted,true)",
        "BackupSubmitOriginal::capture(&mut self.original)",
        "self.require_courier_context()",
        "receive_ready_packet_once_data(self.courier_socket.as_ref().context(\"backup_courier_socket_missing\")?,&mut self.courier_receive,&mut self.courier_packet,&mut self.courier_wire,&mut self.original)",
        "backup_handoff::decode_courier_ready_data(&self.courier_wire[..count])",
        "ready.verify_data(policy,&offer.data.certificate.digest()?,self.courier_request_wire.as_ref().expect(\"same frozen request\"))",
        "self.post_courier_message()",
        "self.post_courier_connector()",
        "self.check_self_root()",
        "self.post_courier_ready_job()",
        "require_courier_clock_qualification_closed()",
        "self.narrow_ready_original()",
    ];
    let mut previous = 0;
    for call in ordered_calls {
        let target = parse(call);
        let Some(at) = receive_body[previous..].find(&target) else {
            return false;
        };
        previous += at + target.len();
    }
    let expected_handoff: syn::Block =
        syn::parse_quote!({ anyhow::bail!("backup_courier_forwarding_unavailable") });
    root_tokens(handoff.block.to_token_stream()) == root_tokens(expected_handoff.to_token_stream())
}

fn courier_socket_post_contract(source: &str) -> bool {
    let Some(actual) = method(source, "post_courier_socket") else {
        return false;
    };
    let expected: syn::Block = syn::parse_quote!({
        if let Some(socket) = &self.courier_socket {
            self.original.remaining()?;
            require_idle_socket_profile(socket)?;
            ensure!(
                rustix::fs::fcntl_getfl(socket)?.contains(OFlags::NONBLOCK),
                "backup_courier_socket_blocking"
            );
            idle_open(socket)?;
            self.original.remaining()?;
        } else {
            ensure!(
                !self.courier_receive_attempted,
                "backup_courier_socket_missing"
            );
        }
        Ok(())
    });
    root_tokens(actual.block.to_token_stream()) == root_tokens(expected.to_token_stream())
}

fn courier_packet_receive_contract(source: &str) -> bool {
    let Some(actual) = courier_free_function(source, "receive_ready_packet_once_data") else {
        return false;
    };
    let expected: syn::ItemFn = syn::parse_quote! {
        fn receive_ready_packet_once_data(
            socket: &File,
            receive: &mut net::PidfdReceiveAttempt,
            packet: &mut Option<net::ReceivedPidfdTransferPacket>,
            wire: &mut [u8; backup_handoff::MAX_COURIER_READY_BYTES],
            original: &mut NativeAcquisition,
        ) -> Result<()> {
            ensure!(packet.is_none(), "backup_courier_ready_packet_occupied");
            wait(socket, PollFlags::IN, original)?;
            original.remaining()?;
            receive.receive_once(socket, &mut [IoSliceMut::new(wire)], net::PidfdReceiveProfile::NoRights)?;
            *packet = receive.take_validated_data();
            let Some(net::ReceivedPidfdTransferPacket::NoRights(actual)) = packet else {
                anyhow::bail!("backup_courier_ready_profile");
            };
            ensure!(actual.bytes > 0 && actual.bytes <= wire.len(), "backup_courier_ready_bound");
            original.remaining().map(|_| ())
        }
    };
    matches!(actual.vis, syn::Visibility::Inherited)
        && root_tokens(actual.sig.to_token_stream()) == root_tokens(expected.sig.to_token_stream())
        && root_tokens(actual.block.to_token_stream())
            == root_tokens(expected.block.to_token_stream())
}

fn submit_preparation_contract(source: &str) -> bool {
    let Some(once) = method(source, "prepare_submit_once") else {
        return false;
    };
    let Some(outer) = method(source, "prepare_submit_data") else {
        return false;
    };
    let Some(posts) = method(source, "post_job_inputs") else {
        return false;
    };
    let signature: syn::ImplItemFn =
        syn::parse_quote! { fn prepare_submit_once(&mut self) -> Result<()> { Ok(()) } };
    if root_tokens(once.sig.to_token_stream()) != root_tokens(signature.sig.to_token_stream()) {
        return false;
    }
    let spent: syn::Stmt = syn::parse_quote! {
        ensure!(!std::mem::replace(&mut self.submit_attempted, true)
            && !self.submit_checked && self.submit_wire.is_none() && self.courier_intent.is_none(),
            "backup_client_submit_preparation_spent");
    };
    if once
        .block
        .stmts
        .first()
        .map(|s| root_tokens(s.to_token_stream()))
        != Some(root_tokens(spent.to_token_stream()))
    {
        return false;
    }
    let body = root_tokens(once.block.to_token_stream());
    let pieces = [
        "self.check_window()?;",
        "ensure!(self.progress==Progress::OfferReceived,\"backup_client_submit_before_offer\");",
        "self.check_offer_packet()?;",
        "self.check_connection_root()?;",
        "self.check_self_root()?;",
        "offer.verify_key_lineage_data(policy,self.requester_nonce.as_ref().context(\"backup_client_requester_nonce_missing\")?)?;",
        "self.capture_job_inputs()?;",
        "self.courier_intent=Some(requester::complete_offer_intent_data(selected,&policy.store,std::str::from_utf8(&self.job_input_bytes[0]).map_err(|_|anyhow::anyhow!(\"backup_job_input_encoding\"))?,std::str::from_utf8(&self.job_input_bytes[1]).map_err(|_|anyhow::anyhow!(\"backup_job_input_encoding\"))?,std::str::from_utf8(&self.job_input_bytes[2]).map_err(|_|anyhow::anyhow!(\"backup_job_input_encoding\"))?,&offer.data.offer,)?);",
        "self.submit_wire=Some(requester::encode_submit_data(self.courier_intent.as_ref().expect(\"same retained Intent\"))?);",
        "self.require_frozen_submit_data()",
    ];
    let mut tail = body.as_str();
    for piece in pieces {
        let piece = root_tokens(piece.parse().unwrap());
        let Some((_, rest)) = tail.split_once(&piece) else {
            return false;
        };
        tail = rest;
    }
    for (name, call) in [
        ("requested", "self.prepare_submit_once()"),
        ("socket", "self.check_socket()"),
        ("message", "self.check_offer_packet()"),
        ("connection", "self.check_connection_root()"),
        ("self_root", "self.check_self_root()"),
        ("inputs", "self.post_job_inputs()"),
        ("original", "self.original.remaining().map(|_|())"),
    ] {
        if caught_producer(&outer, name, call).is_none() {
            return false;
        }
    }
    let outer_body = root_tokens(outer.block.to_token_stream());
    let array = root_tokens(
        "let results=[requested,socket,message,connection,self_root,inputs,native_self,original];"
            .parse()
            .unwrap(),
    );
    let settle=root_tokens("crate::security_epoch::bootstrap::settle_scheduled_backup_posts(results).unwrap_or_else(|panic|std::panic::resume_unwind(panic))?;".parse().unwrap());
    let checked = root_tokens("self.submit_checked=true;".parse().unwrap());
    let Some(array_at) = outer_body.find(&array) else {
        return false;
    };
    let Some(settle_at) = outer_body.find(&settle) else {
        return false;
    };
    let Some(checked_at) = outer_body.find(&checked) else {
        return false;
    };
    if !(array_at < settle_at && settle_at < checked_at)
        || !outer_body.contains(&root_tokens(
            "let native_self=self.post_reviewed_self();"
                .parse()
                .unwrap(),
        ))
        || !outer_body.contains(&root_tokens("self.refuse();".parse().unwrap()))
    {
        return false;
    }
    for (name, call) in [
        ("name", "self.post_job_input(0)"),
        ("job", "self.post_job_input(1)"),
        ("pod", "self.post_job_input(2)"),
    ] {
        if caught_producer(&posts, name, call).is_none() {
            return false;
        }
    }
    root_tokens(posts.block.to_token_stream()).contains(&root_tokens(
        "crate::security_epoch::bootstrap::settle_scheduled_backup_posts([name,job,pod])"
            .parse()
            .unwrap(),
    ))
}

#[test]
fn actual_submit_freeze_spends_before_inputs_and_retains_exact_wire_until_all_posts() {
    assert!(submit_preparation_contract(SOURCE));
    for (method_name, from, to) in [
        ("prepare_submit_once", "self.capture_job_inputs()?;", ""),
        ("prepare_submit_once", "self.check_offer_packet()?;", ""),
        ("prepare_submit_once", "self.check_connection_root()?;", ""),
        ("prepare_submit_once", "self.check_self_root()?;", ""),
        ("prepare_submit_once", "&policy.store", "&foreign_store"),
        (
            "prepare_submit_once",
            "&self.job_input_bytes[0]",
            "&foreign_name",
        ),
        ("prepare_submit_once", "&offer.data.offer", "&foreign_offer"),
        (
            "prepare_submit_once",
            "requester::encode_submit_data",
            "unrelated_encoder",
        ),
        ("prepare_submit_data", "self.post_job_inputs()", "Ok(())"),
        ("prepare_submit_data", "self.check_offer_packet()", "Ok(())"),
        (
            "post_job_inputs",
            "self.post_job_input(1)",
            "self.post_job_input(0)",
        ),
    ] {
        let actual = method(SOURCE, method_name)
            .unwrap()
            .block
            .to_token_stream()
            .to_string();
        let from = mutation_fragment(from);
        let to = mutation_fragment(to);
        assert_eq!(actual.matches(&from).count(), 1, "{method_name}: {from}");
        assert!(
            !submit_preparation_contract(&replace_body(
                SOURCE,
                method_name,
                &actual.replacen(&from, &to, 1)
            )),
            "{method_name}: {from}"
        );
    }
    let mut once = method(SOURCE, "prepare_submit_once").unwrap();
    let spent = once.block.stmts.remove(0);
    // Keep valid Rust: place the late spend before the final expression,
    // rather than after an unterminated tail expression.
    once.block.stmts.insert(once.block.stmts.len() - 1, spent);
    assert!(!submit_preparation_contract(&replace_body(
        SOURCE,
        "prepare_submit_once",
        &once.block.to_token_stream().to_string()
    )));
    let mut outer = method(SOURCE, "prepare_submit_data").unwrap();
    let checked = outer.block.stmts.remove(outer.block.stmts.len() - 2);
    outer.block.stmts.insert(0, checked);
    assert!(!submit_preparation_contract(&replace_body(
        SOURCE,
        "prepare_submit_data",
        &outer.block.to_token_stream().to_string()
    )));
}

fn projected_input_contract(source: &str) -> bool {
    let Ok(file) = syn::parse_file(source) else {
        return false;
    };
    for (name, expected) in [
        (
            "JOB_INPUT_PATHS",
            syn::parse_quote!([
                "/etc/day2/backup-job/job-name",
                "/etc/day2/backup-job/job-uid",
                "/etc/day2/backup-job/pod-uid"
            ]),
        ),
        ("MAX_JOB_INPUT_BYTES", syn::parse_quote!(63)),
    ] {
        let actual = file
            .items
            .iter()
            .filter_map(|item| match item {
                syn::Item::Const(item) if item.ident == name => Some(item),
                _ => None,
            })
            .collect::<Vec<_>>();
        let [actual] = actual.as_slice() else {
            return false;
        };
        let expected: syn::Expr = expected;
        if root_tokens(actual.expr.to_token_stream()) != root_tokens(expected.to_token_stream()) {
            return false;
        }
    }
    let Some(capture) = method(source, "capture_job_inputs") else {
        return false;
    };
    let Some(stamp) = courier_free_function(source, "job_input_stamp_data") else {
        return false;
    };
    let capture_body = root_tokens(capture.block.to_token_stream());
    let pieces = [
        "ensure!(self.job_inputs.iter().all(Option::is_none)&&self.job_input_stamps.iter().all(Option::is_none)&&self.job_input_bytes.iter().all(Vec::is_empty),\"backup_job_input_occupied\");",
        "self.original.remaining()?;",
        "self.job_inputs[index]=Some(File::from(rustix::fs::openat2(rustix::fs::CWD,*path,OFlags::RDONLY|OFlags::NOFOLLOW|OFlags::CLOEXEC|OFlags::NONBLOCK,rustix::fs::Mode::empty(),rustix::fs::ResolveFlags::NO_SYMLINKS|rustix::fs::ResolveFlags::NO_MAGICLINKS,)?));",
        "let file=self.job_inputs[index].as_ref().expect(\"installed actual projected file\");",
        "self.job_input_stamps[index]=Some(job_input_stamp_data(file,&mut self.original)?);",
        "file.take(MAX_JOB_INPUT_BYTES+1).read_to_end(&mut self.job_input_bytes[index])?;",
        "ensure!(self.job_input_bytes[index].len() as u64==self.job_input_stamps[index].as_ref().expect(\"same stamp\").length,\"backup_job_input_length_changed\");",
        "self.post_job_input(index)?;",
    ];
    let mut tail = capture_body.as_str();
    for piece in pieces {
        let piece = root_tokens(piece.parse().unwrap());
        let Some((_, rest)) = tail.split_once(&piece) else {
            return false;
        };
        tail = rest;
    }
    let expected: syn::Block = syn::parse_quote!({
        original.remaining()?;
        let meta = file.metadata()?;
        ensure!(
            meta.is_file()
                && meta.uid() == 0
                && meta.gid() == 0
                && meta.mode() & 0o7777 == 0o444
                && meta.len() > 0
                && meta.len() <= MAX_JOB_INPUT_BYTES,
            "backup_job_input_profile"
        );
        ensure!(
            rustix::fs::fstatvfs(file)?
                .f_flag
                .contains(rustix::fs::StatVfsMountFlags::RDONLY),
            "backup_job_input_writable_mount"
        );
        let mounted = rustix::fs::statx(
            file,
            "",
            rustix::fs::AtFlags::EMPTY_PATH,
            rustix::fs::StatxFlags::INO | rustix::fs::StatxFlags::MNT_ID,
        )?;
        let mask = rustix::fs::StatxFlags::INO | rustix::fs::StatxFlags::MNT_ID;
        ensure!(
            mounted.stx_mask & mask.bits() == mask.bits()
                && mounted.stx_ino == meta.ino()
                && mounted.stx_ino != 0
                && mounted.stx_mnt_id != 0,
            "backup_job_input_mount"
        );
        original.remaining()?;
        Ok(JobInputStamp {
            device: meta.dev(),
            inode: meta.ino(),
            mount: mounted.stx_mnt_id,
            length: meta.len(),
            modified: (meta.mtime(), meta.mtime_nsec()),
            changed: (meta.ctime(), meta.ctime_nsec()),
        })
    });
    let Some(post) = method(source, "post_job_input") else {
        return false;
    };
    let expected_post: syn::Block = syn::parse_quote!({
        if let Some(file) = &self.job_inputs[index] {
            let actual = job_input_stamp_data(file, &mut self.original)?;
            ensure!(
                self.job_input_stamps[index].as_ref() == Some(&actual),
                "backup_job_input_changed"
            );
            let named = rustix::fs::statx(
                rustix::fs::CWD,
                JOB_INPUT_PATHS[index],
                rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
                rustix::fs::StatxFlags::INO | rustix::fs::StatxFlags::MNT_ID,
            )?;
            ensure!(
                named.stx_mask
                    & (rustix::fs::StatxFlags::INO | rustix::fs::StatxFlags::MNT_ID).bits()
                    == (rustix::fs::StatxFlags::INO | rustix::fs::StatxFlags::MNT_ID).bits()
                    && named.stx_ino == actual.inode
                    && named.stx_mnt_id == actual.mount,
                "backup_job_input_name_changed"
            );
        } else {
            ensure!(
                self.job_input_stamps[index].is_none() && self.job_input_bytes[index].is_empty(),
                "backup_job_input_missing"
            );
        }
        self.original.remaining().map(|_| ())
    });
    root_tokens(stamp.block.to_token_stream()) == root_tokens(expected.to_token_stream())
        && root_tokens(post.block.to_token_stream()) == root_tokens(expected_post.to_token_stream())
}

#[test]
fn actual_projected_inputs_are_fixed_readonly_bounded_and_owned_before_metadata_or_reads() {
    assert!(projected_input_contract(SOURCE));
    for (from, to) in [
        (
            "/etc/day2/backup-job/job-name",
            "/etc/day2/backup-job/other",
        ),
        (
            "const MAX_JOB_INPUT_BYTES: u64 = 63;",
            "const MAX_JOB_INPUT_BYTES: u64 = 64;",
        ),
    ] {
        assert_eq!(SOURCE.matches(from).count(), 1);
        assert!(
            !projected_input_contract(&SOURCE.replacen(from, to, 1)),
            "{from}"
        );
    }
    for (name, from, to) in [
        ("capture_job_inputs", "OFlags::RDONLY", "OFlags::RDWR"),
        (
            "capture_job_inputs",
            "rustix::fs::ResolveFlags::NO_SYMLINKS|rustix::fs::ResolveFlags::NO_MAGICLINKS",
            "rustix::fs::ResolveFlags::empty()",
        ),
        (
            "capture_job_inputs",
            "file.take(MAX_JOB_INPUT_BYTES+1)",
            "file.take(8192)",
        ),
        (
            "capture_job_inputs",
            "&mut self.job_input_bytes[index]",
            "&mut foreign_bytes",
        ),
        ("capture_job_inputs", "self.post_job_input(index)?;", ""),
        ("post_job_input", "&self.job_inputs[index]", "&foreign_file"),
        ("post_job_input", "JOB_INPUT_PATHS[index]", "foreign_path"),
        ("post_job_input", "Some(&actual)", "Some(&foreign_stamp)"),
    ] {
        let body = method(SOURCE, name)
            .unwrap()
            .block
            .to_token_stream()
            .to_string();
        let from = mutation_fragment(from);
        let to = mutation_fragment(to);
        assert_eq!(body.matches(&from).count(), 1, "{name}: {from}");
        assert!(
            !projected_input_contract(&replace_body(SOURCE, name, &body.replacen(&from, &to, 1))),
            "{name}: {from}"
        );
    }
    let actual = courier_free_function(SOURCE, "job_input_stamp_data").unwrap();
    for (from, to) in [
        ("meta.uid()==0", "true"),
        ("meta.gid()==0", "true"),
        ("meta.mode()&0o7777==0o444", "true"),
        ("meta.len()<=MAX_JOB_INPUT_BYTES", "true"),
        (
            "rustix::fs::StatVfsMountFlags::RDONLY",
            "rustix::fs::StatVfsMountFlags::empty()",
        ),
        ("mounted.stx_ino==meta.ino()", "true"),
        ("original.remaining()?;", ""),
    ] {
        let body = actual.block.to_token_stream().to_string();
        let from = mutation_fragment(from);
        let to = mutation_fragment(to);
        assert!(body.contains(&from), "{from}");
        let mut file = syn::parse_file(SOURCE).unwrap();
        for item in &mut file.items {
            if let syn::Item::Fn(item) = item
                && item.sig.ident == "job_input_stamp_data"
            {
                item.block = syn::parse_str(&body.replacen(&from, &to, 1)).unwrap();
            }
        }
        assert!(
            !projected_input_contract(&file.to_token_stream().to_string()),
            "{from}"
        );
    }
}

fn frozen_submit_contract(source: &str) -> bool {
    let Some(actual) = method(source, "require_frozen_submit_data") else {
        return false;
    };
    let expected: syn::Block = syn::parse_quote!({
        self.check_window()?;
        let intent = self
            .courier_intent
            .as_ref()
            .context("backup_client_submit_intent_missing")?;
        let wire = self
            .submit_wire
            .as_ref()
            .context("backup_client_submit_wire_missing")?;
        ensure!(
            requester::decode_submit_data(wire)? == *intent,
            "backup_client_frozen_submit_changed"
        );
        let policy = self
            .policy
            .as_ref()
            .context("backup_client_policy_missing")?;
        let offer = self.offer.as_ref().context("backup_client_offer_missing")?;
        offer.verify_key_lineage_data(
            policy,
            self.requester_nonce
                .as_ref()
                .context("backup_client_requester_nonce_missing")?,
        )?;
        requester::require_submit_offer_data(intent, &offer.data.offer)?;
        requester::require_issuer_cohort_data(intent, &offer.data.certificate.digest()?)
    });
    root_tokens(actual.block.to_token_stream()) == root_tokens(expected.to_token_stream())
}

#[test]
fn actual_frozen_submit_rechecks_entire_wire_intent_same_offer_nonce_and_cohort() {
    assert!(frozen_submit_contract(SOURCE));
    let body = method(SOURCE, "require_frozen_submit_data")
        .unwrap()
        .block
        .to_token_stream()
        .to_string();
    for (from, to) in [
        ("self.check_window()?;", ""),
        (
            "requester::decode_submit_data(wire)?",
            "requester::decode_submit_data(foreign_wire)?",
        ),
        (
            "requester::decode_submit_data(wire)?==*intent",
            "requester::decode_submit_data(wire)?==*foreign_intent",
        ),
        ("self.offer.as_ref()", "foreign_offer.as_ref()"),
        ("self.requester_nonce.as_ref()", "foreign_nonce.as_ref()"),
        (
            "requester::require_submit_offer_data(intent,&offer.data.offer)?;",
            "",
        ),
        (
            "requester::require_issuer_cohort_data(intent,&offer.data.certificate.digest()?)",
            "Ok(())",
        ),
    ] {
        let from = mutation_fragment(from);
        let to = mutation_fragment(to);
        assert_eq!(body.matches(&from).count(), 1, "{from}");
        assert!(
            !frozen_submit_contract(&replace_body(
                SOURCE,
                "require_frozen_submit_data",
                &body.replacen(&from, &to, 1)
            )),
            "{from}"
        );
    }
    // Select the actual complete statement, preserving its parsed argument
    // commas rather than depending on formatter layout in a text fragment.
    let mut actual = method(SOURCE, "require_frozen_submit_data").unwrap();
    let targets = actual
        .block
        .stmts
        .iter()
        .enumerate()
        .filter_map(|(index, statement)| {
            let syn::Stmt::Expr(syn::Expr::Try(tried), Some(_)) = statement else {
                return None;
            };
            let syn::Expr::MethodCall(call) = &*tried.expr else {
                return None;
            };
            (call.method == "verify_key_lineage_data").then_some(index)
        })
        .collect::<Vec<_>>();
    let [target] = targets.as_slice() else {
        panic!("one actual lineage verification statement");
    };
    actual.block.stmts.remove(*target);
    assert!(!frozen_submit_contract(&replace_body(
        SOURCE,
        "require_frozen_submit_data",
        &actual.block.to_token_stream().to_string()
    )));
}

#[test]
fn actual_mechanical_ready_receive_has_fixed_profile_bound_same_clock_and_whole_packet_custody() {
    assert!(courier_packet_receive_contract(SOURCE));
    let actual = courier_free_function(SOURCE, "receive_ready_packet_once_data").unwrap();
    let body = actual.block.to_token_stream().to_string();
    for (from, to) in [
        (
            "net::PidfdReceiveProfile::NoRights",
            "net::PidfdReceiveProfile::OneRight",
        ),
        (
            "*packet=receive.take_validated_data();",
            "let _packet=receive.take_validated_data();",
        ),
        (
            "wait(socket,PollFlags::IN,original)?;",
            "wait(socket,PollFlags::IN,&mut fresh)?;",
        ),
        ("actual.bytes>0&&actual.bytes<=wire.len()", "true"),
        ("original.remaining().map(|_|())", "Ok(())"),
    ] {
        let from = mutation_fragment(from);
        let to = mutation_fragment(to);
        assert_eq!(body.matches(&from).count(), 1);
        let mut file = syn::parse_file(SOURCE).unwrap();
        for item in &mut file.items {
            if let syn::Item::Fn(function) = item
                && function.sig.ident == "receive_ready_packet_once_data"
            {
                function.block = syn::parse_str(&body.replacen(&from, &to, 1)).unwrap();
            }
        }
        assert!(
            !courier_packet_receive_contract(&file.to_token_stream().to_string()),
            "{from}"
        );
    }
}

#[test]
fn actual_closed_courier_receiver_pins_all_missing_prerequisites_and_independent_posts() {
    assert!(closed_courier_receiver_contract(SOURCE));
    for (name, before, after) in [
        (
            "receive_courier_ready_once",
            "require_frozen_courier_submit_closed()?;",
            "Ok(())?;",
        ),
        (
            "narrow_ready_original",
            "require_courier_clock_qualification_closed()?;",
            "Ok(())?;",
        ),
        (
            "receive_courier_ready_once",
            "backup_handoff::decode_courier_ready_data",
            "unrelated_decoder",
        ),
        (
            "receive_courier_ready_once",
            "&mut self.courier_packet",
            "&mut other_packet",
        ),
        (
            "receive_courier_ready_once",
            "&mut self.courier_wire,&mut self.original",
            "&mut self.courier_wire,&mut fresh_original",
        ),
        (
            "receive_courier_ready_once",
            "self.post_courier_ready_job()?;",
            "",
        ),
        (
            "receive_courier_ready_once",
            "require_courier_clock_qualification_closed()?;",
            "",
        ),
        (
            "handoff_capture_closed",
            "anyhow::bail!(\"backup_courier_forwarding_unavailable\")",
            "Ok(())",
        ),
        (
            "receive_ready_and_handoff_closed",
            "self.post_courier_connector()",
            "Ok(())",
        ),
        (
            "receive_ready_and_handoff_closed",
            "self.post_courier_message()",
            "Ok(())",
        ),
        (
            "receive_ready_and_handoff_closed",
            "self.post_courier_originals()",
            "Ok(())",
        ),
    ] {
        let actual = method(SOURCE, name)
            .unwrap()
            .block
            .to_token_stream()
            .to_string();
        let before = mutation_fragment(before);
        let after = mutation_fragment(after);
        assert_eq!(actual.matches(&before).count(), 1, "{name}: {before}");
        assert!(
            !closed_courier_receiver_contract(&replace_body(
                SOURCE,
                name,
                &actual.replacen(&before, &after, 1)
            )),
            "{name}: {before}"
        );
    }
}

#[test]
fn actual_courier_socket_checks_live_in_held_branch_and_cannot_move_to_missing_branch() {
    assert!(courier_socket_post_contract(SOURCE));
    let actual = method(SOURCE, "post_courier_socket")
        .unwrap()
        .block
        .to_token_stream()
        .to_string();
    for (from, to) in [
        ("require_idle_socket_profile(socket)?;", ""),
        ("idle_open(socket)?;", ""),
        ("rustix::fs::fcntl_getfl(socket)?", "unrelated_flags()?"),
        ("&self.courier_socket", "&other_socket"),
    ] {
        let from = mutation_fragment(from);
        let to = mutation_fragment(to);
        assert_eq!(actual.matches(&from).count(), 1);
        assert!(!courier_socket_post_contract(&replace_body(
            SOURCE,
            "post_courier_socket",
            &actual.replacen(&from, &to, 1)
        )));
    }
    assert!(!courier_socket_post_contract(&replace_body(
        SOURCE,
        "post_courier_socket",
        "{if let Some(socket)=&self.courier_socket{self.original.remaining()?;}else{require_idle_socket_profile(socket)?;}Ok(())}"
    )));
}

fn shared_root_binding(source: &str) -> bool {
    let Ok(file) = syn::parse_file(source) else {
        return false;
    };
    fn collect(tree: &syn::UseTree, mut path: Vec<String>, roots: &mut Vec<Vec<String>>) {
        match tree {
            syn::UseTree::Path(item) => {
                path.push(item.ident.to_string());
                collect(&item.tree, path, roots);
            }
            syn::UseTree::Group(item) => {
                for child in &item.items {
                    collect(child, path.clone(), roots);
                }
            }
            syn::UseTree::Rename(item) if item.rename == "root_data" => {
                path.push(item.ident.to_string());
                roots.push(path);
            }
            syn::UseTree::Name(item) if item.ident == "root_data" => {
                path.push(item.ident.to_string());
                roots.push(path);
            }
            _ => {}
        }
    }
    let mut roots = Vec::new();
    for item in &file.items {
        if let syn::Item::Use(item) = item {
            collect(&item.tree, Vec::new(), &mut roots);
        }
    }
    roots
        == [vec![
            "crate",
            "security_epoch",
            "native_enrollment",
            "process",
            "pidfs_data",
        ]]
        && !file.items.iter().any(|item| {
            matches!(item, syn::Item::Fn(item)
            if item.sig.ident == "root_data" || item.sig.ident == "pidfs_data")
        })
}

#[test]
fn actual_client_reuses_the_single_shared_held_file_inspector_without_a_shadow() {
    assert!(shared_root_binding(SOURCE));
    let alias = "pidfs_data as root_data";
    assert_eq!(SOURCE.matches(alias).count(), 1);
    assert!(!shared_root_binding(&SOURCE.replacen(
        alias,
        "process::boot as root_data",
        1
    )));
    assert!(!shared_root_binding(&format!(
        "{SOURCE}\nfn root_data() {{}}"
    )));
}

fn method(source: &str, name: &str) -> Option<syn::ImplItemFn> {
    syn::parse_file(source)
        .ok()?
        .items
        .into_iter()
        .find_map(|item| {
            let syn::Item::Impl(item) = item else {
                return None;
            };
            if item.trait_.is_some()
                || item.self_ty.to_token_stream().to_string() != "UnadmittedScheduledBackupClient"
            {
                return None;
            }
            item.items.into_iter().find_map(|item| match item {
                syn::ImplItem::Fn(item) if item.sig.ident == name => Some(item),
                _ => None,
            })
        })
}

fn expr(source: &str) -> String {
    let expression = syn::parse_str::<syn::Expr>(source).unwrap();
    match expression {
        syn::Expr::Call(call) => call_text(&call),
        other => other.to_token_stream().to_string(),
    }
}

fn call_text(call: &syn::ExprCall) -> String {
    let mut call = call.clone();
    call.args.pop_punct();
    call.to_token_stream().to_string()
}

#[derive(Default)]
struct Events {
    ordered: Vec<String>,
    functions: Vec<String>,
    methods: Vec<String>,
    macros: Vec<String>,
    assignments: Vec<String>,
    tries: usize,
    returns: usize,
    byte_bindings: usize,
    bad_macro: bool,
}

impl<'ast> Visit<'ast> for Events {
    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        self.ordered.push(call_text(node));
        self.functions.push(node.func.to_token_stream().to_string());
        syn::visit::visit_expr_call(self, node);
    }
    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        self.ordered.push(node.to_token_stream().to_string());
        self.methods.push(node.method.to_string());
        syn::visit::visit_expr_method_call(self, node);
    }
    fn visit_expr_assign(&mut self, node: &'ast syn::ExprAssign) {
        self.ordered.push(node.to_token_stream().to_string());
        self.assignments.push(node.to_token_stream().to_string());
        syn::visit::visit_expr_assign(self, node);
    }
    fn visit_expr_try(&mut self, node: &'ast syn::ExprTry) {
        self.tries += 1;
        syn::visit::visit_expr_try(self, node);
    }
    fn visit_expr_return(&mut self, node: &'ast syn::ExprReturn) {
        self.returns += 1;
        syn::visit::visit_expr_return(self, node);
    }
    fn visit_local(&mut self, node: &'ast syn::Local) {
        if matches!(&node.pat, syn::Pat::Ident(pat) if pat.ident=="bytes") {
            self.byte_bindings += 1;
        }
        syn::visit::visit_local(self, node);
    }
    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        self.macros.push(node.path.to_token_stream().to_string());
        let parser = syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated;
        match parser.parse2(node.tokens.clone()) {
            Ok(args) => {
                for arg in args {
                    self.visit_expr(&arg);
                }
            }
            Err(_) => self.bad_macro = true,
        }
    }
}

fn events(function: &syn::ImplItemFn) -> Events {
    let mut events = Events::default();
    events.visit_block(&function.block);
    events
}

fn ordered(events: &[String], expected: &[&str]) -> bool {
    let mut previous = None;
    for expected in expected {
        let expected = expr(expected);
        let found = events
            .iter()
            .enumerate()
            .filter(|(_, e)| **e == expected)
            .map(|(i, _)| i)
            .collect::<Vec<_>>();
        let [at] = found.as_slice() else {
            return false;
        };
        if previous.is_some_and(|previous| previous >= *at) {
            return false;
        }
        previous = Some(*at);
    }
    true
}

fn fixed_hello(source: &str) -> bool {
    let Some(function) = method(source, "connect_and_send_hello") else {
        return false;
    };
    let e = events(&function);
    let allowed_functions = [
        "net :: socket_with",
        "Some",
        "File :: from",
        "configure",
        "require_idle_socket_profile",
        "net :: connect",
        "net :: SocketAddrUnix :: new",
        "protocol :: nonce",
        "requester :: encode_hello_data",
        "net :: send",
        "rustix :: process :: pidfd_open",
        "rustix :: process :: getpid",
        "rustix :: process :: PidfdFlags :: empty",
        "nix :: sys :: socket :: getsockopt",
        "root_data",
        "wait",
        "Err",
    ];
    let allowed_methods = [
        "check_window",
        "is_none",
        "as_ref",
        "as_fd",
        "ok_or_else",
        "check_socket",
        "check_self_root",
        "check_connection_root",
        "map",
        "expect",
        "clone",
        "len",
        "into",
    ];
    let assignments = [
        "self.socket=Some(File::from(socket))",
        "self.progress=Progress::SocketHeld",
        "self.progress=Progress::Connected",
        "self.connection_root=Some(File::from(nix::sys::socket::getsockopt(self.socket.as_ref().expect(\"installed actual socket\"),nix::sys::socket::sockopt::PeerPidfd,)?))",
        "self.connection_root_data=Some(root_data(self.connection_root.as_ref().expect(\"installed actual connection root\").as_fd(),&mut self.original,)?)",
        "self.progress=Progress::HelloAttempted",
        "self.requester_nonce=Some(protocol::nonce(\"scheduled-backup-client-hello\")?)",
        "self.progress=Progress::HelloSent",
    ]
    .map(expr);
    !e.bad_macro
        && e.byte_bindings == 1
        && e.assignments == assignments
        && e.functions.iter().filter(|f| *f == "net :: send").count() == 1
        && e.functions
            .iter()
            .filter(|f| *f == "net :: socket_with")
            .count()
            == 1
        && e.functions
            .iter()
            .filter(|f| *f == "protocol :: nonce")
            .count()
            == 1
        && e.functions
            .iter()
            .filter(|f| *f == "requester :: encode_hello_data")
            .count()
            == 1
        && e.functions
            .iter()
            .all(|f| allowed_functions.contains(&f.as_str()))
        && e.methods
            .iter()
            .all(|m| allowed_methods.contains(&m.as_str()))
        && e.macros
            .iter()
            .all(|m| ["ensure", "anyhow :: anyhow"].contains(&m.as_str()))
        && function.sig.inputs.len() == 1
        && closed_send_loop(&function)
        && ordered(
            &e.ordered,
            &[
                "net::socket_with(AddressFamily::UNIX,SocketType::SEQPACKET,SocketFlags::CLOEXEC|SocketFlags::NONBLOCK,None)",
                "self.socket = Some(File::from(socket))",
                "configure(socket)",
                "net::connect(socket, &net::SocketAddrUnix::new(PATH)?)",
                "self.progress = Progress::HelloAttempted",
                "protocol::nonce(\"scheduled-backup-client-hello\")",
                "requester::encode_hello_data(self.requester_nonce.as_ref().ok_or_else(|| anyhow::anyhow!(\"backup_client_nonce_missing\"))?.clone())",
                "net::send(socket, &bytes, SendFlags::DONTWAIT|SendFlags::NOSIGNAL)",
                "self.progress = Progress::HelloSent",
            ],
        )
        && function.block.to_token_stream().to_string().contains(
            &syn::parse_str::<syn::Stmt>(
                "ensure!(count == bytes.len(), \"backup_client_partial_hello\");",
            )
            .unwrap()
            .to_token_stream()
            .to_string(),
        )
        && e.ordered
            .iter()
            .filter(|s| **s == expr("wait(socket, PollFlags::OUT, &mut self.original)"))
            .count()
            == 1
}

fn closed_send_loop(function: &syn::ImplItemFn) -> bool {
    let loops = function
        .block
        .stmts
        .iter()
        .filter_map(|s| match s {
            syn::Stmt::Expr(syn::Expr::Loop(l), None) => Some(l),
            _ => None,
        })
        .collect::<Vec<_>>();
    let [loop_] = loops.as_slice() else {
        return false;
    };
    if !loop_.attrs.is_empty() || loop_.label.is_some() || loop_.body.stmts.len() != 3 {
        return false;
    }
    let first: syn::Stmt = syn::parse_quote!(self.check_window()?;);
    let socket: syn::Stmt = syn::parse_quote!(let socket=self.socket.as_ref().ok_or_else(||anyhow::anyhow!("backup_client_socket_missing"))?;);
    if loop_.body.stmts[0].to_token_stream().to_string() != first.to_token_stream().to_string()
        || loop_.body.stmts[1].to_token_stream().to_string() != socket.to_token_stream().to_string()
    {
        return false;
    }
    let syn::Stmt::Expr(syn::Expr::Match(m), None) = &loop_.body.stmts[2] else {
        return false;
    };
    let syn::Expr::Call(send) = &*m.expr else {
        return false;
    };
    if !m.attrs.is_empty()
        || m.arms.len() != 3
        || call_text(send)
            != expr("net::send(socket,&bytes,SendFlags::DONTWAIT|SendFlags::NOSIGNAL)")
    {
        return false;
    }
    let patterns = [
        "Ok(count)",
        "Err(rustix::io::Errno::AGAIN|rustix::io::Errno::INTR)",
        "Err(error)",
    ];
    for (arm, pattern) in m.arms.iter().zip(patterns) {
        if !arm.attrs.is_empty()
            || arm.guard.is_some()
            || arm.pat.to_token_stream().to_string()
                != syn::Pat::parse_single
                    .parse_str(pattern)
                    .unwrap()
                    .to_token_stream()
                    .to_string()
        {
            return false;
        }
    }
    let success: syn::Block = syn::parse_quote!({
        ensure!(count == bytes.len(), "backup_client_partial_hello");
        break;
    });
    if m.arms[0].body.to_token_stream().to_string() != success.to_token_stream().to_string() {
        return false;
    }
    let wait = match &*m.arms[1].body {
        syn::Expr::Block(b)
            if b.attrs.is_empty() && b.label.is_none() && b.block.stmts.len() == 1 =>
        {
            match &b.block.stmts[0] {
                syn::Stmt::Expr(e, _) => e,
                _ => return false,
            }
        }
        body => body,
    };
    wait.to_token_stream().to_string() == expr("wait(socket,PollFlags::OUT,&mut self.original)?")
        && m.arms[2].body.to_token_stream().to_string() == expr("return Err(error.into())")
}

fn change_send_arm(
    source: &str,
    index: usize,
    pattern: &str,
    body: &str,
    remove_terminal: bool,
) -> String {
    let mut file = syn::parse_file(source).unwrap();
    let mut changed = 0;
    for item in &mut file.items {
        let syn::Item::Impl(i) = item else {
            continue;
        };
        if i.trait_.is_some()
            || i.self_ty.to_token_stream().to_string() != "UnadmittedScheduledBackupClient"
        {
            continue;
        }
        for item in &mut i.items {
            let syn::ImplItem::Fn(f) = item else {
                continue;
            };
            if f.sig.ident != "connect_and_send_hello" {
                continue;
            }
            for statement in &mut f.block.stmts {
                let syn::Stmt::Expr(syn::Expr::Loop(l), None) = statement else {
                    continue;
                };
                let syn::Stmt::Expr(syn::Expr::Match(m), None) = &mut l.body.stmts[2] else {
                    panic!("actual send match missing");
                };
                m.arms[index].pat = syn::Pat::parse_single.parse_str(pattern).unwrap();
                *m.arms[index].body = syn::parse_str(body).unwrap();
                if remove_terminal {
                    assert_eq!(m.arms.len(), 3);
                    m.arms.pop();
                }
                changed += 1;
            }
        }
    }
    assert_eq!(changed, 1, "actual send arm target");
    file.to_token_stream().to_string()
}

fn retained_factory(source: &str) -> bool {
    let Some(function) = method(source, "connect_hello") else {
        return false;
    };
    let e = events(&function);
    let producers = [
        (
            "requested",
            "{client.capture_reviewed_self()?;client.connect_and_send_hello()}",
        ),
        ("socket_post", "client.check_socket()"),
        ("self_post", "client.check_self_root()"),
        ("connection_post", "client.check_connection_root()"),
        ("clock_post", "client.original.remaining().map(|_| ())"),
    ];
    let mut previous = None;
    for (name, expected) in producers {
        let Some(at) = caught_producer(&function, name, expected) else {
            return false;
        };
        if previous.is_some_and(|p| p >= at) {
            return false;
        }
        previous = Some(at);
    }
    function.sig.inputs.is_empty()
        && function.block.to_token_stream().to_string().contains(
            &syn::parse_str::<syn::Stmt>("let native_post=client.post_reviewed_self();")
                .unwrap()
                .to_token_stream()
                .to_string(),
        )
        && e.tries == 3
        && e.returns == 0
        && e.assignments.is_empty()
        && e.functions.iter().all(|f| {
            [
                "NativeAcquisition :: begin",
                "net :: PidfdReceiveAttempt :: new",
                "PendingNativeNarrow :: empty",
                "Vec :: new",
                "std :: process :: id",
                "std :: thread :: current",
                "std :: panic :: catch_unwind",
                "std :: panic :: AssertUnwindSafe",
                "settle",
                "Ok",
            ]
            .contains(&f.as_str())
        })
        && e.methods.iter().all(|m| {
            [
                "id",
                "capture_reviewed_self",
                "post_reviewed_self",
                "connect_and_send_hello",
                "check_socket",
                "check_self_root",
                "check_connection_root",
                "remaining",
                "map",
                "refuse",
            ]
            .contains(&m.as_str())
        })
        && e.macros.iter().all(|m| m == "matches")
        && !e
            .methods
            .iter()
            .any(|m| ["take", "replace", "clear"].contains(&m.as_str()))
        && e.functions.iter().filter(|f| *f == "Vec :: new").count() == 3
        && e.functions
            .iter()
            .filter(|f| *f == "NativeAcquisition :: begin")
            .count()
            == 1
        && e.functions
            .iter()
            .filter(|f| *f == "std :: panic :: catch_unwind")
            .count()
            == 5
        && ordered(
            &e.ordered,
            &[
                "NativeAcquisition::begin(5)",
                "client.capture_reviewed_self()",
                "client.connect_and_send_hello()",
                "client.check_socket()",
                "client.check_self_root()",
                "client.check_connection_root()",
                "client.post_reviewed_self()",
                "client.original.remaining()",
                "settle(requested, socket_post, self_post, connection_post, native_post, clock_post)",
                "Ok(client)",
            ],
        )
        && function
            .block
            .to_token_stream()
            .to_string()
            .contains("socket : None")
        && function
            .block
            .to_token_stream()
            .to_string()
            .contains("original ,")
}

fn caught_producer(function: &syn::ImplItemFn, name: &str, expected: &str) -> Option<usize> {
    let found = function
        .block
        .stmts
        .iter()
        .enumerate()
        .filter_map(|(at, statement)| {
            let syn::Stmt::Local(local) = statement else {
                return None;
            };
            if !matches!(&local.pat,syn::Pat::Ident(pat) if pat.ident==name) {
                return None;
            }
            let init = local.init.as_ref()?;
            if init.diverge.is_some() {
                return None;
            }
            let syn::Expr::Call(catch) = &*init.expr else {
                return None;
            };
            if catch.func.to_token_stream().to_string() != "std :: panic :: catch_unwind"
                || catch.args.len() != 1
            {
                return None;
            }
            let syn::Expr::Call(safe) = catch.args.first()? else {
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
            let body = match &*closure.body {
                syn::Expr::Block(block)
                    if block.attrs.is_empty()
                        && block.label.is_none()
                        && block.block.stmts.len() == 1 =>
                {
                    match &block.block.stmts[0] {
                        syn::Stmt::Expr(expr, None) => expr,
                        _ => return None,
                    }
                }
                body => body,
            };
            (body.to_token_stream().to_string() == expr(expected)).then_some(at)
        })
        .collect::<Vec<_>>();
    match found.as_slice() {
        [at] => Some(*at),
        _ => None,
    }
}

fn retained_offer_posts(source: &str) -> bool {
    let Some(function) = method(source, "receive_offer_data") else {
        return false;
    };
    let e = events(&function);
    let producers = [
        ("requested", "self.receive_offer_once()"),
        ("socket_post", "self.check_socket()"),
        ("packet_post", "self.check_offer_packet()"),
        ("self_post", "self.check_self_root()"),
        ("connection_post", "self.check_connection_root()"),
        ("clock_post", "self.original.remaining().map(|_| ())"),
    ];
    let mut prior = None;
    for (name, expected) in producers {
        let Some(at) = caught_producer(&function, name, expected) else {
            return false;
        };
        if prior.is_some_and(|p| p >= at) {
            return false;
        }
        prior = Some(at);
    }
    let refusal: syn::Expr = syn::parse_quote! {
        if !matches!(&requested, Ok(Ok(())))
            || !matches!(&socket_post, Ok(Ok(())))
            || !matches!(&packet_post, Ok(Ok(())))
            || !matches!(&self_post, Ok(Ok(())))
            || !matches!(&connection_post, Ok(Ok(())))
            || !matches!(&native_post, Ok(Ok(())))
            || !matches!(&clock_post, Ok(Ok(())))
        {
            self.refuse();
        }
    };
    let terminal: syn::Expr = syn::parse_quote!(settle_offer(
        requested,
        socket_post,
        packet_post,
        self_post,
        connection_post,
        native_post,
        clock_post
    ));
    function.sig.inputs.len() == 1
        && function.block.to_token_stream().to_string().contains(
            &syn::parse_str::<syn::Stmt>("let native_post=self.post_reviewed_self();")
                .unwrap()
                .to_token_stream()
                .to_string(),
        )
        && function.block.stmts.len() == 9
        && matches!(&function.block.stmts[7], syn::Stmt::Expr(actual, None) if actual.to_token_stream().to_string() == refusal.to_token_stream().to_string())
        && matches!((&function.block.stmts[8], &terminal),
            (syn::Stmt::Expr(syn::Expr::Call(actual), None), syn::Expr::Call(expected))
            if call_text(actual) == call_text(expected))
        && e.tries == 0
        && e.returns == 0
        && e.assignments.is_empty()
        && e.functions.iter().all(|name| {
            [
                "std :: panic :: catch_unwind",
                "std :: panic :: AssertUnwindSafe",
                "settle_offer",
                "Ok",
            ]
            .contains(&name.as_str())
        })
        && e.methods.iter().all(|name| {
            [
                "receive_offer_once",
                "post_reviewed_self",
                "check_socket",
                "check_offer_packet",
                "check_self_root",
                "check_connection_root",
                "remaining",
                "map",
                "refuse",
            ]
            .contains(&name.as_str())
        })
        && e.macros.iter().all(|name| name == "matches")
        && e.functions
            .iter()
            .filter(|name| *name == "std :: panic :: catch_unwind")
            .count()
            == 6
        && ordered(
            &e.ordered,
            &[
                "self.receive_offer_once()",
                "self.check_socket()",
                "self.check_offer_packet()",
                "self.check_self_root()",
                "self.check_connection_root()",
                "self.post_reviewed_self()",
                "self.original.remaining()",
                "settle_offer(requested,socket_post,packet_post,self_post,connection_post,native_post,clock_post)",
            ],
        )
}

fn bounded_offer_receive(source: &str) -> bool {
    let Some(function) = method(source, "receive_offer_once") else {
        return false;
    };
    let e = events(&function);
    let assignments = [
        "self.progress=Progress::OfferAttempted",
        "self.offer_packet=Some(packet)",
        "self.offer_root_data=Some(root_data(self.offer_packet.as_ref().expect(\"retained Offer packet\").process.as_fd(),&mut self.original,)?)",
        "self.offer=Some(backup_handoff::decode_controller_offer_data(&bytes[..count],)?)",
        "self.progress=Progress::OfferReceived",
    ]
    .map(expr);
    let bytes: syn::Stmt =
        syn::parse_quote!(let mut bytes = [0_u8; backup_handoff::MAX_CONTROLLER_OFFER_BYTES];);
    let bound: syn::Stmt = syn::parse_quote!(ensure!(self.progress == Progress::HelloSent && self.offer_packet.is_none() && self.offer_root_data.is_none() && self.offer.is_none(), "backup_client_offer_spent"););
    let nonce: syn::Stmt = syn::parse_quote!(ensure!(self.requester_nonce.as_ref() == Some(&offer.data.offer.requester_nonce), "backup_client_offer_nonce_changed"););
    let body = function.block.to_token_stream().to_string();
    let entry: syn::Stmt = syn::parse_quote!(self.check_window()?;);
    function.sig.inputs.len() == 1
        && e.assignments == assignments
        && e.byte_bindings == 1
        && e.functions.iter().all(|name| {
            [
                "net :: recv_pidfd_packet",
                "IoSliceMut :: new",
                "Some",
                "wait",
                "Err",
                "backup_handoff :: decode_controller_offer_data",
                "root_data",
                "Ok",
            ]
            .contains(&name.as_str())
        })
        && e.methods.iter().all(|name| {
            [
                "check_window",
                "check_self_root",
                "check_connection_root",
                "remaining",
                "is_none",
                "as_ref",
                "ok_or_else",
                "into",
                "check_offer_packet",
                "as_fd",
                "expect",
            ]
            .contains(&name.as_str())
        })
        && e.macros
            .iter()
            .all(|name| ["ensure", "anyhow :: anyhow"].contains(&name.as_str()))
        && e.functions
            .iter()
            .filter(|name| *name == "net :: recv_pidfd_packet")
            .count()
            == 1
        && e.functions
            .iter()
            .filter(|name| *name == "backup_handoff :: decode_controller_offer_data")
            .count()
            == 1
        && body.matches(&bytes.to_token_stream().to_string()).count() == 1
        && body.matches(&bound.to_token_stream().to_string()).count() == 1
        && body.matches(&nonce.to_token_stream().to_string()).count() == 1
        && function
            .block
            .stmts
            .first()
            .is_some_and(|s| s.to_token_stream().to_string() == entry.to_token_stream().to_string())
        && single_offer_receive(&function)
        && e.methods
            .iter()
            .filter(|name| *name == "check_offer_packet")
            .count()
            == 2
        && ordered(
            &e.ordered,
            &[
                "self.progress=Progress::OfferAttempted",
                "wait(socket, PollFlags::IN, &mut self.original)",
                "self.original.remaining()",
                "net::recv_pidfd_packet(socket,&mut [IoSliceMut::new(&mut bytes)])",
                "self.offer_packet=Some(packet)",
                "self.offer_root_data=Some(root_data(self.offer_packet.as_ref().expect(\"retained Offer packet\").process.as_fd(),&mut self.original,)?)",
                "self.offer=Some(backup_handoff::decode_controller_offer_data(&bytes[..count],)?)",
                "self.progress=Progress::OfferReceived",
            ],
        )
}

fn single_offer_receive(function: &syn::ImplItemFn) -> bool {
    let expected: syn::Block = syn::parse_quote!({
        self.check_window()?;
        self.check_self_root()?;
        self.check_connection_root()?;
        ensure!(
            self.progress == Progress::HelloSent
                && self.offer_packet.is_none()
                && self.offer_root_data.is_none()
                && self.offer.is_none(),
            "backup_client_offer_spent"
        );
        self.progress = Progress::OfferAttempted;
        let mut bytes = [0_u8; backup_handoff::MAX_CONTROLLER_OFFER_BYTES];
        let socket = self
            .socket
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("backup_client_socket_missing"))?;
        wait(socket, PollFlags::IN, &mut self.original)?;
        self.original.remaining()?;
        let packet = net::recv_pidfd_packet(socket, &mut [IoSliceMut::new(&mut bytes)])?;
        self.offer_packet = Some(packet);
        self.offer_root_data = Some(root_data(
            self.offer_packet
                .as_ref()
                .expect("retained Offer packet")
                .process
                .as_fd(),
            &mut self.original,
        )?);
        self.check_offer_packet()?;
        let count = self
            .offer_packet
            .as_ref()
            .expect("retained Offer packet")
            .bytes;
        self.offer = Some(backup_handoff::decode_controller_offer_data(
            &bytes[..count],
        )?);
        let offer = self.offer.as_ref().expect("retained whole offer proof");
        ensure!(
            self.requester_nonce.as_ref() == Some(&offer.data.offer.requester_nonce),
            "backup_client_offer_nonce_changed"
        );
        self.check_offer_packet()?;
        self.progress = Progress::OfferReceived;
        Ok(())
    });
    root_tokens(function.block.to_token_stream()) == root_tokens(expected.to_token_stream())
}

fn packet_resource_only(source: &str) -> bool {
    let Some(function) = method(source, "check_offer_packet") else {
        return false;
    };
    let expected = syn::parse_str::<syn::Block>(r#"{
        ensure!(
            self.process == std::process::id() && self.thread == std::thread::current().id(),
            "backup_client_packet_owner_changed"
        );
        let packet = self.offer_packet.as_ref().ok_or_else(|| anyhow::anyhow!("backup_client_offer_packet_missing"))?;
        ensure!(packet.bytes > 0 && packet.bytes <= backup_handoff::MAX_CONTROLLER_OFFER_BYTES, "backup_client_offer_packet_bound");
        let actual = root_data(packet.process.as_fd(), &mut self.original)?;
        ensure!(self.offer_root_data.as_ref() == Some(&actual), "backup_client_offer_root_changed");
        if let Some(offer) = &self.offer {
            offer.data.roots.validate_data()?;
            ensure!(offer.data.roots.controller_self == actual
                && self.connection_root_data.as_ref() == Some(&offer.data.roots.controller_self)
                && self.self_root_data.as_ref() == Some(&offer.data.roots.hello_message)
                && self.self_root_data.as_ref() == Some(&offer.data.roots.hello_connection),
                "backup_client_offer_roots_changed");
        }
        Ok(())
    }"#).unwrap();
    let actual = root_tokens(function.block.to_token_stream());
    let expected = root_tokens(expected.to_token_stream());
    let signature: syn::ImplItemFn = syn::parse_quote!(
        fn check_offer_packet(&mut self) -> Result<()> {
            unreachable!()
        }
    );
    root_tokens(function.sig.to_token_stream()) == root_tokens(signature.sig.to_token_stream())
        && actual == expected
}

#[test]
fn actual_received_packet_check_is_zero_time_resource_observation_never_creator_authentication() {
    assert!(packet_resource_only(SOURCE));
    let actual = method(SOURCE, "check_offer_packet")
        .unwrap()
        .block
        .to_token_stream()
        .to_string();
    for (old, new) in [
        // Zero-time/CLOEXEC/empty-event mutations remain in the shared actual
        // inspector controls below; this caller must borrow THIS packet root.
        ("packet . process", "foreign_packet . process"),
        (
            "self . offer_root_data . as_ref () == Some (& actual)",
            "true",
        ),
        ("offer . data . roots . controller_self == actual", "true"),
        (
            "self . connection_root_data . as_ref () == Some (& offer . data . roots . controller_self)",
            "true",
        ),
        (
            "self . self_root_data . as_ref () == Some (& offer . data . roots . hello_message)",
            "true",
        ),
        (
            "self . self_root_data . as_ref () == Some (& offer . data . roots . hello_connection)",
            "true",
        ),
        (
            "packet . bytes <= backup_handoff :: MAX_CONTROLLER_OFFER_BYTES",
            "true",
        ),
        (
            "Ok (())",
            "ensure!(packet.credentials.user==0,\"not_authentication\"); Ok(())",
        ),
    ] {
        assert!(actual.contains(old));
        let changed = actual.replace(old, new);
        assert!(!packet_resource_only(&replace_body(
            SOURCE,
            "check_offer_packet",
            &changed
        )));
    }
    assert!(!packet_resource_only(&replace_body(
        SOURCE,
        "check_offer_packet",
        "{Ok(())}"
    )));
}

#[test]
fn actual_public_offer_keeps_packet_and_socket_through_every_error_or_unwind_post() {
    assert!(retained_offer_posts(SOURCE));
    let actual = method(SOURCE, "receive_offer_data")
        .unwrap()
        .block
        .to_token_stream()
        .to_string();
    for (old, new) in [
        ("self . check_socket ()", "unrelated ()"),
        ("self . check_offer_packet ()", "unrelated ()"),
        ("self . check_self_root ()", "unrelated ()"),
        ("self . check_connection_root ()", "unrelated ()"),
        ("self . original . remaining ()", "unrelated ()"),
        ("let socket_post =", "requested?; let socket_post ="),
        (
            "let packet_post =",
            "drop(self.offer_packet.take()); let packet_post =",
        ),
    ] {
        assert_eq!(actual.matches(old).count(), 1);
        assert!(!retained_offer_posts(&replace_body(
            SOURCE,
            "receive_offer_data",
            &actual.replacen(old, new, 1)
        )));
    }
    assert!(!retained_offer_posts(&reorder_actual_call(
        SOURCE,
        "receive_offer_data",
        "settle_offer",
        0,
        2
    )));
    for name in [
        "requested",
        "socket_post",
        "packet_post",
        "self_post",
        "connection_post",
        "native_post",
        "clock_post",
    ] {
        let old = expr(&format!("!matches!(&{name}, Ok(Ok(())))"));
        assert_eq!(actual.matches(&old).count(), 1);
        assert!(!retained_offer_posts(&replace_body(
            SOURCE,
            "receive_offer_data",
            &actual.replacen(&old, "false", 1)
        )));
    }
    let old = "self . refuse () ;";
    assert_eq!(actual.matches(old).count(), 1);
    assert!(!retained_offer_posts(&replace_body(
        SOURCE,
        "receive_offer_data",
        &actual.replacen(old, "", 1)
    )));
    let mut removed = method(SOURCE, "receive_offer_data").unwrap();
    let refusals = removed
        .block
        .stmts
        .iter()
        .enumerate()
        .filter_map(|(at, stmt)| {
            matches!(stmt, syn::Stmt::Expr(syn::Expr::If(_), None)).then_some(at)
        })
        .collect::<Vec<_>>();
    assert_eq!(refusals.len(), 1, "actual unique refusal statement");
    removed.block.stmts.remove(refusals[0]);
    assert!(!retained_offer_posts(&replace_body(
        SOURCE,
        "receive_offer_data",
        &removed.block.to_token_stream().to_string()
    )));
}

#[test]
fn actual_offer_receive_is_one_bounded_spent_attempt_not_authority_or_an_owner_getter() {
    assert!(bounded_offer_receive(SOURCE));
    let actual = method(SOURCE, "receive_offer_once")
        .unwrap()
        .block
        .to_token_stream()
        .to_string();
    for (old, new) in [
        (
            "wait (socket , PollFlags :: IN , & mut self . original)",
            "Ok::<(), anyhow::Error>(())",
        ),
        ("self . original . remaining ()", "replacement.remaining()"),
        (
            "let packet = net :: recv_pidfd_packet",
            "let packet = retry_receive",
        ),
        ("Progress :: HelloSent", "Progress :: OfferReceived"),
        ("Progress :: OfferAttempted", "Progress :: HelloSent"),
        ("backup_handoff :: MAX_CONTROLLER_OFFER_BYTES", "65536"),
        ("self . offer_packet = Some (packet)", "drop(packet)"),
        (
            "backup_handoff :: decode_controller_offer_data",
            "unrelated",
        ),
        (
            "Some (& offer . data . offer . requester_nonce)",
            "Some (& offer . data . offer . controller_nonce)",
        ),
    ] {
        assert_eq!(actual.matches(old).count(), 1);
        assert!(!bounded_offer_receive(&replace_body(
            SOURCE,
            "receive_offer_once",
            &actual.replacen(old, new, 1)
        )));
    }
}

fn same_local_original(source: &str) -> bool {
    let Some(window) = method(source, "check_window") else {
        return false;
    };
    let expected: syn::Block = syn::parse_quote!({
        ensure!(
            self.progress != Progress::Refused
                && self.process == std::process::id()
                && self.thread == std::thread::current().id(),
            "backup_client_owner_changed_or_refused"
        );
        ensure!(
            self.self_attempted && self.policy.is_some(),
            "backup_client_self_unentered"
        );
        self.policy_file
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("backup_client_policy_owner_missing"))?
            .check(&mut self.original)?;
        self.self_current
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("backup_client_snapshot_missing"))?
            .check(&mut self.original)?;
        self.original.remaining().map(|_| ())
    });
    let Some(refuse) = method(source, "refuse") else {
        return false;
    };
    let negative: syn::Block = syn::parse_quote!({
        self.progress = Progress::Refused;
        self.courier_receive.refuse();
        self.courier_narrow.refuse();
        if let Some(child) = &mut self.courier_child {
            child.refuse();
        }
        self.original.refuse();
    });
    let mut all = Events::default();
    for item in &syn::parse_file(source).unwrap().items {
        // Real mechanical tests create their own actual bounded clocks. No
        // production item or client method may create a second original.
        if matches!(item, syn::Item::Mod(module) if module.attrs.iter().any(|a|
            a.meta.to_token_stream().to_string() == "cfg (test)"))
        {
            continue;
        }
        all.visit_item(item);
    }
    window.block.to_token_stream().to_string() == expected.to_token_stream().to_string()
        && refuse.block.to_token_stream().to_string() == negative.to_token_stream().to_string()
        && all
            .functions
            .iter()
            .filter(|f| *f == "NativeAcquisition :: begin")
            .count()
            == 1
        && all
            .ordered
            .iter()
            .filter(|e| e.starts_with("self . socket ="))
            .count()
            == 1
}

fn replace_body(source: &str, name: &str, body: &str) -> String {
    let mut file = syn::parse_file(source).unwrap();
    let mut count = 0;
    for item in &mut file.items {
        let syn::Item::Impl(item) = item else {
            continue;
        };
        if item.trait_.is_some()
            || item.self_ty.to_token_stream().to_string() != "UnadmittedScheduledBackupClient"
        {
            continue;
        }
        for item in &mut item.items {
            if let syn::ImplItem::Fn(function) = item
                && function.sig.ident == name
            {
                function.block = syn::parse_str(body).unwrap();
                count += 1;
            }
        }
    }
    assert_eq!(count, 1, "actual method mutation target {name}");
    file.to_token_stream().to_string()
}

#[test]
fn actual_unadmitted_client_installs_one_fixed_socket_and_spends_hello_before_sending() {
    assert!(fixed_hello(SOURCE));
    let hello = method(SOURCE, "connect_and_send_hello")
        .unwrap()
        .block
        .to_token_stream()
        .to_string();
    for (old, new) in [
        ("self.socket = Some(File::from(socket));", "drop(socket);"),
        (
            "SocketAddrUnix::new(PATH)",
            "SocketAddrUnix::new(other_path)",
        ),
        (
            "self.progress = Progress::HelloAttempted;",
            "self.progress = Progress::Connected;",
        ),
        ("requester::encode_hello_data", "other_encoder"),
        (
            "SendFlags::DONTWAIT | SendFlags::NOSIGNAL",
            "SendFlags::DONTWAIT",
        ),
        ("count == bytes.len()", "true"),
        (
            "wait(socket, PollFlags::OUT, &mut self.original)",
            "wait(socket, PollFlags::OUT, &mut replacement)",
        ),
    ] {
        let old = mutation_fragment(old);
        let new = mutation_fragment(new);
        assert_eq!(hello.matches(&old).count(), 1, "mutation target {old}");
        assert!(
            !fixed_hello(&replace_body(
                SOURCE,
                "connect_and_send_hello",
                &hello.replacen(&old, &new, 1)
            )),
            "mutation {old}"
        );
    }
    let moved = hello
        .replacen(
            &mutation_fragment("self.socket = Some(File::from(socket));"),
            "",
            1,
        )
        .replacen(
            &mutation_fragment("configure(socket)?;"),
            &mutation_fragment("configure(socket)?; self.socket = Some(File::from(socket));"),
            1,
        );
    assert!(!fixed_hello(&replace_body(
        SOURCE,
        "connect_and_send_hello",
        &moved
    )));
    // Mutate the real Hello body,
    // rather than relying on the first loop/break anywhere in the source file.
    assert_eq!(hello.matches("loop {").count(), 1);
    let reset_body = hello.replacen(
        "loop {",
        "loop { let bytes = vec![0]; self.original = NativeAcquisition::begin(5)?;",
        1,
    );
    let reset = replace_body(SOURCE, "connect_and_send_hello", &reset_body);
    assert!(!fixed_hello(&reset));
    // A differently flagged duplicate must not hide behind the original exact
    // send. Bind the count of ALL real net::send calls, not just one spelling.
    assert_eq!(hello.matches("break ;").count(), 1);
    let duplicate_body = hello.replacen(
        "break ;",
        "net::send(socket, &bytes, SendFlags::DONTWAIT)?; break;",
        1,
    );
    let duplicate = replace_body(SOURCE, "connect_and_send_hello", &duplicate_body);
    assert!(!fixed_hello(&duplicate));
    let changed = replace_body(
        SOURCE,
        "connect_and_send_hello",
        &hello.replacen("loop {", "bytes[0]=0; loop {", 1),
    );
    assert!(!fixed_hello(&changed));
    assert!(!fixed_hello(&change_send_arm(
        SOURCE,
        1,
        "Err(_)",
        "{wait(socket,PollFlags::OUT,&mut self.original)?;}",
        true
    )));
    assert!(!fixed_hello(&change_send_arm(
        SOURCE, 2, "Err(_)", "continue", false
    )));
    assert!(!fixed_hello(&change_send_arm(
        SOURCE,
        0,
        "Ok(count)",
        "{if count!=bytes.len(){continue;}ensure!(count==bytes.len(),\"backup_client_partial_hello\");break;}",
        false
    )));
}

#[test]
fn actual_unadmitted_factory_runs_both_retained_posts_before_primary_settlement() {
    assert!(retained_factory(SOURCE));
    let actual = method(SOURCE, "connect_hello")
        .unwrap()
        .block
        .to_token_stream()
        .to_string();
    for (old, new) in [
        (
            "NativeAcquisition::begin(5)",
            "NativeAcquisition::begin(60)",
        ),
        (
            "client.connect_and_send_hello()",
            "client.connect_and_send_hello()?; Ok(())",
        ),
        ("client.check_socket()", "Ok(())"),
        ("client.check_self_root()", "Ok(())"),
        ("client.check_connection_root()", "Ok(())"),
        ("client.original.remaining().map(|_| ())", "Ok(())"),
    ] {
        let old = old.parse::<proc_macro2::TokenStream>().unwrap().to_string();
        let new = new.parse::<proc_macro2::TokenStream>().unwrap().to_string();
        assert_eq!(actual.matches(&old).count(), 1, "mutation target {old}");
        assert!(
            !retained_factory(&replace_body(
                SOURCE,
                "connect_hello",
                &actual.replacen(&old, &new, 1)
            )),
            "mutation {old}"
        );
    }
    assert!(!retained_factory(&reorder_actual_call(
        SOURCE,
        "connect_hello",
        "settle",
        1,
        4
    )));
    let early = SOURCE.replacen("let socket_post =", "requested?; let socket_post =", 1);
    assert!(!retained_factory(&early));
    let dropped = SOURCE.replacen(
        "let socket_post =",
        "drop(client.socket.take()); let socket_post =",
        1,
    );
    assert!(!retained_factory(&dropped));
    for replacement in [
        "client.socket=None; let socket_post =",
        "let alias=&mut client; alias.socket=None; let socket_post =",
        "std::mem::replace(&mut client.socket,None); let socket_post =",
    ] {
        assert!(!retained_factory(&SOURCE.replacen(
            "let socket_post =",
            replacement,
            1
        )));
    }
}

#[test]
fn actual_unadmitted_window_keeps_its_same_original_and_refusal_never_clears_the_socket() {
    assert!(same_local_original(SOURCE));
    for body in [
        "{ Ok(()) }",
        "{ self.original = NativeAcquisition::begin(5)?; self.original.remaining().map(|_| ()) }",
        "{ self.original.remaining().map(|_| ()) }",
    ] {
        assert!(!same_local_original(&replace_body(
            SOURCE,
            "check_window",
            body
        )));
    }
    assert!(!same_local_original(&replace_body(
        SOURCE,
        "refuse",
        "{self.progress=Progress::Refused;self.original.refuse();self.socket=None;}"
    )));
    assert!(!same_local_original(&replace_body(
        SOURCE,
        "refuse",
        "{self.progress=Progress::Captured;self.original.refuse();}"
    )));
}

#[test]
fn actual_unadmitted_resource_exposes_no_owner_fd_clock_or_positive_disposition() {
    let source = syn::parse_file(SOURCE).unwrap();
    let owner = source
        .items
        .iter()
        .find_map(|i| match i {
            syn::Item::Struct(s) if s.ident == "UnadmittedScheduledBackupClient" => Some(s),
            _ => None,
        })
        .unwrap();
    let expected: syn::ItemStruct = syn::parse_quote! {
        struct Expected {
            socket: Option<File>,
            original: NativeAcquisition,
            self_attempted: bool,
            policy: Option<EnrollmentPolicy>,
            policy_file: Option<PolicyFileOwner>,
            self_process: Option<crate::security_epoch::NativeProcessObservation>,
            self_namespace: Option<crate::security_epoch::NativeNamespaceObservation>,
            self_current: Option<SelfSnapshot>,
            self_root: Option<File>,
            self_root_data: Option<PidfsComparisonData>,
            connection_root: Option<File>,
            connection_root_data: Option<PidfsComparisonData>,
            requester_nonce: Option<Digest>,
            offer_packet: Option<net::ReceivedPidfdPacket>,
            offer_root_data: Option<PidfsComparisonData>,
            offer: Option<backup_handoff::SignedControllerOfferData>,
            submit_attempted: bool,
            submit_checked: bool,
            submit_wire: Option<Vec<u8>>,
            job_inputs: [Option<File>; 3],
            job_input_stamps: [Option<JobInputStamp>; 3],
            job_input_bytes: [Vec<u8>; 3],
            courier_intent: Option<Vec<u8>>,
            courier_request_wire: Option<Vec<u8>>,
            courier_socket: Option<File>,
            courier_connector: Option<File>,
            courier_receive_attempted: bool,
            courier_receive: net::PidfdReceiveAttempt,
            courier_packet: Option<net::ReceivedPidfdTransferPacket>,
            courier_wire: [u8; backup_handoff::MAX_COURIER_READY_BYTES],
            courier_ready: Option<backup_handoff::SignedCourierReadyData>,
            courier_parent: Option<BackupSubmitOriginal>,
            courier_narrow: PendingNativeNarrow,
            courier_narrow_attempted: bool,
            courier_child: Option<NativeAcquisition>,
            courier_child_guard: Option<BackupSubmitOriginal>,
            courier_capture: Option<net::ReceivedPidfdTransferPacket>,
            courier_source_page: Option<net::ReceivedPidfdTransferPacket>,
            progress: Progress,
            process: u32,
            thread: ThreadId,
            local: PhantomData<Rc<()>>,
        }
    };
    assert_eq!(
        owner.fields.to_token_stream().to_string(),
        expected.fields.to_token_stream().to_string()
    );
    assert!(
        owner
            .fields
            .iter()
            .all(|f| matches!(f.vis, syn::Visibility::Inherited))
    );
    let methods = source
        .items
        .iter()
        .filter_map(|i| match i {
            syn::Item::Impl(i) if i.trait_.is_none() => Some(i),
            _ => None,
        })
        .flat_map(|i| i.items.iter())
        .filter_map(|i| match i {
            syn::ImplItem::Fn(f) => Some(f.sig.ident.to_string()),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        methods,
        [
            "connect_hello",
            "receive_offer_data",
            "receive_ready_and_handoff_closed",
            "prepare_submit_data",
            "prepare_submit_once",
            "require_frozen_submit_data",
            "capture_job_inputs",
            "post_job_input",
            "post_job_inputs",
            "require_courier_context",
            "receive_courier_ready_once",
            "narrow_ready_original",
            "post_courier_originals",
            "post_courier_socket",
            "post_courier_message",
            "post_courier_connector",
            "post_courier_ready_job",
            "post_courier_capture_packets",
            "handoff_capture_closed",
            "receive_offer_once",
            "check_offer_packet",
            "capture_reviewed_self",
            "post_reviewed_self",
            "connect_and_send_hello",
            "check_self_root",
            "check_connection_root",
            "check_window",
            "check_socket",
            "refuse"
        ]
    );
    let drop = source
        .items
        .iter()
        .find_map(|i| match i {
            syn::Item::Impl(i)
                if i.trait_
                    .as_ref()
                    .is_some_and(|(_, p, _)| p.is_ident("Drop")) =>
            {
                i.items.iter().find_map(|f| match f {
                    syn::ImplItem::Fn(f) => Some(f),
                    _ => None,
                })
            }
            _ => None,
        })
        .unwrap();
    assert_eq!(
        drop.block.to_token_stream().to_string(),
        syn::parse_str::<syn::Block>("{ self.refuse(); }")
            .unwrap()
            .to_token_stream()
            .to_string()
    );
    let parent = syn::parse_file(include_str!("../scheduled_backup.rs")).unwrap();
    assert_eq!(parent.items.iter().filter(|i|matches!(i,syn::Item::Mod(m) if m.ident=="client" && m.content.is_none() && m.attrs.is_empty() && matches!(m.vis,syn::Visibility::Inherited))).count(),1);
    let root = syn::parse_file(include_str!("../../../native_enrollment.rs")).unwrap();
    for (name, path) in [
        (
            "scheduled_backup_client_result",
            "native_enrollment/channel/scheduled_backup/client_result.rs",
        ),
        (
            "scheduled_backup_client_source_tests",
            "native_enrollment/channel/scheduled_backup/client_source_tests.rs",
        ),
    ] {
        let modules = root
            .items
            .iter()
            .filter_map(|i| match i {
                syn::Item::Mod(m) if m.ident == name => Some(m),
                _ => None,
            })
            .collect::<Vec<_>>();
        let [module] = modules.as_slice() else {
            panic!("actual compiled client module missing or duplicated");
        };
        assert!(module.content.is_none() && matches!(module.vis, syn::Visibility::Inherited));
        assert_eq!(module.attrs.iter().filter(|a|matches!(&a.meta,syn::Meta::NameValue(meta) if meta.path.is_ident("path") && matches!(&meta.value,syn::Expr::Lit(lit) if matches!(&lit.lit,syn::Lit::Str(value) if value.value()==path)))).count(),1);
    }
}

// These are actual source/mutation controls, not a kernel or Job fixture.
fn root_tokens(stream: proc_macro2::TokenStream) -> String {
    fn normalize(stream: proc_macro2::TokenStream) -> proc_macro2::TokenStream {
        stream
            .into_iter()
            .filter_map(|token| match token {
                proc_macro2::TokenTree::Punct(p) if p.as_char() == ',' => None,
                proc_macro2::TokenTree::Group(group) => Some(proc_macro2::TokenTree::Group(
                    proc_macro2::Group::new(group.delimiter(), normalize(group.stream())),
                )),
                proc_macro2::TokenTree::Punct(p) => Some(proc_macro2::TokenTree::Punct(
                    proc_macro2::Punct::new(p.as_char(), proc_macro2::Spacing::Alone),
                )),
                other => Some(other),
            })
            .collect()
    }
    normalize(stream).to_string()
}

fn root_function(source: &str) -> Option<syn::ItemFn> {
    let file = syn::parse_file(source).ok()?;
    let mut found = file.items.into_iter().filter_map(|item| match item {
        syn::Item::Fn(item) if item.sig.ident == "pidfs_data" => Some(item),
        _ => None,
    });
    let actual = found.next()?;
    if found.next().is_some() {
        return None;
    }
    Some(actual)
}

fn same_root_inspection(source: &str) -> bool {
    let Some(actual) = root_function(source) else {
        return false;
    };
    let expected: syn::ItemFn = syn::parse_quote! {
        pub(super) fn pidfs_data(file: BorrowedFd<'_>, original: &mut NativeAcquisition) -> Result<super::protocol::PidfsComparisonData> {
            original.remaining()?;
            ensure!(usize::BITS == 64, "backup_client_root_width_unsupported");
            ensure!(rustix::fs::fstatfs(file)?.f_type == 0x50494446, "backup_client_root_filesystem");
            ensure!(rustix::io::fcntl_getfd(file)?.contains(rustix::io::FdFlags::CLOEXEC),
                "backup_client_root_cloexec");
            let metadata = rustix::fs::fstat(file)?;
            ensure!(metadata.st_ino != 0, "backup_client_root_inode");
            let mut polls = [rustix::event::PollFd::new(&file, PollFlags::IN)];
            ensure!(rustix::event::poll(&mut polls, Some(&rustix::event::Timespec { tv_sec: 0, tv_nsec: 0 }))? == 0
                && polls[0].revents().is_empty(), "backup_client_root_signalled");
            let boot = crate::security_epoch::native_enrollment::process::boot(original)?;
            let data = super::protocol::PidfsComparisonData { device: metadata.st_dev, inode: metadata.st_ino, boot };
            data.validate_data()?;
            original.remaining()?;
            Ok(data)
        }
    };
    actual.attrs.is_empty()
        && root_tokens(actual.vis.to_token_stream()) == root_tokens(expected.vis.to_token_stream())
        && root_tokens(actual.sig.to_token_stream()) == root_tokens(expected.sig.to_token_stream())
        && root_tokens(actual.block.to_token_stream())
            == root_tokens(expected.block.to_token_stream())
}

fn independent_root_post(source: &str, selected: &str) -> bool {
    let Some(actual) = method(source, &format!("check_{selected}_root")) else {
        return false;
    };
    let entry = if selected == "self" {
        "!self.self_attempted &&"
    } else {
        ""
    };
    let body = format!(
        r#"{{
        if let Some(root) = &self.{selected}_root {{
            let actual = root_data(root.as_fd(), &mut self.original)?;
            ensure!(self.{selected}_root_data.as_ref() == Some(&actual), "backup_client_{selected}_root_changed");
        }} else {{
            ensure!({entry} self.{selected}_root_data.is_none()
                && matches!(self.progress, Progress::Captured | Progress::SocketHeld | Progress::Connected | Progress::Refused),
                "backup_client_{selected}_root_missing");
        }}
        Ok(())
    }}"#
    );
    let expected: syn::Block = syn::parse_str(&body).unwrap();
    actual.sig.inputs.len() == 1
        && actual.attrs.is_empty()
        && matches!(actual.vis, syn::Visibility::Inherited)
        && root_tokens(actual.block.to_token_stream()) == root_tokens(expected.to_token_stream())
}

#[test]
fn actual_pidfs_inspection_is_full_width_fresh_zero_time_and_bound_to_the_held_file() {
    assert!(same_root_inspection(ROOT_SOURCE));
    let actual = root_function(ROOT_SOURCE).unwrap();
    let body = actual.block.to_token_stream().to_string();
    let whole = syn::parse_file(ROOT_SOURCE)
        .unwrap()
        .to_token_stream()
        .to_string();
    assert_eq!(whole.matches(&body).count(), 1);
    for (from, to) in [
        ("usize::BITS == 64", "usize::BITS == 32"),
        ("rustix::fs::fstatfs(file)?.f_type == 0x50494446", "true"),
        (
            "rustix::io::fcntl_getfd(file)?.contains(rustix::io::FdFlags::CLOEXEC)",
            "true",
        ),
        (
            "rustix::fs::fstat(file)?",
            "std::fs::metadata(\"/proc/self\")?",
        ),
        ("metadata.st_ino != 0", "true"),
        ("tv_sec: 0", "tv_sec: 1"),
        ("tv_nsec: 0", "tv_nsec: 1"),
        ("polls[0].revents().is_empty()", "true"),
        (
            "crate::security_epoch::native_enrollment::process::boot(original)?",
            "String::from(\"cached\")",
        ),
        ("metadata.st_dev", "0_u64"),
        ("metadata.st_ino", "0_u64"),
    ] {
        let from = from
            .parse::<proc_macro2::TokenStream>()
            .unwrap()
            .to_string();
        let to = to.parse::<proc_macro2::TokenStream>().unwrap().to_string();
        let count = body.matches(&from).count();
        assert!(count > 0);
        assert!(!same_root_inspection(&whole.replacen(
            &body,
            &body.replacen(&from, &to, 1),
            1
        )));
    }
    let from = "original . remaining () ? ;";
    assert_eq!(body.matches(from).count(), 2);
    for cut in 0..2 {
        let at = body.match_indices(from).nth(cut).unwrap().0;
        let mut changed = body.clone();
        changed.replace_range(at..at + from.len(), "");
        assert!(!same_root_inspection(&whole.replacen(&body, &changed, 1)));
    }
}

#[test]
fn actual_each_partial_root_is_observed_before_its_saved_data_and_posts_independently() {
    for selected in ["self", "connection"] {
        assert!(independent_root_post(SOURCE, selected));
        let name = format!("check_{selected}_root");
        for wrong in [
            "{ Ok(()) }",
            "{ self.check_socket() }",
            "{ self.check_window() }",
        ] {
            assert!(!independent_root_post(
                &replace_body(SOURCE, &name, wrong),
                selected
            ));
        }
        let actual = method(SOURCE, &name)
            .unwrap()
            .block
            .to_token_stream()
            .to_string();
        let call = expr("root_data(root.as_fd(), &mut self.original)");
        assert_eq!(actual.matches(&call).count(), 1);
        let changed = actual.replacen(&call, "Ok((0_u64, 0_u64, String::new()))", 1);
        assert!(!independent_root_post(
            &replace_body(SOURCE, &name, &changed),
            selected
        ));
    }
    // The real call-site collectors require separate catch closures before
    // settlement; neither a missing root nor its error can skip the other.
    assert!(retained_factory(SOURCE));
    assert!(retained_offer_posts(SOURCE));
    for phase in ["connect_hello", "receive_offer_data"] {
        let actual = method(SOURCE, phase)
            .unwrap()
            .block
            .to_token_stream()
            .to_string();
        let owner = if phase == "connect_hello" {
            "client"
        } else {
            "self"
        };
        let from = expr(&format!("{owner}.check_connection_root()"));
        let changed = actual.replacen(&from, "Ok(())", 1);
        assert_ne!(changed, actual);
        let changed = replace_body(SOURCE, phase, &changed);
        assert!(!if phase == "connect_hello" {
            retained_factory(&changed)
        } else {
            retained_offer_posts(&changed)
        });
    }
}

#[test]
fn actual_new_roots_come_only_from_current_process_and_actual_connected_socket() {
    assert!(fixed_hello(SOURCE));
    assert!(reviewed_self_capture(SOURCE));
    for (name, from, to) in [
        (
            "capture_reviewed_self",
            "rustix::process::getpid()",
            "rustix::process::getppid()",
        ),
        (
            "connect_and_send_hello",
            "nix::sys::socket::getsockopt(self.socket.as_ref().expect(\"installed actual socket\"),nix::sys::socket::sockopt::PeerPidfd,)?",
            "rustix::process::pidfd_open(rustix::process::getpid(),rustix::process::PidfdFlags::empty())?",
        ),
    ] {
        let actual = method(SOURCE, name)
            .unwrap()
            .block
            .to_token_stream()
            .to_string();
        let from: syn::Expr = syn::parse_str(from).unwrap();
        let to: syn::Expr = syn::parse_str(to).unwrap();
        let from = from.to_token_stream().to_string();
        assert_eq!(actual.matches(&from).count(), 1);
        let changed = replace_body(
            SOURCE,
            name,
            &actual.replacen(&from, &to.to_token_stream().to_string(), 1),
        );
        assert!(!(fixed_hello(&changed) && reviewed_self_capture(&changed)));
    }
}

fn reorder_actual_call(
    source: &str,
    selected: &str,
    name: &str,
    first: usize,
    second: usize,
) -> String {
    struct Calls<'a> {
        name: &'a str,
        found: Vec<syn::ExprCall>,
    }
    impl<'ast> Visit<'ast> for Calls<'_> {
        fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
            if matches!(&*call.func, syn::Expr::Path(path) if path.path.is_ident(self.name)) {
                self.found.push(call.clone());
            }
            syn::visit::visit_expr_call(self, call);
        }
    }
    let function = method(source, selected).unwrap();
    let mut calls = Calls {
        name,
        found: Vec::new(),
    };
    calls.visit_block(&function.block);
    let [call] = calls.found.as_slice() else {
        panic!("unique actual settlement call");
    };
    let mut changed = call.clone();
    let mut args = changed.args.iter().cloned().collect::<Vec<_>>();
    args.swap(first, second);
    changed.args = args.into_iter().collect();
    let body = function.block.to_token_stream().to_string();
    let from = call.to_token_stream().to_string();
    assert_eq!(body.matches(&from).count(), 1);
    replace_body(
        source,
        selected,
        &body.replacen(&from, &changed.to_token_stream().to_string(), 1),
    )
}

fn reviewed_self_capture(source: &str) -> bool {
    let Some(actual) = method(source, "capture_reviewed_self") else {
        return false;
    };
    let e = events(&actual);
    let assignments=[
        "self.policy_file=Some(file)","self.policy=Some(policy)",
        "self.self_root=Some(File::from(rustix::process::pidfd_open(rustix::process::getpid(),rustix::process::PidfdFlags::empty(),)?))",
        "self.self_root_data=Some(root_data(self.self_root.as_ref().expect(\"installed actual self root\").as_fd(),&mut self.original,)?)",
    ].map(expr);
    actual.sig.inputs.len()==1 && actual.attrs.iter().all(|a|a.path().is_ident("doc")) && matches!(actual.vis,syn::Visibility::Inherited)
        && e.assignments==assignments && e.returns==0 && !e.bad_macro
        && e.functions.iter().all(|f|["std :: mem :: replace","birth :: admit_policy","Some","SelfSnapshot :: acquire_into","HashCosts :: disabled","File :: from","rustix :: process :: pidfd_open","rustix :: process :: getpid","rustix :: process :: PidfdFlags :: empty","root_data"].contains(&f.as_str()))
        && e.methods.iter().all(|m|["is_none","as_ref","expect","ok_or_else","clone","as_fd","check_window","check_self_root"].contains(&m.as_str()))
        && e.macros.iter().all(|m|["ensure","anyhow :: anyhow"].contains(&m.as_str()))
        && ordered(&e.ordered,&[
            "std::mem::replace(&mut self.self_attempted,true)",
            "birth::admit_policy(&mut self.original)",
            "self.policy_file=Some(file)","self.policy=Some(policy)",
            "SelfSnapshot::acquire_into(&code,&mut self.original,&HashCosts::disabled(),&mut self.self_process,&mut self.self_namespace,&mut self.self_current)",
            "self.self_root=Some(File::from(rustix::process::pidfd_open(rustix::process::getpid(),rustix::process::PidfdFlags::empty(),)?))",
            "self.self_root_data=Some(root_data(self.self_root.as_ref().expect(\"installed actual self root\").as_fd(),&mut self.original,)?)",
            "self.check_window()","self.check_self_root()",
        ])
        && actual.block.to_token_stream().to_string().contains(&expr("self.policy.as_ref().expect(\"installed actual policy\").scheduled_backup.as_ref().ok_or_else(||anyhow::anyhow!(\"backup_client_policy_disabled\"))?.executable.clone()"))
}

fn reviewed_self_posts(source: &str) -> bool {
    let Some(actual) = method(source, "post_reviewed_self") else {
        return false;
    };
    let bodies = [
        (
            "policy",
            "match &mut self.policy_file {Some(file)=>file.check(&mut self.original),None=>Ok(()),}",
        ),
        (
            "process",
            "if let Some(snapshot)=&mut self.self_current {snapshot.process.check(&mut self.original)}else if let Some(process)=&mut self.self_process {process.check(&mut self.original)}else {Ok(())}",
        ),
        (
            "namespace",
            "if let Some(snapshot)=&mut self.self_current {snapshot.namespace.check(&mut self.original)}else if let Some(namespace)=&mut self.self_namespace {namespace.check(&mut self.original)}else {Ok(())}",
        ),
        ("original", "self.original.remaining().map(|_|())"),
    ];
    let e = events(&actual);
    let mut previous = None;
    for (name, body) in bodies {
        let Some(at) = caught_producer(&actual, name, body) else {
            return false;
        };
        if previous.is_some_and(|p| p >= at) {
            return false;
        }
        previous = Some(at);
    }
    let expected: syn::Block = syn::parse_quote!({
        let policy = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            match &mut self.policy_file {
                Some(file) => file.check(&mut self.original),
                None => Ok(()),
            }
        }));
        let process = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if let Some(snapshot) = &mut self.self_current {
                snapshot.process.check(&mut self.original)
            } else if let Some(process) = &mut self.self_process {
                process.check(&mut self.original)
            } else {
                Ok(())
            }
        }));
        let namespace = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if let Some(snapshot) = &mut self.self_current {
                snapshot.namespace.check(&mut self.original)
            } else if let Some(namespace) = &mut self.self_namespace {
                namespace.check(&mut self.original)
            } else {
                Ok(())
            }
        }));
        let original = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.original.remaining().map(|_| ())
        }));
        if [&policy, &process, &namespace, &original]
            .iter()
            .any(|r| !matches!(r, Ok(Ok(()))))
        {
            self.refuse();
        }
        crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
            policy, process, namespace, original,
        ])
    });
    actual.sig.inputs.len() == 1
        && actual.attrs.is_empty()
        && matches!(actual.vis, syn::Visibility::Inherited)
        && e.assignments.is_empty()
        && e.returns == 0
        && !e.bad_macro
        && actual.block.to_token_stream().to_string() == expected.to_token_stream().to_string()
}

#[test]
fn actual_job_self_uses_only_its_retained_reviewed_policy_before_socket_and_entropy() {
    assert!(reviewed_self_capture(SOURCE));
    assert!(retained_factory(SOURCE));
    assert!(same_local_original(SOURCE));
    let actual = method(SOURCE, "capture_reviewed_self")
        .unwrap()
        .block
        .to_token_stream()
        .to_string();
    for (from, to) in [
        (
            "birth::admit_policy(&mut self.original)",
            "birth::load_policy(&mut self.original)",
        ),
        ("self.policy_file=Some(file)", "let file=Some(file)"),
        ("SelfSnapshot::acquire_into", "unrelated"),
        ("&code", "&foreign_code"),
        ("&mut self.self_process", "&mut foreign"),
        ("rustix::process::getpid()", "rustix::process::getppid()"),
        ("self.check_window()", "Ok(())"),
    ] {
        let from: proc_macro2::TokenStream = from.parse().unwrap();
        let to: proc_macro2::TokenStream = to.parse().unwrap();
        let from = from.to_string();
        assert_eq!(actual.matches(&from).count(), 1, "{from}");
        let changed = replace_body(
            SOURCE,
            "capture_reviewed_self",
            &actual.replacen(&from, &to.to_string(), 1),
        );
        assert!(!reviewed_self_capture(&changed), "{from}");
    }
    let capture = SOURCE.replacen("client.capture_reviewed_self()?;", "", 1);
    assert_ne!(capture, SOURCE);
    assert!(!retained_factory(&capture));
}

#[test]
fn actual_job_self_posts_partial_native_owners_independently_and_keeps_first_primary() {
    assert!(reviewed_self_posts(SOURCE));
    let actual = method(SOURCE, "post_reviewed_self")
        .unwrap()
        .block
        .to_token_stream()
        .to_string();
    for from in [
        "file.check(&mut self.original)",
        "snapshot.process.check(&mut self.original)",
        "snapshot.namespace.check(&mut self.original)",
        "self.original.remaining().map(|_|())",
    ] {
        let from: syn::Expr = syn::parse_str(from).unwrap();
        let from = from.to_token_stream().to_string();
        assert_eq!(actual.matches(&from).count(), 1, "{from}");
        assert!(!reviewed_self_posts(&replace_body(
            SOURCE,
            "post_reviewed_self",
            &actual.replacen(&from, "Ok(())", 1)
        )));
    }
    for kind in ["process", "namespace"] {
        let from = expr(&format!(
            "if let Some({kind})=&mut self.self_{kind} {{{kind}.check(&mut self.original)}} else {{Ok(())}}"
        ));
        let to = expr(&format!(
            "if let Some({kind})=&mut self.self_{kind} {{Ok(())}} else {{Ok(())}}"
        ));
        assert_eq!(
            actual.matches(&from).count(),
            1,
            "actual partial {kind} branch"
        );
        assert!(!reviewed_self_posts(&replace_body(
            SOURCE,
            "post_reviewed_self",
            &actual.replacen(&from, &to, 1)
        )));
    }
    for (name, owner) in [("connect_hello", "client"), ("receive_offer_data", "self")] {
        let actual = method(SOURCE, name)
            .unwrap()
            .block
            .to_token_stream()
            .to_string();
        let from = expr(&format!("{owner}.post_reviewed_self()"));
        assert_eq!(actual.matches(&from).count(), 1);
        let changed = replace_body(SOURCE, name, &actual.replacen(&from, "Ok(Ok(()))", 1));
        assert!(!if name == "connect_hello" {
            retained_factory(&changed)
        } else {
            retained_offer_posts(&changed)
        });
    }
}
