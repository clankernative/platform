//! Synthetic signed DATA only. No native owner, process, page, source, clock,
//! protected Job, receiving context or positive upload factory is constructed.
use super::*;
use crate::security_epoch::native_enrollment::protocol::{IssuerData, KeyOwner, ProcessData};
use serde_json::{Value, json};

#[test]
fn fixed_copy_signing_checks_bound_shapes_without_completing_unsigned_records() -> Result<()> {
    let f = fixture()?;
    let (_, mut introduction) = issuer_challenge(&f)?;
    introduction.validate_signing_data()?;
    introduction.data.comparison.validate_signing_data()?;
    introduction.signature.clear();
    introduction.validate_signing_data()?;
    assert!(introduction.encode_data().is_err());
    assert!(
        verify(
            &f.issuer.public(),
            ISSUER_CONTROLLER_CHALLENGE_PURPOSE,
            &introduction.data,
            &introduction.signature
        )
        .is_err()
    );
    introduction.data.comparison.signature.clear();
    introduction.data.comparison.validate_signing_data()?;
    assert!(introduction.validate_signing_data().is_err());
    for changed in 0..4 {
        let (_, mut bad) = issuer_challenge(&f)?;
        match changed {
            0 => bad.data.issuer = Digest::new(b"foreign issuer"),
            1 => bad.data.issuer_challenge = bad.data.receiver_challenge.clone(),
            2 => bad.data.comparison.data.issuer_page = Digest::new(b"foreign page"),
            3 => bad.data.comparison.signature = "x".repeat(86),
            _ => unreachable!(),
        }
        assert!(bad.validate_signing_data().is_err());
    }
    let (_, good) = issuer_challenge(&f)?;
    let mut malformed = serde_json::to_value(&good)?;
    malformed["data"]["intent"] = json!("sha256:invalid");
    assert!(serde_json::from_value::<SignedIssuerControllerChallengeData>(malformed).is_err());
    Ok(())
}

#[test]
fn existing_capture_maximum_owns_1140_bytes_and_refuses_extra_or_clipped_payloads() -> Result<()> {
    let f = fixture()?;
    let mut pending = f.pending;
    let old = serde_json::to_vec(&pending)?.len();
    assert!(old < MAX_DATA_BYTES);
    pending
        .data
        .controller_key
        .push_str(&"x".repeat(MAX_DATA_BYTES - old));
    assert_eq!(serde_json::to_vec(&pending)?.len(), MAX_DATA_BYTES);
    // Framing-only fixture: the enlarged key is deliberately not a genuine
    // authenticated creator. Its verifier remains a separate obligation.
    let mut image = [0; 96];
    image[..16].copy_from_slice(b"DAY2BACKUPIMAGE\0");
    image[16..18].copy_from_slice(&[1, 1]);
    image[64..72].copy_from_slice(&1_u64.to_le_bytes());
    let packet = encode_capture_data(&pending, &image)?;
    assert_eq!(MAX_CAPTURE_BYTES, 16 + 96 + 4 + MAX_DATA_BYTES);
    assert_eq!(packet.len(), MAX_CAPTURE_BYTES);
    assert!(decode_capture_data(&packet)?.pending == pending);
    let mut extra = packet.clone();
    extra.push(0);
    assert!(decode_capture_data(&extra).is_err());
    for length in 0..packet.len() {
        assert!(decode_capture_data(&packet[..length]).is_err());
    }
    pending.data.controller_key.push('x');
    assert!(encode_capture_data(&pending, &image).is_err());
    Ok(())
}

#[test]
fn controller_roots_are_validated_full_width_maps_without_owner_construction() -> Result<()> {
    let root = super::super::PidfsComparisonData {
        device: u64::MAX,
        inode: u64::MAX,
        boot: "01234567-89ab-cdef-0123-456789abcdef".into(),
    };
    let roots = ControllerRootData {
        controller_self: root.clone(),
        hello_message: root.clone(),
        hello_connection: root,
    };
    let wire = serde_json::to_vec(&roots)?;
    assert!(crate::json::decode::<ControllerRootData>(&wire)? == roots);
    assert!(serde_json::from_slice::<ControllerRootData>(&wire)? == roots);
    let value = serde_json::to_value(&roots)?;
    let mut unknown = value.clone();
    unknown
        .as_object_mut()
        .unwrap()
        .insert("authority".into(), Value::Bool(true));
    assert!(serde_json::from_value::<ControllerRootData>(unknown).is_err());
    let duplicate = String::from_utf8(wire.clone())?.replacen(
        '{',
        &format!(
            "{{\"controller_self\":{},",
            serde_json::to_string(&roots.controller_self)?
        ),
        1,
    );
    assert!(crate::json::decode::<ControllerRootData>(duplicate.as_bytes()).is_err());
    assert!(serde_json::from_str::<ControllerRootData>(&duplicate).is_err());
    for name in ["controller_self", "hello_message", "hello_connection"] {
        for field in ["device", "inode", "boot"] {
            let mut changed = value.clone();
            changed[name].as_object_mut().unwrap().remove(field);
            assert!(
                crate::json::decode::<ControllerRootData>(&serde_json::to_vec(&changed)?).is_err()
            );
        }
        for bad in [
            Value::Null,
            json!([]),
            json!({"device":1,"inode":0,"boot":"01234567-89ab-cdef-0123-456789abcdef"}),
        ] {
            let mut changed = value.clone();
            changed[name] = bad;
            let bytes = serde_json::to_vec(&changed)?;
            assert!(crate::json::decode::<ControllerRootData>(&bytes).is_err());
            assert!(serde_json::from_slice::<ControllerRootData>(&bytes).is_err());
        }
    }
    let mut different = roots.clone();
    different.hello_connection.inode = 1;
    assert!(different.validate_data().is_err());
    let mut different = roots.clone();
    different.controller_self.boot = "11234567-89ab-cdef-0123-456789abcdef".into();
    assert!(different.validate_data().is_err());
    let array = serde_json::to_vec(&[
        &roots.controller_self,
        &roots.hello_message,
        &roots.hello_connection,
    ])?;
    assert!(crate::json::decode::<ControllerRootData>(&array).is_err());
    assert!(serde_json::from_slice::<ControllerRootData>(&array).is_err());
    Ok(())
}

fn controller_offer(f: &Fixture) -> Result<SignedControllerOfferData> {
    use crate::security_epoch::native_enrollment::{
        NativeRole,
        protocol::{RuntimeBinding, SignedStage, StageData, StagePurpose},
    };
    let mut process = f.certificate.data.process.clone();
    process.process = 93;
    process.start_ticks = 771;
    process.code = f.policy.code(NativeRole::EpochController).clone();
    let workload = f.policy.workload(NativeRole::EpochController);
    let stage = StageData {
        issuer: f.certificate.digest()?,
        policy: f.policy.digest()?,
        role: NativeRole::EpochController,
        purpose: StagePurpose::CurrentRole,
        public_key: f.controller.public(),
        challenge: Digest::new(b"synthetic role admission challenge"),
        request: Digest::new(b"synthetic role admission request"),
        process,
        runtime: RuntimeBinding {
            container: crate::security_epoch::runtime_profile::ContainerFacts {
                pod_name: workload.workload.name.clone(),
                pod_uid: "synthetic-controller-pod".into(),
                node_name: f.policy.runtime.node_name.clone(),
                container_name: workload.container.name.clone(),
                container_id: "a".repeat(64),
                image: workload.container.image.clone(),
                restart_count: 0,
            },
            node_uid: "synthetic-node".into(),
            boot: "01234567-89ab-cdef-0123-456789abcdef".into(),
        },
        // Historical key attribution, deliberately not a current clock grant.
        origin_ns: 100,
        deadline_ns: 200,
    };
    let controller = Digest::of(&(
        "day2-scheduled-backup-controller-v1",
        &stage.public_key,
        &stage.process,
    ))?;
    let admission = SignedStage {
        signature: f.issuer.sign("role-stage", &stage)?,
        data: stage,
    };
    let offer = crate::security_epoch::scheduled_backup::requester::SubmitOfferData::new_data(
        controller,
        f.certificate.digest()?,
        Digest::new(b"synthetic real Job comparison"),
        7,
        (
            Digest::new(b"synthetic Job request nonce"),
            Digest::new(b"synthetic Controller nonce"),
        ),
        Digest::new(b"synthetic retained Controller original"),
    )?;
    let data = ControllerOfferData {
        offer,
        roots: ControllerRootData {
            controller_self: super::super::PidfsComparisonData {
                device: 19,
                inode: 21,
                boot: "01234567-89ab-cdef-0123-456789abcdef".into(),
            },
            hello_message: super::super::PidfsComparisonData {
                device: 19,
                inode: 22,
                boot: "01234567-89ab-cdef-0123-456789abcdef".into(),
            },
            hello_connection: super::super::PidfsComparisonData {
                device: 19,
                inode: 22,
                boot: "01234567-89ab-cdef-0123-456789abcdef".into(),
            },
        },
        certificate: f.certificate.clone(),
        controller_admission: admission,
    };
    Ok(SignedControllerOfferData {
        signature: f.controller.sign(CONTROLLER_OFFER_PURPOSE, &data)?,
        data,
    })
}

#[test]
fn controller_offer_lineage_is_bounded_signed_data_and_never_a_current_or_recipient() -> Result<()>
{
    let f = fixture()?;
    let signed = controller_offer(&f)?;
    let expected = signed.data.offer.requester_nonce.clone();
    signed.verify_key_lineage_data(&f.policy, &expected)?;
    let wire = signed.encode_data()?;
    assert!(wire.len() <= MAX_CONTROLLER_OFFER_BYTES);
    assert!(decode_controller_offer_data(&wire)? == signed);
    // The old admission's tiny historical interval is neither renewed nor
    // checked as an actual Current by this pure key-lineage comparison.
    assert_eq!(signed.data.controller_admission.data.deadline_ns, 200);
    assert!(
        signed
            .verify_key_lineage_data(&f.policy, &Digest::new(b"another request"))
            .is_err()
    );
    for purpose in [PENDING_PURPOSE, CONTROLLER_RESPONSE_PURPOSE, "role-stage"] {
        let mut changed = signed.clone();
        changed.signature = f.controller.sign(purpose, &changed.data)?;
        assert!(
            changed
                .verify_key_lineage_data(&f.policy, &expected)
                .is_err()
        );
    }
    let mut wrong_signer = signed.clone();
    wrong_signer.signature = f
        .issuer
        .sign(CONTROLLER_OFFER_PURPOSE, &wrong_signer.data)?;
    assert!(
        wrong_signer
            .verify_key_lineage_data(&f.policy, &expected)
            .is_err()
    );
    for role in [
        super::super::NativeRole::AppHost,
        super::super::NativeRole::SecurityShell,
    ] {
        let mut changed = signed.clone();
        changed.data.controller_admission.data.role = role;
        changed.data.controller_admission.signature = f
            .issuer
            .sign("role-stage", &changed.data.controller_admission.data)?;
        changed.signature = f.controller.sign(CONTROLLER_OFFER_PURPOSE, &changed.data)?;
        assert!(
            changed
                .verify_key_lineage_data(&f.policy, &expected)
                .is_err()
        );
    }
    for cut in 0..7 {
        let mut changed = signed.clone();
        match cut {
            0 => changed.data.offer.requester_nonce = Digest::new(b"other Job nonce"),
            1 => changed.data.offer.controller_nonce = changed.data.offer.requester_nonce.clone(),
            2 => changed.data.offer.issuer = Digest::new(b"another issuer"),
            3 => changed.data.offer.controller = Digest::new(b"another Controller"),
            4 => changed.data.controller_admission.data.policy = Digest::new(b"another policy"),
            5 => {
                changed.data.controller_admission.data.process.code =
                    f.policy.code(super::super::NativeRole::AppHost).clone()
            }
            _ => {
                changed.data.controller_admission.data.deadline_ns =
                    changed.data.controller_admission.data.origin_ns
            }
        }
        changed.data.controller_admission.signature = f
            .issuer
            .sign("role-stage", &changed.data.controller_admission.data)?;
        changed.signature = f.controller.sign(CONTROLLER_OFFER_PURPOSE, &changed.data)?;
        assert!(
            changed
                .verify_key_lineage_data(&f.policy, &expected)
                .is_err(),
            "cut {cut}"
        );
    }
    // A reply cannot replace independently selected root policy, even when it
    // carries a self-consistent different certificate and both signatures.
    let other = fixture()?;
    assert!(
        signed
            .verify_key_lineage_data(&other.policy, &expected)
            .is_err()
    );
    for purpose in [
        super::super::StagePurpose::CurrentRole,
        super::super::StagePurpose::InitialFirstHolder,
        super::super::StagePurpose::StorageBootstrap,
        super::super::StagePurpose::StorageMetadataObservation,
    ] {
        let mut historical = signed.clone();
        historical.data.controller_admission.data.purpose = purpose;
        historical.data.controller_admission.signature = f
            .issuer
            .sign("role-stage", &historical.data.controller_admission.data)?;
        historical.signature = f
            .controller
            .sign(CONTROLLER_OFFER_PURPOSE, &historical.data)?;
        historical.verify_key_lineage_data(&f.policy, &expected)?;
    }
    Ok(())
}

#[test]
fn controller_offer_signs_all_root_comparisons_and_refuses_incomplete_or_aliased_maps() -> Result<()>
{
    let f = fixture()?;
    let signed = controller_offer(&f)?;
    let expected_nonce = signed.data.offer.requester_nonce.clone();
    let value = serde_json::to_value(&signed)?;
    let roots = value["data"]["roots"].as_object().unwrap();
    assert_eq!(
        roots
            .keys()
            .map(String::as_str)
            .collect::<std::collections::BTreeSet<_>>(),
        ["controller_self", "hello_message", "hello_connection"]
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>()
    );
    for peer in ["controller_self", "hello_message", "hello_connection"] {
        assert_eq!(
            roots[peer]
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect::<std::collections::BTreeSet<_>>(),
            ["device", "inode", "boot"]
                .into_iter()
                .collect::<std::collections::BTreeSet<_>>()
        );
        for replacement in [
            Value::Null,
            Value::Array(vec![]),
            json!({"device":19,"inode":0,"boot":"01234567-89ab-cdef-0123-456789abcdef"}),
        ] {
            let mut changed = value.clone();
            changed["data"]["roots"][peer] = replacement;
            assert!(decode_controller_offer_data(&serde_json::to_vec(&changed)?).is_err());
        }
        let mut changed = value.clone();
        changed["data"]["roots"]
            .as_object_mut()
            .unwrap()
            .remove(peer);
        assert!(decode_controller_offer_data(&serde_json::to_vec(&changed)?).is_err());
    }
    for controller in [true, false] {
        let mut changed = signed.clone();
        if controller {
            changed.data.roots.controller_self.inode += 1;
        } else {
            changed.data.roots.hello_message.inode += 1;
            changed.data.roots.hello_connection.inode += 1;
        }
        changed.data.roots.validate_data()?;
        assert!(
            changed
                .verify_key_lineage_data(&f.policy, &expected_nonce)
                .is_err()
        );
        // A fixture can sign alternate comparison DATA, but cannot obtain any
        // genuine owner. The real producer's prepared cache is a separate join.
        changed.signature = f.controller.sign(CONTROLLER_OFFER_PURPOSE, &changed.data)?;
        changed.verify_key_lineage_data(&f.policy, &expected_nonce)?;
    }
    for changed in [
        "{\"controller_self\":null,\"controller_self\":null,\"hello_message\":null,\"hello_connection\":null}",
        "[null,null,null]",
    ] {
        assert!(crate::json::decode::<ControllerRootData>(changed.as_bytes()).is_err());
        assert!(serde_json::from_str::<ControllerRootData>(changed).is_err());
    }
    assert_eq!(
        crate::security_epoch::scheduled_backup::requester::MAX_OFFER_BYTES,
        1024
    );
    assert_eq!(MAX_CONTROLLER_OFFER_BYTES, 8192);
    Ok(())
}

#[test]
fn controller_offer_codec_requires_its_exact_closed_map_and_complete_lineage() -> Result<()> {
    let f = fixture()?;
    let signed = controller_offer(&f)?;
    let wire = signed.encode_data()?;
    let value: Value = serde_json::from_slice(&wire)?;
    assert_eq!(value["kind"], "signed_backup_controller_offer_v1");
    for field in ["kind", "data", "signature"] {
        let mut removed = value.clone();
        removed.as_object_mut().unwrap().remove(field);
        assert!(decode_controller_offer_data(&serde_json::to_vec(&removed)?).is_err());
    }
    for field in ["offer", "certificate", "controller_admission"] {
        let mut removed = value.clone();
        removed["data"].as_object_mut().unwrap().remove(field);
        assert!(decode_controller_offer_data(&serde_json::to_vec(&removed)?).is_err());
    }
    for field in [
        "controller",
        "issuer",
        "job",
        "connection",
        "requester_nonce",
        "controller_nonce",
        "original",
    ] {
        let mut removed = value.clone();
        removed["data"]["offer"]
            .as_object_mut()
            .unwrap()
            .remove(field);
        assert!(decode_controller_offer_data(&serde_json::to_vec(&removed)?).is_err());
        let mut null = value.clone();
        null["data"]["offer"][field] = Value::Null;
        assert!(decode_controller_offer_data(&serde_json::to_vec(&null)?).is_err());
    }
    for path in [
        vec![],
        vec!["data"],
        vec!["data", "offer"],
        vec!["data", "certificate"],
        vec!["data", "controller_admission"],
    ] {
        let mut added = value.clone();
        let mut object = &mut added;
        for part in path {
            object = &mut object[part];
        }
        object
            .as_object_mut()
            .unwrap()
            .insert("unknown".into(), Value::Bool(true));
        assert!(decode_controller_offer_data(&serde_json::to_vec(&added)?).is_err());
    }
    for invalid in [
        json!([]),
        json!([value.clone()]),
        json!(null),
        json!("text"),
    ] {
        assert!(decode_controller_offer_data(&serde_json::to_vec(&invalid)?).is_err());
    }
    for raw in [
        wire[..wire.len() - 1].to_vec(),
        format!(
            "{{\"kind\":\"signed_backup_controller_offer_v1\",{}",
            std::str::from_utf8(&wire)?.trim_start_matches('{')
        )
        .into_bytes(),
        [wire.clone(), b"{}".to_vec()].concat(),
        vec![b' '; MAX_CONTROLLER_OFFER_BYTES + 1],
    ] {
        assert!(decode_controller_offer_data(&raw).is_err());
    }
    let text = std::str::from_utf8(&wire)?;
    let offer_text = serde_json::to_string(&signed.data.offer)?;
    assert_eq!(text.matches(&offer_text).count(), 1);
    for key in ["connection", "issuer"] {
        let needle = format!("\"{key}\":");
        assert_eq!(offer_text.matches(&needle).count(), 1);
        let changed = offer_text.replacen(&needle, &format!("\"{key}\":null,{needle}"), 1);
        let duplicate = text.replacen(&offer_text, &changed, 1);
        assert!(decode_controller_offer_data(duplicate.as_bytes()).is_err());
    }
    let mut oversized = wire.clone();
    oversized.resize(MAX_CONTROLLER_OFFER_BYTES + 1, b' ');
    let _: Value = serde_json::from_slice(&oversized)?;
    let Err(error) = decode_controller_offer_data(&oversized) else {
        panic!("oversized Offer accepted");
    };
    assert_eq!(error.to_string(), "backup_offer_proof_bound");
    let mut trailing = wire.clone();
    trailing.push(b'\n');
    let Err(error) = decode_controller_offer_data(&trailing) else {
        panic!("noncanonical Offer accepted");
    };
    assert_eq!(error.to_string(), "backup_offer_noncanonical");
    let mut reflected = signed.clone();
    reflected.data.offer.controller_nonce = reflected.data.offer.requester_nonce.clone();
    assert!(reflected.encode_data().is_err());
    assert!(decode_controller_offer_data(&serde_json::to_vec(&reflected)?).is_err());
    let hello = crate::security_epoch::scheduled_backup::requester::encode_hello_data(
        signed.data.offer.requester_nonce.clone(),
    )?;
    assert!(decode_controller_offer_data(&hello).is_err());
    assert!(crate::security_epoch::scheduled_backup::requester::decode_hello_data(&wire).is_err());
    // A former unsigned comparison is not a compatibility input to this frame.
    let old = serde_json::to_vec(&json!({"type":"offer_backup_v1","offer":signed.data.offer}))?;
    assert!(decode_controller_offer_data(&old).is_err());
    Ok(())
}

#[test]
fn controller_offer_rejects_every_nested_struct_sequence_alias_of_the_same_signed_data()
-> Result<()> {
    let f = fixture()?;
    let signed = controller_offer(&f)?;
    let original = serde_json::to_value(&signed)?;
    let process = &["process", "start_ticks", "code", "boot", "namespaces"][..];
    for (path, fields) in [
        (
            &["data"][..],
            &["offer", "roots", "certificate", "controller_admission"][..],
        ),
        (
            &["data", "offer"][..],
            &[
                "controller",
                "issuer",
                "job",
                "connection",
                "requester_nonce",
                "controller_nonce",
                "original",
            ][..],
        ),
        (&["data", "certificate"][..], &["data", "signature"][..]),
        (
            &["data", "certificate", "data"][..],
            &[
                "policy",
                "root_version",
                "nonce",
                "public_key",
                "process",
                "provisioner",
            ][..],
        ),
        (&["data", "certificate", "data", "process"][..], process),
        (&["data", "certificate", "data", "provisioner"][..], process),
        (
            &["data", "controller_admission"][..],
            &["data", "signature"][..],
        ),
        (
            &["data", "controller_admission", "data"][..],
            &[
                "issuer",
                "policy",
                "role",
                "purpose",
                "public_key",
                "challenge",
                "request",
                "process",
                "runtime",
                "origin_ns",
                "deadline_ns",
            ][..],
        ),
        (
            &["data", "controller_admission", "data", "process"][..],
            process,
        ),
        (
            &["data", "controller_admission", "data", "runtime"][..],
            &["container", "node_uid", "boot"][..],
        ),
        (
            &[
                "data",
                "controller_admission",
                "data",
                "runtime",
                "container",
            ][..],
            &[
                "pod_name",
                "pod_uid",
                "node_name",
                "container_name",
                "container_id",
                "image",
                "restart_count",
            ][..],
        ),
    ] {
        let mut alias = original.clone();
        let mut selected = &mut alias;
        for part in path {
            selected = &mut selected[part];
        }
        // A sequence-alias control must contain every current field in the
        // actual struct order, not turn into a malformed/missing-field case
        // when the signed record grows.
        assert_eq!(
            fields
                .iter()
                .copied()
                .collect::<std::collections::BTreeSet<_>>(),
            selected
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect::<std::collections::BTreeSet<_>>(),
            "complete sequence fixture {path:?}"
        );
        let values = fields
            .iter()
            .map(|field| selected[*field].clone())
            .collect();
        *selected = Value::Array(values);
        // Demonstrate the actual Serde struct-sequence alias is otherwise the
        // SAME logical value and signatures, not merely malformed test JSON.
        let typed: SignedControllerOfferData = serde_json::from_value(alias.clone())?;
        assert!(typed == signed, "sequence fixture {path:?}");
        typed.verify_key_lineage_data(&f.policy, &signed.data.offer.requester_nonce)?;
        assert!(
            decode_controller_offer_data(&serde_json::to_vec(&alias)?).is_err(),
            "sequence alias {path:?}"
        );
    }
    Ok(())
}

fn controller_descriptor(
    key: &KeyOwner,
    intent: &[u8],
    pending: &[u8],
) -> Result<SignedControllerSourceData> {
    let data = ControllerSourceDescriptorData {
        issuer: Digest::new(b"synthetic whole certificate"),
        policy: Digest::new(b"synthetic policy"),
        action: Digest::new(b"synthetic SAME saved action"),
        original: Digest::new(b"synthetic SAME original"),
        courier_request: Digest::new(b"synthetic exact request wire"),
        receiver_challenge: Digest::new(b"synthetic Job challenge"),
        issuer_challenge: Digest::new(b"synthetic distinct issuer challenge"),
        intent_wire: Digest::new(intent),
        pending_wire: Digest::new(pending),
        issuer_introduction: Digest::new(b"synthetic frozen introduction bytes"),
    };
    Ok(SignedControllerSourceData {
        signature: key.sign(CONTROLLER_RESPONSE_PURPOSE, &data)?,
        data,
    })
}

fn controller_raw_frame(intent: &[u8], pending: &[u8], descriptor: &[u8]) -> Vec<u8> {
    let mut bytes = CONTROLLER_RESPONSE_MAGIC.to_vec();
    for n in [intent.len(), pending.len(), descriptor.len()] {
        bytes.extend_from_slice(&u32::try_from(n).unwrap().to_le_bytes());
    }
    bytes.extend_from_slice(intent);
    bytes.extend_from_slice(pending);
    bytes.extend_from_slice(descriptor);
    bytes
}

fn issuer_challenge(f: &Fixture) -> Result<(Vec<u8>, SignedIssuerControllerChallengeData)> {
    let request = CourierRequestData {
        intent: Digest::new(b"synthetic raw held intent"),
        pending: f.pending.digest_data()?,
        receiver_challenge: Digest::new(b"synthetic Job reply challenge"),
        original: courier_original(),
    };
    let wire = request.encode_data()?;
    // Matching public header commitments with a DISTINCT page identity; DATA
    // fixture only, never a native page/creator owner.
    let mut page = f.issuer_page.bytes_data()?;
    page[..COMPLETION_HEADER_BYTES]
        .copy_from_slice(&f.pending.data.envelope.bytes_data()?[..COMPLETION_HEADER_BYTES]);
    let issuer_page = EnvelopeData::from_bytes_data(page);
    let comparison_data = RecipientData {
        issuer: f.certificate.digest()?,
        policy: f.policy.digest()?,
        pending: request.pending.clone(),
        courier_request: courier_request_commitment_data(&wire)?,
        receiver_challenge: request.receiver_challenge.clone(),
        issuer_page: issuer_page.issuer_reply_digest_data()?,
    };
    let comparison = SignedRecipientData {
        signature: f.issuer.sign(COMPARISON_PURPOSE, &comparison_data)?,
        data: comparison_data,
    };
    let data = IssuerControllerChallengeData {
        issuer: f.certificate.digest()?,
        policy: f.policy.digest()?,
        controller_process: Digest::new(b"synthetic real-peer comparison only"),
        courier_request: courier_request_commitment_data(&wire)?,
        intent: request.intent,
        pending: request.pending,
        receiver_challenge: request.receiver_challenge,
        issuer_challenge: Digest::new(b"synthetic distinct issuer challenge"),
        comparison,
        issuer_page,
    };
    let signature = f.issuer.sign(ISSUER_CONTROLLER_CHALLENGE_PURPOSE, &data)?;
    Ok((
        wire,
        SignedIssuerControllerChallengeData { data, signature },
    ))
}

#[test]
fn live_issuer_challenge_separates_independent_local_bindings_from_authenticated_introduced_data()
-> Result<()> {
    let f = fixture()?;
    let (request, signed) = issuer_challenge(&f)?;
    let local = ControllerChallengeLocalData {
        controller_process: signed.data.controller_process.clone(),
        intent: signed.data.intent.clone(),
        pending: signed.data.pending.clone(),
    };
    signed.verify_for_controller_data(&f.policy, &f.certificate, &local)?;
    signed.require_request_data(&request)?;
    let wire = signed.encode_data()?;
    assert!(wire.len() <= MAX_DATA_BYTES);
    assert!(decode_issuer_controller_challenge_data(&wire)? == signed);
    for field in [
        "issuer",
        "policy",
        "controller_process",
        "intent",
        "pending",
    ] {
        let mut changed = serde_json::to_value(&signed)?;
        changed["data"][field] = serde_json::to_value(Digest::new(field.as_bytes()))?;
        let mut changed: SignedIssuerControllerChallengeData = serde_json::from_value(changed)?;
        changed.signature = f
            .issuer
            .sign(ISSUER_CONTROLLER_CHALLENGE_PURPOSE, &changed.data)?;
        assert!(
            changed
                .verify_for_controller_data(&f.policy, &f.certificate, &local)
                .is_err()
        );
    }
    // These fields are authentic introduced DATA, not preknown Controller
    // state. The issuer's OWN frozen request/nonce must reject a changed echo.
    for field in ["courier_request", "receiver_challenge", "issuer_challenge"] {
        let mut value = serde_json::to_value(&signed)?;
        value["data"][field] = serde_json::to_value(Digest::new(field.as_bytes()))?;
        let mut changed: SignedIssuerControllerChallengeData = serde_json::from_value(value)?;
        if field != "issuer_challenge" {
            let mut comparison = serde_json::to_value(&changed.data.comparison.data)?;
            comparison[field] = serde_json::to_value(Digest::new(field.as_bytes()))?;
            changed.data.comparison.data = serde_json::from_value(comparison)?;
            changed.data.comparison.signature = f
                .issuer
                .sign(COMPARISON_PURPOSE, &changed.data.comparison.data)?;
        }
        changed.signature = f
            .issuer
            .sign(ISSUER_CONTROLLER_CHALLENGE_PURPOSE, &changed.data)?;
        changed.verify_for_controller_data(&f.policy, &f.certificate, &local)?;
        assert!(changed.data != signed.data);
        if field != "issuer_challenge" {
            assert!(changed.require_request_data(&request).is_err());
        } else {
            assert_ne!(changed.data.issuer_challenge, signed.data.issuer_challenge);
        }
    }
    let mut reflected = signed.clone();
    reflected.data.issuer_challenge = reflected.data.receiver_challenge.clone();
    reflected.signature = f
        .issuer
        .sign(ISSUER_CONTROLLER_CHALLENGE_PURPOSE, &reflected.data)?;
    assert!(
        reflected
            .verify_for_controller_data(&f.policy, &f.certificate, &local)
            .is_err()
    );
    assert!(reflected.require_request_data(&request).is_err());
    for purpose in [
        PENDING_PURPOSE,
        COMPARISON_PURPOSE,
        CONTROLLER_RESPONSE_PURPOSE,
    ] {
        let mut other = signed.clone();
        other.signature = f.issuer.sign(purpose, &other.data)?;
        assert!(
            other
                .verify_for_controller_data(&f.policy, &f.certificate, &local)
                .is_err()
        );
    }
    let mut wrong_key = signed.clone();
    wrong_key.signature = f
        .controller
        .sign(ISSUER_CONTROLLER_CHALLENGE_PURPOSE, &wrong_key.data)?;
    assert!(
        wrong_key
            .verify_for_controller_data(&f.policy, &f.certificate, &local)
            .is_err()
    );
    let same_key_foreign_certificate = certificate(&f.root, &f.issuer, &f.policy, 2)?;
    assert!(
        signed
            .verify_for_controller_data(&f.policy, &same_key_foreign_certificate, &local)
            .is_err()
    );
    let mut reencoded = request.clone();
    reencoded.push(b' ');
    assert!(decode_courier_request_data(&reencoded)? == decode_courier_request_data(&request)?);
    assert!(signed.require_request_data(&reencoded).is_err());
    Ok(())
}

#[test]
fn live_issuer_introduction_is_one_exact_binary_record_with_private_errors() -> Result<()> {
    let f = fixture()?;
    let (_, signed) = issuer_challenge(&f)?;
    let wire = signed.encode_data()?;
    assert_eq!(wire.len(), 960);
    assert!(wire.len() <= MAX_DATA_BYTES);
    assert!(decode_issuer_controller_challenge_data(&wire)? == signed);
    for n in 0..wire.len() {
        assert!(decode_issuer_controller_challenge_data(&wire[..n]).is_err());
    }
    let mut tail = wire.clone();
    tail.push(0);
    assert!(decode_issuer_controller_challenge_data(&tail).is_err());
    for i in 0..16 {
        let mut changed = wire.clone();
        changed[i] ^= 1;
        assert!(decode_issuer_controller_challenge_data(&changed).is_err());
    }
    // The retired JSON record has no successful parser, including duplicate,
    // sequence, unknown/private-field and alternate-kind representations.
    let value = serde_json::to_value(&signed)?;
    for json in [
        value.clone(),
        json!([]),
        json!(null),
        json!("synthetic private"),
        json!({"kind":"live_issuer_controller_challenge_v1","data":value["data"],"signature":value["signature"]}),
    ] {
        assert!(decode_issuer_controller_challenge_data(&serde_json::to_vec(&json)?).is_err());
    }
    let duplicate = b"{\"kind\":\"live_issuer_controller_challenge_v1\",\"kind\":\"live_issuer_controller_challenge_v1\"}";
    assert!(decode_issuer_controller_challenge_data(duplicate).is_err());
    let mut private = value;
    private["private"] = json!("SYNTHETIC_PRIVATE_NEVER_FORMAT");
    let error = decode_issuer_controller_challenge_data(&serde_json::to_vec(&private)?)
        .err()
        .unwrap();
    assert!(!error.to_string().contains("SYNTHETIC_PRIVATE"));
    assert!(decode_issuer_controller_challenge_data(&vec![0; 1025]).is_err());
    Ok(())
}

#[test]
fn held_controller_frame_preserves_maximum_raw_bytes_without_widening_generic_packets() -> Result<()>
{
    let f = fixture()?;
    let intent = vec![b'"'; crate::security_epoch::scheduled_backup::MAX_PAYLOAD];
    let mut pending = serde_json::to_vec(&f.pending)?;
    pending.resize(MAX_DATA_BYTES, b' ');
    let signed = controller_descriptor(&f.controller, &intent, &pending)?;
    let descriptor = encode_controller_descriptor_data(&signed)?;
    assert_eq!(descriptor.len(), 400);
    assert!(descriptor.len() <= MAX_DATA_BYTES);
    assert_eq!(MAX_CONTROLLER_RESPONSE_BYTES, 18_460);
    assert_eq!(super::super::MAX_PACKET, 8_192);
    let wire = encode_controller_response_data(&intent, &pending, &signed)?;
    assert_eq!(wire, controller_raw_frame(&intent, &pending, &descriptor));
    assert_eq!(wire.len(), 28 + 16_384 + 1_024 + descriptor.len());
    let decoded = decode_controller_response_data(&wire)?;
    assert_eq!(decoded.intent, intent);
    assert_eq!(decoded.pending, pending);
    assert!(decoded.signed == signed);
    let mut full_descriptor = descriptor.clone();
    full_descriptor.resize(MAX_DATA_BYTES, b' ');
    let full = controller_raw_frame(&intent, &pending, &full_descriptor);
    assert_eq!(full.len(), MAX_CONTROLLER_RESPONSE_BYTES);
    assert!(decode_controller_response_data(&full).is_err());
    assert_eq!(wire.len(), 17836);
    verify(
        &f.controller.public(),
        CONTROLLER_RESPONSE_PURPOSE,
        &decoded.signed.data,
        &decoded.signed.signature,
    )?;
    for purpose in [PENDING_PURPOSE, COMPARISON_PURPOSE] {
        assert!(
            verify(
                &f.controller.public(),
                purpose,
                &decoded.signed.data,
                &decoded.signed.signature
            )
            .is_err()
        );
    }
    // This is a raw framing fixture, deliberately not a native intent or a
    // valid source. A signature and complete bytes construct no native owner.
    assert!(
        crate::security_epoch::scheduled_backup::requester::require_issuer_cohort_data(
            decoded.intent,
            &signed.data.issuer
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn held_controller_lengths_reject_all_truncations_tails_and_oversized_parts_before_parsing()
-> Result<()> {
    let f = fixture()?;
    let intent = b"synthetic raw intent";
    let pending = serde_json::to_vec(&f.pending)?;
    let signed = controller_descriptor(&f.controller, intent, &pending)?;
    let wire = encode_controller_response_data(intent, &pending, &signed)?;
    for n in 0..wire.len() {
        assert!(decode_controller_response_data(&wire[..n]).is_err());
    }
    let mut tail = wire.clone();
    tail.push(0);
    assert!(decode_controller_response_data(&tail).is_err());
    for slot in 0..3 {
        for length in [0, u32::MAX, 18_460] {
            let mut changed = wire.clone();
            let start = 16 + slot * 4;
            changed[start..start + 4].copy_from_slice(&length.to_le_bytes());
            assert!(decode_controller_response_data(&changed).is_err());
        }
    }
    for position in 0..16 {
        let mut changed = wire.clone();
        changed[position] ^= 1;
        assert!(decode_controller_response_data(&changed).is_err());
    }
    for (i, p, s) in [
        (16_385, 1, 1),
        (1, 1_025, 1),
        (1, 1, 1_025),
        (usize::MAX, 1, 1),
    ] {
        assert!(controller_response_size(i, p, s).is_err());
    }
    assert!(encode_controller_response_data(&vec![0; 16_385], &pending, &signed).is_err());
    assert!(encode_controller_response_data(intent, &vec![0; 1_025], &signed).is_err());
    assert!(decode_controller_response_data(&vec![0; 18_461]).is_err());
    Ok(())
}

#[test]
fn held_controller_descriptor_is_strict_and_binds_original_wire_and_distinct_challenges()
-> Result<()> {
    let f = fixture()?;
    let intent = b"synthetic frozen raw intent";
    let pending = serde_json::to_vec(&f.pending)?;
    let signed = controller_descriptor(&f.controller, intent, &pending)?;
    let descriptor = serde_json::to_vec(&signed)?;
    let value = serde_json::to_value(&signed)?;
    // Both the outer baseline and its searched inner object come from the
    // SAME Value serialization. Typed struct field order is different.
    let sorted_baseline = serde_json::to_string(&value)?;
    let sorted_data = serde_json::to_string(&value["data"])?;
    assert_eq!(sorted_baseline.matches(&sorted_data).count(), 1);
    assert!(
        decode_controller_response_data(&controller_raw_frame(
            intent,
            &pending,
            sorted_baseline.as_bytes()
        ))
        .is_err()
    );
    assert!(
        decode_controller_response_data(&encode_controller_response_data(
            intent, &pending, &signed
        )?)?
        .signed
            == signed
    );
    for field in ["kind", "data", "signature"] {
        let mut missing = value.clone();
        missing.as_object_mut().unwrap().remove(field);
        assert!(
            decode_controller_response_data(&controller_raw_frame(
                intent,
                &pending,
                &serde_json::to_vec(&missing)?
            ))
            .is_err()
        );
        let duplicate = format!(
            "{{{field:?}:{},{}",
            value[field],
            &std::str::from_utf8(&descriptor)?[1..]
        );
        assert!(
            decode_controller_response_data(&controller_raw_frame(
                intent,
                &pending,
                duplicate.as_bytes()
            ))
            .is_err()
        );
    }
    for field in [
        "issuer",
        "policy",
        "action",
        "original",
        "courier_request",
        "receiver_challenge",
        "issuer_challenge",
        "intent_wire",
        "pending_wire",
        "issuer_introduction",
    ] {
        let mut missing = value.clone();
        missing["data"].as_object_mut().unwrap().remove(field);
        assert!(
            decode_controller_response_data(&controller_raw_frame(
                intent,
                &pending,
                &serde_json::to_vec(&missing)?
            ))
            .is_err()
        );
        let duplicate = format!("{{{field:?}:{},{}", value["data"][field], &sorted_data[1..]);
        let changed = sorted_baseline.replacen(&sorted_data, &duplicate, 1);
        assert_ne!(changed, sorted_baseline);
        assert!(
            decode_controller_response_data(&controller_raw_frame(
                intent,
                &pending,
                changed.as_bytes()
            ))
            .is_err()
        );
    }
    let mut private = value.clone();
    private["private"] = json!("SYNTHETIC_PRIVATE_NEVER_FORMAT");
    let error = decode_controller_response_data(&controller_raw_frame(
        intent,
        &pending,
        &serde_json::to_vec(&private)?,
    ))
    .err()
    .unwrap();
    assert!(!error.to_string().contains("SYNTHETIC_PRIVATE"));
    let mut version = value;
    version["kind"] = json!("held_controller_response_v2");
    assert!(
        decode_controller_response_data(&controller_raw_frame(
            intent,
            &pending,
            &serde_json::to_vec(&version)?
        ))
        .is_err()
    );
    let mut changed = intent.to_vec();
    changed.push(b' ');
    assert!(encode_controller_response_data(&changed, &pending, &signed).is_err());
    let mut changed_pending = pending.clone();
    changed_pending.push(b' ');
    assert!(encode_controller_response_data(intent, &changed_pending, &signed).is_err());
    let mut reflected = signed.clone();
    reflected.data.issuer_challenge = reflected.data.receiver_challenge.clone();
    assert!(encode_controller_response_data(intent, &pending, &reflected).is_err());
    let mut signature = signed.clone();
    signature.signature = "!".repeat(86);
    assert!(encode_controller_response_data(intent, &pending, &signature).is_err());
    for shape in [
        json!([]),
        json!(null),
        json!("synthetic non-map"),
        json!([
            signed.data.issuer,
            signed.data.policy,
            signed.data.action,
            signed.data.original,
            signed.data.courier_request,
            signed.data.receiver_challenge,
            signed.data.issuer_challenge,
            signed.data.intent_wire,
            signed.data.pending_wire,
        ]),
    ] {
        let mut changed = serde_json::to_value(&signed)?;
        changed["data"] = shape;
        assert!(
            decode_controller_response_data(&controller_raw_frame(
                intent,
                &pending,
                &serde_json::to_vec(&changed)?
            ))
            .is_err()
        );
    }
    // Recompute and genuinely sign the descriptor for these changed bytes so
    // a stale digest cannot hide a missing Pending map-shape guard.
    for data in [
        serde_json::to_value(&f.pending.data)?,
        json!([
            f.pending.data.issuer,
            f.pending.data.policy,
            f.pending.data.controller_key,
            f.pending.data.envelope,
        ]),
    ] {
        let array = serde_json::to_vec(&json!([data, f.pending.signature]))?;
        let correctly_bound = controller_descriptor(&f.controller, intent, &array)?;
        assert!(encode_controller_response_data(intent, &array, &correctly_bound).is_err());
        assert!(
            decode_controller_response_data(&controller_raw_frame(
                intent,
                &array,
                &encode_controller_descriptor_data(&correctly_bound)?
            ))
            .is_err()
        );
    }
    let nested = serde_json::to_vec(&json!({"data":[
        f.pending.data.issuer, f.pending.data.policy,
        f.pending.data.controller_key, f.pending.data.envelope,
    ],"signature":f.pending.signature}))?;
    let correctly_bound = controller_descriptor(&f.controller, intent, &nested)?;
    assert!(encode_controller_response_data(intent, &nested, &correctly_bound).is_err());
    assert!(
        decode_controller_response_data(&controller_raw_frame(
            intent,
            &nested,
            &encode_controller_descriptor_data(&correctly_bound)?
        ))
        .is_err()
    );
    Ok(())
}

struct Fixture {
    root: KeyOwner,
    issuer: KeyOwner,
    controller: KeyOwner,
    policy: EnrollmentPolicy,
    certificate: IssuerCertificate,
    pending: SignedPendingData,
    comparison: SignedRecipientData,
    issuer_page: EnvelopeData,
}

fn certificate(
    root: &KeyOwner,
    issuer: &KeyOwner,
    policy: &EnrollmentPolicy,
    salt: u8,
) -> Result<IssuerCertificate> {
    let process = |code| ProcessData {
        process: 71 + u32::from(salt),
        start_ticks: 123 + u64::from(salt),
        code,
        boot: "synthetic-boot".into(),
        namespaces: ["time", "time_for_children", "pid", "mnt", "user", "cgroup"]
            .into_iter()
            .map(|name| (name.to_owned(), (7, 9)))
            .collect(),
    };
    let data = IssuerData {
        policy: policy.digest()?,
        root_version: policy.root.version.clone(),
        nonce: Digest::new(&[salt]),
        public_key: issuer.public(),
        process: process(policy.issuer_code.clone()),
        provisioner: process(policy.provisioner_code.clone()),
    };
    Ok(IssuerCertificate {
        signature: root.sign("issuer-birth", &data)?,
        data,
    })
}

fn fixture() -> Result<Fixture> {
    let root = KeyOwner::generate()?;
    let issuer = KeyOwner::generate()?;
    let controller = KeyOwner::generate()?;
    let mut policy = crate::security_epoch::native_enrollment::tests::policy(&root);
    for role in [
        &mut policy.bootstrap.app,
        &mut policy.bootstrap.controller,
        &mut policy.bootstrap.shell,
    ] {
        role.namespace.uid = "00000000-0000-0000-0000-000000000002".into();
    }
    let mut selected = crate::security_epoch::scheduled_backup::requester::policy_fixture_data()?;
    selected.scope = policy.bootstrap.scope.clone();
    selected.cluster = Digest::of(&policy.bootstrap.cluster)?;
    selected.node_name = policy.runtime.node_name.clone();
    selected.node = Digest::of(&(
        "day2-scheduled-backup-node-v1",
        &policy.runtime.node_name,
        &policy.runtime.node_uid,
    ))?;
    selected.namespace = policy.bootstrap.app.namespace.clone();
    selected.image = policy.bootstrap.app.container.image.clone();
    policy.scheduled_backup = Some(selected);
    policy.validate()?;
    let certificate = certificate(&root, &issuer, &policy, 1)?;
    let data = PendingData {
        issuer: certificate.digest()?,
        policy: policy.digest()?,
        controller_key: controller.public(),
        // Opaque comparison bytes only; no real ABI page is fabricated.
        envelope: EnvelopeData::from_bytes_data([17; day2_completion_page::FRAME_BYTES]),
    };
    let pending = SignedPendingData {
        signature: controller.sign(PENDING_PURPOSE, &data)?,
        data,
    };
    let issuer_page = EnvelopeData::from_bytes_data([29; day2_completion_page::FRAME_BYTES]);
    let data = RecipientData {
        issuer: certificate.digest()?,
        policy: policy.digest()?,
        pending: pending.digest_data()?,
        courier_request: Digest::new(b"synthetic actual request bytes"),
        receiver_challenge: Digest::new(b"synthetic receiver challenge"),
        issuer_page: issuer_page.issuer_reply_digest_data()?,
    };
    let comparison = SignedRecipientData {
        signature: issuer.sign(COMPARISON_PURPOSE, &data)?,
        data,
    };
    Ok(Fixture {
        root,
        issuer,
        controller,
        policy,
        certificate,
        pending,
        comparison,
        issuer_page,
    })
}

impl Fixture {
    fn check(&self, comparison: &SignedRecipientData, pending: &SignedPendingData) -> Result<()> {
        comparison.verify_data(
            &self.policy,
            &self.certificate,
            pending,
            (
                &self.pending.data,
                &self.comparison.data.courier_request,
                &self.comparison.data.receiver_challenge,
                &self.issuer_page,
            ),
        )
    }

    fn ack(&self) -> Result<ReceiverAckData> {
        Ok(ReceiverAckData {
            pending: self.pending.digest_data()?,
            comparison: self.comparison.digest_data()?,
            courier_request: self.comparison.data.courier_request.clone(),
            receiver_challenge: self.comparison.data.receiver_challenge.clone(),
        })
    }
}

#[test]
fn pending_comparison_binds_every_envelope_byte_and_exact_creator_key_without_native_authority()
-> Result<()> {
    let f = fixture()?;
    f.check(&f.comparison, &f.pending)?;
    for index in 0..day2_completion_page::FRAME_BYTES {
        let mut bytes = [17; day2_completion_page::FRAME_BYTES];
        bytes[index] ^= 1;
        let mut changed = f.pending.clone();
        changed.data.envelope = EnvelopeData::from_bytes_data(bytes);
        changed.signature = f.controller.sign(PENDING_PURPOSE, &changed.data)?;
        assert!(
            changed
                .verify_data(
                    &f.policy,
                    &f.certificate,
                    &f.pending.data.controller_key,
                    &f.pending.data.envelope
                )
                .is_err()
        );
        // Even a freshly signed comparison of the wrong pending statement may
        // not replace the actual context's expected pending object.
        let mut comparison = f.comparison.clone();
        comparison.data.pending = changed.digest_data()?;
        comparison.signature = f.issuer.sign(COMPARISON_PURPOSE, &comparison.data)?;
        assert!(f.check(&comparison, &changed).is_err());
    }
    let foreign = KeyOwner::generate()?;
    let mut changed = f.pending.clone();
    changed.data.controller_key = foreign.public();
    changed.signature = foreign.sign(PENDING_PURPOSE, &changed.data)?;
    assert!(f.check(&f.comparison, &changed).is_err());
    let mut changed = f.pending.clone();
    changed.signature = foreign.sign(PENDING_PURPOSE, &changed.data)?;
    assert!(f.check(&f.comparison, &changed).is_err());
    for field in ["issuer", "policy"] {
        let mut value = serde_json::to_value(&f.pending.data)?;
        value[field] = serde_json::to_value(Digest::new(b"different pending field"))?;
        let data: PendingData = serde_json::from_value(value)?;
        let changed = SignedPendingData {
            signature: f.controller.sign(PENDING_PURPOSE, &data)?,
            data,
        };
        assert!(
            changed
                .verify_data(
                    &f.policy,
                    &f.certificate,
                    &f.pending.data.controller_key,
                    &f.pending.data.envelope
                )
                .is_err()
        );
    }
    Ok(())
}

#[test]
fn actual_signed_data_refuses_same_root_generation_mixing_and_every_recipient_join() -> Result<()> {
    let f = fixture()?;
    for field in [
        "issuer",
        "policy",
        "pending",
        "courier_request",
        "receiver_challenge",
        "issuer_page",
    ] {
        let mut value = serde_json::to_value(&f.comparison.data)?;
        value[field] = serde_json::to_value(Digest::new(b"different comparison field"))?;
        let data: RecipientData = serde_json::from_value(value)?;
        let changed = SignedRecipientData {
            signature: f.issuer.sign(COMPARISON_PURPOSE, &data)?,
            data,
        };
        assert!(f.check(&changed, &f.pending).is_err(), "{field}");
    }
    let other = KeyOwner::generate()?;
    let next = certificate(&f.root, &other, &f.policy, 2)?;
    next.verify(&f.policy)?;
    let mut pending = f.pending.clone();
    pending.data.issuer = next.digest()?;
    pending.signature = f.controller.sign(PENDING_PURPOSE, &pending.data)?;
    let mut comparison = f.comparison.clone();
    comparison.data.issuer = next.digest()?;
    comparison.data.pending = pending.digest_data()?;
    comparison.signature = other.sign(COMPARISON_PURPOSE, &comparison.data)?;
    assert!(f.check(&comparison, &pending).is_err());
    // Replacing the held certificate argument still cannot silently replace
    // this same actual context's earlier pending cohort or bytes.
    assert!(
        comparison
            .verify_data(
                &f.policy,
                &next,
                &pending,
                (
                    &f.pending.data,
                    &f.comparison.data.courier_request,
                    &f.comparison.data.receiver_challenge,
                    &f.issuer_page,
                )
            )
            .is_err()
    );
    let mut wrong_signature = f.comparison.clone();
    wrong_signature.signature = f
        .controller
        .sign(COMPARISON_PURPOSE, &wrong_signature.data)?;
    assert!(f.check(&wrong_signature, &f.pending).is_err());
    let mut disabled = f.policy.clone();
    disabled.scheduled_backup = None;
    // Re-sign the ENTIRE otherwise valid chain for the disabled policy. The
    // test must fail on the actual disabled-selection gate, not accidentally
    // on an earlier stale certificate/policy digest comparison.
    let disabled_certificate = certificate(&f.root, &f.issuer, &disabled, 3)?;
    disabled_certificate.verify(&disabled)?;
    let mut pending = f.pending.clone();
    pending.data.policy = disabled.digest()?;
    pending.data.issuer = disabled_certificate.digest()?;
    pending.signature = f.controller.sign(PENDING_PURPOSE, &pending.data)?;
    assert!(
        pending
            .verify_data(
                &disabled,
                &disabled_certificate,
                &f.pending.data.controller_key,
                &f.pending.data.envelope
            )
            .is_err()
    );
    Ok(())
}

#[test]
fn receiver_ack_joins_the_exact_prior_comparison_and_replay_never_selects_a_fresh_context()
-> Result<()> {
    let f = fixture()?;
    let ack = f.ack()?;
    for _ in 0..2 {
        let bytes = PacketData::Ack { ack: ack.clone() }.encode_data()?;
        let PacketData::Ack { ack: decoded } = decode_data(&bytes)?;
        assert!(decoded == ack);
        decoded.require_exact_data(&f.pending, &f.comparison)?;
        // DATA is replayable. A fresh context still has a different challenge
        // or request and may not adopt that earlier comparison.
        for replacement in [true, false] {
            let changed = Digest::new(b"another receiver context");
            let (request, challenge) = if replacement {
                (&changed, &f.comparison.data.receiver_challenge)
            } else {
                (&f.comparison.data.courier_request, &changed)
            };
            assert!(
                f.comparison
                    .verify_data(
                        &f.policy,
                        &f.certificate,
                        &f.pending,
                        (&f.pending.data, request, challenge, &f.issuer_page)
                    )
                    .is_err()
            );
        }
    }
    for field in [
        "pending",
        "comparison",
        "courier_request",
        "receiver_challenge",
    ] {
        let mut value = serde_json::to_value(&ack)?;
        value[field] = serde_json::to_value(Digest::new(b"another ack field"))?;
        let changed: ReceiverAckData = serde_json::from_value(value)?;
        assert!(
            changed
                .require_exact_data(&f.pending, &f.comparison)
                .is_err()
        );
    }
    let mut changed = f.comparison.clone();
    changed.signature = "A".repeat(86);
    assert!(ack.require_exact_data(&f.pending, &changed).is_err());
    Ok(())
}

#[test]
fn bounded_fixed_codec_rejects_duplicate_unknown_sequence_and_noncanonical_envelope_data()
-> Result<()> {
    let f = fixture()?;
    let packet = PacketData::Ack { ack: f.ack()? };
    let bytes = packet.encode_data()?;
    assert!(decode_data(&bytes)? == packet);
    assert_eq!(bytes.len(), 380);
    assert!(bytes.len() <= MAX_DATA_BYTES);
    let original: Value = serde_json::from_slice(&bytes)?;
    for extra in ["private_unrecognized_field", "another_field"] {
        let mut changed = original.clone();
        changed[extra] = json!("SYNTHETIC_FOREIGN_VALUE_NEVER_FORMAT");
        let error = decode_data(&serde_json::to_vec(&changed)?).err().unwrap();
        assert!(!error.to_string().contains("SYNTHETIC_FOREIGN_VALUE"));
    }
    let text = String::from_utf8(bytes)?;
    let duplicate = text.replacen("{", "{\"kind\":\"ack\",", 1);
    assert!(decode_data(duplicate.as_bytes()).is_err());
    let mut changed = original.clone();
    changed["kind"] = json!("unsupported");
    assert!(decode_data(&serde_json::to_vec(&changed)?).is_err());
    let mut changed = original.clone();
    changed["ack"] = json!([]);
    assert!(decode_data(&serde_json::to_vec(&changed)?).is_err());
    let mut changed = original.clone();
    changed["ack"]["extra"] = json!(0);
    assert!(decode_data(&serde_json::to_vec(&changed)?).is_err());
    // The old standalone Pending form remains refused; Pending is carried
    // only in the retained capture packet. No dual parser is restored.
    let old_pending = serde_json::to_vec(&json!({"kind":"pending","pending":f.pending}))?;
    assert_eq!(old_pending.len(), 874);
    assert!(decode_data(&old_pending).is_err());
    assert!(decode_data(&[]).is_err());
    assert!(decode_data(&vec![b' '; MAX_DATA_BYTES + 1]).is_err());
    assert!(decode_data(b"[]").is_err());
    assert!(decode_data(b"{\"kind\":\"ack\"}").is_err());
    Ok(())
}

impl Fixture {
    fn reply(&self) -> IssuerReplyData {
        IssuerReplyData {
            comparison: self.comparison.clone(),
            issuer_page: self.issuer_page.clone(),
        }
    }
}

// Independent malformed-wire builder. Positive roundtrips always use the
// production encoder; this helper deliberately bypasses its digest guard.
fn issuer_wire(frame: &EnvelopeData, json: &[u8]) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(ISSUER_REPLY_MAGIC);
    bytes.extend_from_slice(&frame.bytes_data()?);
    bytes.extend_from_slice(&u32::try_from(json.len())?.to_le_bytes());
    bytes.extend_from_slice(json);
    Ok(bytes)
}

#[test]
fn fixed_issuer_reply_binds_every_page_byte_to_transmitted_and_independent_expected_data()
-> Result<()> {
    let f = fixture()?;
    let reply = f.reply();
    let encoded = reply.encode_data()?;
    assert!(decode_issuer_reply_data(&encoded)? == reply);
    assert_eq!(MAX_DATA_BYTES, 1024);
    assert_eq!(ISSUER_REPLY_PREFIX, 388);
    assert_eq!(MAX_ISSUER_REPLY_BYTES, 1412);
    assert!(encoded.len() < super::super::MAX_PACKET);
    assert_eq!(
        encoded.len(),
        ISSUER_REPLY_PREFIX + serde_json::to_vec(&f.comparison)?.len()
    );
    f.check(&reply.comparison, &f.pending)?;
    for i in 0..day2_completion_page::FRAME_BYTES {
        let mut changed = f.issuer_page.bytes_data()?;
        changed[i] ^= 1;
        let frame = EnvelopeData::from_bytes_data(changed);
        let json = serde_json::to_vec(&f.comparison)?;
        assert!(decode_issuer_reply_data(&issuer_wire(&frame, &json)?).is_err());
        let mut comparison = f.comparison.clone();
        comparison.data.issuer_page = frame.issuer_reply_digest_data()?;
        comparison.signature = f.issuer.sign(COMPARISON_PURPOSE, &comparison.data)?;
        let changed = IssuerReplyData {
            comparison,
            issuer_page: frame,
        };
        let decoded = decode_issuer_reply_data(&changed.encode_data()?)?;
        // Valid codec/signature DATA for a different page does not replace the
        // expected envelope captured by the actual future context.
        assert!(f.check(&decoded.comparison, &f.pending).is_err());
        assert!(
            f.ack()?
                .require_exact_data(&f.pending, &decoded.comparison)
                .is_err()
        );
    }
    let mut mismatch = f.reply();
    mismatch.issuer_page = f.pending.data.envelope.clone();
    assert!(mismatch.encode_data().is_err());
    let mut swapped = f.comparison.clone();
    swapped.data.issuer_page = f.pending.data.envelope.issuer_reply_digest_data()?;
    swapped.signature = f.issuer.sign(COMPARISON_PURPOSE, &swapped.data)?;
    assert!(f.check(&swapped, &f.pending).is_err());
    assert!(
        swapped
            .verify_data(
                &f.policy,
                &f.certificate,
                &f.pending,
                (
                    &f.pending.data,
                    &swapped.data.courier_request,
                    &swapped.data.receiver_challenge,
                    &f.pending.data.envelope
                )
            )
            .is_err()
    );
    Ok(())
}

#[test]
fn issuer_reply_refuses_old_domains_and_same_key_different_certificate_without_native_authority()
-> Result<()> {
    let f = fixture()?;
    let mut old = f.comparison.clone();
    old.signature = f
        .issuer
        .sign("scheduled-backup-recipient-comparison-v1", &old.data)?;
    assert!(f.check(&old, &f.pending).is_err());
    let mut ack = f.ack()?;
    ack.comparison = Digest::of(&("day2-backup-recipient-comparison-data-v1", &f.comparison))?;
    assert!(ack.require_exact_data(&f.pending, &f.comparison).is_err());
    let next = certificate(&f.root, &f.issuer, &f.policy, 4)?;
    next.verify(&f.policy)?;
    assert_eq!(next.data.public_key, f.certificate.data.public_key);
    assert_ne!(next.digest()?, f.certificate.digest()?);
    let mut pending = f.pending.clone();
    pending.data.issuer = next.digest()?;
    pending.signature = f.controller.sign(PENDING_PURPOSE, &pending.data)?;
    let mut comparison = f.comparison.clone();
    comparison.data.issuer = next.digest()?;
    comparison.data.pending = pending.digest_data()?;
    comparison.signature = f.issuer.sign(COMPARISON_PURPOSE, &comparison.data)?;
    assert!(f.check(&comparison, &pending).is_err());
    assert!(
        comparison
            .verify_data(
                &f.policy,
                &next,
                &pending,
                (
                    &f.pending.data,
                    &f.comparison.data.courier_request,
                    &f.comparison.data.receiver_challenge,
                    &f.issuer_page
                )
            )
            .is_err()
    );
    Ok(())
}

#[test]
fn issuer_reply_has_one_exact_binary_codec_and_strict_private_error_maps() -> Result<()> {
    let f = fixture()?;
    let bytes = f.reply().encode_data()?;
    for end in 0..bytes.len() {
        assert!(
            decode_issuer_reply_data(&bytes[..end]).is_err(),
            "truncated at {end}"
        );
    }
    for i in 0..ISSUER_REPLY_MAGIC.len() {
        let mut changed = bytes.clone();
        changed[i] ^= 1;
        assert!(decode_issuer_reply_data(&changed).is_err());
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(decode_issuer_reply_data(&trailing).is_err());
    for length in [0, 1025, u32::MAX] {
        let mut changed = bytes.clone();
        changed[ISSUER_REPLY_PREFIX - 4..ISSUER_REPLY_PREFIX]
            .copy_from_slice(&length.to_le_bytes());
        assert!(decode_issuer_reply_data(&changed).is_err());
    }
    let old = serde_json::to_vec(&json!({"kind":"comparison","comparison":f.comparison}))?;
    assert!(decode_data(&old).is_err());
    assert!(decode_issuer_reply_data(&old).is_err());
    let pending = serde_json::to_vec(&json!({"kind":"pending","pending":f.pending}))?;
    assert!(decode_issuer_reply_data(&pending).is_err());
    assert!(decode_issuer_reply_data(&vec![b' '; MAX_ISSUER_REPLY_BYTES + 1]).is_err());
    let mut maximal = f.reply();
    let actual_json = serde_json::to_vec(&maximal.comparison)?.len();
    assert!(actual_json < MAX_DATA_BYTES);
    maximal.comparison.signature =
        "A".repeat(maximal.comparison.signature.len() + MAX_DATA_BYTES - actual_json);
    assert_eq!(serde_json::to_vec(&maximal.comparison)?.len(), 1024);
    let maximum = maximal.encode_data()?;
    assert_eq!(maximum.len(), 1412);
    assert!(decode_issuer_reply_data(&maximum)? == maximal);
    assert!(f.check(&maximal.comparison, &f.pending).is_err());
    maximal.comparison.signature.push('A');
    let oversize = serde_json::to_vec(&maximal.comparison)?;
    assert_eq!(oversize.len(), 1025);
    assert!(maximal.encode_data().is_err());
    assert!(decode_issuer_reply_data(&issuer_wire(&f.issuer_page, &oversize)?).is_err());
    let original = serde_json::to_value(&f.comparison)?;
    for json in [b"[]".as_slice(), b"{}", b"{", b"null", b"0"] {
        assert!(decode_issuer_reply_data(&issuer_wire(&f.issuer_page, json)?).is_err());
    }
    for pointer in ["", "/data"] {
        let mut changed = original.clone();
        let target = if pointer.is_empty() {
            &mut changed
        } else {
            changed.pointer_mut(pointer).unwrap()
        };
        target["extra"] = json!("SYNTHETIC_FOREIGN_VALUE_NEVER_FORMAT");
        let error = decode_issuer_reply_data(&issuer_wire(
            &f.issuer_page,
            &serde_json::to_vec(&changed)?,
        )?)
        .err()
        .unwrap();
        assert!(!error.to_string().contains("SYNTHETIC_FOREIGN_VALUE"));
        let mut changed = original.clone();
        let target = if pointer.is_empty() {
            &mut changed
        } else {
            changed.pointer_mut(pointer).unwrap()
        };
        *target = json!([]);
        assert!(
            decode_issuer_reply_data(&issuer_wire(
                &f.issuer_page,
                &serde_json::to_vec(&changed)?
            )?)
            .is_err()
        );
    }
    let text = serde_json::to_string(&f.comparison)?;
    for key in [
        "data",
        "signature",
        "issuer",
        "policy",
        "pending",
        "courier_request",
        "receiver_challenge",
        "issuer_page",
    ] {
        let needle = format!("\"{key}\":");
        assert_eq!(text.matches(&needle).count(), 1);
        let duplicate = text.replacen(&needle, &format!("\"{key}\":null,{needle}"), 1);
        assert!(
            decode_issuer_reply_data(&issuer_wire(&f.issuer_page, duplicate.as_bytes())?).is_err(),
            "{key}"
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(in crate::security_epoch) fn pending_fixture_data() -> Result<SignedPendingData> {
    // Synthetic signed comparison DATA only, never a native owner/supplier.
    Ok(fixture()?.pending)
}

fn image_frame_fixture_data() -> [u8; IMAGE_BYTES] {
    let mut image = [0; IMAGE_BYTES];
    image[..16].copy_from_slice(b"DAY2BACKUPIMAGE\0");
    image[16] = 1;
    image[17] = 1;
    image[32..64].fill(17);
    image[64..72].copy_from_slice(&4096u64.to_le_bytes());
    image[72..80].copy_from_slice(&3u64.to_le_bytes());
    image[80..88].copy_from_slice(&7u64.to_le_bytes());
    image
}

#[test]
fn direct_courier_request_is_one_closed_map_and_binds_exact_frozen_wire_bytes() -> Result<()> {
    let request = CourierRequestData {
        intent: Digest::new(b"synthetic frozen intent"),
        pending: Digest::new(b"synthetic signed pending"),
        receiver_challenge: Digest::new(b"synthetic job reply challenge"),
        original: courier_original(),
    };
    let bytes = request.encode_data()?;
    assert_eq!(bytes, format!(
        "{{\"kind\":\"scheduled_backup_courier_v1\",\"intent\":{},\"pending\":{},\"receiver_challenge\":{},\"original\":{}}}",
        serde_json::to_string(&request.intent)?, serde_json::to_string(&request.pending)?,
        serde_json::to_string(&request.receiver_challenge)?,serde_json::to_string(&request.original)?,
    ).as_bytes());
    assert!(decode_courier_request_data(&bytes)? == request);
    let commitment = courier_request_commitment_data(&bytes)?;
    assert!(bytes.len() < MAX_DATA_BYTES);
    for field in [
        "kind",
        "intent",
        "pending",
        "receiver_challenge",
        "original",
    ] {
        let mut changed = serde_json::to_value(&request)?;
        changed.as_object_mut().unwrap().remove(field);
        assert!(decode_courier_request_data(&serde_json::to_vec(&changed)?).is_err());
        let text = String::from_utf8(bytes.clone())?;
        let value = serde_json::to_string(&serde_json::to_value(&request)?[field])?;
        let duplicate = text.replacen("{", &format!("{{{field:?}:{value},"), 1);
        assert_ne!(duplicate, text);
        assert!(decode_courier_request_data(duplicate.as_bytes()).is_err());
    }
    let mut changed = serde_json::to_value(&request)?;
    changed["kind"] = json!("scheduled_backup_courier_v2");
    assert!(decode_courier_request_data(&serde_json::to_vec(&changed)?).is_err());
    for field in ["intent", "pending", "receiver_challenge"] {
        let mut changed = serde_json::to_value(&request)?;
        changed[field] = serde_json::to_value(Digest::new(field.as_bytes()))?;
        let changed = serde_json::to_vec(&changed)?;
        decode_courier_request_data(&changed)?;
        assert_ne!(courier_request_commitment_data(&changed)?, commitment);
        let mut invalid = serde_json::to_value(&request)?;
        invalid[field] = json!("SYNTHETIC_PRIVATE_VALUE_NEVER_FORMAT");
        let error = decode_courier_request_data(&serde_json::to_vec(&invalid)?)
            .err()
            .unwrap();
        assert!(!error.to_string().contains("SYNTHETIC_PRIVATE_VALUE"));
    }
    let mut unknown = serde_json::to_value(&request)?;
    unknown["private_unknown"] = json!("SYNTHETIC_PRIVATE_VALUE_NEVER_FORMAT");
    let error = decode_courier_request_data(&serde_json::to_vec(&unknown)?)
        .err()
        .unwrap();
    assert!(!error.to_string().contains("SYNTHETIC_PRIVATE_VALUE"));
    for invalid in [b"[]".as_slice(), b"null", b"{}", b"{", b""] {
        assert!(decode_courier_request_data(invalid).is_err());
    }
    assert!(decode_courier_request_data(&vec![b' '; MAX_DATA_BYTES + 1]).is_err());
    assert!(courier_request_commitment_data(&[]).is_err());
    assert!(courier_request_commitment_data(&vec![b' '; MAX_DATA_BYTES + 1]).is_err());
    let mut equivalent = bytes.clone();
    equivalent.push(b' ');
    assert!(decode_courier_request_data(&equivalent)? == request);
    assert_ne!(courier_request_commitment_data(&equivalent)?, commitment);
    Ok(())
}

#[test]
fn pending_receipt_binds_exact_received_wire_as_well_as_typed_reply_without_authority() -> Result<()>
{
    let mut f = fixture()?;
    let request = CourierRequestData {
        intent: Digest::new(b"synthetic intent"),
        pending: f.pending.digest_data()?,
        receiver_challenge: f.comparison.data.receiver_challenge.clone(),
        original: courier_original(),
    }
    .encode_data()?;
    f.comparison.data.courier_request = courier_request_commitment_data(&request)?;
    f.comparison.signature = f.issuer.sign(COMPARISON_PURPOSE, &f.comparison.data)?;
    let reply = f.reply();
    let wire = reply.encode_data()?;
    let receipt = IssuerPendingReceiptData::from_received_data(
        &request,
        &reply,
        &issuer_reply_wire_commitment_data(&wire)?,
    )?;
    receipt.require_exact_data(&request, &reply, &wire)?;
    let encoded = receipt.encode_data()?;
    assert!(encoded.len() < MAX_DATA_BYTES);
    assert!(decode_issuer_pending_receipt_data(&encoded)? == receipt);
    for field in [
        "courier_request",
        "comparison",
        "reply_wire",
        "issuer_page",
        "receiver_challenge",
    ] {
        let mut value = serde_json::to_value(&receipt)?;
        value[field] = serde_json::to_value(Digest::new(field.as_bytes()))?;
        let changed: IssuerPendingReceiptData = serde_json::from_value(value)?;
        assert!(changed.require_exact_data(&request, &reply, &wire).is_err());
    }
    // Typed-equivalent reply DATA is deliberately not the exact sent packet.
    let mut equivalent_json = serde_json::to_vec(&reply.comparison)?;
    equivalent_json.push(b' ');
    let different_wire = issuer_wire(&reply.issuer_page, &equivalent_json)?;
    assert!(decode_issuer_reply_data(&different_wire)? == reply);
    assert_ne!(wire, different_wire);
    assert!(
        receipt
            .require_exact_data(&request, &reply, &different_wire)
            .is_err()
    );
    let mut changed_request = request.clone();
    changed_request.push(b' ');
    assert!(
        decode_courier_request_data(&changed_request)? == decode_courier_request_data(&request)?
    );
    assert!(
        receipt
            .require_exact_data(&changed_request, &reply, &wire)
            .is_err()
    );
    let mut mixed = reply.clone();
    mixed.comparison.data.courier_request = Digest::new(b"other request");
    let reconstructed = IssuerPendingReceiptData::from_received_data(
        &request,
        &mixed,
        &issuer_reply_wire_commitment_data(&wire)?,
    )?;
    assert!(
        reconstructed
            .require_exact_data(&request, &mixed, &wire)
            .is_err()
    );
    let mut not_sent = reply.clone();
    not_sent.comparison.data.receiver_challenge = Digest::new(b"synthetic valid but unsent reply");
    not_sent.comparison.signature = f
        .issuer
        .sign(COMPARISON_PURPOSE, &not_sent.comparison.data)?;
    let mixed_wire = IssuerPendingReceiptData::from_received_data(
        &request,
        &not_sent,
        &issuer_reply_wire_commitment_data(&wire)?,
    )?;
    assert!(
        mixed_wire
            .require_exact_data(&request, &not_sent, &wire)
            .is_err()
    );
    assert_ne!(
        issuer_reply_wire_commitment_data(b"synthetic bounded input")?,
        courier_request_commitment_data(b"synthetic bounded input")?
    );
    Ok(())
}

#[test]
fn pending_receipt_codec_is_closed_bounded_and_never_retains_foreign_error_text() -> Result<()> {
    let f = fixture()?;
    let wire = f.reply().encode_data()?;
    let receipt = IssuerPendingReceiptData::from_received_data(
        b"synthetic request bytes",
        &f.reply(),
        &issuer_reply_wire_commitment_data(&wire)?,
    )?;
    let bytes = receipt.encode_data()?;
    assert_eq!(bytes, format!(
        "{{\"kind\":\"issuer_pending_receipt_v1\",\"courier_request\":{},\"comparison\":{},\"reply_wire\":{},\"issuer_page\":{},\"receiver_challenge\":{}}}",
        serde_json::to_string(&receipt.courier_request)?, serde_json::to_string(&receipt.comparison)?,
        serde_json::to_string(&receipt.reply_wire)?, serde_json::to_string(&receipt.issuer_page)?,
        serde_json::to_string(&receipt.receiver_challenge)?,
    ).as_bytes());
    assert!(decode_issuer_pending_receipt_data(&bytes)? == receipt);
    let text = String::from_utf8(bytes.clone())?;
    let original = serde_json::to_value(&receipt)?;
    for field in [
        "kind",
        "courier_request",
        "comparison",
        "reply_wire",
        "issuer_page",
        "receiver_challenge",
    ] {
        let value = serde_json::to_string(&original[field])?;
        let duplicate = text.replacen("{", &format!("{{{field:?}:{value},"), 1);
        assert_ne!(duplicate, text);
        assert!(decode_issuer_pending_receipt_data(duplicate.as_bytes()).is_err());
        let mut missing = original.clone();
        missing.as_object_mut().unwrap().remove(field);
        assert!(decode_issuer_pending_receipt_data(&serde_json::to_vec(&missing)?).is_err());
    }
    let mut unknown = original.clone();
    unknown["foreign"] = json!("SYNTHETIC_PRIVATE_VALUE_NEVER_FORMAT");
    let error = decode_issuer_pending_receipt_data(&serde_json::to_vec(&unknown)?)
        .err()
        .unwrap();
    assert!(!error.to_string().contains("SYNTHETIC_PRIVATE_VALUE"));
    let mut version = original;
    version["kind"] = json!("issuer_pending_receipt_v2");
    assert!(decode_issuer_pending_receipt_data(&serde_json::to_vec(&version)?).is_err());
    for bad in [b"[]".as_slice(), b"null", b"{}", b"{", b""] {
        assert!(decode_issuer_pending_receipt_data(bad).is_err());
    }
    assert!(decode_issuer_pending_receipt_data(&vec![b' '; MAX_DATA_BYTES + 1]).is_err());
    assert!(issuer_reply_wire_commitment_data(&[]).is_err());
    assert!(issuer_reply_wire_commitment_data(&vec![0; MAX_ISSUER_REPLY_BYTES + 1]).is_err());
    Ok(())
}

fn changed_capture_body(packet: &[u8], body: &[u8]) -> Vec<u8> {
    let mut changed = packet[..CAPTURE_PREFIX_BYTES].to_vec();
    changed[112..116].copy_from_slice(&u32::try_from(body.len()).unwrap().to_le_bytes());
    changed.extend_from_slice(body);
    changed
}

#[test]
fn capture_pending_projection_borrows_exact_wire_after_complete_strict_validation() -> Result<()> {
    let f = fixture()?;
    let packet = encode_capture_data(&f.pending, &image_frame_fixture_data())?;
    let canonical = &packet[CAPTURE_PREFIX_BYTES..];
    let mut body = vec![b'\n'];
    body.extend_from_slice(canonical);
    body.push(b' ');
    let retained = changed_capture_body(&packet, &body);
    let actual = capture_pending_wire_data(&retained)?;
    assert_eq!(actual, body);
    assert!(std::ptr::eq(
        actual.as_ptr(),
        retained[CAPTURE_PREFIX_BYTES..].as_ptr()
    ));
    assert_ne!(actual, serde_json::to_vec(&f.pending)?);
    for cut in 0..retained.len() {
        assert!(capture_pending_wire_data(&retained[..cut]).is_err());
    }
    let mut changed = retained.clone();
    changed[16] ^= 1;
    assert!(capture_pending_wire_data(&changed).is_err());
    let unknown = changed_capture_body(&packet, br#"{"data":{},"extra":true}"#);
    assert!(capture_pending_wire_data(&unknown).is_err());
    Ok(())
}

#[test]
fn capture_packet_codec_keeps_exact_pending_and_image_and_rejects_each_old_or_foreign_shape()
-> Result<()> {
    let f = fixture()?;
    let image = image_frame_fixture_data();
    let packet = encode_capture_data(&f.pending, &image)?;
    let decoded = decode_capture_data(&packet)?;
    assert!(decoded.pending == f.pending);
    assert_eq!(decoded.image, image);
    assert_eq!(
        packet.len(),
        CAPTURE_PREFIX_BYTES + serde_json::to_vec(&f.pending)?.len()
    );
    assert!(packet.len() <= MAX_CAPTURE_BYTES);
    let original: Value = serde_json::from_slice(&packet[CAPTURE_PREFIX_BYTES..])?;
    for pointer in ["", "/data"] {
        let mut changed = original.clone();
        *changed.pointer_mut(pointer).unwrap() = json!([]);
        assert!(
            decode_capture_data(&changed_capture_body(
                &packet,
                &serde_json::to_vec(&changed)?
            ))
            .is_err()
        );
        let mut changed = original.clone();
        changed.pointer_mut(pointer).unwrap()["extra"] =
            json!("SYNTHETIC_FOREIGN_VALUE_NEVER_FORMAT");
        let error = decode_capture_data(&changed_capture_body(
            &packet,
            &serde_json::to_vec(&changed)?,
        ))
        .err()
        .unwrap();
        assert!(!error.to_string().contains("SYNTHETIC_FOREIGN_VALUE"));
    }
    let text = String::from_utf8(packet[CAPTURE_PREFIX_BYTES..].to_vec())?;
    let duplicate = text.replacen("\"policy\":", "\"policy\":\"sha256:0000000000000000000000000000000000000000000000000000000000000000\",\"policy\":", 1);
    assert_ne!(duplicate, text);
    assert!(decode_capture_data(&changed_capture_body(&packet, duplicate.as_bytes())).is_err());
    let mut trailing_bits = f.pending.data.envelope.0.clone();
    trailing_bits.pop();
    trailing_bits.push('B');
    for invalid in [
        String::new(),
        "A".repeat(490),
        "A".repeat(492),
        format!("{}=", f.pending.data.envelope.0),
        trailing_bits,
        "+".repeat(491),
    ] {
        let mut changed = original.clone();
        changed["data"]["envelope"] = json!(invalid);
        assert!(
            decode_capture_data(&changed_capture_body(
                &packet,
                &serde_json::to_vec(&changed)?
            ))
            .is_err()
        );
    }
    assert!(decode_capture_data(&serde_json::to_vec(&f.pending)?).is_err());
    assert!(decode_capture_data(&image).is_err());
    assert!(decode_data(&packet).is_err());
    Ok(())
}

#[test]
fn capture_packet_binary_bound_order_reserved_flags_lengths_and_no_tail_are_closed() -> Result<()> {
    let f = fixture()?;
    let image = image_frame_fixture_data();
    let packet = encode_capture_data(&f.pending, &image)?;
    for cut in 0..CAPTURE_PREFIX_BYTES {
        assert!(decode_capture_data(&packet[..cut]).is_err());
    }
    for index in (0..16).chain([32, 33, 34, 47, 104, 111, 112, 115]) {
        let mut changed = packet.clone();
        changed[index] ^= 0x80;
        assert!(
            decode_capture_data(&changed).is_err(),
            "fixed capture byte {index}"
        );
    }
    let mut changed = packet.clone();
    changed[80..88].fill(0);
    assert!(decode_capture_data(&changed).is_err());
    let mut changed = packet.clone();
    changed.push(0);
    assert!(decode_capture_data(&changed).is_err());
    assert!(decode_capture_data(&vec![0; MAX_CAPTURE_BYTES + 1]).is_err());
    let mut changed = f.pending.clone();
    changed.data.controller_key = "X".repeat(MAX_DATA_BYTES + 1);
    assert!(encode_capture_data(&changed, &image).is_err());
    Ok(())
}

#[test]
fn live_controller_commitment_uses_the_existing_domain_actual_key_and_whole_incarnation()
-> Result<()> {
    let f = fixture()?;
    let process = f.certificate.data.process.clone();
    let key = f.controller.public();
    let expected = Digest::of(&("day2-scheduled-backup-controller-v1", &key, &process))?;
    assert_eq!(
        controller_process_commitment_data(&key, &process)?,
        expected
    );
    assert_ne!(
        controller_process_commitment_data(&f.issuer.public(), &process)?,
        expected
    );
    let mut changed = process.clone();
    changed.start_ticks += 1;
    assert_ne!(
        controller_process_commitment_data(&key, &changed)?,
        expected
    );
    let mut changed = process.clone();
    changed.process += 1;
    assert_ne!(
        controller_process_commitment_data(&key, &changed)?,
        expected
    );
    let mut changed = process.clone();
    changed.code = Digest::new(b"changed synthetic Controller executable");
    assert_ne!(
        controller_process_commitment_data(&key, &changed)?,
        expected
    );
    assert_ne!(
        Digest::of(&("day2-scheduled-backup-process-v1", &key, &process))?,
        expected
    );
    assert_ne!(Digest::of(&process)?, expected);
    Ok(())
}

fn courier_original() -> CourierOriginalData {
    CourierOriginalData {
        origin_ns: 1_000_000,
        sample_ns: 1_000_001,
        deadline_ns: 5_001_000_000,
    }
}

#[test]
fn courier_original_is_a_strict_bounded_map_not_a_native_clock() -> Result<()> {
    let data = courier_original();
    let valid = serde_json::to_value(&data)?;
    assert!(crate::json::decode::<CourierOriginalData>(&serde_json::to_vec(&valid)?)? == data);
    for wrong in [
        json!([1, 2, 3]),
        json!(null),
        json!(1),
        json!("interval"),
        json!({}),
        json!({"origin_ns":1,"sample_ns":1,"deadline_ns":1}),
        json!({"origin_ns":0,"sample_ns":0,"deadline_ns":0}),
        json!({"origin_ns":2,"sample_ns":1,"deadline_ns":3}),
        json!({"origin_ns":1,"sample_ns":3,"deadline_ns":2}),
        json!({"origin_ns":1,"sample_ns":2,"deadline_ns":5_000_000_002u64}),
    ] {
        assert!(crate::json::decode::<CourierOriginalData>(&serde_json::to_vec(&wrong)?).is_err());
    }
    for field in ["origin_ns", "sample_ns", "deadline_ns"] {
        let mut missing = valid.clone();
        missing.as_object_mut().unwrap().remove(field);
        assert!(
            crate::json::decode::<CourierOriginalData>(&serde_json::to_vec(&missing)?).is_err()
        );
        for wrong in [
            json!(-1),
            json!(1.5),
            json!("1"),
            json!(null),
            json!([]),
            json!({}),
        ] {
            let mut changed = valid.clone();
            changed[field] = wrong;
            assert!(
                crate::json::decode::<CourierOriginalData>(&serde_json::to_vec(&changed)?).is_err()
            );
        }
        let wire = serde_json::to_string(&data)?;
        let duplicate = wire.replacen("{", &format!("{{{field:?}:{},", valid[field]), 1);
        assert!(crate::json::decode::<CourierOriginalData>(duplicate.as_bytes()).is_err());
    }
    for bytes in [
        b"{\"origin_ns\":1,\"sample_ns\":2,\"deadline_ns\":18446744073709551616}".as_slice(),
        b"{\"origin_ns\":1,\"sample_ns\":2,\"deadline_ns\":3,\"unknown\":0}",
    ] {
        assert!(crate::json::decode::<CourierOriginalData>(bytes).is_err());
    }
    let edge = CourierOriginalData {
        origin_ns: u64::MAX - 5_000_000_000,
        sample_ns: u64::MAX - 1,
        deadline_ns: u64::MAX,
    };
    edge.validate_data()?;
    assert!(crate::json::decode::<CourierOriginalData>(&serde_json::to_vec(&edge)?)? == edge);
    Ok(())
}

#[test]
fn courier_original_shape_matches_an_independent_generated_interval_oracle() {
    // DATA shape only: no native clock, peer meet or refusal state is modeled.
    for replay in 0..2 {
        for origin in [0, 1, 10, u64::MAX - 5_000_000_000, u64::MAX - 1, u64::MAX] {
            for sample in [0, 1, 10, u64::MAX - 1, u64::MAX] {
                for deadline in [0, 1, 10, 5_000_000_000, 5_000_000_001, u64::MAX] {
                    let expected = origin <= sample
                        && sample < deadline
                        && deadline > origin
                        && u128::from(deadline) - u128::from(origin) <= 5_000_000_000;
                    let actual = CourierOriginalData {
                        origin_ns: origin,
                        sample_ns: sample,
                        deadline_ns: deadline,
                    };
                    assert_eq!(
                        actual.validate_data().is_ok(),
                        expected,
                        "DATA replay {replay}"
                    );
                }
            }
        }
    }
}

#[test]
fn courier_request_keeps_its_existing_raw_bound_and_requires_the_original_interval() -> Result<()> {
    let request = CourierRequestData {
        intent: Digest::new(b"interval intent DATA"),
        pending: Digest::new(b"interval pending DATA"),
        receiver_challenge: Digest::new(b"interval challenge DATA"),
        original: courier_original(),
    };
    let wire = request.encode_data()?;
    let mut exact = wire.clone();
    exact.resize(MAX_DATA_BYTES, b' ');
    assert!(decode_courier_request_data(&exact)? == request);
    exact.push(b' ');
    assert!(decode_courier_request_data(&exact).is_err());
    let mut old = serde_json::to_value(&request)?;
    old.as_object_mut().unwrap().remove("original");
    assert!(decode_courier_request_data(&serde_json::to_vec(&old)?).is_err());
    let mut changed = request.clone();
    changed.original.sample_ns += 1;
    assert_ne!(
        courier_request_commitment_data(&wire)?,
        courier_request_commitment_data(&changed.encode_data()?)?
    );
    changed.original.deadline_ns = changed.original.sample_ns;
    assert!(changed.encode_data().is_err());
    Ok(())
}

// Synthetic signed comparison DATA only. These helpers construct no native
// process/original, authenticated requester, page, source or receiving owner.
fn courier_actor_data(process: &ProcessData) -> CourierActorData {
    let namespace = |name: &str| {
        let (device, inode) = process.namespaces[name];
        CourierNamespaceData { device, inode }
    };
    CourierActorData {
        code: process.code.clone(),
        start_ticks: process.start_ticks,
        boot: process.boot.clone(),
        namespaces: CourierNamespaceCatalogData {
            cgroup: namespace("cgroup"),
            mnt: namespace("mnt"),
            pid: namespace("pid"),
            time: namespace("time"),
            time_for_children: namespace("time_for_children"),
            user: namespace("user"),
        },
    }
}

fn courier_ready_fixture() -> Result<(Fixture, SignedCourierReadyData, Vec<u8>)> {
    let mut f = fixture()?;
    for process in [
        &mut f.certificate.data.process,
        &mut f.certificate.data.provisioner,
    ] {
        process.boot = "01234567-89ab-cdef-0123-456789abcdef".into();
    }
    f.certificate.signature = f.root.sign("issuer-birth", &f.certificate.data)?;
    let mut job_original = courier_original();
    // Leave room for a strictly wider but still shape-valid signed deadline.
    // Request binding must reject it independently of the five-second cap.
    job_original.deadline_ns -= 1_000_000_000;
    let request = CourierRequestData {
        intent: Digest::new(b"synthetic ready intent"),
        pending: Digest::new(b"synthetic ready pending"),
        receiver_challenge: Digest::new(b"synthetic ready receiver"),
        original: job_original,
    };
    let wire = request.encode_data()?;
    let issuer = courier_actor_data(&f.certificate.data.process);
    let mut job = issuer.clone();
    job.code = f
        .policy
        .scheduled_backup
        .as_ref()
        .unwrap()
        .executable
        .clone();
    job.start_ticks += 100;
    job.namespaces.pid.inode += 1;
    job.namespaces.mnt.inode += 2;
    job.namespaces.cgroup.inode += 3;
    let root = |inode| super::super::PidfsComparisonData {
        device: 7,
        inode,
        boot: issuer.boot.clone(),
    };
    let data = CourierReadyData {
        policy: f.policy.digest()?,
        issuer_generation: f.certificate.digest()?,
        courier_request: courier_request_commitment_data(&wire)?,
        intent: request.intent,
        pending: request.pending,
        receiver_challenge: request.receiver_challenge,
        issuer_challenge: Digest::new(b"synthetic ready issuer"),
        issuer_self: root(31),
        job_message: root(41),
        job_connection: root(41),
        issuer,
        job,
        job_original: request.original,
        issuer_original: CourierOriginalData {
            origin_ns: 1_000_002,
            sample_ns: 1_000_003,
            deadline_ns: 5_001_000_000,
        },
    };
    let signature = f.issuer.sign(COURIER_READY_PURPOSE, &data)?;
    let signed = SignedCourierReadyData {
        certificate: f.certificate.clone(),
        data,
        signature,
    };
    Ok((f, signed, wire))
}

#[test]
fn courier_ready_signing_shape_is_not_a_signature_or_a_receiver_shortcut() -> Result<()> {
    let (f, mut held, request) = courier_ready_fixture()?;
    held.signature.clear();
    held.validate_signing_data()?;
    assert!(held.encode_data().is_err());
    assert!(
        held.verify_data(&f.policy, &f.certificate.digest()?, &request)
            .is_err()
    );
    for which in [
        "generation",
        "policy",
        "certificate_signature",
        "issuer_namespace",
        "interval",
    ] {
        let mut changed = held.clone();
        match which {
            "generation" => changed.data.issuer_generation = Digest::new(b"other generation"),
            "policy" => changed.data.policy = Digest::new(b"other policy"),
            "certificate_signature" => changed.certificate.signature.clear(),
            "issuer_namespace" => changed.data.issuer.namespaces.time.inode += 1,
            "interval" => {
                changed.data.issuer_original.sample_ns = changed.data.issuer_original.deadline_ns
            }
            _ => unreachable!(),
        }
        assert!(
            changed.validate_signing_data().is_err(),
            "unsigned shape accepted {which}"
        );
    }
    held.signature = f.issuer.sign(COURIER_READY_PURPOSE, &held.data)?;
    let wire = held.encode_data()?;
    decode_courier_ready_data(&wire)?.verify_data(&f.policy, &f.certificate.digest()?, &request)?;
    Ok(())
}

#[test]
fn courier_ready_codec_has_one_fixed_purpose_and_no_native_witness() -> Result<()> {
    let (f, signed, request) = courier_ready_fixture()?;
    let wire = signed.encode_data()?;
    let decoded = decode_courier_ready_data(&wire)?;
    assert!(decoded == signed);
    decoded.verify_data(&f.policy, &f.certificate.digest()?, &request)?;
    let value: Value = crate::json::decode(&wire)?;
    assert_eq!(value["kind"], COURIER_READY_KIND);
    assert!(value["data"]["issuer"].get("process").is_none());
    assert!(value["data"]["job"].get("process").is_none());
    assert_ne!(
        signed.data.issuer.namespaces.pid.inode,
        signed.data.job.namespaces.pid.inode
    );
    assert_ne!(
        signed.data.issuer.namespaces.mnt.inode,
        signed.data.job.namespaces.mnt.inode
    );
    assert_ne!(
        signed.data.issuer.namespaces.cgroup.inode,
        signed.data.job.namespaces.cgroup.inode
    );
    let mut wrong = signed.clone();
    wrong.signature = f.issuer.sign("another-fixed-purpose", &wrong.data)?;
    assert!(
        wrong
            .verify_data(&f.policy, &f.certificate.digest()?, &request)
            .is_err()
    );
    assert!(
        signed
            .verify_data(&f.policy, &Digest::new(b"other held generation"), &request)
            .is_err()
    );
    let mut wrong = signed.clone();
    wrong.signature = URL_SAFE_NO_PAD.encode([0_u8; 64]);
    wrong.encode_data()?;
    assert_eq!(
        wrong
            .verify_data(&f.policy, &f.certificate.digest()?, &request)
            .unwrap_err()
            .to_string(),
        "backup_courier_ready_signature_refused"
    );
    Ok(())
}

#[test]
fn courier_ready_requires_the_complete_decoded_request_not_just_its_hash() -> Result<()> {
    let (f, signed, request) = courier_ready_fixture()?;
    for field in [
        "intent",
        "pending",
        "receiver_challenge",
        "courier_request",
        "job_origin",
        "job_sample",
        "job_deadline",
    ] {
        let mut changed = signed.clone();
        match field {
            "intent" => changed.data.intent = Digest::new(b"other intent"),
            "pending" => changed.data.pending = Digest::new(b"other pending"),
            "receiver_challenge" => {
                changed.data.receiver_challenge = Digest::new(b"other receiver")
            }
            "courier_request" => changed.data.courier_request = Digest::new(b"other wire"),
            "job_origin" => changed.data.job_original.origin_ns -= 1,
            "job_sample" => changed.data.job_original.sample_ns += 1,
            "job_deadline" => changed.data.job_original.deadline_ns += 1,
            _ => unreachable!(),
        }
        changed.signature = f.issuer.sign(COURIER_READY_PURPOSE, &changed.data)?;
        changed.encode_data()?;
        verify(
            &changed.certificate.data.public_key,
            COURIER_READY_PURPOSE,
            &changed.data,
            &changed.signature,
        )?;
        assert!(
            changed
                .verify_data(&f.policy, &f.certificate.digest()?, &request)
                .is_err(),
            "{field}"
        );
    }
    let mut missing = serde_json::to_value(decode_courier_request_data(&request)?)?;
    missing.as_object_mut().unwrap().remove("original");
    for malformed in [
        b"not-json".to_vec(),
        b"[]".to_vec(),
        serde_json::to_vec(&missing)?,
    ] {
        let mut changed = signed.clone();
        changed.data.courier_request = courier_request_commitment_data(&malformed)?;
        changed.signature = f.issuer.sign(COURIER_READY_PURPOSE, &changed.data)?;
        changed.encode_data()?;
        verify(
            &changed.certificate.data.public_key,
            COURIER_READY_PURPOSE,
            &changed.data,
            &changed.signature,
        )?;
        assert!(
            changed
                .verify_data(&f.policy, &f.certificate.digest()?, &malformed)
                .is_err()
        );
    }
    let mut alias = request.clone();
    alias.push(b' ');
    assert!(decode_courier_request_data(&alias)? == decode_courier_request_data(&request)?);
    assert!(
        signed
            .verify_data(&f.policy, &f.certificate.digest()?, &alias)
            .is_err()
    );
    let mut changed = signed.clone();
    changed.data.courier_request = courier_request_commitment_data(&alias)?;
    changed.signature = f.issuer.sign(COURIER_READY_PURPOSE, &changed.data)?;
    // DATA verification accepts only when the independently supplied frozen raw
    // bytes match. It does not choose which request a native holder retained.
    changed.verify_data(&f.policy, &f.certificate.digest()?, &alias)?;
    Ok(())
}

#[test]
fn courier_ready_revalidates_constructed_data_and_independent_root_selection() -> Result<()> {
    let (f, signed, request) = courier_ready_fixture()?;
    for which in [
        "issuer_interval",
        "clock_namespace",
        "empty_inode",
        "reflected_nonce",
        "job_code",
    ] {
        let mut changed = signed.clone();
        match which {
            "issuer_interval" => {
                changed.data.issuer_original.deadline_ns =
                    changed.data.issuer_original.origin_ns + 5_000_000_001
            }
            "clock_namespace" => changed.data.job.namespaces.time.inode += 1,
            "empty_inode" => changed.data.issuer_self.inode = 0,
            "reflected_nonce" => {
                changed.data.issuer_challenge = changed.data.receiver_challenge.clone()
            }
            "job_code" => changed.data.job.code = Digest::new(b"unselected executable"),
            _ => unreachable!(),
        }
        changed.signature = f.issuer.sign(COURIER_READY_PURPOSE, &changed.data)?;
        // All signatures remain real synthetic signatures. Rejection must not
        // rely on the raw decoder or merely on a bad signature.
        verify(
            &changed.certificate.data.public_key,
            COURIER_READY_PURPOSE,
            &changed.data,
            &changed.signature,
        )?;
        assert!(
            changed
                .verify_data(&f.policy, &f.certificate.digest()?, &request)
                .is_err(),
            "{which}"
        );
    }
    let rogue = KeyOwner::generate()?;
    let mut changed = signed.clone();
    changed.certificate.signature = rogue.sign("issuer-birth", &changed.certificate.data)?;
    changed.data.issuer_generation = changed.certificate.digest()?;
    changed.signature = f.issuer.sign(COURIER_READY_PURPOSE, &changed.data)?;
    changed.encode_data()?;
    assert_eq!(
        changed
            .verify_data(&f.policy, &changed.certificate.digest()?, &request)
            .unwrap_err()
            .to_string(),
        "backup_courier_ready_root_refused"
    );
    let mut changed = signed.clone();
    changed.data.issuer.code = Digest::new(b"wrong certificate subject");
    changed.signature = f.issuer.sign(COURIER_READY_PURPOSE, &changed.data)?;
    assert!(
        changed
            .verify_data(&f.policy, &f.certificate.digest()?, &request)
            .is_err()
    );
    let mut changed = signed.clone();
    changed.certificate.data.nonce = Digest::new(b"different actual generation DATA");
    changed.certificate.signature = f.root.sign("issuer-birth", &changed.certificate.data)?;
    changed.data.issuer_generation = changed.certificate.digest()?;
    changed.signature = f.issuer.sign(COURIER_READY_PURPOSE, &changed.data)?;
    changed.encode_data()?;
    assert!(
        changed
            .verify_data(&f.policy, &f.certificate.digest()?, &request)
            .is_err()
    );
    // Changing both synthetic DATA expectations can pass comparison only. This
    // establishes no native generation, actor, clock or permission.
    changed.verify_data(&f.policy, &changed.certificate.digest()?, &request)?;
    Ok(())
}

fn courier_ready_record_fields() -> Vec<(&'static str, Vec<&'static str>)> {
    let mut records = vec![
        ("", vec!["kind", "certificate", "data", "signature"]),
        ("/certificate", vec!["data", "signature"]),
        (
            "/certificate/data",
            vec![
                "policy",
                "root_version",
                "nonce",
                "public_key",
                "process",
                "provisioner",
            ],
        ),
        (
            "/certificate/data/process",
            vec!["process", "start_ticks", "code", "boot", "namespaces"],
        ),
        (
            "/certificate/data/provisioner",
            vec!["process", "start_ticks", "code", "boot", "namespaces"],
        ),
        (
            "/data",
            vec![
                "policy",
                "issuer_generation",
                "courier_request",
                "intent",
                "pending",
                "receiver_challenge",
                "issuer_challenge",
                "issuer_self",
                "issuer",
                "job_message",
                "job_connection",
                "job",
                "job_original",
                "issuer_original",
            ],
        ),
    ];
    for path in [
        "/data/issuer_self",
        "/data/job_message",
        "/data/job_connection",
    ] {
        records.push((path, vec!["device", "inode", "boot"]));
    }
    for path in ["/data/issuer", "/data/job"] {
        records.push((path, vec!["code", "start_ticks", "boot", "namespaces"]));
    }
    for path in [
        "/data/issuer/namespaces",
        "/data/job/namespaces",
        "/certificate/data/process/namespaces",
        "/certificate/data/provisioner/namespaces",
    ] {
        records.push((
            path,
            vec!["cgroup", "mnt", "pid", "time", "time_for_children", "user"],
        ));
    }
    for path in ["/data/job_original", "/data/issuer_original"] {
        records.push((path, vec!["origin_ns", "sample_ns", "deadline_ns"]));
    }
    records
}

fn duplicate_ready_key_wire(value: &Value, path: &[&str], key: &str) -> Result<String> {
    if path.is_empty() {
        let raw = serde_json::to_string(value)?;
        return Ok(raw.replacen(
            '{',
            &format!("{{{key:?}:{},", serde_json::to_string(&value[key])?),
            1,
        ));
    }
    let object = value.as_object().unwrap();
    let mut entries = Vec::new();
    for (name, child) in object {
        let raw = if name == path[0] {
            duplicate_ready_key_wire(child, &path[1..], key)?
        } else {
            serde_json::to_string(child)?
        };
        entries.push(format!("{}:{raw}", serde_json::to_string(name)?));
    }
    Ok(format!("{{{}}}", entries.join(",")))
}

#[test]
fn courier_ready_rejects_nested_alias_missing_unknown_and_duplicate_maps() -> Result<()> {
    let (_, signed, _) = courier_ready_fixture()?;
    let value = serde_json::to_value(&signed)?;
    for (path, fields) in courier_ready_record_fields() {
        for field in &fields {
            let mut changed = value.clone();
            changed
                .pointer_mut(path)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .remove(*field);
            assert!(
                decode_courier_ready_data(&serde_json::to_vec(&changed)?).is_err(),
                "missing {path}/{field}"
            );
            let segments = path
                .trim_start_matches('/')
                .split('/')
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>();
            assert!(
                decode_courier_ready_data(
                    duplicate_ready_key_wire(&value, &segments, field)?.as_bytes()
                )
                .is_err(),
                "duplicate {path}/{field}"
            );
        }
        let mut changed = value.clone();
        changed
            .pointer_mut(path)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert("unexpected".into(), json!(true));
        assert!(
            decode_courier_ready_data(&serde_json::to_vec(&changed)?).is_err(),
            "unknown {path}"
        );
        // Correct declaration-order sequence aliases for the legacy certificate
        // would deserialize successfully without the actual nested-map guard.
        if !path.ends_with("/namespaces") {
            let mut changed = value.clone();
            let alias = fields
                .iter()
                .map(|key| value.pointer(path).unwrap()[*key].clone())
                .collect();
            *changed.pointer_mut(path).unwrap() = Value::Array(alias);
            assert!(
                decode_courier_ready_data(&serde_json::to_vec(&changed)?).is_err(),
                "sequence {path}"
            );
        }
    }
    for actor in ["issuer", "job"] {
        for name in ["cgroup", "mnt", "pid", "time", "time_for_children", "user"] {
            let path = format!("/data/{actor}/namespaces/{name}");
            for field in ["device", "inode"] {
                let mut changed = value.clone();
                changed
                    .pointer_mut(&path)
                    .unwrap()
                    .as_object_mut()
                    .unwrap()
                    .remove(field);
                assert!(decode_courier_ready_data(&serde_json::to_vec(&changed)?).is_err());
                let segments = path.trim_start_matches('/').split('/').collect::<Vec<_>>();
                assert!(
                    decode_courier_ready_data(
                        duplicate_ready_key_wire(&value, &segments, field)?.as_bytes()
                    )
                    .is_err()
                );
            }
            for wrong in [json!([7, 9]), json!({"device":7,"inode":0}), Value::Null] {
                let mut changed = value.clone();
                *changed.pointer_mut(&path).unwrap() = wrong;
                assert!(decode_courier_ready_data(&serde_json::to_vec(&changed)?).is_err());
            }
        }
    }
    Ok(())
}

#[test]
fn courier_ready_field_types_and_canonical_spellings_are_closed() -> Result<()> {
    let (_, signed, _) = courier_ready_fixture()?;
    let value = serde_json::to_value(&signed)?;
    for wrong in [json!("another_ready_kind"), json!(1), json!(null)] {
        let mut changed = value.clone();
        changed["kind"] = wrong;
        assert!(decode_courier_ready_data(&serde_json::to_vec(&changed)?).is_err());
    }
    for path in [
        "/data/issuer/code",
        "/data/job/code",
        "/data/policy",
        "/data/issuer_generation",
        "/data/courier_request",
        "/data/intent",
        "/data/pending",
        "/data/receiver_challenge",
        "/data/issuer_challenge",
    ] {
        for wrong in [json!("sha256:ABC"), json!([]), json!(null), json!(42)] {
            let mut changed = value.clone();
            *changed.pointer_mut(path).unwrap() = wrong;
            assert!(decode_courier_ready_data(&serde_json::to_vec(&changed)?).is_err());
        }
    }
    for path in [
        "/data/issuer/start_ticks",
        "/data/job/start_ticks",
        "/data/job_original/origin_ns",
        "/data/job_original/sample_ns",
        "/data/job_original/deadline_ns",
        "/data/issuer_original/origin_ns",
        "/data/issuer_original/sample_ns",
        "/data/issuer_original/deadline_ns",
        "/data/issuer_self/device",
        "/data/issuer_self/inode",
        "/data/job_message/device",
        "/data/job_connection/inode",
    ] {
        for wrong in [
            json!(-1),
            json!(1.5),
            json!("1"),
            json!(null),
            json!([]),
            json!({}),
        ] {
            let mut changed = value.clone();
            *changed.pointer_mut(path).unwrap() = wrong;
            assert!(decode_courier_ready_data(&serde_json::to_vec(&changed)?).is_err());
        }
    }
    for path in [
        "/signature",
        "/certificate/signature",
        "/certificate/data/public_key",
    ] {
        for wrong in [json!("bad"), json!("=".repeat(86)), json!([]), json!(null)] {
            let mut changed = value.clone();
            *changed.pointer_mut(path).unwrap() = wrong;
            assert!(decode_courier_ready_data(&serde_json::to_vec(&changed)?).is_err());
        }
    }
    for path in [
        "/data/issuer/boot",
        "/data/job/boot",
        "/data/issuer_self/boot",
        "/certificate/data/process/boot",
        "/certificate/data/provisioner/boot",
    ] {
        for wrong in [
            json!("synthetic-boot"),
            json!("01234567-89AB-cdef-0123-456789abcdef"),
            json!(null),
        ] {
            let mut changed = value.clone();
            *changed.pointer_mut(path).unwrap() = wrong;
            assert!(decode_courier_ready_data(&serde_json::to_vec(&changed)?).is_err());
        }
    }
    for wrong in [
        "projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/01",
        "x",
        &"x".repeat(513),
    ] {
        let mut changed = value.clone();
        changed["certificate"]["data"]["root_version"] = json!(wrong);
        assert!(decode_courier_ready_data(&serde_json::to_vec(&changed)?).is_err());
    }
    let mut extra_pid = value.clone();
    extra_pid["data"]["job"]["process"] = json!(1);
    assert!(decode_courier_ready_data(&serde_json::to_vec(&extra_pid)?).is_err());
    Ok(())
}

#[test]
fn courier_ready_whole_wire_and_canonical_signature_frame_have_separate_bounds() -> Result<()> {
    let (f, signed, request) = courier_ready_fixture()?;
    assert_eq!(MAX_COURIER_READY_BYTES, 8192);
    assert_eq!(MAX_DATA_BYTES, 1024);
    let mut wire = signed.encode_data()?;
    wire.resize(MAX_COURIER_READY_BYTES, b' ');
    let decoded = decode_courier_ready_data(&wire)?;
    decoded.verify_data(&f.policy, &f.certificate.digest()?, &request)?;
    wire.push(b' ');
    assert!(decode_courier_ready_data(&wire).is_err());
    for bad in [b"".as_slice(), b"[]", b"null", b"{", b"1"] {
        assert!(decode_courier_ready_data(bad).is_err());
    }
    let actual = courier_ready_signature_frame_data(&signed.data)?;
    assert_eq!(
        actual,
        serde_json::to_vec(&(
            "day2-native-enrollment-v1",
            COURIER_READY_PURPOSE,
            &signed.data
        ))?
    );
    // Frame construction is the existing bounded implementation, not a new
    // signer port. Its valid fixed schema is much smaller than the wire cap.
    assert!(actual.len() < MAX_COURIER_READY_BYTES);
    Ok(())
}

#[test]
fn courier_ready_full_width_profile_fits_without_truncation() -> Result<()> {
    let (mut f, mut signed, _) = courier_ready_fixture()?;
    let part = "a".repeat(63);
    let version = format!(
        "projects/{part}/locations/{part}/keyRings/{part}/cryptoKeys/{part}/cryptoKeyVersions/{}",
        u64::MAX
    );
    f.policy.root.version = version.clone();
    let policy = f.policy.digest()?;
    signed.certificate.data.policy = policy.clone();
    signed.certificate.data.root_version = version.clone();
    for process in [
        &mut signed.certificate.data.process,
        &mut signed.certificate.data.provisioner,
    ] {
        process.process = u32::MAX;
        process.start_ticks = u64::MAX;
        for namespace in process.namespaces.values_mut() {
            *namespace = (u64::MAX, u64::MAX);
        }
    }
    signed.certificate.signature = f.root.sign("issuer-birth", &signed.certificate.data)?;
    signed.data.policy = policy;
    signed.data.issuer_generation = signed.certificate.digest()?;
    signed.data.issuer = courier_actor_data(&signed.certificate.data.process);
    signed.data.job.start_ticks = u64::MAX;
    for namespace in [
        &mut signed.data.job.namespaces.cgroup,
        &mut signed.data.job.namespaces.mnt,
        &mut signed.data.job.namespaces.pid,
        &mut signed.data.job.namespaces.time,
        &mut signed.data.job.namespaces.time_for_children,
        &mut signed.data.job.namespaces.user,
    ] {
        namespace.device = u64::MAX;
        namespace.inode = u64::MAX;
    }
    for root in [
        &mut signed.data.issuer_self,
        &mut signed.data.job_message,
        &mut signed.data.job_connection,
    ] {
        root.device = u64::MAX;
        root.inode = u64::MAX;
    }
    let interval = CourierOriginalData {
        origin_ns: u64::MAX - 5_000_000_000,
        sample_ns: u64::MAX - 1,
        deadline_ns: u64::MAX,
    };
    signed.data.job_original = interval.clone();
    signed.data.issuer_original = interval.clone();
    let request = CourierRequestData {
        intent: signed.data.intent.clone(),
        pending: signed.data.pending.clone(),
        receiver_challenge: signed.data.receiver_challenge.clone(),
        original: interval,
    }
    .encode_data()?;
    signed.data.courier_request = courier_request_commitment_data(&request)?;
    signed.signature = f.issuer.sign(COURIER_READY_PURPOSE, &signed.data)?;
    let wire = signed.encode_data()?;
    let frame = courier_ready_signature_frame_data(&signed.data)?;
    // Independent width inventory: every allowed digest, UUID, namespace,
    // process integer, timestamp and signature is at its maximum wire width.
    // 4540 includes a conservative 512-byte ASCII KMS version; the real KMS
    // grammar above permits fewer. Neither cap is enlarged to fit the fixture.
    assert_eq!(wire.len(), 4540 - (512 - version.len()));
    assert_eq!(frame.len(), 2511);
    assert!(wire.len() < MAX_COURIER_READY_BYTES);
    assert!(frame.len() < MAX_COURIER_READY_BYTES);
    let decoded = decode_courier_ready_data(&wire)?;
    assert!(decoded == signed);
    decoded.verify_data(&f.policy, &signed.certificate.digest()?, &request)?;
    Ok(())
}

#[test]
fn courier_ready_generated_shape_cases_replay_twice_against_independent_expectations() -> Result<()>
{
    let (f, initial, request) = courier_ready_fixture()?;
    let generation = f.certificate.digest()?;
    let replay = |seed: u64| -> Result<Vec<(u8, bool, Vec<u8>)>> {
        let mut state = seed;
        let mut trace = Vec::new();
        for _ in 0..32 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            let cut = ((state >> 32) % 12) as u8;
            let mut signed = initial.clone();
            let expected = match cut {
                // Claimed PID/mount/cgroup namespaces can differ across actors;
                // the DATA shape must not invent cross-namespace PID equality.
                0 => {
                    signed.data.job.namespaces.pid.inode += 7;
                    true
                }
                1 => {
                    signed.data.job.namespaces.mnt.inode += 7;
                    true
                }
                2 => {
                    signed.data.job.namespaces.cgroup.inode += 7;
                    true
                }
                3 => {
                    signed.data.job.namespaces.time.inode += 7;
                    false
                }
                4 => {
                    signed.data.job.namespaces.time_for_children.device += 7;
                    false
                }
                5 => {
                    signed.data.job.namespaces.user.inode += 7;
                    false
                }
                6 => {
                    signed.data.job_message.inode += 7;
                    false
                }
                7 => {
                    signed.data.job_connection.boot = "11234567-89ab-cdef-0123-456789abcdef".into();
                    false
                }
                8 => {
                    signed.data.issuer_challenge = signed.data.receiver_challenge.clone();
                    false
                }
                9 => {
                    signed.data.issuer_original.sample_ns = signed.data.issuer_original.deadline_ns;
                    false
                }
                10 => {
                    signed.data.job_original.sample_ns += 1;
                    false
                }
                11 => {
                    signed.data.issuer_original.sample_ns += 1;
                    true
                }
                _ => unreachable!(),
            };
            signed.signature = f.issuer.sign(COURIER_READY_PURPOSE, &signed.data)?;
            // Deliberately serialize without encode_data, so negative histories
            // reach the real decoder/verification path with valid signatures.
            let wire = serde_json::to_vec(&signed)?;
            let actual = decode_courier_ready_data(&wire)
                .and_then(|decoded| decoded.verify_data(&f.policy, &generation, &request))
                .is_ok();
            assert_eq!(
                actual,
                expected,
                "seed={seed} step={} cut={cut}",
                trace.len()
            );
            trace.push((cut, actual, wire));
        }
        Ok(trace)
    };
    let mut covered = [false; 12];
    for seed in 0..32 {
        let first = replay(seed)?;
        let second = replay(seed)?;
        assert_eq!(first, second, "seed={seed}");
        for (cut, _, _) in first {
            covered[usize::from(cut)] = true;
        }
    }
    assert!(covered.into_iter().all(|seen| seen));
    Ok(())
}

fn resign_introduction(
    f: &Fixture,
    signed: &mut SignedIssuerControllerChallengeData,
) -> Result<()> {
    signed.data.comparison.signature = f
        .issuer
        .sign(COMPARISON_PURPOSE, &signed.data.comparison.data)?;
    signed.signature = f
        .issuer
        .sign(ISSUER_CONTROLLER_CHALLENGE_PURPOSE, &signed.data)?;
    Ok(())
}

#[test]
fn introduction_authenticates_every_fixed_byte_and_keeps_semantic_and_raw_commitments_distinct()
-> Result<()> {
    let f = fixture()?;
    let (request, signed) = issuer_challenge(&f)?;
    let local = ControllerChallengeLocalData {
        controller_process: signed.data.controller_process.clone(),
        intent: signed.data.intent.clone(),
        pending: signed.data.pending.clone(),
    };
    let wire = signed.encode_data()?;
    signed.verify_for_controller_data(&f.policy, &f.certificate, &local)?;
    signed.require_source_page_data(&f.pending.data.envelope)?;
    assert_eq!(&wire[16..48], &digest_wire_data(&signed.data.issuer)?);
    assert_eq!(digest_from_wire_data(&wire[16..48])?, signed.data.issuer);
    assert_ne!(Digest::new(&wire[16..48]), signed.data.issuer);
    assert_eq!(
        &wire[464..528],
        &signature_wire_data(&signed.data.comparison.signature)?
    );
    assert_eq!(&wire[528..896], &signed.data.issuer_page.bytes_data()?);
    assert_eq!(&wire[896..960], &signature_wire_data(&signed.signature)?);
    let commitment = issuer_introduction_commitment_data(&wire)?;
    assert_ne!(commitment, signed.data.comparison.digest_data()?);
    assert_ne!(
        signed.data.comparison.digest_data()?,
        signed.data.comparison.data.issuer_page
    );
    // Every byte is either strict shape/coherence or covered by the full outer
    // signature, including the complete INNER signature and exact page.
    for index in 16..wire.len() {
        let mut changed = wire.clone();
        changed[index] ^= 1;
        if let Ok(decoded) = decode_issuer_controller_challenge_data(&changed) {
            assert!(
                decoded
                    .verify_for_controller_data(&f.policy, &f.certificate, &local)
                    .is_err(),
                "unsigned byte {index}"
            );
        }
    }
    let mut changed = signed.clone();
    changed.data.issuer_challenge = Digest::new(b"different introduced nonce");
    resign_introduction(&f, &mut changed)?;
    changed.require_request_data(&request)?;
    assert_ne!(
        issuer_introduction_commitment_data(&changed.encode_data()?)?,
        commitment
    );
    assert!(issuer_introduction_commitment_data(&serde_json::to_vec(&signed)?).is_err());
    Ok(())
}

#[test]
fn correctly_resigned_introduction_cannot_change_actual_source_binding_or_reuse_its_page()
-> Result<()> {
    let f = fixture()?;
    let (_, signed) = issuer_challenge(&f)?;
    let local = ControllerChallengeLocalData {
        controller_process: signed.data.controller_process.clone(),
        intent: signed.data.intent.clone(),
        pending: signed.data.pending.clone(),
    };
    // Both signatures can be genuine while the inner comparison disagrees
    // with the authenticated outer statement. Each shared field must agree.
    for (index, field) in [
        "issuer",
        "policy",
        "pending",
        "courier_request",
        "receiver_challenge",
        "issuer_page",
    ]
    .into_iter()
    .enumerate()
    {
        let mut changed = signed.clone();
        let replacement = Digest::new(field.as_bytes());
        let mut value = serde_json::to_value(&changed.data.comparison.data)?;
        value[field] = serde_json::to_value(&replacement)?;
        changed.data.comparison.data = serde_json::from_value(value)?;
        resign_introduction(&f, &mut changed)?;
        verify(
            &f.issuer.public(),
            COMPARISON_PURPOSE,
            &changed.data.comparison.data,
            &changed.data.comparison.signature,
        )?;
        verify(
            &f.issuer.public(),
            ISSUER_CONTROLLER_CHALLENGE_PURPOSE,
            &changed.data,
            &changed.signature,
        )?;
        assert!(
            changed.encode_data().is_err(),
            "inner/outer coherence {field}"
        );
        assert!(
            changed
                .verify_for_controller_data(&f.policy, &f.certificate, &local)
                .is_err(),
            "signed mismatch {field}"
        );
        let mut raw = signed.encode_data()?;
        let start = 16 + (8 + index) * 32;
        raw[start..start + 32].copy_from_slice(&digest_wire_data(&replacement)?);
        raw[464..528].copy_from_slice(&signature_wire_data(&changed.data.comparison.signature)?);
        raw[896..960].copy_from_slice(&signature_wire_data(&changed.signature)?);
        assert!(
            decode_issuer_controller_challenge_data(&raw).is_err(),
            "wire mismatch {field}"
        );
    }
    for index in 0..COMPLETION_HEADER_BYTES {
        let mut changed = signed.clone();
        let mut page = changed.data.issuer_page.bytes_data()?;
        page[index] ^= 1;
        changed.data.issuer_page = EnvelopeData::from_bytes_data(page);
        changed.data.comparison.data.issuer_page =
            changed.data.issuer_page.issuer_reply_digest_data()?;
        resign_introduction(&f, &mut changed)?;
        changed.verify_for_controller_data(&f.policy, &f.certificate, &local)?;
        assert!(
            changed
                .require_source_page_data(&f.pending.data.envelope)
                .is_err(),
            "self-selected header {index}"
        );
    }
    let mut reused = signed.clone();
    reused.data.issuer_page = f.pending.data.envelope.clone();
    reused.data.comparison.data.issuer_page = reused.data.issuer_page.issuer_reply_digest_data()?;
    resign_introduction(&f, &mut reused)?;
    reused.verify_for_controller_data(&f.policy, &f.certificate, &local)?;
    assert!(
        reused
            .require_source_page_data(&f.pending.data.envelope)
            .is_err()
    );
    // Re-signing only the outer statement cannot authenticate a foreign inner signer.
    let mut foreign = signed.clone();
    foreign.data.comparison.signature = f
        .controller
        .sign(COMPARISON_PURPOSE, &foreign.data.comparison.data)?;
    foreign.signature = f
        .issuer
        .sign(ISSUER_CONTROLLER_CHALLENGE_PURPOSE, &foreign.data)?;
    assert!(
        foreign
            .verify_for_controller_data(&f.policy, &f.certificate, &local)
            .is_err()
    );
    Ok(())
}

#[test]
fn fixed_controller_descriptor_covers_all_ten_fields_and_prior_exact_introduction() -> Result<()> {
    let f = fixture()?;
    let (_, intro) = issuer_challenge(&f)?;
    let introduced = intro.encode_data()?;
    let intent = b"synthetic raw source intent";
    let pending = serde_json::to_vec(&f.pending)?;
    let mut signed = controller_descriptor(&f.controller, intent, &pending)?;
    signed.data.issuer_introduction = issuer_introduction_commitment_data(&introduced)?;
    signed.signature = f
        .controller
        .sign(CONTROLLER_RESPONSE_PURPOSE, &signed.data)?;
    let wire = encode_controller_response_data(intent, &pending, &signed)?;
    let received = decode_controller_response_data(&wire)?;
    assert_eq!(
        received.signed.data.issuer_introduction,
        issuer_introduction_commitment_data(&introduced)?
    );
    assert_ne!(
        received.signed.data.issuer_challenge,
        received.signed.data.issuer_introduction
    );
    let descriptor = encode_controller_descriptor_data(&signed)?;
    assert_eq!(descriptor.len(), 400);
    for index in 0..16 {
        let mut changed = descriptor.clone();
        changed[index] ^= 1;
        assert!(decode_controller_descriptor_data(&changed).is_err());
    }
    for index in 0..10 {
        let mut changed = descriptor.clone();
        changed[16 + index * 32] ^= 1;
        let decoded = decode_controller_descriptor_data(&changed)?;
        assert!(
            verify(
                &f.controller.public(),
                CONTROLLER_RESPONSE_PURPOSE,
                &decoded.data,
                &decoded.signature
            )
            .is_err(),
            "unsigned descriptor field {index}"
        );
        assert!(decoded.data != signed.data);
    }
    let mut forged = signed.clone();
    forged.data.issuer_introduction = Digest::new(b"another exact introduction");
    forged.signature = f
        .controller
        .sign(CONTROLLER_RESPONSE_PURPOSE, &forged.data)?;
    let forged_wire = encode_controller_response_data(intent, &pending, &forged)?;
    let well_formed = decode_controller_response_data(&forged_wire)?;
    verify(
        &f.controller.public(),
        CONTROLLER_RESPONSE_PURPOSE,
        &well_formed.signed.data,
        &well_formed.signed.signature,
    )?;
    assert_ne!(
        well_formed.signed.data.issuer_introduction,
        issuer_introduction_commitment_data(&introduced)?
    );
    let mut padded = descriptor.clone();
    padded.push(0);
    assert!(decode_controller_descriptor_data(&padded).is_err());
    for n in 0..descriptor.len() {
        assert!(decode_controller_descriptor_data(&descriptor[..n]).is_err());
    }
    assert!(decode_controller_descriptor_data(&serde_json::to_vec(&signed)?).is_err());
    Ok(())
}
