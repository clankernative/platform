use super::*;
use crate::security_epoch::scheduled_backup::{Destination, Requester, Slot, Source, Transport};

fn completion_frame_data(
    binding: day2_completion_page::Binding,
) -> [u8; day2_completion_page::FRAME_BYTES] {
    let mut bytes = [0; day2_completion_page::FRAME_BYTES];
    bytes[..16].copy_from_slice(b"DAY2COMPLETEPAGE");
    bytes[16] = 1;
    for (slot, value) in bytes[32..352].as_chunks_mut::<32>().0.iter_mut().zip([
        binding.controller,
        binding.requester,
        binding.connection,
        binding.requester_nonce,
        binding.controller_nonce,
        binding.original,
        binding.operation,
        binding.intent,
        binding.image,
        binding.destination,
    ]) {
        slot.copy_from_slice(&value);
    }
    // Identity is only inert fixture DATA, never a real page/creator owner.
    bytes[352..360].copy_from_slice(&11_u64.to_le_bytes());
    bytes[360..].copy_from_slice(&22_u64.to_le_bytes());
    bytes
}

#[test]
fn received_page_image_is_only_an_expectation_after_all_nine_intent_fields_match() -> Result<()> {
    let fixture = Fixture::new()?;
    let intent = fixture.complete(&offer_data())?;
    let image = digest("fully verified image is still a separate obligation");
    let frame = completion_frame_data(completion_binding_data(&intent, &image)?);
    assert_eq!(completion_expected_image_data(&intent, &frame)?, image);
    for offset in [32, 64, 96, 128, 160, 192, 224, 256, 320] {
        let mut wrong = frame;
        wrong[offset] ^= 1;
        assert!(
            completion_expected_image_data(&intent, &wrong).is_err(),
            "offset {offset}"
        );
    }
    for offset in 0..32 {
        let mut wrong = frame;
        wrong[offset] ^= 1;
        assert!(
            completion_expected_image_data(&intent, &wrong).is_err(),
            "header {offset}"
        );
    }
    let mut wrong_image = frame;
    wrong_image[288] ^= 1;
    // Deliberately ACCEPT a different EXPECTED digest: this projection cannot
    // validate the image or construct a completed/native read owner.
    assert_ne!(
        completion_expected_image_data(&intent, &wrong_image)?,
        image
    );
    let mut other: serde_json::Value = serde_json::from_slice(&intent)?;
    other["operation"] = serde_json::json!(digest("another exact request"));
    assert!(completion_expected_image_data(&serde_json::to_vec(&other)?, &frame).is_err());
    Ok(())
}

#[test]
fn submit_wire_is_one_canonical_purpose_and_preserves_the_complete_intent() -> Result<()> {
    let fixture = Fixture::new()?;
    let intent = serde_json::to_vec(&fixture.intent)?;
    require_submit_original_data(&intent, &fixture.intent.transport.original)?;
    assert!(require_submit_original_data(&intent, &digest("a-later-original")).is_err());
    let encoded = encode_submit_data(&intent)?;
    assert_eq!(decode_submit_data(&encoded)?, intent);
    let overhead = b"{\"type\":\"submit_backup_v1\",\"intent\":}".len();
    assert_eq!(encoded.len(), intent.len() + overhead);
    assert_eq!(MAX_SUBMIT_BYTES, super::super::MAX_PAYLOAD + overhead);
    assert!(decode_submit_data(&intent).is_err());
    let good: Value = serde_json::from_slice(&encoded)?;
    for malformed in [
        json!({"type":"submit_backup_v2", "intent":good["intent"]}),
        json!({"type":"submit_backup_v1", "intent":good["intent"], "extra":true}),
        json!({"type":"submit_backup_v1"}),
        json!({"type":"submit_backup_v1", "intent":null}),
        json!([good.clone()]),
        Value::Null,
    ] {
        assert!(decode_submit_data(&serde_json::to_vec(&malformed)?).is_err());
    }
    let text = String::from_utf8(encoded.clone())?;
    let duplicate_type = text.replacen(
        "\"type\":\"submit_backup_v1\"",
        "\"type\":\"submit_backup_v1\",\"type\":\"submit_backup_v1\"",
        1,
    );
    assert!(decode_submit_data(duplicate_type.as_bytes()).is_err());
    let nested_duplicate = text.replacen(
        "\"policy_generation\":",
        "\"policy_generation\":null,\"policy_generation\":",
        1,
    );
    assert_ne!(nested_duplicate, text);
    assert!(decode_submit_data(nested_duplicate.as_bytes()).is_err());
    let mut trailing = encoded.clone();
    trailing.push(b'\n');
    assert!(decode_submit_data(&trailing).is_err());
    assert!(decode_submit_data(&vec![b' '; MAX_SUBMIT_BYTES + 1]).is_err());
    assert!(encode_submit_data(&vec![b' '; super::super::MAX_PAYLOAD + 1]).is_err());
    let mut changed = fixture.intent;
    changed.operation = digest("another-operation");
    let changed_wire = encode_submit_data(&serde_json::to_vec(&changed)?)?;
    let changed_intent = decode_submit_data(&changed_wire)?;
    assert_ne!(
        intent_digest_data(&changed_intent)?,
        intent_digest_data(&intent)?
    );
    Ok(())
}

#[test]
fn largest_new_request_fields_fit_the_unchanged_intent_and_submit_bounds() -> Result<()> {
    let mut fixture = Fixture::new()?;
    fixture.policy.request.epoch = u64::MAX.try_into()?;
    fixture.policy.request.bucket = "b".repeat(63);
    fixture.policy.cron_job.name = "c".repeat(52);
    fixture.policy.scope.app = "a".repeat(63).try_into()?;
    fixture.store.scope = fixture.policy.scope.clone();
    let name = format!("{}-29922780", fixture.policy.cron_job.name);
    let bytes = complete_offer_intent_data(
        &fixture.policy,
        &fixture.store,
        &name,
        &uid(3),
        &uid(4),
        &offer_data(),
    )?;
    let intent = Intent::decode_data(&bytes)?;
    assert_eq!(intent.destination.prefix.len(), 80);
    assert!(bytes.len() <= super::super::MAX_PAYLOAD);
    let submit = encode_submit_data(&bytes)?;
    assert!(submit.len() <= MAX_SUBMIT_BYTES);
    assert_eq!(decode_submit_data(&submit)?, bytes);
    Ok(())
}

fn offer_data() -> SubmitOfferData {
    SubmitOfferData::new_data(
        digest("actual-controller"),
        digest("actual-issuer-cohort"),
        digest("actual-job-sender"),
        17,
        (digest("requester-hello"), digest("controller-offer")),
        digest("actual-submitted-original"),
    )
    .unwrap()
}

#[test]
fn job_label_slot_parser_is_canonical_checked_and_never_a_scheduler_proof() -> Result<()> {
    for (name, expected) in [
        ("calendar-backup-0", "1970-01-01T00:00:00Z"),
        ("calendar-backup-29922780", "2026-11-22T17:00:00Z"),
        ("calendar-backup-1", "1970-01-01T00:01:00Z"),
    ] {
        assert_eq!(
            slot_from_job_name_data("calendar-backup", name)?.0,
            expected
        );
    }
    for name in [
        "calendar-backup",
        "calendar-backup-",
        "other-29922780",
        "calendar-backupx-29922780",
        "calendar-backup-029922780",
        "calendar-backup-+1",
        "calendar-backup--1",
        "calendar-backup-1x",
        "calendar-backup-1-2",
        "calendar-backup-1.0",
        "calendar-backup-1\n",
        "calendar-backup- 1",
        "calendar-backup-١",
        "calendar-backup-18446744073709551615",
        "calendar-backup-18446744073709551616",
        "calendar-backup-4223371680",
    ] {
        assert!(
            slot_from_job_name_data("calendar-backup", name).is_err(),
            "{name}"
        );
    }
    // A manual actor can pick this exact name. Parsing is only an earlier
    // expectation; actual authenticated CREATE remains separately unavailable.
    assert!(slot_from_job_name_data("calendar-backup", "calendar-backup-29922780").is_ok());
    let mut dotted = Fixture::new()?;
    dotted.policy.cron_job.name = "calendar.backup".into();
    assert!(
        dotted.policy.validate_data().is_err(),
        "existing selected DNS-label profile is unchanged"
    );
    assert!(slot_from_job_name_data("calendar.backup", "calendar.backup-29922780").is_err());
    Ok(())
}

#[test]
fn actual_job_annotation_must_match_name_exactly_and_manual_from_cronjob_refuses() -> Result<()> {
    let fixture = Fixture::new()?;
    assert!(fixture.check_pre_observation().is_ok());
    for slot in ["2026-11-22T17:00:01Z", "2026-11-22T17:01:00Z"] {
        let mut changed = Fixture::new()?;
        changed.objects[3]["metadata"]["annotations"][SLOT] = json!(slot);
        assert!(changed.check_pre_observation().is_err());
    }
    let mut manual = Fixture::new()?;
    manual.objects[3]["metadata"]["annotations"]["cronjob.kubernetes.io/instantiate"] =
        json!("manual");
    assert!(
        manual.check_pre_observation().is_err(),
        "manual --from=cronjob is not scheduled"
    );
    Ok(())
}

#[test]
fn complete_constructor_uses_only_selected_request_and_keeps_source_current_check_separate()
-> Result<()> {
    let fixture = Fixture::new()?;
    let offer = offer_data();
    let bytes = fixture.complete(&offer)?;
    let parsed = Intent::decode_data(&bytes)?;
    assert_eq!(parsed.source.store, Digest::of(&fixture.store)?);
    assert_eq!(parsed.source.authority, fixture.store.authority_key()?);
    assert_eq!(parsed.source.epoch, fixture.policy.request.epoch);
    assert_eq!(parsed.source.artifact, fixture.policy.request.artifact);
    assert_eq!(parsed.destination.bucket, fixture.policy.request.bucket);
    assert_eq!(parsed.destination.readers, fixture.policy.request.readers);
    assert_eq!(parsed.destination.prefix, "calendar/20261122T170000Z");
    require_source_selection_data(
        &bytes,
        &fixture.store,
        parsed.source.epoch,
        &parsed.source.artifact,
    )?;
    assert!(
        require_source_selection_data(
            &bytes,
            &fixture.store,
            8.try_into()?,
            &parsed.source.artifact
        )
        .is_err()
    );
    assert!(
        require_source_selection_data(
            &bytes,
            &fixture.store,
            parsed.source.epoch,
            &digest("current changed artifact")
        )
        .is_err()
    );
    let mut foreign = fixture.store.clone();
    foreign.scope.app = "foreign".to_owned().try_into()?;
    assert!(
        complete_offer_intent_data(
            &fixture.policy,
            &foreign,
            "calendar-backup-29922780",
            &uid(3),
            &uid(4),
            &offer
        )
        .is_err()
    );
    for value in ["", "manual", "00000000-0000-0000-0000-00000000000Z"] {
        assert!(
            complete_offer_intent_data(
                &fixture.policy,
                &fixture.store,
                "calendar-backup-29922780",
                value,
                &uid(4),
                &offer
            )
            .is_err()
        );
        assert!(
            complete_offer_intent_data(
                &fixture.policy,
                &fixture.store,
                "calendar-backup-29922780",
                &uid(3),
                value,
                &offer
            )
            .is_err()
        );
    }
    let mut raw = serde_json::to_value(&fixture.policy)?;
    raw.as_object_mut().unwrap().remove("request");
    assert!(serde_json::from_value::<RequesterPolicy>(raw).is_err());
    for field in ["epoch", "artifact", "bucket", "readers"] {
        let mut raw = serde_json::to_value(&fixture.policy)?;
        raw["request"].as_object_mut().unwrap().remove(field);
        assert!(
            serde_json::from_value::<RequesterPolicy>(raw).is_err(),
            "{field}"
        );
    }
    Ok(())
}

#[test]
fn generated_submit_selections_replay_twice_against_independent_request_expectations() -> Result<()>
{
    let replay = || -> Result<Vec<Vec<u8>>> {
        let fixture = Fixture::new()?;
        let mut trace = Vec::new();
        for index in 0..64_u32 {
            let mut selected = fixture.policy.clone();
            selected.generation = Digest::of(&("reviewed generation", index / 8))?;
            selected.request.epoch = u64::from(1 + index).try_into()?;
            selected.request.artifact = Digest::of(&("requested artifact", index))?;
            let job = uid(100 + index);
            let pod = uid(200 + index);
            let offer = offer_data();
            let bytes = complete_offer_intent_data(
                &selected,
                &fixture.store,
                "calendar-backup-29922780",
                &job,
                &pod,
                &offer,
            )?;
            let actual: Value = serde_json::from_slice(&bytes)?;
            // Independent JSON expectation: no constructor/slot/key helper is
            // used to choose the target, UID, destination or operation here.
            let stable = Digest::of(&json!([
                "day2-scheduled-backup-slot-v1",
                "fixture",
                "canary",
                "calendar",
                uid(1),
                "2026-11-22T17:00:00Z"
            ]))?;
            let expected_operation = Digest::of(&json!([
                "day2-scheduled-backup-operation-v1",
                selected.generation,
                stable,
                job
            ]))?;
            assert_eq!(actual["operation"], json!(expected_operation));
            assert_eq!(
                actual["slot"],
                json!({"scope":{"installation":"fixture","environment":"canary","app":"calendar"},"cron_job_uid":uid(1),"scheduled_at":"2026-11-22T17:00:00Z"})
            );
            assert_eq!(
                actual["source"],
                json!({"store":Digest::of(&fixture.store)?,"authority":fixture.store.authority_key()?,"epoch":1+index,"artifact":selected.request.artifact})
            );
            assert_eq!(actual["requester"]["job_uid"], json!(job));
            assert_eq!(actual["requester"]["pod_uid"], json!(pod));
            assert_eq!(
                actual["destination"],
                json!({"bucket":"fixture-private-backups","prefix":"calendar/20261122T170000Z","readers":selected.request.readers})
            );
            let wire = encode_submit_data(&bytes)?;
            assert_eq!(decode_submit_data(&wire)?, bytes);
            assert!(wire.len() <= MAX_SUBMIT_BYTES);
            let mut foreign = offer.clone();
            foreign.original = digest("different original");
            assert!(require_submit_offer_data(&bytes, &foreign).is_err());
            trace.push(wire);
        }
        Ok(trace)
    };
    assert_eq!(replay()?, replay()?);
    Ok(())
}

#[test]
fn issuer_cohort_changes_connection_intent_action_and_completion_but_never_reopens_the_slot()
-> Result<()> {
    let fixture = Fixture::new()?;
    let offer = offer_data();
    let before = fixture.complete(&offer)?;
    require_issuer_cohort_data(&before, &offer.issuer)?;
    let different = digest("same-root different whole certificate generation");
    assert!(require_issuer_cohort_data(&before, &different).is_err());
    let mut changed_with_old_connection = offer.clone();
    changed_with_old_connection.issuer = different.clone();
    assert!(
        changed_with_old_connection
            .require_connection_data(17)
            .is_err()
    );
    assert!(require_submit_offer_data(&before, &changed_with_old_connection).is_err());

    let changed = SubmitOfferData::new_data(
        offer.controller.clone(),
        different,
        offer.job.clone(),
        17,
        (
            offer.requester_nonce.clone(),
            offer.controller_nonce.clone(),
        ),
        offer.original.clone(),
    )?;
    changed.require_connection_data(17)?;
    assert_ne!(changed.connection, offer.connection);
    let after = fixture.complete(&changed)?;
    assert!(require_submit_offer_data(&after, &offer).is_err());
    assert!(require_issuer_cohort_data(&after, &offer.issuer).is_err());
    require_issuer_cohort_data(&after, &changed.issuer)?;
    assert_eq!(
        Intent::decode_data(&before)?.slot.key_data()?,
        Intent::decode_data(&after)?.slot.key_data()?
    );
    assert_ne!(intent_digest_data(&before)?, intent_digest_data(&after)?);
    assert_ne!(
        source_action_data(&before, &offer)?,
        source_action_data(&after, &changed)?
    );
    let image = digest("same complete immutable image");
    let old = completion_binding_data(&before, &image)?;
    let new = completion_binding_data(&after, &image)?;
    assert_ne!(old.connection, new.connection);
    assert_ne!(old.intent, new.intent);
    assert_eq!(old.original, new.original);
    assert_eq!(old.operation, new.operation);
    assert_eq!(old.image, new.image);
    assert_eq!(old.destination, new.destination);
    Ok(())
}

#[test]
fn completion_projection_binds_all_actual_intent_dimensions_and_the_full_image() -> Result<()> {
    let fixture = Fixture::new()?;
    let offer = offer_data();
    let bytes = fixture.complete(&offer)?;
    let intent = Intent::decode_data(&bytes)?;
    let image = digest("complete immutable file image and inventory");
    let actual = completion_binding_data(&bytes, &image)?;
    let raw = |digest: &Digest| -> [u8; 32] {
        // Independent test decoding pins raw SHA-256 bytes, not a second hash
        // of the printable digest or a shortened textual representation.
        let mut bytes = [0; 32];
        for (index, slot) in bytes.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&digest.as_str()[7 + index * 2..9 + index * 2], 16).unwrap();
        }
        bytes
    };
    assert_eq!(actual.controller, raw(&offer.controller));
    assert_eq!(actual.requester, raw(&offer.job));
    assert_eq!(actual.connection, raw(&offer.connection));
    assert_eq!(actual.requester_nonce, raw(&offer.requester_nonce));
    assert_eq!(actual.controller_nonce, raw(&offer.controller_nonce));
    assert_eq!(actual.original, raw(&offer.original));
    assert_eq!(actual.operation, raw(&intent.operation));
    assert_eq!(actual.intent, raw(&intent_digest_data(&bytes)?));
    assert_eq!(actual.image, raw(&image));
    assert_eq!(
        actual.destination,
        raw(&Digest::of(&(
            "day2-scheduled-backup-completion-destination-v1",
            &intent.destination,
        ))?)
    );
    let original: Value = serde_json::from_slice(&bytes)?;
    let other = digest("different frozen completion dimension");
    for (path, value) in [
        ("/operation", json!(other)),
        ("/policy_generation", json!(other)),
        ("/admission_generation", json!(other)),
        ("/cron_job_spec", json!(other)),
        ("/slot/scope/installation", json!("different-instance")),
        ("/slot/scope/environment", json!("different-environment")),
        ("/slot/cron_job_uid", json!(uid(61))),
        ("/slot/scheduled_at", json!("2026-11-22T18:00:00Z")),
        ("/requester/cluster", json!(other)),
        ("/requester/node", json!(other)),
        ("/requester/namespace_uid", json!(uid(62))),
        ("/requester/job_uid", json!(uid(63))),
        ("/requester/pod_uid", json!(uid(64))),
        ("/requester/ksa_uid", json!(uid(65))),
        ("/requester/uploader_uid", json!("100000000000000000003")),
        ("/requester/image", json!(other)),
        ("/requester/executable", json!(other)),
        ("/requester/process", json!(other)),
        ("/source/store", json!(other)),
        ("/source/authority", json!(other)),
        ("/source/epoch", json!(8)),
        ("/source/artifact", json!(other)),
        ("/transport/controller", json!(other)),
        ("/transport/connection", json!(other)),
        ("/transport/requester_nonce", json!(other)),
        ("/transport/controller_nonce", json!(other)),
        ("/transport/original", json!(other)),
        ("/destination/bucket", json!("other-private-bucket")),
        ("/destination/prefix", json!("calendar/20261122T180000Z")),
        ("/destination/readers", json!(other)),
    ] {
        let mut changed = original.clone();
        *changed.pointer_mut(path).unwrap() = value;
        let changed = completion_binding_data(&fixture_intent_bytes(changed)?, &image)?;
        assert_ne!(changed.intent, actual.intent, "{path}");
        assert!(changed != actual, "{path}");
    }
    let mut changed_app = original;
    changed_app["slot"]["scope"]["app"] = json!("different-app");
    changed_app["destination"]["prefix"] = json!("different-app/20261122T170000Z");
    assert!(completion_binding_data(&fixture_intent_bytes(changed_app)?, &image)? != actual);
    let changed_image = completion_binding_data(&bytes, &other)?;
    assert_ne!(changed_image.image, actual.image);
    assert_eq!(changed_image.intent, actual.intent);
    assert_eq!(changed_image.destination, actual.destination);
    Ok(())
}

#[test]
fn completion_projection_rejects_noncanonical_and_incomplete_intent_instead_of_defaulting()
-> Result<()> {
    let fixture = Fixture::new()?;
    let bytes = serde_json::to_vec(&fixture.intent)?;
    let image = digest("full immutable image");
    assert!(completion_binding_data(&bytes, &image).is_ok());
    let text = String::from_utf8(bytes.clone())?;
    let duplicate = text.replacen("\"operation\":", "\"operation\":null,\"operation\":", 1);
    assert_ne!(duplicate, text);
    for malformed in [
        duplicate.into_bytes(),
        [bytes.clone(), b"\n".to_vec()].concat(),
        vec![b' '; super::super::MAX_PAYLOAD + 1],
    ] {
        assert!(completion_binding_data(&malformed, &image).is_err());
    }
    let mut missing: Value = serde_json::from_slice(&bytes)?;
    missing.as_object_mut().unwrap().remove("transport");
    assert!(completion_binding_data(&serde_json::to_vec(&missing)?, &image).is_err());
    Ok(())
}

#[test]
fn source_action_data_binds_each_frozen_intent_dimension_and_the_stable_slot() -> Result<()> {
    let fixture = Fixture::new()?;
    let offer = offer_data();
    let bytes = fixture.complete(&offer)?;
    let baseline = source_action_data(&bytes, &offer)?;
    let original: Value = serde_json::from_slice(&bytes)?;
    let other = digest("different source action member");
    for (path, value) in [
        ("/operation", json!(other)),
        ("/policy_generation", json!(other)),
        ("/admission_generation", json!(other)),
        ("/cron_job_spec", json!(other)),
        ("/slot/scope/installation", json!("other-instance")),
        ("/slot/scope/environment", json!("other-environment")),
        ("/slot/cron_job_uid", json!(uid(31))),
        ("/slot/scheduled_at", json!("2026-11-22T18:00:00Z")),
        ("/requester/cluster", json!(other)),
        ("/requester/node", json!(other)),
        ("/requester/namespace_uid", json!(uid(32))),
        ("/requester/job_uid", json!(uid(33))),
        ("/requester/pod_uid", json!(uid(34))),
        ("/requester/ksa_uid", json!(uid(35))),
        ("/requester/uploader_uid", json!("100000000000000000003")),
        ("/requester/image", json!(other)),
        ("/requester/executable", json!(other)),
        ("/source/store", json!(other)),
        ("/source/authority", json!(other)),
        ("/source/epoch", json!(8)),
        ("/source/artifact", json!(other)),
        ("/destination/bucket", json!("other-private-bucket")),
        ("/destination/prefix", json!("calendar/20261122T180000Z")),
        ("/destination/readers", json!(other)),
    ] {
        let mut changed = original.clone();
        *changed.pointer_mut(path).unwrap() = value;
        assert_ne!(
            source_action_data(&fixture_intent_bytes(changed)?, &offer)?,
            baseline,
            "{path}"
        );
    }
    let mut app = original.clone();
    app["slot"]["scope"]["app"] = json!("other-app");
    app["destination"]["prefix"] = json!("other-app/20261122T170000Z");
    assert_ne!(
        source_action_data(&fixture_intent_bytes(app)?, &offer)?,
        baseline
    );
    // A policy generation change is a new action, never a new deduplication slot.
    let before = Intent::decode_data(&bytes)?.slot.key_data()?;
    let mut generation = original;
    generation["policy_generation"] = json!(other);
    let generation = fixture_intent_bytes(generation)?;
    assert_eq!(Intent::decode_data(&generation)?.slot.key_data()?, before);
    assert_ne!(source_action_data(&generation, &offer)?, baseline);
    Ok(())
}

#[test]
fn source_action_data_keeps_the_actual_offer_original_nonces_endpoint_and_process_join()
-> Result<()> {
    let fixture = Fixture::new()?;
    let offer = offer_data();
    let bytes = fixture.complete(&offer)?;
    let baseline = source_action_data(&bytes, &offer)?;
    let other = digest("different retained offer member");
    for offer in [
        SubmitOfferData::new_data(
            offer.controller.clone(),
            other.clone(),
            offer.job.clone(),
            17,
            (
                offer.requester_nonce.clone(),
                offer.controller_nonce.clone(),
            ),
            offer.original.clone(),
        )?,
        SubmitOfferData::new_data(
            other.clone(),
            offer.issuer.clone(),
            offer.job.clone(),
            17,
            (
                offer.requester_nonce.clone(),
                offer.controller_nonce.clone(),
            ),
            offer.original.clone(),
        )?,
        SubmitOfferData::new_data(
            offer.controller.clone(),
            offer.issuer.clone(),
            other.clone(),
            17,
            (
                offer.requester_nonce.clone(),
                offer.controller_nonce.clone(),
            ),
            offer.original.clone(),
        )?,
        SubmitOfferData::new_data(
            offer.controller.clone(),
            offer.issuer.clone(),
            offer.job.clone(),
            18,
            (
                offer.requester_nonce.clone(),
                offer.controller_nonce.clone(),
            ),
            offer.original.clone(),
        )?,
        SubmitOfferData::new_data(
            offer.controller.clone(),
            offer.issuer.clone(),
            offer.job.clone(),
            17,
            (other.clone(), offer.controller_nonce.clone()),
            offer.original.clone(),
        )?,
        SubmitOfferData::new_data(
            offer.controller.clone(),
            offer.issuer.clone(),
            offer.job.clone(),
            17,
            (offer.requester_nonce.clone(), other.clone()),
            offer.original.clone(),
        )?,
        SubmitOfferData::new_data(
            offer.controller.clone(),
            offer.issuer.clone(),
            offer.job.clone(),
            17,
            (
                offer.requester_nonce.clone(),
                offer.controller_nonce.clone(),
            ),
            other,
        )?,
    ] {
        assert!(source_action_data(&bytes, &offer).is_err());
        let joined = fixture.complete(&offer)?;
        assert_ne!(source_action_data(&joined, &offer)?, baseline);
    }
    for malformed in [
        b"[]".to_vec(),
        b"null".to_vec(),
        vec![b' '; super::super::MAX_PAYLOAD + 1],
    ] {
        assert!(source_action_data(&malformed, &offer).is_err());
    }
    Ok(())
}

#[test]
fn hello_is_strict_canonical_bounded_data_and_offer_keeps_its_connection_binding() -> Result<()> {
    let offer = offer_data();
    offer.require_connection_data(17)?;
    assert!(offer.require_connection_data(18).is_err());
    assert!(offer.require_connection_data(0).is_err());
    assert!(
        SubmitOfferData::new_data(
            offer.controller.clone(),
            offer.issuer.clone(),
            offer.job.clone(),
            0,
            (
                offer.requester_nonce.clone(),
                offer.controller_nonce.clone()
            ),
            offer.original.clone(),
        )
        .is_err()
    );
    let hello = encode_hello_data(offer.requester_nonce.clone())?;
    assert_eq!(decode_hello_data(&hello)?, offer.requester_nonce);
    assert!(hello.len() < MAX_HELLO_BYTES);
    for value in [
        json!({"type":"hello_backup_v1","requester_nonce":offer.requester_nonce,"extra":true}),
        json!({"type":"hello_backup_v2","requester_nonce":offer.requester_nonce}),
        json!({"type":"hello_backup_v1"}),
        json!({"type":"hello_backup_v1","requester_nonce":null}),
        json!({"type":"hello_backup_v1","requester_nonce":offer.requester_nonce,"offer":offer}),
        json!([]),
        Value::Null,
    ] {
        assert!(decode_hello_data(&serde_json::to_vec(&value)?).is_err());
    }
    let text = String::from_utf8(hello.clone())?;
    assert_eq!(text.matches("\"requester_nonce\":").count(), 1);
    assert!(
        decode_hello_data(
            text.replacen(
                "\"requester_nonce\":",
                "\"requester_nonce\":null,\"requester_nonce\":",
                1,
            )
            .as_bytes()
        )
        .is_err()
    );
    let mut oversized = hello.clone();
    oversized.resize(MAX_HELLO_BYTES + 1, b' ');
    let _: Value = serde_json::from_slice(&oversized)?;
    assert_eq!(
        decode_hello_data(&oversized).unwrap_err().to_string(),
        "backup_hello_bound"
    );
    let mut trailing = hello.clone();
    trailing.push(b'\n');
    assert_eq!(
        decode_hello_data(&trailing).unwrap_err().to_string(),
        "backup_hello_noncanonical"
    );
    let unsigned = serde_json::to_vec(&json!({"type":"offer_backup_v1","offer":offer}))?;
    assert!(decode_hello_data(&unsigned).is_err());
    Ok(())
}

#[test]
fn candidate_intent_binds_every_saved_offer_field_without_changing_other_data() -> Result<()> {
    let fixture = Fixture::new()?;
    let offer = offer_data();
    let complete = fixture.complete(&offer)?;
    require_submit_offer_data(&complete, &offer)?;
    let parsed = Intent::decode_data(&complete)?;
    let mut expected = fixture.intent.clone();
    expected.requester.process = offer.job.clone();
    expected.transport = Transport {
        controller: offer.controller.clone(),
        issuer: offer.issuer.clone(),
        connection: offer.connection.clone(),
        requester_nonce: offer.requester_nonce.clone(),
        controller_nonce: offer.controller_nonce.clone(),
        original: offer.original.clone(),
    };
    assert_eq!(parsed, expected);
    let value: Value = serde_json::from_slice(&complete)?;
    for path in [
        ["requester", "process"],
        ["transport", "controller"],
        ["transport", "issuer"],
        ["transport", "connection"],
        ["transport", "requester_nonce"],
        ["transport", "controller_nonce"],
        ["transport", "original"],
    ] {
        let mut changed = value.clone();
        changed[path[0]][path[1]] = json!(digest("wrong-field"));
        let intent = super::fixture_intent_bytes(changed)?;
        assert!(require_submit_offer_data(&intent, &offer).is_err());
    }
    let mut reflected = offer.clone();
    reflected.controller_nonce = reflected.requester_nonce.clone();
    assert!(fixture.complete(&reflected).is_err());
    assert!(require_submit_offer_data(&complete, &reflected).is_err());
    Ok(())
}

fn uid(n: u32) -> String {
    format!("00000000-0000-0000-0000-{n:012}")
}

fn digest(text: &str) -> Digest {
    Digest::new(text.as_bytes())
}

fn object_selection(name: &str, n: u32) -> KubernetesObjectSelection {
    KubernetesObjectSelection {
        name: name.into(),
        uid: uid(n),
    }
}

struct Fixture {
    policy: RequesterPolicy,
    store: EpochStore,
    intent: Intent,
    objects: [Value; 7],
}

pub(super) fn policy_fixture_data() -> Result<RequesterPolicy> {
    Ok(Fixture::new()?.policy)
}

impl Fixture {
    fn complete(&self, offer: &SubmitOfferData) -> Result<Vec<u8>> {
        complete_offer_intent_data(
            &self.policy,
            &self.store,
            self.objects[3]["metadata"]["name"].as_str().unwrap(),
            self.objects[3]["metadata"]["uid"].as_str().unwrap(),
            self.objects[4]["metadata"]["uid"].as_str().unwrap(),
            offer,
        )
    }

    fn new() -> Result<Self> {
        let scope = AuthorityScope {
            installation: "fixture".to_owned().try_into()?,
            environment: "canary".to_owned().try_into()?,
            app: "calendar".to_owned().try_into()?,
        };
        let mut store = crate::security_epoch::tests::selection();
        store.scope = scope.clone();
        let mut policy = RequesterPolicy {
            request: RequestedBackupData {
                epoch: 7.try_into()?,
                artifact: digest("artifact"),
                bucket: "fixture-private-backups".into(),
                readers: digest("readers"),
            },
            scope: scope.clone(),
            generation: digest("reviewed-generation"),
            eligible_from: "2026-11-22T17:00:00Z".into(),
            cluster: digest("cluster"),
            node: digest("node"),
            node_name: "node-one".into(),
            namespace: object_selection("calendar", 2),
            cron_job: object_selection("calendar-backup", 1),
            service_account: object_selection("backup", 5),
            uploader: EpochIam::GkeWorkloadIdentityV1 {
                service_account: "backup@fixture-project.iam.gserviceaccount.com".into(),
                service_account_uid: "100000000000000000002".to_owned().try_into()?,
            },
            container: "backup".into(),
            image: digest("reviewed-image"),
            executable: digest("reviewed-executable"),
            cron_spec: digest("placeholder"),
            job_pod_spec: digest("placeholder"),
            running_pod_spec: digest("placeholder"),
            admission: object_selection("calendar-backup", 6),
            binding: object_selection("calendar-backup", 7),
            cron_controller: "fixture:qualified-cron-controller".into(),
            job_controller: "fixture:qualified-job-controller".into(),
            cleanup_controller: "fixture:qualified-garbage-collector".into(),
            configuration_writers: vec!["fixture:reviewed-config-writer".into()],
        };
        let annotations = json!({GENERATION:policy.generation,CRON_UID:policy.cron_job.uid});
        let pod_spec = json!({"serviceAccountName":"backup","automountServiceAccountToken":false,"restartPolicy":"Never","enableServiceLinks":false,
            "containers":[{"name":"backup","image":format!("fixture.invalid/image@{}",policy.image.as_str()),"command":["/usr/local/bin/day2-backup"],
              "securityContext":{"runAsNonRoot":true,"runAsUser":10001,"runAsGroup":10001,"allowPrivilegeEscalation":false,"readOnlyRootFilesystem":true,"privileged":false,"capabilities":{"drop":["ALL"]},"seccompProfile":{"type":"RuntimeDefault"}},
              "volumeMounts":[{"name":"scheduled-backup-peer","mountPath":"/run/day2-native-enrollment/scheduled-backup","readOnly":true},{"name":"tmp","mountPath":"/tmp"},
                {"name":"instance","mountPath":"/srv/day2/instance.json","subPath":"instance.json","readOnly":true},
                {"name":"native-policy","mountPath":"/etc/day2/native-enrollment.json","subPath":"native-enrollment.json","readOnly":true},
                {"name":"backup-job-inputs","mountPath":"/etc/day2/backup-job/job-name","subPath":"job-name","readOnly":true},
                {"name":"backup-job-inputs","mountPath":"/etc/day2/backup-job/job-uid","subPath":"job-uid","readOnly":true},
                {"name":"backup-job-inputs","mountPath":"/etc/day2/backup-job/pod-uid","subPath":"pod-uid","readOnly":true},
                {"name":"backup","mountPath":"/backup"}]}],
            "volumes":[{"name":"scheduled-backup-peer","hostPath":{"path":"/run/day2-native-enrollment/scheduled-backup","type":"Directory"}},{"name":"tmp","emptyDir":{"medium":"Memory","sizeLimit":"64Mi"}},
                {"name":"instance","configMap":{"name":"fixture-instance","defaultMode":292}},
                {"name":"native-policy","configMap":{"name":"day2-native-enrollment-policy-r1","defaultMode":292,"items":[{"key":"native-enrollment.json","path":"native-enrollment.json"}]}},
                {"name":"backup-job-inputs","downwardAPI":{"defaultMode":292,"items":[
                    {"path":"job-name","fieldRef":{"apiVersion":"v1","fieldPath":"metadata.labels['batch.kubernetes.io/job-name']"}},
                    {"path":"job-uid","fieldRef":{"apiVersion":"v1","fieldPath":"metadata.labels['batch.kubernetes.io/controller-uid']"}},
                    {"path":"pod-uid","fieldRef":{"apiVersion":"v1","fieldPath":"metadata.uid"}}]}},
                {"name":"backup","emptyDir":{"sizeLimit":"64Mi"}}]});
        let mut running = pod_spec.clone();
        running["nodeName"] = json!("node-one");
        let cron_spec = json!({"suspend":false,"schedule":"0 * * * *","timeZone":"Etc/UTC","concurrencyPolicy":"Forbid","startingDeadlineSeconds":60,
            "jobTemplate":{"metadata":{"annotations":annotations},"spec":{"backoffLimit":0,"parallelism":1,"completions":1,"activeDeadlineSeconds":300,"template":{"metadata":{"annotations":annotations},"spec":pod_spec}}}});
        policy.cron_spec = Digest::of(&cron_spec)?;
        policy.job_pod_spec = Digest::of(&pod_spec)?;
        policy.running_pod_spec = Digest::of(&running)?;
        let meta = |name: &str, n: u32| json!({"name":name,"uid":uid(n),"namespace":"calendar","annotations":annotations});
        let namespace = json!({"apiVersion":"v1","kind":"Namespace","metadata":{"name":"calendar","uid":uid(2)}});
        let mut account =
            json!({"apiVersion":"v1","kind":"ServiceAccount","metadata":meta("backup",5)});
        account["metadata"]["annotations"]["iam.gke.io/gcp-service-account"] =
            json!("backup@fixture-project.iam.gserviceaccount.com");
        let cron = json!({"apiVersion":"batch/v1","kind":"CronJob","metadata":meta("calendar-backup",1),"spec":cron_spec});
        let mut job = json!({"apiVersion":"batch/v1","kind":"Job","metadata":meta("calendar-backup-29922780",3),"spec":{"backoffLimit":0,"parallelism":1,"completions":1,"activeDeadlineSeconds":300,"template":{"metadata":{"annotations":annotations},"spec":pod_spec}},"status":{"active":1}});
        job["metadata"]["annotations"][SLOT] = json!("2026-11-22T17:00:00Z");
        job["metadata"]["ownerReferences"] = json!([{"apiVersion":"batch/v1","kind":"CronJob","name":"calendar-backup","uid":uid(1),"controller":true}]);
        let mut pod = json!({"apiVersion":"v1","kind":"Pod","metadata":meta("calendar-backup-29922780-abc",4),"spec":running,"status":{"phase":"Running","containerStatuses":[{"name":"backup","containerID":format!("containerd://{}","a".repeat(64)),"imageID":format!("docker-pullable://fixture.invalid/image@{}",policy.image.as_str()),"restartCount":0,"state":{"running":{}}}]}});
        pod["metadata"]["ownerReferences"] = json!([{"apiVersion":"batch/v1","kind":"Job","name":"calendar-backup-29922780","uid":uid(3),"controller":true}]);
        let admission = json!({"apiVersion":"admissionregistration.k8s.io/v1","kind":"ValidatingAdmissionPolicy","metadata":{"name":"calendar-backup","uid":uid(6),"generation":1},"spec":policy.policy_spec_data()?,"status":{"observedGeneration":1,"typeChecking":{"expressionWarnings":[]}}});
        let binding = json!({"apiVersion":"admissionregistration.k8s.io/v1","kind":"ValidatingAdmissionPolicyBinding","metadata":{"name":"calendar-backup","uid":uid(7)},"spec":policy.binding_spec_data()});
        let expected_slot_key = Digest::new(&serde_json::to_vec(&json!([
            "day2-scheduled-backup-slot-v1",
            "fixture",
            "canary",
            "calendar",
            uid(1),
            "2026-11-22T17:00:00Z"
        ]))?);
        let expected_operation = Digest::new(&serde_json::to_vec(&json!([
            "day2-scheduled-backup-operation-v1",
            policy.generation,
            expected_slot_key,
            uid(3)
        ]))?);
        let intent = Intent {
            slot: Slot {
                scope,
                cron_job_uid: uid(1).try_into()?,
                scheduled_at: "2026-11-22T17:00:00Z".to_owned().try_into()?,
            },
            policy_generation: policy.generation.clone(),
            admission_generation: policy.admission_generation_data()?,
            cron_job_spec: policy.cron_spec.clone(),
            requester: Requester {
                cluster: policy.cluster.clone(),
                node: policy.node.clone(),
                namespace_uid: uid(2).try_into()?,
                job_uid: uid(3).try_into()?,
                pod_uid: uid(4).try_into()?,
                ksa_uid: uid(5).try_into()?,
                uploader_uid: "100000000000000000002".to_owned().try_into()?,
                image: policy.image.clone(),
                executable: policy.executable.clone(),
                process: digest("actual-process-precondition"),
            },
            source: Source {
                store: Digest::of(&store)?,
                authority: store.authority_key()?,
                epoch: 7.try_into()?,
                artifact: digest("artifact"),
            },
            transport: Transport {
                controller: digest("controller"),
                issuer: digest("issuer-cohort"),
                connection: digest("connection"),
                requester_nonce: digest("requester-nonce"),
                controller_nonce: digest("controller-nonce"),
                original: digest("original"),
            },
            operation: expected_operation,
            destination: Destination {
                bucket: "fixture-private-backups".into(),
                prefix: "calendar/20261122T170000Z".into(),
                readers: digest("readers"),
            },
        };
        Ok(Self {
            policy,
            store,
            intent,
            objects: [namespace, account, cron, job, pod, admission, binding],
        })
    }

    fn check_pre_observation(&self) -> Result<WorkloadData> {
        let bytes = self
            .objects
            .iter()
            .map(serde_json::to_vec)
            .collect::<std::result::Result<Vec<_>, _>>()?;
        validate_workload_observation_data(
            &self.policy,
            1,
            &ReviewedSubject {
                pod_name: "calendar-backup-29922780-abc".into(),
                pod_uid: uid(4),
            },
            WorkloadResponses {
                namespace: &bytes[0],
                service_account: &bytes[1],
                cron_job: &bytes[2],
                job: &bytes[3],
                pod: &bytes[4],
                admission: &bytes[5],
                binding: &bytes[6],
            },
        )
    }

    fn check(&self) -> Result<WorkloadData> {
        let bytes = self
            .objects
            .iter()
            .map(serde_json::to_vec)
            .collect::<std::result::Result<Vec<_>, _>>()?;
        validate_workload_data(
            &self.policy,
            1,
            &ReviewedSubject {
                pod_name: "calendar-backup-29922780-abc".into(),
                pod_uid: uid(4),
            },
            &serde_json::to_vec(&self.intent)?,
            WorkloadResponses {
                namespace: &bytes[0],
                service_account: &bytes[1],
                cron_job: &bytes[2],
                job: &bytes[3],
                pod: &bytes[4],
                admission: &bytes[5],
                binding: &bytes[6],
            },
        )
    }
}

pub(super) fn comparison_fixture_data() -> Result<(RequesterPolicy, Value, WorkloadData)> {
    let f = Fixture::new()?;
    let data = f.check()?;
    Ok((f.policy, serde_json::to_value(&f.intent)?, data))
}

#[test]
fn full_selected_workload_returns_only_bounded_comparison_data() -> Result<()> {
    let f = Fixture::new()?;
    let data = f.check()?;
    assert_eq!(data.pod_uid, uid(4));
    assert_eq!(data.job_uid, uid(3));
    assert_eq!(data.scheduled_slot, "2026-11-22T17:00:00Z");
    assert_eq!(
        data.container_id,
        format!("containerd://{}", "a".repeat(64))
    );
    assert!(serde_json::to_vec(&data)?.len() < 1024);
    assert!(!serde_json::to_string(&data)?.contains("config-writer"));
    Ok(())
}

#[test]
fn signed_workload_comparison_reuses_the_producer_join_and_rejects_changed_data() -> Result<()> {
    let f = Fixture::new()?;
    let data = f.check()?;
    let bytes = serde_json::to_vec(&f.intent)?;
    require_observed_workload_data(&f.policy, &bytes, &data)?;
    for cut in 0..6 {
        let mut changed = data.clone();
        match cut {
            0 => changed.job_uid = uid(90),
            1 => changed.pod_uid = uid(91),
            2 => changed.scheduled_slot = "2026-11-22T18:00:00Z".into(),
            3 => changed.admission_generation = digest("different-admission"),
            4 => changed.restart_count = 1,
            _ => changed.scheduled_slot = "2026-11-22T16:00:00Z".into(),
        }
        assert!(
            require_observed_workload_data(&f.policy, &bytes, &changed).is_err(),
            "cut {cut}"
        );
    }
    let mut changed = f.intent.clone();
    changed.policy_generation = digest("different-policy");
    assert!(
        require_observed_workload_data(&f.policy, &serde_json::to_vec(&changed)?, &data).is_err()
    );
    let mut selected = f.policy;
    selected.generation = digest("different-selection");
    assert!(require_observed_workload_data(&selected, &bytes, &data).is_err());
    Ok(())
}

#[test]
fn every_live_object_identity_and_owner_is_bound_not_selected_from_the_reply() -> Result<()> {
    for index in 0..7 {
        for path in ["/metadata/uid", "/metadata/name"] {
            let mut f = Fixture::new()?;
            *f.objects[index].pointer_mut(path).unwrap() = json!(if path.ends_with("uid") {
                uid(99)
            } else {
                "foreign".into()
            });
            assert!(f.check().is_err(), "object {index} {path}");
        }
        let mut f = Fixture::new()?;
        f.objects[index]["metadata"]["deletionTimestamp"] = json!("2026-11-22T17:00:01Z");
        assert!(f.check().is_err());
    }
    for index in [3, 4] {
        for field in ["apiVersion", "kind", "name", "uid", "controller"] {
            let mut f = Fixture::new()?;
            f.objects[index]["metadata"]["ownerReferences"][0][field] = json!("foreign");
            assert!(f.check().is_err());
        }
        let mut f = Fixture::new()?;
        f.objects[index]["metadata"]["ownerReferences"] = json!([]);
        assert!(f.check().is_err());
    }
    Ok(())
}

#[test]
fn full_approved_specs_refuse_unknown_mutators_and_never_hash_them_into_selection() -> Result<()> {
    for index in [2, 3, 4] {
        let mut f = Fixture::new()?;
        let pointer = match index {
            2 => "/spec",
            3 => "/spec/template/spec",
            _ => "/spec",
        };
        f.objects[index].pointer_mut(pointer).unwrap()["unknownInjectedMutator"] = json!(true);
        assert!(f.check().is_err());
    }
    // Even deliberately changing the *configured digest* does not bless a
    // forbidden privilege or an unsupported field/volume/security shape.
    for (path, value) in [
        ("/hostPID", json!(true)),
        ("/hostNetwork", json!(true)),
        ("/runtimeClassName", json!("unreviewed")),
        ("/initContainers", json!([{"name":"sidecar"}])),
        ("/ephemeralContainers", json!("wrong-shape")),
        ("/automountServiceAccountToken", json!(true)),
        ("/containers/0/securityContext/privileged", json!(true)),
        ("/containers/0/securityContext/runAsUser", json!(0)),
        (
            "/containers/0/securityContext/seccompProfile/type",
            json!("Unconfined"),
        ),
        (
            "/containers/0/securityContext/capabilities/add",
            json!(["SYS_ADMIN"]),
        ),
        ("/volumes/0/hostPath/path", json!("/proc")),
        ("/containers/0/volumeMounts/0/readOnly", json!(false)),
    ] {
        let mut f = Fixture::new()?;
        let spec = &mut f.objects[4]["spec"];
        if let Some(v) = spec.pointer_mut(path) {
            *v = value;
        } else {
            let key = path.strip_prefix('/').unwrap();
            spec[key] = value;
        }
        f.policy.running_pod_spec = Digest::of(spec)?;
        assert!(f.check().is_err(), "forbidden {path}");
    }
    Ok(())
}

#[test]
fn actual_workload_profile_requires_only_the_fixed_downward_files_and_current_socket() -> Result<()>
{
    assert!(Fixture::new()?.check().is_ok());
    for (path, value, error) in [
        (
            "/volumes/3/configMap/name",
            json!("day2-native-enrollment-policy-r2"),
            "backup_requester_policy_reference",
        ),
        (
            "/volumes/3/configMap/name",
            json!("day2-native-enrollment-policy-r01"),
            "backup_requester_policy_reference",
        ),
        (
            "/volumes/3/configMap/items/0/path",
            json!("other"),
            "backup_requester_policy_reference",
        ),
        (
            "/containers/0/volumeMounts/3/readOnly",
            json!(false),
            "backup_requester_policy_mount",
        ),
        (
            "/containers/0/volumeMounts/3/mountPath",
            json!("/etc/day2/other.json"),
            "backup_requester_policy_mount",
        ),
        (
            "/volumes/4/downwardAPI/items/0/fieldRef/fieldPath",
            json!("metadata.name"),
            "backup_requester_job_input_projection",
        ),
        (
            "/volumes/4/downwardAPI/items/1/fieldRef/fieldPath",
            json!("metadata.uid"),
            "backup_requester_job_input_projection",
        ),
        (
            "/volumes/4/downwardAPI/items/2/path",
            json!("other"),
            "backup_requester_job_input_projection",
        ),
        (
            "/volumes/4/downwardAPI/defaultMode",
            json!(420),
            "backup_requester_job_input_projection",
        ),
        (
            "/containers/0/volumeMounts/4/readOnly",
            json!(false),
            "backup_requester_job_input_mount",
        ),
        (
            "/containers/0/volumeMounts/4/subPath",
            json!("pod-uid"),
            "backup_requester_job_input_mount",
        ),
        (
            "/containers/0/volumeMounts/4/mountPath",
            json!("/etc/day2/backup-job/other"),
            "backup_requester_job_input_mount",
        ),
        (
            "/volumes/4",
            json!({"name":"backup-job-inputs","projected":{"sources":[{"serviceAccountToken":{"path":"token"}}]}}),
            "backup_requester_volume_kind",
        ),
        (
            "/volumes/4",
            json!({"name":"backup-job-inputs","emptyDir":{}}),
            "backup_requester_job_inputs_missing",
        ),
        (
            "/volumes/0/hostPath/path",
            json!("/run/day2-backup/calendar"),
            "backup_requester_socket_directory",
        ),
    ] {
        let mut fixture = Fixture::new()?;
        let mut template = fixture.objects[3]["spec"]["template"]["spec"].clone();
        *template.pointer_mut(path).expect("exact fixture field") = value;
        fixture.objects[3]["spec"]["template"]["spec"] = template.clone();
        fixture.objects[2]["spec"]["jobTemplate"]["spec"]["template"]["spec"] = template.clone();
        template["nodeName"] = json!("node-one");
        fixture.objects[4]["spec"] = template;
        // Re-select ALL changed complete specs. Only the actual independent
        // profile may reject: stale digest or Pod derivation is not the oracle.
        fixture.policy.cron_spec = Digest::of(&fixture.objects[2]["spec"])?;
        fixture.policy.job_pod_spec = Digest::of(&fixture.objects[3]["spec"]["template"]["spec"])?;
        fixture.policy.running_pod_spec = Digest::of(&fixture.objects[4]["spec"])?;
        fixture.intent.cron_job_spec = fixture.policy.cron_spec.clone();
        fixture.intent.admission_generation = fixture.policy.admission_generation_data()?;
        let failure = fixture.check().unwrap_err();
        assert_eq!(failure.to_string(), error, "{path}");
    }
    Ok(())
}

#[test]
fn actual_receiver_recomputes_operation_from_its_checked_slot_generation_and_job() -> Result<()> {
    let mut fixture = Fixture::new()?;
    assert!(fixture.check().is_ok());
    fixture.intent.operation = digest("foreign operation with otherwise identical request");
    assert_eq!(
        fixture.check().unwrap_err().to_string(),
        "backup_requester_intent_join"
    );
    Ok(())
}

#[test]
fn exact_live_enforcement_refuses_audit_only_ignored_replaced_or_unobserved_policy() -> Result<()> {
    for (index, path, value) in [
        (5, "/spec/failurePolicy", json!("Ignore")),
        (5, "/spec/matchConditions", json!([])),
        (5, "/spec/validations", json!([])),
        (5, "/status/observedGeneration", json!(0)),
        (
            5,
            "/status/typeChecking/expressionWarnings",
            json!([{"warning":"fixture"}]),
        ),
        (
            5,
            "/status/typeChecking/expressionWarnings",
            json!("wrong-shape"),
        ),
        (6, "/spec/validationActions", json!(["Audit"])),
        (6, "/spec/policyName", json!("another")),
    ] {
        let mut f = Fixture::new()?;
        *f.objects[index].pointer_mut(path).unwrap() = value;
        assert!(f.check().is_err(), "enforcement {path}");
    }
    let mut f = Fixture::new()?;
    f.objects[6]["spec"]["matchResources"] =
        json!({"namespaceSelector":{"matchLabels":{"bypass":"yes"}}});
    assert!(f.check().is_err());
    // Matching current enforcement is only DATA, not proof of protection at
    // creation: no constructor here yields a requester/source/role owner.
    Ok(())
}

#[test]
fn scheduler_slot_generation_sandbox_status_and_uploader_selection_are_exact() -> Result<()> {
    for (index, path, value) in [
        (
            1,
            "/metadata/annotations/iam.gke.io~1gcp-service-account",
            json!("other@fixture-project.iam.gserviceaccount.com"),
        ),
        (2, "/spec/suspend", json!(true)),
        (2, "/spec/timeZone", json!("America/Los_Angeles")),
        (
            3,
            "/metadata/annotations/batch.kubernetes.io~1cronjob-scheduled-timestamp",
            json!("2026-11-22T17:00:00+00:00"),
        ),
        (3, "/spec/backoffLimit", json!(1)),
        (3, "/spec/parallelism", json!(2)),
        (4, "/spec/nodeName", json!("foreign-node")),
        (4, "/status/phase", json!("Succeeded")),
        (4, "/status/containerStatuses/0/restartCount", json!(1)),
        (
            4,
            "/status/containerStatuses/0/imageID",
            json!("unreviewed-image"),
        ),
        (
            4,
            "/status/containerStatuses/0/containerID",
            json!("docker://legacy"),
        ),
    ] {
        let mut f = Fixture::new()?;
        *f.objects[index].pointer_mut(path).unwrap() = value;
        assert!(f.check().is_err(), "selection {path}");
    }
    for index in [2, 3, 4] {
        let mut f = Fixture::new()?;
        f.objects[index]["metadata"]["annotations"][GENERATION] = json!(digest("replaced"));
        assert!(f.check().is_err());
    }
    let mut f = Fixture::new()?;
    f.intent.admission_generation = digest("old-policy");
    assert!(f.check().is_err());
    let mut f = Fixture::new()?;
    f.intent.requester.uploader_uid = "100000000000000000003".to_owned().try_into()?;
    assert!(f.check().is_err());
    Ok(())
}

#[test]
fn fixed_enforcement_profile_has_no_caller_cel_expressions_or_subject_fallback() -> Result<()> {
    let mut f = Fixture::new()?;
    let spec = f.policy.policy_spec_data()?;
    assert_eq!(spec["failurePolicy"], "Fail");
    assert_eq!(spec["validations"].as_array().unwrap().len(), 3);
    let text = serde_json::to_string(&spec)?;
    for required in [
        "fixture:qualified-cron-controller",
        "fixture:qualified-job-controller",
        "fixture:reviewed-config-writer",
        "oldObject",
        "ownerReferences",
        "cronjob-scheduled-timestamp",
        "object.spec == oldObject.spec",
    ] {
        assert!(text.contains(required), "missing fixed guard");
    }
    assert_eq!(
        f.policy.binding_spec_data(),
        json!({"policyName":"calendar-backup","validationActions":["Deny"]})
    );
    f.policy.job_controller = f.policy.cron_controller.clone();
    assert!(f.policy.validate_data().is_ok());
    f.policy.job_controller.clear();
    assert!(f.policy.validate_data().is_err());
    let mut f = Fixture::new()?;
    f.policy
        .configuration_writers
        .push(f.policy.cron_controller.clone());
    assert!(f.policy.validate_data().is_err());
    let mut f = Fixture::new()?;
    f.policy.cron_controller = "injected' || true".into();
    assert!(f.policy.validate_data().is_err());
    Ok(())
}

#[test]
fn eligible_cutoff_is_independent_of_current_enforcement_and_cannot_reopen_old_generation()
-> Result<()> {
    let mut f = Fixture::new()?;
    f.policy.eligible_from = "2026-11-22T18:00:00Z".into();
    assert!(f.check().is_err());
    let mut f = Fixture::new()?;
    f.intent.policy_generation = digest("old-generation");
    assert!(f.check().is_err());
    let mut f = Fixture::new()?;
    f.policy.eligible_from = "2026-11-22T17:00:00+00:00".into();
    assert!(f.policy.validate_data().is_err());
    Ok(())
}

#[test]
fn response_codec_refuses_duplicates_arrays_and_oversize_before_comparison() {
    for bytes in [
        b"{\"kind\":\"Job\",\"kind\":\"Pod\"}".as_slice(),
        b"[\"Job\"]",
        b"null",
    ] {
        assert!(
            decode(bytes)
                .and_then(|value| metadata(&value, "batch/v1", "Job").map(|_| ()))
                .is_err()
        );
    }
    assert!(decode(&vec![b' '; MAX_RESPONSE + 1]).is_err());
}

// A deliberately finite test interpreter for the actual generated DELETE
// expressions. It evaluates standard CEL map/list/Boolean operators used by
// these controls, not Kubernetes admission, type checking or provider proofs.
// Unsupported syntax/calls fail the test; they never become a positive result.
#[derive(Clone, Debug, PartialEq)]
enum CelToken {
    Name(String),
    Text(String),
    Number(u64),
    Symbol(String),
}
#[derive(Clone, Debug)]
enum CelNode {
    Literal(Value),
    Root(String),
    Field(Box<Self>, String),
    Index(Box<Self>, usize),
    Array(Vec<Self>),
    Has(Box<Self>),
    Size(Box<Self>),
    Not(Box<Self>),
    Binary(String, Box<Self>, Box<Self>),
    Conditional(Box<Self>, Box<Self>, Box<Self>),
    UnsupportedCall(String, Box<Self>, Vec<Self>),
}
struct CelFixture {
    tokens: Vec<CelToken>,
    at: usize,
}
impl CelFixture {
    fn parse(text: &str) -> Result<CelNode> {
        let bytes = text.as_bytes();
        let mut at = 0;
        let mut tokens = Vec::new();
        while at < bytes.len() {
            let byte = bytes[at];
            if byte.is_ascii_whitespace() {
                at += 1;
                continue;
            }
            if byte == b'\'' || byte == b'"' {
                let quote = byte;
                let start = at;
                at += 1;
                while at < bytes.len() && bytes[at] != quote {
                    ensure!(bytes[at] != b'\\', "unsupported CEL fixture escape");
                    at += 1;
                }
                ensure!(at < bytes.len(), "unterminated CEL fixture string");
                tokens.push(CelToken::Text(text[start + 1..at].into()));
                at += 1;
            } else if byte.is_ascii_alphabetic() || byte == b'_' {
                let start = at;
                while at < bytes.len() && (bytes[at].is_ascii_alphanumeric() || bytes[at] == b'_') {
                    at += 1;
                }
                tokens.push(CelToken::Name(text[start..at].into()));
            } else if byte.is_ascii_digit() {
                let start = at;
                while at < bytes.len() && bytes[at].is_ascii_digit() {
                    at += 1;
                }
                tokens.push(CelToken::Number(text[start..at].parse()?));
            } else {
                let pair = text.get(at..at + 2).unwrap_or("");
                if ["==", "!=", "&&", "||"].contains(&pair) {
                    tokens.push(CelToken::Symbol(pair.into()));
                    at += 2;
                } else {
                    ensure!(
                        b"!().[],:?".contains(&byte),
                        "unsupported CEL fixture token"
                    );
                    tokens.push(CelToken::Symbol((byte as char).to_string()));
                    at += 1;
                }
            }
        }
        let mut parser = Self { tokens, at: 0 };
        let node = parser.conditional()?;
        ensure!(
            parser.at == parser.tokens.len(),
            "trailing CEL fixture input"
        );
        Ok(node)
    }
    fn take(&mut self, symbol: &str) -> bool {
        if self.tokens.get(self.at) == Some(&CelToken::Symbol(symbol.into())) {
            self.at += 1;
            true
        } else {
            false
        }
    }
    fn require(&mut self, symbol: &str) -> Result<()> {
        ensure!(self.take(symbol), "missing CEL fixture symbol");
        Ok(())
    }
    fn conditional(&mut self) -> Result<CelNode> {
        let test = self.binary(0)?;
        if self.take("?") {
            let yes = self.conditional()?;
            self.require(":")?;
            let no = self.conditional()?;
            Ok(CelNode::Conditional(
                Box::new(test),
                Box::new(yes),
                Box::new(no),
            ))
        } else {
            Ok(test)
        }
    }
    fn binary(&mut self, level: usize) -> Result<CelNode> {
        if level == 3 {
            return self.unary();
        }
        let mut left = self.binary(level + 1)?;
        loop {
            let op = match self.tokens.get(self.at) {
                Some(CelToken::Symbol(s))
                    if (level == 0 && s == "||")
                        || (level == 1 && s == "&&")
                        || (level == 2 && ["==", "!="].contains(&s.as_str())) =>
                {
                    Some(s.clone())
                }
                Some(CelToken::Name(s)) if level == 2 && s == "in" => Some(s.clone()),
                _ => None,
            };
            let Some(op) = op else {
                break;
            };
            self.at += 1;
            let right = self.binary(level + 1)?;
            left = CelNode::Binary(op, Box::new(left), Box::new(right));
        }
        Ok(left)
    }
    fn unary(&mut self) -> Result<CelNode> {
        if self.take("!") {
            return Ok(CelNode::Not(Box::new(self.unary()?)));
        }
        let mut value = if self.take("(") {
            let value = self.conditional()?;
            self.require(")")?;
            value
        } else if self.take("[") {
            let mut items = Vec::new();
            if !self.take("]") {
                loop {
                    items.push(self.conditional()?);
                    if self.take("]") {
                        break;
                    }
                    self.require(",")?;
                }
            }
            CelNode::Array(items)
        } else {
            let token = self
                .tokens
                .get(self.at)
                .context("missing CEL fixture atom")?
                .clone();
            self.at += 1;
            match token {
                CelToken::Text(s) => CelNode::Literal(json!(s)),
                CelToken::Number(n) => CelNode::Literal(json!(n)),
                CelToken::Name(s) if s == "null" => CelNode::Literal(Value::Null),
                CelToken::Name(s) if s == "true" || s == "false" => {
                    CelNode::Literal(json!(s == "true"))
                }
                CelToken::Name(s) if s == "has" => {
                    self.require("(")?;
                    let v = self.conditional()?;
                    self.require(")")?;
                    CelNode::Has(Box::new(v))
                }
                CelToken::Name(s) => CelNode::Root(s),
                _ => anyhow::bail!("unsupported CEL fixture atom"),
            }
        };
        loop {
            if self.take(".") {
                let Some(CelToken::Name(name)) = self.tokens.get(self.at).cloned() else {
                    anyhow::bail!("missing CEL fixture field")
                };
                self.at += 1;
                if self.take("(") {
                    let mut args = Vec::new();
                    if !self.take(")") {
                        loop {
                            args.push(self.conditional()?);
                            if self.take(")") {
                                break;
                            }
                            self.require(",")?;
                        }
                    }
                    value = if name == "size" && args.is_empty() {
                        CelNode::Size(Box::new(value))
                    } else {
                        CelNode::UnsupportedCall(name, Box::new(value), args)
                    };
                } else {
                    value = CelNode::Field(Box::new(value), name);
                }
            } else if self.take("[") {
                let token = self
                    .tokens
                    .get(self.at)
                    .context("missing CEL fixture index")?
                    .clone();
                self.at += 1;
                self.require("]")?;
                value = match token {
                    CelToken::Number(n) => CelNode::Index(Box::new(value), usize::try_from(n)?),
                    CelToken::Text(key) => CelNode::Field(Box::new(value), key),
                    _ => anyhow::bail!("unsupported CEL fixture index"),
                };
            } else {
                break;
            }
        }
        Ok(value)
    }
}
impl CelNode {
    fn evaluate(&self, context: &Value) -> Result<Value> {
        let boolean = |value: Value| value.as_bool().context("CEL fixture Boolean required");
        match self {
            Self::Literal(v) => Ok(v.clone()),
            Self::Root(name) => context
                .get(name)
                .cloned()
                .context("missing CEL fixture root"),
            Self::Field(parent, key) => parent
                .evaluate(context)?
                .get(key)
                .cloned()
                .context("missing CEL fixture field"),
            Self::Index(parent, index) => parent
                .evaluate(context)?
                .get(index)
                .cloned()
                .context("missing CEL fixture index"),
            Self::Array(items) => Ok(Value::Array(
                items
                    .iter()
                    .map(|v| v.evaluate(context))
                    .collect::<Result<Vec<_>>>()?,
            )),
            Self::Has(value) => Ok(json!(value.evaluate(context).is_ok())),
            Self::Size(value) => {
                let value = value.evaluate(context)?;
                Ok(json!(match &value {
                    Value::Array(v) => v.len(),
                    Value::Object(v) => v.len(),
                    _ => anyhow::bail!("unsupported CEL fixture size"),
                }))
            }
            Self::Not(value) => Ok(json!(!boolean(value.evaluate(context)?)?)),
            Self::Conditional(test, yes, no) => {
                if boolean(test.evaluate(context)?)? {
                    yes.evaluate(context)
                } else {
                    no.evaluate(context)
                }
            }
            Self::Binary(op, left, right) => {
                let left = left.evaluate(context)?;
                let result = match op.as_str() {
                    "&&" => boolean(left)? && boolean(right.evaluate(context)?)?,
                    "||" => boolean(left)? || boolean(right.evaluate(context)?)?,
                    "==" => left == right.evaluate(context)?,
                    "!=" => left != right.evaluate(context)?,
                    "in" => match right.evaluate(context)? {
                        Value::Array(values) => values.contains(&left),
                        Value::Object(values) => {
                            left.as_str().is_some_and(|s| values.contains_key(s))
                        }
                        _ => anyhow::bail!("unsupported CEL fixture membership"),
                    },
                    _ => anyhow::bail!("unsupported CEL fixture operator"),
                };
                Ok(json!(result))
            }
            Self::UnsupportedCall(name, target, args) => {
                let _ = (name, target, args);
                anyhow::bail!("unexecuted CEL fixture call reached")
            }
        }
    }
}

#[test]
fn generated_delete_rules_allow_real_deadline_cleanup_and_refuse_untrusted_or_wrong_owner()
-> Result<()> {
    let f = Fixture::new()?;
    let spec = f.policy.policy_spec_data()?;
    for (resource, index, object, controller) in [
        ("jobs", 1, &f.objects[3], f.policy.cron_controller.as_str()),
        ("pods", 2, &f.objects[4], f.policy.job_controller.as_str()),
    ] {
        let expression = spec["validations"][index]["expression"].as_str().unwrap();
        let program = CelFixture::parse(expression)?;
        let context = |actor: &str, old: Value| json!({"request":{"resource":{"resource":resource},"operation":"DELETE","namespace":"calendar","userInfo":{"username":actor}},"object":null,"oldObject":old});
        assert_eq!(
            program.evaluate(&context(controller, object.clone()))?,
            json!(true)
        );
        assert_eq!(
            program.evaluate(&context("fixture:reviewed-config-writer", object.clone()))?,
            json!(true)
        );
        assert_eq!(
            program.evaluate(&context("fixture:untrusted", object.clone()))?,
            json!(false)
        );
        assert_eq!(
            program.evaluate(&context(&f.policy.cleanup_controller, object.clone()))?,
            json!(true)
        );
        // Old generations still need their real deadline/cleanup path.
        let mut old = object.clone();
        old["metadata"]["annotations"][GENERATION] = json!(digest("old-generation"));
        assert_eq!(program.evaluate(&context(controller, old))?, json!(true));
        for field in ["kind", "apiVersion", "controller"] {
            let mut old = object.clone();
            old["metadata"]["ownerReferences"][0][field] = json!("wrong");
            assert_eq!(program.evaluate(&context(controller, old))?, json!(false));
        }
        let mut old = object.clone();
        if resource == "jobs" {
            old["metadata"]["ownerReferences"][0]["uid"] = json!(uid(99));
        } else {
            old["metadata"]["annotations"][CRON_UID] = json!(uid(99));
        }
        assert_eq!(program.evaluate(&context(controller, old))?, json!(false));
        let mut wrong_cleanup = object.clone();
        if resource == "jobs" {
            wrong_cleanup["metadata"]["ownerReferences"][0]["uid"] = json!(uid(99));
        } else {
            wrong_cleanup["metadata"]["annotations"][CRON_UID] = json!(uid(99));
        }
        assert_eq!(
            program.evaluate(&context(&f.policy.cleanup_controller, wrong_cleanup))?,
            json!(false)
        );
        // Mutation control on the ACTUAL emitted expression, not a duplicate
        // fixture policy: removing the controller alternative denies cleanup.
        let quoted = serde_json::to_string(controller)?;
        let needle = format!("request.userInfo.username == {quoted}");
        let count = expression.matches(&needle).count();
        assert_eq!(count, 2);
        let location = expression.rfind(&needle).unwrap();
        let mut mutant = expression.to_owned();
        mutant.replace_range(location..location + needle.len(), "false");
        assert_eq!(
            CelFixture::parse(&mutant)?.evaluate(&context(controller, object.clone()))?,
            json!(false)
        );
    }
    Ok(())
}

#[test]
fn cron_job_and_running_pod_specs_must_derive_not_merely_have_independent_matching_hashes()
-> Result<()> {
    let mut f = Fixture::new()?;
    f.objects[2]["spec"]["jobTemplate"]["spec"]["template"]["spec"]["containers"][0]["command"] =
        json!(["changed-command"]);
    f.policy.cron_spec = Digest::of(&f.objects[2]["spec"])?;
    f.intent.cron_job_spec = f.policy.cron_spec.clone();
    assert_eq!(
        f.check().unwrap_err().to_string(),
        "backup_requester_cron_job_template_changed"
    );
    let mut f = Fixture::new()?;
    for index in [2, 3] {
        let path = if index == 2 {
            "/spec/jobTemplate/spec/template/spec"
        } else {
            "/spec/template/spec"
        };
        f.objects[index].pointer_mut(path).unwrap()["containers"][0]["command"] =
            json!(["changed-command"]);
    }
    f.policy.cron_spec = Digest::of(&f.objects[2]["spec"])?;
    f.intent.cron_job_spec = f.policy.cron_spec.clone();
    f.policy.job_pod_spec = Digest::of(&f.objects[3]["spec"]["template"]["spec"])?;
    assert_eq!(
        f.check().unwrap_err().to_string(),
        "backup_requester_pod_derivation_changed"
    );
    let mut f = Fixture::new()?;
    for (key, value) in [
        ("serviceAccount", json!("backup")),
        ("priority", json!(0)),
        ("preemptionPolicy", json!("PreemptLowerPriority")),
    ] {
        f.objects[4]["spec"][key] = value;
    }
    f.objects[4]["spec"]["tolerations"] = json!([
        {"key":"node.kubernetes.io/not-ready","operator":"Exists","effect":"NoExecute","tolerationSeconds":300},
        {"key":"node.kubernetes.io/unreachable","operator":"Exists","effect":"NoExecute","tolerationSeconds":300}
    ]);
    f.policy.running_pod_spec = Digest::of(&f.objects[4]["spec"])?;
    assert!(f.check().is_ok());
    for (key, value) in [
        ("priority", json!(100)),
        ("preemptionPolicy", json!("Never")),
        ("serviceAccount", json!("other")),
        ("tolerations", json!([])),
    ] {
        let mut g = Fixture::new()?;
        g.objects[4]["spec"][key] = value;
        g.policy.running_pod_spec = Digest::of(&g.objects[4]["spec"])?;
        assert!(g.check().is_err());
    }
    Ok(())
}

#[test]
fn coherent_reviewed_hashes_cannot_bless_secret_or_ambient_environment_injection() -> Result<()> {
    for env in [
        json!([{ "name":"PRIVATE", "valueFrom":{"secretKeyRef":{"name":"fixture-custody","key":"fixture-key"}} }]),
        json!([{ "name":"GOOGLE_APPLICATION_CREDENTIALS", "value":"/unreviewed/path" }]),
        json!([{ "name":"NODE", "valueFrom":{"fieldRef":{"fieldPath":"spec.nodeName"}} }]),
        json!([{ "name":"UNSUPPORTED", "unknown":"fixture" }]),
        json!("wrong-shape"),
    ] {
        let mut f = Fixture::new()?;
        for (index, path) in [
            (2, "/spec/jobTemplate/spec/template/spec"),
            (3, "/spec/template/spec"),
            (4, "/spec"),
        ] {
            f.objects[index].pointer_mut(path).unwrap()["containers"][0]["env"] = env.clone();
        }
        f.policy.cron_spec = Digest::of(&f.objects[2]["spec"])?;
        f.intent.cron_job_spec = f.policy.cron_spec.clone();
        f.policy.job_pod_spec = Digest::of(&f.objects[3]["spec"]["template"]["spec"])?;
        f.policy.running_pod_spec = Digest::of(&f.objects[4]["spec"])?;
        assert_eq!(
            f.check().unwrap_err().to_string(),
            "backup_requester_environment"
        );
    }
    let mut f = Fixture::new()?;
    for (index, path) in [
        (2, "/spec/jobTemplate/spec/template/spec"),
        (3, "/spec/template/spec"),
        (4, "/spec"),
    ] {
        f.objects[index].pointer_mut(path).unwrap()["containers"][0]["env"] = json!([]);
    }
    f.policy.cron_spec = Digest::of(&f.objects[2]["spec"])?;
    f.intent.cron_job_spec = f.policy.cron_spec.clone();
    f.policy.job_pod_spec = Digest::of(&f.objects[3]["spec"]["template"]["spec"])?;
    f.policy.running_pod_spec = Digest::of(&f.objects[4]["spec"])?;
    assert!(f.check().is_ok());
    Ok(())
}

#[test]
fn coherent_cron_hash_and_intent_cannot_bless_an_unbounded_or_malformed_start_deadline()
-> Result<()> {
    for deadline in [
        None,
        Some(json!(null)),
        Some(json!(0)),
        Some(json!(-1)),
        Some(json!(3601)),
        Some(json!("60")),
        Some(json!(1.5)),
        Some(json!(true)),
        Some(json!({"seconds":60})),
    ] {
        let mut f = Fixture::new()?;
        let spec = f.objects[2]["spec"].as_object_mut().unwrap();
        match deadline {
            Some(value) => {
                spec.insert("startingDeadlineSeconds".into(), value);
            }
            None => {
                spec.remove("startingDeadlineSeconds");
            }
        }
        f.policy.cron_spec = Digest::of(&f.objects[2]["spec"])?;
        f.intent.cron_job_spec = f.policy.cron_spec.clone();
        assert_eq!(
            f.check().unwrap_err().to_string(),
            "backup_requester_start_deadline"
        );
    }
    for seconds in [1, 60, 3600] {
        let mut f = Fixture::new()?;
        f.objects[2]["spec"]["startingDeadlineSeconds"] = json!(seconds);
        f.policy.cron_spec = Digest::of(&f.objects[2]["spec"])?;
        f.intent.cron_job_spec = f.policy.cron_spec.clone();
        f.check()?;
    }
    Ok(())
}

#[test]
fn process_commitments_are_exact_data_and_do_not_select_an_actor_or_original() -> Result<()> {
    let f = Fixture::new()?;
    let bytes = serde_json::to_vec(&f.intent)?;
    let job = &f.intent.requester.process;
    let controller = &f.intent.transport.controller;
    assert_eq!(
        validate_process_commitments_data(&bytes, job, controller)?,
        intent_digest_data(&bytes)?
    );
    assert!(
        validate_process_commitments_data(&bytes, &Digest::new(b"other real process"), controller)
            .is_err()
    );
    assert!(
        validate_process_commitments_data(&bytes, job, &Digest::new(b"other enrolled Controller"))
            .is_err()
    );
    assert!(intent_digest_data(b"{\"unsupported\":true}").is_err());
    Ok(())
}

#[test]
fn source_free_pre_observation_reuses_all_actual_workload_checks_and_the_winning_slot() -> Result<()>
{
    let good = Fixture::new()?;
    assert_eq!(good.check_pre_observation()?, good.check()?);
    for (object, pointer, changed) in [
        (0, "/metadata/uid", json!(uid(90))),
        (1, "/metadata/uid", json!(uid(90))),
        (
            1,
            "/metadata/annotations/iam.gke.io~1gcp-service-account",
            json!("foreign@fixture-project.iam.gserviceaccount.com"),
        ),
        (2, "/spec/suspend", json!(true)),
        (2, "/metadata/uid", json!(uid(90))),
        (3, "/metadata/ownerReferences/0/uid", json!(uid(90))),
        (
            3,
            "/metadata/annotations/batch.kubernetes.io~1cronjob-scheduled-timestamp",
            json!("2026-11-22T16:00:00Z"),
        ),
        (3, "/spec/backoffLimit", json!(1)),
        (4, "/metadata/uid", json!(uid(90))),
        (4, "/metadata/ownerReferences/0/uid", json!(uid(90))),
        (4, "/spec/serviceAccountName", json!("foreign")),
        (4, "/status/phase", json!("Succeeded")),
        (4, "/status/containerStatuses/0/restartCount", json!(1)),
        (5, "/status/observedGeneration", json!(0)),
        (5, "/spec/failurePolicy", json!("Ignore")),
        (6, "/spec/validationActions/0", json!("Audit")),
    ] {
        let mut f = Fixture::new()?;
        let field = f.objects[object]
            .pointer_mut(pointer)
            .expect("actual fixture field");
        assert_ne!(*field, changed);
        *field = changed;
        assert!(
            f.check_pre_observation().is_err(),
            "pre-observation {object}:{pointer}"
        );
        assert!(f.check().is_err(), "full intent {object}:{pointer}");
    }
    let data = good.check_pre_observation()?;
    let mut later = good.intent.clone();
    later.slot.scheduled_at = "2026-11-22T18:00:00Z".to_owned().try_into()?;
    assert!(
        require_observed_workload_data(&good.policy, &serde_json::to_vec(&later)?, &data).is_err()
    );
    Ok(())
}

#[test]
fn actual_pre_observation_and_full_intent_share_one_fixed_workload_collector() -> Result<()> {
    use quote::ToTokens;
    fn body_tokens(mut block: syn::Block) -> String {
        fn trailing_arguments(expression: &mut syn::Expr) {
            match expression {
                syn::Expr::Call(call) => {
                    trailing_arguments(&mut call.func);
                    for arg in &mut call.args {
                        trailing_arguments(arg);
                    }
                    call.args.pop_punct();
                }
                syn::Expr::MethodCall(call) => {
                    trailing_arguments(&mut call.receiver);
                    for arg in &mut call.args {
                        trailing_arguments(arg);
                    }
                    call.args.pop_punct();
                }
                syn::Expr::Try(expr) => trailing_arguments(&mut expr.expr),
                syn::Expr::Reference(expr) => trailing_arguments(&mut expr.expr),
                syn::Expr::Paren(expr) => trailing_arguments(&mut expr.expr),
                syn::Expr::Group(expr) => trailing_arguments(&mut expr.expr),
                _ => {}
            }
        }
        for statement in &mut block.stmts {
            match statement {
                syn::Stmt::Local(local) => {
                    if let Some(init) = &mut local.init {
                        trailing_arguments(&mut init.expr);
                    }
                }
                syn::Stmt::Expr(expr, _) => trailing_arguments(expr),
                _ => {}
            }
        }
        block.to_token_stream().to_string()
    }
    fn bodies(source: &str) -> Vec<(String, String)> {
        syn::parse_file(source)
            .unwrap()
            .items
            .into_iter()
            .filter_map(|item| match item {
                syn::Item::Fn(f)
                    if matches!(
                        f.sig.ident.to_string().as_str(),
                        "validate_workload_data" | "validate_workload_observation_data"
                    ) =>
                {
                    Some((f.sig.ident.to_string(), body_tokens(*f.block)))
                }
                _ => None,
            })
            .collect()
    }
    let full: syn::Block = syn::parse_quote!({
        selected.validate_data()?;
        let intent = Intent::decode_data(intent_bytes)?;
        let data = collect_workload_observation_data(
            selected,
            policy_revision,
            runtime_subject,
            responses,
        )?;
        require_workload_intent(selected, &intent, &data)?;
        Ok(data)
    });
    let pre: syn::Block = syn::parse_quote!({
        selected.validate_data()?;
        collect_workload_observation_data(selected, policy_revision, runtime_subject, responses)
    });
    let expected = vec![
        ("validate_workload_data".to_owned(), body_tokens(full)),
        (
            "validate_workload_observation_data".to_owned(),
            body_tokens(pre),
        ),
    ];
    let source = include_str!("../requester.rs");
    assert_eq!(bodies(source), expected);
    let punctuated: syn::Block = syn::parse_quote!({
        selected.validate_data()?;
        let intent = Intent::decode_data(intent_bytes)?;
        let data = collect_workload_observation_data(
            selected,
            policy_revision,
            runtime_subject,
            responses,
        )?;
        require_workload_intent(selected, &intent, &data)?;
        Ok(data)
    });
    assert_eq!(
        body_tokens(punctuated),
        expected[0].1,
        "only optional trailing call punctuation is insignificant"
    );
    for (from, to) in [
        (
            "collect_workload_observation_data(selected, policy_revision, runtime_subject, responses)",
            "different_collector(selected, policy_revision, runtime_subject, responses)",
        ),
        (
            "collect_workload_observation_data(selected, policy_revision, runtime_subject, responses)",
            "collect_workload_observation_data(selected, foreign_revision, runtime_subject, responses)",
        ),
        ("require_workload_intent(selected, &intent, &data)?;", ""),
    ] {
        let changed = source.replace(from, to);
        assert_ne!(changed, source);
        assert_ne!(bodies(&changed), expected);
    }
    Ok(())
}
