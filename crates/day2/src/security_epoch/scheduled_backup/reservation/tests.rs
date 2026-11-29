//! Portable comparison/codec models only. No real Job, native owner, provider
//! request, source capture or accepting requester is constructed by these tests.
use super::super::*;
use super::*;
use day2_capabilities::{
    Name,
    security_epoch::{EpochIam, EpochProvider},
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

fn digest(value: &str) -> Digest {
    Digest::new(value.as_bytes())
}

fn uid(index: u64) -> WorkloadUid {
    format!("12345678-1234-1234-1234-{index:012x}")
        .try_into()
        .unwrap()
}

fn name(value: &str) -> Name {
    value.to_owned().try_into().unwrap()
}

pub(in crate::security_epoch::scheduled_backup) fn selection() -> EpochStore {
    EpochStore {
        scope: AuthorityScope {
            installation: name("fixture"),
            environment: name("test"),
            app: name("calendar"),
        },
        provider: EpochProvider::FirestoreNativeV1 {
            project: name("fixture-project"),
            project_number: 7.try_into().unwrap(),
            database: name("control"),
            database_uid: uid(50).0,
            iam_source: EpochIam::GkeWorkloadIdentityV1 {
                service_account: "controller@fixture-project.iam.gserviceaccount.com".into(),
                service_account_uid: "100000000000000000001".to_owned().try_into().unwrap(),
            },
        },
        key_set: digest("keys"),
        max_lease_seconds: 5,
    }
}

fn intent(selected: &EpochStore) -> Intent {
    Intent {
        slot: Slot {
            scope: selected.scope.clone(),
            cron_job_uid: uid(1),
            scheduled_at: "2026-11-22T17:00:00Z".to_owned().try_into().unwrap(),
        },
        policy_generation: digest("policy-one"),
        admission_generation: digest("admission-one"),
        cron_job_spec: digest("cron-spec"),
        requester: Requester {
            cluster: digest("cluster"),
            node: digest("node"),
            namespace_uid: uid(2),
            job_uid: uid(3),
            pod_uid: uid(4),
            ksa_uid: uid(5),
            uploader_uid: "100000000000000000002".to_owned().try_into().unwrap(),
            image: digest("image"),
            executable: digest("executable"),
            process: digest("process"),
        },
        source: Source {
            store: Digest::of(selected).unwrap(),
            authority: digest("authority"),
            epoch: 7.try_into().unwrap(),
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
        operation: digest("operation"),
        destination: Destination {
            bucket: "fixture-private-backups".into(),
            prefix: "calendar/20261122T170000Z".into(),
            readers: digest("reviewed-readers"),
        },
    }
}

pub(in crate::security_epoch::scheduled_backup) fn ack() -> Vec<u8> {
    serde_json::to_vec(&json!({"writeResults":[{"updateTime":"2026-11-22T17:00:01.000001Z"}],"commitTime":"2026-11-22T17:00:01.000001Z"})).unwrap()
}

fn pending(selected: &EpochStore, value: &Intent) -> CreateTurn {
    let mut turn = CreateTurn::new_data(selected, &serde_json::to_vec(value).unwrap()).unwrap();
    turn.submit_data().unwrap();
    turn
}

fn stored(write: &Value) -> Value {
    let mut doc = write["writes"][0]["update"].clone();
    doc["createTime"] = json!("2026-11-22T17:00:01.000001Z");
    doc["updateTime"] = doc["createTime"].clone();
    doc
}

#[test]
fn canonical_slot_and_uid_profile_refuses_aliases_and_unsupported_forms() -> Result<()> {
    for raw in [
        "2026-11-22T17:00:00+00:00",
        "2026-11-22T17:00:00.000Z",
        "2026-11-22T17:00:00z",
        "2026-11-22 17:00:00Z",
        "2026-02-30T00:00:00Z",
        "2026-11-22T17:00:60Z",
    ] {
        assert!(
            ScheduledSlot::try_from(raw.to_owned()).is_err(),
            "unsupported slot"
        );
    }
    let _: ScheduledSlot = "2026-11-22T17:00:00Z".to_owned().try_into()?;
    for raw in [
        "",
        "job-name",
        "12345678-1234-1234-1234-123456789ABC",
        "12345678/1234/1234/1234/123456789abc",
    ] {
        assert!(WorkloadUid::try_from(raw.to_owned()).is_err());
    }
    Ok(())
}

#[test]
fn stable_slot_excludes_every_generation_winner_source_transport_and_destination_field()
-> Result<()> {
    let selected = selection();
    let original = intent(&selected);
    let key = original.slot.key_data()?;
    let expected_name = document_name_data(&selected, &original.slot)?;
    let original_commitment = original.commitment_data()?;
    let mut variants = Vec::new();
    macro_rules! changed { ($path:ident $(.$tail:ident)*, $value:expr) => {{ let mut next = original.clone(); next.$path$(.$tail)* = $value; variants.push(next); }}; }
    changed!(policy_generation, digest("policy-two"));
    changed!(admission_generation, digest("admission-two"));
    changed!(cron_job_spec, digest("new-template"));
    changed!(requester.cluster, digest("foreign-cluster"));
    changed!(requester.node, digest("replacement-node"));
    changed!(requester.namespace_uid, uid(20));
    changed!(requester.job_uid, uid(21));
    changed!(requester.pod_uid, uid(22));
    changed!(requester.ksa_uid, uid(23));
    changed!(
        requester.uploader_uid,
        "100000000000000000003".to_owned().try_into()?
    );
    changed!(requester.image, digest("replacement-image"));
    changed!(requester.executable, digest("replacement-executable"));
    changed!(requester.process, digest("replacement-process"));
    changed!(source.store, digest("replacement-selection"));
    changed!(source.authority, digest("replacement-authority"));
    changed!(source.epoch, 8.try_into()?);
    changed!(source.artifact, digest("replacement-artifact"));
    changed!(transport.controller, digest("replacement-controller"));
    changed!(transport.connection, digest("replacement-connection"));
    changed!(
        transport.requester_nonce,
        digest("replacement-requester-nonce")
    );
    changed!(
        transport.controller_nonce,
        digest("replacement-controller-nonce")
    );
    changed!(transport.original, digest("replacement-original"));
    changed!(operation, digest("replacement-operation"));
    changed!(destination.bucket, "other-private-bucket".into());
    changed!(destination.prefix, "calendar/20261122T180000Z".into());
    changed!(destination.readers, digest("replacement-readers"));
    assert_eq!(variants.len(), 26);
    for value in variants {
        assert_eq!(value.slot.key_data()?, key);
        assert_eq!(document_name_data(&selected, &value.slot)?, expected_name);
        assert_ne!(value.commitment_data()?, original_commitment);
    }
    assert!(expected_name.contains("/documents/day2_scheduled_backup_attempts_v1/"));
    Ok(())
}

#[test]
fn stable_key_has_an_explicit_primitive_wire_vector_independent_of_scope_record_layout()
-> Result<()> {
    let value = intent(&selection());
    let canonical = br#"["day2-scheduled-backup-slot-v1","fixture","test","calendar","12345678-1234-1234-1234-000000000001","2026-11-22T17:00:00Z"]"#;
    assert_eq!(value.slot.key_data()?, Digest::new(canonical));
    Ok(())
}

#[test]
fn only_scope_cronjob_and_canonical_slot_partition_the_stable_key() -> Result<()> {
    let original = intent(&selection()).slot;
    let mut slots = Vec::new();
    for field in 0..5 {
        let mut next = original.clone();
        match field {
            0 => next.scope.installation = name("different-installation"),
            1 => next.scope.environment = name("different-environment"),
            2 => next.scope.app = name("different-app"),
            3 => next.cron_job_uid = uid(999),
            4 => next.scheduled_at = "2026-11-22T18:00:00Z".to_owned().try_into()?,
            _ => unreachable!(),
        }
        slots.push(next);
    }
    let mut keys = BTreeSet::from([original.key_data()?.as_str().to_owned()]);
    for slot in slots {
        assert!(keys.insert(slot.key_data()?.as_str().to_owned()));
    }
    assert_eq!(keys.len(), 6);
    Ok(())
}

#[test]
fn full_intent_is_bounded_canonical_map_data_not_a_legacy_or_sequence_shape() -> Result<()> {
    let original = intent(&selection());
    let bytes = serde_json::to_vec(&original)?;
    assert_eq!(Intent::decode_data(&bytes)?, original);
    let mut extra = serde_json::to_value(&original)?;
    extra["unknown"] = json!(true);
    assert!(Intent::decode_data(&serde_json::to_vec(&extra)?).is_err());
    let canonical = String::from_utf8(bytes)?;
    let key = format!(
        "\"policy_generation\":\"{}\"",
        original.policy_generation.as_str()
    );
    let duplicate = canonical.replacen(&key, &format!("{key},{key}"), 1);
    assert!(Intent::decode_data(duplicate.as_bytes()).is_err());
    assert!(Intent::decode_data(format!(" {canonical}").as_bytes()).is_err());
    let mut fields = serde_json::to_value(&original)?;
    fields["slot"] = json!([
        original.slot.scope,
        original.slot.cron_job_uid,
        original.slot.scheduled_at
    ]);
    assert!(Intent::decode_data(&serde_json::to_vec(&fields)?).is_err());
    assert!(Intent::decode_data(&vec![b' '; MAX_PAYLOAD + 1]).is_err());
    for invalid in [
        "calendar/../outside",
        "calendar/20261122T170000Z/",
        "other/20261122T170000Z",
        "calendar/20260230T170000Z",
        "https://foreign.invalid",
    ] {
        let mut value = original.clone();
        value.destination.prefix = invalid.into();
        assert!(value.validate_data().is_err());
    }
    let mut reflected = original.clone();
    reflected.transport.controller_nonce = reflected.transport.requester_nonce.clone();
    assert!(reflected.validate_data().is_err());
    Ok(())
}

#[test]
fn create_body_is_single_fixed_namespace_create_only_and_complete_intent_is_bound() -> Result<()> {
    let selected = selection();
    let value = intent(&selected);
    let mut turn = CreateTurn::new_data(&selected, &serde_json::to_vec(&value)?)?;
    let request = turn.submit_data()?;
    assert_eq!(
        request.as_object().unwrap().keys().collect::<Vec<_>>(),
        ["writes"]
    );
    let writes = request["writes"].as_array().unwrap();
    assert_eq!(writes.len(), 1);
    let write = &writes[0];
    assert_eq!(write["currentDocument"], json!({"exists":false}));
    assert_eq!(write.as_object().unwrap().len(), 2);
    assert_eq!(
        write["update"]["name"],
        document_name_data(&selected, &value.slot)?
    );
    let record: AttemptRecord = decode_canonical(
        write["update"]["fields"]["attempt_json"]["stringValue"]
            .as_str()
            .unwrap()
            .as_bytes(),
    )?;
    assert_eq!(record.intent, value);
    assert_eq!(record.commitment, value.commitment_data()?);
    assert_eq!(
        write["update"]["fields"]["attempt_digest"]["stringValue"],
        Digest::of(&(RECORD_DOMAIN, &record))?.as_str()
    );
    assert_eq!(turn.disposition, DispositionData::MayHaveBeenSent);
    assert!(turn.submit_data().is_err());
    assert_eq!(turn.disposition, DispositionData::Unknown);
    Ok(())
}

#[test]
fn selection_changes_refuse_before_encoding_instead_of_restamping_the_intent() -> Result<()> {
    let selected = selection();
    let original = intent(&selected);
    for field in 0..4 {
        let mut changed = selected.clone();
        match field {
            0 => changed.scope.app = name("foreign"),
            1 => changed.key_set = digest("rotated-keys"),
            2 => changed.max_lease_seconds = 6,
            3 => {
                let EpochProvider::FirestoreNativeV1 { database_uid, .. } = &mut changed.provider;
                *database_uid = uid(999).0;
            }
            _ => unreachable!(),
        }
        assert!(CreateTurn::new_data(&changed, &serde_json::to_vec(&original)?).is_err());
    }
    assert_eq!(original, intent(&selected));
    Ok(())
}

#[test]
fn commit_ack_requires_one_map_result_valid_times_and_a_single_submitted_turn() -> Result<()> {
    let selected = selection();
    let value = intent(&selected);
    let mut good = pending(&selected, &value);
    good.observe_commit_data(200, &ack())?;
    assert_eq!(good.disposition, DispositionData::Created);
    assert!(good.submit_data().is_err());
    assert!(good.observe_commit_data(200, &ack()).is_err());
    let mut before = CreateTurn::new_data(&selected, &serde_json::to_vec(&value)?)?;
    assert!(before.observe_commit_data(200, &ack()).is_err());
    assert_eq!(before.disposition, DispositionData::Unknown);
    assert!(before.submit_data().is_err());
    let valid: Value = serde_json::from_slice(&ack())?;
    let mut mutations = vec![json!([valid["writeResults"], valid["commitTime"]])];
    for field in 0..7 {
        let mut v = valid.clone();
        match field {
            0 => v["unknown"] = json!(true),
            1 => v["writeResults"] = json!([]),
            2 => v["writeResults"] = json!([valid["writeResults"][0], valid["writeResults"][0]]),
            3 => v["writeResults"][0] = json!([valid["writeResults"][0]["updateTime"]]),
            4 => v["writeResults"][0]["transformResults"] = json!([]),
            5 => v["commitTime"] = json!("2026-11-22T17:00:00Z"),
            6 => v["writeResults"][0]["updateTime"] = json!("not-a-time"),
            _ => unreachable!(),
        }
        mutations.push(v);
    }
    for v in mutations {
        let mut turn = pending(&selected, &value);
        assert!(
            turn.observe_commit_data(200, &serde_json::to_vec(&v)?)
                .is_err()
        );
        assert_eq!(turn.disposition, DispositionData::Unknown);
        assert!(turn.submit_data().is_err());
        assert!(turn.observe_commit_data(200, &ack()).is_err());
    }
    for status in [0, 201, 204, 400, 401, 403, 409, 412, 429, 500, 503] {
        let mut turn = pending(&selected, &value);
        assert!(turn.observe_commit_data(status, &ack()).is_err());
        assert!(turn.submit_data().is_err());
    }
    let mut lost = pending(&selected, &value);
    lost.lose_result_data();
    assert!(lost.observe_commit_data(200, &ack()).is_err());
    assert!(lost.submit_data().is_err());
    Ok(())
}

#[test]
fn existing_record_is_historical_spent_data_even_after_generation_or_winner_change() -> Result<()> {
    let selected = selection();
    let original = intent(&selected);
    let mut turn = CreateTurn::new_data(&selected, &serde_json::to_vec(&original)?)?;
    let doc = stored(&turn.submit_data()?);
    let next = {
        let mut value = original.clone();
        value.policy_generation = digest("second-policy");
        value.admission_generation = digest("second-admission");
        value.requester.job_uid = uid(300);
        value
    };
    assert_eq!(
        document_name_data(&selected, &original.slot)?,
        document_name_data(&selected, &next.slot)?
    );
    let record = decode_spent_document_data(&selected, &next.slot, &serde_json::to_vec(&doc)?)?;
    assert_eq!(record.intent, original);
    assert_ne!(record.intent, next);
    let mut errors = Vec::new();
    for field in 0..7 {
        let mut bad = doc.clone();
        match field {
            0 => bad["name"] = json!("projects/foreign/databases/control/documents/foreign/slot"),
            1 => bad["fields"]["extra"] = json!({"stringValue":"not-admitted"}),
            2 => bad["fields"]["attempt_json"]["extra"] = json!(true),
            3 => bad["fields"]["attempt_digest"]["stringValue"] = json!(digest("wrong-record")),
            4 => bad["updateTime"] = json!("2026-11-22T17:00:00Z"),
            5 => bad["future"] = json!(true),
            6 => bad["fields"]["attempt_json"]["stringValue"] = json!("[]"),
            _ => unreachable!(),
        }
        errors.push(bad);
    }
    for v in errors {
        assert!(
            decode_spent_document_data(&selected, &next.slot, &serde_json::to_vec(&v)?).is_err()
        );
    }
    let bytes = serde_json::to_vec(&doc)?;
    let raw = String::from_utf8(bytes)?;
    let duplicate = raw.replacen("\"fields\":", "\"fields\":{},\"fields\":", 1);
    assert!(decode_spent_document_data(&selected, &next.slot, duplicate.as_bytes()).is_err());
    Ok(())
}

/// A tiny provider interpreter exercises the ACTUAL production write shape.
/// The independent oracle below uses logical tuples, never the encoded hash or
/// the production transition functions. This is not a production provider port.
#[derive(Default)]
struct ModelProvider {
    documents: BTreeMap<String, Value>,
}

impl ModelProvider {
    fn create(&mut self, write: &Value) -> bool {
        assert_eq!(write.as_object().unwrap().len(), 1);
        let writes = write["writes"].as_array().unwrap();
        assert_eq!(writes.len(), 1);
        assert_eq!(writes[0]["currentDocument"], json!({"exists":false}));
        assert_eq!(writes[0].as_object().unwrap().len(), 2);
        let name = writes[0]["update"]["name"].as_str().unwrap().to_owned();
        if self.documents.contains_key(&name) {
            return false;
        }
        self.documents.insert(name, stored(write));
        true
    }

    fn reopen(self) -> Result<Self> {
        Ok(Self {
            documents: serde_json::from_slice(&serde_json::to_vec(&self.documents)?)?,
        })
    }
}

const MAX_EVENTS: usize = 192;
const MAX_BUNDLE: usize = 65_536;
const MAX_ENCODED: usize = MAX_BUNDLE + 1_024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Event {
    scope: u8,
    cron: u8,
    minute: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum FailureKind {
    Setup,
    Step,
    Panic,
    Mismatch,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Failure {
    step: usize,
    kind: FailureKind,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Program {
    format: u8,
    source: String,
    seed: u64,
    events: Vec<Event>,
    wrong_oracle_at: Option<usize>,
    fault: Option<Failure>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    step: usize,
    expected_created: bool,
    actual_created: Option<bool>,
    disposition: Option<DispositionData>,
    remote_records: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Run {
    observations: Vec<Observation>,
    failure: Option<Failure>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Bundle {
    program: Program,
    first: Run,
    second: Run,
}

fn source_digest() -> String {
    // Actual codecs/shared validators and locked native build inputs, not only
    // this generator. Hashes bind local component replay, never native authority.
    let inputs: &[(&str, &[u8])] = &[
        (
            "scheduled_backup.rs",
            include_bytes!("../../scheduled_backup.rs"),
        ),
        (
            "scheduled_backup/reservation.rs",
            include_bytes!("../reservation.rs"),
        ),
        (
            "scheduled_backup/reservation/tests.rs",
            include_bytes!("tests.rs"),
        ),
        ("kernel.rs", include_bytes!("../../kernel.rs")),
        ("json.rs", include_bytes!("../../../json.rs")),
        (
            "day2-capabilities/lib.rs",
            include_bytes!("../../../../../day2-capabilities/src/lib.rs"),
        ),
        (
            "day2-capabilities/security_epoch.rs",
            include_bytes!("../../../../../day2-capabilities/src/security_epoch.rs"),
        ),
        (
            "day2-capabilities/oauth.rs",
            include_bytes!("../../../../../day2-capabilities/src/oauth.rs"),
        ),
        ("day2/Cargo.toml", include_bytes!("../../../../Cargo.toml")),
        (
            "day2/BUILD.bazel",
            include_bytes!("../../../../BUILD.bazel"),
        ),
        ("Cargo.toml", include_bytes!("../../../../../../Cargo.toml")),
        ("Cargo.lock", include_bytes!("../../../../../../Cargo.lock")),
        (
            "MODULE.bazel.lock",
            include_bytes!("../../../../../../MODULE.bazel.lock"),
        ),
        (
            "bazel/toolchain.json",
            include_bytes!("../../../../../../build/bazel/toolchain.json"),
        ),
    ];
    let hashes = inputs
        .iter()
        .map(|(name, bytes)| (*name, crate::digest(bytes)))
        .collect::<Vec<_>>();
    crate::digest(&serde_json::to_vec(&hashes).expect("fixed replay source hashes"))
}

fn program(seed: u64) -> Program {
    let mut state = seed;
    let mut events = Vec::new();
    for _ in 0..MAX_EVENTS {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        events.push(Event {
            scope: ((state >> 3) % 3) as u8,
            cron: ((state >> 7) % 2) as u8,
            minute: ((state >> 13) % 7) as u8,
        });
    }
    Program {
        format: 1,
        source: source_digest(),
        seed,
        events,
        wrong_oracle_at: None,
        fault: None,
    }
}

fn validate_program(p: &Program) -> Result<()> {
    ensure!(
        p.format == 1
            && p.source == source_digest()
            && !p.events.is_empty()
            && p.events.len() <= MAX_EVENTS,
        "backup_attempt_replay_program"
    );
    ensure!(
        p.events
            .iter()
            .all(|e| e.scope < 3 && e.cron < 2 && e.minute < 7),
        "backup_attempt_replay_event"
    );
    ensure!(
        p.wrong_oracle_at.is_none_or(|n| n < p.events.len())
            && p.fault.as_ref().is_none_or(|f| f.step < p.events.len()
                && match f.kind {
                    FailureKind::Setup => f.step == 0,
                    FailureKind::Step | FailureKind::Panic => true,
                    FailureKind::Mismatch => false,
                }),
        "backup_attempt_replay_fault"
    );
    Ok(())
}

fn replay(p: &Program) -> Run {
    let mut provider = ModelProvider::default();
    let mut independent = BTreeSet::new();
    let mut run = Run {
        observations: Vec::new(),
        failure: None,
    };
    if validate_program(p).is_err()
        || p.fault
            .as_ref()
            .is_some_and(|f| f.kind == FailureKind::Setup)
    {
        run.failure = Some(Failure {
            step: 0,
            kind: FailureKind::Setup,
        });
        return run;
    }
    for (step, event) in p.events.iter().enumerate() {
        // Independent oracle uses the logical tuple, never the production hash,
        // body, receipt or remote document to decide whether creation is new.
        let expected = independent.insert((event.scope, event.cron, event.minute));
        let mut observation = Observation {
            step,
            expected_created: if p.wrong_oracle_at == Some(step) {
                !expected
            } else {
                expected
            },
            actual_created: None,
            disposition: None,
            remote_records: provider.documents.len(),
        };
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<()> {
            if let Some(fault) = &p.fault
                && fault.step == step
            {
                match fault.kind {
                    FailureKind::Step => anyhow::bail!("PRIVATE-ERROR-MUST-NOT-BE-RETAINED"),
                    FailureKind::Panic => panic!("controlled_backup_replay_unwind"),
                    _ => {}
                }
            }
            let mut selected = selection();
            selected.scope.app = name(&format!("app{}", event.scope));
            let mut value = intent(&selected);
            value.slot.cron_job_uid = uid(u64::from(event.cron) + 1);
            value.slot.scheduled_at =
                format!("2026-11-22T17:{:02}:00Z", event.minute).try_into()?;
            value.requester.job_uid = uid(step as u64 + 100);
            value.requester.pod_uid = uid(step as u64 + 1000);
            value.policy_generation = digest(&format!("generation{}", step % 5));
            value.admission_generation = digest(&format!("admission{}", step % 3));
            value.transport.requester_nonce = digest(&format!("nonce{step}"));
            value.operation = digest(&format!("operation{step}"));
            value.destination.prefix = format!("app{}/20261122T170000Z", event.scope);
            let mut turn = CreateTurn::new_data(&selected, &serde_json::to_vec(&value)?)?;
            let write = turn.submit_data()?;
            let created = provider.create(&write);
            observation.actual_created = Some(created);
            if created && step % 4 == 0 {
                // Applied create, lost acknowledgement: immutable remote row
                // survives reopen. It still confers no source permission.
                turn.lose_result_data();
                ensure!(
                    turn.disposition == DispositionData::Unknown,
                    "backup_attempt_model_lost"
                );
            } else if created {
                turn.observe_commit_data(200, &ack())?;
                ensure!(
                    turn.disposition == DispositionData::Created,
                    "backup_attempt_model_created"
                );
            } else {
                ensure!(
                    turn.observe_commit_data(409, b"unexamined provider body")
                        .is_err()
                        && turn.disposition == DispositionData::Unknown,
                    "backup_attempt_model_conflict"
                );
            }
            observation.disposition = Some(turn.disposition);
            ensure!(
                turn.submit_data().is_err() && turn.observe_commit_data(200, &ack()).is_err(),
                "backup_attempt_model_reuse"
            );
            let doc = provider
                .documents
                .get(&document_name_data(&selected, &value.slot)?)
                .context("backup_attempt_model_document")?;
            let spent =
                decode_spent_document_data(&selected, &value.slot, &serde_json::to_vec(doc)?)?;
            ensure!(spent.intent.slot == value.slot, "backup_attempt_model_slot");
            if step % 11 == 0 {
                provider = std::mem::take(&mut provider).reopen()?;
            }
            Ok(())
        }));
        observation.remote_records = provider.documents.len();
        let failure = match result {
            Err(_) => Some(FailureKind::Panic),
            Ok(Err(_)) => Some(FailureKind::Step),
            Ok(Ok(())) if observation.actual_created != Some(observation.expected_created) => {
                Some(FailureKind::Mismatch)
            }
            Ok(Ok(())) => None,
        };
        run.observations.push(observation);
        if let Some(kind) = failure {
            run.failure = Some(Failure { step, kind });
            break;
        }
    }
    run
}

struct SavedFailure(PathBuf);
impl std::fmt::Debug for SavedFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("scheduled_backup_replay_saved")
    }
}
impl std::fmt::Display for SavedFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(self, f)
    }
}
impl std::error::Error for SavedFailure {}

fn check_program(p: &Program) -> Result<()> {
    validate_program(p)?;
    let first = replay(p);
    let second = replay(p);
    if first == second && first.failure.is_none() {
        return Ok(());
    }
    // No error messages, panic payloads, provider bytes or environment data.
    // Full bounded program and both observed prefixes survive every step error.
    let bytes = serde_json::to_vec(&Bundle {
        program: p.clone(),
        first,
        second,
    })?;
    ensure!(
        bytes.len() <= MAX_BUNDLE,
        "backup_attempt_replay_bundle_bound"
    );
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../artifacts/control-slot-replays");
    std::fs::create_dir_all(&parent)?;
    let directory = tempfile::Builder::new()
        .prefix("scheduled-backup-attempt-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(parent)?
        .keep();
    let path = directory.join("replay.json.gz");
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    let mut encoded = flate2::write::GzEncoder::new(file, flate2::Compression::fast());
    encoded.write_all(&bytes)?;
    encoded.finish()?.sync_all()?;
    Err(SavedFailure(path).into())
}

fn decode_bundle(bytes: &[u8]) -> Result<Bundle> {
    ensure!(
        bytes.len() <= MAX_BUNDLE,
        "backup_attempt_replay_bundle_bound"
    );
    let value: Value = crate::json::decode(bytes)?;
    let bundle: Bundle = serde_json::from_value(value.clone())?;
    ensure!(
        serde_json::to_value(&bundle)? == value,
        "backup_attempt_replay_bundle_shape"
    );
    validate_program(&bundle.program)?;
    Ok(bundle)
}

fn saved_payload(error: &anyhow::Error) -> Result<Vec<u8>> {
    let path = &error
        .downcast_ref::<SavedFailure>()
        .context("backup_attempt_replay_missing")?
        .0;
    let file = std::fs::File::open(path)?;
    ensure!(
        file.metadata()?.is_file() && file.metadata()?.permissions().mode() & 0o777 == 0o600,
        "backup_attempt_replay_file"
    );
    ensure!(
        std::fs::metadata(path.parent().context("backup_attempt_replay_parent")?)?
            .permissions()
            .mode()
            & 0o777
            == 0o700,
        "backup_attempt_replay_directory"
    );
    let mut encoded = Vec::new();
    file.take((MAX_ENCODED + 1) as u64)
        .read_to_end(&mut encoded)?;
    ensure!(
        encoded.len() <= MAX_ENCODED,
        "backup_attempt_replay_encoded_bound"
    );
    let mut decoder = flate2::bufread::GzDecoder::new(&encoded[..]);
    let mut bytes = Vec::new();
    decoder
        .by_ref()
        .take((MAX_BUNDLE + 1) as u64)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= MAX_BUNDLE && decoder.into_inner().is_empty(),
        "backup_attempt_replay_bundle_bound"
    );
    Ok(bytes)
}

#[test]
fn generated_generation_replacement_and_applied_uncertainty_histories_replay_twice() -> Result<()> {
    let mut schedules = BTreeSet::new();
    for seed in [0, 1, 7, 31, 197, 0xabcdef, u64::MAX] {
        let p = program(seed);
        schedules.insert(serde_json::to_vec(&p.events)?);
        check_program(&p)?;
    }
    ensure!(schedules.len() == 7, "backup_attempt_generator_degenerate");
    Ok(())
}

#[test]
fn failed_history_retains_seed_full_prefix_source_binding_and_both_replays() -> Result<()> {
    for fault in [
        Failure {
            step: 0,
            kind: FailureKind::Setup,
        },
        Failure {
            step: 7,
            kind: FailureKind::Step,
        },
        Failure {
            step: 9,
            kind: FailureKind::Panic,
        },
    ] {
        let mut p = program(197);
        p.fault = Some(fault.clone());
        let error = check_program(&p).expect_err("actual model fault must be retained");
        let payload = saved_payload(&error)?;
        assert!(!String::from_utf8_lossy(&payload).contains("PRIVATE-ERROR-MUST-NOT-BE-RETAINED"));
        let bundle = decode_bundle(&payload)?;
        assert_eq!(bundle.program.seed, 197);
        assert_eq!(bundle.program.source, source_digest());
        assert_eq!(bundle.first.failure, Some(fault.clone()));
        assert_eq!(bundle.first, bundle.second);
        assert_eq!(replay(&bundle.program), bundle.first);
        assert_eq!(
            bundle.first.observations.len(),
            if fault.kind == FailureKind::Setup {
                0
            } else {
                fault.step + 1
            }
        );
    }
    Ok(())
}

#[test]
fn maximal_late_oracle_failure_is_not_truncated_and_rejects_other_source_or_shape() -> Result<()> {
    let mut p = program(31);
    p.wrong_oracle_at = Some(MAX_EVENTS - 1);
    let error = check_program(&p).expect_err("wrong independent expectation must fail");
    let payload = saved_payload(&error)?;
    assert!(payload.len() <= MAX_BUNDLE);
    let bundle = decode_bundle(&payload)?;
    assert_eq!(bundle.first.observations.len(), MAX_EVENTS);
    assert_eq!(
        bundle.first.failure,
        Some(Failure {
            step: MAX_EVENTS - 1,
            kind: FailureKind::Mismatch
        })
    );
    assert_eq!(bundle.first, bundle.second);
    assert_eq!(replay(&bundle.program), bundle.first);
    let last = bundle.first.observations.last().unwrap();
    assert_ne!(last.actual_created, Some(last.expected_created));
    let mut other = serde_json::to_value(&bundle)?;
    other["program"]["source"] = json!(digest("different-source"));
    assert!(decode_bundle(&serde_json::to_vec(&other)?).is_err());
    let mut future = serde_json::to_value(&bundle)?;
    future["unknown"] = json!(true);
    assert!(decode_bundle(&serde_json::to_vec(&future)?).is_err());
    let raw = String::from_utf8(payload)?;
    let duplicate = raw.replacen("\"format\":1", "\"format\":1,\"format\":1", 1);
    assert!(decode_bundle(duplicate.as_bytes()).is_err());
    assert!(decode_bundle(&vec![b' '; MAX_BUNDLE + 1]).is_err());
    Ok(())
}

#[test]
fn unknown_unapplied_result_cannot_retry_or_adopt_a_later_reply_on_the_same_turn() -> Result<()> {
    let selected = selection();
    let value = intent(&selected);
    let mut turn = pending(&selected, &value);
    turn.lose_result_data();
    assert_eq!(turn.disposition, DispositionData::Unknown);
    assert!(turn.observe_commit_data(200, &ack()).is_err());
    assert!(turn.submit_data().is_err());
    // Empty/missing provider state does not decode to a receipt or a turn. The
    // later genuine driver must preserve uncertainty across NEW authentications
    // and process death; this DATA-only component does not claim to supply that.
    assert!(decode_spent_document_data(&selected, &value.slot, b"{}").is_err());
    assert!(decode_spent_document_data(&selected, &value.slot, b"null").is_err());
    Ok(())
}

#[test]
fn native_turn_input_is_exact_canonical_frozen_intent_and_never_a_resumable_ack() -> Result<()> {
    let selected = selection();
    let value = intent(&selected);
    let bytes = serde_json::to_vec(&value)?;
    for state in 0..3 {
        let mut turn = CreateTurn::new_data(&selected, &bytes)?;
        turn.require_intent_data(&bytes)?;
        assert!(turn.require_created_data().is_err());
        if state > 0 {
            turn.submit_data()?;
        }
        if state > 1 {
            turn.observe_commit_data(200, &ack())?;
            turn.require_created_data()?;
        }
        let mut changed = value.clone();
        changed.policy_generation = digest("replacement-generation");
        assert!(
            turn.require_intent_data(&serde_json::to_vec(&changed)?)
                .is_err()
        );
        assert!(turn.require_intent_data(&bytes).is_err());
        assert!(turn.require_created_data().is_err());
        assert!(turn.submit_data().is_err());
        assert!(turn.observe_commit_data(200, &ack()).is_err());
    }
    for bytes in [
        b"{}".to_vec(),
        [bytes.clone(), b" ".to_vec()].concat(),
        vec![b' '; MAX_PAYLOAD + 1],
    ] {
        assert!(CreateTurn::new_data(&selected, &bytes).is_err());
    }
    let mut turn = CreateTurn::new_data(&selected, &bytes)?;
    turn.submit_data()?;
    turn.lose_result_data();
    assert!(turn.require_created_data().is_err());
    assert!(turn.observe_commit_data(200, &ack()).is_err());
    Ok(())
}

#[test]
fn source_preconditions_compare_full_selection_and_authority_epoch_artifact_without_restamping()
-> Result<()> {
    let selected = selection();
    let mut value = intent(&selected);
    value.source.authority = selected.authority_key()?;
    let bytes = serde_json::to_vec(&value)?;
    super::super::requester::require_source_selection_data(
        &bytes,
        &selected,
        value.source.epoch,
        &value.source.artifact,
    )?;
    for field in 0..5 {
        let mut changed = value.clone();
        match field {
            0 => changed.source.store = digest("foreign-store"),
            1 => changed.source.authority = digest("foreign-authority"),
            2 => changed.source.epoch = 8.try_into()?,
            3 => changed.source.artifact = digest("foreign-artifact"),
            _ => changed.slot.scope.app = name("foreign-app"),
        }
        assert!(
            super::super::requester::require_source_selection_data(
                &serde_json::to_vec(&changed)?,
                &selected,
                value.source.epoch,
                &value.source.artifact
            )
            .is_err()
        );
    }
    let mut rotated = selected.clone();
    rotated.key_set = digest("rotated-key-set");
    assert_eq!(rotated.authority_key()?, selected.authority_key()?);
    assert!(
        super::super::requester::require_source_selection_data(
            &bytes,
            &rotated,
            value.source.epoch,
            &value.source.artifact
        )
        .is_err()
    );
    assert_eq!(serde_json::to_vec(&value)?, bytes);
    Ok(())
}

mod native_reservation_source_tests {
    use quote::ToTokens;
    fn method(source: &str, owner: &str, name: &str) -> syn::ImplItemFn {
        let file = syn::parse_file(source).unwrap();
        let mut found = Vec::new();
        for item in file.items {
            if let syn::Item::Impl(item) = item
                && matches!(&*item.self_ty, syn::Type::Path(p)
                if p.path.segments.last().is_some_and(|s| s.ident == owner))
            {
                for member in item.items {
                    if let syn::ImplItem::Fn(f) = member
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
    fn body(f: &syn::ImplItemFn) -> String {
        f.block.to_token_stream().to_string()
    }
    fn ordered(text: &str, entries: &[&str]) -> bool {
        let mut tail = text;
        for entry in entries {
            let Some((_, next)) = tail.split_once(entry) else {
                return false;
            };
            tail = next;
        }
        true
    }
    fn counter_is_fixed(f: &syn::ImplItemFn) -> bool {
        let b = body(f);
        // Pin these actual expression trees, including their formatter-owned
        // trailing separators. Never erase punctuation in arbitrary Rust.
        let submit: syn::Expr = syn::parse_quote!(pending.submit_attempt_data(
            &self.connection.store,
            data.intent,
            data.action,
        ));
        let submit = submit.to_token_stream().to_string();
        let posts: syn::Expr = syn::parse_quote!(
            crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
                counter_post,
                requester_post,
            ])
        );
        let posts = format!("let checked = {}", posts.to_token_stream());
        f.sig.inputs.len() == 6
            && f.sig.generics.params.is_empty()
            && ordered(
                &b,
                &[
                    "permit . require_actual (self , stage , pending , requester , data)",
                    "self . connection . purpose == NativeRole :: EpochController",
                    "self . check (stage)",
                    "requester . check (stage)",
                    &submit,
                    "self . check (stage)",
                    "requester . check (stage)",
                    "credential . authorization",
                    "Duration :: from_secs (5)",
                    "request_with_ceiling (Route :: ScheduledBackupAttemptCommit",
                    "pending . observe_attempt_data (data . intent , data . action , & bytes)",
                    "let counter_post = std :: panic :: catch_unwind",
                    "self . check (stage)",
                    "let requester_post = std :: panic :: catch_unwind",
                    "requester . check (stage)",
                    &posts,
                    "pending . refuse ()",
                    "self . refuse ()",
                    "requester . refuse ()",
                    "stage . refuse_serving ()",
                    "match requested",
                ],
            )
            && b.matches("request_with_ceiling").count() == 1
            && !b.contains("begin_current_request")
            && !b.contains("narrow_io_acquisition")
    }
    #[test]
    fn actual_native_attempt_send_is_sealed_single_and_keeps_independent_posts_and_original() {
        let source = include_str!("../../authenticated_reads/connection.rs");
        let selected = method(source, "CounterRequest", "create_scheduled_backup_attempt");
        assert!(counter_is_fixed(&selected));
        for (old, new) in [
            (
                "permit.require_actual(self, stage, pending, requester, data)",
                "Ok(())",
            ),
            ("Route::ScheduledBackupAttemptCommit", "Route::EpochCommit"),
            ("requester.check(stage)", "Ok(())"),
            (
                "pending.observe_attempt_data(data.intent, data.action, &bytes)",
                "Ok(())",
            ),
            ("self.check(stage)", "Ok(())"),
        ] {
            let old = syn::parse_str::<syn::Expr>(old)
                .unwrap()
                .to_token_stream()
                .to_string();
            let new = syn::parse_str::<syn::Expr>(new)
                .unwrap()
                .to_token_stream()
                .to_string();
            let original = body(&selected);
            assert!(original.contains(&old));
            let mut changed = selected.clone();
            changed.block = syn::parse_str(&original.replacen(&old, &new, 1)).unwrap();
            assert!(!counter_is_fixed(&changed));
        }
    }
    fn capture_root_slot_is_same(f: &syn::ImplItemFn) -> bool {
        let capture = f
            .block
            .stmts
            .iter()
            .filter_map(|stmt| {
                let syn::Stmt::Local(local) = stmt else {
                    return None;
                };
                let syn::Pat::Ident(name) = &local.pat else {
                    return None;
                };
                if name.ident != "capture" {
                    return None;
                }
                let syn::Expr::Struct(value) = &*local.init.as_ref()?.expr else {
                    return None;
                };
                Some(value)
            })
            .collect::<Vec<_>>();
        let [capture] = capture.as_slice() else {
            return false;
        };
        let fields = capture.fields.iter().filter(|field| matches!(&field.member, syn::Member::Named(name) if name == "transfer_resources")).collect::<Vec<_>>();
        let tail = syn::Stmt::Expr(syn::parse_quote!(Ok(capture)), None);
        capture.path.is_ident("PendingScheduledBackupCapture")
            && fields.len() == 1
            && matches!(&fields[0].expr, syn::Expr::Path(path) if path.qself.is_none() && path.path.is_ident("transfer_resources"))
            && f.block.stmts.last().is_some_and(|stmt| {
                stmt.to_token_stream().to_string() == tail.to_token_stream().to_string()
            })
    }

    fn storage_is_fixed(source: &str, read_source: &str) -> bool {
        let begin = method(
            source,
            "ActiveControllerStorageContinuity",
            "begin_pending_scheduled_capture",
        );
        let prepare = method(source, "PendingScheduledBackupCapture", "prepare_capture");
        let reserve = method(source, "PendingScheduledBackupCapture", "reserve_capture");
        let reserved = method(read_source, "ScheduledBackupReadSlots", "read_reserved");
        let b = body(&begin);
        let p = body(&prepare);
        let r = body(&reserve);
        let read = body(&reserved);
        begin.sig.inputs.len() == 7
            && capture_root_slot_is_same(&begin)
            && begin.sig.inputs.last().is_some_and(|arg| {
                let expected: syn::FnArg = syn::parse_quote!(transfer_resources: &'seal mut crate::security_epoch::native_backup::PendingTransferResources);
                arg.to_token_stream().to_string() == expected.to_token_stream().to_string()
            })
            && ordered(&b, &[
                "let entry_ready = self . valid", "self . valid = false",
                "let mut capture = PendingScheduledBackupCapture",
                "counter_preparation : self . counter . retain_request ()",
                "physical_inputs : Some (self . storage . retain_pending_current_controller ())",
                "read_slots : retained_reads :: ScheduledBackupReadSlots :: capture_data",
                "continuation : & mut self . valid", "action_seal : action_permit", "transfer_resources",
                "capture . prepare_capture (stage , & data) ?", "capture . reserve_capture (data) ?", "Ok (capture)",
            ])
            && ordered(&p, &[
                "self . action_seal . require_entry", "data . action , self . transfer_resources",
                "self . transfer_resources . begin_data ()", "self . entry_ready",
                "let stage = outside . take ()", "self . physical_preparation = Some",
                "ScheduledBackupSourcePrepareLoan :: capture", "physical . prepare_scheduled_backup_source",
                "physical . prepare ()", "let source_post = std :: panic :: catch_unwind",
                "self . post_held_source", "let owner_post = std :: panic :: catch_unwind",
                "let peer_post = std :: panic :: catch_unwind",
                "settle_scheduled_backup_posts ([source_post , owner_post , peer_post])",
                "self . refuse ()", "stage . refuse ()",
                "self . counter_preparation . require_checked () ?",
                "require_checked () ?", "self . reads . is_none () && self . physical . is_none ()",
                "self . counter_preparation . move_checked ()", "self . reads = Some (reads)",
                "move_checked ()", "self . physical = Some (physical)",
            ])
            && ordered(&r, &[
                "let requested = std :: panic :: catch_unwind",
                "self . read_slots . read_initial", "physical . check_scheduled_backup_root",
                "self . root . pending . require_confirmed_data", "self . read_slots . check_all",
                "require_source_selection_data", "self . requester . check (stage)",
                "self . requester . frozen_intent_data (stage)", "let permit = RootAttemptWritePermit",
                "reads . create_scheduled_backup_attempt", "self . read_slots . read_reserved",
                "require_attempt_created_data", "let requester_post = std :: panic :: catch_unwind",
                "self . requester . check (stage)", "let lineage_post = std :: panic :: catch_unwind",
                "self . post_held_source (None)", "let root_post = std :: panic :: catch_unwind",
                "check_scheduled_backup_root", "let physical_post = std :: panic :: catch_unwind",
                ". check ()", "settle_scheduled_backup_posts ([requester_post , lineage_post , root_post , physical_post])",
                "self . refuse ()", "match requested", "match posted",
            ])
            && ordered(&read, &[
                "ReadProgress :: InitialChecked", "self . validate_initial (reads , stage) ?",
                "reads . read_retained", "checked_selection", "self . selected . as_ref () == Some (& choice)",
                "let posted = catch_unwind", "self . post_all (reads , stage)", "self . refuse ()", "reads . refuse ()",
                "settle (requested , posted) ?", "ReadProgress :: ReservedChecked",
            ])
            && r.matches("create_scheduled_backup_attempt").count() == 1
            && r.matches("read_initial").count() == 1
            && r.matches("read_reserved").count() == 1
            && [&b, &p, &r].iter().all(|code| !code.contains("begin_current_request")
                && !code.contains("narrow_io_acquisition") && !code.contains(". finish (")
                && !code.contains("finish_controller_known") && !code.contains("self . valid = true"))
    }

    fn replace_storage_method(source: &str, owner: &str, changed: syn::ImplItemFn) -> String {
        let mut file = syn::parse_file(source).unwrap();
        let mut count = 0;
        for item in &mut file.items {
            if let syn::Item::Impl(item) = item
                && matches!(&*item.self_ty, syn::Type::Path(path) if path.path.segments.last().is_some_and(|s| s.ident == owner))
            {
                for member in &mut item.items {
                    if let syn::ImplItem::Fn(f) = member
                        && f.sig.ident == changed.sig.ident
                    {
                        *f = changed.clone();
                        count += 1;
                    }
                }
            }
        }
        assert_eq!(count, 1);
        file.to_token_stream().to_string()
    }

    #[test]
    fn actual_storage_reservation_checks_old_state_and_separately_attempts_every_post_before_pending_capture()
     {
        let source = include_str!("../../bootstrap/scheduled_backup.rs");
        let read_source = include_str!("../../bootstrap/scheduled_backup/retained_reads.rs");
        assert!(storage_is_fixed(source, read_source));
        let selected = method(
            source,
            "ActiveControllerStorageContinuity",
            "begin_pending_scheduled_capture",
        );
        for remove in [false, true] {
            let mut changed = selected.clone();
            let capture = changed
                .block
                .stmts
                .iter_mut()
                .find_map(|stmt| {
                    let syn::Stmt::Local(local) = stmt else {
                        return None;
                    };
                    let syn::Pat::Ident(name) = &local.pat else {
                        return None;
                    };
                    if name.ident != "capture" {
                        return None;
                    }
                    let syn::Expr::Struct(value) = &mut *local.init.as_mut()?.expr else {
                        return None;
                    };
                    Some(value)
                })
                .unwrap();
            assert_eq!(capture.fields.iter().filter(|field| matches!(&field.member, syn::Member::Named(name) if name == "transfer_resources")).count(), 1);
            if remove {
                capture.fields = capture.fields.clone().into_iter().filter(|field| !matches!(&field.member, syn::Member::Named(name) if name == "transfer_resources")).collect();
            } else {
                let field = capture.fields.iter_mut().find(|field| matches!(&field.member, syn::Member::Named(name) if name == "transfer_resources")).unwrap();
                field.expr = syn::parse_quote!(foreign);
                field.colon_token = Some(Default::default());
            }
            assert!(!storage_is_fixed(
                &replace_storage_method(source, "ActiveControllerStorageContinuity", changed),
                read_source
            ));
        }
        for (owner, name, old, new) in [
            (
                "ActiveControllerStorageContinuity",
                "begin_pending_scheduled_capture",
                "capture . prepare_capture",
                "unrelated",
            ),
            (
                "ActiveControllerStorageContinuity",
                "begin_pending_scheduled_capture",
                "capture . reserve_capture",
                "unrelated",
            ),
            (
                "ActiveControllerStorageContinuity",
                "begin_pending_scheduled_capture",
                "PendingScheduledBackupCapture",
                "unrelated",
            ),
            (
                "PendingScheduledBackupCapture",
                "prepare_capture",
                "self . action_seal . require_entry",
                "unrelated",
            ),
            (
                "PendingScheduledBackupCapture",
                "prepare_capture",
                "self . transfer_resources . begin_data",
                "unrelated",
            ),
            (
                "PendingScheduledBackupCapture",
                "reserve_capture",
                "reads . create_scheduled_backup_attempt",
                "unrelated",
            ),
            (
                "PendingScheduledBackupCapture",
                "reserve_capture",
                "self . read_slots . read_reserved",
                "unrelated",
            ),
        ] {
            let mut changed = method(source, owner, name);
            let original = body(&changed);
            assert_eq!(original.matches(old).count(), 1, "actual target {old}");
            changed.block = syn::parse_str(&original.replacen(old, new, 1)).unwrap();
            assert!(
                !storage_is_fixed(&replace_storage_method(source, owner, changed), read_source),
                "removed {old}"
            );
        }
        for name in [
            "requester_post",
            "lineage_post",
            "root_post",
            "physical_post",
        ] {
            let mut changed = method(source, "PendingScheduledBackupCapture", "reserve_capture");
            let original = body(&changed);
            let old = format!("let {name} = std :: panic :: catch_unwind");
            assert_eq!(original.matches(&old).count(), 1);
            changed.block =
                syn::parse_str(&original.replacen(&old, &format!("let {name} = unrelated"), 1))
                    .unwrap();
            assert!(!storage_is_fixed(
                &replace_storage_method(source, "PendingScheduledBackupCapture", changed),
                read_source
            ));
        }
        for (owner, name) in [
            (
                "ActiveControllerStorageContinuity",
                "begin_pending_scheduled_capture",
            ),
            ("PendingScheduledBackupCapture", "prepare_capture"),
            ("PendingScheduledBackupCapture", "reserve_capture"),
        ] {
            for early in [
                "reads.finish(physical.controller_stage()?)?;",
                "physical.finish_controller_known()?;",
                "self.valid=true;",
            ] {
                let mut changed = method(source, owner, name);
                changed
                    .block
                    .stmts
                    .insert(0, syn::parse_str(early).unwrap());
                assert!(!storage_is_fixed(
                    &replace_storage_method(source, owner, changed),
                    read_source
                ));
            }
        }
        // The OLD initial observation must be checked before the reserved
        // strong read; selecting only reserve_capture would miss this helper.
        let mut changed = method(read_source, "ScheduledBackupReadSlots", "read_reserved");
        let original = body(&changed);
        let old = "self . validate_initial (reads , stage) ?";
        assert_eq!(original.matches(old).count(), 1);
        changed.block = syn::parse_str(&original.replacen(old, "Ok (()) ?", 1)).unwrap();
        assert!(!storage_is_fixed(
            source,
            &replace_storage_method(read_source, "ScheduledBackupReadSlots", changed)
        ));
    }

    fn write_seal_is_exact(f: &syn::ImplItemFn) -> bool {
        let b = body(f);
        ["reads", "stage", "pending", "requester"]
            .iter()
            .all(|name| {
                b.contains(&format!(
                    "std :: ptr :: addr_eq (self . {name} , std :: ptr :: from_ref ({name}))"
                ))
            })
            && b.contains("self . intent == day2_capabilities :: Digest :: new (data . intent)")
            && b.contains("self . action == * data . action")
    }
    #[test]
    fn actual_native_send_seal_binds_every_actual_owner_and_both_frozen_data_commitments() {
        let source = include_str!("../../bootstrap/scheduled_backup.rs");
        let selected = method(source, "RootAttemptWritePermit", "require_actual");
        assert!(write_seal_is_exact(&selected));
        for name in ["reads", "stage", "pending", "requester"] {
            let original = body(&selected);
            let old =
                format!("std :: ptr :: addr_eq (self . {name} , std :: ptr :: from_ref ({name}))");
            assert_eq!(original.matches(&old).count(), 1);
            let mut changed = selected.clone();
            changed.block = syn::parse_str(&original.replacen(&old, "true", 1)).unwrap();
            assert!(!write_seal_is_exact(&changed));
        }
        for (old, new) in [
            ("data . intent", "replacement"),
            ("data . action", "replacement"),
        ] {
            let original = body(&selected);
            assert_eq!(original.matches(old).count(), 1);
            let mut changed = selected.clone();
            changed.block = syn::parse_str(&original.replacen(old, new, 1)).unwrap();
            assert!(!write_seal_is_exact(&changed));
        }
    }
}
