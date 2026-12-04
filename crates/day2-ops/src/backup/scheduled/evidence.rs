//! Bounded historical DATA, never source ownership, freshness, remote absence,
//! retry permission or a full immutable-archive commitment.
use anyhow::{Result, ensure};
use day2::backup_archive::Manifest;
use day2_capabilities::Digest;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub(super) const MAX_RECORD_BYTES: usize = 2048;

const KIND: &str = "scheduled_backup_evidence";

struct Kind;

impl Serialize for Kind {
    fn serialize<S: serde::Serializer>(&self, encoder: S) -> Result<S::Ok, S::Error> {
        encoder.serialize_str(KIND)
    }
}

impl<'de> Deserialize<'de> for Kind {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        let value = String::deserialize(decoder)?;
        if value == KIND {
            Ok(Self)
        } else {
            Err(serde::de::Error::custom("scheduled_backup_evidence_kind"))
        }
    }
}

// Derived records accept positional sequences too. Every actual protocol
// object passes through this map-only wrapper without a second field catalog.
#[derive(Serialize)]
#[serde(transparent)]
struct Object<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        struct ObjectOnly<T>(std::marker::PhantomData<T>);
        impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for ObjectOnly<T> {
            type Value = Object<T>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a scheduled backup evidence object")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                map: A,
            ) -> Result<Self::Value, A::Error> {
                T::deserialize(serde::de::value::MapAccessDeserializer::new(map)).map(Object)
            }
        }
        decoder.deserialize_map(ObjectOnly::<T>(std::marker::PhantomData))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SelectionFields {
    manifest_commitment: Digest,
    app_commitment: Digest,
    scope_commitment: Digest,
    artifact: Digest,
    database: Digest,
    provider_database_count: u64,
    companion_state_count: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case", deny_unknown_fields)]
enum CompletionFields {
    Verified {},
    Uploaded {
        destination_commitment: Digest,
        run_stamp: Stamp,
        objects: u64,
        bytes: u64,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordFields {
    format: u8,
    kind: Kind,
    selection: Object<SelectionFields>,
    completion: Object<CompletionFields>,
}

#[derive(Serialize, Deserialize)]
#[serde(transparent)]
pub(super) struct Summary(Object<RecordFields>);

#[derive(Serialize)]
struct Stamp(String);

impl Stamp {
    fn parse(value: &str) -> Result<Self> {
        let b = value.as_bytes();
        ensure!(
            b.len() == 16
                && b[8] == b'T'
                && b[15] == b'Z'
                && b[..8].iter().chain(&b[9..15]).all(u8::is_ascii_digit),
            "scheduled_backup_stamp"
        );
        let number = |bytes: &[u8]| {
            bytes
                .iter()
                .fold(0_u32, |n, b| n * 10 + u32::from(b - b'0'))
        };
        let year = number(&b[..4]);
        let month = number(&b[4..6]);
        let day = number(&b[6..8]);
        let leap =
            year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
        let days = match month {
            2 if leap => 29,
            2 => 28,
            4 | 6 | 9 | 11 => 30,
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            _ => 0,
        };
        ensure!(
            (1970..=9999).contains(&year)
                && day > 0
                && day <= days
                && number(&b[9..11]) < 24
                && number(&b[11..13]) < 60
                && number(&b[13..15]) < 60,
            "scheduled_backup_stamp"
        );
        Ok(Self(value.to_owned()))
    }
}

impl<'de> Deserialize<'de> for Stamp {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        let value = String::deserialize(decoder)?;
        Self::parse(&value).map_err(|_| serde::de::Error::custom("scheduled_backup_stamp"))
    }
}

pub(super) fn validate_run_stamp(value: &str) -> Result<()> {
    Stamp::parse(value).map(|_| ())
}

fn app_commitment(app: &str) -> Result<Digest> {
    Digest::of(&("day2-scheduled-backup-app-v1", app))
}

/// SHA-256 of the compact JSON tuple [domain, bucket, full prefix, COMPLETE
/// URI]. All components are separately encoded strings; concatenation cannot
/// alias a different selection. Only the checked caller selection supplies it.
fn destination_commitment(bucket: &str, prefix: &str) -> Result<Digest> {
    crate::offsite::validate_bucket(bucket)?;
    crate::offsite::validate_prefix(prefix)?;
    Digest::of(&(
        "day2-scheduled-backup-destination-v1",
        bucket,
        prefix,
        format!("gs://{bucket}/{prefix}/COMPLETE"),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UploadFields {
    bucket: String,
    prefix: String,
    complete: String,
    objects: u64,
    bytes: u64,
}

impl Summary {
    fn decode(raw: &str) -> Result<Self> {
        ensure!(
            raw.len() <= MAX_RECORD_BYTES && raw.lines().count() == 1,
            "scheduled_backup_evidence_bound"
        );
        day2::json::decode(raw.trim().as_bytes())
            .map_err(|_| anyhow::anyhow!("scheduled_backup_evidence_codec"))
    }

    fn selects(&self, app: &str, artifact: &str) -> Result<bool> {
        let selection = &self.0.0.selection.0;
        Ok(selection.app_commitment == app_commitment(app)?
            && selection.artifact == Digest::try_from(artifact.to_owned())?)
    }

    pub(super) fn verified(manifest: &Manifest) -> Result<Self> {
        Ok(Self(Object(RecordFields {
            format: 1,
            kind: Kind,
            selection: Object(SelectionFields {
                // Existing semantic metadata identity, explicitly distinct
                // from a native archive's complete bytes and inventory.
                manifest_commitment: manifest.security_restore_digest()?,
                app_commitment: app_commitment(&manifest.app)?,
                scope_commitment: Digest::of(&("day2-scheduled-backup-scope-v1", &manifest.scope))?,
                artifact: manifest.artifact.clone().try_into()?,
                database: manifest.database.clone().try_into()?,
                provider_database_count: manifest.provider_databases.len().try_into()?,
                companion_state_count: manifest.companion_state.len().try_into()?,
            }),
            completion: Object(CompletionFields::Verified {}),
        })))
    }

    pub(super) fn uploaded(
        mut self,
        bucket: &str,
        prefix: &str,
        run_stamp: &str,
        reply: Value,
    ) -> Result<Self> {
        let record = &mut self.0.0;
        ensure!(
            matches!(record.completion.0, CompletionFields::Verified { .. }),
            "scheduled_backup_evidence_order"
        );
        let stamp = Stamp::parse(run_stamp)?;
        ensure!(
            prefix
                .rsplit_once('/')
                .is_some_and(|(_, tail)| tail == run_stamp),
            "scheduled_backup_destination"
        );
        let Object(reply): Object<UploadFields> = serde_json::from_value(reply)
            .map_err(|_| anyhow::anyhow!("scheduled_backup_upload_evidence"))?;
        ensure!(
            reply.bucket == bucket
                && reply.prefix == prefix
                && reply.complete == format!("gs://{bucket}/{prefix}/COMPLETE")
                && reply.objects >= 3
                && reply.bytes > 0,
            "scheduled_backup_upload_evidence"
        );
        record.completion = Object(CompletionFields::Uploaded {
            destination_commitment: destination_commitment(bucket, prefix)?,
            run_stamp: stamp,
            objects: reply.objects,
            bytes: reply.bytes,
        });
        Ok(self)
    }

    pub(super) fn to_value(&self) -> Result<Value> {
        let record = &self.0.0;
        ensure!(record.format == 1, "scheduled_backup_evidence_format");
        if let CompletionFields::Uploaded { objects, bytes, .. } = &record.completion.0 {
            ensure!(
                *objects >= 3 && *bytes > 0,
                "scheduled_backup_upload_evidence"
            );
        }
        let value = serde_json::to_value(self)?;
        // The binary adds one newline. The fixed schema has no raw path,
        // provider map or caller-selected string beyond a checked timestamp.
        ensure!(
            serde_json::to_vec(&value)?.len() < MAX_RECORD_BYTES,
            "scheduled_backup_evidence_bound"
        );
        Ok(value)
    }
}

/// Check the bounded receipt from a local scheduled backup. The qualification
/// runner must separately restore the archive and check its contents.
pub fn verify_local(raw: &str, expected_app: &str, expected_artifact: &str) -> Result<Value> {
    let summary = Summary::decode(raw)?;
    ensure!(
        matches!(summary.0.0.completion.0, CompletionFields::Verified {})
            && summary.selects(expected_app, expected_artifact)?,
        "scheduled_backup_verification_evidence"
    );
    summary.to_value()
}

pub(super) fn verify_uploaded(
    raw: &str,
    expected_app: &str,
    expected_artifact: &str,
    bucket: &str,
    base_prefix: &str,
) -> Result<Value> {
    let summary = Summary::decode(raw)?;
    let record = &summary.0.0;
    let CompletionFields::Uploaded {
        destination_commitment: observed,
        run_stamp,
        objects,
        bytes,
    } = &record.completion.0
    else {
        anyhow::bail!("scheduled_backup_upload_required");
    };
    let prefix = format!("{base_prefix}/{}", run_stamp.0);
    ensure!(
        summary.selects(expected_app, expected_artifact)?
            && *observed == destination_commitment(bucket, &prefix)?
            && *objects >= 3
            && *bytes > 0,
        "scheduled_backup_upload_evidence"
    );
    summary.to_value()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const APP: &str = "private-app";
    const BUCKET: &str = "example-backups";
    const BASE: &str = "app/snapshots";
    const STAMP: &str = "20261107T120000Z";

    // Historical codec DATA only, not a verified archive or a source/native
    // owner. Every excluded map/path/identity carries a distinct canary.
    fn manifest() -> Result<Manifest> {
        serde_json::from_value(json!({
            "format":3,"scope":"PRIVATE_SCOPE","app":APP,
            "artifact":day2::digest(b"fixture artifact"),"database":day2::digest(b"fixture database"),
            "provider_databases":{"PRIVATE_PROVIDER":"PRIVATE_PROVIDER_VALUE"},
            "companion_state":{"PRIVATE_PATH":"PRIVATE_COMPANION_VALUE"},
            "rollout_artifacts":"PRIVATE_ROLLOUT_VALUE",
            "authority":{"epoch":"PRIVATE_EPOCH","revision":1},
            "resources":{"operations":{},"budgets":{}},
            "instance":{"installation":"PRIVATE_INSTALLATION","environment":"PRIVATE_ENVIRONMENT","apps":{}}
        })).map_err(Into::into)
    }

    fn prefix() -> String {
        format!("{BASE}/{STAMP}")
    }

    fn reply() -> Value {
        json!({"bucket":BUCKET,"prefix":prefix(),
            "complete":format!("gs://{BUCKET}/{}/COMPLETE",prefix()),"objects":4,"bytes":4096})
    }

    fn uploaded() -> Result<Value> {
        Summary::verified(&manifest()?)?
            .uploaded(BUCKET, &prefix(), STAMP, reply())?
            .to_value()
    }

    fn check(raw: &str) -> Result<Value> {
        verify_uploaded(raw, APP, &day2::digest(b"fixture artifact"), BUCKET, BASE)
    }

    fn keys(value: &Value) -> Vec<&str> {
        let mut keys = value
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>();
        keys.sort_unstable();
        keys
    }

    #[test]
    fn exact_nested_schema_excludes_every_original_map_path_and_identity() -> Result<()> {
        let manifest = manifest()?;
        let local = Summary::verified(&manifest)?.to_value()?;
        assert_eq!(keys(&local), ["completion", "format", "kind", "selection"]);
        assert_eq!(local["completion"], json!({"phase":"verified"}));
        assert_eq!(
            keys(&local["selection"]),
            [
                "app_commitment",
                "artifact",
                "companion_state_count",
                "database",
                "manifest_commitment",
                "provider_database_count",
                "scope_commitment"
            ]
        );
        assert_eq!(
            local["selection"]["manifest_commitment"],
            serde_json::to_value(manifest.security_restore_digest()?)?
        );
        assert_eq!(local["selection"]["provider_database_count"], 1);
        assert_eq!(local["selection"]["companion_state_count"], 1);
        let complete = uploaded()?;
        assert_eq!(
            keys(&complete["completion"]),
            [
                "bytes",
                "destination_commitment",
                "objects",
                "phase",
                "run_stamp"
            ]
        );
        assert_eq!(complete["completion"]["phase"], "uploaded");
        assert_eq!(complete["completion"]["objects"], 4);
        assert_eq!(complete["completion"]["bytes"], 4096);
        for value in [&local, &complete] {
            let raw = format!("{value}\n");
            assert!(raw.len() <= MAX_RECORD_BYTES);
            assert_eq!(raw.lines().count(), 1);
            for canary in ["PRIVATE_", APP, BUCKET, BASE, "gs://", "backup.json"] {
                assert!(!raw.contains(canary), "excluded field reached evidence");
            }
        }
        assert!(check(&local.to_string()).is_err());
        assert_eq!(check(&format!("{complete}\n"))?, complete);
        Ok(())
    }

    #[test]
    fn local_verification_requires_the_exact_app_artifact_and_phase() -> Result<()> {
        let manifest = manifest()?;
        let value = Summary::verified(&manifest)?.to_value()?;
        let raw = format!("{value}\n");
        assert_eq!(verify_local(&raw, APP, &manifest.artifact)?, value);
        assert!(verify_local(&raw, "other-app", &manifest.artifact).is_err());
        assert!(verify_local(&raw, APP, &day2::digest(b"other artifact")).is_err());
        assert!(verify_local(&uploaded()?.to_string(), APP, &manifest.artifact).is_err());
        let mut legacy = value;
        legacy["verified"] = json!(true);
        assert!(verify_local(&legacy.to_string(), APP, &manifest.artifact).is_err());
        Ok(())
    }

    #[test]
    fn destination_encoding_has_a_fixed_independent_golden_input() -> Result<()> {
        let bytes = br#"["day2-scheduled-backup-destination-v1","example-backups","app/snapshots/20261107T120000Z","gs://example-backups/app/snapshots/20261107T120000Z/COMPLETE"]"#;
        assert_eq!(
            destination_commitment(BUCKET, &prefix())?.as_str(),
            day2::digest(bytes)
        );
        let value = uploaded()?;
        assert_eq!(
            value["completion"]["destination_commitment"],
            day2::digest(bytes)
        );
        for (app, artifact, bucket, base) in [
            ("other-app", day2::digest(b"fixture artifact"), BUCKET, BASE),
            (APP, day2::digest(b"other artifact"), BUCKET, BASE),
            (
                APP,
                day2::digest(b"fixture artifact"),
                "other-backups",
                BASE,
            ),
            (
                APP,
                day2::digest(b"fixture artifact"),
                BUCKET,
                "other/snapshots",
            ),
        ] {
            assert!(verify_uploaded(&value.to_string(), app, &artifact, bucket, base).is_err());
        }
        let mut changed = value.clone();
        changed["completion"]["run_stamp"] = json!("20261107T120001Z");
        assert!(check(&changed.to_string()).is_err());
        Ok(())
    }

    #[test]
    fn only_actual_exact_success_reply_fields_can_construct_uploaded_data() -> Result<()> {
        for (field, changed) in [
            ("bucket", json!("other-backups")),
            ("prefix", json!("other/20261107T120000Z")),
            ("complete", json!("gs://other-backups/foreign/COMPLETE")),
            ("objects", json!(2)),
            ("bytes", json!(0)),
            ("bytes", json!(-1)),
            ("objects", json!(1.0)),
            ("provider_body", json!("PRIVATE_PROVIDER_BODY")),
        ] {
            let mut raw = reply();
            raw[field] = changed;
            assert!(
                Summary::verified(&manifest()?)?
                    .uploaded(BUCKET, &prefix(), STAMP, raw)
                    .is_err()
            );
        }
        assert!(
            Summary::verified(&manifest()?)?
                .uploaded(BUCKET, &prefix(), "20261107T120001Z", reply())
                .is_err()
        );
        let once = Summary::verified(&manifest()?)?.uploaded(BUCKET, &prefix(), STAMP, reply())?;
        assert!(once.uploaded(BUCKET, &prefix(), STAMP, reply()).is_err());
        Ok(())
    }

    #[test]
    fn timestamp_is_fixed_calendar_data_not_an_arbitrary_prefix_or_clock() -> Result<()> {
        for valid in [
            "19700101T000000Z",
            "20000229T235959Z",
            "21000228T120000Z",
            "99991231T235959Z",
        ] {
            validate_run_stamp(valid)?;
        }
        for invalid in [
            "",
            "19691231T235959Z",
            "20260229T120000Z",
            "20261131T120000Z",
            "20261301T120000Z",
            "20260001T120000Z",
            "20261100T120000Z",
            "20261107T240000Z",
            "20261107T126000Z",
            "20261107T120060Z",
            "20261107t120000Z",
            "20261107T120000z",
            "20261107T120000Z/x",
            "20261107T120000Z\n",
        ] {
            assert!(validate_run_stamp(invalid).is_err());
            let mut value = uploaded()?;
            value["completion"]["run_stamp"] = json!(invalid);
            assert!(check(&value.to_string()).is_err());
        }
        Ok(())
    }

    #[test]
    fn raw_codec_rejects_unknown_duplicate_cross_phase_trailing_and_oversized_data() -> Result<()> {
        let original = uploaded()?;
        for (pointer, field) in [
            ("", "provider_body"),
            ("/selection", "provider_databases"),
            ("/completion", "prefix"),
        ] {
            let mut changed = original.clone();
            changed.pointer_mut(pointer).unwrap()[field] = json!("PRIVATE_UNKNOWN");
            assert!(check(&changed.to_string()).is_err());
        }
        let raw = original.to_string();
        for (field, value) in [
            ("format", json!(1)),
            ("artifact", original["selection"]["artifact"].clone()),
            ("run_stamp", json!(STAMP)),
        ] {
            let pair = format!("\"{field}\":{value}");
            assert_eq!(raw.matches(&pair).count(), 1);
            assert!(check(&raw.replacen(&pair, &format!("{pair},{pair}"), 1)).is_err());
        }
        assert!(
            check(&raw.replacen("\"format\":1", "\"format\":1,\"f\\u006frmat\":1", 1)).is_err()
        );
        assert!(check(&format!("{raw} {{}}")).is_err());
        assert!(check(&format!("{raw}\n{raw}")).is_err());
        assert!(check(&" ".repeat(MAX_RECORD_BYTES + 1)).is_err());
        for replacement in [
            json!(null),
            json!({"phase":"verified","objects":4}),
            json!({"phase":"uploaded"}),
        ] {
            let mut changed = original.clone();
            changed["completion"] = replacement;
            assert!(check(&changed.to_string()).is_err());
            assert!(day2::json::decode::<Summary>(changed.to_string().as_bytes()).is_err());
        }
        let mut changed = original.clone();
        changed["format"] = json!(2);
        assert!(check(&changed.to_string()).is_err());
        let huge = raw.replacen("\"objects\":4", "\"objects\":18446744073709551616", 1);
        assert_ne!(huge, raw);
        assert!(check(&huge).is_err());
        Ok(())
    }

    #[test]
    fn every_protocol_record_is_an_object_and_kind_is_only_the_exact_string() -> Result<()> {
        let original = uploaded()?;
        let selection = &original["selection"];
        let completion = &original["completion"];
        let root_array = json!([original["format"], original["kind"], selection, completion]);
        assert!(day2::json::decode::<Summary>(root_array.to_string().as_bytes()).is_err());
        assert!(check(&root_array.to_string()).is_err());
        for (field, replacement) in [
            (
                "selection",
                json!([
                    selection["manifest_commitment"],
                    selection["app_commitment"],
                    selection["scope_commitment"],
                    selection["artifact"],
                    selection["database"],
                    selection["provider_database_count"],
                    selection["companion_state_count"]
                ]),
            ),
            (
                "completion",
                json!([
                    "uploaded",
                    completion["destination_commitment"],
                    completion["run_stamp"],
                    completion["objects"],
                    completion["bytes"]
                ]),
            ),
            ("kind", json!({"scheduled_backup_evidence":null})),
            ("kind", json!("other_evidence")),
        ] {
            let mut changed = original.clone();
            changed[field] = replacement;
            assert!(
                day2::json::decode::<Summary>(changed.to_string().as_bytes()).is_err(),
                "{field}"
            );
            assert!(check(&changed.to_string()).is_err(), "{field}");
        }
        let reply = reply();
        let sequence = json!([
            reply["bucket"],
            reply["prefix"],
            reply["complete"],
            reply["objects"],
            reply["bytes"]
        ]);
        assert!(
            Summary::verified(&manifest()?)?
                .uploaded(BUCKET, &prefix(), STAMP, sequence)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn complete_line_bound_holds_at_every_schema_counter_maximum() -> Result<()> {
        let mut summary = Summary::verified(&manifest()?)?;
        summary.0.0.selection.0.provider_database_count = u64::MAX;
        summary.0.0.selection.0.companion_state_count = u64::MAX;
        let maximal = json!({"bucket":BUCKET,"prefix":prefix(),"complete":format!("gs://{BUCKET}/{}/COMPLETE",prefix()),"objects":u64::MAX,"bytes":u64::MAX});
        let value = summary
            .uploaded(BUCKET, &prefix(), STAMP, maximal)?
            .to_value()?;
        assert!(format!("{value}\n").len() <= MAX_RECORD_BYTES);
        assert_eq!(check(&value.to_string())?, value);
        Ok(())
    }
}
