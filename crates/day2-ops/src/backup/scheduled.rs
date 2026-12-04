//! Closed broker for the compiled scheduled-backup recipe. Roc chooses the
//! operation order; Rust retains exclusion, exact selections, actual manifests
//! and permanent refusal. Neither a child receipt nor this ordinary lease is
//! native source permission. The existing native-runtime admission refusal in
//! `take_with_lease` remains in force.
use anyhow::{Context, Result, bail, ensure};
use day2::{automation, backup_archive::Manifest, deployment::OperationLease};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    path::{Path, PathBuf},
    time::SystemTime,
};

use crate::{backup, offsite};

mod evidence;
pub use evidence::verify_local as verify_local_success;

struct Upload {
    bucket: String,
    prefix: String,
    run_stamp: String,
}

enum Stage {
    Ready,
    Taken(Manifest),
    Verified {
        manifest: Manifest,
        summary: evidence::Summary,
    },
    Complete {
        manifest: Manifest,
        summary: evidence::Summary,
    },
    Refused,
}

struct Session {
    instance: PathBuf,
    app: String,
    output: PathBuf,
    state: PathBuf,
    state_subpaths: Vec<String>,
    sqlite_paths: Vec<String>,
    upload: Option<Upload>,
    endpoints: offsite::Endpoints,
    lease: OperationLease,
    stage: Stage,
    failure: Option<anyhow::Error>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    instance: String,
    app_name: String,
    output: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Directory {
    directory: String,
}

fn text(path: &Path) -> Result<&str> {
    path.to_str().context("scheduled backup path must be UTF-8")
}

fn decode<T: serde::de::DeserializeOwned>(request: &automation::Request) -> Result<T> {
    let value: Value = request
        .decode()
        .map_err(|_| anyhow::anyhow!("scheduled_backup_request_codec"))?;
    ensure!(value.is_object(), "scheduled_backup_request_object");
    serde_json::from_value(value).map_err(|_| anyhow::anyhow!("scheduled_backup_request_codec"))
}

fn matches_taken(taken: &Manifest, verified: &Manifest) -> Result<()> {
    ensure!(
        serde_json::to_value(taken)? == serde_json::to_value(verified)?,
        "verified backup differs from the complete snapshot taken"
    );
    Ok(())
}

/// Strict historical completion DATA for the existing rollout consumer.
/// This supplies no current/native owner or permission to repeat an upload.
pub(crate) fn verify_uploaded_success(
    raw: &str,
    expected_app: &str,
    expected_artifact: &str,
    bucket: &str,
    base_prefix: &str,
) -> Result<Value> {
    evidence::verify_uploaded(raw, expected_app, expected_artifact, bucket, base_prefix)
}

impl Session {
    fn new(
        instance: &Path,
        app: &str,
        output: &Path,
        state_subpaths: &[String],
        sqlite_paths: &[String],
        upload: Option<(&str, &str)>,
    ) -> Result<Self> {
        backup::validate_companion_selection(state_subpaths, sqlite_paths)?;
        let instance = instance.canonicalize()?;
        text(&instance)?;
        text(output)?;
        // Ordinary destination selection happens once, before capture. A future
        // native constructor must use its admitted slot, never this timestamp.
        let upload = upload
            .map(|(bucket, prefix)| -> Result<Upload> {
                offsite::validate_bucket(bucket)?;
                offsite::validate_prefix(prefix)?;
                let run_stamp = offsite::utc_stamp(SystemTime::now())?;
                evidence::validate_run_stamp(&run_stamp)?;
                let prefix = format!("{prefix}/{run_stamp}");
                offsite::validate_prefix(&prefix)?;
                Ok(Upload {
                    bucket: bucket.to_owned(),
                    prefix,
                    run_stamp,
                })
            })
            .transpose()?;
        let state = instance
            .parent()
            .context("instance directory")?
            .join(".state");
        let lease = OperationLease::for_instance(&instance, app)?;
        Ok(Self {
            instance,
            app: app.to_owned(),
            output: output.to_owned(),
            state,
            state_subpaths: state_subpaths.to_vec(),
            sqlite_paths: sqlite_paths.to_vec(),
            upload,
            endpoints: offsite::Endpoints::google(),
            lease,
            stage: Stage::Ready,
            failure: None,
        })
    }

    fn handle(&mut self, request: automation::Request) -> Result<Value> {
        if self.failure.is_some() || matches!(self.stage, Stage::Refused) {
            bail!("scheduled_backup_refused");
        }
        let old = std::mem::replace(&mut self.stage, Stage::Refused);
        let result = (|| {
            self.lease.check(&self.state, &self.app)?;
            self.perform(old, request)
        })();
        // Preserve the primary result, but evaluate the real postcheck even
        // when the primitive or request validation failed.
        let post = self.lease.check(&self.state, &self.app);
        match (result, post) {
            (Ok((stage, value)), Ok(())) => {
                self.stage = stage;
                Ok(value)
            }
            (Err(error), _) | (Ok(_), Err(error)) => {
                // Retain the actual first error in Rust. The child gets only a
                // fixed refusal, and swallowing it cannot resume this session.
                self.failure = Some(error);
                bail!("scheduled_backup_refused")
            }
        }
    }

    fn perform(&self, old: Stage, request: automation::Request) -> Result<(Stage, Value)> {
        match (old, request.action.as_str()) {
            (Stage::Ready, "backup-snapshot") => {
                let selected: Snapshot = decode(&request)?;
                ensure!(
                    selected.instance == text(&self.instance)?
                        && selected.app_name == self.app
                        && selected.output == text(&self.output)?,
                    "scheduled_backup_selection_changed"
                );
                let taken = backup::take_with_lease(
                    &self.instance,
                    &self.app,
                    &self.output,
                    &self.state_subpaths,
                    &self.sqlite_paths,
                    &self.lease,
                )?;
                Ok((Stage::Taken(taken), json!({"captured":true})))
            }
            (Stage::Taken(taken), "backup-verify") => {
                let selected: Directory = decode(&request)?;
                ensure!(
                    selected.directory == text(&self.output)?,
                    "scheduled_backup_selection_changed"
                );
                let verified = backup::verify(&self.output)?;
                matches_taken(&taken, &verified)?;
                // Preserve this existing filesystem check, but never export
                // the absolute path or broad manifest/provider maps.
                self.output.canonicalize()?;
                let summary = evidence::Summary::verified(&verified)?;
                let stage = if self.upload.is_some() {
                    Stage::Verified {
                        manifest: verified,
                        summary,
                    }
                } else {
                    Stage::Complete {
                        manifest: verified,
                        summary,
                    }
                };
                Ok((stage, json!({"verified":true})))
            }
            (Stage::Verified { manifest, summary }, "backup-upload") => {
                let selected: Value = decode(&request)?;
                ensure!(selected == json!({}), "scheduled_backup_upload_request");
                let upload = self
                    .upload
                    .as_ref()
                    .context("scheduled_backup_upload_not_selected")?;
                // This existing ordinary uploader is not a native immutable-
                // image handoff proof. Its stronger file binding is a separate
                // required slice before any native accepting initializer.
                let uploaded = offsite::upload_gcs(
                    &self.output,
                    &upload.bucket,
                    &upload.prefix,
                    &self.endpoints,
                )?;
                // This observes the actual successful uploader result. A
                // projection failure is terminal, never permission to reupload.
                let summary = summary.uploaded(
                    &upload.bucket,
                    &upload.prefix,
                    &upload.run_stamp,
                    uploaded,
                )?;
                Ok((
                    Stage::Complete { manifest, summary },
                    json!({"uploaded":true}),
                ))
            }
            _ => bail!("scheduled_backup_step_order"),
        }
    }

    fn finish(self, recipe: Result<Value>) -> Result<Value> {
        let result = (|| {
            if let Some(primary) = self.failure {
                return Err(primary);
            }
            let completed = recipe?;
            let Stage::Complete {
                manifest: _manifest,
                summary,
            } = &self.stage
            else {
                bail!("scheduled_backup_incomplete");
            };
            ensure!(
                completed == json!({"scheduled_backup":"complete"}),
                "scheduled_backup_workflow_completion"
            );
            // Borrow the whole terminal stage: its full Manifest remains
            // rooted through the independent final post, even on codec error.
            summary.to_value()
        })();
        // automation::run has stopped/reaped the concrete child before this
        // consuming finish. No formatting or native operation follows the
        // successful final postcheck, only the owned historical DATA move.
        let post = self.lease.check(&self.state, &self.app);
        match (result, post) {
            (Err(primary), _) => Err(primary),
            (Ok(_), Err(error)) => Err(error),
            (Ok(summary), Ok(())) => Ok(summary),
        }
    }
}

/// Execute the installed compiled recipe with one retained real lease.
/// There is no native accepting initializer or authority from a copied receipt.
pub fn run(
    instance: &Path,
    app: &str,
    output: &Path,
    state_subpaths: &[String],
    sqlite_paths: &[String],
    upload: Option<(&str, &str)>,
) -> Result<Value> {
    run_with_runner(
        Path::new("/usr/local/lib/day2/day2-workflows"),
        instance,
        app,
        output,
        state_subpaths,
        sqlite_paths,
        upload,
    )
}

// Only this module can select a runner. Production always supplies the fixed
// installed pair above; portable tests use the genuinely compiled, checked pair.
fn run_with_runner(
    runner: &Path,
    instance: &Path,
    app: &str,
    output: &Path,
    state_subpaths: &[String],
    sqlite_paths: &[String],
    upload: Option<(&str, &str)>,
) -> Result<Value> {
    let runner = automation::checked_runner(runner)?;
    let mut session = Session::new(instance, app, output, state_subpaths, sqlite_paths, upload)?;
    // These are copied DATA, never the retained lease or native ownership.
    let instance = text(&session.instance)?.to_owned();
    let app = session.app.clone();
    let output = text(&session.output)?.to_owned();
    let outcome = automation::run_scheduled_backup(
        &runner,
        &instance,
        &app,
        &output,
        session.upload.is_some(),
        |request| session.handle(request),
    );
    session.finish(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(action: &str, input: Value) -> automation::Request {
        automation::Request {
            protocol: 1,
            action: action.into(),
            input: input.to_string(),
        }
    }

    // Ordinary private negative fixture: a real kernel lock, no source owner,
    // no installed app and no positive native/backup authority.
    fn unprepared(root: &Path) -> Result<Session> {
        let state = root.join(".state");
        std::fs::create_dir(&state)?;
        Ok(Session {
            instance: root.join("missing-instance.json"),
            app: "app".into(),
            output: root.join("must-not-exist"),
            lease: OperationLease::acquire(&state, "app")?,
            state,
            state_subpaths: vec![],
            sqlite_paths: vec![],
            upload: None,
            endpoints: offsite::Endpoints::google(),
            stage: Stage::Ready,
            failure: None,
        })
    }

    fn wiring_is_closed(binary: &str, module: &str) -> bool {
        let Some(binary) = binary
            .split("fn run() -> Result<Value> {")
            .nth(1)
            .and_then(|s| s.split("fn main()").next())
        else {
            return false;
        };
        let Some(entry) = module
            .split("pub fn run(")
            .nth(1)
            .and_then(|s| s.split("// Only this module").next())
        else {
            return false;
        };
        binary.matches("backup::run_scheduled(").count() == 1
            && ![
                "backup::take(",
                "backup::take_with_lease(",
                "backup::take_with_companion_state(",
                "OperationLease::",
                "automation::run(",
                "automation::run_scheduled_backup(",
                "backup::verify(",
                "offsite::upload_gcs(",
                "automation::runner(",
                "Command::",
            ]
            .iter()
            .any(|call| binary.contains(call))
            && entry.matches("run_with_runner(").count() == 1
            && entry
                .matches("Path::new(\"/usr/local/lib/day2/day2-workflows\")")
                .count()
                == 1
            && !["std::env", "automation::runner(", "Command::"]
                .iter()
                .any(|call| entry.contains(call))
    }

    #[test]
    fn actual_binary_uses_one_broker_and_only_the_fixed_installed_runner() {
        let binary = include_str!("../bin/day2-backup.rs");
        let module = include_str!("scheduled.rs");
        assert!(wiring_is_closed(binary, module));
        assert_eq!(binary.matches("backup::run_scheduled(").count(), 1);
        assert!(!wiring_is_closed(
            &binary.replacen("backup::run_scheduled(", "backup::take(", 1),
            module
        ));
        for extra in [
            "backup::take_with_lease(",
            "backup::take_with_companion_state(",
            "OperationLease::for_instance(",
            "automation::run(",
            "automation::run_scheduled_backup(",
        ] {
            // Keep the genuine broker call; reject an added parallel sequence.
            let changed = binary.replacen(
                "    backup::run_scheduled(",
                &format!("    {extra}untrusted);\n    backup::run_scheduled("),
                1,
            );
            assert_ne!(changed, binary);
            assert!(!wiring_is_closed(&changed, module));
        }
        let literal = "Path::new(\"/usr/local/lib/day2/day2-workflows\")";
        assert_eq!(module.matches(literal).count(), 1); // one actual production selection
        assert!(!wiring_is_closed(
            binary,
            &module.replacen(literal, "automation::runner()?", 1)
        ));
    }

    #[test]
    fn actual_broker_refuses_changed_source_toolchain_and_executable_before_session_creation()
    -> Result<()> {
        let root = tempfile::tempdir()?;
        let executable = root.path().join("not-an-executable");
        std::fs::write(&executable, b"unexecutable public fixture DATA")?;
        for (sources, toolchain, digest, expected) in [
            (
                "changed".into(),
                automation::toolchain_digest(),
                day2::digest(b"unexecutable public fixture DATA"),
                "Roc workflow sources changed; run xtask workflows",
            ),
            (
                automation::source_digest(),
                "changed".into(),
                day2::digest(b"unexecutable public fixture DATA"),
                "Roc workflow compiler changed; run xtask workflows",
            ),
            (
                automation::source_digest(),
                automation::toolchain_digest(),
                day2::digest(b"different bytes"),
                "Roc workflow executable changed",
            ),
        ] {
            std::fs::write(
                executable.with_extension("json"),
                serde_json::to_vec(&automation::Distribution {
                    sources,
                    toolchain,
                    executable: digest,
                })?,
            )?;
            // The nonexistent source would fail with IO instead if production
            // bypassed pin admission and tried to create a Session first.
            let output = root.path().join("must-not-exist");
            let result = run_with_runner(
                &executable,
                &root.path().join("missing-instance"),
                "app",
                &output,
                &[],
                &[],
                None,
            );
            assert_eq!(result.unwrap_err().to_string(), expected);
            assert!(!output.exists());
            assert!(!root.path().join(".state").exists());
        }
        Ok(())
    }

    #[test]
    fn request_codec_requires_unique_exact_objects_and_original_protocol() -> Result<()> {
        for input in [
            "[]",
            "null",
            "[\"chosen\"]",
            "{\"directory\":\"a\",\"directory\":\"b\"}",
            "{\"directory\":\"a\",\"other\":0}",
        ] {
            assert!(
                decode::<Directory>(&automation::Request {
                    protocol: 1,
                    action: "backup-verify".into(),
                    input: input.into()
                })
                .is_err()
            );
        }
        assert!(
            decode::<Directory>(&automation::Request {
                protocol: 0,
                action: "backup-verify".into(),
                input: "{\"directory\":\"a\"}".into()
            })
            .is_err()
        );
        assert_eq!(
            decode::<Directory>(&request("backup-verify", json!({"directory":"chosen"})))?
                .directory,
            "chosen"
        );
        Ok(())
    }

    #[test]
    fn complete_manifest_comparison_includes_every_historical_field() -> Result<()> {
        // Codec DATA only: not an admitted archive, source owner or stage.
        let value = json!({"format":3,"scope":"example/sandbox/app","artifact":"artifact","database":"db",
            "provider_databases":{},"rollout_artifacts":null,"companion_state":{},"app":"app",
            "authority":{"epoch":"epoch","revision":1},"resources":{"operations":{},"budgets":{}},
            "instance":{"installation":"example","environment":"sandbox","apps":{}}});
        let taken: Manifest = serde_json::from_value(value.clone())?;
        matches_taken(&taken, &serde_json::from_value(value.clone())?)?;
        for (field, changed) in [
            ("format", json!(4)),
            ("scope", json!("other/sandbox/app")),
            ("artifact", json!("changed")),
            ("database", json!("changed")),
            ("provider_databases", json!({"provider":"changed"})),
            ("rollout_artifacts", json!("changed")),
            ("companion_state", json!({"companion":"changed"})),
            ("app", json!("other")),
            ("authority", json!({"epoch":"other","revision":1})),
            (
                "resources",
                json!({"operations":{"reports.list":{}},"budgets":{}}),
            ),
            (
                "instance",
                json!({"installation":"other","environment":"sandbox","apps":{}}),
            ),
        ] {
            let mut changed_value = value.clone();
            changed_value[field] = changed;
            assert!(
                matches_taken(&taken, &serde_json::from_value(changed_value)?).is_err(),
                "unbound manifest field {field}"
            );
        }
        Ok(())
    }

    #[test]
    fn out_of_order_or_changed_selection_is_permanently_refused() -> Result<()> {
        for first in [
            request("backup-verify", json!({"directory":"foreign"})),
            request(
                "backup-snapshot",
                json!({"instance":"foreign","app_name":"app","output":"foreign"}),
            ),
        ] {
            let root = tempfile::tempdir()?;
            let mut session = unprepared(root.path())?;
            assert!(session.handle(first).is_err());
            let primary = session
                .failure
                .as_ref()
                .context("first refusal retained")?
                .to_string();
            assert!(session.handle(request("backup-snapshot",json!({"instance":session.instance,"app_name":"app","output":session.output}))).is_err());
            assert!(!session.output.exists());
            assert_eq!(
                session
                    .finish(Ok(json!({"scheduled_backup":"complete"})))
                    .unwrap_err()
                    .to_string(),
                primary
            );
        }
        Ok(())
    }

    #[test]
    fn real_primitive_failure_survives_child_completion_and_later_errors() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut session = unprepared(root.path())?;
        assert!(
            session
                .handle(request(
                    "backup-snapshot",
                    json!({"instance":session.instance,"app_name":"app","output":session.output})
                ))
                .is_err()
        );
        let original = session
            .failure
            .as_ref()
            .and_then(|e| e.downcast_ref::<std::io::Error>())
            .context("actual missing-source IO")?;
        let address = original as *const std::io::Error as usize;
        assert_eq!(original.kind(), std::io::ErrorKind::NotFound);
        assert!(session.handle(request("backup-upload", json!({}))).is_err());
        let error = session
            .finish(Err(anyhow::anyhow!("later child failure")))
            .unwrap_err();
        let retained = error
            .downcast_ref::<std::io::Error>()
            .context("same primary IO")?;
        assert_eq!(retained as *const std::io::Error as usize, address);
        assert!(!root.path().join("must-not-exist").exists());
        Ok(())
    }

    // Seed only private terminal bookkeeping DATA, not a verified archive or a
    // native/source owner. The real kernel exclusion still comes from unprepared.
    fn terminal_data(session: &mut Session) -> Result<Value> {
        let manifest = serde_json::from_value(json!({
            "format":3,"scope":"example/sandbox/app","artifact":day2::digest(b"fixture artifact"),"database":day2::digest(b"fixture database"),
            "provider_databases":{},"rollout_artifacts":null,"companion_state":{},"app":"app",
            "authority":{"epoch":"epoch","revision":1},"resources":{"operations":{},"budgets":{}},
            "instance":{"installation":"example","environment":"sandbox","apps":{}}
        }))?;
        let summary = evidence::Summary::verified(&manifest)?;
        let expected = summary.to_value()?;
        session.stage = Stage::Complete { manifest, summary };
        Ok(expected)
    }

    #[test]
    fn actual_final_post_withholds_terminal_data_when_retained_exclusion_disappears_or_changes()
    -> Result<()> {
        for cut in 0..3 {
            let root = tempfile::tempdir()?;
            let mut session = unprepared(root.path())?;
            let expected = terminal_data(&mut session)?;
            session.lease.check(&session.state, &session.app)?;
            let lock = session.state.join("app.operation.lock");
            match cut {
                0 => {}
                1 => std::fs::remove_file(&lock)?,
                _ => {
                    // Retain the old inode on disk as well as in the Session;
                    // the replacement pathname cannot stand in for its owner.
                    std::fs::rename(&lock, session.state.join("retained-original"))?;
                    std::fs::write(&lock, b"replacement DATA")?;
                }
            }
            let result = session.finish(Ok(json!({"scheduled_backup":"complete"})));
            if cut == 0 {
                assert_eq!(result?, expected);
            } else {
                let error = result.expect_err("changed exclusion cannot export terminal DATA");
                if cut == 1 {
                    assert_eq!(
                        error.downcast_ref::<std::io::Error>().unwrap().kind(),
                        std::io::ErrorKind::NotFound
                    );
                } else {
                    assert_eq!(error.to_string(), "operation_lease_identity_changed");
                }
            }
            assert!(!root.path().join("must-not-exist").exists());
        }
        Ok(())
    }

    #[derive(Debug)]
    struct PrivatePrimary(u64);

    impl std::fmt::Display for PrivatePrimary {
        fn fmt(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            panic!("private primary error must not be formatted")
        }
    }

    impl std::error::Error for PrivatePrimary {}

    #[test]
    fn actual_final_post_does_not_replace_or_format_the_original_recipe_error() -> Result<()> {
        for missing in [false, true] {
            for retained in [false, true] {
                let root = tempfile::tempdir()?;
                let mut session = unprepared(root.path())?;
                terminal_data(&mut session)?;
                let primary = anyhow::Error::new(PrivatePrimary(73));
                let address = std::ptr::from_ref(primary.downcast_ref::<PrivatePrimary>().unwrap());
                if missing {
                    std::fs::remove_file(session.state.join("app.operation.lock"))?;
                }
                let recipe = if retained {
                    session.failure = Some(primary);
                    Err(anyhow::anyhow!("later recipe failure"))
                } else {
                    Err(primary)
                };
                let error = session.finish(recipe).unwrap_err();
                assert_eq!(error.downcast_ref::<PrivatePrimary>().unwrap().0, 73);
                assert_eq!(
                    std::ptr::from_ref(error.downcast_ref::<PrivatePrimary>().unwrap()),
                    address
                );
                assert!(!root.path().join("must-not-exist").exists());
            }
        }
        Ok(())
    }

    #[test]
    fn actual_finish_never_exports_the_retained_manifest_or_private_output_path() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut session = unprepared(root.path())?;
        terminal_data(&mut session)?;
        session.output = root.path().join("PRIVATE_OUTPUT_PATH");
        let Stage::Complete { manifest, summary } = &mut session.stage else {
            unreachable!()
        };
        manifest
            .provider_databases
            .insert("PRIVATE_PROVIDER".into(), "PRIVATE_PROVIDER_BODY".into());
        manifest.companion_state.insert(
            "PRIVATE_COMPANION_PATH".into(),
            "PRIVATE_COMPANION_BODY".into(),
        );
        manifest.authority.epoch = "PRIVATE_EPOCH".into();
        *summary = evidence::Summary::verified(manifest)?;
        let result = session.finish(Ok(json!({"scheduled_backup":"complete"})))?;
        let raw = format!("{result}\n");
        assert!(
            !raw.contains("PRIVATE_"),
            "private retained DATA reached final output"
        );
        assert!(raw.len() <= evidence::MAX_RECORD_BYTES);
        assert_eq!(
            result
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["completion", "format", "kind", "selection"]
        );
        assert_eq!(result["completion"], json!({"phase":"verified"}));
        assert_eq!(result["selection"]["provider_database_count"], 1);
        assert_eq!(result["selection"]["companion_state_count"], 1);
        assert!(!root.path().join("PRIVATE_OUTPUT_PATH").exists());
        Ok(())
    }

    fn final_post_is_closed(source: &str) -> bool {
        let production = source.split("#[cfg(test)]").next().unwrap();
        let finish = "fn finish(self, recipe: Result<Value>) -> Result<Value> {";
        if production.matches(finish).count() != 1 {
            return false;
        }
        let Some((body, _)) = production
            .split_once(finish)
            .unwrap()
            .1
            .split_once("\n}\n\n/// Execute the installed compiled recipe")
        else {
            return false;
        };
        let compact: String = body
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .flat_map(|line| line.chars().filter(|c| !c.is_whitespace()))
            .collect();
        let post = "letpost=self.lease.check(&self.state,&self.app);";
        let Some((before, after)) = compact.split_once(post) else {
            return false;
        };
        let Some((_, tail)) = body.split_once("})();") else {
            return false;
        };
        let Some((gap, _)) =
            tail.split_once("let post = self.lease.check(&self.state, &self.app);")
        else {
            return false;
        };
        if !gap
            .lines()
            .all(|line| line.trim().is_empty() || line.trim().starts_with("//"))
        {
            return false;
        }
        // The sole early return is inside the already evaluated result closure.
        // It cannot bypass the independent post, or format/promote a later error.
        if !before.starts_with("letresult=(||{")
            || !before.contains("returnErr(primary);")
            || before.matches("return").count() != 1
            || before.matches("})();").count() != 1
            || compact.matches(post).count() != 1
            || before.matches("self.stage").count() != 1
            || !before.contains("}=&self.stageelse{")
            || !before.ends_with("summary.to_value()})();")
            || before.matches("summary.to_value()").count() != 1
            || after
                != "match(result,post){(Err(primary),_)=>Err(primary),(Ok(_),Err(error))=>Err(error),(Ok(summary),Ok(()))=>Ok(summary),}}"
        {
            return false;
        }
        let Some((_, run)) = production.split_once("fn run_with_runner(") else {
            return false;
        };
        let run: String = run.chars().filter(|c| !c.is_whitespace()).collect();
        run.matches("letoutcome=automation::run_scheduled_backup(")
            .count()
            == 1
            && !run.contains("automation::run(")
            && run.contains("&runner,&instance,&app,&output,session.upload.is_some(),")
            && run.matches("session.finish(outcome)").count() == 1
            && run.ends_with("|request|session.handle(request),);session.finish(outcome)}")
    }

    #[test]
    fn actual_finish_and_caller_keep_final_post_before_the_only_success_move() {
        let source = include_str!("scheduled.rs");
        assert!(final_post_is_closed(source));
        let production = source.split("#[cfg(test)]").next().unwrap();
        let marker = "fn finish(self, recipe: Result<Value>) -> Result<Value> {";
        let (prefix, finish_and_run) = production.split_once(marker).unwrap();
        let (finish, suffix) = finish_and_run
            .split_once("\n}\n\n/// Execute the installed compiled recipe")
            .unwrap();
        for (old, new) in [
            (
                "let post = self.lease.check(&self.state, &self.app);\n        match (result, post)",
                "let post: Result<()> = Ok(());\n        match (result, post)",
            ),
            (
                "        let post = self.lease.check(&self.state, &self.app);\n        match (result, post)",
                "        return result;\n        let post = self.lease.check(&self.state, &self.app);\n        match (result, post)",
            ),
            (
                "(Ok(_), Err(error)) => Err(error)",
                "(Ok(summary), Err(_)) => Ok(summary)",
            ),
            (
                "(Err(primary), _) => Err(primary)",
                "(Err(primary), post) => { post?; Err(primary) }",
            ),
            (
                "        })();\n        // automation::run",
                "        })();\n        Err::<(), anyhow::Error>(anyhow::anyhow!(\"bypass\"))?;\n        // automation::run",
            ),
            ("session.finish(outcome)", "outcome"),
            ("} = &self.stage", "} = self.stage"),
            ("summary.to_value()", "serde_json::to_value(_manifest)"),
        ] {
            let changed = if old == "session.finish(outcome)" {
                assert_eq!(suffix.matches(old).count(), 1);
                format!(
                    "{prefix}{marker}{finish}\n}}\n\n/// Execute the installed compiled recipe{}",
                    suffix.replacen(old, new, 1)
                )
            } else {
                assert_eq!(finish.matches(old).count(), 1);
                format!(
                    "{prefix}{marker}{}\n}}\n\n/// Execute the installed compiled recipe{suffix}",
                    finish.replacen(old, new, 1)
                )
            };
            assert!(!final_post_is_closed(&changed));
        }
        // A valid old generic call would inherit stderr while preserving the
        // same recipe, arguments, broker callback and final post. Reject that
        // bypass, not merely an incompatible function-name substitution.
        let selected = "let outcome = automation::run_scheduled_backup(\n        &runner,\n        &instance,\n        &app,\n        &output,\n        session.upload.is_some(),\n        |request| session.handle(request),\n    );";
        let generic = "let outcome = automation::run(\n        &runner,\n        &[\"scheduled-backup\", &instance, &app, &output, if session.upload.is_some() { \"with-upload\" } else { \"local-only\" }],\n        |request| session.handle(request),\n    );";
        assert_eq!(suffix.matches(selected).count(), 1);
        assert!(!final_post_is_closed(&format!(
            "{prefix}{marker}{finish}\n}}\n\n/// Execute the installed compiled recipe{}",
            suffix.replacen(selected, generic, 1)
        )));
    }

    #[test]
    fn actual_runner_early_complete_and_wrong_recipe_cannot_complete_session() -> Result<()> {
        let runner = automation::runner()?;
        let root = tempfile::tempdir()?;
        let mut session = unprepared(root.path())?;
        let outcome = automation::run(&runner, &["ci-event", "push", "", "false"], |request| {
            session.handle(request)
        });
        // This real runner returns a complete DATA value with no effects. The
        // actual state gate must refuse independently of its completion marker.
        assert!(outcome.is_ok());
        assert_eq!(
            session.finish(outcome).unwrap_err().to_string(),
            "scheduled_backup_incomplete"
        );
        let root = tempfile::tempdir()?;
        let mut session = unprepared(root.path())?;
        let outcome = automation::run(
            &runner,
            &["platform", "restore", "inspect", "foreign"],
            |request| session.handle(request),
        );
        assert!(outcome.is_err());
        assert_eq!(
            session.finish(outcome).unwrap_err().to_string(),
            "scheduled_backup_step_order"
        );
        Ok(())
    }
    // The real compiled recipe shares the exact production broker. This is an
    // ordinary SQLite/recipe/exclusion fixture, not native source permission.
    #[test]
    fn compiled_scheduled_recipe_snapshots_serving_sqlite_with_same_exclusion() -> Result<()> {
        use day2::{development, store::Runtime};
        use std::fs;
        let runner = automation::runner()?;
        let artifact = std::env::var_os("DAY2_TEST_REPORTS_ARTIFACT")
            .map(PathBuf::from)
            .context("run xtask verify or set DAY2_TEST_REPORTS_ARTIFACT")?;
        let scratch = tempfile::tempdir()?;
        let runtime = development::create(&artifact, &scratch.path().join("original"), None)?;
        development::exercise(&runtime, Some("demo"), 42, 0)?;
        let before = runtime.inspect()?;
        // What day2-serve holds for as long as it serves.
        let lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(
                runtime
                    .db()
                    .parent()
                    .context("state directory")?
                    .join("app.serve.lock"),
            )?;
        lock.try_lock()?;
        let output = scratch.path().join("snapshot");
        let run = |instance: &Path, app: &str, output: &Path| {
            run_with_runner(&runner, instance, app, output, &[], &[], None)
        };
        // Snapshot refusal precedes output creation, without taking the serving
        // lease or changing business state. This is the scheduled-backup path.
        let operation =
            day2::deployment::OperationLease::for_instance(runtime.instance_path(), "app")?;
        let blocked_path = scratch.path().join("blocked-by-release");
        let blocked = run(runtime.instance_path(), "app", &blocked_path);
        assert!(blocked.is_err());
        assert!(!blocked_path.exists());
        drop(operation);
        let summary = run(runtime.instance_path(), "app", &output)?;
        let manifest = backup::verify(&output)?;
        let expected = evidence::Summary::verified(&manifest)?.to_value()?;
        assert_eq!(summary, expected);
        assert_eq!(summary["completion"], json!({"phase":"verified"}));
        assert!(
            !summary
                .to_string()
                .contains(&output.canonicalize()?.display().to_string())
        );
        let restored = backup::restore(&output, &scratch.path().join("restored"))?;
        assert_eq!(Runtime::load(&restored, "app")?.inspect()?, before);
        assert_eq!(runtime.inspect()?, before);
        // An existing directory is never reused or overwritten.
        let again = run(runtime.instance_path(), "app", &output);
        assert!(again.is_err());
        assert_eq!(backup::verify(&output)?.database, manifest.database);
        // Refusals exit non-zero, print no summary and leave no directory behind.
        let missing = scratch.path().join("unknown-app");
        let unknown = run(runtime.instance_path(), "unknown", &missing);
        assert!(unknown.is_err());
        assert!(!missing.exists());
        let skipped = scratch.path().join("skipped-upload");
        let mut selected = Session::new(
            runtime.instance_path(),
            "app",
            &skipped,
            &[],
            &[],
            Some(("example-backups", "app")),
        )?;
        // If a regression accidentally requests upload, it cannot contact a
        // metadata/provider endpoint or obtain a credential in this fixture.
        selected.endpoints = offsite::Endpoints {
            metadata_token: "http://127.0.0.1:0/refused".into(),
            upload: "http://127.0.0.1:0/refused".into(),
        };
        let instance = text(&selected.instance)?.to_owned();
        let output = text(&selected.output)?.to_owned();
        let outcome = automation::run(
            &runner,
            &["scheduled-backup", &instance, "app", &output, "local-only"],
            |request| {
                assert!(OperationLease::for_instance(runtime.instance_path(), "app").is_err());
                selected.handle(request)
            },
        );
        assert_eq!(
            outcome.as_ref().ok(),
            Some(&json!({"scheduled_backup":"complete"}))
        );
        assert_eq!(
            selected.finish(outcome).unwrap_err().to_string(),
            "scheduled_backup_incomplete"
        );
        backup::verify(&skipped)?;
        assert_eq!(runtime.inspect()?, before);
        drop(lock);
        Ok(())
    }
}
