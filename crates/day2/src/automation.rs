//! Transport for private Roc operational workflows. This module does not choose
//! recipes or interpret shell commands. The caller supplies a closed capability
//! dispatcher; each native operation retains its own admission and atomicity.
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::mpsc,
    time::{Duration, Instant},
};

const MAX_MESSAGE: u64 = 16 * 1024 * 1024;
const MAX_EFFECTS: usize = 4096;

// Explicitly catalog the private package, as we do for the public SDK. Changes
// invalidate both the executable cache and centralized CI recipe identity.
pub const SOURCES: &[(&str, &[u8])] = &[
    (
        "build/bazel/roc-packages.json",
        include_bytes!("../../../build/bazel/roc-packages.json"),
    ),
    (
        "ops/AppSecrets.roc",
        include_bytes!("../../../ops/AppSecrets.roc"),
    ),
    ("ops/Runner.roc", include_bytes!("../../../ops/Runner.roc")),
    ("ops/main.roc", include_bytes!("../../../ops/main.roc")),
    (
        "ops/Workflow.roc",
        include_bytes!("../../../ops/Workflow.roc"),
    ),
    (
        "ops/Capability.roc",
        include_bytes!("../../../ops/Capability.roc"),
    ),
    ("ops/Build.roc", include_bytes!("../../../ops/Build.roc")),
    (
        "ops/Tooling.roc",
        include_bytes!("../../../ops/Tooling.roc"),
    ),
    (
        "ops/UiDependency.roc",
        include_bytes!("../../../ops/UiDependency.roc"),
    ),
    (
        "ops/Delegation.roc",
        include_bytes!("../../../ops/Delegation.roc"),
    ),
    ("ops/Check.roc", include_bytes!("../../../ops/Check.roc")),
    (
        "ops/ChromeExtension.roc",
        include_bytes!("../../../ops/ChromeExtension.roc"),
    ),
    (
        "ops/LocalDev.roc",
        include_bytes!("../../../ops/LocalDev.roc"),
    ),
    ("ops/Backup.roc", include_bytes!("../../../ops/Backup.roc")),
    (
        "ops/Maintain.roc",
        include_bytes!("../../../ops/Maintain.roc"),
    ),
    (
        "ops/Authority.roc",
        include_bytes!("../../../ops/Authority.roc"),
    ),
    ("ops/Infra.roc", include_bytes!("../../../ops/Infra.roc")),
    (
        "ops/InstanceRoots.roc",
        include_bytes!("../../../ops/InstanceRoots.roc"),
    ),
    (
        "ops/InstanceForge.roc",
        include_bytes!("../../../ops/InstanceForge.roc"),
    ),
    (
        "ops/InstanceRelease.roc",
        include_bytes!("../../../ops/InstanceRelease.roc"),
    ),
    (
        "ops/InstanceSource.roc",
        include_bytes!("../../../ops/InstanceSource.roc"),
    ),
    (
        "ops/InstanceCandidate.roc",
        include_bytes!("../../../ops/InstanceCandidate.roc"),
    ),
    (
        "ops/InstanceDeploy.roc",
        include_bytes!("../../../ops/InstanceDeploy.roc"),
    ),
    (
        "ops/InstanceSelection.roc",
        include_bytes!("../../../ops/InstanceSelection.roc"),
    ),
    (
        "ops/Provision.roc",
        include_bytes!("../../../ops/Provision.roc"),
    ),
    ("ops/Ci.roc", include_bytes!("../../../ops/Ci.roc")),
    (
        "ops/CiCheck.roc",
        include_bytes!("../../../ops/CiCheck.roc"),
    ),
    (
        "ops/CiFetch.roc",
        include_bytes!("../../../ops/CiFetch.roc"),
    ),
    (
        "ops/CiReuse.roc",
        include_bytes!("../../../ops/CiReuse.roc"),
    ),
    (
        "ops/CiStore.roc",
        include_bytes!("../../../ops/CiStore.roc"),
    ),
    (
        "ops/InstanceCiWorkflow.roc",
        include_bytes!("../../../ops/InstanceCiWorkflow.roc"),
    ),
    ("ops/Verify.roc", include_bytes!("../../../ops/Verify.roc")),
    ("ops/Linux.roc", include_bytes!("../../../ops/Linux.roc")),
    (
        "ops/RuntimeImage.roc",
        include_bytes!("../../../ops/RuntimeImage.roc"),
    ),
    (
        "ops/Simulation.roc",
        include_bytes!("../../../ops/Simulation.roc"),
    ),
    (
        "ops/ProviderConformance.roc",
        include_bytes!("../../../ops/ProviderConformance.roc"),
    ),
    (
        "ops/OAuthRegistration.roc",
        include_bytes!("../../../ops/OAuthRegistration.roc"),
    ),
    (
        "ops/CartaQualification.roc",
        include_bytes!("../../../ops/CartaQualification.roc"),
    ),
    (
        "ops/ProviderRecording.roc",
        include_bytes!("../../../ops/ProviderRecording.roc"),
    ),
    (
        "ops/GoogleWorkspaceQualification.roc",
        include_bytes!("../../../ops/GoogleWorkspaceQualification.roc"),
    ),
    (
        "ops/Release.roc",
        include_bytes!("../../../ops/Release.roc"),
    ),
    (
        "ops/GkeRelease.roc",
        include_bytes!("../../../ops/GkeRelease.roc"),
    ),
    (
        "ops/NativeEnrollment.roc",
        include_bytes!("../../../ops/NativeEnrollment.roc"),
    ),
    (
        "ops/SecretRetirement.roc",
        include_bytes!("../../../ops/SecretRetirement.roc"),
    ),
    (
        "ops/SecureRestore.roc",
        include_bytes!("../../../ops/SecureRestore.roc"),
    ),
    (
        ".github/workflows/ci.yml",
        include_bytes!("../../../.github/workflows/ci.yml"),
    ),
    (
        ".github/workflows/completion-page.yml",
        include_bytes!("../../../.github/workflows/completion-page.yml"),
    ),
    (
        ".github/workflows/mac-compatibility.yml",
        include_bytes!("../../../.github/workflows/mac-compatibility.yml"),
    ),
    (
        ".github/workflows/native-images.yml",
        include_bytes!("../../../.github/workflows/native-images.yml"),
    ),
    (
        ".github/actions/pinned-release/action.yml",
        include_bytes!("../../../.github/actions/pinned-release/action.yml"),
    ),
    ("infra/main.roc", include_bytes!("../../../infra/main.roc")),
    (
        "infra/Stack.roc",
        include_bytes!("../../../infra/Stack.roc"),
    ),
];

pub fn source_digest() -> String {
    crate::digest(
        &SOURCES
            .iter()
            .flat_map(|(name, bytes)| [name.as_bytes(), b"\0", *bytes, b"\0"].concat())
            .collect::<Vec<_>>(),
    )
}

/// A workflow built with another compiler must not satisfy the executable cache.
pub fn toolchain_digest() -> String {
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    let pin = include_bytes!("../../../toolchains/linux-aarch64.json").as_slice();
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    let pin = include_bytes!("../../../toolchains/linux-x86_64.json").as_slice();
    #[cfg(not(target_os = "linux"))]
    let pin = include_bytes!("../../../toolchain.json").as_slice();
    crate::digest(pin)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Distribution {
    pub sources: String,
    pub toolchain: String,
    pub executable: String,
}

pub fn checked_runner(executable: &Path) -> Result<PathBuf> {
    let pin: Distribution = crate::json::decode(&fs::read(executable.with_extension("json"))?)?;
    ensure!(
        pin.sources == source_digest(),
        "Roc workflow sources changed; run xtask workflows"
    );
    ensure!(
        pin.toolchain == toolchain_digest(),
        "Roc workflow compiler changed; run xtask workflows"
    );
    ensure!(
        pin.executable == crate::digest(&fs::read(executable)?),
        "Roc workflow executable changed"
    );
    executable.canonicalize().context("workflow executable")
}

/// Resolve the source distribution without depending on the operator's cwd.
/// Bazel supplies its workspace for `run`; installed tools use their fixed
/// source-distribution layout. No Cargo output directory is a supported path.
pub fn source_root() -> Result<PathBuf> {
    source_root_at(
        &std::env::current_exe()?,
        std::env::var_os("BUILD_WORKSPACE_DIRECTORY")
            .as_deref()
            .map(Path::new),
    )
}

fn source_root_at(executable: &Path, workspace: Option<&Path>) -> Result<PathBuf> {
    let root: PathBuf = if let Some(workspace) = workspace {
        workspace.to_owned()
    } else {
        let directory = executable.parent().context("source tool directory")?;
        let parent = directory.parent().context("source tool layout")?;
        match directory.file_name().and_then(|name| name.to_str()) {
            Some("cli") => parent.to_owned(),
            Some("bin" | "tests") if parent.file_name().is_some_and(|name| name == "build-out") => {
                parent
                    .parent()
                    .context("source distribution root")?
                    .to_owned()
            }
            Some("bin")
                if parent.file_name().is_some_and(|name| name == "release")
                    && parent
                        .parent()
                        .and_then(Path::file_name)
                        .is_some_and(|name| name == "build-out") =>
            {
                parent
                    .parent()
                    .and_then(Path::parent)
                    .context("release source root")?
                    .to_owned()
            }
            _ => anyhow::bail!("tool must run through Bazel or an installed source distribution"),
        }
    };
    let root = root
        .canonicalize()
        .context("platform source distribution missing")?;
    for name in ["MODULE.bazel", "build/bazel/targets.json"] {
        ensure!(
            fs::symlink_metadata(root.join(name))?.file_type().is_file(),
            "regular source-distribution build inputs required"
        );
    }
    Ok(root)
}

pub fn runner() -> Result<PathBuf> {
    checked_runner(&source_root()?.join("build-out/bin/day2-workflows"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub protocol: u32,
    pub action: String,
    pub input: String,
}

impl Request {
    pub fn decode<T: serde::de::DeserializeOwned>(&self) -> Result<T> {
        ensure!(
            self.protocol == 1 && self.input.len() <= MAX_MESSAGE as usize,
            "workflow protocol or input budget"
        );
        crate::json::decode(self.input.as_bytes())
    }
}

struct Supervised(Child);

impl Drop for Supervised {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

enum ChildDiagnostics {
    Inherited,
    ScheduledBackup,
}

pub fn run(
    executable: &Path,
    arguments: &[&str],
    mut effect: impl FnMut(Request) -> Result<Value>,
) -> Result<Value> {
    supervise(
        executable,
        arguments,
        &mut effect,
        false,
        ChildDiagnostics::Inherited,
    )
}

/// The sole scheduled-backup recipe entry discards child diagnostics before
/// spawn. The broker keeps its original typed failure; no raw child text is
/// part of the bounded backup evidence. These arguments are copied DATA only.
pub fn run_scheduled_backup(
    executable: &Path,
    instance: &str,
    app: &str,
    output: &str,
    upload: bool,
    mut effect: impl FnMut(Request) -> Result<Value>,
) -> Result<Value> {
    let mode = if upload { "with-upload" } else { "local-only" };
    supervise(
        executable,
        &["scheduled-backup", instance, app, output, mode],
        &mut effect,
        false,
        ChildDiagnostics::ScheduledBackup,
    )
}

/// Interactive operator sessions retain bounded messages and computation, but
/// may wait for edits and shutdown for the lifetime of a development session.
pub fn run_interactive(
    executable: &Path,
    arguments: &[&str],
    mut effect: impl FnMut(Request) -> Result<Value>,
) -> Result<Value> {
    supervise(
        executable,
        arguments,
        &mut effect,
        true,
        ChildDiagnostics::Inherited,
    )
}

fn supervise(
    executable: &Path,
    arguments: &[&str],
    effect: &mut impl FnMut(Request) -> Result<Value>,
    interactive: bool,
    diagnostics: ChildDiagnostics,
) -> Result<Value> {
    let stderr = match diagnostics {
        ChildDiagnostics::Inherited => Stdio::inherit(),
        ChildDiagnostics::ScheduledBackup => Stdio::null(),
    };
    let mut command = Command::new(executable);
    command
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(stderr);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let mut child = Supervised(command.spawn().context("start Roc workflow")?);
    let mut input = child.0.stdin.take().context("workflow stdin")?;
    let output = child.0.stdout.take().context("workflow stdout")?;
    let (sender, receiver) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut reader = BufReader::new(output);
        loop {
            let mut bytes = Vec::new();
            let result = reader
                .by_ref()
                .take(MAX_MESSAGE + 1)
                .read_until(b'\n', &mut bytes);
            let done = !result.as_ref().is_ok_and(|count| *count != 0)
                || bytes.len() > MAX_MESSAGE as usize;
            if sender.send((result, bytes)).is_err() || done {
                break;
            }
        }
    });
    let mut effects = 0_usize;
    loop {
        ensure!(
            interactive || effects < MAX_EFFECTS,
            "Roc workflow effect budget exceeded"
        );
        effects = effects.saturating_add(1);
        // Native effects enforce their own deadlines. Roc gets ten seconds of
        // computation between effects; output cannot grow without backpressure.
        let (read, bytes) = receiver
            .recv_timeout(Duration::from_secs(10))
            .context("Roc workflow stalled")?;
        ensure!(
            read? > 0 && bytes.len() <= MAX_MESSAGE as usize,
            "workflow closed or exceeded message budget"
        );
        let request: Request = crate::json::decode(&bytes)?;
        ensure!(request.protocol == 1, "unknown workflow protocol");
        match request.action.as_str() {
            "complete" | "failed" => {
                let started = Instant::now();
                let status = loop {
                    if let Some(status) = child.0.try_wait()? {
                        break status;
                    }
                    ensure!(
                        started.elapsed() < Duration::from_secs(2),
                        "workflow did not exit"
                    );
                    std::thread::sleep(Duration::from_millis(10));
                };
                ensure!(status.success(), "workflow process failed");
                ensure!(request.action == "complete", "{}", request.input);
                return crate::json::decode(request.input.as_bytes());
            }
            _ => {
                let response = match effect(request) {
                    Ok(value) => {
                        json!({"protocol":1,"ok":true,"result":value.to_string(),"error":""})
                    }
                    Err(error) => {
                        json!({"protocol":1,"ok":false,"result":"","error":format!("{error:#}")})
                    }
                };
                let response = serde_json::to_vec(&response)?;
                ensure!(
                    response.len() <= MAX_MESSAGE as usize,
                    "native response exceeds workflow budget"
                );
                input.write_all(&response)?;
                input.write_all(b"\n")?;
                input.flush()?;
            }
        }
    }
}

#[cfg(test)]
mod source_root_tests {
    use super::*;

    #[test]
    fn operator_root_uses_installed_layout_not_the_callers_directory() -> Result<()> {
        let source = tempfile::tempdir()?;
        fs::create_dir_all(source.path().join("build/bazel"))?;
        fs::write(
            source.path().join("MODULE.bazel"),
            b"module(name = \"test\")",
        )?;
        fs::write(source.path().join("build/bazel/targets.json"), b"{}")?;
        for path in [
            "cli/day2-host",
            "build-out/bin/xtask",
            "build-out/tests/unit",
            "build-out/release/bin/day2-host",
        ] {
            assert_eq!(
                source_root_at(&source.path().join(path), None)?,
                source.path().canonicalize()?
            );
        }
        for path in ["target/debug/xtask", "bin/day2-host", "other/cli-copy/host"] {
            assert!(source_root_at(&source.path().join(path), None).is_err());
        }
        assert_eq!(
            source_root_at(Path::new("/unused/bazel-program"), Some(source.path()))?,
            source.path().canonicalize()?
        );
        fs::remove_file(source.path().join("MODULE.bazel"))?;
        assert!(source_root_at(&source.path().join("cli/day2-host"), None).is_err());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn source_distribution_refuses_an_aliased_build_descriptor() -> Result<()> {
        let source = tempfile::tempdir()?;
        fs::create_dir_all(source.path().join("build/bazel"))?;
        fs::write(source.path().join("MODULE.bazel"), b"approved")?;
        fs::write(source.path().join("build/bazel/actual.json"), b"{}")?;
        std::os::unix::fs::symlink(
            "actual.json",
            source.path().join("build/bazel/targets.json"),
        )?;
        assert!(source_root_at(&source.path().join("cli/day2-host"), None).is_err());
        Ok(())
    }
}

#[cfg(test)]
mod scheduled_stderr_tests {
    use super::*;

    const CANARY: &str = "--day2-private-stderr-canary";
    const MARKER: &str = "DAY2_WORKFLOW_CHILD_REFUSAL_OBSERVED";

    // A real Rust harness child intentionally refuses the controlled flag.
    // This exercises spawn/EOF/failure/reaping, not successful Roc execution.
    fn refused_child(scheduled: bool) -> Result<()> {
        let executable = std::env::current_exe()?;
        let no_effect =
            |_: Request| -> Result<Value> { anyhow::bail!("unexpected_fixture_effect") };
        let result = if scheduled {
            run_scheduled_backup(
                &executable,
                CANARY,
                "fixture-app",
                "fixture-output",
                false,
                no_effect,
            )
        } else {
            run(
                &executable,
                &[
                    "ordinary-workflow",
                    CANARY,
                    "fixture-app",
                    "fixture-output",
                    "local-only",
                ],
                no_effect,
            )
        };
        let error = result.expect_err("the real harness must reject the unknown option");
        ensure!(
            error.to_string() == "workflow closed or exceeded message budget",
            "changed_child_primary"
        );
        println!("{MARKER}");
        Ok(())
    }

    #[test]
    #[ignore = "exec'd by the mandatory outer stderr observer"]
    fn scheduled_refusal_child() -> Result<()> {
        refused_child(true)
    }

    #[test]
    #[ignore = "exec'd by the mandatory outer stderr observer"]
    fn ordinary_refusal_child() -> Result<()> {
        refused_child(false)
    }

    #[test]
    fn actual_scheduled_entry_discards_child_stderr_and_preserves_the_refusal() -> Result<()> {
        struct Outer(Option<Child>);
        impl Drop for Outer {
            fn drop(&mut self) {
                if let Some(child) = &mut self.0 {
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
        }
        for (case, inherited) in [
            (
                "automation::scheduled_stderr_tests::scheduled_refusal_child",
                false,
            ),
            (
                "automation::scheduled_stderr_tests::ordinary_refusal_child",
                true,
            ),
        ] {
            let mut child = Outer(Some(
                Command::new(std::env::current_exe()?)
                    .args(["--exact", case, "--ignored", "--nocapture"])
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()?,
            ));
            let deadline = Instant::now() + Duration::from_secs(15);
            loop {
                if child
                    .0
                    .as_mut()
                    .context("fixture_child_missing")?
                    .try_wait()?
                    .is_some()
                {
                    break;
                }
                ensure!(Instant::now() < deadline, "fixture_child_deadline");
                std::thread::yield_now();
            }
            let output = child
                .0
                .take()
                .context("fixture_child_missing")?
                .wait_with_output()?;
            ensure!(
                output.stdout.len() <= 4096 && output.stderr.len() <= 4096,
                "fixture_output_bound"
            );
            let stdout = std::str::from_utf8(&output.stdout)?;
            let stderr = std::str::from_utf8(&output.stderr)?;
            ensure!(
                output.status.success()
                    && stdout
                        .lines()
                        .filter(|line| *line == format!("test {case} ... ok"))
                        .count()
                        == 1
                    && stdout
                        .lines()
                        .filter(|line| line
                            .starts_with("test result: ok. 1 passed; 0 failed; 0 ignored;"))
                        .count()
                        == 1
                    && stdout.lines().filter(|line| *line == MARKER).count() == 1,
                "fixture_child_did_not_pass"
            );
            ensure!(
                !stdout.contains(CANARY.trim_start_matches('-')),
                "fixture_canary_on_stdout"
            );
            ensure!(
                stderr.contains(CANARY.trim_start_matches('-')) == inherited,
                "fixture_stderr_policy"
            );
        }
        Ok(())
    }

    fn wiring_is_closed(source: &str) -> bool {
        let source = source.split("#[cfg(test)]").next().unwrap();
        let compact = |value: &str| {
            value
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect::<String>()
                .replace(",)", ")")
                .replace(",]", "]")
        };
        let Some((_, scheduled)) = source.split_once("pub fn run_scheduled_backup(") else {
            return false;
        };
        let Some((scheduled, _)) = scheduled.split_once("/// Interactive operator") else {
            return false;
        };
        let scheduled = compact(scheduled);
        let Some((_, ordinary)) = source.split_once("pub fn run(") else {
            return false;
        };
        let Some((ordinary, _)) = ordinary.split_once("/// The sole scheduled-backup") else {
            return false;
        };
        let Some((_, interactive)) = source.split_once("pub fn run_interactive(") else {
            return false;
        };
        let Some((interactive, shared)) = interactive.split_once("fn supervise(") else {
            return false;
        };
        let shared = compact(shared);
        scheduled == compact("executable:&Path,instance:&str,app:&str,output:&str,upload:bool,muteffect:implFnMut(Request)->Result<Value>,)->Result<Value>{letmode=ifupload{\"with-upload\"}else{\"local-only\"};supervise(executable,&[\"scheduled-backup\",instance,app,output,mode],&muteffect,false,ChildDiagnostics::ScheduledBackup,)}")
            && compact(ordinary).ends_with("supervise(executable,arguments,&muteffect,false,ChildDiagnostics::Inherited)}")
            && compact(interactive).ends_with("supervise(executable,arguments,&muteffect,true,ChildDiagnostics::Inherited)}")
            && shared.contains("letstderr=matchdiagnostics{ChildDiagnostics::Inherited=>Stdio::inherit(),ChildDiagnostics::ScheduledBackup=>Stdio::null(),};")
            && shared.matches(".stderr(stderr)").count() == 1
            && shared.find(".stderr(stderr)") < shared.find("command.spawn()")
            && shared.matches("Supervised(command.spawn()").count() == 1
            && shared.contains("interactive||effects<MAX_EFFECTS")
            && shared.contains(".recv_timeout(Duration::from_secs(10))")
            && source.matches("fn supervise(").count() == 1
            && source.matches("supervise(").count() == 4
            && source.matches("pub fn run_scheduled_backup(").count() == 1
    }

    #[test]
    fn actual_fixed_entry_and_spawn_policy_refuse_wiring_mutations() {
        let source = include_str!("automation.rs");
        assert!(wiring_is_closed(source));
        let (production, tests) = source.split_once("#[cfg(test)]").unwrap();
        for (old, new) in [
            (
                "ChildDiagnostics::ScheduledBackup => Stdio::null()",
                "ChildDiagnostics::ScheduledBackup => Stdio::inherit()",
            ),
            (
                "&[\"scheduled-backup\", instance, app, output, mode]",
                "&[\"other\", instance, app, output, mode]",
            ),
            (
                "false,\n        ChildDiagnostics::ScheduledBackup",
                "true,\n        ChildDiagnostics::ScheduledBackup",
            ),
            (".stderr(stderr)", ".stderr(Stdio::inherit())"),
        ] {
            assert_eq!(production.matches(old).count(), 1);
            assert!(!wiring_is_closed(&format!(
                "{}#[cfg(test)]{tests}",
                production.replacen(old, new, 1)
            )));
        }
    }
}
