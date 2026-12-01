//! Native regression-check capabilities. Verify.roc selects fixtures, suites
//! and their order. Only passing native effects can enter a verification receipt.
use super::*;
use serde_json::json;
use std::{
    collections::BTreeSet,
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};

mod dst;
pub(super) mod linux;
mod shards;

const CACHE_FORMAT: u32 = 2;

#[derive(Clone, Copy)]
pub(super) enum LinuxContext {
    Standard,
    TestPreparation,
}

impl LinuxContext {
    pub(super) fn parse(value: &str) -> Result<Self> {
        match value {
            "standard" => Ok(Self::Standard),
            "test-preparation" => Ok(Self::TestPreparation),
            _ => bail!("CI context requires standard or test-preparation purpose"),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::TestPreparation => "test-preparation",
        }
    }

    fn memory_ceiling(self) -> u64 {
        let gib = match self {
            Self::Standard => 6,
            Self::TestPreparation => 10,
        };
        gib * 1024_u64 * 1024 * 1024
    }
}

/// Atomic setup for the hosted Linux compiler domain. The instance workflow
/// supplies the private cgroup; neither an app nor a cache may select quotas,
/// mount paths or a weaker compiler policy.
pub(super) fn linux_context(root: &Path, purpose: LinuxContext) -> Result<()> {
    ensure!(
        std::env::consts::OS == "linux" && std::env::consts::ARCH == "x86_64",
        "native Linux x86_64 CI context required"
    );
    ensure!(
        std::env::var("GITHUB_ACTIONS").as_deref() == Ok("true"),
        "hosted CI setup only"
    );
    let cgroup = fs::read_to_string("/proc/self/cgroup")?;
    let memory = fs::read_to_string("/sys/fs/cgroup/memory.max")?;
    let swap = fs::read_to_string("/sys/fs/cgroup/memory.swap.max")?;
    let job = std::env::var("GITHUB_JOB")?;
    validate_linux_context(purpose, &job, &cgroup, &memory, &swap)?;
    let root = root.canonicalize()?;
    // The generated output directory also contains this checked-in ABI seed.
    // Preserve its exact checkout bytes and permissions across the tmpfs mount;
    // fresh source checks and the reviewed generator still admit it normally.
    let abi = root.join("crates/worker/generated/roc_platform_abi.rs");
    let abi_metadata: fs::Metadata = fs::symlink_metadata(&abi)?;
    ensure!(
        abi_metadata.is_file() && abi_metadata.len() <= 1024 * 1024,
        "bounded regular checked-in worker ABI seed required"
    );
    let abi_seed = fs::read(&abi)?;
    for (relative, bytes) in [
        ("artifacts", 1024_u64 * 1024 * 1024),
        ("crates/worker/generated", 64_u64 * 1024 * 1024),
    ] {
        let path = root.join(relative);
        fs::create_dir_all(&path)?;
        ensure!(
            path.canonicalize()? == path && fs::symlink_metadata(&path)?.is_dir(),
            "CI compiler output must be a regular owned directory"
        );
        let mounts = fs::read_to_string("/proc/self/mountinfo")?;
        ensure!(
            !mounts
                .lines()
                .any(|line| line.split_whitespace().nth(4) == path.to_str()),
            "CI output mount already exists; setup must precede cache/transport restoration"
        );
        run_with_budget(
            &root,
            Command::new("/usr/bin/mount")
                .args(["-t", "tmpfs", "-o"])
                .arg(format!("rw,exec,nosuid,nodev,size={bytes}"))
                .arg("day2-ci-output")
                .arg(&path),
            Duration::from_secs(30),
        )?;
    }
    fs::write(&abi, &abi_seed)?;
    fs::set_permissions(&abi, abi_metadata.permissions())?;
    ensure!(
        fs::read(&abi)? == abi_seed,
        "worker ABI seed changed across bounded output setup"
    );
    let run = std::env::var("GITHUB_RUN_ID")?;
    let attempt = std::env::var("GITHUB_RUN_ATTEMPT")?;
    ensure!(
        run.parse::<u64>().is_ok_and(|value| value > 0)
            && attempt.parse::<u64>().is_ok_and(|value| value > 0),
        "actual hosted context identity required"
    );
    let evidence = json!({"run":run,"attempt":attempt,"host":"linux","architecture":"x86_64",
        "workspace":root,"cgroup":cgroup,"memory_max":memory.trim(),
        "purpose":purpose.name(),"job":job,"memory_ceiling_bytes":purpose.memory_ceiling(),
        "memory_swap_max":swap.trim(),
        "checkout_abi_seed":{"path":"crates/worker/generated/roc_platform_abi.rs",
            "digest":day2::digest(&abi_seed),"bytes":abi_seed.len()},
        "mountinfo":fs::read_to_string("/proc/self/mountinfo")?,
        "compiler_policy":"fixed workflow-purpose outer cgroup; unchanged mandatory worker and compiler confinement"});
    fs::write(
        "/tmp/day2-ci-linux-context.json",
        serde_json::to_vec_pretty(&evidence)?,
    )?;
    println!("Established private Linux compiler context; native confinement remains mandatory");
    Ok(())
}

fn validate_linux_context(
    purpose: LinuxContext,
    job: &str,
    cgroup: &str,
    memory: &str,
    swap: &str,
) -> Result<()> {
    let expected_job = match purpose {
        LinuxContext::Standard => matches!(
            job,
            "verify-prepare-parts" | "verify-prepare" | "verify-shards" | "verify"
        ),
        LinuxContext::TestPreparation => job == "verify-prepare-parts",
    };
    ensure!(
        expected_job,
        "CI compiler purpose does not match its workflow job"
    );
    ensure!(
        swap.trim() == "0",
        "Linux CI compiler swap must remain disabled: memory.swap.max={}; memory.max={}; purpose={}",
        linux_quota_diagnostic(swap),
        linux_quota_diagnostic(memory),
        purpose.name()
    );
    ensure!(
        cgroup.trim() == "0::/",
        "private cgroup v2 namespace required"
    );
    let memory: u64 = memory
        .trim()
        .parse()
        .context("finite Linux CI memory quota required")?;
    ensure!(
        (1..=purpose.memory_ceiling()).contains(&memory),
        "Linux compiler cgroup exceeds its fixed workflow-purpose allowance"
    );
    Ok(())
}

fn linux_quota_diagnostic(value: &str) -> &str {
    let value = value.trim();
    if value == "max"
        || (!value.is_empty()
            && value.len() <= 20
            && value.bytes().all(|byte| byte.is_ascii_digit()))
    {
        value
    } else {
        "<invalid>"
    }
}

#[derive(Clone, Copy)]
enum StoragePhase {
    Before,
    After,
}

#[cfg(any(test, target_os = "linux"))]
#[derive(Debug, serde::Serialize, PartialEq, Eq)]
struct StorageCapacity {
    total_bytes: u64,
    used_bytes: u64,
    free_bytes: u64,
    available_bytes: u64,
    total_inodes: u64,
    free_inodes: u64,
}

#[cfg(any(test, target_os = "linux"))]
impl StorageCapacity {
    fn from_blocks(
        size: u64,
        blocks: u64,
        free: u64,
        available: u64,
        inodes: u64,
        free_inodes: u64,
    ) -> Result<Self> {
        ensure!(
            size > 0 && free <= blocks && available <= free && free_inodes <= inodes,
            "invalid filesystem capacity counters"
        );
        Ok(Self {
            total_bytes: size
                .checked_mul(blocks)
                .context("filesystem capacity overflow")?,
            used_bytes: size
                .checked_mul(blocks - free)
                .context("filesystem usage overflow")?,
            free_bytes: size
                .checked_mul(free)
                .context("filesystem free space overflow")?,
            available_bytes: size
                .checked_mul(available)
                .context("filesystem availability overflow")?,
            total_inodes: inodes,
            free_inodes,
        })
    }
}

#[cfg(any(test, target_os = "linux"))]
#[derive(Debug, Default, serde::Serialize)]
struct RecorderStorage {
    scanned_entries: u64,
    capture_directories: u64,
    capture_files: u64,
    logical_bytes: u64,
    other_entries: u64,
    complete: bool,
}

/// Count only the two fixed recorder levels. Never open captures, follow links,
/// retain names, or recurse into an unexpected directory. A cap is explicit.
#[cfg(any(test, target_os = "linux"))]
fn recorder_storage(artifacts: &Path, limit: u64) -> Result<RecorderStorage> {
    let mut result = RecorderStorage {
        complete: true,
        ..Default::default()
    };
    let recorder = artifacts.join("control-slot-replays");
    match fs::symlink_metadata(&recorder) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(result),
        metadata => ensure!(metadata?.is_dir(), "regular recorder directory required"),
    }
    'scan: for directory in fs::read_dir(recorder)? {
        if result.scanned_entries == limit {
            result.complete = false;
            break;
        }
        result.scanned_entries += 1;
        let directory = directory?;
        if !directory.file_type()?.is_dir() {
            result.other_entries += 1;
            continue;
        }
        result.capture_directories += 1;
        for file in fs::read_dir(directory.path())? {
            if result.scanned_entries == limit {
                result.complete = false;
                break 'scan;
            }
            result.scanned_entries += 1;
            let file = file?;
            let metadata = fs::symlink_metadata(file.path())?;
            if file.file_name() == "replay.json.gz" && metadata.is_file() {
                result.capture_files += 1;
                result.logical_bytes = result
                    .logical_bytes
                    .checked_add(metadata.len())
                    .context("recorder byte count overflow")?;
            } else {
                result.other_entries += 1;
            }
        }
    }
    Ok(result)
}

#[cfg(target_os = "linux")]
fn artifact_storage(root: &Path) -> Result<serde_json::Value> {
    let artifacts = root.join("artifacts");
    ensure!(
        fs::symlink_metadata(&artifacts)?.is_dir() && artifacts.canonicalize()? == artifacts,
        "canonical owned artifacts directory required"
    );
    let directory = fs::File::open(&artifacts)?;
    let stats = rustix::fs::fstatfs(&directory)?;
    let capacity = StorageCapacity::from_blocks(
        u64::try_from(stats.f_bsize)?,
        stats.f_blocks,
        stats.f_bfree,
        stats.f_bavail,
        stats.f_files,
        stats.f_ffree,
    )?;
    Ok(
        json!({"capacity":capacity,"recorder":recorder_storage(&artifacts, 100_000)?,
        "cause_attribution":false,"peak_measurement":false}),
    )
}

/// This existing per-job context lives outside artifacts' bounded tmpfs, so an
/// ENOSPC test failure does not itself prevent retaining capacity observations.
fn shard_storage(root: &Path, shard: &str, phase: StoragePhase) -> Result<()> {
    #[cfg(target_os = "linux")]
    if std::env::var("GITHUB_ACTIONS").as_deref() == Ok("true") {
        use std::io::Read;
        let path = Path::new("/tmp/day2-ci-linux-context.json");
        let mut bytes = Vec::new();
        fs::File::open(path)?
            .take(64 * 1024 + 1)
            .read_to_end(&mut bytes)?;
        ensure!(bytes.len() <= 64 * 1024, "bounded hosted context required");
        let mut context: serde_json::Value = serde_json::from_slice(&bytes)?;
        ensure!(
            context["workspace"].as_str() == root.canonicalize()?.to_str()
                && context["run"].as_str() == Some(std::env::var("GITHUB_RUN_ID")?.as_str())
                && context["attempt"].as_str()
                    == Some(std::env::var("GITHUB_RUN_ATTEMPT")?.as_str()),
            "current hosted storage context required"
        );
        let field = match phase {
            StoragePhase::Before => {
                ensure!(
                    context.get("artifact_storage").is_none(),
                    "duplicate storage campaign"
                );
                context["artifact_storage"] = json!({"shard":shard,"before":null,"after":null});
                "before"
            }
            StoragePhase::After => {
                ensure!(
                    context["artifact_storage"]["shard"].as_str() == Some(shard)
                        && context["artifact_storage"]["before"].is_object()
                        && context["artifact_storage"]["after"].is_null(),
                    "storage before/after campaign mismatch"
                );
                "after"
            }
        };
        let sample = artifact_storage(root);
        context["artifact_storage"][field] = match &sample {
            Ok(value) => json!({"available":true,"observation":value}),
            Err(_) => json!({"available":false,"cause_attribution":false}),
        };
        let temporary = Path::new("/tmp/day2-ci-linux-context.json.pending");
        fs::write(temporary, serde_json::to_vec_pretty(&context)?)?;
        fs::rename(temporary, path)?;
        sample?;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (root, shard, phase);
    Ok(())
}

fn preserve_campaign_error<T>(campaign: Result<T>, diagnostics: Result<()>) -> Result<T> {
    match campaign {
        Err(error) => {
            if diagnostics.is_err() {
                eprintln!(
                    "Storage observations also failed; preserving the primary campaign failure"
                );
            }
            Err(error)
        }
        Ok(value) => {
            diagnostics?;
            Ok(value)
        }
    }
}

// Every full-gate campaign selects the same Bazel package/target graph. Only
// libtest filters change, so campaigns share compiled dependencies.
const WORKSPACE_TEST_PACKAGES: &[&str] = &[
    "day2",
    "xtask",
    "day2-ops",
    "day2-cli-checks",
    "day2-control",
    "day2-assets",
    "day2-completion-page",
    "day2-contracts",
    "day2-capabilities",
    "day2-kernel",
    "durable-temporal",
];

// These compiler probes own private staging directories and only read the
// admitted fixtures/toolchain. Add individual cases after checking their I/O;
// future tests in the same modules retain serial execution by default.
const PARALLEL_RUNTIME_TESTS: &[&str] = &[
    "app_inference::ordinary_reports_requires_its_complete_root_in_both_profiles",
    "app_inference::separate_internal_commands_infer_independent_nominal_types_and_require_complete_definitions",
    "app_inference::a_structural_request_alias_is_rejected_during_codec_binding",
    "app_inference::resource_handles_and_issuance_context_cannot_be_forged_or_broadened",
    "app_inference::omissions_stale_references_and_forged_factories_fail_compilation",
    "app_contract::native_error_cases_preserve_typed_command_query_inputs_and_singleton_authoring",
    "app_contract::native_workspace_directory_pages_decode_through_public_sdk",
    "app_contract::native_google_workspace_outcomes_decode_through_public_sdk",
    "app_contract::native_google_workspace_calendar_outcomes_decode_through_public_sdk",
    "app_contract::native_google_workspace_event_conferences_decode_through_public_sdk",
    "app_contract::native_google_workspace_share_decodes_through_public_sdk",
    "app_contract::native_required_all_rows_builders_preserve_typed_definitions",
    "guards::checked_compiler_rejects_wrong_models_forged_values_and_unavailable_io",
    "credential_metadata::native_compiler_preserves_family_types_and_seals_host_read_constructors",
    "connection_declarations::native_connection_declarations_require_nominal_access_and_account_policy",
    "connection_use::native_connection_use_is_nominal_and_private_in_both_profiles",
    "connection_use::native_reflected_use_cannot_enter_nested_public_codecs",
    "connection_use::native_calendar_preparation_frames_bound_escaped_and_accumulated_results",
    "numeric::native_generated_numeric_codecs_roundtrip_boundaries_and_reject_negative_values",
    "schema::native_structured_inputs_reflect_and_roundtrip_without_flattening_records",
];

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct VerificationCache {
    format: u32,
    scope: String,
    snapshot: String,
    compiler: Option<shards::BuildIdentity>,
    fixtures: BTreeMap<String, FixtureCacheEntry>,
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct FixtureCacheEntry {
    artifact: String,
    snapshot: String,
}

impl VerificationCache {
    fn empty(scope: &str, snapshot: &str, compiler: Option<shards::BuildIdentity>) -> Self {
        Self {
            format: CACHE_FORMAT,
            scope: scope.into(),
            snapshot: snapshot.into(),
            compiler,
            fixtures: BTreeMap::new(),
        }
    }
}

struct Timings {
    started: Instant,
    steps_ms: BTreeMap<String, u64>,
}

impl Timings {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            steps_ms: BTreeMap::new(),
        }
    }

    fn complete(&mut self, step: impl Into<String>, started: Instant) -> Result<()> {
        let step = step.into();
        let elapsed = milliseconds(started.elapsed());
        ensure!(
            self.steps_ms.insert(step.clone(), elapsed).is_none(),
            "duplicate verification timing: {step}"
        );
        println!("Verification step {step}: {:.3}s", elapsed as f64 / 1_000.0);
        Ok(())
    }
}

fn milliseconds(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TestCampaign {
    suite: String,
    #[serde(default = "default_test_budget_seconds")]
    budget_seconds: u64,
}

fn default_test_budget_seconds() -> u64 {
    DEFAULT_CAMPAIGN_BUDGET_SECONDS
}

pub fn queue_receipt(root: &Path, recipe: &str) -> Result<()> {
    let snapshot = verification_snapshot(root, "verify")?;
    let runner = workflows::build(root)?;
    day2::automation::run(&runner, &[recipe], |request| {
        let parameters: BTreeMap<String, String> = request.decode()?;
        ensure!(
            parameters.is_empty() && request.action == recipe,
            "closed queue admission capability required"
        );
        match request.action.as_str() {
            "verify-queue-find" => shards::reuse::find(root, &snapshot),
            "verify-queue-admit" => shards::reuse::admit(root, &snapshot),
            _ => bail!("unknown queue receipt capability"),
        }
    })?;
    ensure_stable(root, "verify", &snapshot)
}

impl TestCampaign {
    fn budget(&self) -> Result<std::time::Duration> {
        let maximum = match self.suite.as_str() {
            "fast-libraries" => 900,
            "all-runtime" => 9000,
            "workspace-runtime"
            | "workspace-day2"
            | "workspace-day2-runtime"
            | "workspace-control"
            | "workspace-other" => 12600,
            "control" => 3600,
            "isolated-build" | "installation-build" | "isolated-build-probe" => 1800,
            _ => DEFAULT_CAMPAIGN_BUDGET_SECONDS,
        };
        ensure!(
            (1..=maximum).contains(&self.budget_seconds),
            "test campaign budget must be between 1 and {maximum} seconds"
        );
        Ok(std::time::Duration::from_secs(self.budget_seconds))
    }
}

pub fn execute(root: &Path, recipe: &str) -> Result<()> {
    let scope = recipe_scope(recipe)?;
    architecture::check(root)?;
    architecture_dependencies::check(root)?;
    architecture_proofs::check(root)?;
    let snapshot = verification_snapshot(
        root,
        if ["all", "linux"].contains(&scope) {
            "verify"
        } else {
            recipe
        },
    )?;
    let runner = workflows::build(root)?;
    let mut fixtures: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut passed = BTreeSet::new();
    let mut executed_binaries = BTreeSet::new();
    let mut day2_evidence = None;
    let mut mac_campaigns = BTreeMap::new();
    let mut simulation = None;
    let mut simulation_started = None;
    let mut timings = Timings::new();
    let mut cache = campaign_fixture_cache(recipe, scope, &snapshot, || {
        load_cache(root, scope, &snapshot)
    })?;
    let mut fixture_ui = if recipe == "verify-prepare-part-fixtures" {
        Some(crate::ui_dependency::Session::new(root)?)
    } else {
        None
    };
    let mut fixture_ui_ready = false;
    let mut fixture_tools_ready = false;
    let mut prepared = if recipe.starts_with("verify-shard-") || recipe == "verify-compose" {
        // A runtime shard admits exactly the programs it will execute. The
        // producer and final join still independently admit every output.
        let prepared = shards::load(root, &snapshot, recipe.strip_prefix("verify-shard-"))?;
        fixtures = shards::fixtures(root, &prepared)?;
        Some(prepared)
    } else {
        None
    };
    let arguments = if let Some(part) = recipe.strip_prefix("verify-prepare-part-") {
        vec!["verify-prepare-part", part]
    } else {
        recipe
            .strip_prefix("verify-shard-")
            .map_or_else(|| vec![recipe], |shard| vec!["verify-shard", shard])
    };
    day2::automation::run(&runner, &arguments, |request| {
        if request.action.starts_with("ui-dependency-") {
            let receipt = request.action == "ui-dependency-receipt";
            let result = fixture_ui
                .as_mut()
                .context("UI installation is only available to the fixture part")?
                .effect(request)?;
            fixture_ui_ready |= receipt;
            return Ok(result);
        }
        if request.action.starts_with("simulation-") {
            if simulation.is_none() {
                ensure!(
                    request.action == "simulation-open",
                    "open simulation before requesting effects"
                );
                simulation_started = Some(Instant::now());
                simulation = Some(control_simulation::session(
                    root,
                    day2_control::simulation_campaign::DEFAULT_SEED,
                    day2_control::simulation_campaign::VERIFY_CASES,
                )?);
            }
            let session = simulation.as_mut().context("simulation session")?;
            let result = session.effect(request)?;
            if session.is_complete() {
                day2_control::simulation_campaign::publish_coverage(
                    session.directory(),
                    &session.receipt_digest()?,
                    day2_control::simulation_campaign::DEFAULT_SEED,
                    day2_control::simulation_campaign::VERIFY_CASES,
                )?;
                ensure!(
                    passed.insert("control-simulation".into()),
                    "duplicate simulation campaign"
                );
                println!(
                    "Control simulation evidence: {}",
                    session.directory().display()
                );
                ensure_stable(root, recipe, &snapshot)?;
                timings.complete(
                    "control-simulation",
                    simulation_started.take().context("simulation start time")?,
                )?;
            }
            return Ok(result);
        }
        if ["verify-tests", "verify-prebuilt-tests"].contains(&request.action.as_str()) {
            let campaign: TestCampaign = request.decode()?;
            let budget = campaign.budget()?;
            let started = Instant::now();
            if request.action == "verify-prebuilt-tests" {
                shard_storage(root, &campaign.suite, StoragePhase::Before)?;
                let tests = (|| {
                    shards::tests(
                        root,
                        prepared
                            .as_ref()
                            .context("prepared test binaries required")?,
                        &campaign.suite,
                        &fixtures,
                        budget,
                    )
                })();
                let observations = shard_storage(root, &campaign.suite, StoragePhase::After);
                let execution = preserve_campaign_error(tests, observations)?;
                executed_binaries = execution.binaries;
                day2_evidence = execution.day2;
            } else {
                tests(root, &campaign.suite, &fixtures, budget)?;
            }
            if recipe == "verify-mac" {
                mac_campaigns.insert(campaign.suite.clone(), executed_binaries.clone());
            }
            ensure_stable(root, recipe, &snapshot)?;
            let step = format!("test-{}", campaign.suite);
            ensure!(passed.insert(step.clone()), "duplicate verification effect");
            timings.complete(step, started)?;
            return Ok(json!({}));
        }
        let parameters: BTreeMap<String, String> = request.decode()?;
        let value = |key: &str| -> Result<&str> {
            ensure!(parameters.len() == 1, "one capability parameter required");
            parameters
                .get(key)
                .map(String::as_str)
                .context("missing capability parameter")
        };
        let started = Instant::now();
        let key = match request.action.as_str() {
            "verify-fixture-tools" => {
                ensure!(
                    recipe == "verify-prepare-part-fixtures"
                        && parameters.is_empty()
                        && fixture_ui_ready
                        && !fixture_tools_ready,
                    "fixture launchers require the selected recipe and admitted UI dependency"
                );
                crate::bazel::programs(root, &["day2-sandbox"])?;
                fixture_tools_ready = true;
                return Ok(json!({}));
            }
            "verify-bazel-controls" => {
                ensure!(
                    parameters.is_empty(),
                    "compiler controls accept no overrides"
                );
                crate::bazel::wrapper_controls(root)?;
                "bazel-controls".into()
            }
            "verify-browser" => {
                ensure!(parameters.is_empty(), "browser checks accept no overrides");
                run_with_budget(
                    root,
                    Command::new("node").arg("--version"),
                    Duration::from_secs(10),
                )?;
                run_with_budget(
                    root,
                    Command::new("node").args([
                        "--test",
                        "crates/day2/tests/chart_live_navigation.test.mjs",
                        "crates/day2/tests/reactive_queries.test.mjs",
                        "crates/day2/tests/reactive_query_forms.test.mjs",
                        "crates/day2/tests/restore_passkey_export.test.mjs",
                        "crates/day2/tests/protected_restore_browser.test.mjs",
                        "crates/day2/tests/startup_shell.test.mjs",
                    ]),
                    Duration::from_secs(60),
                )?;
                "browser-navigation".into()
            }
            "verify-test-build" => {
                ensure!(parameters.is_empty(), "test build accepts no overrides");
                shards::build(root, &snapshot)?;
                "test-binaries".into()
            }
            "verify-mac-prepared" => {
                ensure!(
                    recipe == "verify-mac" && parameters.is_empty(),
                    "closed native Mac preparation required"
                );
                prepared = Some(shards::mac::prepare(
                    root,
                    &snapshot,
                    &fixtures,
                    &passed,
                    &timings.steps_ms,
                )?);
                return Ok(json!({}));
            }
            "verify-mac-native" => {
                ensure!(
                    recipe == "verify-mac" && parameters.is_empty(),
                    "closed native Mac cases required"
                );
                shards::mac::focused(
                    root,
                    prepared.as_ref().context("Mac preparation required")?,
                    &fixtures,
                )?;
                "test-mac-native".into()
            }
            "verify-mac-receipt" => {
                ensure!(
                    recipe == "verify-mac" && parameters.is_empty(),
                    "closed native Mac receipt required"
                );
                ensure_stable(root, recipe, &snapshot)?;
                shards::mac::finish(
                    root,
                    prepared.take().context("Mac preparation required")?,
                    &passed,
                    &timings.steps_ms,
                    &mac_campaigns,
                )?;
                return Ok(json!({}));
            }
            "verify-test-docs" => {
                ensure!(parameters.is_empty(), "doc tests accept no overrides");
                crate::bazel::docs(root)?;
                "test-docs".into()
            }
            "verify-prepared" => {
                ensure!(parameters.is_empty(), "preparation accepts no overrides");
                ensure_stable(root, recipe, &snapshot)?;
                shards::save(
                    root,
                    &snapshot,
                    &fixtures,
                    &passed,
                    &timings.steps_ms,
                    "all",
                )?;
                return Ok(json!({}));
            }
            "verify-prepared-part" => {
                let part = value("part")?;
                ensure!(
                    recipe == format!("verify-prepare-part-{part}"),
                    "preparation receipt must match the selected part"
                );
                ensure!(
                    part != "fixtures" || (fixture_ui_ready && fixture_tools_ready),
                    "fixture UI and launcher preparation required"
                );
                ensure_stable(root, recipe, &snapshot)?;
                shards::save(root, &snapshot, &fixtures, &passed, &timings.steps_ms, part)?;
                return Ok(json!({}));
            }
            "verify-preparation-join" => {
                ensure!(
                    parameters.is_empty(),
                    "preparation join accepts no overrides"
                );
                ensure_stable(root, recipe, &snapshot)?;
                shards::combine(root, &snapshot)?;
                return Ok(json!({}));
            }
            "verify-shard-receipt" => {
                let shard = value("shard")?;
                ensure_stable(root, recipe, &snapshot)?;
                shards::receipt(
                    root,
                    prepared.as_ref().context("prepared tests required")?,
                    shard,
                    &passed,
                    &timings.steps_ms,
                    &executed_binaries,
                    day2_evidence.take(),
                )?;
                return Ok(json!({}));
            }
            "verify-join" => {
                ensure!(parameters.is_empty(), "join accepts no overrides");
                (passed, timings.steps_ms) =
                    shards::join(root, prepared.as_ref().context("prepared tests required")?)?;
                return Ok(json!({}));
            }
            "verify-format" => {
                let scope = value("scope")?;
                if scope == "all" {
                    format_sources(root, true)?;
                } else {
                    ensure!(scope == "reports", "unknown formatter scope");
                    crate::bazel::format(root, true)?;
                    formatting::reports(root, formatting::Mode::Check)?;
                }
                format!("format-{scope}")
            }
            "verify-lint" => {
                ensure!(parameters.is_empty(), "lint accepts no overrides");
                architecture::check(root)?;
                architecture_dependencies::check(root)?;
                architecture_proofs::check(root)?;
                crate::bazel::lint(root)?;
                "lint".into()
            }
            "verify-cli" => {
                ensure!(parameters.is_empty(), "CLI build accepts no overrides");
                build_cli(root)?;
                "cli".into()
            }
            "verify-build" => {
                ensure!(
                    recipe != "verify-prepare-part-fixtures"
                        || (fixture_ui_ready && fixture_tools_ready),
                    "fixture UI and launcher preparation required"
                );
                let fixture = value("fixture")?;
                ensure!(!fixtures.contains_key(fixture), "duplicate fixture");
                let build = fixture_build(root, fixture, &fixtures)?;
                let cached: Result<Option<PathBuf>> = cache
                    .fixtures
                    .get(fixture)
                    .filter(|entry| {
                        cache.compiler.is_some()
                            && reusable_fixture_snapshot(
                                build.imports.is_some(),
                                &entry.snapshot,
                                &snapshot,
                            )
                    })
                    .map_or(Ok(None), |entry| {
                        let artifact = cached_fixture(root, &entry.artifact)?;
                        if let Some(artifact) = &artifact {
                            build_native::admit_cached_fixture(
                                root,
                                &build.app,
                                build.overrides.as_deref(),
                                build.imports.as_ref(),
                                artifact,
                            )?;
                        }
                        Ok(artifact)
                    });
                let artifact = match cached {
                    Ok(Some(artifact)) => {
                        println!("Reusing verified {fixture} fixture: {}", artifact.display());
                        artifact
                    }
                    Ok(None) => build.build(root)?,
                    Err(error) => {
                        eprintln!("Ignoring invalid cached {fixture} fixture: {error:#}");
                        build.build(root)?
                    }
                };
                let loaded = day2::artifact::LoadedArtifact::load(&artifact)
                    .context("verification fixture artifact admission")?;
                cache.fixtures.insert(
                    fixture.into(),
                    FixtureCacheEntry {
                        artifact: loaded.id().to_owned(),
                        snapshot: snapshot.clone(),
                    },
                );
                save_cache(root, &cache)?;
                fixtures.insert(fixture.into(), artifact);
                format!("build-{fixture}")
            }
            "verify-receipt" => {
                let scope = value("scope")?;
                ensure_stable(root, recipe, &snapshot)?;
                receipt(
                    root,
                    scope,
                    &fixtures,
                    &passed,
                    &snapshot,
                    &timings.steps_ms,
                    milliseconds(timings.started.elapsed()),
                )?;
                return Ok(
                    json!({"status":"passed","scope":scope,"workflow":day2::automation::source_digest()}),
                );
            }
            _ => bail!("unknown verification capability: {}", request.action),
        };
        ensure_stable(root, recipe, &snapshot)?;
        ensure!(passed.insert(key.clone()), "duplicate verification effect");
        timings.complete(key, started)?;
        Ok(json!({}))
    })?;
    Ok(())
}

struct FixtureBuild {
    app: PathBuf,
    overrides: Option<PathBuf>,
    imports: Option<BuildImportContext>,
    _inputs: Option<tempfile::TempDir>,
    /// Build with the tested recipe, which runs the top-level expects of every
    /// captured module in the compiler sandbox, as `day2 ci check` does.
    tests: bool,
    /// A source overlay with a failing expect: after the positive build, its
    /// tested build must fail at the test step, before linking or publishing.
    refused: Option<PathBuf>,
}

impl FixtureBuild {
    fn plain(root: &Path, app: &str) -> Result<Self> {
        Ok(Self {
            app: root.join(app),
            overrides: None,
            imports: None,
            _inputs: None,
            tests: false,
            refused: None,
        })
    }

    /// The same build through the tested recipe.
    fn tested(self) -> Self {
        Self {
            tests: true,
            ..self
        }
    }

    /// The tested build, whose failing-expect overlay must be refused.
    fn refusing(self, root: &Path, overlay: &str) -> Self {
        Self {
            refused: Some(root.join(overlay)),
            ..self.tested()
        }
    }

    fn overlay(root: &Path, app: &str, overrides: &str) -> Result<Self> {
        Ok(Self {
            overrides: Some(root.join(overrides)),
            ..Self::plain(root, app)?
        })
    }

    fn build(&self, root: &Path) -> Result<PathBuf> {
        let profile = if self.tests {
            build_native::VerificationProfile::default().tested()
        } else {
            build_native::VerificationProfile::default()
        };
        let artifact = build_recipe(
            root,
            &self.app,
            self.overrides.as_deref(),
            None,
            self.imports.as_ref(),
            profile,
            None,
        )?
        .artifact;
        if let Some(overlay) = &self.refused {
            // A failing expect must fail the tested build at its test step.
            let refused = build_recipe(
                root,
                &self.app,
                Some(overlay),
                None,
                self.imports.as_ref(),
                profile,
                None,
            );
            let error = match refused {
                Ok(built) => bail!(
                    "a failing expect did not fail the tested build: {}",
                    built.artifact.display()
                ),
                Err(error) => format!("{error:#}"),
            };
            ensure!(
                error.contains(build_native::TEST_ENTRY),
                "the failing-expect build failed before its test step: {error}"
            );
        }
        Ok(artifact)
    }
}

fn build_fixture(
    root: &Path,
    fixture: &str,
    fixtures: &BTreeMap<String, PathBuf>,
) -> Result<PathBuf> {
    fixture_build(root, fixture, fixtures)?.build(root)
}

pub(crate) fn build_credential_selectable(root: &Path) -> Result<PathBuf> {
    build_fixture(root, "credential-selectable", &BTreeMap::new())
}

pub(crate) fn build_restore_native(root: &Path) -> Result<PathBuf> {
    build_fixture(root, "restore-native", &BTreeMap::new())
}

fn fixture_build(
    root: &Path,
    fixture: &str,
    fixtures: &BTreeMap<String, PathBuf>,
) -> Result<FixtureBuild> {
    match fixture {
        "app-ownership" => FixtureBuild::plain(root, "examples/app-ownership"),
        "chart-live" => FixtureBuild::plain(root, "examples/chart-live"),
        "slack-dashboard" => FixtureBuild::plain(root, "examples/slack-dashboard"),
        "vendor-intake" => FixtureBuild::plain(root, "examples/vendor-intake"),
        "notifications" => {
            let peer = fixtures
                .get("app-ownership")
                .context("build ownership before notifications")?;
            let inputs = tempfile::tempdir()?;
            let instance = inputs.path().join("instance.json");
            let lock = inputs.path().join("imports.json");
            fs::write(
                &instance,
                serde_json::to_vec(
                    &json!({"installation":"notifications_fixture","environment":"test","apps":{"app_ownership":{"artifact":peer,"readers":["alice"],"writers":["operator"]}}}),
                )?,
            )?;
            let catalog = day2::instance_catalog::CandidateCatalog::from_instance_file(&instance)?;
            fs::write(
                &lock,
                serde_json::to_vec(&catalog.pin(&["app_ownership.check".into()])?)?,
            )?;
            Ok(FixtureBuild {
                app: root.join("examples/notifications"),
                overrides: None,
                imports: Some(BuildImportContext { instance, lock }),
                _inputs: Some(inputs),
                tests: false,
                refused: None,
            })
        }
        "stock-ledger" => FixtureBuild::plain(root, "fixtures/stock-ledger"),
        "request-desk" => {
            let peer = fixtures
                .get("stock-ledger")
                .context("build stock ledger before request desk")?;
            let inputs = tempfile::tempdir()?;
            let instance = inputs.path().join("instance.json");
            let lock = inputs.path().join("imports.json");
            fs::write(
                &instance,
                serde_json::to_vec(
                    &json!({"installation":"delegation_fixture","environment":"test","apps":{"stock_ledger":{"artifact":peer,"readers":["alice"],"writers":["alice"]}}}),
                )?,
            )?;
            let catalog = day2::instance_catalog::CandidateCatalog::from_instance_file(&instance)?;
            fs::write(
                &lock,
                serde_json::to_vec(&catalog.pin(&[
                    "stock_ledger.available".into(),
                    "stock_ledger.reserve".into(),
                ])?)?,
            )?;
            Ok(FixtureBuild {
                app: root.join("fixtures/request-desk"),
                overrides: None,
                imports: Some(BuildImportContext { instance, lock }),
                _inputs: Some(inputs),
                tests: false,
                refused: None,
            })
        }
        "reports" => FixtureBuild::plain(root, "examples/reports"),
        "reports-probe" => FixtureBuild::overlay(
            root,
            "examples/reports",
            "fixtures/command-target-adversaries",
        ),
        "reports-search" => {
            FixtureBuild::overlay(root, "examples/reports", "fixtures/reactive-query-search")
        }
        "audiences" => FixtureBuild::overlay(
            root,
            "fixtures/row-authority-web-conformance",
            "fixtures/audience-conformance",
        ),
        "http" => FixtureBuild::overlay(
            root,
            "fixtures/row-authority-web-conformance",
            "fixtures/http-conformance",
        ),
        "relational" => FixtureBuild::plain(root, "fixtures/relational-conformance"),
        "lifecycle" => FixtureBuild::plain(root, "fixtures/lifecycle-conformance"),
        "collection" => FixtureBuild::plain(root, "fixtures/collection-conformance"),
        "credential-metadata" => {
            FixtureBuild::plain(root, "fixtures/credential-metadata-conformance")
        }
        "credential-selectable" => FixtureBuild::overlay(
            root,
            "fixtures/credential-metadata-conformance",
            "fixtures/credential-selectable-conformance",
        ),
        "restore-native" => FixtureBuild::overlay(
            root,
            "fixtures/credential-metadata-conformance",
            "fixtures/restore-native-conformance",
        ),
        "connection-declaration" => {
            FixtureBuild::plain(root, "fixtures/connection-declaration-conformance")
        }
        "oauth-calendar" => FixtureBuild::plain(root, "fixtures/oauth-calendar-canary"),
        "oauth-gitlab" => FixtureBuild::plain(root, "fixtures/oauth-gitlab-canary"),
        "delegation-peer" => FixtureBuild::overlay(
            root,
            "fixtures/delegation-conformance",
            "fixtures/delegation-peer",
        ),
        "delegation" => {
            let peer = fixtures
                .get("delegation-peer")
                .context("build delegation peer before caller")?;
            let inputs = tempfile::tempdir()?;
            let instance = inputs.path().join("instance.json");
            let lock = inputs.path().join("imports.json");
            fs::write(
                &instance,
                serde_json::to_vec(&json!({
                    "installation":"delegation_fixture","environment":"test",
                    "apps":{"peer_identity":{"artifact":peer,"readers":["alice"],"writers":["alice"]}}
                }))?,
            )?;
            let catalog = day2::instance_catalog::CandidateCatalog::from_instance_file(&instance)?;
            fs::write(
                &lock,
                serde_json::to_vec(
                    &catalog.pin(&["peer_identity.who".into(), "peer_identity.record".into()])?,
                )?,
            )?;
            Ok(FixtureBuild {
                app: root.join("fixtures/delegation-conformance"),
                overrides: None,
                imports: Some(BuildImportContext { instance, lock }),
                _inputs: Some(inputs),
                tests: false,
                refused: None,
            })
        }
        // Its LinkNames expects run inside the native compiler sandbox, on every
        // verified host.
        "redirect" => Ok(FixtureBuild::plain(root, "fixtures/redirect-conformance")?
            .refusing(root, "fixtures/redirect-failing-expect")),
        "relational-next" => FixtureBuild::overlay(
            root,
            "fixtures/relational-conformance",
            "fixtures/migration-add-optional-text",
        ),
        "owned" => FixtureBuild::plain(root, "fixtures/row-authority-web-conformance"),
        "repeated-field" => FixtureBuild::plain(root, "fixtures/repeated-field-conformance"),
        "verification-actors" => {
            FixtureBuild::plain(root, "fixtures/verification-actor-conformance")
        }
        "verification-setup" => {
            FixtureBuild::plain(root, "fixtures/verification-setup-conformance")
        }
        "owned-probe" => FixtureBuild::overlay(
            root,
            "fixtures/row-authority-web-conformance",
            "fixtures/row-authority-adversaries",
        ),
        _ => bail!("unknown fixture"),
    }
}

pub fn build_delegation(root: &Path) -> Result<()> {
    build_delegation_recipe(root, "build-delegation", "delegation-fixtures.json")
}

pub fn build_delegation_business(root: &Path) -> Result<()> {
    build_delegation_recipe(
        root,
        "build-delegation-business",
        "delegation-business-fixtures.json",
    )
}

fn build_delegation_recipe(root: &Path, recipe: &str, output: &str) -> Result<()> {
    let runner = workflows::build(root)?;
    let mut fixtures = BTreeMap::new();
    day2::automation::run(&runner, &[recipe], |request| {
        ensure!(
            request.action == "verify-build",
            "unexpected delegation build action"
        );
        let parameters: BTreeMap<String, String> = request.decode()?;
        ensure!(parameters.len() == 1, "invalid delegation build parameter");
        let fixture = parameters.get("fixture").context("missing fixture")?;
        let artifact = build_fixture(root, fixture, &fixtures)?;
        println!("{fixture} artifact: {}", artifact.display());
        fixtures.insert(fixture.clone(), artifact.clone());
        Ok(json!({"artifact":artifact}))
    })?;
    fs::write(
        root.join("artifacts").join(output),
        serde_json::to_vec_pretty(&fixtures)?,
    )?;
    Ok(())
}

fn recipe_scope(recipe: &str) -> Result<&'static str> {
    match recipe {
        "verify-fast" => Ok("fast"),
        "verify-reports" => Ok("reports"),
        "verify"
        | "verify-prepare"
        | "verify-prepare-join"
        | "verify-mac"
        | "verify-private-build-probe"
        | "verify-prepare-part-inputs"
        | "verify-prepare-part-fixtures"
        | "verify-prepare-part-tests" => Ok("all"),
        shard
            if shard
                .strip_prefix("verify-shard-")
                .is_some_and(shards::valid) =>
        {
            Ok("all")
        }
        "verify-compose" => Ok("linux"),
        "control-verify" => Ok("control"),
        _ => bail!("unknown verification recipe: {recipe}"),
    }
}

fn verification_snapshot(root: &Path, recipe: &str) -> Result<String> {
    verification_snapshot_for(root, recipe, std::env::consts::OS, std::env::consts::ARCH)
}

fn verification_source_identity(root: &Path, recipe: &str) -> Result<String> {
    Ok(digest(&serde_json::to_vec(&verification_sources(
        root, recipe,
    )?)?))
}

fn verification_snapshot_for(
    root: &Path,
    recipe: &str,
    host: &str,
    architecture: &str,
) -> Result<String> {
    Ok(digest(&serde_json::to_vec(&json!({
        "recipe":recipe,
        "host":host,
        "architecture":architecture,
        "sources":verification_sources(root, recipe)?,
    }))?))
}

fn verification_sources(root: &Path, recipe: &str) -> Result<BTreeMap<String, String>> {
    let mut hashes = build_native::platform_sources(root)?;
    for pin in [
        ".github/workflows/ci.yml",
        ".github/workflows/mac-compatibility.yml",
        ".github/workflows/native-images.yml",
        ".github/actions/pinned-release/action.yml",
        ".github/temporal.sha256",
        ".github/temporal-linux.sha256",
    ] {
        hashes.insert(
            pin.into(),
            digest(
                &fs::read(root.join(pin))
                    .with_context(|| format!("read verification source pin: {pin}"))?,
            ),
        );
    }
    let mut sources = vec![
        ("sdk", root.join("sdk")),
        ("cli", root.join("cli")),
        ("fixtures", root.join("fixtures")),
        ("infra-config", root.join("infra")),
        ("apps/app-ownership", root.join("examples/app-ownership")),
        ("apps/notifications", root.join("examples/notifications")),
        ("apps/chart-live", root.join("examples/chart-live")),
        (
            "apps/slack-dashboard",
            root.join("examples/slack-dashboard"),
        ),
        ("apps/vendor-intake", root.join("examples/vendor-intake")),
    ];
    if ["verify-fast", "verify-reports", "verify"].contains(&recipe) {
        sources.push(("apps/reports", root.join("examples/reports")));
    }
    for (label, directory) in sources {
        hash_verification_tree(&directory, &directory, label, &mut hashes)?;
    }
    Ok(hashes)
}

fn hash_verification_tree(
    base: &Path,
    directory: &Path,
    label: &str,
    hashes: &mut BTreeMap<String, String>,
) -> Result<()> {
    let mut entries = fs::read_dir(directory)?.collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let file_type = entry.file_type()?;
        ensure!(!file_type.is_symlink(), "verification source symlink");
        let path = entry.path();
        let relative = path.strip_prefix(base)?;
        if file_type.is_dir() {
            if [".git", ".cache", "target"].contains(
                &entry
                    .file_name()
                    .to_str()
                    .context("verification source filename")?,
            ) {
                continue;
            }
            hash_verification_tree(base, &path, label, hashes)?;
            continue;
        }
        ensure!(file_type.is_file(), "verification source special file");
        if !verification_source_file(label, relative) {
            continue;
        }
        hashes.insert(
            format!("{label}/{}", relative.to_string_lossy()),
            digest(&fs::read(path)?),
        );
    }
    Ok(())
}

fn verification_source_file(label: &str, relative: &Path) -> bool {
    let extension = relative.extension().and_then(|value| value.to_str());
    if label == "cli" {
        return ["roc", "rs", "toml"].contains(&extension.unwrap_or(""))
            || relative.file_name().and_then(|name| name.to_str()) == Some("help.txt")
            || relative.starts_with("checks/compile-fail") && extension == Some("txt")
            || relative.starts_with("fixtures") && extension == Some("json");
    }
    let resource = relative
        .components()
        .any(|part| ["assets", "ui"].contains(&part.as_os_str().to_str().unwrap_or("")));
    resource
        || (extension != Some("md")
            && relative.file_name().and_then(|name| name.to_str()) != Some(".DS_Store"))
}

fn ensure_stable(root: &Path, recipe: &str, expected: &str) -> Result<()> {
    let recipe = if ["all", "linux"].contains(&recipe_scope(recipe)?) {
        "verify"
    } else {
        recipe
    };
    ensure!(
        verification_snapshot(root, recipe)? == expected,
        "verification inputs changed; rerun from one stable snapshot"
    );
    Ok(())
}

fn cache_path(root: &Path, scope: &str) -> PathBuf {
    root.join(format!("artifacts/{scope}-verification-cache.json"))
}

fn reusable_fixture_snapshot(imports: bool, retained: &str, current: &str) -> bool {
    // Imported fixtures carry a selected peer's disposable verification oracle.
    // Keep their original whole-snapshot requirement; unrelated standalone
    // outputs are admitted independently through the ordinary source capture.
    !imports || retained == current
}

fn fixture_compiler_sources(root: &Path) -> Result<BTreeMap<String, String>> {
    let root = root.canonicalize()?;
    let mut sources = build_native::platform_sources(&root)?;
    for directory in ["fixtures", "cli/checks"] {
        hash_verification_tree(
            &root.join(directory),
            &root.join(directory),
            directory,
            &mut sources,
        )?;
    }
    sources.extend(crate::bazel::configuration(&root)?);
    let executable = std::env::current_exe()?.canonicalize()?;
    // Compare the actual configured producer without installing over the
    // running inode. A mismatch refuses cache reuse and preserves the verifier
    // needed for fresh native artifact admission.
    let executing = digest(&fs::read(&executable)?);
    let compiled = crate::bazel::configured_output(&root, "//crates/xtask:xtask")?;
    ensure!(
        executing == digest(&fs::read(&compiled)?),
        "current configured Bazel xtask compiler adapter required"
    );
    sources.insert("compiler/xtask".into(), executing);
    Ok(sources)
}

fn fixture_compiler_identity(root: &Path) -> Result<shards::BuildIdentity> {
    let sources = fixture_compiler_sources(root)?;
    let compiler = shards::build_identity(root, &digest(&serde_json::to_vec(&sources)?))?;
    fs::write(
        root.join("artifacts/bazel-compiler-inputs.json"),
        serde_json::to_vec_pretty(
            &json!({"format":1,"backend":"Bazel","source_hashes":sources,"compiler":compiler}),
        )?,
    )?;
    Ok(compiler)
}

fn campaign_fixture_cache(
    recipe: &str,
    scope: &str,
    snapshot: &str,
    load: impl FnOnce() -> Result<VerificationCache>,
) -> Result<VerificationCache> {
    if matches!(
        recipe,
        "verify-fast" | "verify-prepare-join" | "verify-compose"
    ) {
        // FAST has no fixture builds; the other two recipes only join evidence.
        // Optional fixture reuse would add an unused configured compiler build.
        // Mandatory source, runner and prepared-output admission stays outside
        // this optional cache selection.
        Ok(VerificationCache::empty(scope, snapshot, None))
    } else {
        load()
    }
}

fn load_cache(root: &Path, scope: &str, snapshot: &str) -> Result<VerificationCache> {
    let compiler = match fixture_compiler_identity(root) {
        Ok(identity) => Some(identity),
        Err(error) => {
            eprintln!(
                "Fixture output reuse unavailable; ordinary builds remain selected: {error:#}"
            );
            None
        }
    };
    let path = cache_path(root, scope);
    let Ok(bytes) = fs::read(&path) else {
        return Ok(VerificationCache::empty(scope, snapshot, compiler));
    };
    let mut cache: VerificationCache = match day2::json::decode(&bytes) {
        Ok(cache) => cache,
        Err(error) => {
            eprintln!(
                "Ignoring invalid verification cache {}: {error:#}",
                path.display()
            );
            return Ok(VerificationCache::empty(scope, snapshot, compiler));
        }
    };
    if cache.format != CACHE_FORMAT
        || cache.scope != scope
        || compiler.is_none()
        || cache.compiler != compiler
    {
        return Ok(VerificationCache::empty(scope, snapshot, compiler));
    }
    cache.snapshot = snapshot.into();
    Ok(cache)
}

fn save_cache(root: &Path, cache: &VerificationCache) -> Result<()> {
    let directory = root.join("artifacts");
    fs::create_dir_all(&directory)?;
    let mut temporary = tempfile::NamedTempFile::new_in(&directory)?;
    temporary.write_all(&serde_json::to_vec_pretty(cache)?)?;
    temporary.as_file().sync_all()?;
    temporary.persist(cache_path(root, &cache.scope))?;
    Ok(())
}

pub fn transport_plan(root: &Path, phase: &str) -> Result<()> {
    let snapshot = verification_snapshot(root, "verify")?;
    shards::transport::plan(root, &snapshot, phase)
}

pub fn artifact_plan(root: &Path, phase: &str) -> Result<()> {
    shards::artifacts::plan(root, &verification_snapshot(root, "verify")?, phase)
}

fn cached_fixture(root: &Path, artifact: &str) -> Result<Option<PathBuf>> {
    ensure!(
        artifact.len() == 71
            && artifact.starts_with("sha256:")
            && artifact[7..]
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "cached artifact must be a canonical SHA-256 identity"
    );
    let directory = root
        .join("artifacts")
        .join(artifact.trim_start_matches("sha256:"));
    if !directory.exists() {
        return Ok(None);
    }
    let loaded = day2::artifact::LoadedArtifact::load(&directory)?;
    ensure!(loaded.id() == artifact, "cached artifact identity changed");
    let evidence: serde_json::Value =
        day2::json::decode_evidence(&fs::read(directory.join("verification.json"))?)?;
    ensure!(
        evidence["artifact"] == loaded.id()
            && evidence["verification_complete"] == true
            && evidence["failure"].is_null(),
        "cached artifact has incomplete verification evidence"
    );
    Ok(Some(directory))
}

pub(super) fn linux_delegation_tests(root: &Path) -> Result<()> {
    ensure!(cfg!(target_os = "linux"), "native Linux test host required");
    let mut fixtures = BTreeMap::new();
    for (fixture, variable) in [
        ("delegation", "DAY2_TEST_DELEGATION_ARTIFACT"),
        ("delegation-peer", "DAY2_TEST_DELEGATION_PEER_ARTIFACT"),
        ("request-desk", "DAY2_TEST_REQUEST_DESK_ARTIFACT"),
        ("app-ownership", "DAY2_TEST_APP_OWNERSHIP_ARTIFACT"),
        ("notifications", "DAY2_TEST_NOTIFICATIONS_ARTIFACT"),
        ("stock-ledger", "DAY2_TEST_STOCK_LEDGER_ARTIFACT"),
    ] {
        let path = PathBuf::from(std::env::var_os(variable).context(variable)?);
        let artifact = day2::artifact::LoadedArtifact::load(&path)?;
        artifact.require_current_api()?;
        fixtures.insert(fixture.to_owned(), artifact.directory().to_owned());
    }
    tests(
        root,
        "linux-delegation",
        &fixtures,
        std::time::Duration::from_secs(1800),
    )
}

pub(super) fn linux_tests(root: &Path, suite: &str, artifact: &Path, probe: &Path) -> Result<()> {
    ensure!(cfg!(target_os = "linux"), "native Linux test host required");
    ensure!(
        ["sandbox", "worker", "http", "backup"].contains(&suite),
        "unknown Linux qualification suite"
    );
    let artifact = day2::artifact::LoadedArtifact::load(artifact)
        .context("native Reports artifact required for Linux qualification")?;
    let probe = day2::artifact::LoadedArtifact::load(probe)
        .context("native Reports probe artifact required for Linux qualification")?;
    artifact.require_current_api()?;
    probe.require_current_api()?;
    let fixtures = BTreeMap::from([
        ("reports".to_owned(), artifact.directory().to_owned()),
        ("reports-probe".to_owned(), probe.directory().to_owned()),
    ]);
    tests(
        root,
        &format!("linux-{suite}"),
        &fixtures,
        std::time::Duration::from_secs(1800),
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TestSelection {
    packages: Vec<&'static str>,
    libraries_only: bool,
    targets: Vec<&'static str>,
    arguments: Vec<String>,
}

fn test_selection(suite: &str) -> Result<TestSelection> {
    let full = WORKSPACE_TEST_PACKAGES.to_vec();
    let (packages, libraries_only, targets, filters): (Vec<&str>, bool, Vec<&str>, Vec<&str>) =
        match suite {
            "libraries" => (Vec::new(), true, Vec::new(), Vec::new()),
            "fast-libraries" => (Vec::new(), true, Vec::new(), Vec::new()),
            "linux-sandbox" => (vec!["day2-sandbox"], false, vec!["isolation"], Vec::new()),
            "linux-worker" => (
                vec!["day2"],
                false,
                vec!["day2_integration"],
                vec!["linux_worker::", "property_worker::"],
            ),
            "linux-delegation" => (
                vec!["day2-control"],
                false,
                vec!["control_integration"],
                vec!["release_execution::"],
            ),
            "linux-http" => (
                vec!["day2"],
                false,
                vec!["day2_integration"],
                vec!["reports_http::", "command_recovery::"],
            ),
            "linux-backup" => (
                vec!["day2-ops"],
                false,
                vec!["reports"],
                vec!["online_backup_"],
            ),
            "xtask" => (vec!["xtask"], false, vec!["xtask"], Vec::new()),
            "operations" => (
                vec!["day2-ops"],
                false,
                vec!["reports", "local_dev", "backup_scale"],
                Vec::new(),
            ),
            "reports-runtime" => (
                vec!["day2"],
                false,
                vec!["day2_integration"],
                REPORT_FILTERS.to_vec(),
            ),
            "all-runtime" => (
                vec!["day2", "xtask", "day2-ops", "day2-cli-checks"],
                false,
                Vec::new(),
                Vec::new(),
            ),
            "workspace-runtime" => (full, false, Vec::new(), Vec::new()),
            "parallel-runtime" => (full, false, Vec::new(), PARALLEL_RUNTIME_TESTS.to_vec()),
            "control" => (
                vec![
                    "day2-control",
                    "day2-capabilities",
                    "day2-kernel",
                    "durable-temporal",
                ],
                false,
                Vec::new(),
                Vec::new(),
            ),
            "isolated-build-probe" => (
                vec!["day2-control"],
                false,
                vec!["control_integration"],
                vec![
                    "build::real_isolated_owned_links_build_produces_bound_evidence_and_recovers_receipt",
                ],
            ),
            "isolated-build" => (
                full,
                false,
                Vec::new(),
                vec![
                    "build::real_isolated_owned_links_build_produces_bound_evidence_and_recovers_receipt",
                ],
            ),
            "installation-build" => (
                full,
                false,
                Vec::new(),
                vec!["control_service::real_installation_export_build_and_temporal_completion"],
            ),
            _ => bail!("unknown test suite"),
        };
    let mut arguments = filters.into_iter().map(str::to_owned).collect::<Vec<_>>();
    if ["workspace-runtime", "parallel-runtime"].contains(&suite) {
        arguments.push("--exact".into());
    }
    if suite == "workspace-runtime" {
        for test in PARALLEL_RUNTIME_TESTS {
            arguments.extend(["--skip".into(), (*test).to_owned()]);
        }
    }
    Ok(TestSelection {
        packages,
        libraries_only,
        targets,
        arguments,
    })
}

const REPORT_FILTERS: &[&str] = &[
    "admission::",
    "assets::",
    "authority::",
    "instance_capabilities::",
    "linux_worker::",
    "property_worker::",
    "numeric::",
    "output_schema::",
    "page_sdk::",
    "pagination::",
    "templates::",
    "template_routes::",
    "web_resources::",
    "artifact_hardening::",
    "app_contract::",
    "owned_runtime::",
    "owned_web::",
    "app_inference::",
    "operation_catalog::",
    "api_docs::",
    "routing::",
    "command_atomicity::",
    "command_adversarial::",
    "command_recovery::",
    "command_simulation::",
    "migration_commands::",
    "reports_http::",
    "live_updates::",
    "support::",
];

fn suite_targets(
    root: &Path,
    suite: &str,
) -> Result<(Vec<crate::bazel::Target>, Vec<crate::bazel::Target>)> {
    let catalog = crate::bazel::targets(root)?;
    select_suite_targets(&catalog, suite)
}

fn select_suite_targets(
    catalog: &[crate::bazel::Target],
    suite: &str,
) -> Result<(Vec<crate::bazel::Target>, Vec<crate::bazel::Target>)> {
    let selection = test_selection(suite)?;
    let selected = catalog
        .iter()
        .filter(|target| {
            target.test
                && (selection.packages.is_empty()
                    || selection.packages.contains(&target.package.as_str()))
                && (!selection.libraries_only
                    || target.kind == ["lib"]
                    || target.kind == ["staticlib"])
                && (selection.targets.is_empty()
                    || selection.targets.contains(&target.target.as_str()))
                && (suite != "fast-libraries" || target.package != "day2-cli-checks")
        })
        .cloned()
        .collect::<Vec<_>>();
    ensure!(!selected.is_empty(), "test suite has no declared harnesses");
    let mut compile = selected.clone();
    compile.extend(
        catalog
            .iter()
            .filter(|target| {
                !target.test
                    && target.kind == ["bin"]
                    // Library cases use their own harness or the checked Roc
                    // runner. Keep Linux's three fixed-sibling sandbox helpers,
                    // without linking unrelated operator/integration programs.
                    && (suite != "fast-libraries" || target.package == "day2-sandbox")
                    && (selection.packages.is_empty()
                        || selection.packages.contains(&target.package.as_str())
                        || target.package == "day2-sandbox")
            })
            .cloned(),
    );
    Ok((selected, compile))
}

fn tests(
    root: &Path,
    suite: &str,
    fixtures: &BTreeMap<String, PathBuf>,
    budget: std::time::Duration,
) -> Result<()> {
    let dst = dst::Session::start(root, suite)?;
    let selection = test_selection(suite)?;
    let started = std::time::Instant::now();
    let (selected, compile) = suite_targets(root, suite)?;
    let outputs = if linux::SUITES.contains(&suite) {
        linux::load(root)?
    } else {
        let outputs = crate::bazel::build(root, &compile, budget)?;
        #[cfg(target_os = "linux")]
        install_linux_test_programs(root, &outputs)?;
        outputs
    };
    let private_build = prepare_private_build_inputs(root, suite)?;
    for target in selected {
        let mut command = Command::new(
            root.join(
                outputs
                    .get(&target.label)
                    .context("built test target required")?,
            ),
        );
        command.args(&selection.arguments);
        if cfg!(target_os = "macos")
            && target.package == "day2-control"
            && target.target == "control_integration"
        {
            command.env("DAY2_TEST_RUSTC", crate::bazel::tool(root, "rustc")?);
        }
        configure_tests(root, suite, fixtures, private_build.as_ref(), &mut command)?;
        if let Some(dst) = &dst {
            dst.configure(&mut command);
        }
        let remaining = budget
            .checked_sub(started.elapsed())
            .context("test campaign budget exhausted")?;
        run_with_budget(root, &mut command, remaining)?;
    }
    if let Some(dst) = dst {
        dst.finish()?;
    }
    Ok(())
}

struct PrivateBuildInputs {
    bazel: PathBuf,
    repositories: tempfile::TempDir,
    verifier: PathBuf,
}

fn prepare_private_build_inputs(root: &Path, suite: &str) -> Result<Option<PrivateBuildInputs>> {
    if ![
        "isolated-build",
        "installation-build",
        "isolated-build-probe",
    ]
    .contains(&suite)
    {
        return Ok(None);
    }
    let bazel = crate::bazel::standalone(root)?;
    let vendor = crate::bazel::offline_repositories(root)?;
    let repositories = tempfile::tempdir_in(root.join(".cache"))?;
    day2_control::build::prepare_bazel_repositories(&vendor, &repositories.path().join("sources"))?;
    Ok(Some(PrivateBuildInputs {
        bazel,
        repositories,
        verifier: std::env::current_exe()?,
    }))
}

fn configure_tests(
    root: &Path,
    suite: &str,
    fixtures: &BTreeMap<String, PathBuf>,
    private_build: Option<&PrivateBuildInputs>,
    command: &mut Command,
) -> Result<()> {
    if let Some(inputs) = private_build {
        command
            .args(["--ignored", "--exact"])
            .env("DAY2_TEST_BUILD_XTASK", &inputs.verifier)
            .env("DAY2_TEST_BUILD_BAZEL", &inputs.bazel)
            .env(
                "DAY2_TEST_BUILD_REPOSITORIES",
                inputs.repositories.path().join("sources"),
            );
    }
    // Library unit tests own their temporary state, so the fast gate uses
    // libtest's default parallelism; the reviewed probes use four threads.
    match suite {
        "parallel-runtime" => {
            command.arg("--test-threads=4");
        }
        "fast-libraries" => {}
        _ => {
            command.arg("--test-threads=1");
        }
    }
    command.env("DAY2_TEST_TOFU_CONFIG", root.join(".cache/tofu.json"));
    if suite == "fast-libraries" {
        // The real artifact remains mandatory for every non-FAST execution.
        command.args(["--skip", "backup::scheduled::tests::compiled_scheduled_recipe_snapshots_serving_sqlite_with_same_exclusion"]);
    }
    if !fixtures.contains_key("reports-search") {
        command.args([
            "--skip",
            "reports_http::checked_report_search_uses_native_get_and_preserves_owner_scoped_reads",
        ]);
    }
    if !fixtures.contains_key("audiences") {
        // Every rendered-authority test reads the audiences artifact.
        for test in [
            "app_contract::admitted_audiences_and_row_owner_reach_the_artifact_and_pages_refuse_mixtures",
            "authority_render::",
        ] {
            command.args(["--skip", test]);
        }
    }
    if !fixtures.contains_key("vendor-intake") {
        command.args(["--skip", "vendor_intake_prototype::"]);
    }
    if !fixtures.contains_key("slack-dashboard") {
        command.args(["--skip", "prototype_http::"]);
    }
    if !fixtures.contains_key("chart-live") {
        for test in [
            "web::presentation_delivery_tests::http_delivery_rechecks_revocation_after_render",
            "chart_live_tests::native_chart_ranges_use_the_dispatch_actor_and_reject_circular_oracles",
            "chart_live_tests::native_chart_update_oracle_requires_exact_fields_version_and_unchanged_other_rows",
        ] {
            command.args(["--skip", test]);
        }
    }
    if suite == "fast-libraries" {
        command.args([
            "--skip",
            "delegation::delegation_capability_tests::the_grant_decides_what_may_be_called_and_the_request_decides_who_calls_it",
            "--skip",
            "tests::reports_discovery_accepts_current_contract_and_hides_internal_commands",
            // A complete simulation campaign (~48s); the full gates run it.
            "--skip",
            "simulation_campaign::tests::completed_campaign_pins_coverage_and_trace_association",
        ]);
    }
    // Native issuance cases require the credential fixture. They run in the
    // full workspace campaign with its artifact, while metadata-free fast and
    // Reports campaigns do not claim that coverage. Exact names preserve the
    // full gate and make new/renamed cases fail rather than silently disappear.
    if !fixtures.contains_key("credential-selectable")
        || !fixtures.contains_key("credential-metadata")
    {
        command.args(["--skip", "app_contract::credential_binding_tests::issuance_bindings_require_exact_mode_and_distinct_text_selection"]);
    }
    if !fixtures.contains_key("credential-selectable") {
        for test in [
            "managed_credentials::issuance::tests::selectable_app_failure_preserves_private_and_product_state",
            "oauth::security_shell::tests::selectable_navigation_refuses_invalid_or_foreign_selection_before_key_load",
            "oauth::security_shell::tests::selectable_credential_confirmation_and_ingress_preserve_the_exact_subset",
            "managed_credentials::issuance::tests::selectable_native_issuance_is_atomic_exact_and_idempotent_for_both_profiles",
            "managed_credentials::issuance::tests::selectable_native_stage_refuses_changed_selection_before_any_staging",
        ] {
            command.args(["--skip", test]);
        }
    }
    if !fixtures.contains_key("credential-metadata") {
        for test in [
            "managed_credentials::simulation::actual_credential_http_inherits_ports_and_replays_exact_ids",
            "managed_credentials::simulation::crash_reopen::fixed_client_and_personal_issuance_survive_real_process_loss_and_reopen",
            "managed_credentials::simulation::crash_reopen::real_child_cut_and_death_guards_refuse_normal_exit_and_missing_checkpoint",
            "managed_credentials::simulation::crash_reopen::delivery::reveal_and_acknowledgement_survive_real_process_loss_without_claiming_delivery",
            "managed_credentials::simulation::crash_reopen::delivery::delivery_child_guards_require_the_actual_cut_and_signal_death",
            "managed_credentials::store::tests::schema_native_runtime_initialization_reopens_with_installed_peers",
            "unsecured_restore_refuses_declared_credentials_and_oauth_before_output_mutation",
            "managed_credentials::issuance::tests::native_issuance_rolls_back_and_recovers_the_same_public_receipt",
            "managed_credentials::issuance::tests::personal_issuance_uses_the_confirmed_subject_and_missing_readiness_denies",
            "managed_credentials::issuance::tests::hostile_issue_rejects_changed_label_family_principal_and_second_mutation",
            "managed_credentials::issuance::tests::expired_confirmation_prevents_issuance_but_completed_receipt_is_recoverable",
            "managed_credentials::issuance::tests::native_lifecycle_is_atomic_terminal_and_recovers_after_reopen",
            "managed_credentials::issuance::tests::native_lifecycle_rejects_changed_target_and_personal_subject",
            "managed_credentials::issuance::tests::final_selected_role_refuses_disposable_history_including_terminal_reuse",
            "managed_credentials::issuance::tests::provider_pause_rehash_and_expiry_refuse_actual_business_commit",
            "managed_credentials::issuance::tests::captured_fence_is_required_even_without_a_lifecycle_observation",
            "managed_credentials::issuance::tests::two_real_executors_reuse_one_record_and_one_business_transition",
            "managed_credentials::issuance::tests::compiled_worker_reply_corruption_rolls_back_exact_staging_and_recovers",
            "oauth::security_shell::tests::credential_browser_issues_native_product_commands_and_protects_delivery",
            "oauth::security_shell::tests::credential_browser_rotates_revokes_and_fences_accepted_work",
            "oauth::security_shell::tests::credential_api_admits_only_current_tokens_and_rechecks_durable_execution",
            "oauth::security_shell::tests::credential_browser_requires_fresh_auth_and_current_readiness",
            "oauth::security_shell::tests::credential_signed_google_session_keeps_original_intent_across_three_roles",
            "oauth::security_shell::tests::signed_replay::raw_signed_google_replay_refuses_oauth_without_post_pending_producer",
            "oauth::security_shell::tests::signed_replay::isolated_oauth_and_signed_credential_replay_two_positive_owner_histories",
            "oauth::security_shell::tests::signed_replay::isolated_oauth_and_signed_credential_replay_six_paired_negative_owner_histories",
            "oauth::security_shell::tests::signed_replay::signed_credential_initial_commit_loss_retains_original_record_and_deadline",
            "oauth::security_shell::tests::credential_app_navigation_only_freezes_canonical_intent",
        ] {
            command.args(["--skip", test]);
        }
    }
    if !fixtures.contains_key("restore-native") || !fixtures.contains_key("reports") {
        command.args(["--skip", "security_epoch::native_backup::fixture::normal_fixture_image_matches_canonical_verifier_and_refuses_substitutions"]);
    }
    if !fixtures.contains_key("oauth-calendar") {
        command.args([
            "--skip",
            "oauth::usage::tests::compiled_calendar_runtime_uses_real_custody_and_fences_dispatch_and_completion",
        ]);
        command.args([
            "--skip",
            "oauth::usage::refresh_tests::compiled_calendar_refresh_publishes_versions_and_fences_failure_recovery",
        ]);
        command.args([
            "--skip",
            "oauth::usage::refresh_tests::compiled_refresh_crash_recovery_uses_sealed_dispatch_and_publication",
        ]);
    }
    if !fixtures.contains_key("verification-actors") {
        command.args([
            "--skip",
            "app_contract::admitted_failure_principals_are_atomic_replayable_and_simulation_only",
        ]);
    }
    if !fixtures.contains_key("oauth-calendar") && fixtures.contains_key("credential-metadata") {
        command.args([
            "--skip",
            "unsecured_restore_refuses_declared_credentials_and_oauth_before_output_mutation",
        ]);
    }
    for (fixture, variable) in [
        ("reports", "DAY2_TEST_REPORTS_ARTIFACT"),
        ("restore-native", "DAY2_TEST_RESTORE_NATIVE_ARTIFACT"),
        ("reports", "DAY2_TEST_REPORTS_API_ARTIFACT"),
        ("reports-probe", "DAY2_TEST_REPORTS_PROBE_ARTIFACT"),
        ("reports-search", "DAY2_TEST_REPORTS_SEARCH_ARTIFACT"),
        ("audiences", "DAY2_TEST_AUDIENCES_ARTIFACT"),
        ("relational", "DAY2_TEST_RELATIONAL_ARTIFACT"),
        ("lifecycle", "DAY2_TEST_LIFECYCLE_ARTIFACT"),
        ("collection", "DAY2_TEST_COLLECTION_ARTIFACT"),
        ("delegation", "DAY2_TEST_DELEGATION_ARTIFACT"),
        (
            "credential-metadata",
            "DAY2_TEST_CREDENTIAL_METADATA_ARTIFACT",
        ),
        (
            "credential-selectable",
            "DAY2_TEST_CREDENTIAL_SELECTABLE_ARTIFACT",
        ),
        ("delegation-peer", "DAY2_TEST_DELEGATION_PEER_ARTIFACT"),
        ("stock-ledger", "DAY2_TEST_STOCK_LEDGER_ARTIFACT"),
        ("request-desk", "DAY2_TEST_REQUEST_DESK_ARTIFACT"),
        ("redirect", "DAY2_TEST_REDIRECT_ARTIFACT"),
        ("app-ownership", "DAY2_TEST_APP_OWNERSHIP_ARTIFACT"),
        ("notifications", "DAY2_TEST_NOTIFICATIONS_ARTIFACT"),
        ("chart-live", "DAY2_TEST_CHART_LIVE_ARTIFACT"),
        ("slack-dashboard", "DAY2_TEST_SLACK_DASHBOARD_ARTIFACT"),
        ("vendor-intake", "DAY2_TEST_VENDOR_INTAKE_ARTIFACT"),
        (
            "connection-declaration",
            "DAY2_TEST_CONNECTION_DECLARATION_ARTIFACT",
        ),
        ("oauth-calendar", "DAY2_TEST_OAUTH_CALENDAR_ARTIFACT"),
        ("oauth-gitlab", "DAY2_TEST_OAUTH_GITLAB_ARTIFACT"),
        ("relational-next", "DAY2_TEST_RELATIONAL_NEXT_ARTIFACT"),
        ("http", "DAY2_TEST_HTTP_ARTIFACT"),
        ("owned", "DAY2_TEST_OWNED_ARTIFACT"),
        ("owned-probe", "DAY2_TEST_OWNED_PROBE_ARTIFACT"),
        ("repeated-field", "DAY2_TEST_REPEATED_FIELD_ARTIFACT"),
        (
            "verification-actors",
            "DAY2_TEST_VERIFICATION_ACTORS_ARTIFACT",
        ),
        (
            "verification-setup",
            "DAY2_TEST_VERIFICATION_SETUP_ARTIFACT",
        ),
    ] {
        command.env_remove(variable);
        if let Some(path) = fixtures.get(fixture) {
            command.env(variable, path);
        }
    }
    Ok(())
}

/// Install the freshly built trusted Linux launchers beside the
/// test supervisors so tests use the same fixed-sibling lookup as deployment.
/// Production worker lookup and confinement are unchanged.
#[cfg(target_os = "linux")]
pub(super) fn install_linux_test_programs(
    root: &Path,
    outputs: &BTreeMap<String, PathBuf>,
) -> Result<()> {
    shards::install_built_linux_auxiliaries(root, outputs)
}

fn receipt(
    root: &Path,
    scope: &str,
    fixtures: &BTreeMap<String, PathBuf>,
    passed: &BTreeSet<String>,
    snapshot: &str,
    timings_ms: &BTreeMap<String, u64>,
    total_ms: u64,
) -> Result<()> {
    let required = required_steps(scope)?;
    if scope == "linux" {
        ensure!(
            std::env::consts::OS == "linux" && std::env::consts::ARCH == "x86_64",
            "Linux release receipt requires its native host"
        );
        ensure!(
            *passed == required.iter().map(|step| (*step).into()).collect(),
            "Linux release receipt requires exactly its declared effects"
        );
    }
    ensure!(
        required.iter().all(|step| passed.contains(*step)),
        "incomplete verification receipt"
    );
    let artifact = |name: &str| -> Result<PathBuf> {
        fixtures
            .get(name)
            .cloned()
            .with_context(|| format!("missing verified fixture: {name}"))
    };
    if scope == "all" {
        let web = artifact("http")?;
        let redirect = artifact("redirect")?;
        let credential_metadata = artifact("credential-metadata")?;
        let credential_selectable = artifact("credential-selectable")?;
        let connection_declaration = artifact("connection-declaration")?;
        let oauth_calendar = artifact("oauth-calendar")?;
        let oauth_gitlab = artifact("oauth-gitlab")?;
        let app_ownership = artifact("app-ownership")?;
        let notifications = artifact("notifications")?;
        let chart_live = artifact("chart-live")?;
        let slack_dashboard = artifact("slack-dashboard")?;
        let vendor_intake = artifact("vendor-intake")?;
        let baseline = artifact("relational")?;
        let lifecycle = artifact("lifecycle")?;
        let collection = artifact("collection")?;
        let next = artifact("relational-next")?;
        let owned = artifact("owned")?;
        let owned_probe = artifact("owned-probe")?;
        let reports = artifact("reports")?;
        let reports_probe = artifact("reports-probe")?;
        let repeated_field = artifact("repeated-field")?;
        let verification_actors = artifact("verification-actors")?;
        let verification_setup = artifact("verification-setup")?;
        let artifact_id =
            |path: &Path| format!("sha256:{}", path.file_name().unwrap().to_string_lossy());
        let mut report = serde_json::json!({
            "status":"passed", "scope":"all", "workflow":day2::automation::source_digest(),
            "relational":artifact_id(&baseline), "relational_next":artifact_id(&next), "http":artifact_id(&web),
            "lifecycle":artifact_id(&lifecycle),
            "redirect":artifact_id(&redirect),
            "credential_metadata":artifact_id(&credential_metadata),
            "credential_selectable":artifact_id(&credential_selectable),
            "connection_declaration":artifact_id(&connection_declaration),
            "oauth_calendar":artifact_id(&oauth_calendar),
            "oauth_gitlab":artifact_id(&oauth_gitlab),
            "app_ownership":artifact_id(&app_ownership), "notifications":artifact_id(&notifications),
            "chart_live":artifact_id(&chart_live),
            "collection":artifact_id(&collection),
            "owned":artifact_id(&owned), "owned_probe":artifact_id(&owned_probe),
            "reports":artifact_id(&reports), "reports_probe":artifact_id(&reports_probe),
            "reports_api_contract":artifact_id(&reports),
            "operations":{"protocol":1,"cli":"platform/cli","examples_and_generators":"Reports, native command execution and independent statistics","backup_restore":"online SQLite snapshot and isolated restore","infra":"Roc graph -> OpenTofu JSON; real pinned terraform_data plan","source_ingress":"authenticated GitHub event adapter, durable exact-SHA delivery deduplication"},
            "host":std::env::consts::OS, "architecture":std::env::consts::ARCH,
            "completed_at_unix":std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs(),
            "proptest":{"seed":0xDA72_2026u64,"cases":24,"schedule_length":"4..12","max_shrink_iters":4096},
            "coverage":["real SQLite","native Roc execution","crash recovery","rollback at each write","decision replay","state-machine reference","app-owned invariant checks","property failure replay","nominal reference guards","generated indexed queries","domain input and row codecs","additive migration","compiler guards","runtime capability canaries","real HTTP MPA and Datastar","signed idempotent forms","web authorization and CSRF","atomic redacted audit changes","compiler-derived output contracts","HTML template admission and escaping","pinned no-npm browser resources","explicit typed routes","shared URL roundtrips and conflict rejection","checked template navigation","typed page registration and defaults","registered-query page dispatch and exact input/output handles","dual-profile generated-factory admission","required instance operation policies","owner-scoped reads and immutable ownership","host-enforced update fields and text constraints","pre-handler edit version guards","policy-bound cached receipts","owned-edit native forms and Datastar conflicts","adversarial Roc effects and partial-write rollback"],
            "admission":"local-spike-only",
            "contract_hardening": {
                "artifact_format":day2::artifact::CURRENT_FORMAT,
                "registry":"compiler-derived exact command/query handler records",
                "context":"opaque; transport and generated factories sealed by admission",
                "pagination":{"items_per_page":day2::output_schema::MAX_PAGE_ITEMS,"aggregate_output_items":day2::output_schema::MAX_TOTAL_COLLECTION_ITEMS,"bare_list_outputs":"rejected"},
                "selection":{"find":"zero-or-one visible row; ambiguous matches rejected","predicates":"typed equality, LIKE, AND and OR; SQL before limits","ordering":"declared fields with stable ID tie-breaker"},
                "uniqueness":{"schema":"single and compound keys","writes":"atomic SQLite enforcement on insert and update","migration":"additive, transactional and duplicate-rejecting"},
                "backup":"complete copied-state structural validation independent of the bounded app-property snapshot; reviewed local provider stores retained; cross-store coherence requires quiesced managed work",
                "audit":"mandatory redacted receipts, mutation changes and lifecycle events; app-owner-only filtered platform APIs; operation-granted app history observation; append-only and replacement guards",
                "model_retirement":"explicit identity-ledger retirement preserves historical tables and audit, freezes archived rows and applies transactionally",
                "definition_order_lint":"not implemented; pinned compiler metadata is insufficient"
            },
            "control_plane": {
                "status":"passed", "temporal_sdk":"1.0.0", "temporal_cli":"1.6.1",
                "source":"GitHub HTTP conformance fixtures, no live writes",
                "secrets":"GCP numeric-version and CRC32C HTTP conformance fixtures",
                "durability":"real persisted local Temporal server restart and replay",
                "build":"real isolated macOS row-authority conformance build and receipt recovery",
                "property_seed":0xDA72_C101u64, "property_cases":48,
                "scope":"local capability foundation; not hosted CI, production admission or full fleet parity"
            },
        });
        let report = report
            .as_object_mut()
            .context("verification receipt object")?;
        report.insert(
            "vendor_intake".into(),
            serde_json::Value::String(artifact_id(&vendor_intake)),
        );
        report.insert(
            "slack_dashboard".into(),
            serde_json::Value::String(artifact_id(&slack_dashboard)),
        );
        report.insert(
            "repeated_field".into(),
            serde_json::Value::String(artifact_id(&repeated_field)),
        );
        report.insert(
            "verification_actors".into(),
            serde_json::Value::String(artifact_id(&verification_actors)),
        );
        report.insert(
            "verification_setup".into(),
            serde_json::Value::String(artifact_id(&verification_setup)),
        );
        report.insert(
            "input_snapshot".into(),
            serde_json::Value::String(snapshot.into()),
        );
        report.insert(
            "timings_ms".into(),
            json!({"steps":timings_ms,"total":total_ms,"total_scope":"elapsed on this receipt host; distributed campaign work is recorded per step"}),
        );
        fs::write(
            root.join("artifacts/verification.json"),
            serde_json::to_vec_pretty(&report)?,
        )?;
        fs::write(
            root.join("artifacts/current.json"),
            serde_json::to_vec_pretty(&serde_json::json!({"artifact":artifact_id(&reports)}))?,
        )?;
    } else {
        let report = json!({
            "status":"passed", "scope":scope,"workflow":day2::automation::source_digest(),
            "reports":fixtures.get("reports").map(|path| format!("sha256:{}", path.file_name().unwrap().to_string_lossy())),
            "probe":fixtures.get("reports-probe").map(|path| format!("sha256:{}", path.file_name().unwrap().to_string_lossy())),
            "api_contract":fixtures.get("reports").map(|path| format!("sha256:{}", path.file_name().unwrap().to_string_lossy())),
            "effects":passed,"cli_protocol":1,"tofu":"1.11.5, built-in terraform_data only",
            "host":std::env::consts::OS,"architecture":std::env::consts::ARCH,
            "input_snapshot":snapshot,
            "timings_ms":{"steps":timings_ms,"total":total_ms,"total_scope":"elapsed on this receipt host; distributed campaign work is recorded per step"},
            "completed_at_unix":std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs()
        });
        fs::write(
            root.join(format!("artifacts/{scope}-verification.json")),
            serde_json::to_vec_pretty(&report)?,
        )?;
    }
    Ok(())
}

fn required_steps(scope: &str) -> Result<Vec<&'static str>> {
    if scope == "linux" {
        return Ok(required_steps("all")?
            .into_iter()
            .filter(|step| !["test-isolated-build", "test-installation-build"].contains(step))
            .collect());
    }
    let steps: &[&str] = match scope {
        "fast" => &["format-all", "lint", "test-fast-libraries"],
        "control" => &[
            "control-simulation",
            "test-control",
            "test-isolated-build",
            "test-installation-build",
        ],
        "reports" => &[
            "control-simulation",
            "format-reports",
            "lint",
            "cli",
            "build-reports",
            "build-reports-probe",
            "build-owned",
            "build-owned-probe",
            "build-repeated-field",
            "test-libraries",
            "test-xtask",
            "test-operations",
            "test-reports-runtime",
            "test-control",
            "test-isolated-build",
            "test-installation-build",
        ],
        "all" => &[
            "bazel-controls",
            "control-simulation",
            "format-all",
            "lint",
            "cli",
            "test-workspace-runtime",
            "test-parallel-runtime",
            "build-reports",
            "build-reports-probe",
            "build-reports-search",
            "build-audiences",
            "build-owned",
            "build-owned-probe",
            "build-repeated-field",
            "build-http",
            "build-delegation",
            "build-credential-metadata",
            "build-credential-selectable",
            "build-restore-native",
            "build-connection-declaration",
            "build-oauth-calendar",
            "build-oauth-gitlab",
            "build-delegation-peer",
            "build-stock-ledger",
            "build-request-desk",
            "build-app-ownership",
            "build-notifications",
            "build-chart-live",
            "build-slack-dashboard",
            "build-vendor-intake",
            "browser-navigation",
            "build-redirect",
            "build-relational",
            "build-lifecycle",
            "build-verification-actors",
            "build-verification-setup",
            "build-collection",
            "build-relational-next",
            "test-isolated-build",
            "test-installation-build",
        ],
        _ => bail!("unknown receipt scope"),
    };
    Ok(steps.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scheduled_archive_fixture_is_filtered_only_by_fast_and_is_bound_in_full() -> Result<()> {
        let name = "backup::scheduled::tests::compiled_scheduled_recipe_snapshots_serving_sqlite_with_same_exclusion";
        for (suite, fixtures, excluded) in [
            ("fast-libraries", BTreeMap::new(), true),
            ("workspace", BTreeMap::new(), false),
            (
                "workspace",
                BTreeMap::from([("reports".into(), PathBuf::from("/actual-fixture-data"))]),
                false,
            ),
        ] {
            let mut command = Command::new("not-executed-test-data");
            configure_tests(
                Path::new("/not-read-test-data"),
                suite,
                &fixtures,
                None,
                &mut command,
            )?;
            let arguments = command
                .get_args()
                .map(|arg| arg.to_str().unwrap())
                .collect::<Vec<_>>();
            assert_eq!(
                arguments.windows(2).any(|pair| pair == ["--skip", name]),
                excluded
            );
            if let Some(fixture) = fixtures.get("reports") {
                assert!(
                    command
                        .get_envs()
                        .any(|(name, value)| name == "DAY2_TEST_REPORTS_ARTIFACT"
                            && value == Some(fixture.as_os_str()))
                );
            }
        }
        Ok(())
    }

    #[test]
    fn fast_libraries_keep_every_harness_and_linux_launcher_without_operator_links() -> Result<()> {
        let catalog = crate::bazel::targets(&day2::automation::source_root()?)?;
        let labels = |targets: &[crate::bazel::Target]| {
            targets
                .iter()
                .map(|target| target.label.clone())
                .collect::<BTreeSet<_>>()
        };
        let (selected, compile) = select_suite_targets(&catalog, "fast-libraries")?;
        let expected = [
            "//crates/worker:unit_lib",
            "//crates/day2:unit_lib",
            "//crates/day2-assets:unit_lib",
            "//crates/day2-completion-page:unit_lib",
            "//crates/day2-contracts:unit_lib",
            "//crates/day2-control:unit_lib",
            "//crates/day2-kernel:unit_lib",
            "//crates/day2-capabilities:unit_lib",
            "//crates/durable-temporal:unit_lib",
            "//crates/day2-ops:unit_lib",
            "//crates/day2-sandbox:unit_lib",
        ]
        .map(str::to_owned)
        .into_iter()
        .collect::<BTreeSet<_>>();
        assert_eq!(labels(&selected), expected);
        assert_eq!(selected.len(), 11);
        let helpers = [
            "//crates/day2-sandbox:day2-compiler-sandbox",
            "//crates/day2-sandbox:day2-sandbox",
            "//crates/day2-sandbox:day2-sandbox-probe",
        ]
        .map(str::to_owned)
        .into_iter()
        .collect::<BTreeSet<_>>();
        assert_eq!(
            labels(&compile),
            expected.union(&helpers).cloned().collect()
        );
        assert_eq!(compile.len(), 14);
        let (ordinary, ordinary_compile) = select_suite_targets(&catalog, "libraries")?;
        let mut ordinary_expected = expected.clone();
        ordinary_expected.insert("//cli/checks:unit_lib".into());
        assert_eq!(labels(&ordinary), ordinary_expected);
        assert_eq!(ordinary_compile.len(), 33);
        let (_, full) = select_suite_targets(&catalog, "workspace-runtime")?;
        let mut programs = catalog
            .iter()
            .filter(|target| !target.test && target.kind == ["bin"]);
        assert!(
            programs
                .clone()
                .all(|target| labels(&full).contains(&target.label))
        );

        let mut program = programs.next().cloned().context("declared program")?;
        let mut extended = catalog;
        let mut extra = selected[0].clone();
        extra.label = "//crates/worker:unit_new_library".into();
        extended.push(extra.clone());
        program.package = "new-operator".into();
        program.label = "//crates/new-operator:operator".into();
        extended.push(program.clone());
        let (new_selected, new_compile) = select_suite_targets(&extended, "fast-libraries")?;
        assert!(labels(&new_selected).contains(&extra.label));
        assert!(labels(&new_compile).contains(&extra.label));
        assert!(!labels(&new_compile).contains(&program.label));
        Ok(())
    }

    #[test]
    fn fast_recipe_has_no_fixture_cache_consumer_and_keeps_its_original_bounds() -> Result<()> {
        let (_, source) = day2::automation::SOURCES
            .iter()
            .find(|(name, _)| *name == "ops/Verify.roc")
            .context("verification recipe")?;
        let fast = std::str::from_utf8(source)?
            .split_once("fast! = |host!| {")
            .context("FAST recipe")?
            .1
            .split_once("\n\t}")
            .context("FAST recipe end")?
            .0;
        assert_eq!(fast.matches("Capability.call!").count(), 4);
        for effect in [
            "verify-format",
            "verify-lint",
            "verify-tests",
            "verify-receipt",
        ] {
            assert!(fast.contains(&format!("\"{effect}\"")));
        }
        assert!(fast.contains("suite: \"fast-libraries\", budget_seconds: 900.U64"));
        assert!(!fast.contains("verify-build"));
        assert!(test_selection("fast-libraries")?.arguments.is_empty());
        Ok(())
    }

    #[test]
    fn fixture_free_campaigns_never_initialize_an_unused_fixture_compiler() -> Result<()> {
        for (recipe, scope) in [
            ("verify-fast", "fast"),
            ("verify-prepare-join", "all"),
            ("verify-compose", "linux"),
        ] {
            let cache = campaign_fixture_cache(recipe, scope, "current", || {
                panic!("{recipe} must not invoke the optional fixture compiler")
            })?;
            assert_eq!(cache.format, CACHE_FORMAT);
            assert_eq!(cache.scope, scope);
            assert_eq!(cache.snapshot, "current");
            assert!(cache.compiler.is_none());
            assert!(cache.fixtures.is_empty());
        }
        let (_, recipe) = day2::automation::SOURCES
            .iter()
            .find(|(name, _)| *name == "ops/Verify.roc")
            .unwrap();
        let recipe = std::str::from_utf8(recipe)
            .unwrap()
            .split_once("compose! = |host!| {")
            .unwrap()
            .1
            .split_once("\n\t}")
            .unwrap()
            .0;
        assert_eq!(recipe.matches("Capability.call!").count(), 2);
        assert!(recipe.contains("Capability.call!(\"verify-join\", \"{}\", host!)?"));
        assert!(recipe.contains(
            "Capability.call!(\"verify-receipt\", Json.to_str({ scope: \"linux\" }), host!)"
        ));
        let (_, recipe) = day2::automation::SOURCES
            .iter()
            .find(|(name, _)| *name == "ops/Verify.roc")
            .unwrap();
        assert!(std::str::from_utf8(recipe)?.contains(
            "prepare_join! = |host!| Capability.call!(\"verify-preparation-join\", \"{}\", host!)"
        ));
        Ok(())
    }

    #[test]
    fn composition_cache_selection_is_wired_before_complete_admission() {
        fn admitted_setup(source: &str) -> bool {
            let Some((_, execute)) = source.split_once("\npub fn execute(") else {
                return false;
            };
            let Some((execute, _)) = execute.split_once("\n}\n") else {
                return false;
            };
            let execute = execute.split_whitespace().collect::<Vec<_>>().join(" ");
            let mut previous = None;
            for guard in [
                "architecture::check(root)?;",
                "architecture_dependencies::check(root)?;",
                "architecture_proofs::check(root)?;",
                "let snapshot = verification_snapshot(",
                "let runner = workflows::build(root)?;",
                "let mut cache = campaign_fixture_cache(recipe, scope, &snapshot, || { load_cache(root, scope, &snapshot) })?;",
                "let mut prepared = if recipe.starts_with(\"verify-shard-\") || recipe == \"verify-compose\" {",
                "let prepared = shards::load(root, &snapshot, recipe.strip_prefix(\"verify-shard-\"))?;",
                "fixtures = shards::fixtures(root, &prepared)?;",
                "day2::automation::run(&runner, &arguments, |request| {",
            ] {
                let Some(position) = execute.find(guard) else {
                    return false;
                };
                if previous.is_some_and(|previous| previous >= position) {
                    return false;
                }
                previous = Some(position);
            }
            execute.matches("let mut cache =").count() == 1
        }

        let source = include_str!("verification.rs");
        assert!(admitted_setup(source));
        for (current, changed) in [
            (
                "campaign_fixture_cache(recipe, scope, &snapshot, || {\n        load_cache(root, scope, &snapshot)\n    })?",
                "load_cache(root, scope, &snapshot)?",
            ),
            (" || recipe == \"verify-compose\"", ""),
            (
                "let prepared = shards::load(root, &snapshot, recipe.strip_prefix(\"verify-shard-\"))?;",
                "let prepared = unadmitted;",
            ),
            ("fixtures = shards::fixtures(root, &prepared)?;", ""),
        ] {
            let mutant = source.replacen(current, changed, 1);
            assert_ne!(mutant, source);
            assert!(!admitted_setup(&mutant));
        }
    }

    #[test]
    fn other_campaigns_preserve_fixture_cache_loading_and_errors() -> Result<()> {
        for recipe in [
            "verify-reports",
            "verify",
            "verify-prepare",
            "verify-mac",
            "verify-private-build-probe",
            "verify-prepare-part-inputs",
            "verify-prepare-part-fixtures",
            "verify-prepare-part-tests",
            "verify-shard-workspace-day2",
            "verify-shard-workspace-day2-runtime",
            "verify-shard-workspace-control",
            "verify-shard-workspace-other",
            "verify-shard-simulation",
            "verify-shard-parallel-runtime",
            "control-verify",
        ] {
            let calls = std::cell::Cell::new(0);
            let cache = campaign_fixture_cache(recipe, "scope", "current", || {
                calls.set(calls.get() + 1);
                let mut cache = VerificationCache::empty("retained", "retained", None);
                cache.fixtures.insert(
                    "reports".into(),
                    FixtureCacheEntry {
                        artifact: "retained-artifact".into(),
                        snapshot: "retained-snapshot".into(),
                    },
                );
                Ok(cache)
            })?;
            assert_eq!(calls.get(), 1);
            assert_eq!(cache.scope, "retained");
            assert_eq!(cache.fixtures["reports"].artifact, "retained-artifact");
            assert_eq!(cache.fixtures["reports"].snapshot, "retained-snapshot");
            assert!(
                campaign_fixture_cache(recipe, "scope", "current", || {
                    Err(std::io::Error::other("fixture cache read failed").into())
                })
                .is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn storage_capacity_uses_checked_numeric_blocks_and_inodes() -> Result<()> {
        assert_eq!(
            StorageCapacity::from_blocks(4096, 10, 3, 2, 100, 50)?,
            StorageCapacity {
                total_bytes: 40960,
                used_bytes: 28672,
                free_bytes: 12288,
                available_bytes: 8192,
                total_inodes: 100,
                free_inodes: 50,
            }
        );
        for (size, blocks, free, available, inodes, free_inodes) in [
            (0, 10, 3, 2, 100, 50),
            (4096, 10, 11, 2, 100, 50),
            (4096, 10, 3, 4, 100, 50),
            (4096, 10, 3, 2, 100, 101),
            (u64::MAX, 2, 1, 1, 1, 1),
        ] {
            assert!(
                StorageCapacity::from_blocks(size, blocks, free, available, inodes, free_inodes)
                    .is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn recorder_storage_is_two_levels_bounded_and_contains_no_capture_contents() -> Result<()> {
        let directory = tempfile::tempdir()?;
        assert!(recorder_storage(directory.path(), 100)?.complete);
        let recorder = directory.path().join("control-slot-replays");
        for name in ["first", "second"] {
            fs::create_dir_all(recorder.join(name).join("unexpected"))?;
            fs::write(
                recorder.join(name).join("replay.json.gz"),
                b"not opened or decoded",
            )?;
            fs::write(
                recorder.join(name).join("unexpected/private"),
                b"never visited",
            )?;
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(directory.path(), recorder.join("not-followed"))?;
        let usage = recorder_storage(directory.path(), 100)?;
        assert!(usage.complete);
        assert_eq!(
            (
                usage.capture_directories,
                usage.capture_files,
                usage.logical_bytes
            ),
            (2, 2, 42)
        );
        assert_eq!(usage.other_entries, if cfg!(unix) { 3 } else { 2 });
        let encoded = serde_json::to_string(&usage)?;
        assert!(
            !encoded.contains("first")
                && !encoded.contains("private")
                && !encoded.contains("not opened")
        );
        for limit in [0, 1, 2, 3] {
            let partial = recorder_storage(directory.path(), limit)?;
            assert!(!partial.complete);
            assert_eq!(partial.scanned_entries, limit);
        }
        Ok(())
    }

    #[test]
    fn storage_observation_failure_never_replaces_a_campaign_failure_or_passes_silently() {
        let primary = || Err::<(), _>(anyhow::anyhow!("original test failure"));
        assert_eq!(
            preserve_campaign_error(primary(), Err(anyhow::anyhow!("storage failure")))
                .unwrap_err()
                .to_string(),
            "original test failure"
        );
        assert_eq!(
            preserve_campaign_error(primary(), Ok(()))
                .unwrap_err()
                .to_string(),
            "original test failure"
        );
        assert!(preserve_campaign_error(Ok(()), Err(anyhow::anyhow!("storage failure"))).is_err());
        assert!(preserve_campaign_error(Ok(()), Ok(())).is_ok());
    }

    #[test]
    fn preparation_cache_eviction_cannot_select_outputs_or_skip_current_admission() {
        let job = ci_job("verify-prepare");
        assert!(consumer_compiler_cache_flow(&job));
        let mandatory = [
            "Bootstrap the current source artifact admission guard",
            "Establish the mandatory bounded native Linux compiler context",
            "Select authenticated artifacts from successful producer attempts",
            "Admit all three preparation parts",
        ];
        let mut previous = 0;
        for name in mandatory {
            let at = job.find(name).unwrap();
            assert!(at > previous);
            previous = at;
            assert!(!ci_step(&job, name).contains("        if:"), "{name}");
        }
        assert!(
            ci_step(&job, mandatory[3]).contains("run: build-out/bin/xtask verify-prepare-join")
        );
        for (before, after) in [
            ("continue-on-error: true", "continue-on-error: false"),
            ("timeout-minutes: 4", "timeout-minutes: 9"),
            ("path: ~/.cache/bazel-disk", "path: build-out"),
            (
                "steps.bazel_actions.outcome == 'failure'",
                "steps.bazel_actions.outcome == 'success'",
            ),
            ("run: echo 'DAY2_CI_DISABLE_DISK_CACHE=true'", "run: true"),
            (
                "//crates/xtask:xtask -- install-verifier",
                "//crates/day2:day2",
            ),
        ] {
            let step = if [
                "continue-on-error: true",
                "timeout-minutes: 4",
                "path: ~/.cache/bazel-disk",
            ]
            .contains(&before)
            {
                ci_step(&job, "Restore source-keyed compiled actions")
            } else if before == "//crates/xtask:xtask -- install-verifier" {
                ci_step(
                    &job,
                    "Bootstrap the current source artifact admission guard",
                )
            } else {
                ci_step(&job, "Disable compiler cache after a restore failure")
            };
            let changed = job.replacen(step, &step.replacen(before, after, 1), 1);
            assert_ne!(changed, job);
            assert!(!consumer_compiler_cache_flow(&changed));
        }
        let conditional = job.replacen(
            "      - name: Bootstrap the current source artifact admission guard\n",
            "      - name: Bootstrap the current source artifact admission guard\n        if: ${{ steps.bazel_actions.outputs.cache-hit == 'true' }}\n",
            1,
        );
        assert!(!consumer_compiler_cache_flow(&conditional));
        assert!(!consumer_compiler_cache_flow(&format!(
            "{job}\nday2-bazel-linux-bootstrap-actions"
        )));
    }

    #[test]
    fn consumer_cache_deadlines_allow_current_source_build_and_admission() {
        for (consumer, job_minutes) in [
            ("verify-prepare", Some(30)),
            ("verify-shards", None),
            ("verify", Some(30)),
        ] {
            let job = ci_job(consumer);
            assert!(consumer_compiler_cache_flow(&job), "{consumer}");
            if let Some(minutes) = job_minutes {
                assert!(job.contains(&format!("    timeout-minutes: {minutes}\n")));
                // One bounded cache restore and cleanup, the measured cold
                // bootstrap, and admission/output work must fit independently.
                assert!(4 + 1 + 18 + 5 <= minutes);
            }
        }
    }

    #[test]
    fn hosted_shard_context_is_retained_after_tests_with_exact_compressed_capture_allowlist() {
        let shards = ci_job("verify-shards");
        assert!(
            shards.find("id: verify_shard").unwrap()
                < shards
                    .find("name: Retain current native Linux shard context")
                    .unwrap()
        );
        let context = ci_step(&shards, "Retain current native Linux shard context");
        assert!(context.contains("always() && steps.linux_context.outcome == 'success'"));
        assert!(
            context.contains("actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9")
        );
        assert!(context.contains("name: day2-linux-context-${{ matrix.shard }}-${{ github.run_id }}-${{ github.run_attempt }}"));
        assert!(context.contains("path: /tmp/day2-ci-linux-context.json"));
        assert!(context.contains("archive: true"));
        assert!(
            context.contains("if-no-files-found: error") && context.contains("retention-days: 14")
        );
        let replays = ci_step(&shards, "Retain redacted DST counterexamples for replay");
        assert!(replays.contains(
            "failure() && (contains(fromJSON('[\"workspace-day2\",\"workspace-day2-runtime\"]'), matrix.shard) || matrix.shard == 'simulation')"
        ));
        assert!(replays.contains("            artifacts/control-slot-replays/*/replay.json.gz\n"));
        assert!(!replays.contains("artifacts/control-slot-replays/**"));
    }

    #[test]
    fn ui_dependency_pin_changes_native_host_snapshots_and_missing_pin_is_refused() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        for name in [
            "Cargo.toml",
            "Cargo.lock",
            ".bazelrc",
            ".bazelversion",
            "BUILD.bazel",
            "MODULE.bazel",
            "MODULE.bazel.lock",
            "architecture-rules.json",
            "architecture-boundaries.json",
            "architecture-proofs.json",
            "architecture/clippy.toml",
            "rust-toolchain.toml",
            "toolchain.json",
            ".dockerignore",
            "build-dependencies/clanker-ui.json",
            ".github/workflows/ci.yml",
            ".github/workflows/mac-compatibility.yml",
            ".github/workflows/native-images.yml",
            ".github/actions/pinned-release/action.yml",
            ".github/temporal.sha256",
            ".github/temporal-linux.sha256",
        ] {
            let path = root.join(name);
            fs::create_dir_all(path.parent().context("snapshot fixture parent")?)?;
            fs::write(path, b"approved input")?;
        }
        for name in [
            "crates",
            "build/bazel",
            "tools",
            "vendor",
            "assets",
            "ops",
            "infra",
            "deploy",
            "toolchains",
            "sdk",
            "cli",
            "fixtures",
            "examples/app-ownership",
            "examples/notifications",
            "examples/chart-live",
            "examples/slack-dashboard",
            "examples/vendor-intake",
            "examples/reports",
        ] {
            fs::create_dir_all(root.join(name))?;
        }
        let pin = root.join("build-dependencies/clanker-ui.json");
        let snapshots = || -> Result<Vec<String>> {
            [("linux", "x86_64"), ("macos", "aarch64")]
                .into_iter()
                .map(|(host, architecture)| {
                    verification_snapshot_for(root, "verify", host, architecture)
                })
                .collect()
        };
        let approved = snapshots()?;
        fs::write(&pin, b"changed dependency pin")?;
        let changed = snapshots()?;
        assert!(
            approved
                .iter()
                .zip(changed)
                .all(|(before, after)| *before != after)
        );
        fs::write(&pin, b"approved input")?;
        let action = root.join(".github/actions/pinned-release/action.yml");
        fs::write(&action, b"changed release acquisition")?;
        assert!(
            approved
                .iter()
                .zip(snapshots()?)
                .all(|(before, after)| *before != after)
        );
        fs::write(&action, b"approved input")?;
        for relative in [
            "examples/chart-live/App.roc",
            "examples/slack-dashboard/prototype/index.html",
            "examples/vendor-intake/prototype/index.html",
            "examples/chart-live/ui/app.js",
            "crates/day2/tests/navigation.test.mjs",
            "crates/day2/tests/reactive_queries.test.mjs",
            "crates/day2/tests/reactive_query_forms.test.mjs",
            "assets/reactive-queries.js",
            "assets/prototype-frame.js",
            "assets/prototype-shell.js",
            "crates/day2/tests/restore_passkey_export.test.mjs",
            "crates/day2/tests/protected_restore_browser.test.mjs",
            "assets/restore-passkey-export.js",
            "assets/protected-restore.js",
        ] {
            let path = root.join(relative);
            fs::create_dir_all(path.parent().unwrap())?;
            fs::write(&path, b"changed verification input")?;
            assert!(
                approved
                    .iter()
                    .zip(snapshots()?)
                    .all(|(before, after)| *before != after),
                "{relative}"
            );
            fs::remove_file(path)?;
        }
        fs::remove_file(&pin)?;
        assert!(snapshots().is_err());
        fs::write(&pin, b"approved input")?;
        assert_eq!(approved, snapshots()?);
        Ok(())
    }

    fn ci_job(name: &str) -> String {
        let workflow = if [
            "verify-mac-compatibility",
            "admit-mac-acquisition-retry",
            "retry-mac-compatibility",
        ]
        .contains(&name)
        {
            include_str!("../../../.github/workflows/mac-compatibility.yml")
        } else {
            include_str!("../../../.github/workflows/ci.yml")
        };
        workflow
            .split_once(&format!("\n  {name}:\n"))
            .expect("CI job exists")
            .1
            .lines()
            .take_while(|line| !line.starts_with("  ") || line.starts_with("   "))
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn ci_step<'a>(job: &'a str, name: &str) -> &'a str {
        job.split_once(&format!("      - name: {name}\n"))
            .expect("CI step exists")
            .1
            .split("\n      - ")
            .next()
            .unwrap()
    }

    #[test]
    fn failed_cache_restore_cannot_delete_or_reuse_the_extractors_directory() {
        for name in ["verify-prepare", "verify-shards", "verify"] {
            let job = ci_job(name);
            assert!(consumer_compiler_cache_flow(&job));
            for (before, after) in [
                (
                    "run: echo 'DAY2_CI_DISABLE_DISK_CACHE=true' >> \"$GITHUB_ENV\"",
                    "run: rm -rf -- \"$HOME/.cache/bazel-disk\"",
                ),
                (
                    "DAY2_CI_DISABLE_DISK_CACHE=true",
                    "DAY2_CI_DISABLE_DISK_CACHE=false",
                ),
                ("$GITHUB_ENV", "$GITHUB_OUTPUT"),
                ("&& '--disk_cache='", "&& '--disk_cache=partial-cache'"),
            ] {
                let changed = job.replacen(before, after, 1);
                assert_ne!(changed, job);
                assert!(!consumer_compiler_cache_flow(&changed), "{name}");
            }
        }
    }

    fn consumer_compiler_cache_flow(job: &str) -> bool {
        fn step<'a>(job: &'a str, name: &str) -> Option<&'a str> {
            job.split_once(&format!("      - name: {name}\n"))
                .map(|(_, tail)| tail.split("\n      - ").next().unwrap())
        }
        if job.contains("day2-bazel-linux-bootstrap-actions")
            || job.contains("Download retained compiler actions")
            || job.contains("Retry retained compiler action")
            || job.contains("Retry retained preparation compiler action")
        {
            return false;
        }
        let cache_name = "Restore source-keyed compiled actions";
        let fallback_name = "Disable compiler cache after a restore failure";
        let bootstrap_name = "Bootstrap the current source artifact admission guard";
        let Some(cache) = step(job, cache_name) else {
            return false;
        };
        let Some(fallback) = step(job, fallback_name) else {
            return false;
        };
        let Some(bootstrap) = step(job, bootstrap_name) else {
            return false;
        };
        cache.contains("continue-on-error: true")
            && cache.contains("timeout-minutes: 4")
            && cache.contains("path: ~/.cache/bazel-disk")
            && cache.contains("lookup-only: ${{ inputs.compilation_cache == 'empty' }}")
            && fallback
                .contains("if: ${{ !cancelled() && steps.bazel_actions.outcome == 'failure' }}")
            && fallback.contains("timeout-minutes: 1")
            && fallback.contains("run: echo 'DAY2_CI_DISABLE_DISK_CACHE=true' >> \"$GITHUB_ENV\"")
            && !fallback.contains("continue-on-error:")
            && !bootstrap.contains("        if:")
            && bootstrap.contains("run: bazel --batch --nosystem_rc --nohome_rc")
            && bootstrap.contains("--config=ci-linux")
            && bootstrap.contains("${{ steps.bazel_actions.outcome == 'failure' && '--disk_cache=' || '--disk_cache=\"$HOME/.cache/bazel-disk\"' }}")
            && !fallback.contains("rm ")
            && !fallback.contains("mv ")
            && bootstrap.contains("//crates/xtask:xtask -- install-verifier")
            && !bootstrap.contains("tar -x")
            && job.find(cache_name) < job.find(fallback_name)
            && job.find(fallback_name) < job.find(bootstrap_name)
    }

    #[test]
    fn linux_consumers_bootstrap_current_source_before_mounts_and_authenticated_downloads() {
        assert!(!include_str!("../../../.github/workflows/ci.yml").contains("day2-linux-verifier"));
        for (name, archive, phase) in [
            (
                "verify-prepare",
                "preparation-inputs/day2-preparation",
                "preparation",
            ),
            (
                "verify-shards",
                "verification/day2-common",
                "${{ matrix.shard }}",
            ),
            ("verify", "verification/day2-common", "compose"),
        ] {
            let job = ci_job(name);
            let bootstrap = ci_step(
                &job,
                "Bootstrap the current source artifact admission guard",
            );
            assert!(bootstrap.contains("run: bazel --batch --nosystem_rc --nohome_rc"));
            assert!(bootstrap.contains("--config=ci-linux"));
            assert!(bootstrap.contains("//crates/xtask:xtask -- install-verifier"));
            assert!(!bootstrap.contains("tar -x"));
            let bootstrap_at = job
                .find("      - name: Bootstrap the current source artifact admission guard\n")
                .unwrap();
            let context = ci_step(
                &job,
                "Establish the mandatory bounded native Linux compiler context",
            );
            assert!(context.contains("run: build-out/bin/xtask verify-linux-context"));
            assert!(!job.contains("bazel run //crates/xtask:xtask -- verify-linux-context"));
            let context_at = job
                .find(
                    "      - name: Establish the mandatory bounded native Linux compiler context\n",
                )
                .unwrap();
            let selector = ci_step(
                &job,
                "Select authenticated artifacts from successful producer attempts",
            );
            assert!(selector.contains("run: build-out/bin/xtask verify-artifact-plan"));
            assert!(selector.contains(phase));
            assert!(selector.contains("GH_TOKEN: ${{ github.token }}"));
            let select_at = job.find("      - name: Select authenticated artifacts from successful producer attempts\n").unwrap();
            let download_at = select_at
                + job[select_at..]
                    .find("uses: actions/download-artifact@")
                    .unwrap();
            let restore = job
                .find(&format!(
                    "run: tar -xzf /tmp/day2-{archive}.tgz -C \"$GITHUB_WORKSPACE\"\n"
                ))
                .unwrap();
            assert!(
                bootstrap_at < context_at
                    && context_at < select_at
                    && select_at < download_at
                    && download_at < restore,
                "{name}"
            );
            assert!(job.contains("      actions: read") && job.contains("      checks: read"));
            for step in job
                .split("      - ")
                .filter(|step| step.contains("uses: actions/download-artifact@"))
            {
                let inputs = step.split_once("        with:\n").unwrap().1;
                assert!(inputs.contains("repository: clankernative/platform"));
                assert!(inputs.contains("run-id: ${{ github.run_id }}"));
                assert!(inputs.contains("github-token: ${{ github.token }}"));
                assert!(inputs.contains("artifact-ids: ${{ steps.artifact_plan.outputs."));
                assert!(
                    !inputs.contains("          name:") && !inputs.contains("          pattern:")
                );
            }
            if name == "verify" {
                let skip_reused = "if: ${{ !(needs.verify-queue-receipt.result == 'success' && needs.verify-queue-receipt.outputs.reused == 'true') }}";
                assert!(!bootstrap.contains(skip_reused));
                assert!(context.contains(skip_reused));
                assert!(selector.contains("'reuse' || 'compose'"));
                assert!(job.contains("            artifacts/ci-artifact-selection.json"));
            }
        }
    }

    #[test]
    fn hosted_transport_is_partitioned_without_changing_test_campaigns_and_retries_once() {
        let producer = ci_job("verify-prepare");
        assert!(producer.contains("xtask verify-transport-plan runtime"));
        for group in [
            "common",
            "workspace-day2",
            "workspace-control",
            "workspace-other",
        ] {
            assert!(producer.contains(&format!(
                "name: day2-verify-{group}-${{{{ github.run_id }}}}-${{{{ github.run_attempt }}}}"
            )));
            assert!(producer.contains(&format!(
                "--no-recursion --null -T /tmp/day2-verification-transport/{group}.list0"
            )));
        }
        let shards = ci_job("verify-shards");
        assert!(shards.contains("shard: [workspace-day2, workspace-day2-runtime, workspace-control, workspace-other, simulation, parallel-runtime]"));
        assert!(shards.contains("artifact-ids: ${{ steps.artifact_plan.outputs.binaries }}"));
        assert!(
            ci_step(&shards, "Download this workspace shard's test executables")
                .contains("startsWith(matrix.shard, 'workspace-')")
        );
        assert!(
            ci_step(&shards, "Restore this workspace shard's test executables").contains(
                "day2-${{ matrix.shard == 'workspace-day2-runtime' && 'workspace-day2' || matrix.shard }}.tgz"
            )
        );
        assert!(
            ci_step(&shards, "Download all required binary groups in parallel")
                .contains("matrix.shard == 'parallel-runtime'")
        );
        assert!(shards.contains("build-out/bin/xtask verify-shard ${{ matrix.shard }}"));
        for job in [producer, shards, ci_job("verify")] {
            assert!(job.contains("path: /__w/${{ github.event.repository.name }}/.toolchains"));
            assert!(!job.contains("path: ../.toolchains"));
            assert!(!job.contains("name: day2-verify-${{ github.run_id }}"));
            assert!(!job.contains("platform/build-out platform/artifacts"));
            let selected = job
                .split_once(
                    "      - name: Select authenticated artifacts from successful producer attempts\n",
                )
                .unwrap()
                .1;
            let steps = selected.split("      - ").skip(1).collect::<Vec<_>>();
            for (index, step) in steps.iter().enumerate() {
                if !step.contains("uses: actions/download-artifact@")
                    || !step.contains("continue-on-error: true")
                {
                    continue;
                }
                assert!(step.contains("timeout-minutes: 2"));
                let id = step
                    .lines()
                    .find_map(|line| line.trim().strip_prefix("id: "))
                    .unwrap();
                let retry = steps[index + 1];
                assert!(
                    retry.contains(&format!("!cancelled() && steps.{id}.outcome == 'failure'"))
                );
                assert!(retry.contains("timeout-minutes: 2"));
                assert!(retry.contains("uses: actions/download-artifact@"));
                assert!(!retry.contains("continue-on-error"));
                let first_inputs = step
                    .split("        with:\n")
                    .nth(1)
                    .unwrap()
                    .lines()
                    .take_while(|line| !line.starts_with("      #"))
                    .collect::<Vec<_>>()
                    .join("\n");
                let retry_inputs = retry
                    .split("        with:\n")
                    .nth(1)
                    .unwrap()
                    .lines()
                    .take_while(|line| !line.starts_with("      #"))
                    .collect::<Vec<_>>()
                    .join("\n");
                assert_eq!(first_inputs.trim(), retry_inputs.trim());
            }
        }
    }

    #[test]
    fn tool_bootstrap_retries_only_downloads_and_checks_pins_before_installation() {
        let action = include_str!("../../../.github/actions/pinned-release/action.yml");
        let workflows = [
            include_str!("../../../.github/workflows/ci.yml"),
            include_str!("../../../.github/workflows/mac-compatibility.yml"),
            include_str!("../../../.github/workflows/native-images.yml"),
        ]
        .join("\n");
        assert!(!workflows.contains("opentofu/setup-opentofu@"));
        assert!(!workflows.contains("bazelisk-cache: true"));
        assert!(!workflows.contains("curl ") && !workflows.contains("gh release download"));
        for step in workflows.split("      - ") {
            if step.contains("uses: ./.github/actions/pinned-release") {
                assert!(step.contains("timeout-minutes: 2"));
                for field in ["repository:", "tag:", "asset:", "sha256:", "path:"] {
                    assert!(step.contains(field), "missing release input {field}");
                }
                let digest = step
                    .split("sha256: ")
                    .nth(1)
                    .unwrap()
                    .lines()
                    .next()
                    .unwrap();
                assert_eq!(digest.len(), 64);
                assert!(digest.bytes().all(|byte| byte.is_ascii_hexdigit()));
            }
            if step.contains("name: Install the pinned OpenTofu CLI") {
                assert!(step.contains("--check") && !step.contains("curl "));
                assert!(step.find("--check").unwrap() < step.find("unzip ").unwrap());
                assert!(step.find("unzip ").unwrap() < step.find("GITHUB_PATH").unwrap());
            }
        }
        for required in [
            "GH_TOKEN: ${{ github.token }}",
            "max_attempts: 5",
            "retry_wait_seconds: 5",
            "timeout_seconds: 60",
            "--clobber",
            "inputs.sha256",
            "github.event_name == 'push' && github.ref == 'refs/heads/main'",
            "steps.linux.outcome == 'success' || steps.mac.outcome == 'success'",
        ] {
            assert!(
                action.contains(required),
                "missing acquisition boundary {required}"
            );
        }
        let restored = action.find("uses: actions/cache/restore@").unwrap();
        let downloaded = action.find("gh release download").unwrap();
        let checked = action.find("sha256sum --check").unwrap();
        let mac_checked = action.find("shasum -a 256 --check").unwrap();
        let published = action.find("uses: actions/cache/save@").unwrap();
        assert!(restored < downloaded && downloaded < checked && checked < published);
        assert!(mac_checked < published);
        assert!(!action.contains("continue_on_error: true"));
        let mac = ci_job("verify-mac-compatibility");
        let checked = mac.find("name: Verify the pinned Mac Bazel bytes").unwrap();
        let installed = mac
            .find("name: Install the pinned Mac Bazel executable")
            .unwrap();
        let invoked = mac
            .find("name: Compile and install the current verifier with Bazel")
            .unwrap();
        assert!(checked < installed && installed < invoked);
        assert!(
            ci_step(&mac, "Verify the pinned Mac Bazel bytes")
                .contains("f29ca3f3bf577eb1619aeeed401b64a10901c8da8031aaa4add54a4ad0e99e3a")
        );
    }

    #[test]
    fn single_file_verifier_archive_materializes_hard_links_without_restoring_outputs() -> Result<()>
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let scratch = tempfile::tempdir()?;
        let source = scratch.path().join("source");
        let destination = scratch.path().join("destination");
        let verifier = "build-out/bin/xtask";
        let hashed = "build-out/tests/xtask-82a2d84eb585bdf5";
        let abi = "crates/worker/generated/roc_platform_abi.rs";
        fs::create_dir_all(source.join("build-out/tests"))?;
        fs::create_dir_all(source.join("build-out/bin"))?;
        fs::create_dir_all(source.join("artifacts"))?;
        fs::create_dir_all(destination.join("crates/worker/generated"))?;
        fs::write(source.join(hashed), b"current-run-verifier")?;
        fs::set_permissions(source.join(hashed), fs::Permissions::from_mode(0o755))?;
        fs::hard_link(source.join(hashed), source.join(verifier))?;
        assert_eq!(fs::metadata(source.join(verifier))?.nlink(), 2);
        fs::write(source.join("artifacts/must-not-restore"), b"output")?;
        fs::write(destination.join(abi), b"original-checkout-abi")?;

        let full = scratch.path().join("preparation.tgz");
        assert!(
            Command::new("tar")
                .env("COPYFILE_DISABLE", "1")
                .arg("-czf")
                .arg(&full)
                .arg("-C")
                .arg(&source)
                .args([hashed, verifier, "artifacts"])
                .status()?
                .success()
        );
        let mut full = tar::Archive::new(flate2::read::GzDecoder::new(fs::File::open(full)?));
        let linked = full
            .entries()?
            .find_map(|entry| {
                let entry = entry.ok()?;
                (entry.path().ok()?.as_ref() == Path::new(verifier))
                    .then(|| entry.header().entry_type())
            })
            .context("verifier archive entry")?;
        assert!(
            linked.is_hard_link(),
            "fixture must reproduce a transported hard link"
        );

        let single = scratch.path().join("day2-linux-verifier.tgz");
        assert!(
            Command::new("tar")
                .env("COPYFILE_DISABLE", "1")
                .arg("-czf")
                .arg(&single)
                .arg("-C")
                .arg(&source)
                .arg(verifier)
                .status()?
                .success()
        );
        let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(fs::File::open(&single)?));
        let entries = archive.entries()?.collect::<std::io::Result<Vec<_>>>()?;
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].path()?.as_ref(), Path::new(verifier));
        assert!(entries[0].header().entry_type().is_file());
        assert!(
            Command::new("tar")
                .env("COPYFILE_DISABLE", "1")
                .arg("-xzf")
                .arg(&single)
                .arg("-C")
                .arg(&destination)
                .arg(verifier)
                .status()?
                .success()
        );
        assert_eq!(
            fs::read(destination.join(verifier))?,
            b"current-run-verifier"
        );
        assert_ne!(
            fs::metadata(destination.join(verifier))?
                .permissions()
                .mode()
                & 0o111,
            0
        );
        assert!(!destination.join(hashed).exists());
        assert!(!destination.join("artifacts").exists());
        assert_eq!(fs::read(destination.join(abi))?, b"original-checkout-abi");
        Ok(())
    }

    #[test]
    fn linux_release_and_mac_developer_workflows_are_independent() -> Result<()> {
        let ci = include_str!("../../../.github/workflows/ci.yml");
        let mac = include_str!("../../../.github/workflows/mac-compatibility.yml");
        assert!(!ci.contains("runs-on: macos") && !ci.contains("verify-mac-compatibility"));
        assert!(ci.contains("  merge_group:"));
        assert!(
            !mac.contains("merge_group")
                && !mac.contains("verify-queue-receipt")
                && !mac.contains("needs.verify.result")
        );
        for event in ["  push:", "  pull_request:", "  workflow_dispatch:"] {
            assert!(mac.contains(event));
        }
        assert!(mac.contains("needs: [mac-secrets, mac-dependencies]"));
        assert!(mac.contains("steps: *mac_verification_steps"));
        assert!(ci_job("verify").contains(
            "needs: [secrets, dependencies, verify-queue-receipt, verify-prepare, verify-shards]"
        ));
        assert_eq!(recipe_scope("verify-compose")?, "linux");
        let linux: BTreeSet<_> = required_steps("linux")?.into_iter().collect();
        let all: BTreeSet<_> = required_steps("all")?.into_iter().collect();
        assert_eq!(
            all.difference(&linux).copied().collect::<Vec<_>>(),
            ["test-installation-build", "test-isolated-build"]
        );
        let directory = tempfile::tempdir()?;
        let passed = linux.into_iter().map(String::from).collect();
        assert!(
            receipt(
                directory.path(),
                "all",
                &BTreeMap::new(),
                &passed,
                "snapshot",
                &BTreeMap::new(),
                0
            )
            .unwrap_err()
            .to_string()
            .contains("incomplete verification receipt")
        );
        Ok(())
    }

    #[test]
    fn source_archive_fallback_stays_host_partitioned_and_outside_compiler_outputs() {
        for name in [
            "verify-queue-receipt",
            "verify-prepare-parts",
            "verify-prepare",
            "verify-shards",
            "verify",
            "verification-diagnostics",
            "verify-mac-compatibility",
        ] {
            let job = ci_job(name);
            let restore = ci_step(&job, "Restore checksum-addressed Bazel source downloads");
            assert!(restore.contains("path: ~/.cache/bazel-repo/content_addressable"));
            assert!(restore.contains("key: day2-bazel-downloads-v1-${{ runner.os }}-${{ runner.arch }}-${{ hashFiles('.bazelversion', 'MODULE.bazel', 'MODULE.bazel.lock', 'Cargo.lock') }}"));
            assert!(restore.contains("restore-keys: |\n            day2-bazel-downloads-v1-${{ runner.os }}-${{ runner.arch }}-"));
            assert!(restore.contains("continue-on-error: true"));
            assert!(!restore.contains("bazel-disk") && !restore.contains("build-out/"));
            assert!(
                job.find("Restore checksum-addressed Bazel source downloads")
                    .unwrap()
                    < job.find("//crates/xtask:xtask").unwrap()
            );
        }
    }

    #[test]
    fn remote_bazel_cache_cannot_publish_shared_pr_outputs_or_skip_fresh_mac_checks() {
        let job = ci_job("verify-mac-compatibility");
        let cache = ci_step(&job, "Restore Bazel compilation and repository caches");
        assert!(cache.contains("disk-cache: false"));
        let actions = ci_step(&job, "Restore source-keyed compiled actions");
        assert!(actions.contains("path: ~/.cache/bazel-disk"));
        assert!(actions.contains("lookup-only: ${{ inputs.compilation_cache == 'empty' }}"));
        assert!(
            actions.contains("-${{ github.sha }}")
                && !actions.contains("github.run_id")
                && !actions.contains("github.run_attempt")
        );
        let native_at = job
            .find("      - run: build-out/bin/xtask verify-mac\n")
            .unwrap();
        let publish_at = job
            .find("      - name: Publish shared Mac compiler actions on main\n")
            .unwrap();
        assert!(native_at < publish_at);
        let publish = ci_step(&job, "Publish shared Mac compiler actions on main");
        assert!(publish.contains("path: ~/.cache/bazel-disk"));
        assert!(publish.contains("key: ${{ steps.bazel_actions.outputs.cache-primary-key }}"));
        assert!(!publish.contains("always()") && !publish.contains("artifacts/"));
        assert!(publish.contains("github.event_name == 'push' && github.ref == 'refs/heads/main'"));
        let main = ci_job("verify-queue-receipt");
        assert!(main.contains("github.event_name == 'push' && github.ref == 'refs/heads/main'"));
        let bootstrap = ci_step(&main, "Publish completed Linux bootstrap actions");
        assert!(bootstrap.contains("path: ~/.cache/bazel-disk"));
        assert!(bootstrap.contains("key: ${{ steps.bazel_actions.outputs.cache-primary-key }}"));
        for consumer in [
            "verify-prepare",
            "verify-shards",
            "verify",
            "verify-queue-receipt",
        ] {
            assert!(
                !ci_job(consumer)
                    .contains("Persist newly compiled actions under the captured source key")
            );
        }
        assert!(
            !ci_job("verify-prepare-parts")
                .contains("Persist newly compiled actions under the captured source key")
        );
        for consumer in ["verify-prepare", "verify-shards", "verify"] {
            assert!(consumer_compiler_cache_flow(&ci_job(consumer)));
        }
        let publisher = ci_job("publish-linux-actions");
        assert!(
            publisher.contains("github.event_name == 'push' && github.ref == 'refs/heads/main'")
        );
        assert!(publisher.contains("needs.verify.result == 'success'"));
        let admitted = "needs.verify-queue-receipt.result == 'success' && needs.verify-queue-receipt.outputs.reused == 'true'";
        assert!(main.contains("cache_run: ${{ steps.admit.outputs.run }}"));
        assert!(main.contains("cache_attempt: ${{ steps.admit.outputs.attempt }}"));
        for origin in ["DAY2_CACHE_ORIGIN_RUN:", "DAY2_CACHE_ORIGIN_ATTEMPT:"] {
            let selected = publisher
                .lines()
                .find(|line| line.contains(origin))
                .unwrap();
            assert!(selected.contains(admitted));
            assert!(selected.contains("|| github.run_"));
            assert!(!ci_job("verify").contains(origin));
            assert!(!ci_job("verify-shards").contains(origin));
        }
        assert!(
            !ci_job("verify-queue-receipt")
                .contains("Restore compiled actions from this run preparation only")
        );
        assert!(cache.contains("github.event_name == 'push' && github.ref == 'refs/heads/main'"));
        assert!(!cache.contains("merge_group"));
        assert!(cache.contains(
            "github.event_name == 'pull_request' && startsWith(github.ref, 'refs/pull/')"
        ));
        assert!(!cache.contains("github.event_name != 'pull_request'"));
        let native = job
            .split_once("      - run: build-out/bin/xtask verify-mac\n")
            .expect("fresh native Mac recipe remains mandatory")
            .1;
        assert!(native.starts_with("        id: native_preparation\n"));
        let native = native.split("\n      - ").next().unwrap();
        assert!(
            !native.contains("        if:"),
            "native checks cannot depend on cache status"
        );
        assert!(!job.contains("rust-cache@") && !job.contains("sccache-action@"));
        assert!(include_str!("../../../.bazelrc").contains("test --cache_test_results=no"));
    }

    #[test]
    fn compiler_archives_are_reserved_for_post_gate_main_publication() {
        let producer = ci_job("verify-prepare-parts");
        assert!(!producer.contains("Archive current verifier bootstrap compiler actions"));
        assert!(!producer.contains("Retain current verifier bootstrap compiler actions"));
        let full = "Archive completed Linux test compiler actions";
        let upload = "Retain Linux compiler actions for trusted main publication";
        assert!(producer.find("id: native_preparation").unwrap() < producer.find(full).unwrap());
        assert!(producer.find(full).unwrap() < producer.find(upload).unwrap());
        assert!(ci_step(&producer, full).contains("tar -I 'gzip -1'"));
        let retained = ci_step(&producer, upload);
        assert!(retained.contains("steps.linux_actions_archive.outcome == 'success'"));
        assert!(retained.contains(
            "name: day2-bazel-linux-actions-${{ github.run_id }}-${{ github.run_attempt }}"
        ));
        assert!(retained.contains("if-no-files-found: error"));
        let publisher = ci_job("publish-linux-actions");
        assert!(publisher.contains("needs: [verify, verify-queue-receipt, verify-prepare-parts]"));
        assert!(publisher.contains("needs.verify.result == 'success'"));
        assert!(
            publisher.contains("github.event_name == 'push' && github.ref == 'refs/heads/main'")
        );
        assert!(publisher.contains("name: day2-bazel-linux-actions-${{ env.DAY2_CACHE_ORIGIN_RUN }}-${{ env.DAY2_CACHE_ORIGIN_ATTEMPT }}"));
        for consumer in ["verify-prepare", "verify-shards", "verify"] {
            assert!(consumer_compiler_cache_flow(&ci_job(consumer)));
            assert!(!ci_job(consumer).contains("day2-bazel-linux-actions-"));
        }
        assert!(
            !include_str!("../../../.github/workflows/ci.yml")
                .contains("day2-bazel-linux-bootstrap-actions")
        );
    }

    #[test]
    fn mac_allocation_retry_uses_api_eligibility_not_scheduler_result_or_guard_success() {
        let guard = ci_job("admit-mac-acquisition-retry");
        assert!(guard.contains("if: ${{ !cancelled() }}"));
        assert!(!guard.contains("needs.verify-mac-compatibility.result"));
        assert!(guard.contains("admitted: ${{ steps.admit.outputs.admitted }}"));
        for fact in [
            ".run_id == ${{ github.run_id }}",
            ".run_attempt == ${{ github.run_attempt }}",
            ".head_sha == ",
            ".labels == [\"macos-15\"]",
            ".status == \"completed\"",
            ".conclusion == \"cancelled\"",
            ".runner_id == 0",
            ".runner_name == \"\"",
            "(.steps | length) == 0",
            "then \"admitted=true\"",
            "then \"admitted=false\"",
            ">> \"$GITHUB_OUTPUT\"",
        ] {
            assert!(guard.contains(fact), "{fact}");
        }
        let retry = ci_job("retry-mac-compatibility");
        assert!(retry.contains("!cancelled()"));
        assert!(retry.contains("needs.admit-mac-acquisition-retry.outputs.admitted == 'true'"));
        assert!(!retry.contains("outputs.admitted == 'success'"));
        assert!(retry.contains("steps: *mac_verification_steps"));
    }

    #[test]
    fn linux_context_requires_private_finite_native_compiler_limits() -> Result<()> {
        let standard = LinuxContext::Standard;
        let preparation = LinuxContext::TestPreparation;
        validate_linux_context(standard, "verify-shards", "0::/\n", "6442450944\n", "0")?;
        validate_linux_context(standard, "verify", "0::/\n", "6442450944\n", "0")?;
        validate_linux_context(
            preparation,
            "verify-prepare-parts",
            "0::/\n",
            "10737418240\n",
            "0",
        )?;
        for (purpose, job, memory) in [
            (standard, "verify-shards", "10737418240"),
            (standard, "verify-prepare-parts", "6442450945"),
            (preparation, "verify-prepare-parts", "10737418241"),
            (preparation, "verify-shards", "6442450944"),
            (standard, "unknown", "6442450944"),
            (standard, "verification-diagnostics", "6442450944"),
            (standard, "verify", "10737418240"),
            (preparation, "verify", "6442450944"),
        ] {
            assert!(validate_linux_context(purpose, job, "0::/", memory, "0").is_err());
        }
        for (group, memory) in [
            ("0::/host/job", "6442450944"),
            ("0::/", "max"),
            ("0::/", "0"),
            ("0::/", "-1"),
        ] {
            for purpose in [standard, preparation] {
                let result =
                    validate_linux_context(purpose, "verify-prepare-parts", group, memory, "0");
                assert!(result.is_err());
            }
        }
        for swap in ["max", "1", "-1", "", "00", "+0", "-0", "0x0"] {
            let result = validate_linux_context(
                preparation,
                "verify-prepare-parts",
                "0::/",
                "10737418240",
                swap,
            );
            assert!(result.is_err());
        }
        for value in ["", "8", "runtime", "test-preparation extra"] {
            assert!(LinuxContext::parse(value).is_err());
        }
        LinuxContext::parse("standard")?;
        LinuxContext::parse("test-preparation")?;
        Ok(())
    }

    #[test]
    fn linux_swap_preflight_fails_closed_before_work_without_replacing_native_admission() {
        for name in [
            "verify-prepare-parts",
            "verify-prepare",
            "verify-shards",
            "verify",
        ] {
            let job = ci_job(name);
            let preflight_name = "Require zero swap before compiler bootstrap";
            let preflight = ci_step(&job, preflight_name);
            assert!(preflight.contains("id: linux_swap_preflight"));
            assert!(preflight.contains("timeout-minutes: 1"));
            assert!(preflight.contains("run: grep -Fxq 0 /sys/fs/cgroup/memory.swap.max"));
            assert!(!preflight.contains("continue-on-error") && !preflight.contains("        if:"));
            assert_eq!(job.matches("id: linux_swap_preflight").count(), 1);
            assert!(
                job.find(preflight_name).unwrap()
                    < job
                        .find("Download the pinned Linux Bazel executable")
                        .unwrap()
            );
            assert!(
                job.find(preflight_name).unwrap()
                    < job.find("Restore source-keyed compiled actions").unwrap()
            );
            let admission = ci_step(
                &job,
                "Establish the mandatory bounded native Linux compiler context",
            );
            assert!(admission.contains("run: build-out/bin/xtask verify-linux-context"));
            assert!(!admission.contains("continue-on-error"));
        }
    }

    #[test]
    fn linux_context_swap_refusal_reports_bounded_current_quotas() {
        for (purpose, memory, swap) in [
            (LinuxContext::Standard, "4096\n", "max\n"),
            (LinuxContext::TestPreparation, "10737418240\n", "1048576\n"),
        ] {
            let error =
                validate_linux_context(purpose, "verify-prepare-parts", "0::/", memory, swap)
                    .unwrap_err()
                    .to_string();
            assert!(error.contains("Linux CI compiler swap must remain disabled"));
            assert!(error.contains(&format!("memory.swap.max={};", swap.trim())));
            assert!(error.contains(&format!("memory.max={};", memory.trim())));
            assert!(error.contains(&format!("purpose={}", purpose.name())));
        }
        for invalid in ["invalid\nquota".to_owned(), "9".repeat(21)] {
            let error = validate_linux_context(
                LinuxContext::Standard,
                "verify-shards",
                "0::/",
                &invalid,
                &invalid,
            )
            .unwrap_err()
            .to_string();
            assert!(error.contains("memory.swap.max=<invalid>; memory.max=<invalid>"));
            assert!(!error.contains(&invalid));
            assert!(!error.contains('\n'));
            assert!(error.len() < 256);
        }
    }

    #[test]
    fn only_test_preparation_uses_existing_runner_memory_headroom() {
        let preparation = ci_job("verify-prepare-parts");
        assert!(preparation.contains("--memory=${{ matrix.part == 'tests' && '10g' || '6g' }}"));
        assert!(
            preparation.contains("--memory-swap=${{ matrix.part == 'tests' && '10g' || '6g' }}")
        );
        assert!(preparation.contains(
            "verify-linux-context ${{ matrix.part == 'tests' && 'test-preparation' || 'standard' }}"
        ));
        for name in ["verify-prepare", "verify-shards", "verify"] {
            let job = ci_job(name);
            assert!(job.contains("--memory=6g --memory-swap=6g"));
            assert!(job.contains("verify-linux-context standard"));
            assert!(!job.contains("verify-linux-context test-preparation"));
        }
    }

    #[test]
    fn full_gate_filters_keep_the_same_package_and_target_graph() -> Result<()> {
        let expected = test_selection("workspace-runtime")?;
        assert!(expected.packages.contains(&"day2"));
        assert!(expected.packages.contains(&"day2-control"));
        assert!(expected.targets.is_empty());
        for suite in ["parallel-runtime", "isolated-build", "installation-build"] {
            let selection = test_selection(suite)?;
            assert_eq!(selection.packages, expected.packages, "{suite}");
            assert_eq!(selection.targets, expected.targets, "{suite}");
        }
        assert!(test_selection("unknown").is_err());
        Ok(())
    }

    #[test]
    fn test_campaign_budget_defaults_and_aggregate_override_are_bounded() -> Result<()> {
        for suite in [
            "fast-libraries",
            "all-runtime",
            "workspace-runtime",
            "parallel-runtime",
            "libraries",
            "control",
            "reports-runtime",
            "isolated-build",
            "installation-build",
        ] {
            let campaign: TestCampaign = serde_json::from_value(json!({"suite":suite}))?;
            assert_eq!(campaign.budget()?.as_secs(), 600);
        }
        for (suite, seconds) in [
            ("fast-libraries", 1),
            ("fast-libraries", 600),
            ("fast-libraries", 900),
            ("all-runtime", 3600),
            ("all-runtime", 9000),
            ("workspace-runtime", 12600),
            ("workspace-day2", 12600),
            ("workspace-day2-runtime", 12600),
            ("workspace-control", 12600),
            ("workspace-other", 12600),
            ("control", 3600),
            ("libraries", 600),
            ("control", 1),
            ("isolated-build", 1),
            ("isolated-build", 1800),
            ("installation-build", 1),
            ("installation-build", 1800),
        ] {
            let campaign: TestCampaign =
                serde_json::from_value(json!({"suite":suite,"budget_seconds":seconds}))?;
            assert_eq!(campaign.budget()?.as_secs(), seconds);
        }
        for (suite, seconds) in [
            ("fast-libraries", 0),
            ("fast-libraries", 901),
            ("fast-libraries", u64::MAX),
            ("all-runtime", 0),
            ("all-runtime", 9001),
            ("all-runtime", u64::MAX),
            ("workspace-runtime", 0),
            ("workspace-runtime", 12601),
            ("workspace-day2", 12601),
            ("workspace-day2-runtime", 12601),
            ("workspace-control", 12601),
            ("workspace-other", 12601),
            ("workspace-runtime", u64::MAX),
            ("libraries", 0),
            ("libraries", 601),
            ("control", 0),
            ("control", 3601),
            ("control", u64::MAX),
            ("reports-runtime", 2400),
            ("isolated-build", 0),
            ("isolated-build", 1801),
            ("isolated-build", u64::MAX),
            ("installation-build", 0),
            ("installation-build", 1801),
            ("installation-build", u64::MAX),
        ] {
            let campaign: TestCampaign =
                serde_json::from_value(json!({"suite":suite,"budget_seconds":seconds}))?;
            assert!(campaign.budget().is_err(), "{suite}: {seconds}");
        }
        Ok(())
    }

    #[test]
    fn test_campaign_arguments_require_numeric_budget_and_exact_fields() {
        for input in [
            r#"{"suite":"all-runtime","budget_seconds":"2400"}"#,
            r#"{"suite":"all-runtime","budget_seconds":null}"#,
            r#"{"suite":"all-runtime","budget_seconds":2400.0}"#,
            r#"{"suite":"all-runtime","budget_seconds":-1}"#,
            r#"{"suite":"all-runtime","budget_seconds":true}"#,
            r#"{"suite":"all-runtime","budget_seconds":600,"budget_seconds":2400}"#,
            r#"{"suite":"all-runtime","budget_seconds":2400,"args":[]}"#,
            r#"{"budget_seconds":2400}"#,
        ] {
            assert!(
                serde_json::from_str::<TestCampaign>(input).is_err(),
                "{input}"
            );
        }
    }

    #[test]
    fn full_receipt_requires_each_conformance_build_and_all_runtime_tests() -> Result<()> {
        let required = required_steps("all")?;
        for obligation in [
            "build-delegation",
            "build-credential-metadata",
            "build-credential-selectable",
            "build-restore-native",
            "build-connection-declaration",
            "build-oauth-calendar",
            "build-oauth-gitlab",
            "build-redirect",
            "build-relational",
            "build-lifecycle",
            "build-verification-actors",
            "build-verification-setup",
            "build-collection",
            "build-relational-next",
            "build-http",
            "build-reports-probe",
            "build-reports-search",
            "build-audiences",
            "build-owned-probe",
            "build-repeated-field",
            "build-chart-live",
            "build-slack-dashboard",
            "build-vendor-intake",
            "browser-navigation",
            "test-workspace-runtime",
            "test-parallel-runtime",
        ] {
            assert!(required.contains(&obligation));
        }
        for omitted in &required {
            let directory = tempfile::tempdir()?;
            let passed = required
                .iter()
                .filter(|step| *step != omitted)
                .map(|step| (*step).into())
                .collect();
            let error = receipt(
                directory.path(),
                "all",
                &BTreeMap::new(),
                &passed,
                "snapshot",
                &BTreeMap::new(),
                0,
            )
            .unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("incomplete verification receipt"),
                "{omitted}: {error}"
            );
            assert!(
                !directory
                    .path()
                    .join("artifacts/verification.json")
                    .exists()
            );
        }
        Ok(())
    }

    #[test]
    fn passing_step_names_without_built_artifacts_cannot_issue_a_receipt() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let passed = required_steps("all")?
            .iter()
            .map(|step| (*step).into())
            .collect();
        let error = receipt(
            directory.path(),
            "all",
            &BTreeMap::new(),
            &passed,
            "snapshot",
            &BTreeMap::new(),
            0,
        )
        .unwrap_err();
        assert!(error.to_string().contains("missing verified fixture"));
        assert!(
            !directory
                .path()
                .join("artifacts/verification.json")
                .exists()
        );
        Ok(())
    }

    #[test]
    fn full_receipt_requires_and_pins_lifecycle_redirect_and_verification_actor_artifacts()
    -> Result<()> {
        let directory = tempfile::tempdir()?;
        fs::create_dir_all(directory.path().join("artifacts"))?;
        let required = required_steps("all")?;
        let passed = required.iter().map(|step| (*step).into()).collect();
        let mut fixtures: BTreeMap<String, PathBuf> = required
            .iter()
            .enumerate()
            .filter_map(|(index, step)| {
                step.strip_prefix("build-")
                    .map(|name| (name.into(), PathBuf::from(format!("{index:064x}"))))
            })
            .collect();
        let redirect = "d".repeat(64);
        let lifecycle = "e".repeat(64);
        let verification_actors = "f".repeat(64);
        fixtures.insert("redirect".into(), PathBuf::from(&redirect));
        fixtures.insert("lifecycle".into(), PathBuf::from(&lifecycle));
        fixtures.insert(
            "verification-actors".into(),
            PathBuf::from(&verification_actors),
        );
        let path = directory.path().join("artifacts/verification.json");
        for name in ["redirect", "lifecycle", "verification-actors"] {
            let mut missing = fixtures.clone();
            missing.remove(name);
            let error = receipt(
                directory.path(),
                "all",
                &missing,
                &passed,
                "snapshot",
                &BTreeMap::new(),
                0,
            )
            .unwrap_err();
            assert_eq!(
                error.to_string(),
                format!("missing verified fixture: {name}")
            );
            assert!(!path.exists());
        }
        receipt(
            directory.path(),
            "all",
            &fixtures,
            &passed,
            "snapshot",
            &BTreeMap::new(),
            0,
        )?;
        let report: serde_json::Value = serde_json::from_slice(&fs::read(path)?)?;
        assert_eq!(report["redirect"], format!("sha256:{redirect}"));
        assert_eq!(report["lifecycle"], format!("sha256:{lifecycle}"));
        assert_eq!(
            report["verification_actors"],
            format!("sha256:{verification_actors}")
        );
        Ok(())
    }

    #[test]
    fn fast_receipt_requires_only_the_short_feedback_gate() -> Result<()> {
        assert_eq!(
            required_steps("fast")?,
            &["format-all", "lint", "test-fast-libraries"]
        );
        let directory = tempfile::tempdir()?;
        fs::create_dir(directory.path().join("artifacts"))?;
        let passed = required_steps("fast")?
            .iter()
            .map(|step| (*step).into())
            .collect();
        let timings = BTreeMap::from([
            ("format-all".into(), 11),
            ("lint".into(), 22),
            ("test-fast-libraries".into(), 33),
        ]);
        receipt(
            directory.path(),
            "fast",
            &BTreeMap::new(),
            &passed,
            "snapshot",
            &timings,
            66,
        )?;
        let report: serde_json::Value = day2::json::decode(&fs::read(
            directory.path().join("artifacts/fast-verification.json"),
        )?)?;
        assert_eq!(report["input_snapshot"], "snapshot");
        assert_eq!(report["timings_ms"]["total"], 66);
        assert_eq!(report["timings_ms"]["steps"]["lint"], 22);
        Ok(())
    }
}

#[cfg(test)]
mod fixture_cache_tests {
    use super::*;

    #[test]
    fn imported_fixture_oracles_keep_whole_snapshot_admission() {
        assert!(reusable_fixture_snapshot(false, "old", "current"));
        assert!(reusable_fixture_snapshot(true, "current", "current"));
        assert!(!reusable_fixture_snapshot(true, "old", "current"));
    }

    #[test]
    fn cache_artifact_identity_cannot_select_paths_or_noncanonical_digests() -> Result<()> {
        let root = tempfile::tempdir()?;
        for artifact in [
            "../worker",
            "sha256:../worker",
            "sha256:abc",
            "worker",
            "sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ] {
            assert!(cached_fixture(root.path(), artifact).is_err());
        }
        assert!(cached_fixture(root.path(), &digest(b"missing artifact"))?.is_none());
        Ok(())
    }
}
