//! Platform-owned local fixtures and deterministic command campaigns. App modules
//! return pure values; only the ordinary command runtime can apply them.
use crate::{
    artifact::{AppBinding, Instance, LoadedArtifact},
    authority::{Mode, OperationPolicy, Policy},
    properties,
    store::{Fault, Runtime},
    worker::Worker,
};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

pub const ACTOR: &str = "developer";
pub const DEFAULT_SEED: u64 = 0xDA72_2026;
pub const DEFAULT_CASES: u64 = 16;
const MAX_STEPS: usize = 256;
const VERIFICATION_TIME: i64 = 1_700_000_000;
/// A verification campaign's error phase starts no earlier than this long after
/// its epoch, so repeated verification evidence keeps the same error-case times.
const ERROR_PHASE_OFFSET_SECONDS: i64 = 100_000;

#[cfg(test)]
#[path = "development/verification_failure_tests.rs"]
mod verification_failure_tests;

/// Non-interactive invocation and provider-fixture time. Verification uses a
/// repeatable epoch; local serving uses the runtime clock for fresh providers.
/// Interactive credential confirmations always use the runtime clock.
///
/// Non-interactive error cases run after the latest recorded success step,
/// interactive successes included, one second apart. Verification starts them
/// at a fixed offset from its epoch. A local campaign starts them at the current
/// runtime clock, or just after a success step that ran ahead of it. Interactive
/// failures instead use the runtime clock and explicit disposable confirmation,
/// just like interactive successes; synthetic error-phase time cannot mint or
/// extend that confirmation.
#[derive(Clone, Copy)]
pub enum CampaignTime {
    Verification,
    Local,
}

impl CampaignTime {
    fn start(self, runtime: &Runtime) -> Result<i64> {
        match self {
            Self::Verification => Ok(VERIFICATION_TIME),
            Self::Local => Ok(runtime.host().now_ms()?.div_euclid(1000)),
        }
    }

    fn error_phase_start(
        self,
        runtime: &Runtime,
        provider_clock: i64,
        latest_success: Option<i64>,
    ) -> Result<i64> {
        let floor = match self {
            Self::Verification => provider_clock + ERROR_PHASE_OFFSET_SECONDS,
            Self::Local => runtime.host().now_ms()?.div_euclid(1000),
        };
        Ok(after_latest_success(floor, latest_success))
    }
}

fn after_latest_success(floor: i64, latest_success: Option<i64>) -> i64 {
    latest_success.map_or(floor, |latest| floor.max(latest.saturating_add(1)))
}

/// A selected callee's checked example, used only by disposable verification.
/// The target and schema pin also authorize the caller's simulated read.
#[derive(Clone, Debug)]
pub struct ImportedQueryFixture {
    pub kind: crate::operation_contract::Kind,
    pub app: String,
    pub operation: String,
    pub schema_digest: String,
    pub request: String,
    pub response: String,
}

pub fn imported_query_fixtures(
    instance_path: &Path,
    imports: &crate::instance_catalog::ImportedContracts,
) -> Result<Vec<ImportedQueryFixture>> {
    let instance_path = instance_path.canonicalize()?;
    let instance = Instance::load(&instance_path)?;
    let parent = instance_path.parent().context("instance directory")?;
    let mut fixtures = Vec::new();
    for (operation, package) in &imports.operations {
        let app = instance
            .apps
            .keys()
            .find(|name| operation.starts_with(&format!("{name}.")))
            .context("imported query app is not selected")?;
        let selected = &instance.apps[app];
        let artifact = LoadedArtifact::load(&parent.join(&selected.artifact))?;
        ensure!(
            artifact.contract().namespace == *app,
            "imported query namespace changed"
        );
        let export = artifact
            .contract()
            .export_manifest
            .as_ref()
            .and_then(|manifest| manifest.exports.get(operation))
            .context("imported query is not exported")?;
        ensure!(export == package, "imported query contract changed");
        let definition = artifact
            .contract()
            .app_contract
            .as_ref()
            .context("imported query definitions missing")?
            .operations
            .get(operation)
            .context("imported query definition missing")?;
        fixtures.push(ImportedQueryFixture {
            kind: package.operation.kind.clone(),
            app: app.clone(),
            operation: operation.clone(),
            schema_digest: crate::delegation::schema_digest_for_artifact(&artifact, operation)?,
            request: definition.request_example.clone(),
            response: definition.response_example.clone(),
        });
    }
    Ok(fixtures)
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StepKind {
    Command,
    Generated,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Step {
    pub kind: StepKind,
    pub operation: String,
    pub payload: String,
}

impl Step {
    fn operation(&self) -> &str {
        &self.operation
    }

    fn command(operation: impl Into<String>, input: impl Into<String>) -> Self {
        Self {
            kind: StepKind::Command,
            operation: operation.into(),
            payload: input.into(),
        }
    }

    fn input(&self) -> Option<&str> {
        (self.kind == StepKind::Command).then_some(self.payload.as_str())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Example {
    pub name: String,
    pub steps: Vec<Step>,
    pub error: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sample {
    pub generator: String,
    pub operation: String,
    pub seed: String,
    pub input: String,
    pub error: String,
}

fn exchange(artifact: &LoadedArtifact, request: &str) -> Result<Vec<u8>> {
    let executable = artifact.materialize_worker()?;
    Worker::start(&executable)?.exchange(request.as_bytes())
}

struct VerificationInvocation<'a> {
    actor: &'a str,
    input: &'a str,
    seed: u64,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
enum VerificationAction {
    Input,
    Check,
    ErrorInput,
}

impl VerificationAction {
    fn parse(value: &str) -> Result<Self> {
        match value {
            "input" => Ok(Self::Input),
            "check" => Ok(Self::Check),
            "error-input" => Ok(Self::ErrorInput),
            _ => bail!("unknown verification action"),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Input => "input",
            Self::Check => "check",
            Self::ErrorInput => "error-input",
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum VerificationStage {
    Callback,
    GeneratedInput,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct VerificationRequest {
    action: VerificationAction,
    operation: String,
    snapshot: String,
    before: String,
    output: String,
    seed: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct VerificationFailure {
    format: u32,
    artifact: String,
    request: VerificationRequest,
    stage: VerificationStage,
    responses: Vec<String>,
    error: String,
    generated_input: Option<String>,
}

fn verification_snapshot_context(
    snapshot: &Value,
    invocation: &VerificationInvocation<'_>,
) -> Result<String> {
    let mut snapshot = snapshot.clone();
    let fields = snapshot
        .as_object_mut()
        .context("verification snapshot object required")?;
    ensure!(!invocation.actor.is_empty(), "verification actor required");
    fields.insert(
        "verification".into(),
        json!({"actor": invocation.actor, "input": invocation.input}),
    );
    let encoded = snapshot.to_string();
    ensure!(
        encoded.len() <= crate::artifact::VerificationLimits::QUALIFIED.snapshot_bytes,
        "verification_snapshot_byte_budget"
    );
    Ok(encoded)
}

fn verification_request(
    action: &str,
    operation: &str,
    snapshot: &Value,
    before: &Value,
    output: &Value,
    invocation: &VerificationInvocation<'_>,
) -> Result<VerificationRequest> {
    Ok(VerificationRequest {
        action: VerificationAction::parse(action)?,
        operation: operation.into(),
        snapshot: verification_snapshot_context(snapshot, invocation)?,
        before: verification_snapshot_context(before, invocation)?,
        output: output.to_string(),
        seed: invocation.seed,
    })
}

fn verification(
    artifact: &LoadedArtifact,
    action: &str,
    operation: &str,
    snapshot: &Value,
    before: &Value,
    output: &Value,
    invocation: VerificationInvocation<'_>,
) -> Result<String> {
    let request = verification_request(action, operation, snapshot, before, output, &invocation)?;
    verification_captured(artifact, request, None, VerificationStage::Callback)
}

fn verification_captured(
    artifact: &LoadedArtifact,
    request: VerificationRequest,
    evidence_dir: Option<&Path>,
    stage: VerificationStage,
) -> Result<String> {
    let frame = format!("verify:{}", serde_json::to_string(&request)?);
    let (result, responses, generated_input) =
        observe_verification(artifact, &request, stage, || {
            properties::exchange_verification(artifact, frame.as_bytes())
        });
    if let (Err(error), Some(directory)) = (&result, evidence_dir) {
        let path = save_verification_failure(
            directory,
            &VerificationFailure {
                format: 1,
                artifact: artifact.id().to_owned(),
                request,
                stage,
                responses,
                error: format!("{error:#}"),
                generated_input,
            },
        )
        .with_context(|| format!("{error:#}; could not retain verification evidence"))?;
        let quote = |value: &str| format!("'{}'", value.replace('\'', "'\\''"));
        let command = format!(
            "build-out/bin/day2 replay-verification {} {}",
            quote(&artifact.directory().to_string_lossy()),
            quote(&path.to_string_lossy()),
        );
        bail!(
            "{error:#}; verification evidence: {}; replay: {command}",
            path.display()
        );
    }
    result
}

fn observe_verification(
    artifact: &LoadedArtifact,
    request: &VerificationRequest,
    stage: VerificationStage,
    mut call: impl FnMut() -> Result<Vec<u8>>,
) -> (Result<String>, Vec<String>, Option<String>) {
    let mut responses = Vec::new();
    let result = verification_reply(&request.operation, request.action.name(), || {
        let bytes = call()?;
        // The complete request reproduces output; fingerprints retain both
        // observations without copying two potentially large worker replies.
        responses.push(crate::digest(&bytes));
        Ok(bytes)
    });
    let generated_input = if stage == VerificationStage::GeneratedInput {
        result.as_ref().ok().cloned()
    } else {
        None
    };
    let result = result.and_then(|value| {
        if stage == VerificationStage::GeneratedInput {
            ensure!(
                request.action == VerificationAction::Input,
                "invalid generation stage"
            );
            validate_step(artifact, &request.operation, &value)?;
        }
        Ok(value)
    });
    (result, responses, generated_input)
}

fn validate_verification_request(
    artifact: &LoadedArtifact,
    request: &VerificationRequest,
) -> Result<()> {
    ensure!(
        matches!(
            request.action,
            VerificationAction::Input | VerificationAction::Check
        ),
        "unsupported saved verification action"
    );
    let operation = artifact.route(&request.operation)?;
    ensure!(
        operation.name == request.operation
            && matches!(operation.kind.as_str(), "command" | "query"),
        "unregistered verification operation"
    );
    let mut context = None;
    for snapshot in [&request.snapshot, &request.before] {
        ensure!(
            snapshot.len() <= artifact.contract().verification_limits.snapshot_bytes,
            "verification snapshot byte budget"
        );
        let value: Value = serde_json::from_str(snapshot)?;
        let verification = value
            .get("verification")
            .context("verification context missing")?;
        ensure!(
            verification["actor"]
                .as_str()
                .is_some_and(|actor| !actor.is_empty())
                && verification["input"].is_string(),
            "invalid verification context"
        );
        if let Some(previous) = &context {
            ensure!(previous == verification, "verification contexts differ");
        }
        context = Some(verification.clone());
    }
    ensure!(
        request.output.len() <= artifact.contract().verification_limits.snapshot_bytes,
        "verification output byte budget"
    );
    let _: Value = serde_json::from_str(&request.output)?;
    ensure!(
        format!("verify:{}", serde_json::to_string(request)?).len()
            < properties::MAX_PROPERTY_FRAME,
        "verification request frame budget"
    );
    Ok(())
}

// A full admitted request and a returned invalid input, plus bounded diagnostics.
// Worker, snapshot, heap and deadline limits are unchanged.
const VERIFICATION_EVIDENCE_BYTES: usize = 2 * properties::MAX_PROPERTY_FRAME + 65_536;

fn validate_verification_observation(failure: &VerificationFailure) -> Result<()> {
    let metadata = serde_json::to_vec(&(
        &failure.artifact,
        failure.stage,
        &failure.responses,
        &failure.error,
    ))?;
    ensure!(
        !failure.error.is_empty()
            && metadata.len() <= 65_536
            && failure.responses.len() <= 2
            && failure.responses.iter().all(|hash| hash.len() == 71
                && hash
                    .strip_prefix("sha256:")
                    .is_some_and(|hex| hex.bytes().all(|byte| byte.is_ascii_hexdigit()))),
        "invalid verification observation"
    );
    ensure!(
        failure.stage != VerificationStage::GeneratedInput
            || failure.request.action == VerificationAction::Input,
        "invalid generation stage"
    );
    if let Some(input) = &failure.generated_input {
        ensure!(
            failure.stage == VerificationStage::GeneratedInput
                && failure.responses.len() == 2
                && failure.responses[0] == failure.responses[1]
                && serde_json::to_vec(input)?.len() < properties::MAX_PROPERTY_FRAME,
            "invalid generated input observation"
        );
    }
    Ok(())
}

fn save_verification_failure(directory: &Path, failure: &VerificationFailure) -> Result<PathBuf> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    validate_verification_observation(failure)?;
    let path = directory.join("verification-failure.json");
    fs::create_dir_all(directory)?;
    let bytes = serde_json::to_vec(failure)?;
    ensure!(
        bytes.len() <= VERIFICATION_EVIDENCE_BYTES,
        "verification evidence byte budget"
    );
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .context("verification evidence already exists or unavailable")?;
    file.write_all(&bytes)?;
    Ok(path)
}

fn replay_verification_with(
    artifact: &LoadedArtifact,
    path: &Path,
    mut call: impl FnMut(&[u8]) -> Result<Vec<u8>>,
) -> Result<()> {
    use std::{io::Read, os::unix::fs::OpenOptionsExt};
    artifact.require_current_api()?;
    let metadata = fs::symlink_metadata(path)?;
    ensure!(
        metadata.file_type().is_file() && metadata.len() <= VERIFICATION_EVIDENCE_BYTES as u64,
        "verification evidence file type or byte budget"
    );
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .open(path)?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file() && metadata.len() <= VERIFICATION_EVIDENCE_BYTES as u64,
        "verification evidence file type or byte budget"
    );
    let mut bytes = Vec::new();
    file.take(VERIFICATION_EVIDENCE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= VERIFICATION_EVIDENCE_BYTES,
        "verification evidence byte budget"
    );
    let evidence: VerificationFailure =
        serde_json::from_slice(&bytes).context("decode verification evidence")?;
    ensure!(
        evidence.format == 1 && evidence.artifact == artifact.id(),
        "verification evidence identity mismatch"
    );
    validate_verification_observation(&evidence)?;
    validate_verification_request(artifact, &evidence.request)?;
    let frame = format!("verify:{}", serde_json::to_string(&evidence.request)?);
    let (result, responses, generated_input) =
        observe_verification(artifact, &evidence.request, evidence.stage, || {
            call(frame.as_bytes())
        });
    let error = result
        .err()
        .context("verification failure did not reproduce")?;
    ensure!(
        format!("{error:#}") == evidence.error
            && responses == evidence.responses
            && generated_input == evidence.generated_input,
        "verification replay diverged"
    );
    Ok(())
}

/// Re-evaluate saved pure callbacks and input validation, never commands or provider effects.
pub fn replay_verification_file(artifact: &LoadedArtifact, path: &Path) -> Result<()> {
    replay_verification_with(artifact, path, |frame| {
        properties::exchange_verification(artifact, frame)
    })
}

fn verification_reply(
    operation: &str,
    action: &str,
    mut call: impl FnMut() -> Result<Vec<u8>>,
) -> Result<String> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Reply {
        value: String,
        error: String,
    }
    let bytes = call()?;
    ensure!(
        bytes == call()?,
        "verification callback is not deterministic"
    );
    let reply: Reply = serde_json::from_slice(&bytes)?;
    ensure!(
        reply.error.is_empty(),
        "{operation} {action} verification failed: {}",
        reply.error
    );
    Ok(reply.value)
}

fn prepare_generated_step(
    operation: &str,
    seed: u64,
    snapshot: &Value,
    input: impl FnOnce(&str, &Value, u64) -> Result<String>,
) -> Result<Step> {
    Ok(Step::command(operation, input(operation, snapshot, seed)?))
}

fn take_sample_obligation(
    prepared_sample: bool,
    generated_example: bool,
    obligations: &mut std::collections::VecDeque<Sample>,
) -> Result<bool> {
    ensure!(
        !(prepared_sample && generated_example),
        "example became a sample obligation"
    );
    Ok(prepared_sample && obligations.pop_front().is_some())
}

pub fn examples(artifact: &LoadedArtifact) -> Result<Vec<Example>> {
    if artifact.contract().format < 12
        && !artifact.contract().sources.contains_key("app/Examples.roc")
    {
        return Ok(Vec::new());
    }
    let values: Vec<Example> = serde_json::from_slice(&exchange(artifact, "examples")?)?;
    ensure!(values.len() <= 16, "invalid example catalog size");
    let mut names = BTreeSet::new();
    let mut total = 0;
    for example in &values {
        day2_contracts::names::identifier(&example.name)?;
        ensure!(names.insert(&example.name), "duplicate example name");
        ensure!(
            example.error.is_empty(),
            "example {} failed: {}",
            example.name,
            example.error
        );
        ensure!(!example.steps.is_empty(), "empty example: {}", example.name);
        total += example.steps.len();
        ensure!(total <= MAX_STEPS, "example step budget");
        for step in &example.steps {
            validate_example_step(artifact, step)?;
        }
    }
    Ok(values)
}

pub fn samples(artifact: &LoadedArtifact, seed: u64, count: u64) -> Result<Vec<Sample>> {
    ensure!((1..=100).contains(&count), "generator count must be 1..100");
    if let Some(definition) = &artifact.contract().app_contract {
        ensure!(
            definition
                .operations
                .values()
                .map(|operation| 1 + operation.verification_setup.len())
                .sum::<usize>()
                * count as usize
                <= MAX_STEPS,
            "verification obligation and setup budget"
        );
        return Ok((0..count)
            .flat_map(|index| {
                definition.operations.keys().map(move |name| Sample {
                    generator: name.replace('.', "_"),
                    operation: name.clone(),
                    seed: seed.wrapping_add(index).to_string(),
                    input: String::new(),
                    error: String::new(),
                })
            })
            .collect());
    }
    if !artifact
        .contract()
        .sources
        .contains_key("app/Generators.roc")
    {
        return Ok(Vec::new());
    }
    let request = format!("generate:{seed}:{count}");
    let bytes = exchange(artifact, &request)?;
    // Re-evaluate independently; ambient state or unstable output cannot seed a run.
    ensure!(
        bytes == exchange(artifact, &request)?,
        "generator is not deterministic"
    );
    let values: Vec<Sample> = serde_json::from_slice(&bytes)?;
    ensure!(
        !values.is_empty() && values.len() <= MAX_STEPS,
        "invalid generated case count"
    );
    let mut actual: BTreeMap<&str, Vec<u64>> = BTreeMap::new();
    let mut operations = BTreeMap::new();
    for sample in &values {
        day2_contracts::names::identifier(&sample.generator)?;
        ensure!(
            sample.error.is_empty(),
            "generator {} failed: {}",
            sample.generator,
            sample.error
        );
        validate_step(artifact, &sample.operation, &sample.input)?;
        let case_seed: u64 = sample.seed.parse().context("invalid generated seed")?;
        ensure!(
            sample.seed == case_seed.to_string(),
            "noncanonical generated seed"
        );
        actual.entry(&sample.generator).or_default().push(case_seed);
        if let Some(operation) = operations.insert(&sample.generator, &sample.operation) {
            ensure!(
                operation == &sample.operation,
                "generator changed operation"
            );
        }
    }
    let expected: Vec<_> = (0..count).map(|i| seed.wrapping_add(i)).collect();
    ensure!(
        actual.len() <= 16 && actual.values().all(|seeds| *seeds == expected),
        "incomplete or duplicate generated cases"
    );
    Ok(values)
}

fn validate_step(artifact: &LoadedArtifact, operation_name: &str, input: &str) -> Result<()> {
    ensure!(input.len() <= 65_536, "example input budget");
    let operation = artifact.route(operation_name)?;
    ensure!(
        operation.name == operation_name
            && (operation.kind == "command" || operation.kind == "query"),
        "verification requires a declared command or query"
    );
    let input: Value = serde_json::from_str(input)?;
    artifact
        .contract()
        .schema
        .inputs
        .get(&operation.input_type)
        .context("example input schema")?
        .validate_input(&input)
}

fn validate_example_step(artifact: &LoadedArtifact, step: &Step) -> Result<()> {
    let (operation_name, input) = match step.kind {
        StepKind::Command => (&step.operation, Some(step.payload.as_str())),
        StepKind::Generated => {
            generated_seed(&step.payload)?;
            (&step.operation, None)
        }
    };
    let operation = artifact.route(operation_name)?;
    validate_example_target(operation_name, Some(operation))?;
    if let Some(input) = input {
        validate_step(artifact, operation_name, input)?;
    }
    Ok(())
}

fn generated_seed(payload: &str) -> Result<u64> {
    let seed: u64 = payload.parse().context("invalid generated example seed")?;
    ensure!(
        payload == seed.to_string(),
        "noncanonical generated example seed"
    );
    Ok(seed)
}

fn validate_example_target(
    operation_name: &str,
    operation: Option<&crate::artifact::Operation>,
) -> Result<()> {
    let operation = operation.context("unknown example command")?;
    ensure!(
        operation.name == operation_name && operation.kind == "command",
        "examples require a declared command"
    );
    Ok(())
}

fn validate_example_privacy(internal: bool, simulated: bool) -> Result<()> {
    ensure!(
        !internal || simulated,
        "internal_examples_require_simulated_providers"
    );
    Ok(())
}

#[cfg(test)]
mod example_step_tests {
    use super::*;

    #[test]
    fn error_phase_starts_after_every_recorded_success_step() {
        // A verification error phase keeps its fixed start after ordinary steps.
        assert_eq!(
            after_latest_success(1_700_100_000, Some(1_700_000_255)),
            1_700_100_000
        );
        assert_eq!(after_latest_success(1_700_100_000, None), 1_700_100_000);
        // An interactive step stamped by the runtime clock moves it later.
        assert_eq!(
            after_latest_success(1_700_100_000, Some(1_793_000_000)),
            1_793_000_001
        );
        // A local campaign whose steps ran ahead of the wall clock still follows them.
        assert_eq!(
            after_latest_success(1_793_000_000, Some(1_793_000_040)),
            1_793_000_041
        );
    }

    fn operation(name: &str, kind: &str) -> crate::artifact::Operation {
        crate::artifact::Operation {
            name: name.into(),
            kind: kind.into(),
            input_type: "Input".into(),
            output_type: "Output".into(),
        }
    }

    #[test]
    fn generated_step_has_an_explicit_tag_and_carries_no_static_input() -> Result<()> {
        let generated = Step {
            kind: StepKind::Generated,
            operation: "app.create".into(),
            payload: "0".into(),
        };
        let value = serde_json::to_value(&generated)?;
        assert_eq!(value["kind"], "generated");
        assert_eq!(value["operation"], "app.create");
        assert_eq!(value["payload"], "0");
        assert!(value.get("input").is_none());
        assert_eq!(serde_json::from_value::<Step>(value)?, generated);
        let malformed: Step =
            serde_json::from_str(r#"{"kind":"generated","operation":"app.create","payload":""}"#)?;
        assert!(generated_seed(&malformed.payload).is_err());
        assert!(
            serde_json::from_str::<Step>(
                r#"{"kind":"generated","operation":"app.create","payload":"0","extra":true}"#
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn generated_inputs_use_the_snapshot_and_seed_at_preparation_time() -> Result<()> {
        let current_snapshot = json!({"spaces":["created-in-prior-stage"]});
        let mut observed = None;
        let prepared = prepare_generated_step(
            "app.add_member",
            0,
            &current_snapshot,
            |operation, snapshot, seed| {
                observed = Some((operation.to_owned(), snapshot.clone(), seed));
                Ok(serde_json::to_string(snapshot)?)
            },
        )?;
        assert_eq!(
            observed,
            Some(("app.add_member".into(), current_snapshot.clone(), 0))
        );
        assert_eq!(
            prepared,
            Step::command("app.add_member", r#"{"spaces":["created-in-prior-stage"]}"#,)
        );
        assert!(
            prepare_generated_step("app.add_member", 0, &current_snapshot, |_, _, _| bail!(
                "verification input failed"
            ),)
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn generated_stages_reject_unknown_query_and_private_unsafe_targets() {
        let create = operation("app.create", "command");
        assert!(validate_example_target("app.create", Some(&create)).is_ok());
        assert!(validate_example_target("app.missing", None).is_err());
        let query = operation("app.list", "query");
        assert!(validate_example_target("app.list", Some(&query)).is_err());
        assert!(validate_example_target("app.other", Some(&create)).is_err());
        assert!(validate_example_privacy(true, false).is_err());
        assert!(validate_example_privacy(true, true).is_ok());
    }

    #[test]
    fn verification_callback_errors_and_nondeterminism_fail_closed() {
        let mut calls = 0;
        let error = verification_reply("app.create", "input", || {
            calls += 1;
            Ok(serde_json::to_vec(
                &json!({"value":"{}","error":"rejected"}),
            )?)
        })
        .unwrap_err();
        assert!(error.to_string().contains("verification failed: rejected"));
        assert_eq!(calls, 2);

        let mut calls = 0;
        let error = verification_reply("app.create", "input", || {
            calls += 1;
            Ok(serde_json::to_vec(
                &json!({"value":calls.to_string(),"error":""}),
            )?)
        })
        .unwrap_err();
        assert!(error.to_string().contains("not deterministic"));
    }

    #[test]
    fn generated_examples_do_not_consume_mandatory_sample_obligations() -> Result<()> {
        let mut obligations = std::collections::VecDeque::from([
            Sample {
                generator: "app_create".into(),
                operation: "app.create".into(),
                seed: "0".into(),
                input: String::new(),
                error: String::new(),
            },
            Sample {
                generator: "app_create".into(),
                operation: "app.create".into(),
                seed: "1".into(),
                input: String::new(),
                error: String::new(),
            },
        ]);
        assert!(!take_sample_obligation(false, true, &mut obligations)?);
        assert_eq!(obligations.len(), 2);
        assert!(take_sample_obligation(true, false, &mut obligations)?);
        assert_eq!(obligations.len(), 1);
        assert!(take_sample_obligation(true, true, &mut obligations).is_err());
        assert_eq!(obligations.len(), 1);
        Ok(())
    }
}

/// A disposable local profile. It is never installed into an existing instance
/// and is not a template for production authority. Explicit operator policy can
/// be supplied instead for a representative authorization campaign.
pub fn local_policy(artifact: &LoadedArtifact) -> Result<Policy> {
    local_policy_for(artifact, ACTOR)
}

fn verification_membership(
    operations: &[crate::artifact::Operation],
    definition: Option<&crate::app_contract::Definition>,
    policy: &Policy,
    default_actor: &str,
) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut readers = BTreeSet::from([default_actor.to_owned()]);
    let mut writers = BTreeSet::from([default_actor.to_owned()]);
    if let Some(definition) = definition {
        let operation_fixtures = definition.operations.iter().flat_map(|(name, contract)| {
            contract
                .campaign_actor()
                .map(|actor| (name.as_str(), actor))
        });
        let setup_fixtures = definition.operations.values().flat_map(|contract| {
            contract.verification_setup.iter().flat_map(|setup| {
                contract
                    .campaign_actor()
                    .map(|actor| (setup.as_str(), actor))
            })
        });
        let failure_fixtures = definition.errors.values().flat_map(|failure| {
            failure
                .verification_actors
                .iter()
                .map(|entry| (entry.operation.as_str(), entry.actor.as_str()))
                .chain(
                    failure
                        .verification_delegations
                        .iter()
                        .map(|entry| (entry.operation.as_str(), entry.actor.as_str())),
                )
        });
        for (operation_name, fixture_actor) in operation_fixtures
            .chain(setup_fixtures)
            .chain(failure_fixtures)
        {
            let Some(operation) = operations
                .iter()
                .find(|operation| operation.name == operation_name)
            else {
                continue;
            };
            if !policy
                .operations
                .get(&operation.name)
                .is_some_and(|grant| grant.actors.contains(fixture_actor))
            {
                continue;
            }
            match operation.kind.as_str() {
                "command" => {
                    writers.insert(fixture_actor.to_owned());
                }
                "query" => {
                    readers.insert(fixture_actor.to_owned());
                }
                _ => {}
            }
        }
    }
    (readers, writers)
}

fn operation_campaign_actor<'a>(artifact: &'a LoadedArtifact, operation: &str) -> Option<&'a str> {
    artifact
        .contract()
        .app_contract
        .as_ref()?
        .operations
        .get(operation)?
        .campaign_actor()
}

fn operation_verification_delegation<'a>(
    artifact: &'a LoadedArtifact,
    operation: &str,
) -> Option<&'a crate::app_contract::VerificationDelegation> {
    artifact
        .contract()
        .app_contract
        .as_ref()?
        .operations
        .get(operation)?
        .verification_delegation
        .first()
}

fn failure_verification_delegation<'a>(
    failure: &'a crate::app_contract::Failure,
    target: &crate::operation_metadata::Target,
    simulated: bool,
) -> Result<Option<&'a crate::app_contract::VerificationDelegationCase>> {
    let delegation = failure
        .verification_delegations
        .iter()
        .find(|entry| entry.operation == target.operation);
    ensure!(
        delegation.is_none() || simulated,
        "failure verification delegation requires simulated providers"
    );
    Ok(delegation)
}

fn failure_verification_actor<'a>(
    failure: &'a crate::app_contract::Failure,
    target: &crate::operation_metadata::Target,
    default_actor: &'a str,
    simulated: bool,
) -> Result<&'a str> {
    if let Some(delegation) = failure
        .verification_delegations
        .iter()
        .find(|entry| entry.operation == target.operation)
    {
        ensure!(
            simulated,
            "failure verification delegation requires simulated providers"
        );
        return Ok(&delegation.actor);
    }
    match failure.verification_actor(target) {
        Some(actor) => {
            ensure!(
                simulated,
                "failure verification actor requires simulated providers"
            );
            Ok(actor)
        }
        None => Ok(default_actor),
    }
}

pub fn local_policy_for(artifact: &LoadedArtifact, actor: &str) -> Result<Policy> {
    let mut operations = BTreeMap::new();
    let app_definition = artifact.contract().app_contract.as_ref();
    let mut delegations = BTreeMap::new();
    if let Some(definition) = app_definition {
        let fixtures = definition
            .operations
            .iter()
            .flat_map(|(name, contract)| {
                contract.verification_delegation.iter().map(move |fixture| {
                    (
                        name.as_str(),
                        fixture.actor.as_str(),
                        fixture.application.as_str(),
                    )
                })
            })
            .chain(definition.errors.values().flat_map(|failure| {
                failure.verification_delegations.iter().map(|fixture| {
                    (
                        fixture.operation.as_str(),
                        fixture.actor.as_str(),
                        fixture.application.as_str(),
                    )
                })
            }));
        for (operation, actor, application) in fixtures {
            let key = format!("verification:{application}:{operation}");
            delegations.insert(
                key,
                crate::authority::DelegationRule {
                    authenticated: BTreeSet::from([format!("app:{application}")]),
                    may_act_as: crate::authority::ActAs::Actors {
                        actors: BTreeSet::from([actor.into()]),
                    },
                    paths: BTreeSet::from(["delegated".into()]),
                },
            );
        }
    }
    for operation in &artifact.contract().operations {
        let mode = match operation.kind.as_str() {
            "query" => Mode::Read,
            "command" => Mode::CurrentState,
            _ => anyhow::bail!("unsupported operation kind"),
        };
        let effects = artifact
            .contract()
            .app_contract
            .as_ref()
            .and_then(|definition| definition.operations.get(&operation.name))
            .map(|definition| definition.execution.effects.as_slice())
            .unwrap_or(&[]);
        let models = artifact
            .contract()
            .schema
            .models
            .iter()
            .map(|(name, model)| {
                (
                    name.clone(),
                    crate::authority_render::declared_grant(
                        operation.kind == "command",
                        name,
                        model,
                        effects,
                    ),
                )
            })
            .collect();
        operations.insert(
            operation.name.clone(),
            OperationPolicy {
                observations: crate::capabilities::READS
                    .iter()
                    .copied()
                    // Directory and Google Workspace fixtures require a declared
                    // read dependency, as do the application's own audit
                    // history and its connection reads, so verification fails
                    // where a rendered policy would deny. The other
                    // pre-existing local read defaults are unchanged.
                    .filter(|name| {
                        !day2_capabilities::resources::Action::ALL
                            .iter()
                            .any(|action| {
                                matches!(
                                    action.provider(),
                                    day2_capabilities::resources::Provider::WorkspaceDirectory
                                        | day2_capabilities::resources::Provider::GoogleWorkspace
                                ) && action.capability() == *name
                            })
                    })
                    .chain(
                        artifact
                            .contract()
                            .app_contract
                            .as_ref()
                            .and_then(|definition| definition.operations.get(&operation.name))
                            .into_iter()
                            .flat_map(|definition| {
                                definition.observations.iter().map(String::as_str)
                            }),
                    )
                    .map(Into::into)
                    .collect(),
                effects: if operation.kind == "command" {
                    // Workspace and Ramp writes have serial budgets. Attach
                    // those grants only when the operation declares the effect.
                    crate::capabilities::WRITES
                        .iter()
                        .copied()
                        .filter(|name| !requires_declared_local_effect(name))
                        .map(Into::into)
                        .chain(
                            effects
                                .iter()
                                .filter(|effect| {
                                    effect.kind == "external"
                                        && requires_declared_local_effect(&effect.command)
                                })
                                .map(|effect| effect.command.clone()),
                        )
                        .collect()
                } else {
                    BTreeSet::new()
                },
                commands: artifact
                    .contract()
                    .app_contract
                    .as_ref()
                    .and_then(|definition| definition.operations.get(&operation.name))
                    .map(|definition| {
                        definition
                            .execution
                            .effects
                            .iter()
                            .filter(|effect| effect.kind == "request")
                            .map(|effect| effect.command.clone())
                            .collect()
                    })
                    .unwrap_or_default(),
                actors: artifact
                    .contract()
                    .app_contract
                    .as_ref()
                    .into_iter()
                    .flat_map(|definition| {
                        let operation_actors = definition
                            .operations
                            .get(&operation.name)
                            .into_iter()
                            .filter_map(|contract| contract.campaign_actor());
                        let setup_actors = definition.operations.values().flat_map(|contract| {
                            contract
                                .verification_setup
                                .iter()
                                .filter(|setup| **setup == operation.name)
                                .filter_map(|_| contract.campaign_actor())
                        });
                        let error_actors = definition.errors.values().flat_map(|failure| {
                            failure
                                .verification_actors
                                .iter()
                                .filter(|entry| entry.operation == operation.name)
                                .map(|entry| entry.actor.as_str())
                                .chain(
                                    failure
                                        .verification_delegations
                                        .iter()
                                        .filter(|entry| entry.operation == operation.name)
                                        .map(|entry| entry.actor.as_str()),
                                )
                        });
                        operation_actors.chain(setup_actors).chain(error_actors)
                    })
                    .map(str::to_owned)
                    .chain(std::iter::once(actor.into()))
                    .collect(),

                mode,
                models,
            },
        );
    }
    let policy = Policy {
        row_owners: Default::default(),
        version: 1,
        org_admins: Default::default(),
        // The development actor owns a disposable instance, which is what lets
        // it read that instance's platform audit log. Rows are granted to every
        // operation below regardless, so owning them bypasses nothing further.
        admins: BTreeSet::from([actor.into()]),
        // Only artifact-declared delegated verification fixtures receive an
        // exact, synthetic rule. This policy is disposable and never installed
        // by a production runtime.
        delegations,
        operations,
        constraints: crate::authority_render::text_constraints(&artifact.contract().schema),
    };
    policy.validate(&artifact.contract().operations, &artifact.contract().schema)?;
    Ok(policy)
}

/// Explicit authority authoring for disposable local verification only. Callers
/// select the invoking-actor mailbox topics and exact synthetic issuer. Runtime
/// loading and production activation never synthesize these grants.
pub fn local_resource_fixture(
    app: &str,
    policy: &Policy,
    notification_topics: Option<day2_capabilities::resources::TopicScope>,
    carta_issuer: Option<&str>,
) -> Result<(
    day2_capabilities::resources::Catalog,
    Vec<day2_capabilities::resources::Attachment>,
)> {
    use day2_capabilities::resources::*;
    let mut catalog = Catalog {
        version: 1,
        connections: BTreeMap::new(),
        resources: BTreeMap::new(),
        policies: BTreeMap::new(),
        budgets: BTreeMap::new(),
        credentials: Default::default(),
    };
    let mut attachments = Vec::new();
    for (operation_name, operation) in &policy.operations {
        if operation.actors.is_empty() {
            continue;
        }
        let mut slots = BTreeMap::new();
        let mut bindings = BTreeMap::new();
        let families = [
            (
                "notifications",
                ResourceKind::NotificationMailbox,
                Provider::LocalNotifications,
                notification_topics
                    .clone()
                    .map(|topics| ResourceTarget::NotificationMailbox { topics }),
                vec![
                    Action::NotificationsResolve,
                    Action::NotificationsLatest,
                    Action::NotificationsSend,
                ],
            ),
            (
                "carta",
                ResourceKind::CartaIssuer,
                Provider::Carta,
                carta_issuer.map(|issuer_id| ResourceTarget::CartaIssuer {
                    issuer_id: issuer_id.into(),
                    children: CartaChildren::Include,
                }),
                vec![
                    Action::CartaSnapshotDelivery,
                    Action::CartaRecords,
                    Action::CartaRelease,
                ],
            ),
        ];
        for (name, kind, provider, target, actions) in families {
            let Some(target) = target else { continue };
            let actions: BTreeSet<_> = actions
                .into_iter()
                .filter(|action| {
                    if action.is_write() {
                        operation.effects.contains(action.capability())
                    } else {
                        operation.observations.contains(action.capability())
                    }
                })
                .collect();
            if actions.is_empty() {
                continue;
            }
            let resource = VersionRef {
                id: name.into(),
                revision: 1,
            };
            catalog.connections.insert(
                name.into(),
                ConnectionDefinition {
                    live: None,
                    revision: 1,
                    provider,
                },
            );
            catalog.resources.insert(
                name.into(),
                ResourceDefinition {
                    revision: 1,
                    connection: resource.clone(),
                    target,
                },
            );
            slots.insert(
                name.into(),
                PolicySlot {
                    kind,
                    allowed_resources: BTreeSet::from([resource.clone()]),
                    actions,
                    limits: Limits {
                        max_request_bytes: 65_536,
                        max_response_bytes: 1_048_576,
                        max_calls_per_invocation: 20_000,
                    },
                    budgets: Vec::new(),
                },
            );
            bindings.insert(name.into(), resource);
        }
        if slots.is_empty() {
            continue;
        }
        let reusable = ReusablePolicy {
            revision: 1,
            owner: "local-fixture-operator".into(),
            delegates: BTreeSet::new(),
            actors: operation.actors.clone(),
            allowed_apps: BTreeSet::from([app.into()]),
            slots,
            max_duration_seconds: None,
        };
        let policy_id = format!(
            "fixture_{}",
            &crate::digest(&serde_json::to_vec(&reusable)?)[7..31]
        );
        catalog.policies.insert(policy_id.clone(), reusable);
        attachments.push(Attachment {
            policy: VersionRef {
                id: policy_id,
                revision: 1,
            },
            operation: operation_name.clone(),
            bindings,
            actors: None,
            expires_at_ms: None,
        });
    }
    catalog.validate()?;
    Ok((catalog, attachments))
}

pub fn create(artifact_path: &Path, directory: &Path, policy: Option<Policy>) -> Result<Runtime> {
    create_for(artifact_path, directory, policy, ACTOR)
}

fn requires_declared_local_effect(name: &str) -> bool {
    day2_capabilities::resources::Action::ALL
        .iter()
        .any(|action| {
            matches!(
                action.provider(),
                day2_capabilities::resources::Provider::GoogleWorkspace
                    | day2_capabilities::resources::Provider::Ramp
            ) && action.is_write()
                && action.capability() == name
        })
}

/// Whether the artifact declares a Google Workspace read or the share. Only such
/// an application reads the development world, which every disposable instance
/// seeds, so only its campaign dates it.
fn uses_google_workspace(artifact: &LoadedArtifact) -> bool {
    use day2_capabilities::resources::{Action, Provider};
    artifact
        .contract()
        .app_contract
        .as_ref()
        .is_some_and(|definition| {
            definition.operations.values().any(|operation| {
                Action::ALL
                    .iter()
                    .filter(|action| action.provider() == Provider::GoogleWorkspace)
                    .any(|action| {
                        operation
                            .observations
                            .iter()
                            .any(|name| name == action.capability())
                            || operation.execution.effects.iter().any(|effect| {
                                effect.kind == "external" && effect.command == action.capability()
                            })
                    })
            })
        })
}

/// Explicit read or write permissions select a provider fixture for any app
/// namespace. This is used only by disposable setup, never production
/// authority loading.
fn uses_provider(policy: &Policy, provider: day2_capabilities::resources::Provider) -> bool {
    day2_capabilities::resources::Action::ALL
        .iter()
        .any(|action| {
            action.provider() == provider
                && policy.operations.values().any(|operation| {
                    if action.is_write() {
                        operation.effects.contains(action.capability())
                    } else {
                        operation.observations.contains(action.capability())
                    }
                })
        })
}

/// Whether this artifact is the work-compliance queue.
///
/// Keyed on the operation namespace rather than on declared capabilities,
/// because the capabilities that need granting here are *reads*. An application
/// declares external effects in its execution contract, which is what
/// `uses_synthetic_fixture` can match on; it declares no such thing for a
/// provider it only reads, so there is nothing capability-shaped to detect.
///
/// Explicit and greppable is the point. Like the People Ops fixture below, this
/// is a disposable development authority and production never infers grants from
/// what an application happens to call.
fn work_compliance_reads_linear(policy: &Policy) -> bool {
    policy
        .operations
        .keys()
        .any(|name| name.starts_with("work_compliance."))
}

/// Whether any operation here declares a GitHub Actions read.
///
/// Keyed on the declared capability rather than on an app name, because both
/// actions are reads that any CI-watching application may want — unlike the
/// Linear work sources below, whose binding names are specific to one app.
fn reads_github_actions(policy: &Policy) -> bool {
    policy.operations.values().any(|operation| {
        operation.observations.contains("github.job.v1")
            || operation.observations.contains("github.job_log.v1")
    })
}

/// Explicit GitHub Actions disposable authority.
///
/// One repository, because a grant names one repository — that is the whole of
/// the authority, and it is what stops a CI watcher reading logs from a
/// repository nobody granted it. The connection carries a real endpoint so the
/// simulation intercepts at the transport seam rather than by the connection
/// being absent, exactly as the other live providers do.
pub fn github_actions_resource_fixture(
    app: &str,
    policy: &Policy,
) -> Result<(
    day2_capabilities::resources::Catalog,
    Vec<day2_capabilities::resources::Attachment>,
)> {
    use day2_capabilities::resources::*;
    let (mut catalog, mut attachments) = local_resource_fixture(app, policy, None, None)?;
    for (operation_name, operation) in &policy.operations {
        if operation.actors.is_empty() {
            continue;
        }
        let actions: BTreeSet<_> = [Action::GitHubJob, Action::GitHubJobLog]
            .into_iter()
            .filter(|action| operation.observations.contains(action.capability()))
            .collect();
        if actions.is_empty() {
            continue;
        }
        let name = "github_actions";
        let resource = VersionRef {
            id: name.into(),
            revision: 1,
        };
        catalog.connections.insert(
            name.into(),
            ConnectionDefinition {
                live: Some(
                    day2_capabilities::integrations::LiveConnection::GitHubActions {
                        credential_ref: VersionRef {
                            id: "github_installation_token".into(),
                            revision: 1,
                        },
                        endpoint: "https://api.github.test".into(),
                    },
                ),
                revision: 1,
                provider: Provider::GitHubActions,
            },
        );
        catalog.resources.insert(
            name.into(),
            ResourceDefinition {
                revision: 1,
                connection: resource.clone(),
                target: ResourceTarget::GitHubRepository {
                    owner: "synthetic-org".into(),
                    repo: "synthetic-repo".into(),
                },
            },
        );
        let reusable = ReusablePolicy {
            revision: 1,
            owner: "local-fixture-operator".into(),
            delegates: BTreeSet::new(),
            actors: operation.actors.clone(),
            allowed_apps: BTreeSet::from([app.into()]),
            slots: BTreeMap::from([(
                name.to_owned(),
                PolicySlot {
                    kind: ResourceKind::GitHubRepository,
                    allowed_resources: BTreeSet::from([resource.clone()]),
                    actions,
                    limits: Limits {
                        max_request_bytes: 65_536,
                        max_response_bytes: 1_048_576,
                        max_calls_per_invocation: 20_000,
                    },
                    budgets: Vec::new(),
                },
            )]),
            max_duration_seconds: None,
        };
        let policy_id = format!(
            "fixture_{}",
            &crate::digest(&serde_json::to_vec(&reusable)?)[7..31]
        );
        catalog.policies.insert(policy_id.clone(), reusable);
        attachments.push(Attachment {
            policy: VersionRef {
                id: policy_id,
                revision: 1,
            },
            operation: operation_name.clone(),
            bindings: BTreeMap::from([(name.to_owned(), resource)]),
            actors: None,
            expires_at_ms: None,
        });
    }
    catalog.validate()?;
    Ok((catalog, attachments))
}

pub fn gitea_actions_resource_fixture(
    app: &str,
    policy: &Policy,
) -> Result<(
    day2_capabilities::resources::Catalog,
    Vec<day2_capabilities::resources::Attachment>,
)> {
    use day2_capabilities::resources::*;
    let (mut catalog, mut attachments) = local_resource_fixture(app, policy, None, None)?;
    for (operation_name, operation) in &policy.operations {
        if operation.actors.is_empty() {
            continue;
        }
        let actions: BTreeSet<_> = [
            Action::GiteaRuns,
            Action::GiteaRun,
            Action::GiteaRunJobs,
            Action::GiteaJob,
            Action::GiteaJobLog,
            Action::GiteaRunners,
        ]
        .into_iter()
        .filter(|action| operation.observations.contains(action.capability()))
        .collect();
        if actions.is_empty() {
            continue;
        }
        for (name, owner) in [
            ("gitea_actions", "synthetic-org"),
            ("gitea_internal_tools", "synthetic-tools"),
        ] {
            let resource = VersionRef {
                id: name.into(),
                revision: 1,
            };
            catalog.connections.insert(
                name.into(),
                ConnectionDefinition {
                    live: Some(
                        day2_capabilities::integrations::LiveConnection::GiteaActions {
                            signing_secret_ref: None,
                            credential_ref: VersionRef {
                                id: "gitea_token".into(),
                                revision: 1,
                            },
                            endpoint: "https://git.example.test".into(),
                        },
                    ),
                    revision: 1,
                    provider: Provider::GiteaActions,
                },
            );
            catalog.resources.insert(
                name.into(),
                ResourceDefinition {
                    revision: 1,
                    connection: resource.clone(),
                    target: ResourceTarget::GiteaOrganization {
                        owner: owner.into(),
                    },
                },
            );
            let reusable = ReusablePolicy {
                revision: 1,
                owner: "local-fixture-operator".into(),
                delegates: BTreeSet::new(),
                actors: operation.actors.clone(),
                allowed_apps: BTreeSet::from([app.into()]),
                slots: BTreeMap::from([(
                    name.to_owned(),
                    PolicySlot {
                        kind: ResourceKind::GiteaOrganization,
                        allowed_resources: BTreeSet::from([resource.clone()]),
                        actions: actions.clone(),
                        limits: Limits {
                            max_request_bytes: 65_536,
                            max_response_bytes: 1_048_576,
                            max_calls_per_invocation: 20_000,
                        },
                        budgets: Vec::new(),
                    },
                )]),
                max_duration_seconds: None,
            };
            let policy_id = format!(
                "fixture_{}",
                &crate::digest(&serde_json::to_vec(&reusable)?)[7..31]
            );
            catalog.policies.insert(policy_id.clone(), reusable);
            attachments.push(Attachment {
                policy: VersionRef {
                    id: policy_id,
                    revision: 1,
                },
                operation: operation_name.clone(),
                bindings: BTreeMap::from([(name.to_owned(), resource)]),
                actors: None,
                expires_at_ms: None,
            });
        }
    }
    catalog.validate()?;
    Ok((catalog, attachments))
}

/// Explicit work-compliance disposable authority.
///
/// One resource per configured Linear source, because a grant names one source:
/// that is the whole of the authority, and it is what stops a compliance queue
/// reading any other view in the workspace. The connection carries no live
/// endpoint, so a disposable instance is served by the simulation rather than
/// reaching Linear.
pub fn linear_work_resource_fixture(
    app: &str,
    policy: &Policy,
) -> Result<(
    day2_capabilities::resources::Catalog,
    Vec<day2_capabilities::resources::Attachment>,
)> {
    use day2_capabilities::{integrations::LinearWorkSource, resources::*};
    let (mut catalog, mut attachments) = local_resource_fixture(app, policy, None, None)?;
    let view = |key: &str, name: &str| LinearWorkSource::CustomView {
        view_id: format!("synthetic-view-{key}"),
        name: name.into(),
        url: format!("https://linear.app/synthetic/view/synthetic-view-{key}"),
    };
    let families = [
        ("linear_standup", view("standup", "Product Owners Standup")),
        ("linear_harry_asks", view("harry-asks", "Harry Asks")),
        (
            "linear_sessions_bugs",
            view("sessions-bugs", "Sessions bugs"),
        ),
        // The incident source is a label rather than a saved view, exactly as it
        // is in the service this replaces.
        (
            "linear_incident_follow_up",
            LinearWorkSource::Label {
                label: "incident-follow-up".into(),
            },
        ),
    ];
    for (operation_name, operation) in &policy.operations {
        if operation.actors.is_empty() {
            continue;
        }
        let mut slots = BTreeMap::new();
        let mut bindings = BTreeMap::new();
        for (name, source) in &families {
            // Only what this operation actually declares. A queue read has no
            // business holding the reassignment write.
            let actions: BTreeSet<_> = [
                Action::LinearWorkIssues,
                Action::LinearWorkIssueDetail,
                Action::LinearWorkAssignableUsers,
                Action::LinearWorkReassign,
            ]
            .into_iter()
            .filter(|action| {
                if action.is_write() {
                    operation.effects.contains(action.capability())
                } else {
                    operation.observations.contains(action.capability())
                }
            })
            .collect();
            if actions.is_empty() {
                continue;
            }
            let resource = VersionRef {
                id: (*name).into(),
                revision: 1,
            };
            catalog.connections.insert(
                (*name).into(),
                ConnectionDefinition {
                    // A live provider, so the connection is a real one — the
                    // simulation intercepts at the transport seam rather than by
                    // the connection being absent, exactly as it does for Slack.
                    // A disposable instance therefore exercises the same adapter
                    // the deployed one will.
                    live: Some(
                        day2_capabilities::integrations::LiveConnection::LinearWork {
                            credential_ref: VersionRef {
                                id: "linear_work_token".into(),
                                revision: 1,
                            },
                            organization_id: "synthetic-linear-work-1".into(),
                        },
                    ),
                    revision: 1,
                    provider: Provider::LinearWork,
                },
            );
            catalog.resources.insert(
                (*name).into(),
                ResourceDefinition {
                    revision: 1,
                    connection: resource.clone(),
                    target: ResourceTarget::LinearIssueSource {
                        source: source.clone(),
                    },
                },
            );
            slots.insert(
                (*name).into(),
                PolicySlot {
                    kind: ResourceKind::LinearIssueSource,
                    allowed_resources: BTreeSet::from([resource.clone()]),
                    actions,
                    limits: Limits {
                        max_request_bytes: 65_536,
                        max_response_bytes: 1_048_576,
                        max_calls_per_invocation: 20_000,
                    },
                    budgets: Vec::new(),
                },
            );
            bindings.insert((*name).into(), resource);
        }
        if slots.is_empty() {
            continue;
        }
        let reusable = ReusablePolicy {
            revision: 1,
            owner: "local-fixture-operator".into(),
            delegates: BTreeSet::new(),
            actors: operation.actors.clone(),
            allowed_apps: BTreeSet::from([app.into()]),
            slots,
            max_duration_seconds: None,
        };
        let policy_id = format!(
            "fixture_{}",
            &crate::digest(&serde_json::to_vec(&reusable)?)[7..31]
        );
        catalog.policies.insert(policy_id.clone(), reusable);
        attachments.push(Attachment {
            policy: VersionRef {
                id: policy_id,
                revision: 1,
            },
            operation: operation_name.clone(),
            bindings,
            actors: None,
            expires_at_ms: None,
        });
    }
    catalog.validate()?;
    Ok((catalog, attachments))
}

/// Explicit People Ops disposable authority, paired with synthetic_example().
/// Production loading never infers these targets or grants from app capabilities.
pub fn people_resource_fixture(
    app: &str,
    policy: &Policy,
) -> Result<(
    day2_capabilities::resources::Catalog,
    Vec<day2_capabilities::resources::Attachment>,
)> {
    use day2_capabilities::resources::Provider;
    provider_resource_fixture(
        app,
        policy,
        &[
            Provider::SyntheticGoogleDirectory,
            Provider::WorkspaceDirectory,
            Provider::SyntheticLinear,
            Provider::SyntheticOperatorAlerts,
        ],
    )
}

fn provider_resource_fixture(
    app: &str,
    policy: &Policy,
    selected: &[day2_capabilities::resources::Provider],
) -> Result<(
    day2_capabilities::resources::Catalog,
    Vec<day2_capabilities::resources::Attachment>,
)> {
    use day2_capabilities::resources::*;
    let (mut catalog, mut attachments) = local_resource_fixture(app, policy, None, None)?;
    let families = [
        (
            "google_directory",
            Provider::SyntheticGoogleDirectory,
            ResourceTarget::GoogleDirectory {
                customer_id: "synthetic-customer-1".into(),
                email_domain: "exampleco.example".into(),
                org_unit_prefix: "/".into(),
                groups: BTreeMap::from([
                    ("engineering".into(), "engineering@exampleco.example".into()),
                    (
                        "engineering@exampleco.example".into(),
                        "engineering@exampleco.example".into(),
                    ),
                    ("growth".into(), "growth@exampleco.example".into()),
                    (
                        "growth@exampleco.example".into(),
                        "growth@exampleco.example".into(),
                    ),
                ]),
            },
            vec![
                Action::GoogleDirectorySnapshot,
                Action::GoogleDirectoryRecord,
                Action::GoogleDirectoryCreateUser,
                Action::GoogleDirectoryPatchAttributes,
                Action::GoogleDirectoryEnsureGroupMember,
            ],
        ),
        (
            "workspace_directory",
            Provider::WorkspaceDirectory,
            ResourceTarget::WorkspaceDirectory {
                customer_id: "synthetic-customer-1".into(),
            },
            vec![
                Action::WorkspaceDirectoryUserPath,
                Action::WorkspaceDirectoryNamedUserPath,
                Action::WorkspaceDirectoryHierarchyDelivery,
                Action::WorkspaceDirectoryDeliveryPage,
            ],
        ),
        (
            "ramp_fund_policy",
            Provider::Ramp,
            ResourceTarget::RampFundPolicy {
                profile: day2_capabilities::integrations::RampFundPolicy {
                    owner_id: crate::integrations::simulated::RAMP_OWNER.into(),
                    merchant_id: crate::integrations::simulated::RAMP_MERCHANT.into(),
                    max_amount_cents: 100_000,
                    interval: day2_capabilities::integrations::RampInterval::Total,
                },
            },
            vec![Action::RampCreateFund],
        ),
        (
            "google_workspace",
            Provider::GoogleWorkspace,
            crate::integrations::simulated::google_workspace_development_target(),
            // Every action the provider registers; each operation keeps only
            // what it declares.
            Action::ALL
                .iter()
                .copied()
                .filter(|action| action.provider() == Provider::GoogleWorkspace)
                .collect(),
        ),
        (
            "linear",
            Provider::SyntheticLinear,
            ResourceTarget::LinearOrganization {
                organization_id: "synthetic-linear-1".into(),
                email_domain: "exampleco.example".into(),
            },
            vec![Action::LinearEnsureAccess, Action::LinearSuspend],
        ),
        (
            "operator_alerts",
            Provider::SyntheticOperatorAlerts,
            ResourceTarget::OperatorAlertDestination {
                destination: "synthetic-people-operator".into(),
                topics: TopicScope::Only {
                    topics: BTreeSet::from(["people_ops".into()]),
                },
            },
            vec![Action::OperatorAlertsSend],
        ),
    ];
    for (operation_name, operation) in &policy.operations {
        if operation.actors.is_empty() {
            continue;
        }
        let mut slots = BTreeMap::new();
        let mut bindings = BTreeMap::new();
        for (name, provider, target, actions) in families
            .iter()
            .filter(|(_, provider, ..)| selected.contains(provider))
        {
            let actions: BTreeSet<_> = actions
                .iter()
                .copied()
                .filter(|action| {
                    if action.is_write() {
                        operation.effects.contains(action.capability())
                    } else {
                        operation.observations.contains(action.capability())
                    }
                })
                .collect();
            if actions.is_empty() {
                continue;
            }
            let resource = VersionRef {
                id: (*name).into(),
                revision: 1,
            };
            // Drive applies only the last of concurrent permission changes, so
            // a slot that grants the share charges a serial budget on the
            // connection, as an installation's must.
            let serial_budget = if actions.contains(&Action::GoogleWorkspaceShareArtifact) {
                Some("google_workspace_shares")
            } else if actions.contains(&Action::RampCreateFund) {
                Some("ramp_fund_creations")
            } else {
                None
            };
            let budgets = if let Some(id) = serial_budget {
                let budget = VersionRef {
                    id: id.into(),
                    revision: 1,
                };
                catalog.budgets.insert(
                    budget.id.clone(),
                    BudgetDefinition {
                        revision: 1,
                        scope: BudgetScope::Connection,
                        period_seconds: 3_600,
                        limits: BudgetLimits {
                            concurrency: Some(1),
                            ..BudgetLimits::default()
                        },
                    },
                );
                vec![budget]
            } else {
                Vec::new()
            };
            catalog.connections.insert(
                (*name).into(),
                ConnectionDefinition {
                    live: match provider {
                        Provider::Ramp => Some(day2_capabilities::integrations::LiveConnection::Ramp {
                            credential_ref: VersionRef { id: "simulated_ramp_bearer".into(), revision: 1 },
                            business_id: crate::integrations::simulated::RAMP_BUSINESS.into(),
                        }),
                        Provider::WorkspaceDirectory => Some(
                            day2_capabilities::integrations::LiveConnection::WorkspaceDirectory {
                                service_account: "directory-reader@company.iam.gserviceaccount.com".into(),
                                auth: day2_capabilities::integrations::WorkspaceDirectoryAuth::DirectServiceAccount,
                            },
                        ),
                        // The service account the seeded world's IAM recognizes.
                        Provider::GoogleWorkspace => Some(
                            day2_capabilities::integrations::LiveConnection::GoogleWorkspace {
                                service_account:
                                    crate::integrations::simulated::GOOGLE_DEVELOPMENT_SERVICE_ACCOUNT
                                        .into(),
                            },
                        ),
                        _ => None,
                    },
                    revision: 1,
                    provider: *provider,
                },
            );
            catalog.resources.insert(
                (*name).into(),
                ResourceDefinition {
                    revision: 1,
                    connection: resource.clone(),
                    target: target.clone(),
                },
            );
            slots.insert(
                (*name).into(),
                PolicySlot {
                    kind: target.kind(),
                    allowed_resources: BTreeSet::from([resource.clone()]),
                    actions,
                    limits: Limits {
                        max_request_bytes: match provider {
                            Provider::WorkspaceDirectory => {
                                crate::workspace_directory::MAX_CAPTURE_REQUEST_BYTES
                            }
                            // The whole reserved envelope of one action.
                            Provider::GoogleWorkspace => {
                                crate::google_workspace::MAX_ACTION_REQUEST_BYTES
                            }
                            _ => 16_384,
                        },
                        max_response_bytes: match provider {
                            Provider::WorkspaceDirectory => {
                                crate::workspace_directory::MAX_RESPONSE_BYTES as u64
                            }
                            Provider::GoogleWorkspace => {
                                crate::google_workspace::MAX_RESPONSE_BYTES as u64
                            }
                            _ => 16_384,
                        },
                        max_calls_per_invocation: 256,
                    },
                    budgets,
                },
            );
            bindings.insert((*name).into(), resource);
        }
        if slots.is_empty() {
            continue;
        }
        let reusable = ReusablePolicy {
            revision: 1,
            owner: "local-fixture-operator".into(),
            delegates: BTreeSet::new(),
            actors: operation.actors.clone(),
            allowed_apps: BTreeSet::from([app.into()]),
            slots,
            max_duration_seconds: None,
        };
        let policy_id = format!(
            "people_fixture_{}",
            &crate::digest(&serde_json::to_vec(&reusable)?)[7..31]
        );
        catalog.policies.insert(policy_id.clone(), reusable);
        attachments.push(Attachment {
            policy: VersionRef {
                id: policy_id,
                revision: 1,
            },
            operation: operation_name.clone(),
            bindings,
            actors: None,
            expires_at_ms: None,
        });
    }
    catalog.validate()?;
    Ok((catalog, attachments))
}

/// Shared exact fixture authoring for initial creation and managed rebuilds.
/// People resources are an explicit canary addition only for declaring artifacts.
pub fn resource_fixture_for_artifact(
    app: &str,
    artifact: &LoadedArtifact,
    policy: &Policy,
) -> Result<(
    day2_capabilities::resources::Catalog,
    Vec<day2_capabilities::resources::Attachment>,
)> {
    resource_fixture_for_artifact_with_imports(app, artifact, policy, &[])
}

fn resource_fixture_for_artifact_with_imports(
    app: &str,
    artifact: &LoadedArtifact,
    policy: &Policy,
    imports: &[ImportedQueryFixture],
) -> Result<(
    day2_capabilities::resources::Catalog,
    Vec<day2_capabilities::resources::Attachment>,
)> {
    use day2_capabilities::resources::*;
    let (mut catalog, mut attachments) = local_resource_fixture(
        app,
        policy,
        Some(day2_capabilities::resources::TopicScope::Any),
        Some(crate::carta::SYNTHETIC_ISSUER),
    )?;
    if policy.operations.values().any(|op| {
        op.observations
            .iter()
            .any(|name| name.starts_with("gitea."))
    }) {
        let (gitea, gitea_attachments) = gitea_actions_resource_fixture(app, policy)?;
        catalog.connections.extend(gitea.connections);
        catalog.resources.extend(gitea.resources);
        catalog.policies.extend(gitea.policies);
        attachments.extend(gitea_attachments);
    }
    for (operation_name, operation) in &policy.operations {
        if operation.actors.is_empty() || !operation.effects.contains("slack_webhook.post.v1") {
            continue;
        }
        use day2_capabilities::resources::*;
        let name = "slack_alerts";
        let resource = VersionRef {
            id: name.into(),
            revision: 1,
        };
        catalog.connections.insert(
            name.into(),
            ConnectionDefinition {
                revision: 1,
                provider: Provider::SlackWebhook,
                live: Some(
                    day2_capabilities::integrations::LiveConnection::SlackWebhook {
                        credential_ref: VersionRef {
                            id: "slack_webhook_url".into(),
                            revision: 1,
                        },
                    },
                ),
            },
        );
        catalog.resources.insert(
            name.into(),
            ResourceDefinition {
                revision: 1,
                connection: resource.clone(),
                target: ResourceTarget::SlackWebhookDestination {
                    endpoint_sha256: crate::integrations::simulated::slack_webhook_digest(),
                },
            },
        );
        let reusable = ReusablePolicy {
            revision: 1,
            owner: "local-fixture-operator".into(),
            delegates: BTreeSet::new(),
            actors: operation.actors.clone(),
            allowed_apps: BTreeSet::from([app.into()]),
            max_duration_seconds: None,
            slots: BTreeMap::from([(
                name.into(),
                PolicySlot {
                    kind: ResourceKind::SlackWebhookDestination,
                    allowed_resources: BTreeSet::from([resource.clone()]),
                    actions: BTreeSet::from([Action::SlackWebhookPost]),
                    limits: Limits {
                        max_request_bytes: 65_536,
                        max_response_bytes: 65_536,
                        max_calls_per_invocation: 8,
                    },
                    budgets: vec![],
                },
            )]),
        };
        let policy_id = format!(
            "fixture_{}",
            &crate::digest(&serde_json::to_vec(&reusable)?)[7..31]
        );
        catalog.policies.insert(policy_id.clone(), reusable);
        attachments.push(Attachment {
            policy: VersionRef {
                id: policy_id,
                revision: 1,
            },
            operation: operation_name.clone(),
            bindings: BTreeMap::from([(name.into(), resource)]),
            actors: None,
            expires_at_ms: None,
        });
    }
    if reads_github_actions(policy) {
        let (github, github_attachments) = github_actions_resource_fixture(app, policy)?;
        catalog.connections.extend(github.connections);
        catalog.resources.extend(github.resources);
        catalog.policies.extend(github.policies);
        catalog.budgets.extend(github.budgets);
        attachments.extend(github_attachments);
    }
    if work_compliance_reads_linear(policy) {
        let (work, work_attachments) = linear_work_resource_fixture(app, policy)?;
        catalog.connections.extend(work.connections);
        catalog.resources.extend(work.resources);
        catalog.policies.extend(work.policies);
        catalog.budgets.extend(work.budgets);
        attachments.extend(work_attachments);
    }
    for provider in [
        Provider::WorkspaceDirectory,
        Provider::GoogleWorkspace,
        Provider::Ramp,
    ] {
        if uses_provider(policy, provider) {
            let (directory, directory_attachments) =
                provider_resource_fixture(app, policy, &[provider])?;
            catalog.connections.extend(directory.connections);
            catalog.resources.extend(directory.resources);
            catalog.policies.extend(directory.policies);
            catalog.budgets.extend(directory.budgets);
            attachments.extend(directory_attachments);
        }
    }
    if crate::people_providers::uses_synthetic_fixture(artifact) {
        let (people, people_attachments) = people_resource_fixture(app, policy)?;
        catalog.connections.extend(people.connections);
        catalog.resources.extend(people.resources);
        catalog.policies.extend(people.policies);
        catalog.budgets.extend(people.budgets);
        attachments.extend(people_attachments);
    }
    // Explicit disposable Slack fixtures. Each operation receives one synthetic
    // channel and a single action. Runtime policy never calls this constructor.
    for (required_operation, slot, channel_id, action, operations) in [
        (
            "notifications.publish",
            "notification_channel",
            "C0SYNTHETIC",
            Action::SlackPost,
            &["notifications.set_enabled", "notifications.publish"][..],
        ),
        (
            "slackdashboard.history",
            "dashboard_channel",
            "C0DASHBOARD",
            Action::SlackRead,
            &["slackdashboard.history"][..],
        ),
        (
            "channelhistory.history",
            "dashboard_channel",
            "C0DASHBOARD",
            Action::SlackRead,
            &["channelhistory.history"][..],
        ),
    ] {
        if !artifact
            .contract()
            .operations
            .iter()
            .any(|operation| operation.name == required_operation)
        {
            continue;
        }
        let resource = VersionRef {
            id: slot.into(),
            revision: 1,
        };
        catalog.connections.insert(
            resource.id.clone(),
            ConnectionDefinition {
                revision: 1,
                provider: Provider::Slack,
                live: Some(day2_capabilities::integrations::LiveConnection::Slack {
                    credential_ref: VersionRef {
                        id: "synthetic-slack-bot".into(),
                        revision: 1,
                    },
                    workspace_id: "T0SYNTHETIC".into(),
                    signing_secret_ref: None,
                }),
            },
        );
        catalog.resources.insert(
            resource.id.clone(),
            ResourceDefinition {
                revision: 1,
                connection: resource.clone(),
                target: ResourceTarget::SlackChannel {
                    channel: day2_capabilities::integrations::SlackChannel {
                        channel_id: channel_id.into(),
                    },
                },
            },
        );
        for &operation_name in operations {
            let Some(operation) = policy.operations.get(operation_name) else {
                continue;
            };
            if operation.actors.is_empty() {
                continue;
            }
            if action == Action::SlackRead
                && !artifact
                    .contract()
                    .app_contract
                    .as_ref()
                    .and_then(|contract| contract.operations.get(operation_name))
                    .is_some_and(|declared| {
                        declared
                            .observations
                            .iter()
                            .any(|name| name == action.capability())
                    })
            {
                continue;
            }
            let reusable = ReusablePolicy {
                revision: 1,
                owner: "local-fixture-operator".into(),
                delegates: BTreeSet::new(),
                actors: operation.actors.clone(),
                allowed_apps: BTreeSet::from([app.into()]),
                max_duration_seconds: None,
                slots: BTreeMap::from([(
                    slot.into(),
                    PolicySlot {
                        kind: ResourceKind::SlackChannel,
                        allowed_resources: BTreeSet::from([resource.clone()]),
                        actions: BTreeSet::from([action]),
                        limits: Limits {
                            max_request_bytes: 16_384,
                            max_response_bytes: 16_384,
                            max_calls_per_invocation: 2,
                        },
                        budgets: vec![],
                    },
                )]),
            };
            let policy_id = format!(
                "fixture_{}",
                &crate::digest(&serde_json::to_vec(&reusable)?)[7..31]
            );
            catalog.policies.insert(policy_id.clone(), reusable);
            attachments.push(Attachment {
                policy: VersionRef {
                    id: policy_id,
                    revision: 1,
                },
                operation: operation_name.into(),
                bindings: BTreeMap::from([(slot.into(), resource.clone())]),
                actors: None,
                expires_at_ms: None,
            });
        }
    }
    if !imports.is_empty() {
        catalog.connections.insert(
            "imported_queries".into(),
            ConnectionDefinition {
                revision: 1,
                provider: Provider::LocalDelegation,
                live: None,
            },
        );
        let mut imported_resources = BTreeMap::new();
        for import in imports {
            let id = format!(
                "import_{}",
                &crate::digest(&serde_json::to_vec(&(&import.app, &import.operation))?)[7..31]
            );
            ensure!(
                imported_resources
                    .insert(import.operation.clone(), id.clone())
                    .is_none(),
                "duplicate imported query fixture"
            );
            catalog.resources.insert(
                id,
                ResourceDefinition {
                    revision: 1,
                    connection: VersionRef {
                        id: "imported_queries".into(),
                        revision: 1,
                    },
                    target: ResourceTarget::AppOperation {
                        app: import.app.clone(),
                        operation: import.operation.clone(),
                        schema_digest: import.schema_digest.clone(),
                    },
                },
            );
        }
        for (operation_name, operation) in &policy.operations {
            let actions: BTreeSet<_> = [
                Action::DelegateQuery,
                Action::DelegateSend,
                Action::DelegateStatus,
            ]
            .into_iter()
            .filter(|action| {
                operation.observations.contains(action.capability())
                    || operation.effects.contains(action.capability())
            })
            .collect();
            if operation.actors.is_empty() || actions.is_empty() {
                continue;
            }
            let bindings: BTreeMap<_, _> = imported_resources
                .values()
                .map(|id| {
                    (
                        id.clone(),
                        VersionRef {
                            id: id.clone(),
                            revision: 1,
                        },
                    )
                })
                .collect();
            let slots = bindings
                .iter()
                .map(|(name, resource)| {
                    (
                        name.clone(),
                        PolicySlot {
                            kind: ResourceKind::AppOperation,
                            allowed_resources: BTreeSet::from([resource.clone()]),
                            actions: actions.clone(),
                            limits: Limits {
                                max_request_bytes: 16_384,
                                max_response_bytes: 65_536,
                                max_calls_per_invocation: 4,
                            },
                            budgets: Vec::new(),
                        },
                    )
                })
                .collect();
            let policy_id = format!(
                "imported_{}",
                &crate::digest(operation_name.as_bytes())[7..31]
            );
            catalog.policies.insert(
                policy_id.clone(),
                ReusablePolicy {
                    revision: 1,
                    owner: "local-fixture-operator".into(),
                    delegates: BTreeSet::new(),
                    actors: operation.actors.clone(),
                    allowed_apps: BTreeSet::from([app.into()]),
                    slots,
                    max_duration_seconds: None,
                },
            );
            attachments.push(Attachment {
                policy: VersionRef {
                    id: policy_id,
                    revision: 1,
                },
                operation: operation_name.clone(),
                bindings,
                actors: None,
                expires_at_ms: None,
            });
        }
    }
    catalog.validate()?;
    Ok((catalog, attachments))
}

#[cfg(test)]
mod people_resource_tests {
    use super::*;

    #[test]
    fn disposable_model_writes_follow_declared_effects_without_narrowing_reads() {
        let record = crate::schema::Record {
            identity: None,
            fields: BTreeMap::from([
                ("name".into(), crate::schema::Kind::Text),
                ("owner".into(), crate::schema::Kind::Text),
            ]),
            roc_type: None,
        };
        let effect = |kind: &str, model: &str, fields: &[&str]| crate::app_contract::Effect {
            command: String::new(),
            kind: kind.into(),
            model: model.into(),
            fields: fields.iter().map(|field| (*field).into()).collect(),
        };
        let effects = [
            effect("create", "history", &[]),
            effect("update", "items", &["name"]),
        ];
        let target = crate::authority_render::declared_grant(true, "items", &record, &effects);
        assert!(
            target.read && !target.create && matches!(target.rows, crate::authority::Rows::All)
        );
        assert_eq!(target.update_fields, BTreeSet::from(["name".into()]));
        let history = crate::authority_render::declared_grant(true, "history", &record, &effects);
        assert!(history.create && history.update_fields.is_empty());
        let update_created = crate::authority_render::declared_grant(
            true,
            "items",
            &record,
            &[effect("update_created", "items", &["owner"])],
        );
        assert_eq!(
            update_created.update_fields,
            BTreeSet::from(["owner".into()])
        );
        for (command, name) in [(false, "items"), (true, "unrelated")] {
            let grant = crate::authority_render::declared_grant(command, name, &record, &effects);
            assert!(grant.read && !grant.create && grant.update_fields.is_empty());
        }
        let deletion = crate::authority_render::declared_grant(
            true,
            "items",
            &record,
            &[effect("soft_delete", "items", &[])],
        );
        assert!(!deletion.create);
        assert_eq!(
            deletion.update_fields,
            BTreeSet::from(["name".into(), "owner".into()])
        );
    }

    #[test]
    fn verification_context_comes_from_the_dispatched_case_and_preserves_snapshot_bounds()
    -> Result<()> {
        let state =
            json!({"live":"{}","deleted":"{}","verification":{"actor":"forged","input":"forged"}});
        let invocation = VerificationInvocation {
            actor: "alice",
            input: "{\"start\":1}",
            seed: 7,
        };
        let encoded: Value =
            serde_json::from_str(&verification_snapshot_context(&state, &invocation)?)?;
        assert_eq!(encoded["live"], state["live"]);
        assert_eq!(encoded["deleted"], state["deleted"]);
        assert_eq!(
            encoded["verification"],
            json!({"actor":"alice","input":"{\"start\":1}"})
        );
        assert!(verification_snapshot_context(&json!({"live":"x".repeat(crate::artifact::VerificationLimits::QUALIFIED.snapshot_bytes)}), &invocation).is_err());
        Ok(())
    }

    #[test]
    fn failure_principal_override_is_simulation_only_and_defaults_are_unchanged() -> Result<()> {
        let target = crate::operation_metadata::Target {
            operation: "invite_user".into(),
            input_type: "InviteInput".into(),
            output_type: "InviteOutput".into(),
        };
        let failure = crate::app_contract::Failure {
            code: "freetool:invite_denied".into(),
            description: "Denied".into(),
            recovery: "Retry with access".into(),
            operation: target.clone(),
            additional_operations: Vec::new(),
            verification_actors: vec![crate::app_contract::VerificationActor {
                operation: target.operation.clone(),
                actor: "freetool-denied-synthetic".into(),
            }],
            verification_delegations: Vec::new(),
        };
        assert_eq!(
            failure_verification_actor(&failure, &target, "developer", true)?,
            "freetool-denied-synthetic"
        );
        assert!(failure_verification_actor(&failure, &target, "developer", false).is_err());
        let delegated_failure = crate::app_contract::Failure {
            verification_delegations: vec![crate::app_contract::VerificationDelegationCase {
                operation: target.operation.clone(),
                actor: "developer".into(),
                application: "agent-gateway".into(),
            }],
            ..failure.clone()
        };
        assert_eq!(
            failure_verification_actor(&delegated_failure, &target, "other", true)?,
            "developer"
        );
        assert!(failure_verification_actor(&delegated_failure, &target, "other", false).is_err());
        assert_eq!(
            failure_verification_delegation(&delegated_failure, &target, true)?
                .unwrap()
                .application,
            "agent-gateway"
        );
        let default_failure = crate::app_contract::Failure {
            verification_actors: Vec::new(),
            verification_delegations: Vec::new(),
            ..failure
        };
        assert_eq!(
            failure_verification_actor(&default_failure, &target, "developer", false)?,
            "developer"
        );
        Ok(())
    }

    #[test]
    fn verification_membership_projects_only_policy_admitted_declared_targets() {
        use crate::artifact::Operation;
        let operations = [
            Operation {
                name: "bootstrap_administrator".into(),
                kind: "command".into(),
                input_type: "BootstrapInput".into(),
                output_type: "User".into(),
            },
            Operation {
                name: "invite_user".into(),
                kind: "command".into(),
                input_type: "InviteInput".into(),
                output_type: "User".into(),
            },
            Operation {
                name: "own_access".into(),
                kind: "query".into(),
                input_type: "AccessInput".into(),
                output_type: "Access".into(),
            },
        ];
        let failures = [
            ("bootstrap_administrator", "freetool-conflicting-synthetic"),
            ("invite_user", "freetool-denied-synthetic"),
            ("own_access", "freetool-access-synthetic"),
        ]
        .into_iter()
        .map(|(operation, actor)| {
            let target = crate::operation_metadata::Target {
                operation: operation.into(),
                input_type: "Input".into(),
                output_type: "Output".into(),
            };
            (
                format!("app:{operation}"),
                crate::app_contract::Failure {
                    code: format!("app:{operation}"),
                    description: "Expected rejection".into(),
                    recovery: "Correct the input".into(),
                    operation: target,
                    additional_operations: Vec::new(),
                    verification_actors: vec![crate::app_contract::VerificationActor {
                        operation: operation.into(),
                        actor: actor.into(),
                    }],
                    verification_delegations: Vec::new(),
                },
            )
        })
        .collect();
        let definition = crate::app_contract::Definition {
            operations: BTreeMap::new(),
            presentation: crate::app_contract::Presentation {
                stylesheet: String::new(),
                script: String::new(),
            },
            identities: String::new(),
            invariants: BTreeMap::new(),
            domains: BTreeMap::new(),
            errors: failures,
        };
        let grant = |actor: &str, mode| OperationPolicy {
            actors: BTreeSet::from(["developer".into(), actor.into()]),
            mode,
            models: BTreeMap::new(),
            commands: BTreeSet::new(),
            observations: BTreeSet::new(),
            effects: BTreeSet::new(),
        };
        let mut policy = Policy {
            row_owners: Default::default(),
            version: 1,
            org_admins: Default::default(),
            admins: BTreeSet::from(["developer".into()]),
            delegations: BTreeMap::new(),
            constraints: BTreeMap::new(),
            operations: BTreeMap::from([
                (
                    "bootstrap_administrator".into(),
                    grant("freetool-conflicting-synthetic", Mode::CurrentState),
                ),
                (
                    "invite_user".into(),
                    grant("freetool-denied-synthetic", Mode::CurrentState),
                ),
                (
                    "own_access".into(),
                    grant("freetool-access-synthetic", Mode::Read),
                ),
            ]),
        };

        let (readers, writers) =
            verification_membership(&operations, Some(&definition), &policy, "developer");
        assert_eq!(
            readers,
            BTreeSet::from(["developer".into(), "freetool-access-synthetic".into()])
        );
        assert_eq!(
            writers,
            BTreeSet::from([
                "developer".into(),
                "freetool-conflicting-synthetic".into(),
                "freetool-denied-synthetic".into(),
            ])
        );
        assert_eq!(policy.admins, BTreeSet::from(["developer".into()]));

        policy
            .operations
            .get_mut("invite_user")
            .unwrap()
            .actors
            .remove("freetool-denied-synthetic");
        let (readers, writers) =
            verification_membership(&operations, Some(&definition), &policy, "developer");
        assert!(!writers.contains("freetool-denied-synthetic"));
        assert!(writers.contains("freetool-conflicting-synthetic"));
        assert!(!readers.contains("freetool-denied-synthetic"));
    }

    #[test]
    fn workspace_directory_fixture_is_selected_by_policy_independent_of_app_name() -> Result<()> {
        use day2_capabilities::resources::Action;
        let directory = tempfile::tempdir()?;
        let contract = serde_json::from_value(serde_json::json!({
            "format": crate::artifact::CURRENT_FORMAT,
            "verification_limits": crate::artifact::VerificationLimits::QUALIFIED,
            "roc_version": "home-directory-fixture-test",
            "worker_digest": "home-directory-fixture-test",
            "schema_digest": "home-directory-fixture-test",
            "schema": {"models": {}, "inputs": {}, "foreign_keys": []},
            "operations": [
                {"name":"home.directory","kind":"query","input_type":"input","output_type":"output"},
                {"name":"other.directory","kind":"query","input_type":"input","output_type":"output"}
            ],
            "sources": {}, "admission": "local-spike-only"
        }))?;
        let artifact = LoadedArtifact::from_contract_for_tests(
            "home-directory-fixture-test".into(),
            directory.path().to_path_buf(),
            contract,
        );
        let operation = |actors: &[&str], observations: &[&str]| OperationPolicy {
            actors: actors.iter().map(|actor| (*actor).into()).collect(),
            mode: Mode::Read,
            models: BTreeMap::new(),
            commands: BTreeSet::new(),
            observations: observations.iter().map(|name| (*name).into()).collect(),
            effects: BTreeSet::new(),
        };
        let selected = Policy {
            row_owners: Default::default(),
            version: 1,
            org_admins: Default::default(),
            admins: BTreeSet::new(),
            delegations: BTreeMap::new(),
            constraints: BTreeMap::new(),
            operations: BTreeMap::from([
                (
                    "home.directory".into(),
                    operation(
                        &["home-reader@synthetic.example"],
                        &["workspace_directory.hierarchy.v2"],
                    ),
                ),
                (
                    "other.directory".into(),
                    operation(&["other-reader@synthetic.example"], &[]),
                ),
            ]),
        };
        assert!(uses_provider(
            &selected,
            day2_capabilities::resources::Provider::WorkspaceDirectory
        ));
        let (catalog, attachments) =
            resource_fixture_for_artifact_with_imports("home", &artifact, &selected, &[])?;
        let resolved = catalog.resolve("home", &attachments, 1)?;
        assert_eq!(resolved.operations.len(), 1);
        let grant = &resolved.operations["home.directory"]["workspace_directory"];
        assert_eq!(
            grant.actions,
            BTreeSet::from([Action::WorkspaceDirectoryHierarchyDelivery])
        );
        assert!(grant.actors.contains("home-reader@synthetic.example"));
        assert!(!grant.actors.contains("other-reader@synthetic.example"));
        assert!(catalog.connections.contains_key("workspace_directory"));
        assert!(
            !selected.operations["home.directory"]
                .effects
                .iter()
                .any(|name| name.starts_with("google_directory.") || name.starts_with("linear."))
        );

        let unrelated = Policy {
            operations: BTreeMap::from([(
                "other.directory".into(),
                operation(
                    &["other-reader@synthetic.example"],
                    &["workspace_directory.hierarchy.v2"],
                ),
            )]),
            ..selected
        };
        assert!(uses_provider(
            &unrelated,
            day2_capabilities::resources::Provider::WorkspaceDirectory
        ));
        let (unrelated_catalog, unrelated_attachments) =
            resource_fixture_for_artifact_with_imports("other", &artifact, &unrelated, &[])?;
        assert!(
            unrelated_catalog
                .connections
                .contains_key("workspace_directory")
        );
        let unrelated_resolved = unrelated_catalog.resolve("other", &unrelated_attachments, 1)?;
        assert_eq!(
            unrelated_resolved.operations["other.directory"]["workspace_directory"].actions,
            BTreeSet::from([Action::WorkspaceDirectoryHierarchyDelivery])
        );
        let default_policy = local_policy_for(&artifact, "developer")?;
        assert!(!uses_provider(
            &default_policy,
            day2_capabilities::resources::Provider::WorkspaceDirectory
        ));
        let (default_catalog, _) =
            resource_fixture_for_artifact_with_imports("home", &artifact, &default_policy, &[])?;
        assert!(
            !default_catalog
                .connections
                .contains_key("workspace_directory")
        );
        // Mandatory build verification and local-dev both derive their policy
        // from this artifact metadata, with no caller-supplied policy.
        for name in ["home.directory", "other.directory"] {
            let mut contract = artifact.contract().clone();
            contract.app_contract = Some(serde_json::from_value(serde_json::json!({
                "operations": {name: {
                    "intent": {"target":{"operation":name,"input_type":"input","output_type":"output"},
                        "title":"Directory", "usage":{"purpose":"Browse", "use_when":[], "avoid_when":[], "preconditions":[], "effects":[], "result":"Hierarchy"},
                        "inputs":[], "outputs":[], "input_sources":[], "follow_ups":[]},
                    "request_example":"{}", "response_example":"{}", "deprecated":false,
                    "execution":{"model":"","id_field":"","version_field":"","effects":[]},
                    "errors":[], "observations":["workspace_directory.hierarchy.v2", "workspace_directory.page.v2"],
                    "verification_setup":[], "verification_delegation":[]
                }},
                "presentation":{"stylesheet":"","script":""}, "identities":"",
                "invariants":{}, "domains":{}, "errors":{}
            }))?);
            let declared = LoadedArtifact::from_contract_for_tests(
                "declared-directory".into(),
                directory.path().to_path_buf(),
                contract,
            );
            let generated = local_policy_for(&declared, "developer")?;
            let (catalog, attachments) =
                resource_fixture_for_artifact("renamed-app", &declared, &generated)?;
            let resolved = catalog.resolve("renamed-app", &attachments, 1)?;
            for operation in ["home.directory", "other.directory"] {
                let binding = resolved
                    .operations
                    .get(operation)
                    .and_then(|slots| slots.get("workspace_directory"));
                if operation == name {
                    assert_eq!(
                        binding.context("declared Directory binding")?.actions,
                        BTreeSet::from([
                            Action::WorkspaceDirectoryHierarchyDelivery,
                            Action::WorkspaceDirectoryDeliveryPage
                        ])
                    );
                } else {
                    assert!(binding.is_none());
                }
            }
        }
        Ok(())
    }

    #[test]
    fn google_workspace_fixture_grants_what_each_operation_declares_and_serializes_shares()
    -> Result<()> {
        use day2_capabilities::resources::{Action, BudgetScope, Provider};
        let directory = tempfile::tempdir()?;
        let base = LoadedArtifact::from_contract_for_tests(
            "google-workspace-fixture-test".into(),
            directory.path().to_path_buf(),
            serde_json::from_value(serde_json::json!({
                "format": crate::artifact::CURRENT_FORMAT,
                "verification_limits": crate::artifact::VerificationLimits::QUALIFIED,
                "roc_version": "google-workspace-fixture-test",
                "worker_digest": "google-workspace-fixture-test",
                "schema_digest": "google-workspace-fixture-test",
                "schema": {"models": {}, "inputs": {}, "foreign_keys": []},
                "operations": [
                    {"name":"recordings.scan","kind":"command","input_type":"input","output_type":"output"},
                    {"name":"recordings.share","kind":"command","input_type":"input","output_type":"output"},
                    {"name":"recordings.note","kind":"command","input_type":"input","output_type":"output"},
                    {"name":"recordings.page","kind":"query","input_type":"input","output_type":"output"}
                ],
                "sources": {}, "admission": "local-spike-only"
            }))?,
        );
        let declared = |name: &str, observations: &[&str], external: &[&str]| {
            serde_json::json!({
                "intent": {"target":{"operation":name,"input_type":"input","output_type":"output"},
                    "title":"Recordings", "usage":{"purpose":"Share", "use_when":[], "avoid_when":[], "preconditions":[], "effects":[], "result":"Shared"},
                    "inputs":[], "outputs":[], "input_sources":[], "follow_ups":[]},
                "request_example":"{}", "response_example":"{}", "deprecated":false,
                "execution":{"model":"","id_field":"","version_field":"",
                    "effects": external.iter().map(|command| serde_json::json!(
                        {"kind":"external","model":"","fields":[],"command":command})).collect::<Vec<_>>()},
                "errors":[], "observations":observations,
                "verification_setup":[], "verification_delegation":[]
            })
        };
        let mut contract = base.contract().clone();
        contract.app_contract = Some(serde_json::from_value(serde_json::json!({
            "operations": {
                "recordings.scan": declared(
                    "recordings.scan",
                    &["google_workspace.calendar_events.v1", "google_workspace.event_conferences.v1"],
                    &[],
                ),
                "recordings.share": declared("recordings.share", &[], &["google_workspace.share_artifact.v1"]),
                "recordings.note": declared("recordings.note", &[], &[]),
                "recordings.page": declared("recordings.page", &[], &[])
            },
            "presentation":{"stylesheet":"","script":""}, "identities":"",
            "invariants":{}, "domains":{}, "errors":{}
        }))?);
        let artifact = LoadedArtifact::from_contract_for_tests(
            "declared-recordings".into(),
            directory.path().to_path_buf(),
            contract,
        );
        // Build verification and local development derive their policy here.
        let policy = local_policy_for(&artifact, "developer")?;
        let share = "google_workspace.share_artifact.v1";
        assert!(
            policy.operations["recordings.share"]
                .effects
                .contains(share)
        );
        assert!(!policy.operations["recordings.scan"].effects.contains(share));
        assert!(!policy.operations["recordings.note"].effects.contains(share));
        assert!(uses_google_workspace(&artifact));

        let (catalog, attachments) =
            resource_fixture_for_artifact("recordings", &artifact, &policy)?;
        let resolved = catalog.resolve("recordings", &attachments, 1)?;
        let slot = |operation: &str| {
            resolved
                .operations
                .get(operation)
                .and_then(|slots| slots.get("google_workspace"))
        };
        let scan = slot("recordings.scan").context("declared reads")?;
        assert_eq!(
            scan.actions,
            BTreeSet::from([
                Action::GoogleWorkspaceCalendarEvents,
                Action::GoogleWorkspaceEventConferences
            ])
        );
        // An operation that only reads charges no budget, so a held share
        // never blocks it.
        assert!(scan.budgets.is_empty());
        let shares = slot("recordings.share").context("declared share")?;
        assert_eq!(
            shares.actions,
            BTreeSet::from([Action::GoogleWorkspaceShareArtifact])
        );
        let [budget] = shares.budgets.as_slice() else {
            bail!("a share slot charges exactly one budget");
        };
        assert_eq!(catalog.budgets[&budget.id].limits.concurrency, Some(1));
        assert_eq!(catalog.budgets[&budget.id].scope, BudgetScope::Connection);
        // A command or query that declares nothing gets nothing.
        assert!(slot("recordings.note").is_none());
        assert!(slot("recordings.page").is_none());

        // A share alone selects the provider: a write is a use, not only a read.
        let share_only = Policy {
            operations: BTreeMap::from([(
                "recordings.share".into(),
                policy.operations["recordings.share"].clone(),
            )]),
            ..policy.clone()
        };
        assert!(uses_provider(&share_only, Provider::GoogleWorkspace));
        // An application that declares nothing of the provider is not offered it.
        assert!(!uses_google_workspace(&base));
        let undeclared = local_policy_for(&base, "developer")?;
        assert!(!uses_provider(&undeclared, Provider::GoogleWorkspace));
        assert!(!uses_provider(&undeclared, Provider::Ramp));
        Ok(())
    }

    #[test]
    fn google_workspace_development_world_is_dated_to_the_campaign_clock() -> Result<()> {
        use crate::integrations::simulated::{
            GOOGLE_DEVELOPMENT_CALENDAR, date_google_workspace_development,
            google_workspace_development_fixture, update_google_workspace,
        };
        let directory = tempfile::tempdir()?;
        let database = directory.path().join("app.sqlite");
        // No world: refused rather than created.
        assert!(date_google_workspace_development(&database, "scope", VERIFICATION_TIME).is_err());
        crate::integrations::simulated::seed(
            &database,
            "scope",
            &crate::integrations::simulated::SimulatedFixture {
                slack: crate::integrations::simulated::SlackWorld {
                    workspace_id: "TWORKSPACE".into(),
                    ..Default::default()
                },
                snowflake: crate::integrations::simulated::SnowflakeWorld {
                    account: "dated".into(),
                    ..Default::default()
                },
                openai: crate::integrations::simulated::OpenAiWorld {
                    project_id: "proj_dated".into(),
                    model: "model-dated".into(),
                    max_input_tokens: 1,
                    ..Default::default()
                },
                ramp: crate::integrations::simulated::ramp_fixture(),
                google_workspace: google_workspace_development_fixture(),
                ..Default::default()
            },
        )?;
        let read = || update_google_workspace(&database, "scope", |state| Ok(state.world.clone()));
        let original = read()?;
        // 2023-11-14T22:13:20Z: the fixture's last event ends that day, and the
        // stand-up and review fall on the days before it.
        date_google_workspace_development(&database, "scope", VERIFICATION_TIME)?;
        let dated = read()?;
        let events = &dated.calendars[GOOGLE_DEVELOPMENT_CALENDAR].events;
        let standup = events.iter().find(|event| event.id == "standup0001");
        assert_eq!(
            standup.and_then(|event| event.end.as_ref()?.date_time.as_deref()),
            Some("2023-11-11T17:30:00Z")
        );
        let offsite = events.iter().find(|event| event.id == "offsite0003");
        assert_eq!(
            offsite.and_then(|event| event.end.as_ref()?.date.as_deref()),
            Some("2023-11-14")
        );
        // Records keep their clock time, fraction and offset byte for byte.
        assert_eq!(
            dated.conference_records["conf-standup-1"].start_time,
            "2023-11-11T17:01:02.345Z"
        );
        assert_eq!(
            dated.conference_records["conf-review-1"].start_time,
            "2023-11-12T15:00:30.123456Z"
        );
        assert_eq!(dated.conference_records["conf-standup-2"].end_time, None);
        // Only times move.
        let mut undated = dated.clone();
        undated.shift_days(
            i64::from(
                time::Date::from_calendar_date(2026, time::Month::January, 8)?.to_julian_day(),
            ) - i64::from(
                time::Date::from_calendar_date(2023, time::Month::November, 14)?.to_julian_day(),
            ),
        )?;
        assert_eq!(undated, original);
        // Dating to the same day again changes nothing.
        date_google_workspace_development(&database, "scope", VERIFICATION_TIME + 3_600)?;
        assert_eq!(read()?, dated);
        Ok(())
    }

    #[test]
    fn fixture_resolves_only_declared_people_actions_and_fixed_targets() -> Result<()> {
        use day2_capabilities::resources::{Action, ResourceTarget, TopicScope};
        let operation = |observations: &[&str], effects: &[&str]| OperationPolicy {
            actors: BTreeSet::from(["operator".into()]),
            mode: Mode::CurrentState,
            models: BTreeMap::new(),
            commands: BTreeSet::new(),
            observations: observations.iter().map(|name| (*name).into()).collect(),
            effects: effects.iter().map(|name| (*name).into()).collect(),
        };
        let policy = Policy {
            row_owners: Default::default(),
            version: 1,
            org_admins: Default::default(),
            admins: BTreeSet::new(),
            delegations: Default::default(),
            constraints: BTreeMap::new(),
            operations: BTreeMap::from([
                (
                    "people.directory".into(),
                    operation(
                        &["google_directory.snapshot.v1", "google_directory.record.v1"],
                        &[],
                    ),
                ),
                (
                    "people.onboard".into(),
                    operation(
                        &[],
                        &[
                            "google_directory.create_user.v1",
                            "linear.ensure_access.v1",
                            "operator_alerts.send.v1",
                        ],
                    ),
                ),
                ("people.local".into(), operation(&[], &[])),
            ]),
        };
        let (catalog, attachments) = people_resource_fixture("people", &policy)?;
        let resolved = catalog.resolve("people", &attachments, 1)?;
        assert_eq!(resolved.operations.len(), 2);
        assert_eq!(
            resolved.operations["people.directory"]["google_directory"].actions,
            BTreeSet::from([
                Action::GoogleDirectorySnapshot,
                Action::GoogleDirectoryRecord
            ])
        );
        assert_eq!(
            resolved.operations["people.onboard"]["google_directory"].actions,
            BTreeSet::from([Action::GoogleDirectoryCreateUser])
        );
        assert_eq!(
            resolved.operations["people.onboard"]["operator_alerts"].target,
            ResourceTarget::OperatorAlertDestination {
                destination: "synthetic-people-operator".into(),
                topics: TopicScope::Only {
                    topics: BTreeSet::from(["people_ops".into()])
                }
            }
        );
        assert!(catalog.resolve("different-app", &attachments, 1).is_err());
        Ok(())
    }

    #[test]
    fn local_provider_fixture_seeds_selected_directory_actor_and_complete_hierarchy() -> Result<()>
    {
        let policy = Policy {
            row_owners: Default::default(),
            version: 1,
            org_admins: Default::default(),
            admins: BTreeSet::new(),
            delegations: Default::default(),
            constraints: BTreeMap::new(),
            operations: BTreeMap::from([(
                "directory".into(),
                OperationPolicy {
                    actors: BTreeSet::from(["selected@synthetic.example".into()]),
                    mode: Mode::Read,
                    models: BTreeMap::new(),
                    commands: BTreeSet::new(),
                    observations: BTreeSet::from([
                        "workspace_directory.hierarchy.v2".into(),
                        "workspace_directory.page.v2".into(),
                    ]),
                    effects: BTreeSet::new(),
                },
            )]),
        };
        let (catalog, attachments) = people_resource_fixture("fixture", &policy)?;
        let resolved = catalog.resolve("fixture", &attachments, 1)?;
        let grant = &resolved.operations["directory"]["workspace_directory"];
        assert_eq!(
            grant.limits.max_request_bytes,
            crate::workspace_directory::MAX_CAPTURE_REQUEST_BYTES
        );
        assert_eq!(
            grant.limits.max_response_bytes,
            crate::workspace_directory::MAX_RESPONSE_BYTES as u64
        );
        let fixture = disposable_provider_worlds("selected@synthetic.example");
        assert_eq!(fixture.workspace_directory.users.len(), 1);
        let user = &fixture.workspace_directory.users["selected@synthetic.example"];
        assert_eq!(user["customerId"], "synthetic-customer-1");
        assert_eq!(user["orgUnitPath"], "/Engineering");
        let units = crate::workspace_directory::parse_org_unit_response(&serde_json::to_vec(
            &fixture.workspace_directory.hierarchy,
        )?)?;
        let units = crate::workspace_directory::validate_hierarchy(units)?;
        assert_eq!(units.len(), 2);
        assert!(units.iter().any(|unit| unit.path == "/Engineering"));
        Ok(())
    }
}

/// Reopen only a disposable, credential-free development instance. Reattaching
/// its simulation host neither reseeds provider state nor activates authority.
pub fn reopen_for(instance_path: &Path) -> Result<Runtime> {
    let runtime = Runtime::load(instance_path, "app")?;
    ensure!(
        runtime.scope() == "localdev/disposable/app",
        "local development requires disposable scope"
    );
    ensure!(
        runtime.artifact().contract().credential_manifest.is_empty(),
        "credential artifacts require explicit verification selection or an admitted installation"
    );
    let database = runtime.db().to_path_buf();
    let scope = runtime.scope().to_owned();
    Ok(runtime.with_integrations(crate::integration_host::Host::simulated(&database, &scope)))
}

pub fn uses_simulated_providers(runtime: &Runtime) -> bool {
    runtime.integrations().uses_simulated_providers()
}

pub fn create_for(
    artifact_path: &Path,
    directory: &Path,
    policy: Option<Policy>,
    actor: &str,
) -> Result<Runtime> {
    create_for_with_imports(artifact_path, directory, policy, actor, &[])
}

fn create_for_with_imports(
    artifact_path: &Path,
    directory: &Path,
    policy: Option<Policy>,
    actor: &str,
    imports: &[ImportedQueryFixture],
) -> Result<Runtime> {
    let artifact_path = artifact_path.canonicalize()?;
    let artifact = LoadedArtifact::load(&artifact_path)?;
    ensure!(
        artifact.contract().credential_manifest.is_empty(),
        "credential artifacts require explicit verification selection or an admitted installation"
    );
    let instance = instance_for_artifact(&artifact_path, &artifact, policy, actor, imports)?;
    create_selected_instance(instance, directory, imports, actor)
}

/// Explicit disposable verification setup. Complete desired selections pass
/// the ordinary loader; this entrance supplies no native credential authority.
pub fn create_verification_for(
    artifact_path: &Path,
    directory: &Path,
    policy: Option<Policy>,
    actor: &str,
) -> Result<Runtime> {
    create_verification_for_with_imports(artifact_path, directory, policy, actor, &[])
}

fn create_verification_for_with_imports(
    artifact_path: &Path,
    directory: &Path,
    policy: Option<Policy>,
    actor: &str,
    imports: &[ImportedQueryFixture],
) -> Result<Runtime> {
    let artifact_path = artifact_path.canonicalize()?;
    let artifact = LoadedArtifact::load(&artifact_path)
        .context("disposable verification artifact admission")?;
    let mut instance = instance_for_artifact(&artifact_path, &artifact, policy, actor, imports)?;
    if !artifact.contract().credential_manifest.is_empty() {
        instance.identity = Some(crate::artifact::IdentityProvider {
            scheme: crate::artifact::IdentityScheme::GoogleIap,
            hosted_domain: "example.com".into(),
            cli_desktop_client: None,
        });
        instance.security_shell = Some(crate::artifact::Edge {
            origin: "https://security.example.com".into(),
            iap_audience: "/projects/1/global/backendServices/2".into(),
        });
        instance.apps.get_mut("app").unwrap().edge = Some(crate::artifact::Edge {
            origin: "https://app.example.com".into(),
            iap_audience: "/projects/1/global/backendServices/3".into(),
        });
        credential_verification_selection(&mut instance, &artifact)?;
    }
    create_selected_instance(instance, directory, imports, actor)
}

/// Desired disposable test data only. The caller must admit the complete
/// instance and install its owned Host before initializing a fresh database.
#[cfg(test)]
pub(crate) fn verification_instance_data(
    artifact_path: &Path,
    policy: Option<Policy>,
    actor: &str,
) -> Result<Instance> {
    let artifact_path = artifact_path.canonicalize()?;
    let artifact = LoadedArtifact::load(&artifact_path)
        .context("disposable verification artifact admission")?;
    let mut instance = instance_for_artifact(&artifact_path, &artifact, policy, actor, &[])?;
    if !artifact.contract().credential_manifest.is_empty() {
        instance.identity = Some(crate::artifact::IdentityProvider {
            scheme: crate::artifact::IdentityScheme::GoogleIap,
            hosted_domain: "example.com".into(),
            cli_desktop_client: None,
        });
        instance.security_shell = Some(crate::artifact::Edge {
            origin: "https://security.example.com".into(),
            iap_audience: "/projects/1/global/backendServices/2".into(),
        });
        instance.apps.get_mut("app").unwrap().edge = Some(crate::artifact::Edge {
            origin: "https://app.example.com".into(),
            iap_audience: "/projects/1/global/backendServices/3".into(),
        });
        credential_verification_selection(&mut instance, &artifact)?;
    }
    Instance::from_bytes(&serde_json::to_vec(&instance)?)
}

fn instance_for_artifact(
    artifact_path: &Path,
    artifact: &LoadedArtifact,
    policy: Option<Policy>,
    actor: &str,
    imports: &[ImportedQueryFixture],
) -> Result<Instance> {
    let authority = policy.unwrap_or(local_policy_for(artifact, actor)?);
    let (readers, writers) = verification_membership(
        &artifact.contract().operations,
        artifact.contract().app_contract.as_ref(),
        &authority,
        actor,
    );
    let mut instance = Instance {
        installation: "localdev".into(),
        environment: "disposable".into(),
        branding: None,
        control: None,
        resources: None,
        // Development signs in with the printed link, which an identity
        // declaration would refuse.
        identity: None,
        security_shell: None,
        oauth_shell_transport: None,
        oauth_clients: None,
        oauth_runtime: None,
        credential_runtime: None,
        apps: BTreeMap::from([(
            "app".into(),
            AppBinding {
                managed_secrets: None,
                security: None,
                runtime: None,
                artifact: artifact_path
                    .to_str()
                    .context("artifact path UTF-8")?
                    .into(),
                readers,
                writers,
                rendered_authority: None,
                authority: Some(authority),
                resource_policies: Vec::new(),
                credential_families: Default::default(),
                oauth_connections: Default::default(),
                // Nothing is ever removed from a development instance either.
                // A retention policy is an operator's decision about real
                // records, and a default here would teach the opposite.
                retention: BTreeMap::new(),
                // Journal compaction follows the platform default.
                journal: None,
                edge: None,
                // Development requests stay quiet unless the operator asks.
                request_timing: None,
                // A disposable development instance binds every declared schedule
                // to the development actor, so schedules are exercised here rather
                // than first discovered in an environment that matters.
                schedules: artifact
                    .contract()
                    .schedules
                    .iter()
                    .map(|schedule| {
                        (
                            schedule.name.clone(),
                            crate::artifact::ScheduleBinding {
                                actor: actor.into(),
                                disabled: false,
                            },
                        )
                    })
                    .collect(),
                // Local development binds no endpoints: a delivery needs a real
                // provider signature, which a disposable instance cannot supply.
                ingress: BTreeMap::new(),
            },
        )]),
    };
    let (resources, attachments) = resource_fixture_for_artifact_with_imports(
        "app",
        artifact,
        instance.apps["app"]
            .authority
            .as_ref()
            .expect("explicit local policy"),
        imports,
    )?;
    instance.resources = Some(resources);
    instance
        .apps
        .get_mut("app")
        .expect("local app")
        .resource_policies = attachments;
    Ok(instance)
}

fn create_selected_instance(
    instance: Instance,
    directory: &Path,
    imports: &[ImportedQueryFixture],
    actor: &str,
) -> Result<Runtime> {
    use std::{io::Write, os::unix::fs::PermissionsExt};
    let instance = Instance::from_bytes(&serde_json::to_vec(&instance)?)?;
    // Caller chooses a new directory: there is no implicit reset or policy rewrite.
    fs::create_dir(directory).context("local development requires a new output directory")?;
    fs::set_permissions(directory, fs::Permissions::from_mode(0o700))?;
    let path = directory.join("instance.json");
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)?;
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    file.write_all(&serde_json::to_vec_pretty(&instance)?)?;
    file.sync_all()?;
    let runtime = Runtime::load(&path, "app")?;
    runtime.initialize()?;
    // A disposable instance serves live providers from their committed offline
    // worlds rather than from the network.
    //
    // Not a convenience. A development instance that could reach Slack or Linear
    // would post to a real channel and reassign a real issue the first time
    // someone exercised a command, and its verification would depend on a
    // workspace nobody controls. The simulation intercepts at the transport seam,
    // so the same adapter runs here as in the deployed instance — only the socket
    // differs. Synthetic providers are unaffected: they never reach this host.
    let database = runtime.db().to_path_buf();
    let scope = runtime.scope().to_owned();
    let mut worlds = disposable_provider_worlds(actor);
    for import in imports {
        if import.kind != crate::operation_contract::Kind::Query {
            continue;
        }
        let key = crate::integrations::simulated::DelegationWorld::key(
            &import.app,
            &import.operation,
            &import.request,
        );
        ensure!(
            worlds
                .delegation
                .reads
                .insert(key, import.response.clone())
                .is_none(),
            "duplicate delegated read fixture"
        );
    }
    crate::integrations::simulated::seed(&database, &scope, &worlds)?;
    Ok(runtime.with_integrations(crate::integration_host::Host::simulated(&database, &scope)))
}

fn credential_verification_selection(
    instance: &mut Instance,
    artifact: &LoadedArtifact,
) -> Result<()> {
    use day2_capabilities::{
        BindingRef, Digest, Name, SecretProvider,
        credential_runtime::{CustodyRole, FamilyRuntime, RuntimeApp, RuntimeCatalog},
        credentials::*,
        oauth::{ResourceAudienceRef, SecurityOriginRef},
        security_epoch::EpochStore,
    };
    use std::num::NonZeroU64;
    let name = |value: &str| Name::try_from(value.to_owned());
    let pin = |value: &str| BindingRef::pin(name(value)?, &"disposable-metadata-only");
    let mut secrets = BTreeMap::new();
    let mut selected_families = BTreeMap::new();
    for family in &artifact.contract().credential_manifest {
        let identity = Digest::of(&("credential-verification-family-v1", &family.id))?;
        let suffix = &identity.as_str()[7..23];
        let verifier = name(&format!("verify_{suffix}"))?;
        let encryption = name(&format!("encrypt_{suffix}"))?;
        let provider = |secret: Name| SecretProvider::GcpVersion {
            project_number: NonZeroU64::new(1).unwrap(),
            secret,
            version: NonZeroU64::new(1).unwrap(),
        };
        let verifier_provider = provider(verifier.clone());
        let encryption_provider = provider(encryption.clone());
        secrets.insert(verifier.clone(), verifier_provider.clone());
        secrets.insert(encryption.clone(), encryption_provider.clone());
        selected_families.insert(
            family.id.clone(),
            FamilyRuntime {
                verifier_secret: verifier.clone(),
                custody: CustodyRole::IssuerReveal {
                    encryption_secret: encryption.clone(),
                },
                max_active_lineages: 1000,
            },
        );
        let policy = ManagementPolicy {
            identity_authority: pin("disposable-identity")?,
            issue: ManagementPredicate::Creator,
            read_metadata: ManagementPredicate::Creator,
            rotate: ManagementPredicate::Creator,
            revoke: ManagementPredicate::Creator,
        };
        let binding = CredentialFamilyBinding {
            namespace: Namespace {
                installation: name(&instance.installation)?,
                environment: name(&instance.environment)?,
                app: name("app")?,
                binding_generation: 1,
            },
            family: family.id.clone(),
            approved_authority: BindingRef {
                id: family.id.clone(),
                revision: Digest::of(&("credential-approved-authority-v1", &family.roots))?,
            },
            management: BindingRef::pin(family.id.clone(), &policy)?,
            rotation: RotationProfile::AtomicReplace,
            delivery: DeliveryProfile::AuthenticatedCreatorReveal,
            verifier: BindingRef::pin(verifier, &verifier_provider)?,
            custody: BindingRef::pin(encryption, &encryption_provider)?,
            security_shell: SecurityOriginRef(pin("disposable-security")?),
            audience: ResourceAudienceRef(pin("disposable-audience")?),
            epoch_store: pin("disposable-epoch")?,
            max_lifetime_seconds: family.lifetime_seconds,
            reveal_window_seconds: 300,
            quota: pin("disposable-quota")?,
        };
        let catalog = &mut instance
            .resources
            .as_mut()
            .context("disposable resource catalog")?
            .credentials;
        catalog.management.insert(family.id.as_str().into(), policy);
        catalog
            .approved_authority
            .insert(family.id.as_str().into(), family.roots.clone());
        instance
            .apps
            .get_mut("app")
            .context("disposable app")?
            .credential_families
            .insert(family.id.as_str().into(), binding);
    }
    let attestation = name("credential_attestation")?;
    secrets.insert(
        attestation.clone(),
        SecretProvider::GcpVersion {
            project_number: NonZeroU64::new(1).unwrap(),
            secret: attestation.clone(),
            version: NonZeroU64::new(1).unwrap(),
        },
    );
    instance.control = Some(serde_json::from_value(serde_json::json!({
        "version":1,"state_directory":"/srv/day2/.state/control","operators":["verification"],
        "sources":{"fixture_source":{"kind":"local_git","repository":artifact.directory()}},
        "apps":{"app":{"source":"fixture_source"}},"secrets":secrets
    }))?);
    instance.credential_runtime = Some(RuntimeCatalog {
        version: 1,
        apps: BTreeMap::from([(
            name("app")?,
            RuntimeApp {
                service_account: "app@day2-verification.iam.gserviceaccount.com".into(),
                attestation: pin("disposable-attestation")?,
                attestation_secret: attestation,
                families: selected_families,
            },
        )]),
    });
    // Explicit synthetic desired DATA; never an observed database or epoch.
    let epoch: EpochStore = serde_json::from_value(serde_json::json!({
        "scope":{"installation":instance.installation,"environment":instance.environment,"app":"app"},
        "provider":{"kind":"firestore_native_v1","project":"day2-verification","project_number":1,
            "database":"security","database_uid":"01234567-89ab-4cde-8fab-0123456789ab",
            "iam_source":{"kind":"gke_workload_identity_v1","service_account":"app@day2-verification.iam.gserviceaccount.com","service_account_uid":"100000000000000000007"}},
        "key_set":Digest::new(b"pending complete desired selection"),"max_lease_seconds":30
    }))?;
    instance
        .control
        .as_mut()
        .unwrap()
        .security_epochs
        .insert(name("disposable-epoch")?, epoch);
    repin_credential_verification_data(instance, artifact)
}

/// Re-pin only complete disposable verification DATA after an explicit final
/// context change. Existing selectors and business predicates remain selected;
/// this function cannot supply keys, current epochs or readiness authority.
pub fn repin_credential_verification_data(
    instance: &mut Instance,
    artifact: &LoadedArtifact,
) -> Result<()> {
    use day2_capabilities::{
        Digest, Name,
        credential_runtime::{attestation_revision, quota_revision},
        security_epoch::AuthorityScope,
    };
    ensure!(
        instance.installation == "localdev" && instance.environment == "disposable",
        "credential verification requires disposable scope"
    );
    artifact.require_current_api()?;
    let app = instance
        .apps
        .get("app")
        .context("credential verification app missing")?;
    ensure!(
        instance.apps.len() == 1 && app.artifact == artifact.directory().to_string_lossy(),
        "credential verification artifact selection mismatch"
    );
    let families: BTreeSet<_> = artifact
        .contract()
        .credential_manifest
        .iter()
        .map(|family| family.id.clone())
        .collect();
    ensure!(
        !families.is_empty()
            && families.len() <= 64
            && families.len() == artifact.contract().credential_manifest.len()
            && families
                == app
                    .credential_families
                    .keys()
                    .map(|family| Name::try_from(family.clone()))
                    .collect::<Result<_>>()?,
        "credential verification manifest family coverage mismatch"
    );
    let scope = AuthorityScope {
        installation: instance.installation.clone().try_into()?,
        environment: instance.environment.clone().try_into()?,
        app: "app".to_owned().try_into()?,
    };
    let runtime = instance
        .credential_runtime
        .as_ref()
        .context("credential verification runtime missing")?;
    runtime.validate()?;
    let selected = runtime
        .apps
        .get(&scope.app)
        .context("credential verification runtime app missing")?;
    ensure!(
        runtime.apps.len() == 1 && families == selected.families.keys().cloned().collect(),
        "credential verification runtime family coverage mismatch"
    );
    let control = instance
        .control
        .as_ref()
        .context("credential verification control missing")?;
    control.validate(instance.apps.keys().map(String::as_str))?;
    let epochs: Vec<_> = control
        .security_epochs
        .iter()
        .filter(|(_, epoch)| epoch.scope == scope)
        .map(|(alias, _)| alias.clone())
        .collect();
    ensure!(
        epochs.len() == 1 && control.security_epochs.len() == 1,
        "credential verification requires one exact scoped epoch"
    );
    let epoch_alias = &epochs[0];
    let resources = instance
        .resources
        .as_ref()
        .context("credential verification resources missing")?;
    for family in &artifact.contract().credential_manifest {
        let binding = &app.credential_families[family.id.as_str()];
        ensure!(
            binding.family == family.id
                && binding.namespace.installation == scope.installation
                && binding.namespace.environment == scope.environment
                && binding.namespace.app == scope.app
                && binding.epoch_store.id == *epoch_alias,
            "credential verification family scope or epoch alias mismatch"
        );
        ensure!(
            resources
                .credentials
                .approved_authority
                .get(binding.approved_authority.id.as_str())
                == Some(&family.roots)
                && binding.approved_authority.revision
                    == Digest::of(&("credential-approved-authority-v1", &family.roots))?,
            "credential verification approved roots mismatch"
        );
    }
    let identity = instance.credential_identity_revision("app")?;
    let shell = instance.credential_shell_revision("app")?;
    let quotas: BTreeMap<_, _> = selected
        .families
        .iter()
        .map(|(family, runtime)| {
            Ok((
                family.as_str().to_owned(),
                quota_revision(runtime.max_active_lineages)?,
            ))
        })
        .collect::<Result<_>>()?;
    let namespaces: Vec<_> = app
        .credential_families
        .values()
        .map(|family| family.namespace.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let (_, edge) = instance.security_edge()?;
    let attestation = attestation_revision(
        &scope,
        &namespaces,
        control
            .secrets
            .get(&selected.attestation_secret)
            .context("credential verification attestation provider missing")?,
        &edge.origin,
        &edge.iap_audience,
    )?;
    let resources = instance.resources.as_mut().unwrap();
    for (name, family) in &mut instance.apps.get_mut("app").unwrap().credential_families {
        let policy = resources
            .credentials
            .management
            .get_mut(family.management.id.as_str())
            .context("credential verification management policy missing")?;
        policy.identity_authority.revision = identity.clone();
        family.management.revision = Digest::of(policy)?;
        family.security_shell.0.revision = shell.clone();
        family.quota.revision = quotas[name].clone();
    }
    instance
        .credential_runtime
        .as_mut()
        .unwrap()
        .apps
        .get_mut(&scope.app)
        .unwrap()
        .attestation
        .revision = attestation;
    let key_set = instance.security_key_set("app")?;
    let epoch = instance
        .control
        .as_mut()
        .unwrap()
        .security_epochs
        .get_mut(epoch_alias)
        .unwrap();
    epoch.key_set = key_set;
    let revision = Digest::of(epoch)?;
    for family in instance
        .apps
        .get_mut("app")
        .unwrap()
        .credential_families
        .values_mut()
    {
        family.epoch_store.revision = revision.clone();
    }
    Instance::from_bytes(&serde_json::to_vec(instance)?)?;
    Ok(())
}

/// The offline provider worlds a disposable instance starts with.
///
/// Deliberately small and obviously synthetic. It exists so that an application
/// exercising a live provider has something to read during development and
/// build-time verification; it is not a model of anyone's real workspace, and
/// nothing about a real one should ever be reproduced here.
///
/// The Linear issues are shaped to be *useful* to the thing reading them: one
/// with a due date and an owner, one with neither, so a compliance policy that
/// looks for missing owners and missing due dates has both cases present rather
/// than only the healthy one.
fn disposable_provider_worlds(actor: &str) -> crate::integrations::simulated::SimulatedFixture {
    use crate::integrations::simulated::*;
    let issue = |id: &str, identifier: &str, owner: &str, due: i64, view: &str| LinearIssue {
        id: id.into(),
        identifier: identifier.into(),
        title: format!("Synthetic {identifier}"),
        url: format!("https://linear.app/synthetic/issue/{identifier}"),
        due_date: if due < 0 {
            String::new()
        } else {
            "2026-01-31".into()
        },
        state_name: "In Progress".into(),
        state_type: "started".into(),
        assignee_id: if owner.is_empty() {
            String::new()
        } else {
            format!("member-{owner}")
        },
        assignee_name: owner.into(),
        created_at: "2026-01-05T20:00:00.000Z".into(),
        updated_at: "2026-01-10T20:00:00.000Z".into(),
        // The first issue carries the incident label as well as its view, so it
        // is reached by two sources and the collapse path is exercised rather
        // than assumed. An issue seen once by one source proves nothing about
        // deduplication.
        labels: if id == "linear-1" {
            vec!["Product Owners Standup".into(), "incident-follow-up".into()]
        } else {
            vec!["Product Owners Standup".into()]
        },
        view_ids: vec![view.into()],
    };
    SimulatedFixture {
        slack_webhook: crate::integrations::simulated::slack_webhook_fixture(),
        delegation: DelegationWorld {
            reads: BTreeMap::new(),
            accepted: BTreeMap::new(),
        },
        // One finished job and one still running, so a watcher has both the
        // case it closes and the case it leaves open.
        gitea_actions: crate::integrations::simulated::gitea_development_fixture(),
        github_actions: GitHubActionsWorld {
            owner: "synthetic-org".into(),
            repo: "synthetic-repo".into(),
            jobs: vec![
                GitHubJob {
                    id: "101".into(),
                    name: "build".into(),
                    status: "completed".into(),
                    conclusion: "success".into(),
                    started_at: "2026-01-02T11:00:00Z".into(),
                    completed_at: "2026-01-02T11:30:00Z".into(),
                    log_url: "https://pipelines.synthetic.example/logs/101".into(),
                },
                GitHubJob {
                    id: "102".into(),
                    name: "test".into(),
                    status: "in_progress".into(),
                    conclusion: String::new(),
                    started_at: "2026-01-02T11:05:00Z".into(),
                    completed_at: String::new(),
                    // A running job has no log to hand out yet.
                    log_url: String::new(),
                },
            ],
        },
        linear_work: LinearWorkWorld {
            team_name: "Synthetic".into(),
            issues: vec![
                issue("linear-1", "SYN-1", "ada", 1, "synthetic-view-standup"),
                // No owner and no due date: the shape the policies exist to find.
                issue("linear-2", "SYN-2", "", -1, "synthetic-view-standup"),
            ],
            members: vec![
                LinearMember {
                    id: "member-ada".into(),
                    name: "ada".into(),
                    email: "ada@synthetic.example".into(),
                },
                LinearMember {
                    id: "member-grace".into(),
                    name: "grace".into(),
                    email: "grace@synthetic.example".into(),
                },
            ],
        },
        object_store: ObjectStoreWorld::default(),
        slack: SlackWorld {
            workspace_id: "T0SYNTHETIC".into(),
            channels: BTreeMap::from([
                ("C0SYNTHETIC".into(), SlackChannelWorld::default()),
                (
                    "C0DASHBOARD".into(),
                    SlackChannelWorld {
                        messages: vec![
                            SlackMessage {
                                text: "The draft is ready to review.".into(),
                                timestamp: "1767225600.000001".into(),
                            },
                            SlackMessage {
                                text: "The preview link is working.".into(),
                                timestamp: "1767225660.000001".into(),
                            },
                        ],
                        archived: false,
                    },
                ),
            ]),
            sequence: 0,
        },
        snowflake: SnowflakeWorld {
            account: "synthetic-account".into(),
            views: BTreeMap::new(),
        },
        openai: OpenAiWorld {
            project_id: "proj_synthetic".into(),
            organization_id: None,
            model: "model-synthetic".into(),
            max_input_tokens: 100_000,
        },
        workspace_directory: crate::integrations::simulated::WorkspaceDirectoryWorld {
            customer_id: "synthetic-customer-1".into(),
            users: BTreeMap::from([(
                actor.into(),
                json!({
                    "customerId":"synthetic-customer-1",
                    "orgUnitPath":"/Engineering",
                    "suspended":false,
                    "primaryEmail":actor,
                    "kind":"admin#directory#user"
                }),
            )]),
            hierarchy: json!({"kind":"admin#directory#orgUnits","organizationUnits":[
                {"orgUnitId":"root","name":"Root","orgUnitPath":"/","parentOrgUnitId":null,"parentOrgUnitPath":null},
                {"orgUnitId":"engineering","name":"Engineering","orgUnitPath":"/Engineering","parentOrgUnitId":"root","parentOrgUnitPath":"/"}]}),
        },
        // Disposable campaigns read the explicitly seeded synthetic Carta store.
        carta: None,
        ramp: crate::integrations::simulated::ramp_fixture(),
        google_workspace: crate::integrations::simulated::google_workspace_development_fixture(),
    }
}

#[derive(Debug, Serialize)]
pub struct Evidence {
    pub format: u32,
    pub artifact: String,
    pub seed: String,
    pub requested_cases_per_generator: u64,
    pub examples: usize,
    pub generated: usize,
    pub checks: Vec<String>,
    pub traces: Vec<crate::protocol::Trace>,
    pub snapshot: Value,
    pub failure: Option<String>,
    pub obligations: BTreeMap<String, u64>,
    pub setup_counts: BTreeMap<String, u64>,
    pub verification_complete: bool,
    pub error_traces: Vec<crate::protocol::Trace>,
}

/// A native build's receipt: the artifact it selected and what that artifact's
/// required verification proved. The full evidence stays in the artifact's
/// verification.json, which grows with the app and the campaign (tens of
/// megabytes for Home), so the receipt summarizes it. The xtask build writes
/// this, the `build-source` capability decodes it, and ops/Build.roc's `Receipt`
/// reads it, so all three share this one shape.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildReceipt {
    pub artifact: PathBuf,
    pub verification: BuildVerification,
    pub native_reused: bool,
}

/// The required verification's summary, without traces or the snapshot, and
/// where the selected artifact keeps the full evidence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildVerification {
    pub artifact: String,
    pub seed: String,
    pub examples: usize,
    pub generated: usize,
    pub checks: Vec<String>,
    pub evidence: PathBuf,
}

/// In-memory capabilities for Check.roc. Native receipts cannot claim omitted
/// examples, generated cases, replay checks, or incomplete command/property checks.
pub struct Campaign {
    pub runtime: Runtime,
    pub evidence: Evidence,
    example: Option<String>,
    actor: String,
    time: CampaignTime,
    provider_clock: i64,
    include_examples: bool,
    catalog: Option<Vec<Example>>,
    selected: BTreeSet<String>,
    queue: std::collections::VecDeque<Step>,
    prepared_example: Option<(String, u64)>,
    sampled: bool,
    empty_checked: bool,
    active: Option<Active>,
    complete: bool,
    obligations: std::collections::VecDeque<Sample>,
    prepared: bool,
    setup: SetupState,
    errors_checked: bool,
    passing_properties: PassingProperties,
}

/// The last live application snapshot whose properties passed in this campaign.
/// `properties::evaluate` gives the property worker only the artifact and that
/// snapshot (no clock, actor, observations or effects), so an identical snapshot
/// cannot fail later in the same campaign. Steps whose drain completed nothing and
/// error cases, which must leave state unchanged, skip a sandboxed worker start.
#[derive(Default)]
struct PassingProperties(Option<Value>);

impl PassingProperties {
    fn require(&mut self, snapshot: &Value, evaluate: impl FnOnce() -> Result<()>) -> Result<()> {
        if self.0.as_ref() != Some(snapshot) {
            evaluate()?;
            self.0 = Some(snapshot.clone());
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CaseKind {
    Example,
    Setup,
    Positive,
}

#[derive(Default)]
enum SetupState {
    #[default]
    Unplanned,
    Pending(std::collections::VecDeque<Step>),
    InFlight(std::collections::VecDeque<Step>),
    Ready,
}

impl SetupState {
    fn plan(&mut self, steps: Vec<Step>) -> Result<()> {
        ensure!(
            matches!(self, Self::Unplanned),
            "verification setup already planned"
        );
        *self = if steps.is_empty() {
            Self::Ready
        } else {
            Self::Pending(steps.into())
        };
        Ok(())
    }

    fn next(&self) -> Option<&Step> {
        match self {
            Self::Pending(steps) => steps.front(),
            _ => None,
        }
    }

    fn consume(&mut self, step: &Step) -> Result<()> {
        let Self::Pending(steps) = self else {
            bail!("verification setup is not pending")
        };
        let expected = steps.front().context("missing verification setup step")?;
        ensure!(
            expected == step,
            "command differs from declared verification setup"
        );
        steps.pop_front();
        let remaining = std::mem::take(steps);
        *self = Self::InFlight(remaining);
        Ok(())
    }

    fn finish(&mut self) -> Result<()> {
        ensure!(
            matches!(self, Self::InFlight(_)),
            "verification setup is not in flight"
        );
        let Self::InFlight(remaining) = std::mem::replace(self, Self::Unplanned) else {
            unreachable!()
        };
        *self = if remaining.is_empty() {
            Self::Ready
        } else {
            Self::Pending(remaining)
        };
        Ok(())
    }
}

#[cfg(test)]
mod passing_properties_tests {
    use super::*;

    #[test]
    fn only_an_unchanged_passing_snapshot_skips_property_evaluation() -> Result<()> {
        let mut passing = PassingProperties::default();
        let mut evaluations = 0;
        let empty = json!({"items": []});
        let created = json!({"items": [{"id": 1}]});
        for snapshot in [&empty, &empty, &created, &created, &empty] {
            passing.require(snapshot, || {
                evaluations += 1;
                Ok(())
            })?;
        }
        // Each change, including a return to an earlier state, is evaluated.
        assert_eq!(evaluations, 3);
        Ok(())
    }

    #[test]
    fn a_failed_property_evaluation_is_never_remembered() {
        let mut passing = PassingProperties::default();
        let snapshot = json!({"items": []});
        assert!(
            passing
                .require(&snapshot, || bail!("properties failed: invariant"))
                .is_err()
        );
        let mut evaluated = false;
        passing
            .require(&snapshot, || {
                evaluated = true;
                Ok(())
            })
            .unwrap();
        assert!(evaluated);
    }
}

#[cfg(test)]
mod setup_state_tests {
    use super::*;

    fn step(operation: &str) -> Step {
        Step::command(operation, "{}")
    }

    #[test]
    fn setup_order_and_fixed_inputs_cannot_be_skipped_or_consumed_by_a_rejection() -> Result<()> {
        let mut state = SetupState::Unplanned;
        assert!(state.consume(&step("first")).is_err());
        state.plan(vec![step("first"), step("second")])?;
        assert!(state.plan(Vec::new()).is_err());
        assert!(state.consume(&step("second")).is_err());
        assert_eq!(state.next().unwrap().operation(), "first");
        let malformed = Step::command("first", "{\"actor\":\"other\"}");
        assert!(state.consume(&malformed).is_err());
        assert_eq!(state.next().unwrap().operation(), "first");
        state.consume(&step("first"))?;
        assert!(matches!(state, SetupState::InFlight(_)));
        assert!(state.consume(&step("second")).is_err());
        state.finish()?;
        state.consume(&step("second"))?;
        assert!(
            !matches!(state, SetupState::Ready),
            "a failed or unchecked last setup cannot unlock input generation"
        );
        state.finish()?;
        assert!(matches!(state, SetupState::Ready));
        assert!(state.consume(&step("second")).is_err());
        Ok(())
    }

    #[test]
    fn an_empty_setup_still_requires_an_explicit_native_plan() -> Result<()> {
        let mut state = SetupState::Unplanned;
        assert!(!matches!(state, SetupState::Ready));
        state.plan(Vec::new())?;
        assert!(matches!(state, SetupState::Ready));
        Ok(())
    }
}

struct Active {
    step: Step,
    actor: String,
    delegation: Option<crate::app_contract::VerificationDelegation>,
    id: String,
    now: i64,
    outcome: crate::protocol::Outcome,
    before: Value,
    checks: BTreeSet<String>,
    application_initial: Value,
    application_after: Value,
    kind: CaseKind,
    verification_seed: Option<u64>,
    obligation: bool,
}

impl Campaign {
    pub fn new(
        runtime: Runtime,
        example: Option<&str>,
        seed: u64,
        count: u64,
        time: CampaignTime,
    ) -> Result<Self> {
        Self::for_actor(runtime, example, seed, count, "developer", true, time)
    }

    pub fn for_actor(
        runtime: Runtime,
        example: Option<&str>,
        seed: u64,
        count: u64,
        actor: &str,
        include_examples: bool,
        time: CampaignTime,
    ) -> Result<Self> {
        ensure!(count <= 100, "generator count budget");
        // Campaigns explicitly provide shared synthetic capability worlds. This
        // setup never runs in ordinary Runtime loading or local web serving.
        crate::carta::seed_verification_if_unconfigured(&runtime)?;
        crate::people_providers::seed_verification_if_unconfigured(&runtime)?;
        let runtime = crate::managed_credentials::verification::install(runtime)?;
        let provider_clock = time.start(&runtime)?;
        if uses_google_workspace(runtime.artifact()) {
            crate::integrations::simulated::date_google_workspace_development(
                runtime.db(),
                runtime.scope(),
                provider_clock,
            )?;
        }
        Ok(Self {
            evidence: Evidence {
                format: 1,
                artifact: runtime.artifact().id().to_owned(),
                seed: seed.to_string(),
                requested_cases_per_generator: count,
                examples: 0,
                generated: 0,
                checks: Vec::new(),
                traces: Vec::new(),
                snapshot: json!({}),
                failure: None,
                obligations: BTreeMap::new(),
                setup_counts: BTreeMap::new(),
                verification_complete: false,
                error_traces: Vec::new(),
            },
            runtime,
            example: example.map(str::to_owned),
            actor: actor.into(),
            time,
            provider_clock,
            include_examples,
            catalog: None,
            selected: BTreeSet::new(),
            queue: std::collections::VecDeque::new(),
            prepared_example: None,
            sampled: false,
            empty_checked: false,
            active: None,
            complete: false,
            obligations: std::collections::VecDeque::new(),
            prepared: false,
            setup: SetupState::Unplanned,
            errors_checked: false,
            passing_properties: PassingProperties::default(),
        })
    }

    pub fn effect(&mut self, request: crate::automation::Request) -> Result<Value> {
        ensure!(!self.complete, "development campaign already complete");
        let parameters: Value = request.decode()?;
        if !["dev-example", "dev-invoke"].contains(&request.action.as_str()) {
            ensure!(
                parameters == json!({}),
                "development capability accepts no parameters"
            );
        }
        let evidence_dir = self
            .runtime
            .instance_path()
            .parent()
            .context("development directory")?
            .to_path_buf();
        match request.action.as_str() {
            "dev-properties" => {
                self.require_properties(&evidence_dir)?;
                if let Some(active) = self.active.as_mut() {
                    let phase = if active.checks.contains("drain") {
                        "properties-after"
                    } else {
                        "properties-before"
                    };
                    ensure!(
                        active.checks.insert(phase.into()),
                        "duplicate property phase"
                    );
                } else {
                    ensure!(
                        !self.empty_checked && self.evidence.traces.is_empty(),
                        "initial properties already checked"
                    );
                    self.empty_checked = true;
                    self.evidence.checks.push("empty-state-properties".into());
                }
            }
            "dev-examples" => {
                ensure!(self.catalog.is_none(), "example catalog already read");
                let catalog = if self.include_examples {
                    examples(self.runtime.artifact())?
                } else {
                    Vec::new()
                };
                // An artifact-owned example can exercise scheduled/private work
                // only with the offline provider host. This never changes the
                // public operation lookup used by HTTP, CLI or MCP.
                for step in catalog.iter().flat_map(|example| &example.steps) {
                    validate_example_privacy(
                        self.runtime
                            .artifact()
                            .contract()
                            .internal_command(step.operation()),
                        self.runtime.integrations().is_simulated(),
                    )?;
                }
                let result = serde_json::to_value(&catalog)?;
                self.catalog = Some(catalog);
                return Ok(result);
            }
            "dev-example" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Selection {
                    name: String,
                }
                let selected: Selection = request.decode()?;
                ensure!(
                    self.queue.is_empty()
                        && self.active.is_none()
                        && self.prepared_example.is_none(),
                    "previous example incomplete"
                );
                ensure!(
                    self.example
                        .as_ref()
                        .is_none_or(|name| *name == selected.name),
                    "example outside requested selection"
                );
                let example = self
                    .catalog
                    .as_ref()
                    .context("example catalog required")?
                    .iter()
                    .find(|example| example.name == selected.name)
                    .context("unknown example")?;
                ensure!(
                    self.selected.insert(selected.name),
                    "duplicate selected example"
                );
                ensure!(
                    self.evidence.traces.len() + self.queue.len() + example.steps.len()
                        <= MAX_STEPS,
                    "development campaign step budget"
                );
                self.queue.extend(example.steps.iter().cloned());
                self.evidence.examples += 1;
            }
            "dev-samples" => {
                ensure!(
                    !self.sampled
                        && self.queue.is_empty()
                        && self.active.is_none()
                        && self.prepared_example.is_none(),
                    "generated campaign already started or example incomplete"
                );
                let values = samples(
                    self.runtime.artifact(),
                    self.evidence.seed.parse()?,
                    self.evidence.requested_cases_per_generator,
                )?;
                ensure!(
                    self.evidence.traces.len()
                        + self.queue.len()
                        + values
                            .iter()
                            .map(|sample| {
                                1 + self
                                    .runtime
                                    .artifact()
                                    .contract()
                                    .app_contract
                                    .as_ref()
                                    .and_then(|definition| {
                                        definition.operations.get(&sample.operation)
                                    })
                                    .map_or(0, |operation| operation.verification_setup.len())
                            })
                            .sum::<usize>()
                        <= MAX_STEPS,
                    "development campaign step budget"
                );
                self.queue.extend(
                    values
                        .iter()
                        .map(|sample| Step::command(&sample.operation, &sample.input)),
                );
                self.sampled = true;
                if self.runtime.artifact().contract().app_contract.is_some() {
                    self.obligations.extend(values.iter().cloned());
                }
                self.evidence.generated = values.len();
                return Ok(serde_json::to_value(values)?);
            }
            "dev-setups" => {
                ensure!(
                    self.sampled
                        && self.active.is_none()
                        && !self.prepared
                        && self.prepared_example.is_none()
                        && matches!(self.setup, SetupState::Unplanned),
                    "verification setup phase order"
                );
                let sample = self.queue.front().context("missing verification sample")?;
                ensure!(
                    self.obligations
                        .front()
                        .is_some_and(|obligation| obligation.operation == sample.operation),
                    "verification setup requires the selected positive sample"
                );
                let steps: Vec<Step> = self
                    .runtime
                    .artifact()
                    .contract()
                    .app_contract
                    .as_ref()
                    .and_then(|definition| definition.operations.get(&sample.operation))
                    .map(|operation| {
                        operation
                            .verification_setup
                            .iter()
                            .map(|operation| Step::command(operation, "{}"))
                            .collect()
                    })
                    .unwrap_or_default();
                ensure!(
                    steps.is_empty() || self.runtime.integrations().uses_simulated_providers(),
                    "verification setup requires simulated providers"
                );
                self.setup.plan(steps.clone())?;
                return Ok(serde_json::to_value(steps)?);
            }
            "dev-prepare-example" => {
                ensure!(
                    self.active.is_none() && !self.prepared && self.prepared_example.is_none(),
                    "example step already prepared"
                );
                let (operation, seed) = match self.queue.front().context("missing example step")? {
                    step if step.kind == StepKind::Generated => {
                        (step.operation.clone(), generated_seed(&step.payload)?)
                    }
                    _ => bail!("example step is not generated"),
                };
                let parsed_operation = self.runtime.artifact().route(&operation)?;
                validate_example_target(&operation, Some(parsed_operation))?;
                validate_example_privacy(
                    self.runtime
                        .artifact()
                        .contract()
                        .internal_command(&operation),
                    self.runtime.integrations().is_simulated(),
                )?;
                let snapshot = self.runtime.verification_snapshot()?;
                let resolved = prepare_generated_step(
                    &operation,
                    seed,
                    &snapshot,
                    |operation, snapshot, seed| {
                        let request = verification_request(
                            "input",
                            operation,
                            snapshot,
                            &json!({}),
                            &Value::Null,
                            &VerificationInvocation {
                                actor: &self.actor,
                                input: "",
                                seed,
                            },
                        )?;
                        verification_captured(
                            self.runtime.artifact(),
                            request,
                            Some(&evidence_dir),
                            VerificationStage::GeneratedInput,
                        )
                    },
                )?;
                ensure!(
                    resolved.kind == StepKind::Command,
                    "generated preparation is not a command"
                );
                *self.queue.front_mut().context("missing example step")? = resolved.clone();
                self.prepared_example = Some((operation, seed));
                return Ok(serde_json::to_value(resolved)?);
            }
            "dev-prepare-sample" => {
                ensure!(
                    self.active.is_none()
                        && !self.prepared
                        && matches!(self.setup, SetupState::Ready),
                    "sample requires completed verification setup"
                );
                let step = self
                    .queue
                    .front_mut()
                    .context("missing verification sample")?;
                ensure!(
                    step.kind == StepKind::Command,
                    "generated example step must be prepared before invocation"
                );
                if let Some(sample) = self.obligations.front() {
                    ensure!(
                        step.operation() == sample.operation && step.payload.is_empty(),
                        "verification schedule mismatch"
                    );
                    step.payload = verification(
                        self.runtime.artifact(),
                        "input",
                        &sample.operation,
                        &self.runtime.verification_snapshot()?,
                        &json!({}),
                        &Value::Null,
                        VerificationInvocation {
                            actor: operation_campaign_actor(
                                self.runtime.artifact(),
                                &sample.operation,
                            )
                            .unwrap_or(&self.actor),
                            input: "",
                            seed: sample.seed.parse()?,
                        },
                    )?;
                }
                self.prepared = true;
                return Ok(serde_json::to_value(step)?);
            }
            "dev-invoke" => {
                ensure!(
                    self.empty_checked && self.active.is_none(),
                    "properties or previous step incomplete"
                );
                ensure!(
                    self.evidence.traces.len() < MAX_STEPS,
                    "development campaign step budget"
                );
                let step: Step = request.decode()?;
                let setup_step = self.setup.next().is_some();
                let mut generated_seed = None;
                let kind = if setup_step {
                    self.setup.consume(&step)?;
                    CaseKind::Setup
                } else {
                    ensure!(
                        !self.sampled || (self.prepared && matches!(self.setup, SetupState::Ready)),
                        "generated invocation requires prepared input and setup"
                    );
                    let expected = self
                        .queue
                        .front()
                        .context("command outside selected examples/generators")?;
                    ensure!(step == *expected, "command differs from selected case");
                    self.queue.pop_front();
                    let kind = if self.prepared && self.obligations.front().is_some() {
                        CaseKind::Positive
                    } else {
                        CaseKind::Example
                    };
                    self.setup = SetupState::Unplanned;
                    kind
                };
                if !setup_step {
                    ensure!(
                        step.kind == StepKind::Command,
                        "generated example step must be prepared before invocation"
                    );
                    generated_seed = self.prepared_example.take();
                    if let Some((operation, _)) = &generated_seed {
                        ensure!(
                            operation == step.operation(),
                            "prepared example command changed"
                        );
                    }
                }
                let generated_example = generated_seed.is_some();
                let verification_seed = if setup_step || self.prepared {
                    self.obligations
                        .front()
                        .map(|sample| sample.seed.parse())
                        .transpose()?
                } else {
                    generated_seed.as_ref().map(|(_, seed)| *seed)
                };
                let obligation = if setup_step {
                    false
                } else {
                    take_sample_obligation(self.prepared, generated_example, &mut self.obligations)?
                };
                if kind != CaseKind::Positive {
                    validate_step(
                        self.runtime.artifact(),
                        step.operation(),
                        step.input().context("command input required")?,
                    )?;
                }
                let operation_name = step.operation().to_owned();
                let input_text = step.input().context("command input required")?.to_owned();
                let index = self.evidence.traces.len();
                let prefix = if kind == CaseKind::Setup {
                    "setup"
                } else {
                    "example"
                };
                let id = format!("{prefix}-{index}");
                let interactive =
                    crate::managed_credentials::issuance::access(&self.runtime, &operation_name)?
                        .interactive;
                let now = if interactive {
                    self.runtime.host().now_ms()?.div_euclid(1000)
                } else {
                    self.provider_clock + index as i64
                };
                let input: Value = serde_json::from_str(&input_text)?;
                let delegated = (kind == CaseKind::Positive)
                    .then(|| {
                        operation_verification_delegation(self.runtime.artifact(), &operation_name)
                    })
                    .flatten()
                    .cloned();
                let selected_actor = if kind == CaseKind::Positive {
                    operation_campaign_actor(self.runtime.artifact(), &operation_name)
                } else if setup_step {
                    self.obligations.front().and_then(|sample| {
                        operation_campaign_actor(self.runtime.artifact(), &sample.operation)
                    })
                } else {
                    None
                };
                if selected_actor.is_some() {
                    ensure!(
                        self.runtime.integrations().is_simulated()
                            && self
                                .runtime
                                .artifact()
                                .contract()
                                .credential_manifest
                                .is_empty()
                            && !interactive,
                        "verification principal requires a credential-free simulated campaign"
                    );
                }
                let campaign_actor = selected_actor.unwrap_or(&self.actor);
                if interactive {
                    crate::managed_credentials::verification::confirm(
                        &self.runtime,
                        &operation_name,
                        campaign_actor,
                        &id,
                        &input,
                        now,
                    )?;
                }
                let application_initial = self.runtime.verification_snapshot()?;
                self.prepared = false;
                // Internal definitions also have mandatory app-owned verification.
                // Only this artifact-bound campaign can admit those generated samples.
                let internal_example = kind == CaseKind::Example
                    && self
                        .runtime
                        .artifact()
                        .contract()
                        .internal_command(&operation_name);
                ensure!(
                    !internal_example || self.runtime.integrations().is_simulated(),
                    "internal_examples_require_simulated_providers"
                );
                if let Some(principal) = &delegated {
                    let authenticated = format!("app:{}", principal.application);
                    self.runtime.accept_delegated(
                        &operation_name,
                        &id,
                        &input,
                        now,
                        crate::store::Cause::delegated(
                            &principal.actor,
                            &principal.application,
                            &authenticated,
                        ),
                    )?;
                } else if obligation || internal_example || generated_example {
                    self.runtime.accept_route(
                        &operation_name,
                        campaign_actor,
                        &id,
                        &input,
                        now,
                        crate::audit::Trigger::Request,
                    )?;
                } else {
                    self.runtime
                        .accept(&operation_name, campaign_actor, &id, &input, now)?;
                }
                let mut outcome = self.runtime.execute(&id, Fault::None)?;
                for _ in 0..32 {
                    if outcome.status != "pending" {
                        break;
                    }
                    outcome = self.runtime.execute(&id, Fault::None)?;
                }
                self.evidence.traces.push(self.runtime.trace(&id)?);
                ensure!(
                    outcome.status == "success",
                    "example command {} rejected: {}",
                    operation_name,
                    outcome.error
                );
                self.active = Some(Active {
                    step,
                    actor: campaign_actor.to_owned(),
                    delegation: delegated,
                    id,
                    now,
                    outcome,
                    before: self.runtime.inspect()?,
                    checks: BTreeSet::new(),
                    application_initial,
                    application_after: self.runtime.verification_snapshot()?,
                    kind,
                    verification_seed,
                    obligation,
                });
            }
            "dev-assert" => {
                let active = self.active.as_mut().context("active operation required")?;
                ensure!(
                    !active.checks.contains("assert"),
                    "duplicate operation assertion"
                );
                if let Some(seed) = active.verification_seed {
                    let request = verification_request(
                        "check",
                        active.step.operation(),
                        &active.application_after,
                        &active.application_initial,
                        &active.outcome.result,
                        &VerificationInvocation {
                            actor: &active.actor,
                            input: active.step.input().context("command input required")?,
                            seed,
                        },
                    )?;
                    verification_captured(
                        self.runtime.artifact(),
                        request,
                        Some(&evidence_dir),
                        VerificationStage::Callback,
                    )?;
                    if active.kind == CaseKind::Setup {
                        *self
                            .evidence
                            .setup_counts
                            .entry(active.step.operation().to_owned())
                            .or_default() += 1;
                    } else if active.obligation {
                        *self
                            .evidence
                            .obligations
                            .entry(active.step.operation().to_owned())
                            .or_default() += 1;
                    }
                }
                ensure!(
                    active.checks.insert("assert".into()),
                    "duplicate operation assertion"
                );
            }
            "dev-errors" => {
                ensure!(
                    self.active.is_none()
                        && self.queue.is_empty()
                        && self.prepared_example.is_none()
                        && !self.errors_checked,
                    "error verification phase order"
                );
                let error_start = self.time.error_phase_start(
                    &self.runtime,
                    self.provider_clock,
                    self.evidence
                        .traces
                        .iter()
                        .map(|trace| trace.request.context.now)
                        .max(),
                )?;
                if let Some(definition) = &self.runtime.artifact().contract().app_contract {
                    for (code, error) in &definition.errors {
                        for target in error.targets() {
                            let verification_key = error.verification_key(target);
                            for index in 0..self.evidence.requested_cases_per_generator {
                                let before = self.runtime.inspect()?;
                                let application_before = self.runtime.verification_snapshot()?;
                                let verification_actor = failure_verification_actor(
                                    error,
                                    target,
                                    &self.actor,
                                    self.runtime.integrations().is_simulated(),
                                )?;
                                let input = verification(
                                    self.runtime.artifact(),
                                    "error-input",
                                    &verification_key,
                                    &application_before,
                                    &json!({}),
                                    &Value::Null,
                                    VerificationInvocation {
                                        actor: verification_actor,
                                        input: "",
                                        seed: self
                                            .evidence
                                            .seed
                                            .parse::<u64>()?
                                            .wrapping_add(index),
                                    },
                                )?;
                                let input: Value = serde_json::from_str(&input)?;
                                let ordinal = self.evidence.error_traces.len();
                                let id = format!("failure-{ordinal}");
                                let interactive = crate::managed_credentials::issuance::access(
                                    &self.runtime,
                                    &target.operation,
                                )?
                                .interactive;
                                let now = if interactive {
                                    self.runtime.host().now_ms()?.div_euclid(1000)
                                } else {
                                    error_start + ordinal as i64
                                };
                                // Error cases may select only an artifact-declared host
                                // fixture. Direct cases remain direct; no input field can
                                // select the caller or authentication path.
                                let delegation = failure_verification_delegation(
                                    error,
                                    target,
                                    self.runtime.integrations().is_simulated(),
                                )?;
                                if interactive {
                                    ensure!(
                                        delegation.is_none(),
                                        "interactive credential failure requires direct disposable verification"
                                    );
                                    // Use the same explicit disposable producer as
                                    // successful interactive cases. An ordinary
                                    // acceptance path cannot invent confirmation.
                                    crate::managed_credentials::verification::confirm(
                                        &self.runtime,
                                        &target.operation,
                                        verification_actor,
                                        &id,
                                        &input,
                                        now,
                                    )?;
                                }
                                if let Some(delegation) = delegation {
                                    let authenticated = format!("app:{}", delegation.application);
                                    self.runtime.accept_delegated(
                                        &target.operation,
                                        &id,
                                        &input,
                                        now,
                                        crate::store::Cause::delegated(
                                            verification_actor,
                                            &delegation.application,
                                            &authenticated,
                                        ),
                                    )?;
                                } else {
                                    self.runtime.accept_route(
                                        &target.operation,
                                        verification_actor,
                                        &id,
                                        &input,
                                        now,
                                        crate::audit::Trigger::Request,
                                    )?;
                                }
                                // A business-error witness must reject before
                                // provider dispatch; do not advance a pending
                                // effects phase merely to obtain a later error.
                                let outcome = self.runtime.execute(&id, Fault::None)?;
                                let trace = self.runtime.trace(&id)?;
                                self.evidence.error_traces.push(trace.clone());
                                ensure!(
                                    outcome.status == "failure"
                                        && &outcome.error == code
                                        && self.runtime.inspect()? == before
                                        && trace
                                            .request
                                            .observations
                                            .iter()
                                            .all(|observation| observation.instruction.kind
                                                != "external"),
                                    "required application failure scenario did not reject atomically: {verification_key}"
                                );
                                crate::store::replay(self.runtime.artifact(), &trace)?;
                                if let Some(delegation) = delegation {
                                    let authenticated = format!("app:{}", delegation.application);
                                    self.runtime.accept_delegated(
                                        &target.operation,
                                        &id,
                                        &input,
                                        now,
                                        crate::store::Cause::delegated(
                                            verification_actor,
                                            &delegation.application,
                                            &authenticated,
                                        ),
                                    )?;
                                } else {
                                    self.runtime.accept_route(
                                        &target.operation,
                                        verification_actor,
                                        &id,
                                        &input,
                                        now,
                                        crate::audit::Trigger::Request,
                                    )?;
                                }
                                ensure!(
                                    self.runtime.execute(&id, Fault::None)? == outcome
                                        && self.runtime.inspect()? == before,
                                    "application failure retry changed outcome or state"
                                );
                                let snapshot = self.runtime.application_snapshot()?;
                                self.passing_properties.require(snapshot.as_value(), || {
                                    properties::evaluate(
                                        self.runtime.artifact(),
                                        snapshot.as_value(),
                                    )?
                                    .require(&evidence_dir)
                                    .map(drop)
                                })?;
                                *self
                                    .evidence
                                    .obligations
                                    .entry(format!("error:{verification_key}"))
                                    .or_default() += 1;
                            }
                        }
                    }
                }
                self.errors_checked = true;
            }
            "dev-replay" => {
                let active = self.active.as_mut().context("active command required")?;
                crate::store::replay(
                    self.runtime.artifact(),
                    self.evidence.traces.last().context("command trace")?,
                )?;
                ensure!(
                    active.checks.insert("replay".into()),
                    "duplicate replay check"
                );
            }
            "dev-duplicate" => {
                let active = self.active.as_mut().context("active command required")?;
                let operation = active.step.operation();
                let input: Value = serde_json::from_str(
                    active
                        .step
                        .input()
                        .context("active command input required")?,
                )?;
                let duplicate = if let Some(delegation) = &active.delegation {
                    let authenticated = format!("app:{}", delegation.application);
                    self.runtime.accept_delegated(
                        operation,
                        &active.id,
                        &input,
                        active.now,
                        crate::store::Cause::delegated(
                            &delegation.actor,
                            &delegation.application,
                            &authenticated,
                        ),
                    )?;
                    self.runtime.execute(&active.id, Fault::None)?
                } else if self
                    .runtime
                    .artifact()
                    .contract()
                    .internal_command(operation)
                {
                    self.runtime.accept_route(
                        operation,
                        &active.actor,
                        &active.id,
                        &input,
                        active.now,
                        crate::audit::Trigger::Request,
                    )?;
                    self.runtime.execute(&active.id, Fault::None)?
                } else {
                    self.runtime.invoke(
                        operation,
                        &active.actor,
                        &active.id,
                        &input,
                        active.now,
                        Fault::None,
                    )?
                };
                ensure!(
                    active.outcome == duplicate && active.before == self.runtime.inspect()?,
                    "duplicate command changed state or outcome"
                );
                ensure!(
                    active.checks.insert("duplicate".into()),
                    "duplicate duplicate-delivery check"
                );
            }
            "dev-invalid" => {
                let active = self.active.as_mut().context("active command required")?;
                let mut malformed: Value = serde_json::from_str(
                    active
                        .step
                        .input()
                        .context("active command input required")?,
                )?;
                malformed
                    .as_object_mut()
                    .context("command input record")?
                    .insert("$unexpected".into(), Value::Bool(true));
                let rejected = self.runtime.accept_route(
                    active.step.operation(),
                    &active.actor,
                    &format!("invalid-{}", self.evidence.traces.len() - 1),
                    &malformed,
                    active.now,
                    crate::audit::Trigger::Request,
                );
                ensure!(
                    rejected
                        .as_ref()
                        .is_err_and(|error| error.to_string() == "missing or unknown fields"),
                    "malformed input did not fail schema admission"
                );
                ensure!(
                    active.before == self.runtime.inspect()?,
                    "rejected input changed app state"
                );
                ensure!(
                    active.checks.insert("invalid".into()),
                    "duplicate malformed-input check"
                );
            }
            "dev-drain" => {
                let active = self.active.as_mut().context("active command required")?;
                ensure!(
                    active.checks.contains("properties-before"),
                    "pre-completion properties required"
                );
                let commands = crate::invocations::drain(&self.runtime, 256)?;
                if let Some(failed) = commands.iter().find(|command| command.status != "success") {
                    // Name the command and its error: "did not succeed" alone
                    // sends the author back to the whole application.
                    bail!(
                        "development command did not succeed: {} returned {} ({})",
                        failed.operation,
                        failed.status,
                        failed.error
                    );
                }
                ensure!(
                    active.checks.insert("drain".into()),
                    "commands already drained"
                );
            }
            "dev-step-complete" => {
                let active = self.active.as_ref().context("active command required")?;
                ensure!(
                    [
                        "replay",
                        "duplicate",
                        "invalid",
                        "properties-before",
                        "drain",
                        "properties-after",
                        "assert"
                    ]
                    .iter()
                    .all(|check| active.checks.contains(*check)),
                    "incomplete command verification"
                );
                if active.kind == CaseKind::Setup {
                    self.setup.finish()?;
                }
                self.active = None;
            }
            "dev-finish" => {
                ensure!(
                    self.empty_checked
                        && self.active.is_none()
                        && self.queue.is_empty()
                        && !self.prepared
                        && self.prepared_example.is_none()
                        && matches!(self.setup, SetupState::Unplanned),
                    "incomplete development campaign"
                );
                let catalog = self.catalog.as_ref().context("example catalog required")?;
                let expected: BTreeSet<_> = catalog
                    .iter()
                    .filter(|entry| self.example.as_ref().is_none_or(|name| *name == entry.name))
                    .map(|entry| entry.name.clone())
                    .collect();
                ensure!(
                    self.selected == expected && (self.example.is_none() || !expected.is_empty()),
                    "example selection incomplete"
                );
                ensure!(
                    self.sampled == (self.evidence.requested_cases_per_generator > 0),
                    "generated campaign incomplete"
                );
                if let Some(definition) = &self.runtime.artifact().contract().app_contract {
                    ensure!(
                        self.errors_checked && self.obligations.is_empty(),
                        "required verification omitted"
                    );
                    if self.evidence.requested_cases_per_generator > 0 {
                        let expected: BTreeMap<_, _> = definition
                            .operations
                            .keys()
                            .cloned()
                            .chain(definition.errors.values().flat_map(|error| {
                                error.targets().map(|target| {
                                    format!("error:{}", error.verification_key(target))
                                })
                            }))
                            .map(|name| (name, self.evidence.requested_cases_per_generator))
                            .collect();
                        ensure!(
                            self.evidence.obligations == expected,
                            "verification obligations incomplete"
                        );
                        let mut expected_setups = BTreeMap::<String, u64>::new();
                        for operation in definition.operations.values() {
                            for setup in &operation.verification_setup {
                                *expected_setups.entry(setup.clone()).or_default() +=
                                    self.evidence.requested_cases_per_generator;
                            }
                        }
                        ensure!(
                            self.evidence.setup_counts == expected_setups,
                            "verification setup checks incomplete"
                        );
                        self.evidence.verification_complete = true;
                    }
                }
                self.evidence.snapshot = self.runtime.inspect()?;
                if !self.evidence.traces.is_empty() {
                    self.evidence.checks.extend(
                        [
                            "command-trace-replay",
                            "duplicate-delivery",
                            "schema-invalid-input-rejection",
                            "properties-after-each-command-and-completion",
                        ]
                        .map(str::to_owned),
                    );
                }
                self.complete = true;
                self.persist(None)?;
                return Ok(
                    json!({"artifact":self.evidence.artifact,"seed":self.evidence.seed,"examples":self.evidence.examples,"generated":self.evidence.generated,"checks":self.evidence.checks,"evidence":evidence_dir.join("development.json"),"instance":self.runtime.instance_path()}),
                );
            }
            _ => anyhow::bail!("unknown development capability: {}", request.action),
        }
        Ok(json!({}))
    }

    fn require_properties(&mut self, evidence_dir: &Path) -> Result<()> {
        let snapshot = self.runtime.application_snapshot()?;
        self.passing_properties.require(snapshot.as_value(), || {
            properties::evaluate(self.runtime.artifact(), snapshot.as_value())?
                .require(evidence_dir)
                .map(drop)
        })
    }

    pub fn is_complete(&self) -> bool {
        self.complete
    }

    pub fn persist(&mut self, failure: Option<String>) -> Result<()> {
        if failure.is_some() {
            self.evidence.failure = failure;
        }
        fs::write(
            self.runtime
                .instance_path()
                .parent()
                .context("development directory")?
                .join("development.json"),
            serde_json::to_vec_pretty(&self.evidence)?,
        )?;
        Ok(())
    }
}

/// Compatibility API for native conformance callers. The same Roc campaign used
/// by CLI and CI decides every example, generated case and verification phase.
pub fn exercise(
    runtime: &Runtime,
    example_name: Option<&str>,
    seed: u64,
    count: u64,
) -> Result<Evidence> {
    let mut campaign = Campaign::new(
        runtime.clone(),
        example_name,
        seed,
        count,
        CampaignTime::Local,
    )?;
    let outcome = crate::automation::run(
        &crate::automation::runner()?,
        &["exercise", example_name.unwrap_or(""), &count.to_string()],
        |request| campaign.effect(request),
    );
    campaign.persist(outcome.as_ref().err().map(|error| format!("{error:#}")))?;
    outcome?;
    ensure!(campaign.complete, "workflow omitted campaign completion");
    Ok(campaign.evidence)
}

pub fn verify(artifact: &Path, directory: &Path, seed: u64, count: u64) -> Result<Evidence> {
    verify_with_runner(
        artifact,
        directory,
        seed,
        count,
        &crate::automation::runner()?,
    )
}

pub fn verify_with_runner(
    artifact: &Path,
    directory: &Path,
    seed: u64,
    count: u64,
    runner: &Path,
) -> Result<Evidence> {
    verify_with_runner_imports(artifact, directory, seed, count, runner, &[])
}

pub fn verify_with_runner_imports(
    artifact: &Path,
    directory: &Path,
    seed: u64,
    count: u64,
    runner: &Path,
    imports: &[ImportedQueryFixture],
) -> Result<Evidence> {
    ensure!(
        (1..=100).contains(&count),
        "verification requires positive bounded cases"
    );
    let mut campaign = Campaign::new(
        create_verification_for_with_imports(artifact, directory, None, ACTOR, imports)?,
        None,
        seed,
        count,
        CampaignTime::Verification,
    )?;
    let outcome =
        crate::automation::run(runner, &["exercise", "", &count.to_string()], |request| {
            campaign.effect(request)
        });
    campaign.persist(outcome.as_ref().err().map(|error| format!("{error:#}")))?;
    outcome?;
    ensure!(
        campaign.complete && campaign.evidence.verification_complete,
        "workflow omitted required verification"
    );
    Ok(campaign.evidence)
}
