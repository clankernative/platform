use crate::{
    artifact::{Instance, LoadedArtifact},
    authority::{Change, Policy, RowFilter},
    identity::Id,
    protocol::{
        Boundary, Completion, Context, Database, ExecutionGuard, Instruction, Observation, Outcome,
        Phase, Reply, Request, Response, Row, SelectionOrder, SelectionPlan, SelectionPredicate,
        Step, Trace, Write, valid_selection_cursor,
    },
    schema::{Kind, Record, Schema},
    worker::Worker,
};
use anyhow::{Context as _, Result, bail, ensure};
use ring::digest::{SHA256, digest};
use rusqlite::{
    Connection, OptionalExtension, Transaction, params, params_from_iter, types::Value as SqlValue,
};
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

const MAX_STEPS: usize = 64;
const MAX_AFFECTED_ROWS: usize = 4_096;

#[cfg(test)]
#[path = "app_effect_tests.rs"]
mod app_effect_tests;

#[cfg(test)]
#[path = "integration_host_tests.rs"]
mod integration_host_tests;

#[cfg(test)]
#[path = "capture_delivery_host_tests.rs"]
mod capture_delivery_host_tests;

#[cfg(test)]
#[path = "google_workspace_host_tests.rs"]
mod google_workspace_host_tests;

#[cfg(test)]
#[path = "read_coverage_tests.rs"]
mod read_coverage_tests;

#[cfg(test)]
#[path = "runtime_input_replay_tests.rs"]
mod input_replay_tests;

#[cfg(test)]
#[path = "supply_tests.rs"]
mod supply_tests;

// Hosted here rather than beside `delegation` because it builds a `Runtime`
// directly, as every in-crate fixture does, and those fields are this module's.
#[cfg(test)]
#[path = "delegation_capability_tests.rs"]
pub(crate) mod delegation_capability_tests;

#[cfg(test)]
#[path = "delegation_status_tests.rs"]
mod delegation_status_tests;

// A closed test-only corruption of one reply from the ACTUAL compiled worker.
// No hook or selector exists in a production build. This does not qualify a
// malicious worker binary or replace artifact admission.
#[cfg(test)]
pub(crate) mod credential_reply_test_fault {
    use super::*;
    use std::{cell::RefCell, marker::PhantomData, rc::Rc, thread::ThreadId};

    enum ReplyFault {
        EffectsAfterCredentialMutation,
    }

    #[derive(Clone, PartialEq, Eq)]
    struct Selector {
        executor: ThreadId,
        database: PathBuf,
        scope: String,
        app: String,
        artifact: String,
        operation: String,
        invocation: String,
    }

    #[derive(Clone, Debug, serde::Serialize)]
    pub(crate) struct StagingEvidence {
        pub(crate) counts: [i64; 7],
        pub(crate) observations: Vec<(String, String)>,
        pub(crate) original_kind: String,
        pub(crate) original_instruction: String,
        pub(crate) original_model: String,
        pub(crate) consumed: usize,
    }

    struct State {
        selector: Selector,
        fault: ReplyFault,
        fired: bool,
        evidence: Option<StagingEvidence>,
    }

    thread_local! { static ACTIVE: RefCell<Option<State>> = const { RefCell::new(None) }; }

    pub(crate) struct Scope {
        selector: Selector,
        _executor: PhantomData<Rc<()>>,
    }

    impl Scope {
        pub(crate) fn observed(&self) -> Option<StagingEvidence> {
            ACTIVE.with(|state| {
                state
                    .borrow()
                    .as_ref()
                    .filter(|state| state.selector == self.selector)
                    .and_then(|state| state.evidence.clone())
            })
        }
    }

    impl Drop for Scope {
        fn drop(&mut self) {
            ACTIVE.with(|state| {
                let mut state = state.borrow_mut();
                if state
                    .as_ref()
                    .is_some_and(|state| state.selector == self.selector)
                {
                    *state = None;
                }
            });
        }
    }

    pub(crate) fn effects_after_credential_mutation(
        runtime: &Runtime,
        invocation: &str,
    ) -> Result<Scope> {
        let db = open(runtime.db())?;
        let operation: String = db.query_row(
            "SELECT operation FROM day2_invocations WHERE id=?1",
            [invocation],
            |row| row.get(0),
        )?;
        ensure!(
            crate::managed_credentials::issuance::access(runtime, &operation)?.interactive,
            "interactive response-corruption fixture required"
        );
        let selector = Selector {
            executor: std::thread::current().id(),
            database: runtime.db().to_owned(),
            scope: runtime.scope().into(),
            app: runtime.app().into(),
            artifact: runtime.artifact().id().into(),
            operation,
            invocation: invocation.into(),
        };
        ACTIVE.with(|state| -> Result<()> {
            let mut state = state.borrow_mut();
            ensure!(
                state.is_none(),
                "response-corruption scope already installed"
            );
            *state = Some(State {
                selector: selector.clone(),
                fault: ReplyFault::EffectsAfterCredentialMutation,
                fired: false,
                evidence: None,
            });
            Ok(())
        })?;
        Ok(Scope {
            selector,
            _executor: PhantomData,
        })
    }

    pub(super) fn replace(
        runtime: &Runtime,
        db: &Connection,
        request: &Request,
        original: Response,
    ) -> Result<Response> {
        ACTIVE.with(|state| -> Result<Response> {
            let mut state = state.borrow_mut();
            let Some(state) = state.as_mut() else { return Ok(original); };
            let selector = &state.selector;
            if state.fired || selector.executor != std::thread::current().id()
                || selector.database != runtime.db() || selector.scope != runtime.scope()
                || selector.app != runtime.app() || selector.artifact != runtime.artifact().id()
                || selector.operation != request.operation || selector.invocation != request.context.invocation_id {
                return Ok(original);
            }
            let Some((mutation_at, mutation)) = request.observations.iter().enumerate().find(|(_, entry)|
                entry.instruction.kind == "credential_issue" && entry.error.is_empty()) else { return Ok(original); };
            if !request.observations[mutation_at + 1..].iter().any(|entry|
                entry.instruction.kind == "create" && entry.instruction.model == "entries" && entry.error.is_empty()) {
                return Ok(original);
            }
            ensure!(original.consumed == request.observations.len(), "replay_consumption_mismatch");
            // Preserve genuine Failed/Done/unrelated replies. A decoded failure
            // must never masquerade as the expected injected whitelist refusal.
            if !matches!(original.decode()?, Reply::Pending(Step::Database(Database::Write {
                model: "key_receipts", change: Write::Create, ..
            }))) || original.instruction.kind != "create" { return Ok(original); }
            let issued: Value = crate::json::decode(mutation.result.as_bytes())?;
            let actual: Value = crate::json::decode(original.instruction.data.as_bytes())?;
            if actual != json!({"family":"clients", "lineage":issued["lineage"], "head":issued["version"], "revision":1}) {
                return Ok(original);
            }
            let mut counts = [0; 7];
            for (slot, table) in ["entries", "key_receipts", "day2_credential_lineages", "day2_credential_versions",
                "day2_credential_material", "day2_credential_deliveries", "day2_credential_receipts"].into_iter().enumerate() {
                counts[slot] = db.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| row.get(0))?;
            }
            state.evidence = Some(StagingEvidence { counts,
                observations: request.observations.iter().map(|entry| (entry.instruction.kind.clone(), entry.instruction.model.clone())).collect(),
                original_kind: original.kind.clone(), original_instruction: original.instruction.kind.clone(),
                original_model: original.instruction.model.clone(), consumed: original.consumed });
            state.fired = true;
            match state.fault {
                ReplyFault::EffectsAfterCredentialMutation => Ok(Response { kind: "pending".into(),
                    instruction: Instruction { kind: "effects".into(), ..Default::default() },
                    result: String::new(), error: String::new(), consumed: request.observations.len() }),
            }
        })
    }
}

/// Once state is initialized only the artifact the database activated may run,
/// so a tree (a release image, say) that does not carry it cannot serve. Replace
/// the loader's bare missing-file error with one naming both identities and the
/// required activation. Other failures pass through unchanged; never falls back.
pub(crate) fn activated_artifact_unavailable(
    active: &crate::authority_state::ActiveAuthority,
    desired: &Path,
    error: anyhow::Error,
) -> anyhow::Error {
    let missing = error
        .downcast_ref::<std::io::Error>()
        .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound);
    if !missing {
        return error;
    }
    let requested = desired
        .file_name()
        .and_then(|name| name.to_str())
        .map(|name| format!("sha256:{name}"))
        .filter(|id| day2_assets::hash_part(id).is_ok())
        .unwrap_or_else(|| desired.display().to_string());
    let requested = if requested == active.artifact_id {
        String::new()
    } else {
        format!(" The instance requests {requested}, which is not activated.")
    };
    anyhow::anyhow!(
        "active_artifact_unavailable: the database's activated artifact {} is not present at {}.{requested} Activate the new artifact with the maintenance workflow before deploying it",
        active.artifact_id,
        active.artifact_path
    )
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ObservedPage {
    items: Vec<Row>,
    #[serde(rename = "has_more")]
    _has_more: bool,
    #[serde(rename = "next_after")]
    _next_after: Value,
}

pub(crate) fn observed_target(observation: &Observation, model: &str, target: &Row) -> bool {
    observation.error.is_empty()
        && observation.instruction.model == model
        && match observation.instruction.kind.as_str() {
            "get" | "create" | "update" => {
                serde_json::from_str::<Row>(&observation.result).is_ok_and(|row| row == *target)
            }
            "page" | "select_page" | "index_page" => {
                serde_json::from_str::<ObservedPage>(&observation.result)
                    .is_ok_and(|page| page.items.contains(target))
            }
            "find" => serde_json::from_str::<Vec<Row>>(&observation.result)
                .is_ok_and(|rows| rows.len() == 1 && rows[0] == *target),
            _ => false,
        }
}

#[cfg(test)]
mod observed_target_tests {
    use super::*;

    #[test]
    fn only_the_scheduled_typed_interruption_is_expected() {
        let error = Fault::AfterPrepare
            .interruption("simulated_process_loss")
            .context("execution interrupted");
        assert!(Fault::AfterPrepare.caused(&error));
        assert!(!Fault::AfterCommit.caused(&error));
        assert!(!Fault::None.caused(&error));
        assert!(!Fault::AfterPrepare.caused(&anyhow::anyhow!("simulated_process_loss")));
    }

    #[test]
    fn only_exact_successful_host_rows_authenticate_a_child_target() -> Result<()> {
        let target = Row {
            id: 17.into(),
            version: 3,
            created_at: 100,
            data: "{}".into(),
        };
        for kind in ["get", "create", "update", "page", "select_page", "find"] {
            let result = if matches!(kind, "page" | "select_page") {
                json!({"items":[target],"has_more":false,"next_after":17}).to_string()
            } else if kind == "find" {
                serde_json::to_string(&vec![target.clone()])?
            } else {
                serde_json::to_string(&target)?
            };
            let mut observation = Observation {
                instruction: Instruction {
                    kind: kind.into(),
                    model: "reports".into(),
                    ..Instruction::default()
                },
                result,
                error: String::new(),
            };
            assert!(observed_target(&observation, "reports", &target));
            assert!(!observed_target(&observation, "another_model", &target));
            assert!(!observed_target(
                &observation,
                "reports",
                &Row {
                    id: 18.into(),
                    ..target.clone()
                }
            ));
            assert!(!observed_target(
                &observation,
                "reports",
                &Row {
                    version: 4,
                    ..target.clone()
                }
            ));
            assert!(!observed_target(
                &observation,
                "reports",
                &Row {
                    data: "{\"forged\":true}".into(),
                    ..target.clone()
                }
            ));
            observation.error = "denied".into();
            assert!(!observed_target(&observation, "reports", &target));
        }
        for rows in [vec![], vec![target.clone(), target.clone()]] {
            let observation = Observation {
                instruction: Instruction {
                    kind: "find".into(),
                    model: "reports".into(),
                    ..Instruction::default()
                },
                result: serde_json::to_string(&rows)?,
                error: String::new(),
            };
            assert!(!observed_target(&observation, "reports", &target));
        }
        Ok(())
    }
}
#[cfg(test)]
mod unsigned_storage_tests {
    use super::*;
    use day2_contracts::numeric::Unsigned;
    use std::collections::BTreeMap;

    #[test]
    fn u64_values_roundtrip_exactly_through_sqlite_and_json_after_reopen() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let path = temporary.path().join("unsigned.sqlite");
        let kind = Kind::Unsigned(Unsigned::U64);
        let record = Record {
            fields: BTreeMap::from([("count".into(), kind.clone())]),
            roc_type: Some("Models.Count".into()),
            identity: None,
        };
        let schema = Schema {
            domains: BTreeMap::new(),
            models: BTreeMap::from([("counts".into(), record.clone())]),
            inputs: BTreeMap::from([("counts".into(), record.clone())]),
            foreign_keys: vec![],
            rollups: Vec::new(),
            page_indexes: Vec::new(),
            indexes: vec![],
            owners: Default::default(),
        };
        let values = [
            0,
            1,
            u64::from(u32::MAX) + 1,
            i64::MAX as u64,
            i64::MAX as u64 + 1,
            u64::MAX,
        ];
        {
            let connection = Connection::open(&path)?;
            for statement in schema.ddl()? {
                connection.execute_batch(&statement)?;
            }
            for value in values {
                connection.execute(
                    "INSERT INTO counts (version,created_at,count) VALUES (1,0,?1)",
                    [sql_value(&kind, &json!(value))?],
                )?;
            }
        }
        let connection = Connection::open(&path)?;
        for (index, value) in values.into_iter().enumerate() {
            let row = get(&connection, "counts", &record, (index as i64 + 1).into())?;
            assert_eq!(row.data, format!("{{\"count\":{value}}}"));
            let decoded: Value = serde_json::from_str(&row.data)?;
            assert_eq!(decoded["count"].as_u64(), Some(value));
        }
        let mut statement = connection.prepare("SELECT id FROM counts ORDER BY count DESC")?;
        let ids = statement
            .query_map([], |row| row.get::<_, i64>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        assert_eq!(ids, (1..=values.len() as i64).rev().collect::<Vec<_>>());
        for invalid in [
            json!(-1),
            json!(1.5),
            json!("18446744073709551615"),
            Value::Null,
        ] {
            assert!(sql_value(&kind, &invalid).is_err());
        }
        // Fail closed when loading malformed bytes, even if a database was tampered with.
        connection.pragma_update(None, "ignore_check_constraints", true)?;
        connection.execute("UPDATE counts SET count=?1 WHERE id=1", [vec![0_u8; 7]])?;
        assert!(get(&connection, "counts", &record, 1.into()).is_err());
        Ok(())
    }
}

/// Why an invocation exists, and which application asked for it.
///
/// One argument rather than two adjacent strings, because `(trigger, caller)` at
/// a call site is two things a reader has to keep in the right order.
pub(crate) struct Cause<'a> {
    trigger: crate::audit::Trigger,
    /// The principal the work is for.
    actor: &'a str,
    caller: &'a str,
    /// Who the host verified, when that is not the principal the work is for.
    /// Empty means they are the same, which is the ordinary case.
    authenticated: &'a str,
    origin: Option<&'a crate::iap::Verified>,
    remote: Option<&'a crate::delegation_commands::Admission>,
    remote_fence: bool,
    credential: Option<&'a crate::managed_credentials::ingress::Admission>,
}

pub(crate) struct RequestIdentity<'a> {
    pub actor: &'a str,
    pub origin: Option<&'a crate::iap::Verified>,
}

/// One principal making a request on behalf of another, at an edge.
///
/// The three travel together because they are meaningless apart: the rule that
/// permits the pair is looked up by the path it arrived on.
pub struct ActingAs<'a> {
    /// Who the host verified.
    pub authenticated: &'a str,
    /// Who the work is for, and whom the operation's policy authorizes.
    pub actor: &'a str,
    pub trigger: crate::audit::Trigger,
}

impl<'a> Cause<'a> {
    /// A call another application in this instance is making, for the principal
    /// it was already acting for.
    pub(crate) fn delegated(actor: &'a str, caller: &'a str, authenticated: &'a str) -> Self {
        Self {
            trigger: crate::audit::Trigger::Delegated,
            actor,
            caller,
            authenticated,
            origin: None,
            remote: None,
            remote_fence: true,
            credential: None,
        }
    }

    pub(crate) fn remote(mut self, admission: &'a crate::delegation_commands::Admission) -> Self {
        self.remote = Some(admission);
        self
    }
}

pub(crate) const PLATFORM_DDL: &str = "
CREATE TABLE day2_meta(key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
CREATE TABLE day2_invocations(
 id TEXT PRIMARY KEY, operation TEXT NOT NULL, actor TEXT NOT NULL, input TEXT NOT NULL,
 artifact TEXT NOT NULL, now INTEGER NOT NULL, status TEXT NOT NULL CHECK(status IN ('pending','success','failure')),
 outcome TEXT, trace TEXT,
 trigger TEXT NOT NULL DEFAULT 'request' CHECK(length(trigger) BETWEEN 1 AND 32),
 caller TEXT NOT NULL DEFAULT '' CHECK(length(caller) <= 512),
 authenticated TEXT NOT NULL DEFAULT '' CHECK(length(authenticated) <= 512),
 delegation_rule TEXT NOT NULL DEFAULT '' CHECK(length(delegation_rule) <= 160)) STRICT;
CREATE TABLE day2_audit(invocation TEXT PRIMARY KEY REFERENCES day2_invocations(id),
 actor TEXT NOT NULL, operation TEXT NOT NULL, status TEXT NOT NULL, at INTEGER NOT NULL) STRICT;
CREATE TABLE day2_migrations(id TEXT PRIMARY KEY, source TEXT NOT NULL, target TEXT NOT NULL) STRICT;
CREATE TABLE day2_id_seeds(invocation TEXT PRIMARY KEY REFERENCES day2_invocations(id), seed BLOB NOT NULL CHECK(length(seed)=32)) STRICT;
";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    None,
    FailAfterWrite(usize),
    InterruptAfterWrite(usize),
    ExitAfterWrite(usize),
    BeforeCommit,
    AfterCommit,
    AfterPrepare,
    AfterDecisionCommit,
    AfterExternal(usize),
}

/// Whether an attempt continues a wait the budget ledger already began, and on
/// which refused reservation. Only the command scheduler knows, because it
/// holds refused work between its probes; every other caller starts afresh.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BudgetWait<'a> {
    New,
    Continuing { reservation: &'a str },
}

/// Whether an interrupted attempt is audited. The ledger refusing the same
/// reservation of a waiting invocation again is not another interruption: the
/// first refusal of its wait is audited, and auditing every probe would grow
/// the stream for as long as capacity stays held. A refusal of another
/// reservation, at a later step, starts a new wait. Everything else is audited.
pub(crate) fn audits_interruption(error: &anyhow::Error, wait: BudgetWait<'_>) -> bool {
    match wait {
        BudgetWait::New => true,
        BudgetWait::Continuing { reservation } => {
            crate::budget::refused(error).is_none_or(|refused| refused.reservation != reservation)
        }
    }
}

#[derive(Debug)]
struct InjectedInterruption {
    fault: Fault,
    code: &'static str,
}

impl std::fmt::Display for InjectedInterruption {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code)
    }
}

impl std::error::Error for InjectedInterruption {}

impl Fault {
    pub(crate) fn interruption(self, code: &'static str) -> anyhow::Error {
        InjectedInterruption { fault: self, code }.into()
    }

    /// Only the interruption requested by this schedule is an expected failure.
    pub fn caused(self, error: &anyhow::Error) -> bool {
        error
            .downcast_ref::<InjectedInterruption>()
            .is_some_and(|interruption| self != Self::None && interruption.fault == self)
    }
}

#[derive(Clone)]
pub struct Runtime {
    integrations: Arc<crate::integration_host::Host>,
    app_calls: Option<Arc<dyn crate::delegation::AppCallPort>>,
    pub(crate) credentials: Option<Arc<dyn crate::managed_credentials::issuance::Authority>>,
    pub(crate) connections: Option<Arc<dyn crate::oauth::usage::Authority>>,
    instance_path: PathBuf,
    // Exact parsed selection captured at load; never reconstructed from a later file.
    instance_digest: String,
    // Immutable process selection DATA; admission is rechecked in SQLite.
    executor_generation: Arc<OnceLock<String>>,
    // Original published selector DATA, captured before native input path
    // canonicalization. Only native Runtime construction carries it forward.
    restore_registry_selector: Option<PathBuf>,
    app: String,
    db: PathBuf,
    // Closed selection DATA from the fixed native Runtime constructor. A
    // pathname cannot select native execution or substitute its live owner.
    native_database: Option<native_storage::NativeDatabaseSelection>,
    scope: String,
    /// The installation's verified edge domain, as declared when this runtime
    /// loaded. Activated `domain:` entries admit only while it still matches.
    hosted_domain: Option<String>,
    rolling: bool,
    artifact: Arc<LoadedArtifact>,
    host: Arc<dyn crate::host::Host>,
    inputs: crate::host_inputs::Inputs,
}

/// Admitted desired schema inputs for a fresh memory-only image. This has no
/// database pathname, Runtime, writer permission or native holder authority.
/// Loading it never inspects or creates the installation's serving state.
pub(crate) struct InitialStoreMetadata {
    instance_path: PathBuf,
    instance_selector: PathBuf,
    instance_digest: day2_capabilities::Digest,
    app: String,
    scope: String,
    artifact: LoadedArtifact,
    host: crate::host::System,
}

impl InitialStoreMetadata {
    /// Bind the canonical layout already checked by the caller to this input.
    /// The original published selector remains separate DATA for later checks.
    pub(crate) fn require_input_path(&self, selected: &Path) -> Result<()> {
        ensure!(
            self.instance_path == selected,
            "native_runtime_input_path_changed"
        );
        Ok(())
    }

    /// Desired configuration checks only, before enrollment or inside a genuine
    /// native scope. Neither this metadata nor the returned Instance creates a
    /// role, native acquisition or authority; consumers supply their own scope.
    pub(crate) fn require_native_selection(
        &self,
        selected: &day2_capabilities::security_epoch::EpochStore,
        artifact: &day2_capabilities::Digest,
        policy: &day2_capabilities::security_epoch::bootstrap::InitialBootstrapPolicy,
    ) -> Result<Instance> {
        let requested: Result<Instance> = (|| {
            require_current_instance_selector(&self.instance_selector, &self.instance_path)?;
            let instance = Instance::load(&self.instance_path)?;
            ensure!(
                day2_capabilities::Digest::of(&instance)? == self.instance_digest,
                crate::error::Failure::InstallationChanged
            );
            ensure!(
                self.app == selected.scope.app.as_str()
                    && self.scope
                        == format!(
                            "{}/{}/{}",
                            selected.scope.installation.as_str(),
                            selected.scope.environment.as_str(),
                            selected.scope.app.as_str()
                        )
                    && self.artifact.id() == artifact.as_str(),
                "native_runtime_metadata_selection_changed"
            );
            let control = instance
                .control
                .as_ref()
                .context("native_runtime_epoch_catalog_missing")?;
            let mut policies = control
                .security_bootstraps
                .values()
                .filter(|policy| policy.scope.app.as_str() == self.app);
            ensure!(
                policies.next() == Some(policy) && policies.next().is_none(),
                "native_runtime_bootstrap_selection_missing_or_changed"
            );
            let mut stores = control
                .security_epochs
                .values()
                .filter(|store| store.scope.app.as_str() == self.app);
            ensure!(
                stores.next() == Some(selected) && stores.next().is_none(),
                "native_runtime_epoch_selection_changed"
            );
            Ok(instance)
        })();
        // The selector can switch while the old immutable file is being read.
        // Evaluate this post even after reload/validation failure; the primary
        // error is retained and native callers poison their actual owner.
        let checked =
            require_current_instance_selector(&self.instance_selector, &self.instance_path);
        let instance = requested?;
        checked?;
        Ok(instance)
    }

    pub(crate) fn load(instance_path: &Path, app: &str) -> Result<Self> {
        let instance_selector = instance_path.to_path_buf();
        let instance_path = instance_path.canonicalize()?;
        let instance = Instance::load(&instance_path)?;
        let binding = instance.apps.get(app).context("app_not_installed")?;
        let parent = instance_path.parent().context("instance directory")?;
        let artifact = LoadedArtifact::load(&parent.join(&binding.artifact))?;
        Self::admit(instance_path, instance_selector, app, instance, artifact)
    }

    fn admit(
        instance_path: PathBuf,
        instance_selector: PathBuf,
        app: &str,
        instance: Instance,
        artifact: LoadedArtifact,
    ) -> Result<Self> {
        artifact.require_current_api()?;
        validate_artifact_binding(&instance, app, &artifact)?;
        Ok(Self {
            scope: instance.scope(app)?,
            instance_digest: day2_capabilities::Digest::of(&instance)?,
            instance_path,
            instance_selector,
            app: app.to_owned(),
            artifact,
            host: crate::host::System(crate::host_inputs::Inputs::default()),
        })
    }

    #[cfg(test)]
    pub(crate) fn from_artifact_for_tests(
        instance_path: PathBuf,
        app: &str,
        artifact: LoadedArtifact,
    ) -> Result<Self> {
        let instance = Instance::load(&instance_path)?;
        let instance_selector = instance_path.clone();
        Self::admit(instance_path, instance_selector, app, instance, artifact)
    }

    pub(crate) fn app(&self) -> &str {
        &self.app
    }

    pub(crate) fn scope(&self) -> &str {
        &self.scope
    }

    pub(crate) fn artifact(&self) -> &LoadedArtifact {
        &self.artifact
    }

    /// Published selector and admitted content DATA only. The native registry
    /// reader still retains its actual admin loan and configuration handles.
    pub(crate) fn restore_registry_selector_data(&self) -> (PathBuf, day2_capabilities::Digest) {
        (self.instance_selector.clone(), self.instance_digest.clone())
    }

    /// The caller owns the fresh in-memory transaction and original native
    /// phase. Metadata admission grants neither persistent storage nor serving.
    pub(crate) fn initialize_in_transaction(&self, tx: &Transaction<'_>) -> Result<()> {
        SchemaInitialization {
            instance_path: &self.instance_path,
            app: &self.app,
            scope: &self.scope,
            artifact: &self.artifact,
            host: &self.host,
            fresh_selection: Some(&self.instance_digest),
        }
        .initialize_in_transaction(tx)
    }
}

// A pinned old file is not the current desired configuration after an atomic
// selector switch. This is filesystem DATA, never native permission; callers
// retain their own original and permanent refusal around the entire load.
fn require_current_instance_selector(selector: &Path, pinned: &Path) -> Result<()> {
    ensure!(
        selector.canonicalize()? == pinned,
        crate::error::Failure::InstallationChanged
    );
    Ok(())
}

#[cfg(test)]
mod native_desired_selector_tests {
    use super::require_current_instance_selector;

    #[test]
    fn current_selector_refuses_a_switch_while_the_pinned_old_file_still_exists()
    -> anyhow::Result<()> {
        use std::{fs, os::unix::fs::symlink};
        let root = tempfile::tempdir()?;
        let first = root.path().join("first.json");
        let second = root.path().join("second.json");
        let selector = root.path().join("current.json");
        fs::write(&first, b"unchanged old configuration")?;
        fs::write(&second, b"current replacement configuration")?;
        symlink(&first, &selector)?;
        let pinned = first.canonicalize()?;
        require_current_instance_selector(&selector, &pinned)?;
        // Model the selector move during reload: the old file stays readable
        // with the same bytes, but it cannot pass the independent final join.
        fs::remove_file(&selector)?;
        symlink(&second, &selector)?;
        assert_eq!(fs::read(&pinned)?, b"unchanged old configuration");
        assert!(require_current_instance_selector(&selector, &pinned).is_err());
        fs::remove_file(&selector)?;
        assert!(require_current_instance_selector(&selector, &pinned).is_err());
        Ok(())
    }

    fn selected_call(expression: &syn::Expr) -> bool {
        matches!(expression,syn::Expr::Call(call)
            if matches!(&*call.func,syn::Expr::Path(path) if path.path.is_ident("require_current_instance_selector"))
                && call.args.len()==2 && call.args.iter().zip(["instance_selector","instance_path"]).all(|(argument,expected)|
                    matches!(argument,syn::Expr::Reference(reference)
                        if matches!(&*reference.expr,syn::Expr::Field(field)
                            if matches!(&*field.base,syn::Expr::Path(path) if path.path.is_ident("self"))
                                && matches!(&field.member,syn::Member::Named(name) if name==expected)))))
    }

    fn propagated(statement: &syn::Stmt, expected: &str) -> bool {
        matches!(statement,syn::Stmt::Expr(syn::Expr::Try(tried),Some(_))
            if matches!(&*tried.expr,syn::Expr::Path(path) if path.path.is_ident(expected)))
    }

    fn contract(method: &syn::ImplItemFn) -> bool {
        let statements = &method.block.stmts;
        if statements.len() != 5 {
            return false;
        }
        let syn::Stmt::Local(requested) = &statements[0] else {
            return false;
        };
        let Some(init) = &requested.init else {
            return false;
        };
        let syn::Expr::Call(call) = &*init.expr else {
            return false;
        };
        let syn::Expr::Paren(paren) = &*call.func else {
            return false;
        };
        let syn::Expr::Closure(closure) = &*paren.expr else {
            return false;
        };
        let syn::Expr::Block(block) = &*closure.body else {
            return false;
        };
        matches!(block.block.stmts.first(),Some(syn::Stmt::Expr(syn::Expr::Try(tried),Some(_))) if selected_call(&tried.expr))
            && matches!(&statements[1],syn::Stmt::Local(local)
                if matches!(&local.pat,syn::Pat::Ident(name) if name.ident=="checked")
                    && local.init.as_ref().is_some_and(|init|selected_call(&init.expr)))
            && matches!(&statements[2],syn::Stmt::Local(local)
                if matches!(local.init.as_ref().map(|init|&*init.expr),Some(syn::Expr::Try(tried))
                    if matches!(&*tried.expr,syn::Expr::Path(path) if path.path.is_ident("requested"))))
            && propagated(&statements[3], "checked")
    }

    #[test]
    fn actual_native_selection_checks_both_selector_joins_and_keeps_reload_error_primary() {
        let file = syn::parse_file(include_str!("store.rs")).unwrap();
        let actual = file
            .items
            .iter()
            .find_map(|item| {
                let syn::Item::Impl(owner) = item else {
                    return None;
                };
                let syn::Type::Path(path) = &*owner.self_ty else {
                    return None;
                };
                if !path.path.is_ident("InitialStoreMetadata") {
                    return None;
                }
                owner.items.iter().find_map(|item| match item {
                    syn::ImplItem::Fn(method) if method.sig.ident == "require_native_selection" => {
                        Some(method)
                    }
                    _ => None,
                })
            })
            .unwrap();
        assert!(contract(actual));
        let mut no_post = actual.clone();
        no_post.block.stmts[1] = syn::parse_quote!(let checked:Result<()>=Ok(()););
        assert!(!contract(&no_post));
        let mut ignored = actual.clone();
        ignored.block.stmts[3] = syn::parse_quote!(let _=checked;);
        assert!(!contract(&ignored));
        let mut early = actual.clone();
        early.block.stmts.insert(1, syn::parse_quote!(requested?;));
        assert!(!contract(&early));
        let mut reversed = actual.clone();
        reversed.block.stmts.swap(2, 3);
        assert!(!contract(&reversed));
        let mut wrong = actual.clone();
        wrong.block.stmts[1] = syn::parse_quote!(let checked=require_current_instance_selector(&other.selector,&other.path););
        assert!(!contract(&wrong));
    }
}

pub(crate) fn validate_artifact_binding(
    instance: &Instance,
    app: &str,
    artifact: &LoadedArtifact,
) -> Result<()> {
    let binding = instance.apps.get(app).context("app_not_installed")?;
    // A binding for a schedule this artifact does not declare would silently do
    // nothing -- which is exactly how a renamed schedule stops running without
    // anyone noticing. Refuse it here, where the operator can still see why.
    for name in binding.schedules.keys() {
        ensure!(
            artifact
                .contract()
                .schedules
                .iter()
                .any(|schedule| &schedule.name == name),
            "schedule_binding_names_no_declared_schedule: {name}"
        );
    }
    for (name, schedule) in &binding.schedules {
        ensure!(
            !schedule.actor.trim().is_empty(),
            "schedule_binding_requires_an_actor: {name}"
        );
    }
    // The same rule for endpoints: a binding naming an endpoint this artifact
    // does not declare would accept deliveries for nothing, or silently stop
    // accepting them when an endpoint is renamed.
    for (name, endpoint) in &binding.ingress {
        ensure!(
            artifact
                .contract()
                .ingress
                .iter()
                .any(|declared| &declared.name == name),
            "endpoint_binding_names_no_declared_endpoint: {name}"
        );
        ensure!(
            !endpoint.actor.trim().is_empty(),
            "endpoint_binding_requires_an_actor: {name}"
        );
        ensure!(
            endpoint.connection.revision > 0 && !endpoint.connection.id.trim().is_empty(),
            "endpoint_binding_requires_a_connection: {name}"
        );
        if !endpoint.disabled {
            let declared = artifact
                .contract()
                .ingress
                .iter()
                .find(|declared| &declared.name == name)
                .context("endpoint declaration missing")?;
            let live = instance
                .resources
                .as_ref()
                .and_then(|catalog| catalog.connections.get(&endpoint.connection.id))
                .filter(|definition| definition.revision == endpoint.connection.revision)
                .and_then(|definition| definition.live.as_ref())
                .with_context(|| format!("endpoint_connection_missing_or_stale: {name}"))?;
            crate::ingress::validate_connection(&declared.provider, live)
                .with_context(|| format!("invalid_endpoint_connection: {name}"))?;
        }
    }
    Ok(())
}

/// The same initializer serves an ordinary admitted Runtime and fresh-image
/// metadata, without constructing a Runtime or opening a database for the latter.
struct SchemaInitialization<'a> {
    instance_path: &'a Path,
    app: &'a str,
    scope: &'a str,
    artifact: &'a LoadedArtifact,
    host: &'a dyn crate::host::Host,
    fresh_selection: Option<&'a day2_capabilities::Digest>,
}

impl SchemaInitialization<'_> {
    fn artifact(&self) -> &LoadedArtifact {
        self.artifact
    }

    fn check_binding(&self, connection: &Connection) -> Result<()> {
        check_storage_binding(connection, self.artifact, self.scope)
    }

    pub(crate) fn initialize_in_transaction(&self, tx: &Transaction<'_>) -> Result<()> {
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='day2_meta')",
            [],
            |row| row.get(0),
        )?;
        if exists {
            ensure!(
                self.fresh_selection.is_none(),
                "initial_schema_requires_empty_database"
            );
            self.check_binding(tx)?;
            ensure!(
                crate::authority_state::exists(tx)?,
                "authority_migration_required: explicitly activate current authority"
            );
        } else {
            self.artifact.require_current_api()?;
            tx.execute_batch(PLATFORM_DDL)?;
            for statement in self.artifact.contract().schema.ddl()? {
                tx.execute_batch(&statement)?;
            }
            index_page::install_key(tx, &self.artifact.contract().schema)?;
            for (key, value) in [
                ("scope", self.scope.to_owned()),
                ("schema", self.artifact.contract().schema_digest.clone()),
                (
                    "schema_json",
                    serde_json::to_string(&self.artifact.contract().schema)?,
                ),
            ] {
                tx.execute("INSERT INTO day2_meta VALUES(?1,?2)", (key, value))?;
            }
            let desired = Instance::load(self.instance_path)?;
            if let Some(expected) = self.fresh_selection {
                ensure!(
                    &day2_capabilities::Digest::of(&desired)? == expected,
                    crate::error::Failure::InstallationChanged
                );
            }
            ensure!(
                desired.scope(self.app)? == self.scope,
                crate::error::Failure::InstallationChanged
            );
            crate::authority_state::initialize_new(
                tx,
                self.scope,
                self.app,
                self.artifact,
                self.host,
                &desired,
            )?;
        }
        index_page::validate_storage(tx, &self.artifact.contract().schema)?;
        if self.fresh_selection.is_none() {
            crate::rollout::install(tx)?;
        }
        crate::audit::upgrade(tx)?;
        crate::delegation::upgrade_origin(tx)?;
        crate::delegation_commands::upgrade(tx)?;
        crate::invocations::upgrade(tx)?;
        crate::resources::upgrade(tx)?;
        crate::budget::upgrade(tx)?;
        crate::preparation::upgrade(tx)?;
        crate::capture_delivery::upgrade(tx)?;
        crate::execution::upgrade(tx)?;
        crate::recovery::upgrade(tx)?;
        upgrade_selection_cursors(tx)?;
        crate::authority_state::upgrade(tx)?;
        if !exists {
            crate::app_secrets::install(tx)?;
            crate::app_export::install(tx)?;
        }
        crate::oauth::schema::admit_with_runtime_hook(tx, |db| {
            // Recreate only exact historical credential units containing no
            // credential rows, within this same initialization transaction.
            crate::managed_credentials::store::replace_empty_historical_unit(db)?;
            crate::managed_credentials::store::install_schema(db)?;
            crate::managed_credentials::issuance::install(db)?;
            // Admit the fresh-owner unit on the actual runtime connection,
            // under the same cumulative budget as the credential schema.
            crate::oauth::fresh_owner::install(db)?;
            if !self
                .artifact()
                .contract()
                .connection_declarations
                .is_empty()
            {
                crate::oauth::usage::install(db)?;
            }
            // Newly installed peers are admitted under the same cumulative
            // counter before the writer may publish their initialized shape.
            crate::managed_credentials::store::install_schema(db)
        })?;
        Ok(())
    }
}

pub(crate) fn open(path: &Path) -> Result<Connection> {
    use std::os::unix::fs::PermissionsExt;
    // A Runtime pathname is selection DATA, never the current participant or
    // enrolled role. Refuse BEFORE SQLite open/recovery on this raw adapter.
    require_ordinary_database(path)?;
    let mut connection = Connection::open(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    configure_connection(&mut connection)?;
    Ok(connection)
}

pub(crate) fn require_ordinary_database(path: &Path) -> Result<()> {
    ensure!(
        !native_storage::is_native_database_path(path)?,
        "native_runtime_sql_owner_required"
    );
    Ok(())
}

/// The same bounded SQLite execution settings apply to an owned fresh memory
/// database. Configuring a connection supplies no storage or epoch authority.
pub(crate) fn configure_connection(connection: &mut ::rusqlite::Connection) -> Result<()> {
    connection.busy_timeout(Duration::from_secs(2))?;
    configure_sqlite_common(connection)
}

/// Fixed native-backup connection settings only, not source permission or a
/// readonly assertion. Disable waits BEFORE any shared configuration SQL. A
/// genuine source reader separately requires SQLite's actual READ_ONLY mode.
pub(crate) fn configure_connection_no_wait(connection: &mut ::rusqlite::Connection) -> Result<()> {
    connection.busy_handler::<fn(i32) -> bool>(None)?;
    configure_sqlite_common(connection)
}

fn configure_sqlite_common(connection: &mut ::rusqlite::Connection) -> Result<()> {
    connection.pragma_update(None, "foreign_keys", true)?;
    connection.pragma_update(None, "synchronous", "FULL")?;
    connection.pragma_update(None, "trusted_schema", false)?;
    let ticks = Arc::new(AtomicUsize::new(0));
    connection.progress_handler(
        1_000,
        Some(move || {
            let runtime_exhausted = ticks.fetch_add(1, Ordering::Relaxed) > 10_000;
            crate::oauth::schema::admission_step(1_000) || runtime_exhausted
        }),
    )?;
    Ok(())
}

mod native_storage;
pub(crate) use native_storage::admit_restored_snapshot;
pub(crate) use native_storage::check_controller_sqlite_files;
pub(crate) use native_storage::check_controller_sqlite_opened_files;
pub(crate) use native_storage::refuse_raw_schema_admission;
pub(crate) use native_storage::{ControllerAdminData, ControllerAdminSqlite};
pub(crate) use native_storage::{
    NativeSqliteKeeper, SqliteKeeperLayout, require_unopened_native_sqlite,
};
pub(crate) use native_storage::{RuntimeSql, SqlDecision, budget_atomic};
pub(crate) use native_storage::{check_authentication_sqlite, open_authentication_sqlite};

impl Runtime {
    pub(crate) fn rolling(&self) -> bool {
        self.rolling
    }

    pub(crate) fn credential_authority(
        &self,
    ) -> Result<&dyn crate::managed_credentials::issuance::Authority> {
        self.credentials
            .as_deref()
            .context("credential key and epoch authority unavailable")
    }

    #[cfg(test)]
    pub(crate) fn from_artifact_for_tests(
        instance_path: PathBuf,
        app: String,
        db: PathBuf,
        artifact: LoadedArtifact,
    ) -> Result<Self> {
        let instance = Instance::load(&instance_path)?;
        let inputs = crate::host_inputs::Inputs::default();
        Ok(Self {
            integrations: Arc::new(crate::integration_host::Host::local(&instance_path)?),
            app_calls: None,
            credentials: None,
            connections: None,
            rolling: instance
                .apps
                .get(&app)
                .and_then(|binding| binding.runtime.as_ref())
                .is_some_and(|profile| profile.rolling()),
            instance_digest: crate::digest(&serde_json::to_vec(&instance)?),
            executor_generation: Arc::new(OnceLock::new()),
            restore_registry_selector: None,
            native_database: None,
            scope: instance.scope(&app)?,
            hosted_domain: instance.identity.map(|identity| identity.hosted_domain),
            instance_path,
            app,
            db,
            artifact: Arc::new(artifact),
            host: Arc::new(crate::host::System(inputs.clone())),
            inputs,
        })
    }

    /// Lower selection DATA only. This cannot construct an enrolled role,
    /// keeper, Current or SQL owner, even when every metadata value matches.
    #[cfg(test)]
    pub(crate) fn from_native_metadata_for_tests(
        instance_path: PathBuf,
        app: String,
        db: PathBuf,
        artifact: LoadedArtifact,
    ) -> Result<Self> {
        let mut runtime = Self::from_artifact_for_tests(instance_path, app, db.clone(), artifact)?;
        runtime.native_database = Some(native_storage::NativeDatabaseSelection::metadata_fixture(
            db,
        ));
        Ok(runtime)
    }

    /// Install a host-owned app-call adapter. Application code cannot select an
    /// endpoint or supply an identity proof; the host constructs both.
    pub fn with_app_call_port(mut self, port: Arc<dyn crate::delegation::AppCallPort>) -> Self {
        self.app_calls = Some(port);
        self
    }

    /// Host-owned adapter; never exposed through the application SDK.
    pub fn app_call_port(&self) -> Option<&Arc<dyn crate::delegation::AppCallPort>> {
        self.app_calls.as_ref()
    }

    pub(crate) fn integrations(&self) -> &crate::integration_host::Host {
        self.integrations.as_ref()
    }

    /// Replace the provider host, selecting live or simulated dispatch. The
    /// deterministic campaign uses this to run every adapter offline; it is no
    /// longer test-only, because running offline is a supported mode rather than
    /// a testing convenience.
    pub(crate) fn with_integrations(mut self, host: crate::integration_host::Host) -> Self {
        self.integrations = Arc::new(host);
        self
    }
    /// The hosted domain the installation declared when this runtime loaded.
    pub(crate) fn hosted_domain(&self) -> Option<&str> {
        self.hosted_domain.as_deref()
    }

    pub fn instance_path(&self) -> &Path {
        &self.instance_path
    }

    /// Selection DATA only. The registry source still requires its genuine
    /// native owner and checks this actual selector through retained handles.
    pub(crate) fn restore_registry_path(&self) -> Result<&Path> {
        self.restore_registry_selector
            .as_deref()
            .context("restore_registry_native_selector_required")
    }

    pub fn app(&self) -> &str {
        &self.app
    }

    pub fn db(&self) -> &Path {
        &self.db
    }

    /// Classification DATA only. Current native permission still requires the
    /// actual retained participant and enrolled stage at each consumer.
    pub(crate) fn uses_native_storage(&self) -> bool {
        self.native_database.is_some()
    }

    /// One complete snapshot under the actual current native owner. Only owned
    /// result DATA escapes; no connection or snapshot survives the callback.
    pub(crate) fn sql_read<T>(
        &self,
        operation: impl for<'sql> FnOnce(&'sql Connection) -> Result<T>,
    ) -> Result<T> {
        let _timing = crate::request_timing::sql_read();
        crate::oauth::native_management::with_runtime_sql(
            self,
            crate::oauth::native_management::RuntimePhase::SqlRead,
            |sql| sql.read(operation),
        )
    }

    /// One FIFO writer with the same owner's checks at the actual commit and
    /// known settlement. The callback cannot commit or return its transaction.
    pub(crate) fn sql_write<T>(
        &self,
        operation: impl for<'sql> FnOnce(&'sql Transaction<'_>) -> Result<T>,
    ) -> Result<T> {
        let _timing = crate::request_timing::sql_write();
        crate::oauth::native_management::with_runtime_sql(
            self,
            crate::oauth::native_management::RuntimePhase::SqlWrite,
            |sql| sql.write(|tx| operation(tx).map(SqlDecision::Commit)),
        )
    }

    pub(crate) fn sql_decide<T>(
        &self,
        operation: impl for<'sql> FnOnce(&'sql Transaction<'_>) -> Result<SqlDecision<T>>,
    ) -> Result<T> {
        let _timing = crate::request_timing::sql_write();
        crate::oauth::native_management::with_runtime_sql(
            self,
            crate::oauth::native_management::RuntimePhase::SqlWrite,
            |sql| sql.write(operation),
        )
    }

    /// A write unit in which the budget ledger may refuse a reservation. The
    /// refusal rolls the unit back as a known result and is raised once the
    /// unit has closed. Raised inside the unit, it would end it unknown, which
    /// refuses a native owner for good and stops its command pump.
    pub(crate) fn sql_admit<T>(
        &self,
        operation: impl for<'sql> FnOnce(&'sql Transaction<'_>) -> Result<T>,
    ) -> Result<T> {
        self.sql_decide(|tx| match operation(tx) {
            Ok(value) => Ok(SqlDecision::Commit(Ok(value))),
            Err(error) if crate::budget::refused(&error).is_some() => {
                Ok(SqlDecision::Rollback(Err(error)))
            }
            Err(error) => Err(error),
        })?
    }

    pub fn scope(&self) -> &str {
        &self.scope
    }

    pub(crate) fn executor_generation(&self) -> &OnceLock<String> {
        &self.executor_generation
    }

    pub(crate) fn instance_digest(&self) -> &str {
        &self.instance_digest
    }

    pub fn artifact(&self) -> &LoadedArtifact {
        &self.artifact
    }

    pub(crate) fn with_host(
        mut self,
        host: Arc<dyn crate::host::Host>,
        clock: Arc<dyn crate::host_inputs::Clock>,
    ) -> Self {
        self.host = host;
        self.inputs.clock = clock;
        self
    }

    pub(crate) fn inputs(&self) -> &crate::host_inputs::Inputs {
        &self.inputs
    }

    #[cfg(test)]
    pub(crate) fn with_inputs(mut self, inputs: crate::host_inputs::Inputs) -> Self {
        self.host = Arc::new(crate::host::System(inputs.clone()));
        self.inputs = inputs;
        self
    }

    pub(crate) fn host(&self) -> &dyn crate::host::Host {
        self.host.as_ref()
    }

    pub(crate) fn worker(&self, phase: Phase) -> Result<crate::host::Session> {
        crate::host::Session::start(&self.artifact, self.host.clone(), phase)
    }

    pub fn load(instance_path: &Path, app: &str) -> Result<Self> {
        let instance_path = instance_path.canonicalize()?;
        let instance = Instance::load(&instance_path)?;
        ensure!(
            instance.native_bootstrap_for(app)?.is_none(),
            "native_runtime_current_serving_required"
        );
        let binding = instance.apps.get(app).context("app_not_installed")?;
        crate::security_epoch::serving::require_runtime_admission(&instance, app)?;
        let parent = instance_path.parent().context("instance directory")?;
        let directory = parent.join(".state");
        fs::create_dir_all(&directory)?;
        ensure!(
            !fs::symlink_metadata(&directory)?.file_type().is_symlink(),
            "state directory symlink"
        );
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;
        }
        let db = directory.join(format!("{app}.sqlite"));
        require_ordinary_database(&db)?;
        if db.exists() {
            ensure!(
                !fs::symlink_metadata(&db)?.file_type().is_symlink(),
                "database symlink"
            );
        }
        // The instance file describes desired configuration. Once initialized,
        // only the transactionally activated database binding selects executable code.
        let active = if db.exists() {
            let connection = open(&db)?;
            if crate::authority_state::exists(&connection)? {
                Some(crate::authority_state::current(&connection)?)
            } else {
                None
            }
        } else {
            None
        };
        let desired = parent.join(&binding.artifact);
        let rolling = binding
            .runtime
            .as_ref()
            .is_some_and(|profile| profile.rolling());
        let artifact = LoadedArtifact::load(&active.as_ref().filter(|_| !rolling).map_or_else(
            || desired.clone(),
            |authority| PathBuf::from(&authority.artifact_path),
        ))
        .map_err(|error| match &active {
            Some(authority) => activated_artifact_unavailable(authority, &desired, error),
            None => error,
        })?;
        if let Some(active) = &active {
            ensure!(
                active.artifact_id == artifact.id()
                    || (rolling
                        && crate::rollout::admitted(
                            &open(&db)?,
                            artifact.id(),
                            &instance.scope(app)?
                        )?),
                "active_artifact_digest_mismatch"
            );
        }
        validate_artifact_binding(&instance, app, &artifact)?;
        let inputs = crate::host_inputs::Inputs::default();
        let runtime = Self {
            integrations: Arc::new(crate::integration_host::Host::local(&instance_path)?),
            app_calls: None,
            credentials: None,
            connections: None,
            rolling,
            instance_digest: crate::digest(&serde_json::to_vec(&instance)?),
            executor_generation: Arc::new(OnceLock::new()),
            restore_registry_selector: None,
            native_database: None,
            scope: instance.scope(app)?,
            hosted_domain: instance.hosted_domain().map(str::to_owned),
            instance_path,
            app: app.to_string(),
            db,
            artifact: Arc::new(artifact),
            host: Arc::new(crate::host::System(inputs.clone())),
            inputs,
        };
        Ok(runtime)
    }
    pub fn initialize(&self) -> Result<()> {
        self.initialize_store(None)
    }

    pub(crate) fn initialize_maintenance(
        &self,
        lease: &crate::deployment::StoreMaintenanceLease,
    ) -> Result<()> {
        lease.check(self.db())?;
        self.initialize_store(Some(lease))
    }

    fn initialize_store(
        &self,
        maintenance: Option<&crate::deployment::StoreMaintenanceLease>,
    ) -> Result<()> {
        ensure!(
            Instance::load(&self.instance_path)?
                .native_bootstrap_for(&self.app)?
                .is_none(),
            "native_runtime_initializer_forbidden"
        );
        let mut connection = open(&self.db)?;
        if maintenance.is_none() && self.rolling() && crate::authority_state::exists(&connection)? {
            // Rolling startup is verification only. Platform/schema upgrades
            // require the separately fenced maintenance path.
            let expected = crate::rollout::expected_storage_shape(self)?;
            let tx = connection.transaction()?;
            self.check_binding(&tx)?;
            crate::rollout::authority_for(self, &tx)?
                .document
                .validate(self.artifact())?;
            crate::rollout::verify_storage_shape(self, &tx, &expected)?;
            index_page::validate_storage(&tx, &self.artifact.contract().schema)?;
            tx.rollback()?;
            return Ok(());
        }
        connection.pragma_update(None, "journal_mode", "WAL")?;
        let tx = crate::write_queue::immediate(&mut connection)?;
        self.initialize_in_transaction(&tx)?;
        tx.commit()?;
        Ok(())
    }

    /// Initialize the admitted framework and app schema inside the caller's
    /// transaction. Native fresh preparation can add its immutable seed and
    /// marker before the same commit. This helper does not open or create the
    /// database file and does not authorize an external credential epoch mutation.
    pub(crate) fn initialize_in_transaction(&self, tx: &Transaction<'_>) -> Result<()> {
        SchemaInitialization {
            instance_path: &self.instance_path,
            app: &self.app,
            scope: &self.scope,
            artifact: &self.artifact,
            host: self.host(),
            fresh_selection: None,
        }
        .initialize_in_transaction(tx)
    }
    pub(crate) fn check_binding(&self, connection: &Connection) -> Result<()> {
        check_storage_binding(connection, &self.artifact, &self.scope)
    }

    pub(crate) fn with_rollout_artifact(&self, id: &str) -> Result<Self> {
        if id == self.artifact.id() {
            return Ok(self.clone());
        }
        self.sql_read(|db| {
            ensure!(
                crate::rollout::admitted(db, id, self.scope())?,
                crate::error::Failure::ArtifactBindingChanged
            );
            Ok(())
        })?;
        let mut runtime = self.clone();
        runtime.artifact = Arc::new(crate::rollout::retained(self, id)?);
        Ok(runtime)
    }
    pub(crate) fn authority(&self, operation: &str, actor: &str) -> Result<Policy> {
        self.sql_read(|connection| {
            let active = crate::authority_state::authorize_in(connection, self, operation, actor)?;
            Ok(active.policy()?.clone())
        })
    }
    /// The installation's operators, excluded from AnyHuman delegation.
    ///
    /// Read from the instance rather than the app's policy: an application must
    /// not be able to widen or narrow who counts as an operator of the
    /// installation that hosts it.
    pub(crate) fn operators(&self) -> Result<std::collections::BTreeSet<String>> {
        Ok(Instance::load(&self.instance_path)?
            .control
            .map(|control| control.operators)
            .unwrap_or_default())
    }

    pub(crate) fn authorize(&self, operation: &str, actor: &str) -> Result<()> {
        self.authority(operation, actor).map(|_| ())
    }

    /// A session may belong to a principal whose only permission is acting for
    /// others. This admits the session, never an operation or a chosen target.
    pub(crate) fn may_request_delegation(&self, authenticated: &str) -> Result<bool> {
        self.sql_read(|db| {
            self.check_binding(db)?;
            let active = crate::authority_state::current(db)?;
            Ok(active.document.enabled
                && active.policy()?.delegations.values().any(|rule| {
                    rule.authenticated.contains(authenticated) && rule.paths.contains("request")
                }))
        })
    }

    fn check_authority(
        &self,
        connection: &Connection,
        request: &Request,
        policy: &Policy,
    ) -> Result<()> {
        let active = crate::authority_state::require_execution_in(
            connection,
            self,
            &request.context.invocation_id,
            &request.operation,
            &request.context.actor,
        )?;
        ensure!(
            active.policy()? == policy,
            crate::error::Failure::AuthorityPolicyChanged
        );
        Ok(())
    }
    pub fn accept(
        &self,
        operation: &str,
        actor: &str,
        id: &str,
        input: &Value,
        now: i64,
    ) -> Result<()> {
        if let Err(error) = self.artifact.operation(operation) {
            self.audit_rejection(
                operation,
                actor,
                id,
                now,
                crate::audit::AttemptReason::UnknownOperation,
                crate::audit::Trigger::Request,
            )
            .context("mandatory_audit_unavailable")?;
            return Err(error);
        }
        self.accept_route(
            operation,
            actor,
            id,
            input,
            now,
            crate::audit::Trigger::Request,
        )
    }
    /// Accept a request one principal is making on behalf of another.
    ///
    /// `authenticated` is who the host verified; `actor` is who the work is
    /// for, and is what the operation's policy authorizes. An operator rule must
    /// permit the first to act as the second, by the authentication path this
    /// request arrived on — so a session cookie cannot exercise a rule written
    /// for a verified gateway assertion.
    pub fn accept_on_behalf_of(
        &self,
        operation: &str,
        acting: ActingAs<'_>,
        id: &str,
        input: &Value,
        now: i64,
    ) -> Result<()> {
        self.accept_on_behalf_of_verified(operation, acting, id, input, now, None)
    }

    pub(crate) fn accept_on_behalf_of_verified(
        &self,
        operation: &str,
        acting: ActingAs<'_>,
        id: &str,
        input: &Value,
        now: i64,
        origin: Option<&crate::iap::Verified>,
    ) -> Result<()> {
        let ActingAs {
            authenticated,
            actor,
            trigger,
        } = acting;
        if let Err(error) = crate::authority::valid_actor(authenticated) {
            self.audit_admission_rejection(
                operation,
                (actor, authenticated),
                id,
                now,
                crate::audit::AttemptReason::InvalidIdentity,
                trigger,
            )
            .context("mandatory_audit_unavailable")?;
            return Err(error);
        }
        self.accept_with_caller(
            operation,
            actor,
            id,
            input,
            now,
            Cause {
                trigger,
                actor,
                caller: "",
                // The empty value is the stored representation of a direct
                // request, including an explicit request to act as oneself.
                authenticated: if authenticated == actor {
                    ""
                } else {
                    authenticated
                },
                origin,
                remote: None,
                remote_fence: true,
                credential: None,
            },
        )
    }

    /// Accept a call another application makes with its existing effective
    /// principal. The callee independently authorizes that principal.
    pub(crate) fn accept_delegated(
        &self,
        operation: &str,
        id: &str,
        input: &Value,
        now: i64,
        // The calling application is who authenticated to this one; the
        // principal the work is for is unchanged by the hop.
        cause: Cause<'_>,
    ) -> Result<()> {
        self.accept_with_caller(operation, cause.actor, id, input, now, cause)
    }

    pub(crate) fn accept_remote(
        &self,
        operation: &str,
        id: &str,
        input: &Value,
        now: i64,
        mut cause: Cause<'_>,
        original_fence: bool,
    ) -> Result<()> {
        cause.remote_fence = original_fence;
        self.accept_with_caller(operation, cause.actor, id, input, now, cause)
    }

    pub(crate) fn accept_route(
        &self,
        operation: &str,
        actor: &str,
        id: &str,
        input: &Value,
        now: i64,
        trigger: crate::audit::Trigger,
    ) -> Result<()> {
        self.accept_with_caller(
            operation,
            actor,
            id,
            input,
            now,
            Cause {
                trigger,
                actor,
                caller: "",
                authenticated: "",
                origin: None,
                remote: None,
                remote_fence: true,
                credential: None,
            },
        )
    }

    fn accept_with_caller(
        &self,
        operation: &str,
        actor: &str,
        id: &str,
        input: &Value,
        now: i64,
        cause: Cause<'_>,
    ) -> Result<()> {
        let Cause {
            trigger,
            actor: _,
            caller,
            authenticated,
            origin,
            remote,
            remote_fence,
            credential,
        } = cause;
        let initiator = if authenticated.is_empty() {
            actor
        } else {
            authenticated
        };
        use crate::audit::{Attempt, AttemptKind, AttemptOutcome, AttemptReason};
        let mut reason = AttemptReason::ArtifactRejected;
        let result = (|| -> Result<()> {
            self.artifact.require_current_api()?;
            reason = AttemptReason::InvalidIdentity;
            ensure!(
                !id.is_empty()
                    && id.len() <= 128
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b)),
                "invalid_invocation_id"
            );
            reason = AttemptReason::InvalidClock;
            ensure!((0..=253_402_300_799).contains(&now), "invalid_clock");
            reason = AttemptReason::InvalidInput;
            ensure!(serde_json::to_vec(input)?.len() < 65_536, "input_too_large");
            reason = AttemptReason::AuthorizationRejected;
            self.authorize(operation, actor)?;
            let definition = self.artifact.route(operation)?;
            reason = AttemptReason::InvalidInput;
            self.artifact.contract().schema.inputs[&definition.input_type].validate_input(input)?;
            if let Some(contract) = &self.artifact.contract().app_contract {
                crate::domain::record(
                    &contract.domains,
                    &self.artifact.contract().schema.inputs[&definition.input_type],
                    input,
                )?;
            }
            reason = AttemptReason::StorageRejected;
            self.sql_write(|tx| {
            self.check_binding(tx)?;
            reason = AttemptReason::AuthorizationRejected;
            let active = crate::authority_state::authorize_in(tx, self, operation, actor)?;
            if crate::managed_credentials::issuance::access(self, operation)?.interactive {
                ensure!(
                    trigger == crate::audit::Trigger::Request
                        && caller.is_empty()
                        && authenticated.is_empty(),
                    "interactive commands require a direct security confirmation"
                );
                crate::managed_credentials::issuance::require_confirmation(
                    tx, self, operation, actor, id, input, now,
                )?;
            }
            if let Some(admission) = remote {
                ensure!(admission.origin.actor == actor, "delegated_origin_changed");
                if crate::delegation_commands::reused_in(tx, admission)? {
                    crate::audit::record_attempt(
                        tx,
                        self,
                        Attempt {
                            kind: AttemptKind::Admission,
                            trigger,
                            identity: id,
                            actor,
                            initiator,
                            operation,
                            outcome: AttemptOutcome::Reused,
                            reason: None,
                            at_ms: now.checked_mul(1000).context("audit_clock")?,
                        },
                    )?;
                    return Ok(());
                }
                ensure!(remote_fence, "app_send_original_receiver_missing");
            }
            // *Whom* the work is for is chosen once, at the outermost
            // invocation, and is immutable for the whole call tree.
            //
            // Two different things wear the same shape here. An edge may settle
            // that this request is for somebody other than whoever
            // authenticated — impersonation — and that needs an operator rule. A
            // hop between applications authenticates as the calling application
            // while carrying the *same* principal forward; it chooses nobody, so
            // it needs no rule and is not impersonation however it looks.
            //
            // What is refused is a later hop choosing a principal. If hop three
            // could, a chain could turn "acting for this customer" into "acting
            // for that one" behind an audit trail that still looked orderly, and
            // "on whose behalf" would have as many answers as there are hops. A
            // job that legitimately acts as many people wants one top-level
            // invocation each, which is the better audit shape anyway.
            let impersonating = !authenticated.is_empty() && authenticated != actor;
            if origin.is_some() {
                ensure!(
                    trigger == crate::audit::Trigger::Request && caller.is_empty(),
                    "invocation_origin_requires_request"
                );
            }
            let rule = match trigger {
                crate::audit::Trigger::Request | crate::audit::Trigger::Ingress
                    if impersonating =>
                {
                    ensure!(caller.is_empty(), "delegation_only_at_the_outermost_call");
                    // Use the policy whose revision is pinned below, under the
                    // same writer lock as authority activation and admission.
                    active.policy()?.may_act_as(
                        authenticated,
                        actor,
                        trigger.as_str(),
                        &self.operators()?,
                    )?
                }
                // The calling application, carrying the principal it already
                // had. The delegation grant authorized this hop; there is no
                // second principal to authorize.
                crate::audit::Trigger::Delegated => {
                    ensure!(
                        !caller.is_empty()
                            && authenticated.strip_prefix("app:") == caller.rsplit('.').next(),
                        "delegated_call_requires_a_calling_application"
                    );
                    String::new()
                }
                // Nothing else may introduce one. A schedule and an internal
                // command request both inherit, and neither has an edge at which
                // an operator rule could have been consulted.
                _ => {
                    ensure!(!impersonating, "delegation_only_at_the_outermost_call");
                    String::new()
                }
            };
            reason = AttemptReason::StorageRejected;
            let canonical = serde_json::to_string(input)?;
            let existing = tx
                .query_row(
                    "SELECT operation,actor,input,artifact,status,
                     COALESCE(NULLIF(authenticated,''),actor)=?2
                        AND delegation_rule=?3 AND trigger=?4 AND caller=?5,
                     receipt
                     FROM day2_invocations WHERE id=?1",
                    params![id, initiator, rule, trigger.as_str(), caller],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                            row.get::<_, String>(3)?,
                            row.get::<_, String>(4)?,
                            row.get::<_, bool>(5)?,
                            row.get::<_, Option<String>>(6)?,
                        ))
                    },
                )
                .optional()?;
            let reused = existing.is_some();
            if let Some((op, user, data, artifact, status, same_cause, receipt)) = existing {
                reason = AttemptReason::IdempotencyConflict;
                // A compacted invocation compares the input's digest instead.
                let same_input = crate::journal::same_input(&data, receipt.as_deref(), &canonical)?;
                ensure!(
                    op == operation
                        && user == actor
                        && same_input
                        && (artifact == self.artifact.id() || crate::rollout::compatible_ticket(tx, self, &artifact)?)
                        && same_cause,
                    crate::error::Failure::IdempotencyKeyConflict
                );
                // Reuse never transfers an old idempotency key to newly granted authority.
                if status == "pending" {
                    crate::authority_state::require_invocation_in(tx, self, id, operation, actor)?;
                }
            } else {
                tx.execute("INSERT INTO day2_invocations(id,operation,actor,input,artifact,now,status,trigger,caller,authenticated,delegation_rule) VALUES(?1,?2,?3,?4,?5,?6,'pending',?7,?8,?9,?10)",
                params![id,operation,actor,canonical,self.artifact.id(),now,trigger.as_str(),caller,authenticated,rule])?;
                crate::authority_state::pin_invocation(tx, id, &active.stamp)?;
                crate::runtime_generation::capture(self, tx, id, None)?;
                crate::resources::capture_root_budgets(tx, id, &definition.name, &active)?;
                let seed = self.host.entropy(&self.scope, id)?;
                tx.execute(
                    "INSERT INTO day2_id_seeds VALUES(?1,?2)",
                    params![id, seed.as_slice()],
                )?;
                for (field, kind) in
                    &self.artifact.contract().schema.inputs[&definition.input_type].fields
                {
                    if matches!(kind, Kind::IdCursor)
                        && let Some(token) =
                            input[field].as_str().filter(|raw| raw.starts_with("sel1_"))
                    {
                        decode_selection_cursor(tx, token, now)?;
                        pin_selection_cursor(tx, token, id)?;
                    }
                }
            }
            crate::delegation::record_root_origin(tx, id, initiator, origin, !reused)?;
            if let Some(admission) = credential {
                crate::managed_credentials::ingress::record(
                    tx, self, id, operation, &active, admission,
                )?;
            }
            if let Some(admission) = remote {
                crate::delegation_commands::record_in(tx, id, admission)?;
            }
            reason = AttemptReason::StorageRejected;
            crate::audit::record_attempt(
                tx,
                self,
                Attempt {
                    kind: AttemptKind::Admission,
                    trigger,
                    identity: id,
                    actor,
                    initiator,
                    operation,
                    outcome: if reused {
                        AttemptOutcome::Reused
                    } else {
                        AttemptOutcome::Accepted
                    },
                    reason: None,
                    at_ms: now.checked_mul(1000).context("audit clock overflow")?,
                },
            )?;
            Ok(())
            })
        })();
        if result.is_err() {
            self.audit_admission_rejection(operation, (actor, initiator), id, now, reason, trigger)
                .context("mandatory_audit_unavailable")?;
        }
        result
    }
    pub fn invoke(
        &self,
        operation: &str,
        actor: &str,
        id: &str,
        input: &Value,
        now: i64,
        fault: Fault,
    ) -> Result<Outcome> {
        self.accept(operation, actor, id, input, now)?;
        self.execute(id, fault)
    }

    pub(crate) fn accept_credential(
        &self,
        operation: &str,
        admission: &crate::managed_credentials::ingress::Admission,
        id: &str,
        input: &Value,
        now: i64,
    ) -> Result<()> {
        self.accept_with_caller(
            operation,
            &admission.actor,
            id,
            input,
            now,
            Cause {
                trigger: crate::audit::Trigger::Credential,
                actor: &admission.actor,
                caller: "",
                authenticated: "",
                origin: None,
                remote: None,
                remote_fence: true,
                credential: Some(admission),
            },
        )
    }

    pub(crate) fn invoke_verified(
        &self,
        operation: &str,
        identity: RequestIdentity<'_>,
        id: &str,
        input: &Value,
        now: i64,
        fault: Fault,
    ) -> Result<Outcome> {
        self.accept_on_behalf_of_verified(
            operation,
            ActingAs {
                authenticated: identity.actor,
                actor: identity.actor,
                trigger: crate::audit::Trigger::Request,
            },
            id,
            input,
            now,
            identity.origin,
        )?;
        self.execute(id, fault)
    }
    pub fn execute(&self, id: &str, fault: Fault) -> Result<Outcome> {
        self.execute_attempt(id, fault, BudgetWait::New)
    }

    /// The command scheduler's attempt at pending work, which may be a probe
    /// of an invocation the budget ledger already refused.
    pub(crate) fn execute_scheduled(&self, id: &str, wait: BudgetWait<'_>) -> Result<Outcome> {
        self.execute_attempt(id, Fault::None, wait)
    }

    fn execute_attempt(&self, id: &str, fault: Fault, wait: BudgetWait<'_>) -> Result<Outcome> {
        let Some(_owner) = crate::rollout::execution_lock(self, id)? else {
            return Ok(Outcome {
                status: "pending".into(),
                result: json!({"invocation_id":id}),
                error: String::new(),
            });
        };
        if self.rolling() {
            let (artifact, pending): (String, bool) = self.sql_read(|db| {
                Ok(db.query_row(
                    "SELECT artifact,status='pending' FROM day2_invocations WHERE id=?1",
                    [id],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )?)
            })?;
            if pending && !self.sql_read(|db| crate::runtime_generation::owns(self, db, id))? {
                return Ok(Outcome {
                    status: "pending".into(),
                    result: json!({"invocation_id":id}),
                    error: String::new(),
                });
            }
            if pending && artifact != self.artifact.id() {
                return self
                    .with_rollout_artifact(&artifact)?
                    .execute_owned(id, fault, wait);
            }
        }
        self.execute_owned(id, fault, wait)
    }

    fn execute_owned(&self, id: &str, fault: Fault, wait: BudgetWait<'_>) -> Result<Outcome> {
        // Blocking is host-owned execution metadata, not an application failure or
        // permission to rerun already committed work with another identity.
        let (abandoned, blocked) = self.sql_read(|connection| {
            self.check_binding(connection)?;
            Ok((
                crate::recovery::abandoned(connection, id)?,
                crate::authority_state::is_blocked(connection, id)?,
            ))
        })?;
        // An abandoned invocation keeps its block row but has finished.
        if abandoned {
            return Ok(crate::recovery::abandoned_outcome());
        }
        if blocked {
            return Ok(blocked_outcome(id));
        }
        let result = self.execute_inner(id, fault);
        let exhausted_send = if result.as_ref().err().is_some_and(|error| {
            matches!(
                crate::error::classify(error),
                crate::error::Failure::ResourceLimitExceeded
                    | crate::error::Failure::BudgetExhausted
            )
        }) {
            self.sql_read(|connection| Ok(connection.query_row("SELECT EXISTS(SELECT 1 FROM day2_external_effects WHERE invocation=?1 AND observation IS NULL AND json_extract(instruction,'$.model')='app.send.v1')", [id], |row| row.get::<_,bool>(0))?))?
        } else {
            false
        };
        if let Err(error) = &result
            && (exhausted_send
                || matches!(
                    crate::error::classify(error),
                    crate::error::Failure::AuthorityPolicyChanged
                        | crate::error::Failure::PreparationAuthorityChanged
                        | crate::error::Failure::EffectAuthorityChanged
                        | crate::error::Failure::ContinuationAuthorityChanged
                        | crate::error::Failure::ResourceAuthorityExpired
                        | crate::error::Failure::EffectHorizonExceeded
                        | crate::error::Failure::CredentialAuthorityChanged
                ))
        {
            let pending = self.sql_write(|tx| {
                let pending: bool = tx.query_row(
                    "SELECT status='pending' FROM day2_invocations WHERE id=?1",
                    [id],
                    |row| row.get(0),
                )?;
                if pending {
                    crate::authority_state::block_invocation(
                        tx,
                        id,
                        crate::error::classify(error).code(),
                    )?;
                }
                Ok(pending)
            })?;
            if pending {
                return Ok(blocked_outcome(id));
            }
        }
        if let Err(error) = &result
            && audits_interruption(error, wait)
        {
            self.audit_execution_interruption(id)
                .context("mandatory_audit_unavailable")?;
        }
        result
    }
    fn execute_inner(&self, id: &str, fault: Fault) -> Result<Outcome> {
        // A duplicate can reach either artifact after the first process commits.
        // Return the authority-checked receipt before entering code preparation;
        // a completed invocation never needs its retired worker to run again.
        let credential_keys = self.prepare_credential_keys(id)?;
        if self.rolling()
            && let Some(outcome) = self.sql_read(|db| {
                let (artifact, status, completed, operation, actor): (
                String,
                String,
                Option<String>,
                String,
                String,
            ) = db.query_row(
                "SELECT artifact,status,outcome,operation,actor FROM day2_invocations WHERE id=?1",
                [id],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )?;
                if status == "pending" || artifact == self.artifact.id() {
                    return Ok(None);
                }
                ensure!(
                    artifact == self.artifact.id()
                        || crate::rollout::compatible_ticket(db, self, &artifact)?,
                    "pinned_artifact_unavailable"
                );
                let active = crate::authority_state::authorize_in(db, self, &operation, &actor)?;
                completed_outcome(db, id, completed.as_deref(), active.policy()?).map(Some)
            })?
        {
            return Ok(outcome);
        }
        let continuing = {
            let _timing = crate::request_timing::span("effects");
            crate::execution::advance(self, id, fault)?
        };
        let prepared = if continuing {
            Vec::new()
        } else {
            let _timing = crate::request_timing::span("prepare");
            crate::preparation::prepare(self, id)?
        };
        if fault == Fault::AfterPrepare {
            return Err(fault.interruption("simulated_process_loss"));
        }
        enum Decision {
            Existing(Outcome),
            Committed(Outcome),
            Rejected(Box<Trace>, Policy),
        }
        let decide_timing = crate::request_timing::span("decide");
        let decision = self.sql_decide(|tx| {
        self.check_binding(tx)?;
        let (operation, actor, input, artifact, status, completed): (String,String,String,String,String,Option<String>) =
            tx.query_row("SELECT operation,actor,input,artifact,status,outcome FROM day2_invocations WHERE id=?1", [id],
                |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?)))?;
        ensure!(
            artifact == self.artifact.id() || (status != "pending" && crate::rollout::compatible_ticket(tx, self, &artifact)?),
            "pinned_artifact_unavailable"
        );
        let active = crate::authority_state::authorize_in(tx, self, &operation, &actor)?;
        let policy = active.policy()?.clone();
        if status != "pending" {
            return completed_outcome(tx, id, completed.as_deref(), &policy)
                .map(Decision::Existing)
                .map(SqlDecision::Rollback);
        }
        crate::authority_state::require_execution_in(tx, self, id, &operation, &actor)?;
        // Still pending, so any saved trace is intact: compaction only touches
        // completed invocations.
        let continuation = crate::execution::load(tx, id)?;
        if continuation
            .as_ref()
            .is_some_and(|(phase, _)| *phase != Phase::Complete)
        {
            return Ok(SqlDecision::Rollback(Decision::Existing(Outcome {
                status: "pending".into(),
                result: json!({"invocation_id":id}),
                error: String::new(),
            })));
        }
        let definition = self.artifact.route(&operation)?;
        let kind = definition.kind.clone();
        let registered_operation = definition.name.clone();
        let input_value: Value = serde_json::from_str(&input)?;
        self.artifact.contract().schema.inputs[&definition.input_type]
            .validate_input(&input_value)?;
        let execution = app_execution(self.artifact.contract(), &registered_operation);
        let precondition_row =
            match precondition_target(&policy, &registered_operation, &input_value, execution) {
                Ok(Some(target)) => guard_target(
                    tx,
                    &target.model,
                    &self.artifact.contract().schema.models[&target.model],
                    target.id,
                    execution,
                )?,
                _ => None,
            };
        let mut guard = ExecutionGuard {
            error: check_precondition(
                &policy,
                &registered_operation,
                &actor,
                &input_value,
                precondition_row.as_ref(),
                execution,
            )
            .err()
            .map(|error| crate::error::observation_code(&error))
            .unwrap_or_default(),
            policy: policy.clone(),
            authority: Some(active.stamp.clone()),
            precondition_row,
        };
        let child_guard = crate::invocations::validate_target(self, tx, id, &policy);
        let mut request = Request {
            operation,
            input,
            context: invocation_context(tx, id)?,
            observations: prepared,
        };
        if let Some((_, saved)) = continuation {
            ensure!(
                saved.request.operation == request.operation
                    && saved.request.input == request.input
                    && saved.request.context == request.context,
                "continuation_request_mismatch"
            );
            guard = saved.guard.context("continuation_guard_missing")?;
            ensure!(
                guard.policy == policy && guard.authority.as_ref() == Some(&active.stamp),
                crate::error::Failure::ContinuationAuthorityChanged
            );
            request = saved.request;
        } else if let Err(error) =
            crate::preparation::validate_local(self, tx, &request, &policy, &registered_operation)
            && let Some(boundary) = request
                .observations
                .last_mut()
                .filter(|observation| observation.instruction.kind == "decide")
        {
            boundary.result.clear();
            boundary.error = crate::error::observation_code(&error);
        }
        let outcome = if !guard.error.is_empty() {
            request.observations.clear();
            Outcome {
                status: "failure".into(),
                result: Value::Null,
                error: guard.error.clone(),
            }
        } else {
            if let Err(error) = child_guard
                && let Some(boundary) = request
                    .observations
                    .last_mut()
                    .filter(|entry| entry.instruction.kind == "decide")
            {
                boundary.result.clear();
                boundary.error = crate::error::observation_code(&error);
            }
            for observation in &request.observations {
                crate::resources::validate_cached(tx, self, &request, observation)?;
            }
            self.run_transaction(
                tx,
                &mut request,
                &policy,
                &registered_operation,
                &kind,
                fault,
                credential_keys.as_ref(),
            )?
        };
        let trace = Trace {
            format: 2,
            artifact: self.artifact.id().to_owned(),
            scope: self.scope.clone(),
            request,
            outcome: outcome.clone(),
            guard: Some(guard),
        };
        self.check_authority(tx, &trace.request, &policy)?;
        if outcome.status == "pending" {
            crate::invocations::validate_requests(self, tx, &trace.request)?;
            crate::execution::begin(self, tx, &trace)?;
            if fault == Fault::BeforeCommit {
                return Err(fault.interruption("simulated_process_loss"));
            }
            return Ok(SqlDecision::Commit(Decision::Committed(outcome)));
        }
        if outcome.status == "failure" {
            // A refusal needs a durable receipt but must retain no app effects.
            // Confirm rollback and settle this scope before a separate SQL
            // unit rechecks authority and any competing completion.
            return Ok(SqlDecision::Rollback(Decision::Rejected(Box::new(trace), policy)));
        } else {
            crate::invocations::validate_requests(self, tx, &trace.request)?;
            crate::managed_credentials::issuance::validate_commit(
                tx,
                self,
                &trace.request,
                credential_keys.as_ref(),
            )?;
            if fault == Fault::BeforeCommit {
                return Err(fault.interruption("simulated_process_loss"));
            }
            complete(tx, id, &trace)?;
            #[cfg(all(test, unix))]
            crate::managed_credentials::simulation::crash_reopen::checkpoint(
                self, id,
                crate::managed_credentials::simulation::crash_reopen::Cut::BeforeCommit,
                Some(tx),
            )?;
        }
        Ok(SqlDecision::Commit(Decision::Committed(outcome)))
        })?;
        drop(decide_timing);
        match decision {
            Decision::Existing(outcome) => Ok(outcome),
            Decision::Committed(outcome) => {
                #[cfg(all(test, unix))]
                if outcome.status == "success" {
                    crate::managed_credentials::simulation::crash_reopen::checkpoint(
                        self,
                        id,
                        crate::managed_credentials::simulation::crash_reopen::Cut::AfterCommit,
                        None,
                    )?;
                }
                if outcome.status == "pending"
                    && (fault == Fault::AfterDecisionCommit || fault == Fault::AfterCommit)
                {
                    return Err(fault.interruption("simulated_process_loss"));
                }
                if fault == Fault::AfterCommit {
                    return Err(fault.interruption("ambiguous_after_commit"));
                }
                Ok(outcome)
            }
            Decision::Rejected(trace, policy) => {
                let trace = *trace;
                self.sql_decide(|tx| {
                    self.check_binding(tx)?;
                    self.check_authority(tx, &trace.request, &policy)?;
                    let existing: Option<String> = tx.query_row(
                        "SELECT outcome FROM day2_invocations WHERE id=?1",
                        [id],
                        |row| row.get(0),
                    )?;
                    if let Some(existing) = existing {
                        return completed_outcome(tx, id, Some(&existing), &policy)
                            .map(SqlDecision::Rollback);
                    }
                    complete(tx, id, &trace)?;
                    Ok(SqlDecision::Commit(trace.outcome))
                })
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn run_transaction(
        &self,
        connection: &Transaction<'_>,
        request: &mut Request,
        policy: &Policy,
        operation: &str,
        kind: &str,
        fault: Fault,
        credential_keys: Option<&crate::managed_credentials::issuance::PreparedCredential>,
    ) -> Result<Outcome> {
        let empty_domains = crate::domain::Catalog::new();
        let domains = self
            .artifact
            .contract()
            .app_contract
            .as_ref()
            .map(|contract| &contract.domains)
            .unwrap_or(&empty_domains);
        let mut writes = 0;
        let mut affected_rows: usize = 0;
        let mut effect_failed = request
            .observations
            .iter()
            .any(|observation| !observation.error.is_empty());
        let mut phase = Phase::after(&request.observations, self.artifact.contract().format >= 13)?;
        let mut worker = self.worker(phase)?;
        // Pure decisions re-evaluate against the host's ordered observations.
        // Exact consumption and failure latching forbid divergence or swallowed denials.
        loop {
            let response = worker.exchange(request)?;
            #[cfg(test)]
            let response =
                credential_reply_test_fault::replace(self, connection, request, response)?;
            let reply = response.decode()?;
            ensure!(
                response.consumed == request.observations.len(),
                "replay_consumption_mismatch"
            );
            ensure!(
                !effect_failed || matches!(reply, Reply::Failed(_)),
                "effect_failure_must_abort_transaction"
            );
            match reply {
                Reply::Done(result) => {
                    ensure!(
                        matches!(phase, Phase::Decide | Phase::Complete),
                        "missing_decision_boundary"
                    );
                    if request
                        .observations
                        .iter()
                        .any(|entry| entry.instruction.kind == "request")
                    {
                        ensure!(
                            request
                                .observations
                                .last()
                                .is_some_and(|entry| entry.instruction.kind == "commit"
                                    && entry.error.is_empty()),
                            "child command requests require final host commit guard"
                        );
                    }
                    return Ok(Outcome {
                        status: "success".into(),
                        result: self.artifact.decode_result(&request.operation, result)?,
                        error: String::new(),
                    });
                }
                Reply::Failed(error) => {
                    if response.error.starts_with("app:") {
                        ensure!(
                            self.artifact
                                .contract()
                                .app_contract
                                .as_ref()
                                .and_then(|definition| definition.operations.get(operation))
                                .is_some_and(|definition| definition
                                    .errors
                                    .contains(&response.error)),
                            "undeclared_application_failure"
                        );
                    }
                    return Ok(Outcome {
                        status: "failure".into(),
                        result: Value::Null,
                        error: error.to_owned(),
                    });
                }
                Reply::Pending(step) => {
                    if request.observations.len() >= MAX_STEPS {
                        // Replaying the same journal reaches the same step, so an
                        // error here would leave the invocation pending and
                        // retried forever. Refuse it: the caller rolls back the
                        // transaction and records this failure as the outcome.
                        return Ok(Outcome {
                            status: "failure".into(),
                            result: Value::Null,
                            error: crate::error::Failure::TransactionStepBudget.code().into(),
                        });
                    }
                    self.check_authority(connection, request, policy)?;
                    let next_phase = phase.advance(step)?;
                    crate::credential_authority::check_step(
                        self.artifact.contract(),
                        operation,
                        step,
                    )?;
                    let instruction = response.instruction.clone();
                    if step == Step::Boundary(Boundary::Effects) {
                        ensure!(
                            kind == "command"
                                && !request
                                    .observations
                                    .iter()
                                    .any(|entry| entry.instruction.kind == "effects"),
                            "invalid_effect_phase"
                        );
                        crate::invocations::validate_requests(self, connection, request)?;
                        request.observations.push(Observation {
                            instruction,
                            result: "{}".into(),
                            error: String::new(),
                        });
                        return Ok(Outcome {
                            status: "pending".into(),
                            result: json!({"invocation_id":request.context.invocation_id}),
                            error: String::new(),
                        });
                    }
                    let mutation = step.mutation();
                    let affected = step.affected_rows()?;
                    let result = (|| -> Result<String> {
                        ensure!(!mutation || kind != "query", "query_write_forbidden");
                        ensure!(
                            !mutation
                                || affected_rows.saturating_add(affected) <= MAX_AFFECTED_ROWS,
                            crate::error::Failure::TransactionRowBudget
                        );
                        if matches!(
                            step,
                            Step::Database(Database::Write { .. }) | Step::Request { .. }
                        ) && kind == "command"
                            && let Some(execution) =
                                app_execution(self.artifact.contract(), operation)
                        {
                            check_app_effect(
                                connection,
                                &self.artifact.contract().schema,
                                execution,
                                &instruction,
                                &serde_json::from_str(&request.input)?,
                                &request.context.invocation_id,
                            )?;
                        }
                        if step == Step::CredentialMutation {
                            crate::managed_credentials::issuance::stage(
                                connection,
                                self,
                                request,
                                &instruction,
                                credential_keys.context("credential issuance readiness missing")?,
                            )
                        } else if step == Step::Boundary(Boundary::Commit) {
                            crate::invocations::validate_requests(self, connection, request)?;
                            Ok("{}".into())
                        } else if matches!(step, Step::Request { .. }) {
                            ensure!(kind == "command", "command_request_forbidden");
                            crate::invocations::request(
                                self,
                                connection,
                                request,
                                &instruction,
                                policy,
                                operation,
                            )
                        } else {
                            effect(
                                connection,
                                StorageContract {
                                    schema: &self.artifact.contract().schema,
                                    domains,
                                },
                                &self.scope,
                                request,
                                &instruction,
                                EffectContext {
                                    scope: &self.scope,
                                    policy,
                                    operation,
                                    entropy: self.inputs.entropy.as_ref(),
                                },
                            )
                        }
                    })();
                    let result = match result {
                        Ok(result) => result,
                        Err(error) => {
                            request.observations.push(Observation {
                                instruction,
                                result: String::new(),
                                error: crate::error::observation_code(&error),
                            });
                            effect_failed = true;
                            continue;
                        }
                    };
                    request.observations.push(Observation {
                        instruction,
                        result,
                        error: String::new(),
                    });
                    phase = next_phase;
                    if mutation {
                        let previous_writes = writes;
                        writes += affected;
                        affected_rows += affected;
                        match fault {
                            Fault::ExitAfterWrite(n) if previous_writes < n && n <= writes => {
                                std::process::exit(86)
                            }
                            Fault::InterruptAfterWrite(n) if previous_writes < n && n <= writes => {
                                return Err(fault.interruption("simulated_process_loss"));
                            }
                            Fault::FailAfterWrite(n) if previous_writes < n && n <= writes => {
                                let observation =
                                    request.observations.last_mut().context("missing write")?;
                                observation.result.clear();
                                observation.error = "injected_failure".into();
                                effect_failed = true;
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    }

    pub fn trace(&self, id: &str) -> Result<Trace> {
        self.sql_read(|connection| {
            self.check_binding(connection)?;
            crate::audit::require_current_schema(connection)?;
            let raw: Option<String> = connection.query_row(
                "SELECT trace FROM day2_invocations WHERE id=?1",
                [id],
                |r| r.get(0),
            )?;
            // Completed invocations keep only a receipt once the journal window passes.
            crate::journal::load_trace(connection, &raw.context("invocation_trace_compacted")?)
        })
    }
    pub fn render_page(
        &self,
        page: &str,
        actor: &str,
        id: &str,
        input: &Value,
        now: i64,
    ) -> Result<Outcome> {
        let operation = format!("$page.{page}");
        if let Err(error) = self.artifact.page(page) {
            self.audit_rejection(
                &operation,
                actor,
                id,
                now,
                crate::audit::AttemptReason::UnknownOperation,
                crate::audit::Trigger::Request,
            )
            .context("mandatory_audit_unavailable")?;
            return Err(error);
        }
        self.accept_route(
            &operation,
            actor,
            id,
            input,
            now,
            crate::audit::Trigger::Request,
        )?;
        self.execute(id, Fault::None)
    }
    /// Validate the complete stored representation without materializing an app
    /// property snapshot. Backups must not inherit the simulator's row budget.
    /// This checks storage bindings, row codecs and references, not app invariants.
    pub fn validate_storage(&self) -> Result<()> {
        self.sql_read(|connection| validate_storage_in(connection, &self.artifact, &self.scope))
    }

    /// Retained rows, including tombstones, for storage comparison and inspection.
    pub fn inspect(&self) -> Result<Value> {
        self.snapshot(SnapshotScope::Retained)
    }

    /// Complete live model state for ordinary app properties, from one bounded read transaction.
    pub fn application_snapshot(&self) -> Result<LivePropertySnapshot> {
        Ok(LivePropertySnapshot(self.snapshot(SnapshotScope::Live)?))
    }

    /// Operation generators and checks can explicitly inspect either lifecycle scope.
    /// Both complete bounded views belong to one consistent database snapshot.
    pub fn verification_snapshot(&self) -> Result<Value> {
        self.sql_read(|snapshot| {
            self.check_binding(snapshot)?;
            let schema = &self.artifact.contract().schema;
            let limits = &self.artifact.contract().verification_limits;
            let live = read_model_snapshot_bounded(
                snapshot,
                schema,
                SnapshotScope::Live,
                limits.rows_per_model,
                limits.total_facts,
                limits.snapshot_bytes,
            )?;
            let deleted = read_model_snapshot_bounded(
                snapshot,
                schema,
                SnapshotScope::Deleted,
                limits.rows_per_model,
                limits.total_facts,
                limits.snapshot_bytes,
            )?;
            let facts = snapshot_fact_count(&live)?.saturating_add(snapshot_fact_count(&deleted)?);
            ensure!(
                facts <= limits.total_facts,
                "verification_total_fact_budget"
            );
            let combined = serde_json::to_vec(&json!({
                "live": live.to_string(),
                "deleted": deleted.to_string()
            }))?;
            ensure!(
                combined.len() <= limits.snapshot_bytes,
                "verification_snapshot_byte_budget"
            );
            for rollup in &schema.rollups {
                ensure!(
                    rollup.mismatches(snapshot)? == 0,
                    "rollup_recount_mismatch: {}",
                    rollup.table()
                );
            }
            Ok(json!({"live":live.to_string(),"deleted":deleted.to_string()}))
        })
    }

    pub(crate) fn application_snapshot_in(
        &self,
        snapshot: &Connection,
    ) -> Result<LivePropertySnapshot> {
        ensure!(!snapshot.is_autocommit(), "snapshot_transaction_required");
        Ok(LivePropertySnapshot(
            self.snapshot_in(snapshot, SnapshotScope::Live)?,
        ))
    }

    fn snapshot(&self, scope: SnapshotScope) -> Result<Value> {
        self.sql_read(|snapshot| self.snapshot_in(snapshot, scope))
    }

    fn snapshot_in(&self, snapshot: &Connection, scope: SnapshotScope) -> Result<Value> {
        self.check_binding(snapshot)?;
        let limits = &self.artifact.contract().verification_limits;
        let models = read_model_snapshot_bounded(
            snapshot,
            &self.artifact.contract().schema,
            scope,
            limits.rows_per_model,
            limits.total_facts,
            limits.snapshot_bytes,
        )?;
        let encoded = serde_json::to_vec(&models)?;
        ensure!(
            encoded.len() <= limits.snapshot_bytes,
            "verification_snapshot_byte_budget"
        );
        for rollup in &self.artifact.contract().schema.rollups {
            ensure!(
                rollup.mismatches(snapshot)? == 0,
                "rollup_recount_mismatch: {}",
                rollup.table()
            );
        }
        Ok(models)
    }
}

fn check_storage_binding(
    connection: &Connection,
    artifact: &LoadedArtifact,
    expected_scope: &str,
) -> Result<()> {
    check_database_scope(connection, expected_scope)?;
    let schema: String = connection.query_row(
        "SELECT value FROM day2_meta WHERE key='schema'",
        [],
        |row| row.get(0),
    )?;
    ensure!(
        schema == artifact.contract().schema_digest,
        "schema_migration_required"
    );
    if crate::authority_state::exists(connection)? {
        let active = crate::authority_state::current(connection)?;
        ensure!(
            active.artifact_id == artifact.id()
                || crate::rollout::admitted(connection, artifact.id(), expected_scope)?,
            crate::error::Failure::ArtifactBindingChanged
        );
    }
    Ok(())
}

fn check_database_scope(connection: &Connection, expected_scope: &str) -> Result<()> {
    let scope: String =
        connection.query_row("SELECT value FROM day2_meta WHERE key='scope'", [], |row| {
            row.get(0)
        })?;
    ensure!(scope == expected_scope, "database_scope_mismatch");
    Ok(())
}

/// Stream the complete stored representation in one read transaction. Native
/// backup validation uses the completed copy and its captured artifact, so a
/// concurrently changing source cannot substitute a different sampled world.
/// This checks structural storage validity, not bounded app property invariants.
pub fn validate_storage_snapshot(
    connection: &mut Connection,
    artifact: &LoadedArtifact,
    scope: &str,
) -> Result<()> {
    let snapshot = connection.transaction()?;
    validate_storage_in(&snapshot, artifact, scope)?;
    snapshot.commit()?;
    Ok(())
}

/// An ordinary restore cannot carry private managed-credential history without
/// an external epoch fence. Inspect the actual snapshot, not selected metadata.
/// The caller owns the read/write transaction and its existing execution hook.
pub fn require_no_managed_credential_restore_state(connection: &Connection) -> Result<()> {
    check_credential_restore_state(connection, None)
}

/// A guarded runtime callback supplies its reference prepared before borrowing
/// the live connection. The credential checks still read the live transaction.
pub(crate) fn check_credential_restore_state(
    connection: &Connection,
    profile: Option<&crate::oauth::restore::Profile>,
) -> Result<()> {
    ensure!(
        !connection.is_autocommit(),
        "credential_restore_requires_transaction"
    );
    crate::oauth::restore::require_no_history(connection, profile)?;
    crate::managed_credentials::store::require_no_restore_state(connection)
}

pub(crate) fn validate_storage_in(
    snapshot: &Connection,
    artifact: &LoadedArtifact,
    scope: &str,
) -> Result<()> {
    check_storage_binding(snapshot, artifact, scope)?;
    index_page::validate_storage(snapshot, &artifact.contract().schema)?;
    for (name, record) in &artifact.contract().schema.models {
        let sql = format!("SELECT {} FROM \"{name}\" ORDER BY id", projection(record));
        let mut statement = snapshot.prepare(&sql)?;
        let mut rows = statement.query([])?;
        while let Some(stored) = rows.next()? {
            let row = read_row(stored, record)?;
            ensure!(
                row.id.valid() && row.version > 0,
                "invalid stored row identity"
            );
            record.validate_value(&serde_json::from_str(&row.data)?)?;
        }
    }
    {
        let mut statement = snapshot.prepare("PRAGMA foreign_key_check")?;
        ensure!(
            statement.query([])?.next()?.is_none(),
            "invalid stored foreign key"
        );
    }
    validate_live_relationships(snapshot, &artifact.contract().schema)?;
    for rollup in &artifact.contract().schema.rollups {
        ensure!(
            rollup.mismatches(snapshot)? == 0,
            "rollup_recount_mismatch: {}",
            rollup.table()
        );
    }
    Ok(())
}

pub(crate) fn blocked_outcome(id: &str) -> Outcome {
    Outcome {
        status: "blocked".into(),
        result: json!({"invocation_id": id}),
        error: "authority_policy_changed".into(),
    }
}

pub(crate) fn completed_outcome(
    connection: &Connection,
    id: &str,
    outcome: Option<&str>,
    policy: &crate::authority::Policy,
) -> Result<Outcome> {
    crate::audit::require_current_schema(connection)?;
    // An abandoned invocation finished without a trace. Its outcome is host
    // metadata with no application result, so the caller's authority checks
    // already cover it.
    if crate::recovery::abandoned(connection, id)? {
        return Ok(crate::recovery::abandoned_outcome());
    }
    let (raw, receipt): (Option<String>, Option<String>) = connection.query_row(
        "SELECT trace,receipt FROM day2_invocations WHERE id=?1",
        [id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    if raw.is_none()
        && let Some(receipt) = receipt
    {
        return compacted_outcome(connection, id, outcome, policy, &receipt);
    }
    let trace = crate::journal::load_trace(
        connection,
        &raw.context(crate::error::Failure::ReceiptAuthorityUnavailable)?,
    )?;
    ensure!(
        trace.format == 2,
        crate::error::Failure::ReceiptAuthorityUnavailable
    );
    let guard = trace
        .guard
        .context(crate::error::Failure::ReceiptAuthorityUnavailable)?;
    let active = crate::authority_state::current(connection)?;
    let stamp = crate::authority_state::invocation_stamp(connection, id)?;
    ensure!(
        guard.policy == *policy
            && guard.authority.as_ref() == Some(&stamp)
            && active.stamp == stamp,
        crate::error::Failure::ReceiptPolicyChanged
    );
    let outcome: Outcome = serde_json::from_str(outcome.context("missing durable outcome")?)?;
    outcome.decode()?;
    ensure!(trace.outcome == outcome, "receipt_outcome_mismatch");
    Ok(outcome)
}

/// The same reuse checks as [`completed_outcome`], for an invocation whose trace
/// was compacted: its policy is compared by digest and its outcome is the stored
/// outcome column, which compaction never changes. See `crate::journal`.
fn compacted_outcome(
    connection: &Connection,
    id: &str,
    outcome: Option<&str>,
    policy: &crate::authority::Policy,
    receipt: &str,
) -> Result<Outcome> {
    let receipt = crate::journal::Receipt::parse(receipt)?;
    let recorded = receipt
        .policy
        .context(crate::error::Failure::ReceiptAuthorityUnavailable)?;
    let active = crate::authority_state::current(connection)?;
    let stamp = crate::authority_state::invocation_stamp(connection, id)?;
    ensure!(
        recorded == crate::journal::policy_digest(policy)? && active.stamp == stamp,
        crate::error::Failure::ReceiptPolicyChanged
    );
    let outcome: Outcome = serde_json::from_str(outcome.context("missing durable outcome")?)?;
    outcome.decode()?;
    Ok(outcome)
}

fn complete(connection: &Transaction<'_>, id: &str, trace: &Trace) -> Result<()> {
    let mut timing = crate::request_timing::trace_write();
    let encoded = crate::journal::store_trace(connection, trace)?;
    timing.bytes(encoded.len());
    ensure!(connection.execute("UPDATE day2_invocations SET status=?1,outcome=?2,trace=?3 WHERE id=?4 AND status='pending'",
        params![trace.outcome.status,serde_json::to_string(&trace.outcome)?,encoded,id])? == 1, "invocation_completion_conflict");
    connection.execute(
        "INSERT INTO day2_audit VALUES(?1,?2,?3,?4,?5)",
        params![
            id,
            trace.request.context.actor,
            trace.request.operation,
            trace.outcome.status,
            trace.request.context.now
        ],
    )?;
    Ok(())
}

fn projection(record: &Record) -> String {
    std::iter::once("id,version,created_at".to_string())
        .chain(record.fields.keys().map(|name| format!("\"{name}\"")))
        .collect::<Vec<_>>()
        .join(",")
}

fn read_row(row: &rusqlite::Row<'_>, record: &Record) -> rusqlite::Result<Row> {
    let mut data = serde_json::Map::new();
    for (index, (name, kind)) in record.fields.iter().enumerate() {
        let value = match kind {
            Kind::Cursor | Kind::IdCursor | Kind::PageSize | Kind::InputShape { .. } => {
                return Err(rusqlite::Error::InvalidQuery);
            }
            Kind::ModelReference { prefix, .. } => {
                let bytes: Vec<u8> = row.get(index + 3)?;
                let bytes: [u8; 16] = bytes
                    .try_into()
                    .map_err(|_| rusqlite::Error::InvalidQuery)?;
                json!(Id::from_uuid(prefix, bytes).map_err(|_| rusqlite::Error::InvalidQuery)?)
            }
            Kind::Unsigned(day2_contracts::numeric::Unsigned::U64) => {
                let bytes: Vec<u8> = row.get(index + 3)?;
                let bytes: [u8; 8] = bytes
                    .try_into()
                    .map_err(|_| rusqlite::Error::InvalidQuery)?;
                json!(u64::from_be_bytes(bytes))
            }
            Kind::OptionalUnsigned(day2_contracts::numeric::Unsigned::U64) => {
                match row.get::<_, Option<Vec<u8>>>(index + 3)? {
                    Some(bytes) => {
                        let bytes: [u8; 8] = bytes
                            .try_into()
                            .map_err(|_| rusqlite::Error::InvalidQuery)?;
                        json!({"Some": u64::from_be_bytes(bytes)})
                    }
                    None => json!("None"),
                }
            }
            Kind::OptionalInteger => match row.get::<_, Option<i64>>(index + 3)? {
                Some(value) => json!({"Some": value}),
                None => json!("None"),
            },
            Kind::OptionalUnsigned(_) => match row.get::<_, Option<i64>>(index + 3)? {
                Some(value) => json!({"Some": value}),
                None => json!("None"),
            },
            Kind::Integer | Kind::Unsigned(_) | Kind::RowVersion | Kind::Reference { .. } => {
                json!(row.get::<_, i64>(index + 3)?)
            }
            Kind::Boolean => json!(row.get::<_, bool>(index + 3)?),
            Kind::Text | Kind::TextDomain { .. } | Kind::StandardText { .. } | Kind::WebUrl => {
                json!(row.get::<_, String>(index + 3)?)
            }
            Kind::OptionalText => match row.get::<_, Option<String>>(index + 3)? {
                Some(s) => json!({"Some": s}),
                None => json!("None"),
            },
        };
        data.insert(name.clone(), value);
    }
    Ok(Row {
        id: if let Some(identity) = &record.identity {
            let bytes: Vec<u8> = row.get(0)?;
            Id::from_uuid(
                &identity.prefix,
                bytes
                    .try_into()
                    .map_err(|_| rusqlite::Error::InvalidQuery)?,
            )
            .map_err(|_| rusqlite::Error::InvalidQuery)?
        } else {
            Id::Legacy(row.get(0)?)
        },
        version: row.get(1)?,
        created_at: row.get(2)?,
        data: Value::Object(data).to_string(),
    })
}

/// A soft-deleted row reads as absent.
///
/// The same default as a selection, for the same reason: an application never
/// has to remember to exclude deleted rows, because excluding them is not
/// something it does. A deleted row that could still be fetched by id would
/// surface as live on every detail page in the fleet, and — since `Entity`
/// carries no deletion flag — with nothing on the row to give it away.
/// What an application is told about how it came to be running.
///
/// One function, because two would be two answers. Preparation and execution
/// both hand a `Context` to the same application code, so a value that differed
/// between them would make an application emit different instructions in each
/// phase and fail its own replay check — a bug whose symptom, `replay_mismatch`,
/// names nothing that would lead anyone back to here.
pub(crate) fn invocation_context(connection: &Connection, id: &str) -> Result<Context> {
    let (actor, now, authentication, caller, authenticated, delegation_rule): (
        String,
        i64,
        String,
        String,
        String,
        String,
    ) = connection.query_row(
        "SELECT actor,now,trigger,caller,authenticated,delegation_rule
         FROM day2_invocations WHERE id=?1",
        [id],
        |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
            ))
        },
    )?;
    Ok(Context {
        invocation_id: id.to_owned(),
        actor,
        now,
        authentication,
        caller: crate::delegation::chain(&caller),
        authenticated,
        delegation_rule,
    })
}

pub(crate) fn get(connection: &Connection, model: &str, record: &Record, id: Id) -> Result<Row> {
    get_optional(connection, model, record, id)?.context(crate::error::Failure::NotFound)
}

/// A complete live snapshot captured by Runtime for ordinary property checks.
/// Its private representation prevents callers from labeling retained JSON as live.
#[derive(Clone, Debug, PartialEq)]
pub struct LivePropertySnapshot(Value);

impl LivePropertySnapshot {
    pub fn as_value(&self) -> &Value {
        &self.0
    }
}

#[derive(Clone, Copy)]
enum SnapshotScope {
    Retained,
    Live,
    Deleted,
}

fn snapshot_fact_count(snapshot: &Value) -> Result<usize> {
    snapshot
        .as_object()
        .context("snapshot must be an object")?
        .values()
        .try_fold(0usize, |total, rows| {
            Ok(total.saturating_add(
                rows.as_array()
                    .context("snapshot table must be an array")?
                    .len(),
            ))
        })
}

#[cfg(test)]
fn read_model_snapshot(
    connection: &Connection,
    schema: &Schema,
    scope: SnapshotScope,
) -> Result<Value> {
    read_model_snapshot_bounded(connection, schema, scope, 256, usize::MAX, usize::MAX)
}

fn read_model_snapshot_bounded(
    connection: &Connection,
    schema: &Schema,
    scope: SnapshotScope,
    row_limit: usize,
    fact_limit: usize,
    byte_limit: usize,
) -> Result<Value> {
    let predicate = match scope {
        SnapshotScope::Retained => "",
        SnapshotScope::Live => " WHERE deleted_at=0",
        SnapshotScope::Deleted => " WHERE deleted_at!=0",
    };
    let mut models = serde_json::Map::new();
    let mut total_facts = 0usize;
    let mut serialized_rows = 2usize;
    for (name, record) in &schema.models {
        let sql = format!(
            "SELECT {} FROM \"{name}\"{predicate} ORDER BY id LIMIT {}",
            projection(record),
            row_limit.saturating_add(1),
        );
        let mut statement = connection.prepare(&sql)?;
        let mut rows = Vec::new();
        let mut cursor = statement.query([])?;
        while let Some(row) = cursor.next()? {
            let row = read_row(row, record)?;
            serialized_rows = serialized_rows.saturating_add(serde_json::to_vec(&row)?.len() + 1);
            ensure!(
                serialized_rows <= byte_limit,
                "verification_snapshot_byte_budget"
            );
            rows.push(row);
        }
        ensure!(
            rows.len() <= row_limit,
            "verification_rows_per_model_budget"
        );
        total_facts = total_facts.saturating_add(rows.len());
        ensure!(total_facts <= fact_limit, "verification_total_fact_budget");
        models.insert(name.clone(), serde_json::to_value(rows)?);
    }
    Ok(Value::Object(models))
}

fn get_optional(
    connection: &Connection,
    model: &str,
    record: &Record,
    id: Id,
) -> Result<Option<Row>> {
    Ok(get_scoped(connection, model, record, id)?
        .filter(|(_, deleted)| !deleted)
        .map(|(row, _)| row))
}

fn guard_target(
    connection: &Connection,
    model: &str,
    record: &Record,
    id: Id,
    execution: Option<&crate::app_contract::Execution>,
) -> Result<Option<Row>> {
    if execution.is_some_and(|execution| {
        execution
            .effects
            .iter()
            .any(|effect| effect.kind == "soft_delete" && effect.model == model)
    }) {
        Ok(get_scoped(connection, model, record, id)?.map(|(row, _)| row))
    } else {
        get_optional(connection, model, record, id)
    }
}

/// Child requests use the callee's admitted lifecycle scope, while ordinary
/// app reads continue to hide deleted targets.
pub(crate) fn get_operation_target(
    runtime: &Runtime,
    connection: &Connection,
    operation: &str,
    model: &str,
    id: Id,
) -> Result<Row> {
    let record = runtime
        .artifact
        .contract()
        .schema
        .models
        .get(model)
        .context("unknown_command_target")?;
    guard_target(
        connection,
        model,
        record,
        id,
        app_execution(runtime.artifact.contract(), operation),
    )?
    .context(crate::error::Failure::NotFound)
}

/// Read a host row and its lifecycle state, including retained targets.
///
/// Lifecycle writes, admitted lifecycle guards and audit after-images may use
/// retained rows. Ordinary app key reads go through `get` instead.
/// The flag is returned beside the row rather than on it, so there is no field
/// an application could ever read — `Row` is what an app receives as `Entity`.
fn get_scoped(
    connection: &Connection,
    model: &str,
    record: &Record,
    id: Id,
) -> Result<Option<(Row, bool)>> {
    ensure!(id.valid(), "invalid_id");
    Ok(connection
        .query_row(
            &format!(
                "SELECT {}, deleted_at != 0 FROM \"{model}\" WHERE id=?1",
                projection(record)
            ),
            [id.sql(record.identity.as_ref())?],
            |row| Ok((read_row(row, record)?, row.get(record.fields.len() + 3)?)),
        )
        .optional()?)
}

fn get_any(connection: &Connection, model: &str, record: &Record, id: Id) -> Result<Row> {
    Ok(get_scoped(connection, model, record, id)?
        .context(crate::error::Failure::NotFound)?
        .0)
}

fn check_precondition(
    policy: &Policy,
    operation: &str,
    actor: &str,
    input: &Value,
    row: Option<&Row>,
    execution: Option<&crate::app_contract::Execution>,
) -> Result<()> {
    policy.authorize(operation, actor)?;
    if policy.edit_target(operation, input)?.is_some() {
        policy.check_edit(
            operation,
            actor,
            input,
            row.context(crate::error::Failure::NotFound)?,
        )?;
    }
    if let Some(target) = precondition_target(policy, operation, input, execution)? {
        let row = row.context(crate::error::Failure::NotFound)?;
        policy.check_read(
            operation,
            &target.model,
            actor,
            &serde_json::from_str(&row.data)?,
        )?;
        ensure!(
            row.id == target.id && row.version == target.version,
            crate::error::Failure::Conflict
        );
    } else {
        ensure!(row.is_none(), "unexpected_precondition_row");
    }
    Ok(())
}

fn app_execution<'a>(
    artifact: &'a crate::artifact::Artifact,
    operation: &str,
) -> Option<&'a crate::app_contract::Execution> {
    artifact
        .app_contract
        .as_ref()?
        .operations
        .get(operation)
        .map(|definition| &definition.execution)
}

fn precondition_target(
    policy: &Policy,
    operation: &str,
    input: &Value,
    execution: Option<&crate::app_contract::Execution>,
) -> Result<Option<crate::authority::EditTarget>> {
    let operator = policy.edit_target(operation, input)?;
    let application = execution
        .map(|definition| definition.target(input))
        .transpose()?
        .flatten();
    if let (Some(operator), Some(application)) = (&operator, &application) {
        ensure!(
            operator.model == application.model
                && operator.id == application.id
                && operator.version == application.version,
            "incompatible_edit_preconditions"
        );
    }
    Ok(application.or(operator))
}

fn check_app_effect(
    connection: &Connection,
    schema: &Schema,
    execution: &crate::app_contract::Execution,
    instruction: &Instruction,
    input: &Value,
    invocation: &str,
) -> Result<()> {
    if matches!(
        instruction.kind.as_str(),
        "create_many" | "update_many" | "soft_delete_many"
    ) {
        let rows: Vec<Value> = serde_json::from_str(&instruction.data)?;
        ensure!(!rows.is_empty() && rows.len() <= 256, "invalid_batch_bound");
        for row in rows {
            let (kind, id, version, data) = if instruction.kind == "create_many" {
                ("create", crate::identity::Id::default(), 0, row)
            } else if instruction.kind == "soft_delete_many" {
                (
                    "soft_delete",
                    crate::identity::Id::from_text(
                        row["id"].as_str().context("invalid_batch_instruction")?,
                    )?,
                    row["expected_version"]
                        .as_i64()
                        .context("invalid_batch_instruction")?,
                    Value::Null,
                )
            } else {
                let id = crate::identity::Id::from_text(
                    row["id"].as_str().context("invalid_batch_instruction")?,
                )?;
                let version = row["expected_version"]
                    .as_i64()
                    .context("invalid_batch_instruction")?;
                ("update", id, version, row["data"].clone())
            };
            let single = Instruction {
                kind: kind.into(),
                model: instruction.model.clone(),
                id,
                expected_version: version,
                data: if kind == "soft_delete" {
                    String::new()
                } else {
                    data.to_string()
                },
                ..Instruction::default()
            };
            check_app_effect(connection, schema, execution, &single, input, invocation)?;
        }
        return Ok(());
    }
    if matches!(
        instruction.kind.as_str(),
        "update" | "soft_delete" | "restore"
    ) && let Some(target) = execution.target(input)?
    {
        ensure!(
            if target.model == instruction.model {
                target.id == instruction.id
            } else {
                instruction.kind == "update"
                    && execution.effects.iter().any(|effect| {
                        effect.kind == "update_created" && effect.model == instruction.model
                    })
            },
            "application_edit_target_forbidden"
        );
    }
    if instruction.kind == "request" {
        let target: crate::invocations::CommandRequest = serde_json::from_str(&instruction.data)?;
        ensure!(
            execution
                .effects
                .iter()
                .any(|effect| effect.kind == "request" && effect.command == target.command),
            "undeclared_command_request"
        );
        return Ok(());
    }
    let allowed = execution
        .effects
        .iter()
        .find(|effect| {
            effect.model == instruction.model
                && (effect.kind == instruction.kind
                    || instruction.kind == "update" && effect.kind == "update_created"
                    // One declaration covers both directions: an operation
                    // permitted to delete a row may undo it. Requiring a second
                    // declaration to restore would leave apps able to delete
                    // but not repair, which is the wrong asymmetry.
                    || instruction.kind == "restore" && effect.kind == "soft_delete")
        })
        .context("undeclared_application_effect")?;
    if instruction.kind == "update" {
        if allowed.kind == "update_created" {
            ensure!(
                crate::audit::created_by_invocation(
                    connection,
                    invocation,
                    &instruction.model,
                    instruction.id,
                )?,
                "application_created_update_forbidden"
            );
        }
        let before = get(
            connection,
            &instruction.model,
            &schema.models[&instruction.model],
            instruction.id,
        )?;
        let before: Value = serde_json::from_str(&before.data)?;
        let after: Value = serde_json::from_str(&instruction.data)?;
        ensure!(
            after
                .as_object()
                .context("invalid_update")?
                .iter()
                .all(|(field, value)| before.get(field) == Some(value)
                    || allowed.fields.contains(field)),
            "undeclared_application_update_field"
        );
    }
    Ok(())
}

fn sql_value(kind: &Kind, value: &Value) -> Result<SqlValue> {
    Ok(match kind {
        Kind::Cursor | Kind::IdCursor | Kind::PageSize | Kind::InputShape { .. } => {
            bail!("input_only_types_are_not_persistent_fields")
        }
        Kind::ModelReference { prefix, .. } => SqlValue::Blob(
            Id::from_text(value.as_str().context("invalid_reference")?)?
                .bytes_for(prefix)?
                .to_vec(),
        ),
        Kind::Unsigned(day2_contracts::numeric::Unsigned::U64) => SqlValue::Blob(
            value
                .as_u64()
                .context("invalid_unsigned_integer")?
                .to_be_bytes()
                .to_vec(),
        ),
        Kind::OptionalUnsigned(day2_contracts::numeric::Unsigned::U64) => {
            if value == "None" {
                SqlValue::Null
            } else {
                SqlValue::Blob(
                    value["Some"]
                        .as_u64()
                        .context("invalid_optional_unsigned")?
                        .to_be_bytes()
                        .to_vec(),
                )
            }
        }
        Kind::OptionalInteger | Kind::OptionalUnsigned(_) => {
            if value == "None" {
                SqlValue::Null
            } else {
                SqlValue::Integer(value["Some"].as_i64().context("invalid_optional_integer")?)
            }
        }
        Kind::Integer | Kind::Unsigned(_) | Kind::RowVersion | Kind::Reference { .. } => {
            SqlValue::Integer(
                value
                    .as_i64()
                    .context(crate::error::Failure::InvalidInteger)?,
            )
        }
        Kind::Boolean => SqlValue::Integer(i64::from(value.as_bool().context("invalid_boolean")?)),
        Kind::Text | Kind::TextDomain { .. } | Kind::StandardText { .. } | Kind::WebUrl => {
            SqlValue::Text(value.as_str().context("invalid_text")?.to_string())
        }
        Kind::OptionalText => {
            if value == "None" {
                SqlValue::Null
            } else {
                SqlValue::Text(
                    value["Some"]
                        .as_str()
                        .context("invalid_optional")?
                        .to_string(),
                )
            }
        }
    })
}

fn selection_field(schema: &Schema, model: &str, field: &str) -> Result<Option<Kind>> {
    if matches!(field, "id" | "version" | "created_at") {
        return Ok(None);
    }
    let record = schema.readable(model).context("unregistered_model")?;
    let kind = record
        .fields
        .get(field)
        .context("unknown_selection_field")?
        .clone();
    ensure!(
        schema.rollup(model).is_some()
            || schema
                .foreign_keys
                .iter()
                .any(|key| key.model == model && key.field == field)
            || schema
                .indexes
                .iter()
                .any(|index| index.model == model && index.fields.iter().any(|item| item == field)),
        "unsupported_unindexed_filter"
    );
    Ok(Some(kind))
}

fn selection_value(schema: &Schema, model: &str, field: &str, value: &Value) -> Result<SqlValue> {
    match selection_field(schema, model, field)? {
        None if field == "id" => {
            let id = if let Some(raw) = value.as_str() {
                crate::identity::parse_public_or_legacy(raw)?
            } else {
                serde_json::from_value::<Id>(value.clone())?
            };
            ensure!(id.valid(), "invalid_selection_value");
            id.sql(
                schema
                    .readable(model)
                    .context("unregistered_model")?
                    .identity
                    .as_ref(),
            )
        }
        None => {
            let number = value.as_i64().context("invalid_selection_value")?;
            ensure!(
                number >= i64::from(field == "version"),
                "invalid_selection_value"
            );
            Ok(SqlValue::Integer(number))
        }
        Some(Kind::Reference { .. }) if value.is_string() => {
            let id = crate::identity::parse_public_or_legacy(value.as_str().unwrap())?;
            id.sql(None)
        }
        Some(kind) => {
            ensure!(kind.valid(value), "invalid_selection_value");
            sql_value(&kind, value)
        }
    }
}

fn selection_predicate(
    schema: &Schema,
    model: &str,
    raw: &str,
    values: &mut Vec<SqlValue>,
) -> Result<String> {
    let node: SelectionPredicate = serde_json::from_str(raw)?;
    if matches!(node.kind.as_str(), "all" | "any") {
        if node.children.is_empty() {
            return Ok(if node.kind == "all" { "1" } else { "0" }.into());
        }
        let parts = node
            .children
            .iter()
            .map(|child| selection_predicate(schema, model, child, values))
            .collect::<Result<Vec<_>>>()?;
        return Ok(format!(
            "({})",
            parts.join(if node.kind == "all" { " AND " } else { " OR " })
        ));
    }
    ensure!(node.model == model, "selection_model_mismatch");
    let kind = selection_field(schema, model, &node.field)?;
    let value: Value = serde_json::from_str(&node.value)?;
    let operator = if node.kind == "like" {
        ensure!(
            matches!(
                kind,
                Some(
                    Kind::Text
                        | Kind::OptionalText
                        | Kind::TextDomain { .. }
                        | Kind::StandardText { .. }
                        | Kind::WebUrl
                )
            ),
            "invalid_selection_operator_type"
        );
        let pattern = value.as_str().context("invalid_selection_value")?;
        ensure!(pattern.len() <= 16_384, "invalid_selection_value");
        values.push(SqlValue::Text(pattern.to_string()));
        "LIKE"
    } else {
        let operator = match node.kind.as_str() {
            "equal" => "IS",
            "at_least" | "at_most" => {
                ensure!(
                    matches!(
                        kind,
                        Some(Kind::Integer | Kind::Unsigned(_) | Kind::RowVersion)
                    ) || kind.is_none() && matches!(node.field.as_str(), "version" | "created_at"),
                    "invalid_selection_operator_type"
                );
                if node.kind == "at_least" { ">=" } else { "<=" }
            }
            _ => bail!("unsupported_selection_operator"),
        };
        values.push(selection_value(schema, model, &node.field, &value)?);
        operator
    };
    Ok(format!("\"{}\" {operator} ?{}", node.field, values.len()))
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SelectionCursor {
    pub(crate) binding: String,
    pub(crate) values: Vec<Value>,
}

const SELECTION_CURSOR_TTL: i64 = 86_400;
const SELECTION_CURSOR_CAPACITY: i64 = 10_000;
const SELECTION_CURSOR_PIN_CAPACITY: i64 = 100_000;

pub(crate) fn upgrade_selection_cursors(connection: &Connection) -> Result<()> {
    connection.execute_batch(
        "CREATE TABLE IF NOT EXISTS day2_selection_cursors (
            token TEXT PRIMARY KEY CHECK(length(token)=69),
            boundary_key TEXT NOT NULL UNIQUE,
            boundary TEXT NOT NULL CHECK(length(boundary)<=8192),
            expires_at INTEGER NOT NULL
        ) STRICT;
        CREATE INDEX IF NOT EXISTS day2_selection_cursors_expiry ON day2_selection_cursors(expires_at);
        CREATE TABLE IF NOT EXISTS day2_selection_cursor_pins (
            token TEXT NOT NULL REFERENCES day2_selection_cursors(token) ON DELETE CASCADE,
            invocation TEXT NOT NULL REFERENCES day2_invocations(id),
            PRIMARY KEY(token,invocation)
        ) STRICT;
        CREATE INDEX IF NOT EXISTS day2_selection_cursor_pins_invocation ON day2_selection_cursor_pins(invocation);"
    )?;
    Ok(())
}

pub(crate) fn pin_selection_cursor(
    connection: &Connection,
    token: &str,
    invocation: &str,
) -> Result<()> {
    if invocation.is_empty() {
        return Ok(());
    }
    release_completed_cursor_pins(connection)?;
    let exists: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM day2_selection_cursor_pins WHERE token=?1 AND invocation=?2)",
        params![token, invocation],
        |row| row.get(0),
    )?;
    if exists {
        return Ok(());
    }
    let count: i64 = connection.query_row(
        "SELECT COUNT(*) FROM day2_selection_cursor_pins",
        [],
        |row| row.get(0),
    )?;
    ensure!(
        count < SELECTION_CURSOR_PIN_CAPACITY,
        "selection_cursor_pin_capacity"
    );
    connection.execute(
        "INSERT INTO day2_selection_cursor_pins(token,invocation) VALUES(?1,?2)",
        params![token, invocation],
    )?;
    Ok(())
}

fn release_completed_cursor_pins(connection: &Connection) -> Result<()> {
    connection.execute(
        "DELETE FROM day2_selection_cursor_pins WHERE EXISTS
         (SELECT 1 FROM day2_invocations AS i WHERE i.id=day2_selection_cursor_pins.invocation AND i.status!='pending')", [],
    )?;
    Ok(())
}

fn collect_selection_cursors(connection: &Connection, now: i64) -> Result<()> {
    release_completed_cursor_pins(connection)?;
    connection.execute(
        "DELETE FROM day2_selection_cursors WHERE expires_at<=?1 AND NOT EXISTS
         (SELECT 1 FROM day2_selection_cursor_pins AS p JOIN day2_invocations AS i ON i.id=p.invocation
          WHERE p.token=day2_selection_cursors.token AND i.status='pending')", [now],
    )?;
    Ok(())
}

pub(crate) fn encode_selection_cursor(
    connection: &Connection,
    cursor: &SelectionCursor,
    now: i64,
    entropy: &dyn crate::host_inputs::Entropy,
) -> Result<String> {
    let boundary = serde_json::to_string(cursor)?;
    ensure!(boundary.len() <= 8192, "selection_cursor_limit");
    let boundary_key = crate::digest_hex(boundary.as_bytes());
    let expires_at = now
        .checked_add(SELECTION_CURSOR_TTL)
        .context("invalid_cursor_clock")?;
    let existing: Option<(String, String)> = connection
        .query_row(
            "SELECT token,boundary FROM day2_selection_cursors AS c WHERE boundary_key=?1
             AND (expires_at>?2 OR EXISTS
               (SELECT 1 FROM day2_selection_cursor_pins AS p JOIN day2_invocations AS i ON i.id=p.invocation
                WHERE p.token=c.token AND i.status='pending'))",
            params![boundary_key, now],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    if let Some((token, persisted)) = existing {
        ensure!(
            persisted == boundary && valid_selection_cursor(&token),
            "invalid_persisted_selection_cursor"
        );
        collect_selection_cursors(connection, now)?;
        connection.execute(
            "UPDATE day2_selection_cursors SET expires_at=MAX(expires_at,?1) WHERE token=?2",
            params![expires_at, token],
        )?;
        return Ok(token);
    }
    let count: i64 =
        connection.query_row(
            "SELECT COUNT(*) FROM day2_selection_cursors AS c WHERE expires_at>?1 OR EXISTS
               (SELECT 1 FROM day2_selection_cursor_pins AS p JOIN day2_invocations AS i ON i.id=p.invocation
                WHERE p.token=c.token AND i.status='pending')",
            [now],
            |row| row.get(0),
        )?;
    ensure!(
        count < SELECTION_CURSOR_CAPACITY,
        "selection_cursor_capacity"
    );
    let mut bytes = [0_u8; 32];
    // Stage entropy before maintenance: failure cannot delete expired evidence
    // or completed pins. Reuse above never draws secret bytes.
    entropy
        .fill(&mut bytes)
        .map_err(|_| anyhow::anyhow!("selection_cursor_entropy"))?;
    collect_selection_cursors(connection, now)?;
    let token = format!(
        "sel1_{}",
        bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    );
    connection.execute(
        "INSERT INTO day2_selection_cursors(token,boundary_key,boundary,expires_at) VALUES(?1,?2,?3,?4)",
        params![token,boundary_key,boundary,expires_at],
    )?;
    Ok(token)
}

pub(crate) fn decode_selection_cursor(
    connection: &Connection,
    raw: &str,
    now: i64,
) -> Result<SelectionCursor> {
    ensure!(
        valid_selection_cursor(raw),
        crate::error::Failure::InvalidCursor
    );
    let boundary: String = connection
        .query_row(
            "SELECT boundary FROM day2_selection_cursors WHERE token=?1 AND expires_at>?2",
            params![raw, now],
            |row| row.get(0),
        )
        .optional()?
        .context(crate::error::Failure::InvalidCursor)?;
    Ok(serde_json::from_str(&boundary)?)
}

struct SelectionContext<'a> {
    entropy: &'a dyn crate::host_inputs::Entropy,
    invocation: &'a str,
    actor: &'a str,
    operation: &'a str,
    now: i64,
}

fn count_rows(
    connection: &Connection,
    schema: &Schema,
    model: &str,
    data: &str,
    row_filter: RowFilter,
) -> Result<String> {
    let plan = SelectionPlan::parse(data, false)?;
    ensure!(plan.after.is_empty(), "invalid_count_bounds");
    let mut ordered = std::collections::BTreeSet::new();
    for order in &plan.orders {
        ensure!(order.model == model, "selection_model_mismatch");
        selection_field(schema, model, &order.field)?;
        ensure!(ordered.insert(&order.field), "duplicate_selection_order");
    }
    let mut values = Vec::new();
    let mut predicates = vec![selection_predicate(
        schema,
        model,
        &plan.predicate,
        &mut values,
    )?];
    match plan.deleted.as_str() {
        "include" => {}
        "only" => predicates.push("\"deleted_at\" != 0".into()),
        _ => predicates.push("\"deleted_at\" = 0".into()),
    }
    if let RowFilter::Owner { field, actor } = row_filter {
        values.push(SqlValue::Text(actor));
        predicates.push(format!("\"{field}\" IS ?{}", values.len()));
    }
    let count: i64 = connection.query_row(
        &format!(
            "SELECT count(*) FROM \"{model}\" WHERE {}",
            predicates.join(" AND ")
        ),
        params_from_iter(values),
        |row| row.get(0),
    )?;
    Ok(serde_json::to_string(&u64::try_from(count)?)?)
}

fn select_rows(
    connection: &Connection,
    schema: &Schema,
    model: &str,
    data: &str,
    find: bool,
    row_filter: RowFilter,
    context: SelectionContext<'_>,
) -> Result<String> {
    let record = schema.readable(model).context("unregistered_model")?;
    let record = record.as_ref();
    let plan = SelectionPlan::parse(data, find)?;
    let mut orders = plan.orders;
    let mut ordered = std::collections::BTreeSet::new();
    for order in &orders {
        ensure!(order.model == model, "selection_model_mismatch");
        selection_field(schema, model, &order.field)?;
        ensure!(
            ordered.insert(order.field.clone()),
            "duplicate_selection_order"
        );
    }
    if !ordered.contains("id") {
        orders.push(SelectionOrder {
            model: model.into(),
            field: "id".into(),
            descending: false,
        });
    }
    let binding = crate::digest_hex(&serde_json::to_vec(&(
        "day2.selection.v1",
        schema.hash()?,
        model,
        &plan.predicate,
        &orders,
        context.actor,
        context.operation,
    ))?);
    let mut values = Vec::new();
    let mut predicates = vec![selection_predicate(
        schema,
        model,
        &plan.predicate,
        &mut values,
    )?];
    // Applied here rather than left to each selection, so every read in the
    // fleet excludes soft-deleted rows without an application remembering to
    // say so. A trash view asks for `Only`, which is why it never has to
    // inspect a row to find out whether it is deleted.
    match plan.deleted.as_str() {
        "include" => {}
        "only" => predicates.push("\"deleted_at\" != 0".to_string()),
        _ => predicates.push("\"deleted_at\" = 0".to_string()),
    }
    if let RowFilter::Owner { field, actor } = row_filter {
        values.push(SqlValue::Text(actor));
        predicates.push(format!("\"{field}\" IS ?{}", values.len()));
    }
    if !plan.after.is_empty() {
        let cursor = decode_selection_cursor(connection, &plan.after, context.now)?;
        ensure!(
            cursor.binding == binding && cursor.values.len() == orders.len(),
            crate::error::Failure::InvalidCursor
        );
        pin_selection_cursor(connection, &plan.after, context.invocation)?;
        let mut previous = Vec::new();
        let mut alternatives = Vec::new();
        for (order, value) in orders.iter().zip(&cursor.values) {
            let value = selection_value(schema, model, &order.field, value)?;
            let null = value == SqlValue::Null;
            values.push(value);
            let parameter = values.len();
            let field = format!("\"{}\"", order.field);
            let comparison = match (order.descending, null) {
                (false, true) => format!("{field} IS NOT NULL"),
                (true, true) => "0".into(),
                (false, false) => format!("{field} > ?{parameter}"),
                (true, false) => format!("({field} < ?{parameter} OR {field} IS NULL)"),
            };
            let mut branch = previous.clone();
            branch.push(comparison);
            alternatives.push(format!("({})", branch.join(" AND ")));
            previous.push(format!("{field} IS ?{parameter}"));
        }
        predicates.push(format!("({})", alternatives.join(" OR ")));
    }
    values.push(SqlValue::Integer(if find { 2 } else { plan.limit + 1 }));
    let ordering = orders
        .iter()
        .map(|order| {
            format!(
                "\"{}\" {}",
                order.field,
                if order.descending { "DESC" } else { "ASC" }
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let sql = format!(
        "SELECT {} FROM \"{model}\" WHERE {} ORDER BY {ordering} LIMIT ?{}",
        projection(record),
        predicates.join(" AND "),
        values.len()
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement
        .query_map(params_from_iter(values), |row| read_row(row, record))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if find {
        ensure!(rows.len() <= 1, crate::error::Failure::AmbiguousSelection);
        return Ok(serde_json::to_string(&rows)?);
    }
    let has_more = rows.len() > plan.limit as usize;
    rows.truncate(plan.limit as usize);
    let next_after = if let Some(row) = rows.last() {
        let data: Value = serde_json::from_str(&row.data)?;
        let values = orders
            .iter()
            .map(|order| match order.field.as_str() {
                "id" => json!(row.id),
                "version" => json!(row.version),
                "created_at" => json!(row.created_at),
                field => data[field].clone(),
            })
            .collect();
        let token = encode_selection_cursor(
            connection,
            &SelectionCursor { binding, values },
            context.now,
            context.entropy,
        )?;
        pin_selection_cursor(connection, &token, context.invocation)?;
        token
    } else {
        plan.after
    };
    Ok(json!({"items":rows,"has_more":has_more,"next_after":next_after}).to_string())
}

fn mutation_error(error: rusqlite::Error) -> anyhow::Error {
    if matches!(&error, rusqlite::Error::SqliteFailure(code, _)
        if code.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE)
    {
        crate::error::Failure::UniqueConstraintConflict.into()
    } else {
        anyhow::Error::new(error).context("constraint_violation")
    }
}

fn check_live_relationships(
    connection: &Connection,
    schema: &Schema,
    model: &str,
    record: &Record,
    change: Write,
    value: &Value,
) -> Result<()> {
    if let Write::SoftDelete { id, .. } = change {
        for key in schema.foreign_keys.iter().filter(|key| key.target == model) {
            // A self-reference leaves live state with the row itself.
            let self_filter = if key.model == model {
                " AND id!=?1"
            } else {
                ""
            };
            let referenced: bool = connection.query_row(
                &format!("SELECT EXISTS(SELECT 1 FROM \"{}\" WHERE \"{}\"=?1 AND deleted_at=0{self_filter})", key.model, key.field),
                [id.sql(record.identity.as_ref())?],
                |row| row.get(0),
            )?;
            ensure!(!referenced, crate::error::Failure::LiveReferenceConflict);
        }
    } else {
        for key in schema.foreign_keys.iter().filter(|key| key.model == model) {
            let target = sql_value(&record.fields[&key.field], &value[&key.field])?;
            if key.target == model
                && let Write::Update { id, .. } | Write::Restore { id, .. } = change
                && target == id.sql(record.identity.as_ref())?
            {
                continue;
            }
            let live: bool = connection.query_row(
                &format!(
                    "SELECT EXISTS(SELECT 1 FROM \"{}\" WHERE id=?1 AND deleted_at=0)",
                    key.target
                ),
                [target],
                |row| row.get(0),
            )?;
            ensure!(live, crate::error::Failure::LiveReferenceConflict);
        }
    }
    Ok(())
}

fn validate_live_relationships(connection: &Connection, schema: &Schema) -> Result<()> {
    for key in &schema.foreign_keys {
        let invalid: bool = connection.query_row(
            &format!("SELECT EXISTS(SELECT 1 FROM \"{}\" child LEFT JOIN \"{}\" parent ON child.\"{}\"=parent.id WHERE child.deleted_at=0 AND (parent.id IS NULL OR parent.deleted_at!=0))", key.model, key.target, key.field),
            [],
            |row| row.get(0),
        )?;
        ensure!(!invalid, crate::error::Failure::LiveReferenceConflict);
    }
    Ok(())
}

pub(crate) mod index_page;

#[cfg(test)]
mod selection_tests {
    use super::*;
    use rusqlite::TransactionBehavior;
    use std::collections::BTreeMap;

    fn fixture() -> Result<(Connection, Schema)> {
        let fields = BTreeMap::from([
            ("name".into(), Kind::Text),
            ("owner".into(), Kind::Text),
            ("active".into(), Kind::Boolean),
            (
                "visits".into(),
                Kind::Unsigned(day2_contracts::numeric::Unsigned::U64),
            ),
            ("description".into(), Kind::OptionalText),
            ("from_timestamp".into(), Kind::OptionalInteger),
            (
                "cleared_count".into(),
                Kind::OptionalUnsigned(day2_contracts::numeric::Unsigned::U64),
            ),
            ("unindexed".into(), Kind::Text),
        ]);
        let schema = Schema {
            models: BTreeMap::from([(
                "links".into(),
                Record {
                    fields,
                    roc_type: None,
                    identity: None,
                },
            )]),
            inputs: BTreeMap::new(),
            foreign_keys: vec![],
            domains: BTreeMap::new(),
            rollups: Vec::new(),
            page_indexes: Vec::new(),
            indexes: vec![crate::schema::Index {
                model: "links".into(),
                name: "selection".into(),
                fields: vec![
                    "active".into(),
                    "description".into(),
                    "name".into(),
                    "owner".into(),
                    "visits".into(),
                ],
                unique: false,
            }],
            owners: Default::default(),
        };
        let connection = Connection::open_in_memory()?;
        connection.execute_batch(PLATFORM_DDL)?;
        upgrade_selection_cursors(&connection)?;
        for sql in schema.ddl()? {
            connection.execute_batch(&sql)?;
        }
        for number in 1..=250_i64 {
            connection.execute("INSERT INTO links(id,version,created_at,name,owner,active,visits,description,unindexed)
                VALUES(?1,?2,0,?3,?4,?5,?6,?7,'hidden')", params![number,number % 7 + 1,format!("item{number:03}"),
                if number % 2 == 0 {"alice"} else {"bob"},number % 3 != 0,
                (u64::MAX - number as u64 % 13).to_be_bytes().to_vec(),
                if number % 2 == 0 {Some("even")} else {None::<&str>}])?;
        }
        Ok((connection, schema))
    }

    #[test]
    fn optional_numeric_sql_roundtrips_null_zero_and_full_u64_precision() -> Result<()> {
        let (connection, schema) = fixture()?;
        let record = &schema.models["links"];
        let none =
            serde_json::from_str::<Value>(&get(&connection, "links", record, 1.into())?.data)?;
        assert_eq!(none["from_timestamp"], "None");
        assert_eq!(none["cleared_count"], "None");
        connection.execute(
            "UPDATE links SET from_timestamp=?1, cleared_count=?2 WHERE id=1",
            params![
                sql_value(&Kind::OptionalInteger, &json!({"Some": 0}))?,
                sql_value(
                    &Kind::OptionalUnsigned(day2_contracts::numeric::Unsigned::U64),
                    &json!({"Some": u64::MAX})
                )?,
            ],
        )?;
        let some =
            serde_json::from_str::<Value>(&get(&connection, "links", record, 1.into())?.data)?;
        assert_eq!(some["from_timestamp"], json!({"Some": 0}));
        assert_eq!(some["cleared_count"], json!({"Some": u64::MAX}));
        connection.execute(
            "UPDATE links SET from_timestamp=?1, cleared_count=?2 WHERE id=1",
            params![
                sql_value(&Kind::OptionalInteger, &json!("None"))?,
                sql_value(
                    &Kind::OptionalUnsigned(day2_contracts::numeric::Unsigned::U64),
                    &json!("None")
                )?,
            ],
        )?;
        let cleared =
            serde_json::from_str::<Value>(&get(&connection, "links", record, 1.into())?.data)?;
        assert_eq!(cleared["from_timestamp"], "None");
        assert_eq!(cleared["cleared_count"], "None");
        Ok(())
    }

    #[test]
    fn counts_cover_the_complete_visible_set_and_deletion_scope() -> Result<()> {
        let (connection, schema) = fixture()?;
        let predicate = group("all", vec![]);
        let data = plan(&predicate, &[("name", true)], "", 1);
        assert_eq!(
            count_rows(&connection, &schema, "links", &data, RowFilter::All)?,
            "250"
        );
        let own = RowFilter::Owner {
            field: "owner".into(),
            actor: "alice".into(),
        };
        assert_eq!(
            count_rows(&connection, &schema, "links", &data, own.clone())?,
            "125"
        );
        connection.execute("UPDATE links SET deleted_at=500 WHERE id=2", [])?;
        assert_eq!(
            count_rows(&connection, &schema, "links", &data, own.clone())?,
            "124"
        );
        let mut plan: Value = serde_json::from_str(&data)?;
        plan["deleted"] = json!("only");
        assert_eq!(
            count_rows(
                &connection,
                &schema,
                "links",
                &plan.to_string(),
                own.clone()
            )?,
            "1"
        );
        plan["deleted"] = json!("include");
        assert_eq!(
            count_rows(&connection, &schema, "links", &plan.to_string(), own)?,
            "125"
        );
        assert_eq!(
            count_rows(
                &connection,
                &schema,
                "links",
                &plan.to_string(),
                RowFilter::All
            )?,
            "250"
        );
        Ok(())
    }

    #[test]
    fn numeric_ranges_are_inclusive_and_preserve_unsigned_order() -> Result<()> {
        let (connection, schema) = fixture()?;
        connection.execute("UPDATE links SET created_at=id", [])?;
        let range = group(
            "all",
            vec![
                leaf("created_at", "at_least", json!(9)),
                leaf("created_at", "at_most", json!(12)),
            ],
        );
        let data = plan(&range, &[], "", 100);
        assert_eq!(
            count_rows(&connection, &schema, "links", &data, RowFilter::All)?,
            "4"
        );
        let page = select(&connection, &schema, &data, false, false)?;
        assert_eq!(page["items"].as_array().context("range page")?.len(), 4);
        let range = group(
            "all",
            vec![
                leaf("visits", "at_least", json!(u64::MAX)),
                leaf("visits", "at_most", json!(u64::MAX)),
            ],
        );
        assert_eq!(
            count_rows(
                &connection,
                &schema,
                "links",
                &plan(&range, &[], "", 1),
                RowFilter::All
            )?,
            "19"
        );
        let inverted = group(
            "all",
            vec![
                leaf("created_at", "at_least", json!(12)),
                leaf("created_at", "at_most", json!(9)),
            ],
        );
        assert_eq!(
            count_rows(
                &connection,
                &schema,
                "links",
                &plan(&inverted, &[], "", 1),
                RowFilter::All
            )?,
            "0"
        );
        Ok(())
    }

    #[test]
    fn counts_and_ranges_reject_untyped_unindexed_and_cursor_inputs() -> Result<()> {
        let (connection, schema) = fixture()?;
        for predicate in [
            leaf("name", "at_least", json!("item")),
            leaf("active", "at_most", json!(true)),
            leaf("unindexed", "equal", json!("hidden")),
            leaf("visits", "at_least", json!(-1)),
            leaf("id", "at_least", json!(1)),
            leaf("created_at", "at_least", json!("9")),
        ] {
            assert!(
                count_rows(
                    &connection,
                    &schema,
                    "links",
                    &plan(&predicate, &[], "", 1),
                    RowFilter::All
                )
                .is_err()
            );
        }
        let data = plan(
            &group("all", vec![]),
            &[],
            &format!("sel1_{}", "0".repeat(64)),
            1,
        );
        assert!(count_rows(&connection, &schema, "links", &data, RowFilter::All).is_err());
        let mut data: Value =
            serde_json::from_str(&plan(&group("all", vec![]), &[("name", false)], "", 1))?;
        data["orders"][0]["model"] = json!("foreign_model");
        assert!(
            count_rows(
                &connection,
                &schema,
                "links",
                &data.to_string(),
                RowFilter::All
            )
            .is_err()
        );
        Ok(())
    }

    fn leaf(field: &str, kind: &str, value: Value) -> String {
        json!({"kind":kind,"model":"links","field":field,"value":value.to_string(),"children":[]})
            .to_string()
    }
    fn group(kind: &str, children: Vec<String>) -> String {
        json!({"kind":kind,"model":"","field":"","value":"","children":children}).to_string()
    }
    fn plan(predicate: &str, orders: &[(&str, bool)], after: &str, limit: i64) -> String {
        json!({"predicate":predicate,"orders":orders.iter().map(|(field,descending)|
            json!({"model":"links","field":field,"descending":descending})).collect::<Vec<_>>(),
            "after":after,"limit":limit})
        .to_string()
    }
    fn select(
        connection: &Connection,
        schema: &Schema,
        data: &str,
        find: bool,
        owner: bool,
    ) -> Result<Value> {
        Ok(serde_json::from_str(&select_rows(
            connection,
            schema,
            "links",
            data,
            find,
            if owner {
                RowFilter::Owner {
                    field: "owner".into(),
                    actor: "alice".into(),
                }
            } else {
                RowFilter::All
            },
            SelectionContext {
                entropy: &crate::host_inputs::SecureEntropy,
                invocation: "",
                actor: "alice",
                operation: "lookup",
                now: 100,
            },
        )?)?)
    }

    #[test]
    fn bounded_snapshot_capture_accepts_exact_row_and_fact_limits() -> Result<()> {
        let (connection, schema) = fixture()?;
        assert!(
            read_model_snapshot_bounded(
                &connection,
                &schema,
                SnapshotScope::Retained,
                250,
                250,
                usize::MAX
            )
            .is_ok()
        );
        assert!(
            read_model_snapshot_bounded(
                &connection,
                &schema,
                SnapshotScope::Retained,
                249,
                250,
                usize::MAX
            )
            .is_err()
        );
        assert!(
            read_model_snapshot_bounded(
                &connection,
                &schema,
                SnapshotScope::Retained,
                250,
                249,
                usize::MAX
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn qualified_snapshot_capture_retains_ten_thousand_rows_and_refuses_overflow() -> Result<()> {
        let (mut connection, schema) = fixture()?;
        let limits = crate::artifact::VerificationLimits::QUALIFIED;
        let transaction = connection.transaction()?;
        {
            let mut insert = transaction.prepare(
                "INSERT INTO links(id,version,created_at,name,owner,active,visits,description,unindexed) \
                 SELECT ?1,version,created_at,name,owner,active,visits,description,unindexed FROM links WHERE id=1",
            )?;
            for id in 251..=limits.rows_per_model {
                insert.execute([id as i64])?;
            }
        }
        transaction.execute("UPDATE links SET deleted_at=500 WHERE id>9000", [])?;
        transaction.commit()?;

        let snapshot = connection.transaction()?;
        let capture = |scope| {
            read_model_snapshot_bounded(
                &snapshot,
                &schema,
                scope,
                limits.rows_per_model,
                limits.total_facts,
                limits.snapshot_bytes,
            )
        };
        let retained = capture(SnapshotScope::Retained)?;
        assert_eq!(
            retained["links"].as_array().context("retained rows")?.len(),
            10_000
        );
        assert_eq!(
            capture(SnapshotScope::Live)?["links"]
                .as_array()
                .context("live rows")?
                .len(),
            9_000
        );
        assert_eq!(
            capture(SnapshotScope::Deleted)?["links"]
                .as_array()
                .context("deleted rows")?
                .len(),
            1_000
        );
        snapshot.commit()?;

        connection.execute(
            "INSERT INTO links(id,version,created_at,name,owner,active,visits,description,unindexed) \
             SELECT 10001,version,created_at,name,owner,active,visits,description,unindexed FROM links WHERE id=1",
            [],
        )?;
        assert_eq!(
            read_model_snapshot_bounded(
                &connection,
                &schema,
                SnapshotScope::Retained,
                limits.rows_per_model,
                limits.total_facts,
                limits.snapshot_bytes,
            )
            .unwrap_err()
            .to_string(),
            "verification_rows_per_model_budget",
        );
        Ok(())
    }

    #[test]
    fn application_snapshots_hide_tombstones_without_losing_retained_state() -> Result<()> {
        let (connection, schema) = fixture()?;
        let retained = read_model_snapshot(&connection, &schema, SnapshotScope::Retained)?;
        assert_eq!(
            retained,
            read_model_snapshot(&connection, &schema, SnapshotScope::Live)?
        );
        connection.execute(
            "UPDATE links SET deleted_at=500,version=version+1 WHERE id=2",
            [],
        )?;
        let deleted = read_model_snapshot(&connection, &schema, SnapshotScope::Retained)?;
        let live = read_model_snapshot(&connection, &schema, SnapshotScope::Live)?;
        assert_eq!(
            deleted["links"].as_array().context("retained rows")?.len(),
            250
        );
        assert_eq!(live["links"].as_array().context("live rows")?.len(), 249);
        assert!(
            deleted["links"]
                .as_array()
                .context("retained rows")?
                .iter()
                .any(|row| row["id"] == 2)
        );
        assert!(
            live["links"]
                .as_array()
                .context("live rows")?
                .iter()
                .all(|row| row["id"] != 2)
        );
        assert_ne!(
            retained, deleted,
            "retained comparisons still detect lifecycle changes"
        );
        connection.execute(
            "UPDATE links SET deleted_at=0,version=version+1 WHERE id=2",
            [],
        )?;
        assert_eq!(
            read_model_snapshot(&connection, &schema, SnapshotScope::Retained)?,
            read_model_snapshot(&connection, &schema, SnapshotScope::Live)?,
            "restored records return to application state",
        );
        Ok(())
    }

    #[test]
    fn snapshot_scopes_fail_closed_without_silent_truncation() -> Result<()> {
        let (connection, schema) = fixture()?;
        connection.execute(
            "INSERT INTO links(id,version,created_at,name,owner,active,visits,unindexed) \
             SELECT id+250,version,created_at,name,owner,active,visits,unindexed FROM links WHERE id<=7",
            [],
        )?;
        for scope in [SnapshotScope::Retained, SnapshotScope::Live] {
            assert_eq!(
                read_model_snapshot(&connection, &schema, scope)
                    .unwrap_err()
                    .to_string(),
                "verification_rows_per_model_budget"
            );
        }
        connection.execute("UPDATE links SET deleted_at=500 WHERE id>250", [])?;
        assert_eq!(
            read_model_snapshot(&connection, &schema, SnapshotScope::Retained)
                .unwrap_err()
                .to_string(),
            "verification_rows_per_model_budget"
        );
        assert_eq!(
            read_model_snapshot(&connection, &schema, SnapshotScope::Live)?["links"]
                .as_array()
                .context("live rows")?
                .len(),
            250
        );
        connection.execute("UPDATE links SET deleted_at=500", [])?;
        assert_eq!(
            read_model_snapshot(&connection, &schema, SnapshotScope::Deleted)
                .unwrap_err()
                .to_string(),
            "verification_rows_per_model_budget"
        );
        assert!(
            read_model_snapshot(&connection, &schema, SnapshotScope::Live)?["links"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        Ok(())
    }

    /// A soft-deleted row leaves every ordinary read, and only an explicit ask
    /// brings it back into view.
    ///
    /// The default is the whole point. An application cannot forget to exclude
    /// deleted rows, because excluding them is not something it does — the
    /// worst mistake available is a trash screen that shows nothing, which is
    /// visible and harmless. The reverse default would put deleted work back in
    /// front of people silently.
    #[test]
    fn a_deleted_row_leaves_default_reads_and_returns_only_when_asked() -> Result<()> {
        let (connection, schema) = fixture()?;
        let live = |data: &str| -> Result<usize> {
            Ok(select(&connection, &schema, data, false, false)?["items"]
                .as_array()
                .context("items")?
                .len())
        };
        // One row, so the assertion is about that row's visibility rather than
        // about a page that happens to stay full.
        let one = plan(&leaf("name", "equal", json!("item002")), &[], "", 100);
        assert_eq!(live(&one)?, 1, "the fixture holds the row under test");

        connection.execute("UPDATE links SET deleted_at=500 WHERE id=2", [])?;
        assert_eq!(
            live(&one)?,
            0,
            "a soft-deleted row is still visible to an ordinary read"
        );

        // Asking for them brings it back. `only` is what a trash view asks for,
        // and it answers the question the row itself no longer carries: every
        // row it returns is deleted, so nothing has to read a flag per row.
        let scoped = |scope: &str| -> Result<usize> {
            let mut plan: Value = serde_json::from_str(&one)?;
            plan["deleted"] = json!(scope);
            Ok(
                select(&connection, &schema, &plan.to_string(), false, false)?["items"]
                    .as_array()
                    .context("items")?
                    .len(),
            )
        };
        assert_eq!(scoped("include")?, 1, "`include` did not bring it back");
        assert_eq!(scoped("only")?, 1, "`only` did not return the deleted row");

        // And `only` excludes the live rows, which is what makes it a trash
        // view rather than a second way of spelling `include`.
        let every = plan(&group("all", vec![]), &[], "", 100);
        let every_live = select(&connection, &schema, &every, false, false)?["items"]
            .as_array()
            .context("items")?
            .len();
        let mut only_every: Value = serde_json::from_str(&every)?;
        only_every["deleted"] = json!("only");
        let only_deleted =
            select(&connection, &schema, &only_every.to_string(), false, false)?["items"]
                .as_array()
                .context("items")?
                .len();
        assert!(
            every_live > 0 && only_deleted == 1,
            "`only` should return the one deleted row, not the {every_live} live ones"
        );

        // A scope nobody recognises is refused rather than quietly read as the
        // default. Falling back to `exclude` is safe for the data but answers a
        // different question than the one asked, so a trash view built on a
        // typo would render empty forever with nothing to point at.
        let mut typo: Value = serde_json::from_str(&one)?;
        typo["deleted"] = json!("only-deleted");
        assert_eq!(
            select(&connection, &schema, &typo.to_string(), false, false)
                .unwrap_err()
                .to_string(),
            "unsupported_selection_scope"
        );
        Ok(())
    }

    /// A deleted row keeps its unique value.
    ///
    /// The behavioural half of the invariant the schema test pins statically.
    /// If deletion released the name, someone else could claim it and the
    /// original could never be restored — deletion would become a way to lose
    /// a record by having a second one take its place.
    #[test]
    fn a_unique_value_is_not_released_by_deleting_the_row_that_holds_it() -> Result<()> {
        let connection = Connection::open_in_memory()?;
        connection.execute_batch(PLATFORM_DDL)?;
        let schema: Schema = serde_json::from_value(json!({
            "models": {"rows": {"roc_type": "Models.Row", "fields": {"name": "text"}}},
            "inputs": {}, "foreign_keys": [],
            "indexes": [{"model":"rows","name":"by_name","fields":["name"],"unique":true}],
        }))?;
        for sql in schema.ddl()? {
            connection.execute_batch(&sql)?;
        }
        connection.execute(
            "INSERT INTO rows(id,version,created_at,name) VALUES(1,1,0,'taken')",
            [],
        )?;
        connection.execute("UPDATE rows SET deleted_at=500 WHERE id=1", [])?;
        let second = connection.execute(
            "INSERT INTO rows(id,version,created_at,name) VALUES(2,1,0,'taken')",
            [],
        );
        assert!(
            second.is_err(),
            "deleting a row released its unique name, so it can be taken and never restored"
        );
        Ok(())
    }

    #[test]
    fn find_checks_all_visible_matches_and_keeps_absence_optional() -> Result<()> {
        let (connection, schema) = fixture()?;
        for (name, count) in [("absent", 0), ("item250", 1)] {
            let rows = select(
                &connection,
                &schema,
                &plan(&leaf("name", "equal", json!(name)), &[], "", 1),
                true,
                false,
            )?;
            assert_eq!(rows.as_array().unwrap().len(), count);
        }
        let data = plan(&leaf("owner", "equal", json!("bob")), &[], "", 1);
        let error = select(&connection, &schema, &data, true, false).unwrap_err();
        assert_eq!(
            crate::error::classify(&error),
            crate::error::Failure::AmbiguousSelection
        );
        assert_eq!(select(&connection, &schema, &data, true, true)?, json!([]));
        let data = plan(&leaf("name", "equal", json!("item249")), &[], "", 1);
        assert_eq!(select(&connection, &schema, &data, true, true)?, json!([]));
        Ok(())
    }

    struct CursorEntropy {
        seed: u8,
        draws: AtomicUsize,
        fail: bool,
    }

    impl crate::host_inputs::Entropy for CursorEntropy {
        fn fill(&self, bytes: &mut [u8]) -> Result<()> {
            ensure!(!self.fail, "injected_entropy_failure");
            let draw = self.draws.fetch_add(1, Ordering::Relaxed);
            bytes.fill(self.seed.wrapping_add(draw as u8));
            Ok(())
        }
    }

    #[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    pub(super) struct CursorInputs {
        seed: u8,
        now: i64,
        pages: usize,
        page_size: i64,
        actor: String,
        operation: String,
    }

    #[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
    pub(super) enum CursorAction {
        Page,
    }

    #[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    struct CursorItem {
        id: i64,
        version: i64,
        created_at: i64,
        data: String,
    }

    #[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    struct CursorPage {
        items: Vec<CursorItem>,
        has_more: bool,
        next_after: String,
    }

    #[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    struct CursorRow {
        token: String,
        boundary_key: String,
        boundary: String,
        expires_at: i64,
    }

    #[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    pub(super) struct CursorObservation {
        page: CursorPage,
        cursors: Vec<CursorRow>,
        entropy_draws: usize,
    }

    pub(super) type CursorHistory =
        input_replay_tests::History<CursorInputs, CursorAction, CursorObservation>;

    pub(super) fn cursor_history(seed: u8) -> CursorHistory {
        CursorHistory::new(
            CursorInputs {
                seed,
                now: 100,
                pages: 3,
                page_size: 3,
                actor: "alice".into(),
                operation: "lookup".into(),
            },
            vec![CursorAction::Page; 3],
        )
    }

    pub(super) fn validate_cursor_history(history: &CursorHistory) -> Result<()> {
        history.validate()?;
        ensure!(
            history.inputs.seed < 8
                && history.inputs == cursor_history(history.inputs.seed).inputs
                && history.actions == vec![CursorAction::Page; 3],
            "unsupported cursor input history fixture"
        );
        for observed in &history.observations {
            if let input_replay_tests::Recorded::Ok(observed) = observed {
                ensure!(
                    observed.page.items.len() <= 100 && observed.cursors.len() <= 16,
                    "cursor history observation budget"
                );
            }
        }
        Ok(())
    }

    fn expected_cursor_observation(inputs: &CursorInputs, pages: usize) -> CursorObservation {
        // Domain fixtures and literal binding hashes, not the SQL selection or
        // cursor codec, determine the expected rows and complete cursor state.
        let boundary_keys = [
            "c9fc221dad193757618d2f6448f304744f33dbfffe4aabd31c2872f7f88dc89b",
            "370829b3508826056a6ed02f9786fb3e8781f5a20396eb16dd95876e58a08dce",
            "478f9242e8accc18f4bf529cc7ac3434c2755aaeaee447052c146f0e358e8f21",
        ];
        let token = |page: usize| {
            format!(
                "sel1_{}",
                format!("{:02x}", inputs.seed + page as u8).repeat(32)
            )
        };
        let items = ((pages - 1) * 3 + 1..=pages * 3).map(|number| {
            let number = number as i64;
            CursorItem {
                id: number,
                version: number % 7 + 1,
                created_at: 0,
                data: json!({
                    "active":number % 3 != 0,
                    "cleared_count":"None",
                    "description":if number % 2 == 0 { json!({"Some":"even"}) } else { json!("None") },
                    "from_timestamp":"None",
                    "name":format!("item{number:03}"),
                    "owner":if number % 2 == 0 { "alice" } else { "bob" },
                    "unindexed":"hidden",
                    "visits":u64::MAX - number as u64 % 13
                }).to_string(),
            }
        }).collect();
        let cursors = (0..pages).map(|page| CursorRow {
            token: token(page),
            boundary_key: boundary_keys[page].into(),
            boundary: format!("{{\"binding\":\"0dade3d99475737bf91344de8a924552f95cf35ee8c85e72a10049f06228cac8\",\"values\":[{}]}}", (page + 1) * 3),
            expires_at: 86_500,
        }).collect();
        CursorObservation {
            page: CursorPage {
                items,
                has_more: true,
                next_after: token(pages - 1),
            },
            cursors,
            entropy_draws: pages,
        }
    }

    struct CursorWorld {
        connection: Connection,
        schema: Schema,
        entropy: CursorEntropy,
        after: String,
    }

    fn cursor_observation(
        world: &mut CursorWorld,
        inputs: &CursorInputs,
        _action: &CursorAction,
    ) -> Result<CursorObservation> {
        let data = plan(
            &group("all", vec![]),
            &[("id", false)],
            &world.after,
            inputs.page_size,
        );
        let page: CursorPage = serde_json::from_str(&select_rows(
            &world.connection,
            &world.schema,
            "links",
            &data,
            false,
            RowFilter::All,
            SelectionContext {
                entropy: &world.entropy,
                invocation: "",
                actor: &inputs.actor,
                operation: &inputs.operation,
                now: inputs.now,
            },
        )?)?;
        world.after = page.next_after.clone();
        let cursors = world.connection.prepare("SELECT token,boundary_key,boundary,expires_at FROM day2_selection_cursors ORDER BY token")?
            .query_map([], |row| Ok(CursorRow { token: row.get(0)?, boundary_key: row.get(1)?, boundary: row.get(2)?, expires_at: row.get(3)? }))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(CursorObservation {
            page,
            cursors,
            entropy_draws: world.entropy.draws.load(Ordering::Relaxed),
        })
    }

    pub(super) fn check_cursor_history(
        saved: &CursorHistory,
        path: Option<&Path>,
    ) -> Result<CursorHistory> {
        use input_replay_tests::{Case, checkpoint};
        validate_cursor_history(saved)?;
        let mut observed = CursorHistory::new(saved.inputs.clone(), saved.actions.clone());
        if let Some(path) = path {
            checkpoint(path, Case::Cursors(observed.clone()))?;
        }
        let (connection, schema) = match input_replay_tests::capture(fixture) {
            Ok(world) => world,
            Err(error) => {
                observed.fixture_failed(&error);
                if let Some(path) = path {
                    checkpoint(path, Case::Cursors(observed.clone()))?;
                }
                return Err(error);
            }
        };
        ensure!(
            saved.fixture_error.is_none(),
            "saved cursor fixture failure did not recur"
        );
        let mut world = CursorWorld {
            connection,
            schema,
            entropy: CursorEntropy {
                seed: saved.inputs.seed,
                draws: AtomicUsize::new(0),
                fail: false,
            },
            after: String::new(),
        };
        for (step, action) in saved.actions.iter().enumerate() {
            let check = observed.observe(
                input_replay_tests::capture(|| {
                    cursor_observation(&mut world, &saved.inputs, action)
                }),
                &expected_cursor_observation(&saved.inputs, step + 1),
            );
            if let Some(path) = path {
                checkpoint(path, Case::Cursors(observed.clone()))?;
            }
            observed.compare_saved(saved, step)?;
            check?;
        }
        ensure!(
            saved.failure.is_none(),
            "saved cursor failure did not recur"
        );
        Ok(observed)
    }

    #[test]
    fn fresh_cursor_traces_replay_bounded_seeded_inputs_against_literal_rows() -> Result<()> {
        let root = Path::new("/tmp/dst-platform-input-composition");
        fs::create_dir_all(root)?;
        let evidence = tempfile::Builder::new()
            .prefix("cursor-traces-")
            .tempdir_in(root)?
            .keep();
        for seed in 0..8_u8 {
            let mut traces = Vec::new();
            for run in 0..2 {
                let path = evidence.join(format!("seed-{seed}-replay-{run}.json"));
                eprintln!(
                    "Runtime input replay: {}",
                    input_replay_tests::command(&path)
                );
                let observed = check_cursor_history(&cursor_history(seed), Some(&path))
                    .with_context(|| input_replay_tests::command(&path))?;
                input_replay_tests::replay(&path)?;
                traces.push(observed.observations);
            }
            assert_eq!(traces[0], traces[1]);
        }
        Ok(())
    }

    #[test]
    fn cursor_entropy_failure_preserves_maintenance_and_valid_reuse_never_draws() -> Result<()> {
        let (connection, _) = fixture()?;
        let entropy = CursorEntropy {
            seed: 42,
            draws: AtomicUsize::new(0),
            fail: false,
        };
        let failed = CursorEntropy {
            seed: 0,
            draws: AtomicUsize::new(0),
            fail: true,
        };
        let cursor = SelectionCursor {
            binding: "first".into(),
            values: vec![json!(1)],
        };
        let token = encode_selection_cursor(&connection, &cursor, 100, &entropy)?;
        assert_eq!(
            encode_selection_cursor(&connection, &cursor, 101, &failed)?,
            token
        );
        assert_eq!(entropy.draws.load(Ordering::Relaxed), 1);
        assert_eq!(failed.draws.load(Ordering::Relaxed), 0);
        connection.execute("INSERT INTO day2_invocations(id,operation,actor,input,artifact,now,status) VALUES('completed','lookup','alice','{}','fixture',100,'success')", [])?;
        connection.execute(
            "INSERT INTO day2_selection_cursor_pins(token,invocation) VALUES(?1,'completed')",
            [&token],
        )?;
        let snapshot = || -> Result<Value> {
            let cursors = connection.prepare("SELECT token,boundary_key,boundary,expires_at FROM day2_selection_cursors ORDER BY token")?
                .query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?, row.get::<_, i64>(3)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let pins = connection.prepare("SELECT token,invocation FROM day2_selection_cursor_pins ORDER BY token,invocation")?
                .query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(json!({"cursors":cursors,"pins":pins}))
        };
        let before = snapshot()?;
        let error =
            encode_selection_cursor(&connection, &cursor, 101 + SELECTION_CURSOR_TTL, &failed)
                .unwrap_err();
        assert_eq!(error.to_string(), "selection_cursor_entropy");
        assert_eq!(snapshot()?, before);
        assert!(decode_selection_cursor(&connection, &token, 101 + SELECTION_CURSOR_TTL).is_err());
        Ok(())
    }

    #[test]
    fn cursor_handles_hide_boundaries_reuse_evidence_and_expire() -> Result<()> {
        let (connection, schema) = fixture()?;
        let data = plan(&group("all", vec![]), &[("name", false)], "", 3);
        let first = select(&connection, &schema, &data, false, false)?;
        let repeated = select(&connection, &schema, &data, false, false)?;
        assert_eq!(
            first, repeated,
            "unchanged preparation facts must retain the same cursor"
        );
        let token = first["next_after"].as_str().unwrap();
        assert!(valid_selection_cursor(token));
        assert_eq!(token.len(), 69);
        let random = token.as_bytes()[5..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair)?, 16).map_err(Into::into))
            .collect::<Result<Vec<_>>>()?;
        assert_eq!(random.len(), 32);
        assert!(
            serde_json::from_slice::<SelectionCursor>(&random).is_err(),
            "public token must not encode field values"
        );
        let boundary = decode_selection_cursor(&connection, token, 100)?;
        assert_eq!(boundary.values[0], "item003");
        let count: i64 =
            connection.query_row("SELECT COUNT(*) FROM day2_selection_cursors", [], |row| {
                row.get(0)
            })?;
        assert_eq!(count, 1);
        let expired = decode_selection_cursor(&connection, token, 100 + SELECTION_CURSOR_TTL)
            .err()
            .unwrap();
        assert_eq!(
            crate::error::classify(&expired),
            crate::error::Failure::InvalidCursor
        );
        let replacement = encode_selection_cursor(
            &connection,
            &boundary,
            100 + SELECTION_CURSOR_TTL,
            &crate::host_inputs::SecureEntropy,
        )?;
        assert_ne!(token, replacement);
        assert!(
            decode_selection_cursor(&connection, token, 100).is_err(),
            "expired entries are removed, not resurrected by an old clock"
        );
        assert_eq!(
            connection.query_row("SELECT COUNT(*) FROM day2_selection_cursors", [], |row| row
                .get::<_, i64>(0))?,
            1
        );
        Ok(())
    }

    #[test]
    fn cursor_storage_capacity_fails_without_evicting_active_evidence() -> Result<()> {
        let connection = Connection::open_in_memory()?;
        connection.execute_batch(PLATFORM_DDL)?;
        upgrade_selection_cursors(&connection)?;
        let cursor = SelectionCursor {
            binding: "private-plan".into(),
            values: vec![json!("private-field")],
        };
        let existing = encode_selection_cursor(
            &connection,
            &cursor,
            100,
            &crate::host_inputs::SecureEntropy,
        )?;
        connection.execute(
            "WITH RECURSIVE ids(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM ids WHERE n<?1)
             INSERT INTO day2_selection_cursors SELECT 'sel1_' || printf('%064x',n), 'filler_' || n, '{}', 100000 FROM ids",
            [SELECTION_CURSOR_CAPACITY - 1],
        )?;
        assert_eq!(
            encode_selection_cursor(
                &connection,
                &cursor,
                101,
                &crate::host_inputs::SecureEntropy,
            )?,
            existing
        );
        let other = SelectionCursor {
            binding: "another-plan".into(),
            values: vec![json!("private-field")],
        };
        let error =
            encode_selection_cursor(&connection, &other, 101, &crate::host_inputs::SecureEntropy)
                .unwrap_err();
        assert_eq!(error.to_string(), "selection_cursor_capacity");
        assert_eq!(
            decode_selection_cursor(&connection, &existing, 101)?.binding,
            cursor.binding
        );
        assert!(
            encode_selection_cursor(
                &connection,
                &other,
                100000,
                &crate::host_inputs::SecureEntropy,
            )
            .is_ok(),
            "expired handles release capacity"
        );
        assert!(
            encode_selection_cursor(
                &connection,
                &SelectionCursor {
                    binding: "too-large".into(),
                    values: vec![json!("x".repeat(8192))]
                },
                100000,
                &crate::host_inputs::SecureEntropy,
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn pending_invocation_pins_survive_gc_and_preserve_preparation_results() -> Result<()> {
        let (connection, schema) = fixture()?;
        for invocation in ["prepared", "continuation"] {
            connection.execute(
                "INSERT INTO day2_invocations(id,operation,actor,input,artifact,now,status)
                VALUES(?1,'lookup','alice','{}','artifact',100,'pending')",
                [invocation],
            )?;
        }
        let data = plan(&group("all", vec![]), &[("name", false)], "", 3);
        let read = |data: &str, invocation: &str, now| {
            select_rows(
                &connection,
                &schema,
                "links",
                data,
                false,
                RowFilter::All,
                SelectionContext {
                    entropy: &crate::host_inputs::SecureEntropy,
                    invocation,
                    actor: "alice",
                    operation: "lookup",
                    now,
                },
            )
        };
        let prepared = read(&data, "prepared", 100)?;
        let output: Value = serde_json::from_str(&prepared)?;
        let token = output["next_after"].as_str().unwrap();
        // The accept path pins typed input cursors before any external preparation.
        decode_selection_cursor(&connection, token, 101)?;
        pin_selection_cursor(&connection, token, "continuation")?;
        let continuation = plan(&group("all", vec![]), &[("name", false)], token, 3);
        let later = plan(&group("all", vec![]), &[("name", false)], "", 4);
        read(&later, "", 100 + SELECTION_CURSOR_TTL + 1)?;
        assert_eq!(
            read(&data, "prepared", 100)?,
            prepared,
            "unrelated GC must not change an unchanged prepared observation"
        );
        let resumed: Value = serde_json::from_str(&read(&continuation, "continuation", 101)?)?;
        assert_eq!(resumed["items"][0]["id"], 4);
        assert!(
            decode_selection_cursor(&connection, token, 100 + SELECTION_CURSOR_TTL + 1).is_err(),
            "retention does not admit an expired token to a fresh invocation"
        );
        connection.execute("UPDATE day2_invocations SET status='success'", [])?;
        collect_selection_cursors(&connection, 200000)?;
        assert!(decode_selection_cursor(&connection, token, 100).is_err());
        assert_eq!(
            connection.query_row(
                "SELECT COUNT(*) FROM day2_selection_cursor_pins",
                [],
                |row| row.get::<_, i64>(0)
            )?,
            0
        );
        Ok(())
    }

    #[test]
    fn immediate_page_transactions_prevent_wal_snapshot_upgrade_races() -> Result<()> {
        let (_fixture, schema) = fixture()?;
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("cursor-concurrency.sqlite");
        let mut first = open(&path)?;
        first.pragma_update(None, "journal_mode", "WAL")?;
        first.execute_batch(PLATFORM_DDL)?;
        upgrade_selection_cursors(&first)?;
        for statement in schema.ddl()? {
            first.execute_batch(&statement)?;
        }
        first.execute("INSERT INTO links(id,version,created_at,name,owner,active,visits,description,unindexed)
            VALUES(1,1,0,'one','alice',1,?1,NULL,'hidden')", [0_u64.to_be_bytes().to_vec()])?;
        let mut second = open(&path)?;
        second.busy_timeout(Duration::ZERO)?;
        let data = plan(&group("all", vec![]), &[("name", false)], "", 1);
        let read = |connection: &Connection| {
            select_rows(
                connection,
                &schema,
                "links",
                &data,
                false,
                RowFilter::All,
                SelectionContext {
                    entropy: &crate::host_inputs::SecureEntropy,
                    invocation: "",
                    actor: "alice",
                    operation: "lookup",
                    now: 100,
                },
            )
        };

        // Positive control for the failure mode: a deferred reader's snapshot
        // cannot be upgraded after another connection commits cursor metadata.
        let stale = first.transaction_with_behavior(TransactionBehavior::Deferred)?;
        stale.query_row("SELECT COUNT(*) FROM links", [], |row| row.get::<_, i64>(0))?;
        let writer = second.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let expected = read(&writer)?;
        writer.commit()?;
        let error = read(&stale).unwrap_err();
        assert!(
            matches!(error.downcast_ref::<rusqlite::Error>(), Some(rusqlite::Error::SqliteFailure(code,_))
            if code.extended_code == rusqlite::ffi::SQLITE_BUSY_SNAPSHOT)
        );
        stale.rollback()?;

        // The prepare path now reserves the writer slot before reading rows.
        let protected = first.transaction_with_behavior(TransactionBehavior::Immediate)?;
        assert!(
            second
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .is_err()
        );
        assert_eq!(read(&protected)?, expected);
        protected.commit()?;
        let next = second.transaction_with_behavior(TransactionBehavior::Immediate)?;
        assert_eq!(read(&next)?, expected);
        next.commit()?;
        Ok(())
    }

    #[test]
    fn empty_continuations_release_completed_pins_before_enforcing_capacity() -> Result<()> {
        let (connection, schema) = fixture()?;
        let predicate = leaf("name", "equal", json!("item250"));
        let output = select(
            &connection,
            &schema,
            &plan(&predicate, &[], "", 1),
            false,
            false,
        )?;
        let token = output["next_after"].as_str().unwrap();
        connection.execute(
            "WITH RECURSIVE ids(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM ids WHERE n<?1)
             INSERT INTO day2_invocations(id,operation,actor,input,artifact,now,status)
             SELECT 'completed_' || n,'lookup','alice','{}','artifact',100,'success' FROM ids",
            [SELECTION_CURSOR_PIN_CAPACITY],
        )?;
        connection.execute(
            "INSERT INTO day2_selection_cursor_pins SELECT ?1,id FROM day2_invocations",
            [token],
        )?;
        connection.execute(
            "INSERT INTO day2_invocations(id,operation,actor,input,artifact,now,status)
             VALUES('fresh','lookup','alice','{}','artifact',101,'pending')",
            [],
        )?;
        let result = select_rows(
            &connection,
            &schema,
            "links",
            &plan(&predicate, &[], token, 1),
            false,
            RowFilter::All,
            SelectionContext {
                entropy: &crate::host_inputs::SecureEntropy,
                invocation: "fresh",
                actor: "alice",
                operation: "lookup",
                now: 101,
            },
        )?;
        let result: Value = serde_json::from_str(&result)?;
        assert_eq!(result["items"], json!([]));
        assert_eq!(
            connection.query_row(
                "SELECT COUNT(*) FROM day2_selection_cursor_pins",
                [],
                |row| row.get::<_, i64>(0)
            )?,
            1
        );
        Ok(())
    }

    #[test]
    fn compound_search_and_owner_filter_precede_page_bounds() -> Result<()> {
        let (connection, schema) = fixture()?;
        let predicate = group(
            "all",
            vec![
                leaf("active", "equal", json!(true)),
                group(
                    "any",
                    vec![
                        leaf("name", "like", json!("item2%")),
                        leaf("description", "like", json!("never%")),
                    ],
                ),
            ],
        );
        let result = select(
            &connection,
            &schema,
            &plan(&predicate, &[], "", 3),
            false,
            true,
        )?;
        let ids = result["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["id"].as_i64().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(ids, vec![200, 202, 206]);
        assert_eq!(result["has_more"], true);
        // OptionalText LIKE uses SQL null semantics, and '_' remains a wildcard.
        let predicate = leaf("description", "like", json!("e_en"));
        let result = select(
            &connection,
            &schema,
            &plan(&predicate, &[], "", 100),
            false,
            false,
        )?;
        assert_eq!(result["items"].as_array().unwrap().len(), 100);
        assert_eq!(result["has_more"], true);
        Ok(())
    }

    #[test]
    fn ordered_keysets_visit_more_than_100_rows_and_survive_deleted_boundary() -> Result<()> {
        let (connection, schema) = fixture()?;
        let predicate = group("all", vec![]);
        let orders = [("visits", true), ("version", true), ("id", false)];
        let expected = connection
            .prepare("SELECT id FROM links ORDER BY visits DESC,version DESC,id ASC")?
            .query_map([], |row| row.get::<_, i64>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut after = String::new();
        let mut actual = Vec::new();
        loop {
            let page = select(
                &connection,
                &schema,
                &plan(&predicate, &orders, &after, 17),
                false,
                false,
            )?;
            actual.extend(
                page["items"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|row| row["id"].as_i64().unwrap()),
            );
            after = page["next_after"].as_str().unwrap().into();
            if actual.len() == 17 {
                connection.execute("DELETE FROM links WHERE id=?1", [actual[16]])?;
            }
            if !page["has_more"].as_bool().unwrap() {
                break;
            }
        }
        assert_eq!(actual, expected);
        assert_eq!(actual.len(), 250);
        let forged = plan(&leaf("active", "equal", json!(true)), &orders, &after, 17);
        assert!(select(&connection, &schema, &forged, false, false).is_err());
        Ok(())
    }

    #[test]
    fn nullable_ordering_and_explicit_id_descending_are_complete() -> Result<()> {
        let (connection, schema) = fixture()?;
        for descending in [false, true] {
            let orders = [("description", descending), ("id", true)];
            let sql = format!(
                "SELECT id FROM links ORDER BY description {},id DESC",
                if descending { "DESC" } else { "ASC" }
            );
            let expected = connection
                .prepare(&sql)?
                .query_map([], |row| row.get::<_, i64>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let mut after = String::new();
            let mut actual = Vec::new();
            loop {
                let page = select(
                    &connection,
                    &schema,
                    &plan(&group("all", vec![]), &orders, &after, 31),
                    false,
                    false,
                )?;
                actual.extend(
                    page["items"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|row| row["id"].as_i64().unwrap()),
                );
                after = page["next_after"].as_str().unwrap().into();
                if !page["has_more"].as_bool().unwrap() {
                    break;
                }
            }
            assert_eq!(actual, expected);
        }
        Ok(())
    }

    #[test]
    fn malformed_fields_types_and_undeclared_indexes_fail_closed() -> Result<()> {
        let (connection, schema) = fixture()?;
        for predicate in [
            leaf("unindexed", "equal", json!("hidden")),
            leaf("active", "equal", json!("true")),
            leaf("visits", "like", json!("%")),
            leaf("visits", "equal", json!(-1)),
            leaf("id\" OR 1=1 --", "equal", json!(1)),
            leaf("missing", "equal", json!(1)),
            leaf("created_at", "equal", json!(-1)),
        ] {
            assert!(
                select(
                    &connection,
                    &schema,
                    &plan(&predicate, &[], "", 20),
                    false,
                    false
                )
                .is_err()
            );
        }
        for orders in [
            vec![("unindexed", false)],
            vec![("id", false), ("id", true)],
        ] {
            assert!(
                select(
                    &connection,
                    &schema,
                    &plan(&group("all", vec![]), &orders, "", 20),
                    false,
                    false
                )
                .is_err()
            );
        }
        assert!(
            select(
                &connection,
                &schema,
                &plan(&group("all", vec![]), &[], "sel1_00", 20),
                false,
                false
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn unique_conflict_classification_preserves_other_constraint_failures() -> Result<()> {
        let connection = Connection::open_in_memory()?;
        connection.execute_batch("CREATE TABLE checks (name TEXT NOT NULL UNIQUE CHECK(length(name)>0)); INSERT INTO checks VALUES('a');")?;
        let unique = mutation_error(
            connection
                .execute("INSERT INTO checks VALUES('a')", [])
                .unwrap_err(),
        );
        assert_eq!(
            crate::error::classify(&unique),
            crate::error::Failure::UniqueConstraintConflict
        );
        for sql in [
            "INSERT INTO checks VALUES(NULL)",
            "INSERT INTO checks VALUES('')",
        ] {
            let error = mutation_error(connection.execute(sql, []).unwrap_err());
            assert_ne!(
                crate::error::classify(&error),
                crate::error::Failure::UniqueConstraintConflict
            );
        }
        Ok(())
    }
}

/// Invocation-owned authority and entropy for a database effect.
pub(crate) struct EffectContext<'a> {
    pub(crate) scope: &'a str,
    pub(crate) policy: &'a Policy,
    pub(crate) operation: &'a str,
    pub(crate) entropy: &'a dyn crate::host_inputs::Entropy,
}

#[derive(Clone, Copy)]
pub(crate) struct StorageContract<'a> {
    pub schema: &'a Schema,
    pub domains: &'a crate::domain::Catalog,
}

pub(crate) fn effect(
    connection: &Connection,
    contract: StorageContract<'_>,
    scope: &str,
    request: &Request,
    instruction: &Instruction,
    context: EffectContext<'_>,
) -> Result<String> {
    effect_at(
        connection,
        contract,
        scope,
        request,
        instruction,
        context,
        (request.observations.len(), 0),
    )
}

fn effect_at(
    connection: &Connection,
    StorageContract { schema, domains }: StorageContract<'_>,
    scope: &str,
    request: &Request,
    instruction: &Instruction,
    context: EffectContext<'_>,
    location: (usize, usize),
) -> Result<String> {
    let (sequence, row_index) = location;
    let EffectContext {
        scope: context_scope,
        policy,
        operation,
        entropy,
    } = context;
    ensure!(context_scope == scope, "effect_scope_mismatch");
    let Step::Database(instruction) = instruction.decode()? else {
        bail!("unsupported_database_effect");
    };
    let model = instruction.model();
    let record = schema.readable(model).context("unregistered_model")?;
    let record = record.as_ref();
    let source = schema
        .rollup(model)
        .map_or(model, |rollup| rollup.model.as_str());
    let row_filter = policy.read_scope(operation, source, &request.context.actor)?;
    if let Some(rollup) = schema.rollup(model) {
        ensure!(
            matches!(
                instruction,
                Database::Get { .. }
                    | Database::Select { .. }
                    | Database::Page { .. }
                    | Database::Count { .. }
            ),
            "rollup_is_read_only"
        );
        if let RowFilter::Owner { field, .. } = &row_filter {
            ensure!(
                rollup
                    .group
                    .iter()
                    .any(|group| group.field == *field && group.bucket.is_none()),
                "rollup_requires_owner_group"
            );
        }
    }
    match instruction {
        Database::Get { id, .. } => {
            let row = get(connection, model, record, id)?;
            policy.check_read(
                operation,
                source,
                &request.context.actor,
                &serde_json::from_str(&row.data)?,
            )?;
            Ok(serde_json::to_string(&row)?)
        }
        Database::Count { data, .. } => count_rows(connection, schema, model, data, row_filter),
        Database::IndexPage { data, .. } => index_page::read(
            connection,
            schema,
            model,
            index_page::PageRequest::parse(data)?,
            row_filter,
            scope,
            SelectionContext {
                entropy,
                invocation: &request.context.invocation_id,
                actor: &request.context.actor,
                operation,
                now: request.context.now,
            },
        ),
        Database::Select { data, find, .. } => select_rows(
            connection,
            schema,
            model,
            data,
            find,
            row_filter,
            SelectionContext {
                entropy,
                invocation: &request.context.invocation_id,
                actor: &request.context.actor,
                operation,
                now: request.context.now,
            },
        ),
        Database::Page {
            filter,
            after,
            limit,
            ..
        } => {
            let mut predicates = vec!["id > ?1".to_string(), "deleted_at=0".to_string()];
            let cursor = if after.empty() {
                if record.identity.is_some() {
                    SqlValue::Blob(vec![0; 16])
                } else {
                    SqlValue::Integer(0)
                }
            } else {
                after.sql(record.identity.as_ref())?
            };
            let mut parameters = vec![cursor];
            if let Some(filter) = filter {
                ensure!(
                    schema
                        .foreign_keys
                        .iter()
                        .any(|fk| fk.model == model && fk.field == filter.field),
                    "unsupported_unindexed_filter"
                );
                let target = schema
                    .foreign_keys
                    .iter()
                    .find(|fk| fk.model == model && fk.field == filter.field)
                    .context("unknown_filter_reference")?;
                parameters.push(
                    filter
                        .value
                        .sql(schema.models[&target.target].identity.as_ref())?,
                );
                predicates.push(format!("\"{}\" = ?{}", filter.field, parameters.len()));
            }
            if let RowFilter::Owner { field, actor } = row_filter {
                parameters.push(SqlValue::Text(actor));
                predicates.push(format!("\"{field}\" = ?{}", parameters.len()));
            }
            parameters.push(SqlValue::Integer(i64::from(limit) + 1));
            let predicate = predicates.join(" AND ");
            let sql = format!(
                "SELECT {} FROM \"{model}\" WHERE {predicate} ORDER BY id LIMIT ?{}",
                projection(record),
                parameters.len()
            );
            let mut statement = connection.prepare(&sql)?;
            let mut rows = statement
                .query_map(params_from_iter(parameters), |row| read_row(row, record))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let has_more = rows.len() > usize::from(limit);
            rows.truncate(usize::from(limit));
            let next_after = rows.last().map_or(*after, |row| row.id);
            Ok(
                json!({ "items": rows, "has_more": has_more, "next_after": next_after })
                    .to_string(),
            )
        }
        Database::Write { data, change, .. } => {
            let before = match change {
                // An update reads the row the way an application does, so a
                // deleted row is simply not there to edit. Restoring it first
                // is the only way back, and that is a decision someone makes
                // rather than a side effect of saving a form.
                Write::Update { id, .. } => Some(get(connection, model, record, id)?),
                Write::SoftDelete { id, .. } | Write::Restore { id, .. } => {
                    Some(get_any(connection, model, record, id)?)
                }
                Write::Create | Write::CreateMany | Write::UpdateMany | Write::SoftDeleteMany => {
                    None
                }
            };
            // A deletion change carries no payload, so the row's current value
            // stands in. That keeps the authority check below meaningful — it
            // sees a real before-and-after — without letting the instruction
            // alter a single field.
            if matches!(
                change,
                Write::CreateMany | Write::UpdateMany | Write::SoftDeleteMany
            ) {
                let rows: Vec<Value> = serde_json::from_str(data)?;
                ensure!(!rows.is_empty() && rows.len() <= 256, "invalid_batch_bound");
                let mut created = Vec::with_capacity(rows.len());
                for (index, row) in rows.into_iter().enumerate() {
                    let (kind, id, version, value) = if change == Write::CreateMany {
                        ("create", crate::identity::Id::default(), 0, row)
                    } else if change == Write::SoftDeleteMany {
                        (
                            "soft_delete",
                            crate::identity::Id::from_text(
                                row["id"].as_str().context("invalid_batch_instruction")?,
                            )?,
                            row["expected_version"]
                                .as_i64()
                                .context("invalid_batch_instruction")?,
                            Value::Null,
                        )
                    } else {
                        (
                            "update",
                            crate::identity::Id::from_text(
                                row["id"].as_str().context("invalid_batch_instruction")?,
                            )?,
                            row["expected_version"]
                                .as_i64()
                                .context("invalid_batch_instruction")?,
                            row["data"].clone(),
                        )
                    };
                    let single = Instruction {
                        kind: kind.into(),
                        model: model.into(),
                        id,
                        expected_version: version,
                        data: if kind == "soft_delete" {
                            String::new()
                        } else {
                            value.to_string()
                        },
                        ..Instruction::default()
                    };
                    let response = effect_at(
                        connection,
                        StorageContract { schema, domains },
                        scope,
                        request,
                        &single,
                        EffectContext {
                            scope,
                            policy,
                            operation,
                            entropy,
                        },
                        (sequence, index),
                    )?;
                    created.push(serde_json::from_str::<Value>(&response)?);
                }
                return Ok(serde_json::to_string(&created)?);
            }
            let value: Value = if data.is_empty() {
                serde_json::from_str(&before.as_ref().context("missing_row_for_deletion")?.data)?
            } else {
                serde_json::from_str(data)?
            };
            record.validate_value(&value)?;
            if let Some(before) = &before {
                policy.check_update(
                    operation,
                    model,
                    &request.context.actor,
                    &serde_json::from_str(&request.input)?,
                    &Change {
                        id: before.id,
                        before: &serde_json::from_str(&before.data)?,
                        after: &value,
                    },
                )?;
            } else {
                policy.check_create(operation, model, &request.context.actor, &value)?;
            }
            // Use the same authoritative before-image and effective value as
            // row policy. Lifecycle writes never parse a payload or bypass domains.
            crate::domain::record(domains, record, &value)?;
            check_live_relationships(connection, schema, model, record, change, &value)?;
            let values: Vec<SqlValue> = record
                .fields
                .iter()
                .map(|(name, kind)| sql_value(kind, &value[name]))
                .collect::<Result<_>>()?;
            let id;
            match change {
                Write::Create => {
                    let generated_sequence = if row_index == 0 {
                        sequence as u64
                    } else {
                        (1_u64 << 63) | ((sequence as u64) << 8) | u64::try_from(row_index)?
                    };
                    id = if let Some(identity) = &record.identity {
                        let seed: Vec<u8> = connection.query_row(
                            "SELECT seed FROM day2_id_seeds WHERE invocation=?1",
                            [&request.context.invocation_id],
                            |row| row.get(0),
                        )?;
                        let seed: [u8; 32] = seed
                            .try_into()
                            .map_err(|_| anyhow::anyhow!("invalid_id_seed"))?;
                        let millis = u64::try_from(request.context.now)?
                            .checked_mul(1000)
                            .context("invalid_uuid_clock")?;
                        Id::from_uuid(
                            &identity.prefix,
                            crate::identity::generate(
                                &seed,
                                millis,
                                &identity.key,
                                generated_sequence,
                            )?,
                        )?
                    } else {
                        let hash = digest(
                            &SHA256,
                            &serde_json::to_vec(&(
                                scope,
                                &request.context.invocation_id,
                                generated_sequence,
                                model,
                            ))?,
                        );
                        Id::Legacy(
                            (i64::from_be_bytes(hash.as_ref()[..8].try_into()?) & i64::MAX).max(1),
                        )
                    };
                    let mut parameters = vec![
                        id.sql(record.identity.as_ref())?,
                        SqlValue::Integer(1),
                        SqlValue::Integer(request.context.now),
                    ];
                    parameters.extend(values);
                    let placeholders = (1..=parameters.len())
                        .map(|n| format!("?{n}"))
                        .collect::<Vec<_>>()
                        .join(",");
                    connection
                        .execute(
                            &format!(
                                "INSERT INTO \"{model}\" ({}) VALUES({placeholders})",
                                projection(record)
                            ),
                            params_from_iter(parameters),
                        )
                        .map_err(mutation_error)?;
                }
                Write::SoftDelete {
                    id: existing_id,
                    version,
                }
                | Write::Restore {
                    id: existing_id,
                    version,
                } => {
                    id = existing_id;
                    let deleting = matches!(change, Write::SoftDelete { .. });
                    // Refuse the no-op rather than silently bumping a version:
                    // deleting an already-deleted row, or restoring a live one,
                    // is a caller working from a stale view of the row.
                    let already: i64 = connection.query_row(
                        &format!("SELECT deleted_at FROM \"{model}\" WHERE id=?1"),
                        params_from_iter([id.sql(record.identity.as_ref())?]),
                        |row| row.get(0),
                    )?;
                    ensure!(
                        (already == 0) == deleting,
                        if deleting {
                            "row_already_deleted"
                        } else {
                            "row_not_deleted"
                        }
                    );
                    let stamp = if deleting { request.context.now } else { 0 };
                    ensure!(!deleting || stamp > 0, crate::error::Failure::InvalidInput);
                    let changed = connection
                        .execute(
                            &format!(
                                "UPDATE \"{model}\" SET deleted_at=?1,version=version+1 \
                                 WHERE id=?2 AND version=?3"
                            ),
                            params_from_iter([
                                SqlValue::Integer(stamp),
                                id.sql(record.identity.as_ref())?,
                                SqlValue::Integer(version),
                            ]),
                        )
                        .map_err(mutation_error)?;
                    ensure!(changed == 1, crate::error::Failure::VersionConflict);
                }
                Write::Update {
                    id: existing_id,
                    version,
                } => {
                    id = existing_id;
                    let assignments = record
                        .fields
                        .keys()
                        .enumerate()
                        .map(|(n, name)| format!("\"{name}\"=?{}", n + 1))
                        .collect::<Vec<_>>()
                        .join(",");
                    let mut parameters = values;
                    parameters.push(id.sql(record.identity.as_ref())?);
                    parameters.push(SqlValue::Integer(version));
                    let sql = format!(
                        "UPDATE \"{model}\" SET {assignments},version=version+1 WHERE id=?{} AND version=?{}",
                        parameters.len() - 1,
                        parameters.len()
                    );
                    ensure!(
                        connection
                            .execute(&sql, params_from_iter(parameters))
                            .map_err(mutation_error)?
                            == 1,
                        crate::error::Failure::Conflict
                    );
                }
                Write::CreateMany | Write::UpdateMany | Write::SoftDeleteMany => {
                    bail!("invalid_batch_instruction")
                }
            }
            let after = get_any(connection, model, record, id)?;
            crate::audit::record_change(connection, request, model, before.as_ref(), &after)?;
            Ok(serde_json::to_string(&after)?)
        }
    }
}

pub fn replay(artifact: &LoadedArtifact, trace: &Trace) -> Result<()> {
    let completion = trace.outcome.decode()?;
    ensure!(
        (1..=2).contains(&trace.format) && trace.artifact == artifact.id(),
        "replay_artifact_mismatch"
    );
    ensure!(
        (trace.format == 2) == trace.guard.is_some(),
        "replay_guard_format"
    );
    ensure!(
        trace.guard.is_some()
            || crate::authority_state::required_all_rows(artifact, &trace.request.operation)?
                .is_empty(),
        crate::error::Failure::RequiredAllRowsUnavailable
    );
    if let Some(guard) = &trace.guard {
        let operation = artifact.route(&trace.request.operation)?;
        guard
            .policy
            .validate(&artifact.contract().operations, &artifact.contract().schema)?;
        crate::authority_state::require_all_rows(
            &guard.policy,
            artifact,
            &trace.request.operation,
            &trace.request.context.actor,
        )?;
        let error = {
            let input: Value = serde_json::from_str(&trace.request.input)?;
            artifact.contract().schema.inputs[&operation.input_type].validate_input(&input)?;
            if let Some(row) = &guard.precondition_row {
                let target = precondition_target(
                    &guard.policy,
                    &operation.name,
                    &input,
                    app_execution(artifact.contract(), &operation.name),
                )?
                .context("unexpected_precondition_row")?;
                ensure!(
                    row.id == target.id && row.version > 0 && row.created_at >= 0,
                    "invalid_precondition_row"
                );
                artifact.contract().schema.models[&target.model]
                    .validate_value(&serde_json::from_str(&row.data)?)?;
            }
            check_precondition(
                &guard.policy,
                &operation.name,
                &trace.request.context.actor,
                &input,
                guard.precondition_row.as_ref(),
                app_execution(artifact.contract(), &operation.name),
            )
            .err()
            .map(|error| crate::error::observation_code(&error))
            .unwrap_or_default()
        };
        ensure!(error == guard.error, "replay_guard_mismatch");
        if !error.is_empty() {
            ensure!(
                trace.request.observations.is_empty()
                    && trace.outcome.status == "failure"
                    && trace.outcome.result.is_null()
                    && trace.outcome.error == error,
                "replay_guard_failure_mismatch"
            );
            return Ok(());
        }
    }
    ensure!(
        trace.request.observations.len() <= MAX_STEPS,
        "trace_step_budget"
    );
    let executable = artifact.materialize_worker()?;
    let mut worker = Worker::start(&executable)?;
    let mut request = trace.request.clone();
    request.observations.clear();
    for observation in &trace.request.observations {
        let response: Response =
            serde_json::from_slice(&worker.exchange(&serde_json::to_vec(&request)?)?)?;
        ensure!(
            matches!(response.decode()?, Reply::Pending(_))
                && response.consumed == request.observations.len()
                && response.instruction == observation.instruction,
            "replay_effect_mismatch"
        );
        request.observations.push(observation.clone());
    }
    let response: Response =
        serde_json::from_slice(&worker.exchange(&serde_json::to_vec(&request)?)?)?;
    ensure!(
        response.consumed == request.observations.len(),
        "replay_consumption_mismatch"
    );
    match (completion, response.decode()?) {
        (Completion::Success(expected), Reply::Done(result)) => ensure!(
            artifact.decode_result(&request.operation, result)? == *expected,
            "replay_result_mismatch"
        ),
        (Completion::Failure(expected), Reply::Failed(error)) => {
            ensure!(error == expected, "replay_failure_mismatch")
        }
        // The host refused the step after a full budget; the pinned code must
        // still be asking for it.
        (Completion::Failure(expected), Reply::Pending(_))
            if expected == crate::error::Failure::TransactionStepBudget.code() =>
        {
            ensure!(
                request.observations.len() == MAX_STEPS,
                "replay_step_budget_mismatch"
            )
        }
        (Completion::Pending(_), _) => bail!("invalid_trace_outcome"),
        _ => bail!("replay_outcome_mismatch"),
    }
    Ok(())
}

#[cfg(test)]
mod rollup_read_tests {
    use super::*;

    #[test]
    fn rollups_filter_before_paging_and_inherit_source_authority() -> Result<()> {
        let (db, mut schema) = crate::rollup::tests::fixture()?;
        db.execute_batch(PLATFORM_DDL)?;
        upgrade_selection_cursors(&db)?;
        db.execute_batch("INSERT INTO events(id,version,created_at,owner,time,amount) VALUES(1,1,0,'alice',1,7),(2,1,0,'alice',90000,8),(3,1,0,'bob',1,900)")?;
        let request: Request = serde_json::from_value(
            json!({"operation":"lookup","input":"{}","observations":[],"context":{"invocation_id":"","actor":"alice","now":100,"authentication":"test","caller":[],"authenticated":"alice","delegation_rule":""}}),
        )?;
        let policy: Policy = serde_json::from_value(
            json!({"version":1,"operations":{"lookup":{"actors":["alice"],"mode":{"kind":"read"},"models":{"events":{"read":true,"rows":{"kind":"owner_or_admin","field":"owner"}}}}}}),
        )?;
        let mut instruction = Instruction { kind:"select_page".into(), model:"events_daily".into(), data:json!({"predicate":json!({"kind":"all","model":"","field":"","value":"","children":[]}).to_string(),"orders":[{"model":"events_daily","field":"time","descending":false}],"after":"","limit":1}).to_string(), ..Instruction::default() };
        let first: Value = serde_json::from_str(&effect(
            &db,
            StorageContract {
                schema: &schema,
                domains: &crate::domain::Catalog::new(),
            },
            "test",
            &request,
            &instruction,
            EffectContext {
                scope: "test",
                policy: &policy,
                operation: "lookup",
                entropy: &crate::host_inputs::SecureEntropy,
            },
        )?)?;
        assert_eq!(first["items"].as_array().unwrap().len(), 1);
        let data: Value = serde_json::from_str(first["items"][0]["data"].as_str().unwrap())?;
        assert_eq!(data["amount"], 7);
        assert_eq!(data["owner"], "alice");
        assert_eq!(first["has_more"], true);
        let mut plan: Value = serde_json::from_str(&instruction.data)?;
        plan["after"] = first["next_after"].clone();
        instruction.data = plan.to_string();
        let second: Value = serde_json::from_str(&effect(
            &db,
            StorageContract {
                schema: &schema,
                domains: &crate::domain::Catalog::new(),
            },
            "test",
            &request,
            &instruction,
            EffectContext {
                scope: "test",
                policy: &policy,
                operation: "lookup",
                entropy: &crate::host_inputs::SecureEntropy,
            },
        )?)?;
        let data: Value = serde_json::from_str(second["items"][0]["data"].as_str().unwrap())?;
        assert_eq!(data["amount"], 8);
        assert_eq!(second["has_more"], false);
        let write = Instruction {
            kind: "create".into(),
            model: "events_daily".into(),
            data: "{}".into(),
            ..Instruction::default()
        };
        assert!(
            effect(
                &db,
                StorageContract {
                    schema: &schema,
                    domains: &crate::domain::Catalog::new()
                },
                "test",
                &request,
                &write,
                EffectContext {
                    scope: "test",
                    policy: &policy,
                    operation: "lookup",
                    entropy: &crate::host_inputs::SecureEntropy,
                },
            )
            .unwrap_err()
            .to_string()
            .contains("rollup_is_read_only")
        );
        let mut denied = policy.clone();
        denied.operations.get_mut("lookup").unwrap().models.clear();
        assert!(
            effect(
                &db,
                StorageContract {
                    schema: &schema,
                    domains: &crate::domain::Catalog::new()
                },
                "test",
                &request,
                &instruction,
                EffectContext {
                    scope: "test",
                    policy: &denied,
                    operation: "lookup",
                    entropy: &crate::host_inputs::SecureEntropy,
                },
            )
            .is_err()
        );
        schema.rollups[0].group.remove(0);
        assert!(
            effect(
                &db,
                StorageContract {
                    schema: &schema,
                    domains: &crate::domain::Catalog::new()
                },
                "test",
                &request,
                &instruction,
                EffectContext {
                    scope: "test",
                    policy: &policy,
                    operation: "lookup",
                    entropy: &crate::host_inputs::SecureEntropy,
                },
            )
            .unwrap_err()
            .to_string()
            .contains("rollup_requires_owner_group")
        );
        Ok(())
    }
}

#[cfg(test)]
mod native_backup_no_wait_configuration_tests {
    use super::*;
    #[test]
    fn native_backup_disables_existing_busy_handler_before_shared_sql_and_ordinary_stays_two_seconds()
    -> Result<()> {
        for native in [false, true] {
            let mut db = Connection::open_in_memory()?;
            db.busy_timeout(Duration::from_secs(9))?;
            if native {
                configure_connection_no_wait(&mut db)?;
            } else {
                configure_connection(&mut db)?;
            }
            let timeout: i64 = db.pragma_query_value(None, "busy_timeout", |row| row.get(0))?;
            assert_eq!(timeout, if native { 0 } else { 2000 });
            let foreign: i64 = db.pragma_query_value(None, "foreign_keys", |row| row.get(0))?;
            let trusted: i64 = db.pragma_query_value(None, "trusted_schema", |row| row.get(0))?;
            let sync: i64 = db.pragma_query_value(None, "synchronous", |row| row.get(0))?;
            assert_eq!((foreign, trusted, sync), (1, 0, 2));
        }
        Ok(())
    }
    #[test]
    fn actual_no_wait_configuration_cannot_install_a_wait_while_a_database_is_locked() -> Result<()>
    {
        let temp = tempfile::TempDir::new()?;
        let path = temp.path().join("snapshot.sqlite");
        let writer = Connection::open(&path)?;
        writer
            .execute_batch("CREATE TABLE fixture(value INTEGER); INSERT INTO fixture VALUES(1);")?;
        let mut reader =
            Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        assert!(reader.is_readonly(rusqlite::MAIN_DB)?);
        reader.busy_timeout(Duration::from_secs(9))?;
        writer.execute_batch("BEGIN EXCLUSIVE")?;
        let configured = configure_connection_no_wait(&mut reader);
        // Configuration may itself need the header. Refuse only the actual
        // typed busy/locked outcome here; an unrelated setup error fails.
        match configured {
            Err(error) => assert!(matches!(
                error
                    .downcast_ref::<rusqlite::Error>()
                    .context("actual SQLite refusal")?
                    .sqlite_error_code(),
                Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)
            )),
            Ok(()) => {
                let error = reader
                    .query_row("SELECT value FROM fixture", [], |row| row.get::<_, i64>(0))
                    .unwrap_err();
                assert!(matches!(
                    error.sqlite_error_code(),
                    Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)
                ));
            }
        }
        writer.execute_batch("ROLLBACK")?;
        let timeout: i64 = reader.pragma_query_value(None, "busy_timeout", |row| row.get(0))?;
        assert_eq!(timeout, 0);
        Ok(())
    }
    #[test]
    fn actual_configuration_separates_fixed_busy_policy_before_the_unchanged_common_settings() {
        use quote::ToTokens;
        let selected = |text: &str, name: &str| {
            let file = syn::parse_file(text).unwrap();
            let methods = file
                .items
                .into_iter()
                .filter_map(|item| match item {
                    syn::Item::Fn(f) if f.sig.ident == name => {
                        Some(f.block.to_token_stream().to_string())
                    }
                    _ => None,
                })
                .collect::<Vec<_>>();
            assert_eq!(methods.len(), 1);
            methods[0].clone()
        };
        let source = include_str!("store.rs");
        let guarded = |text: &str| {
            let ordinary: syn::Block = syn::parse_quote!({
                connection.busy_timeout(Duration::from_secs(2))?;
                configure_sqlite_common(connection)
            });
            let native: syn::Block = syn::parse_quote!({
                connection.busy_handler::<fn(i32) -> bool>(None)?;
                configure_sqlite_common(connection)
            });
            let common = selected(text, "configure_sqlite_common");
            selected(text, "configure_connection") == ordinary.to_token_stream().to_string()
                && selected(text, "configure_connection_no_wait")
                    == native.to_token_stream().to_string()
                && !common.contains("busy_timeout")
                && !common.contains("busy_handler")
                && common.contains("connection . progress_handler")
        };
        assert!(guarded(source));
        for (old, new) in [
            (
                "connection.busy_handler::<fn(i32) -> bool>(None)?;",
                "connection.busy_timeout(Duration::from_secs(2))?;",
            ),
            (
                "connection.busy_timeout(Duration::from_secs(2))?;",
                "connection.busy_handler::<fn(i32) -> bool>(None)?;",
            ),
        ] {
            assert_eq!(
                source
                    .split("#[cfg(test)]\nmod native_backup_no_wait_configuration_tests")
                    .next()
                    .unwrap()
                    .matches(old)
                    .count(),
                1
            );
            assert!(!guarded(&source.replacen(old, new, 1)));
        }
    }
}
