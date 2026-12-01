//! Atomic child-command requests. Scheduling is private; app authors name commands.
use crate::{
    authority::Policy,
    protocol::*,
    store::{self, BudgetWait, Runtime},
};
use anyhow::{Context as _, Result, ensure};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandRequest {
    pub command: String,
    pub input_type: String,
    pub output_type: String,
    pub payload: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Invocation {
    pub id: String,
    pub parent: String,
    pub operation: String,
    pub status: String,
    /// Why a non-success invocation failed. Empty for a success, and for a child
    /// listing, which reads status from the table rather than from an outcome.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Receipt {
    pub invocation_id: String,
    pub operation: String,
    pub status: String,
    pub result: serde_json::Value,
    pub error: String,
    pub children: Vec<Invocation>,
}

/// Public receipts are actor-bound and contain no prepared facts or provider payloads.
pub fn status(runtime: &Runtime, id: &str, actor: &str) -> Result<Receipt> {
    status_as(runtime, id, actor, None)
}

pub(crate) fn status_on_behalf_of(
    runtime: &Runtime,
    id: &str,
    actor: &str,
    authenticated: &str,
) -> Result<Receipt> {
    status_as(runtime, id, actor, Some(authenticated))
}

fn status_as(
    runtime: &Runtime,
    id: &str,
    actor: &str,
    authenticated: Option<&str>,
) -> Result<Receipt> {
    runtime.sql_read(|connection| status_in(runtime, connection, id, actor, authenticated))
}

fn status_in(
    runtime: &Runtime,
    connection: &Connection,
    id: &str,
    actor: &str,
    authenticated: Option<&str>,
) -> Result<Receipt> {
    runtime.check_binding(connection)?;
    let (operation, owner, artifact, status, outcome): (
        String,
        String,
        String,
        String,
        Option<String>,
    ) = connection
        .query_row(
            "SELECT operation,actor,artifact,status,outcome FROM day2_invocations WHERE id=?1",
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
        )
        .optional()?
        .context(crate::error::Failure::NotFound)?;
    ensure!(owner == actor, crate::error::Failure::Forbidden);
    ensure!(
        artifact == runtime.artifact().id()
            || crate::rollout::compatible_ticket(connection, runtime, &artifact)?,
        crate::error::Failure::ArtifactBindingChanged
    );
    let authority = crate::authority_state::authorize_in(connection, runtime, &operation, actor)?;
    crate::managed_credentials::ingress::require(
        connection, runtime, id, &operation, actor, &authority,
    )?;
    if let Some(authenticated) = authenticated {
        let rule = authority.policy()?.may_act_as(
            authenticated,
            actor,
            "request",
            &runtime.operators()?,
        )?;
        let same_request: bool = connection.query_row(
            "SELECT COALESCE(NULLIF(authenticated,''),actor)=?2 AND delegation_rule=?3
             AND trigger='request' AND caller='' FROM day2_invocations WHERE id=?1",
            params![id, authenticated, rule],
            |row| row.get(0),
        )?;
        ensure!(same_request, crate::error::Failure::Forbidden);
    }
    let blocked = status == "pending" && crate::authority_state::is_blocked(connection, id)?;
    let outcome = if status == "pending" {
        None
    } else {
        Some(store::completed_outcome(
            connection,
            id,
            outcome.as_deref(),
            authority.policy()?,
        )?)
    };
    Ok(Receipt {
        invocation_id: id.into(),
        operation,
        status: if blocked { "blocked".into() } else { status },
        result: outcome
            .as_ref()
            .map_or(serde_json::Value::Null, |value| value.result.clone()),
        error: if blocked {
            "authority_policy_changed".into()
        } else {
            outcome.map_or(String::new(), |value| value.error)
        },
        children: children_in(connection, id)?,
    })
}

pub(crate) fn upgrade(connection: &Connection) -> Result<()> {
    connection.execute_batch(
        "CREATE TABLE IF NOT EXISTS day2_command_requests (
        id TEXT PRIMARY KEY REFERENCES day2_invocations(id),
        parent TEXT NOT NULL REFERENCES day2_invocations(id),
        ordinal INTEGER NOT NULL, model TEXT NOT NULL, target TEXT NOT NULL,
        version INTEGER NOT NULL, policy TEXT NOT NULL,
        UNIQUE(parent,ordinal)
    ) STRICT;",
    )?;
    Ok(())
}

pub(crate) fn request(
    runtime: &Runtime,
    connection: &rusqlite::Transaction<'_>,
    origin: &Request,
    instruction: &Instruction,
    policy: &Policy,
    operation: &str,
) -> Result<String> {
    ensure!(
        matches!(instruction.decode()?, crate::protocol::Step::Request { .. }),
        "invalid_command_request"
    );
    let envelope: CommandRequest = serde_json::from_str(&instruction.data)?;
    let definition = runtime.artifact().route(&envelope.command)?;
    ensure!(
        definition.kind == "command"
            && definition.input_type == envelope.input_type
            && definition.output_type == envelope.output_type,
        "command_request_contract_mismatch"
    );
    ensure!(
        policy.operations[operation]
            .commands
            .contains(&envelope.command),
        "command_request_forbidden"
    );
    policy.authorize(&envelope.command, &origin.context.actor)?;
    let authority = crate::authority_state::require_execution_in(
        connection,
        runtime,
        &origin.context.invocation_id,
        &origin.operation,
        &origin.context.actor,
    )?;
    crate::authority_state::authorize_in(
        connection,
        runtime,
        &envelope.command,
        &origin.context.actor,
    )?;
    let input = serde_json::from_str(&envelope.payload)?;
    let schema = &runtime.artifact().contract().schema;
    schema.inputs[&definition.input_type].validate_input(&input)?;
    if let Some(contract) = &runtime.artifact().contract().app_contract {
        crate::domain::record(
            &contract.domains,
            &schema.inputs[&definition.input_type],
            &input,
        )?;
    }
    let row = store::get_operation_target(
        runtime,
        connection,
        &envelope.command,
        &instruction.model,
        instruction.id,
    )?;
    ensure!(
        row.version == instruction.expected_version,
        crate::error::Failure::Conflict
    );
    let start = origin
        .observations
        .iter()
        .rposition(|entry| matches!(entry.instruction.kind.as_str(), "decide" | "complete"))
        .map_or(0, |at| at + 1);
    ensure!(
        origin.observations[start..]
            .iter()
            .any(|entry| store::observed_target(entry, &instruction.model, &row)),
        "command_target_requires_transaction_observation"
    );
    for name in [operation, envelope.command.as_str()] {
        policy.check_read(
            name,
            &instruction.model,
            &origin.context.actor,
            &serde_json::from_str(&row.data)?,
        )?;
    }
    let ordinal = origin
        .observations
        .iter()
        .filter(|entry| entry.instruction.kind == "request")
        .count();
    ensure!(ordinal < 8, "command_request_budget");
    let active: i64 = connection.query_row(
        &format!(
            "SELECT COUNT(*) FROM day2_invocations i WHERE {}",
            crate::authority_state::RUNNABLE_INVOCATION
        ),
        [],
        |row| row.get(0),
    )?;
    ensure!(active < 1000, "active_invocation_budget");
    let id = format!(
        "cmd_{}",
        &crate::digest(
            format!(
                "{}\n{}\n{ordinal}",
                runtime.scope(),
                origin.context.invocation_id
            )
            .as_bytes()
        )[7..]
    );
    let ordinal = i64::try_from(ordinal)?;
    // One local transaction includes the business edit, accepted child input,
    // captured target, authority evidence and the parent's final receipt.
    connection.execute("INSERT INTO day2_invocations(id,operation,actor,input,artifact,now,status,trigger) VALUES(?1,?2,?3,?4,?5,?6,'pending',?7)", params![id, envelope.command, origin.context.actor, serde_json::to_string(&input)?, runtime.artifact().id(), origin.context.now, crate::audit::Trigger::CommandRequest.as_str()])?;
    crate::authority_state::pin_invocation(connection, &id, &authority.stamp)?;
    crate::runtime_generation::capture(
        runtime,
        connection,
        &id,
        Some(&origin.context.invocation_id),
    )?;
    crate::resources::inherit_root(connection, &id, &origin.context.invocation_id)?;
    crate::managed_credentials::ingress::inherit(
        connection,
        runtime,
        &origin.context.invocation_id,
        &id,
        &envelope.command,
        &authority,
    )?;
    crate::resources::capture_root_budgets(connection, &id, &envelope.command, &authority)?;
    let parent_seed: Vec<u8> = connection.query_row(
        "SELECT seed FROM day2_id_seeds WHERE invocation=?1",
        [&origin.context.invocation_id],
        |row| row.get(0),
    )?;
    let mut hash = ring::digest::Context::new(&ring::digest::SHA256);
    hash.update(&parent_seed);
    hash.update(id.as_bytes());
    connection.execute(
        "INSERT INTO day2_id_seeds VALUES(?1,?2)",
        params![id, hash.finish().as_ref().to_vec()],
    )?;
    connection.execute(
        "INSERT INTO day2_command_requests VALUES(?1,?2,?3,?4,?5,?6,?7)",
        params![
            id,
            origin.context.invocation_id,
            ordinal,
            instruction.model,
            instruction.id.to_string(),
            row.version,
            captured_policy(policy)?
        ],
    )?;
    Ok("{}".into())
}

/// A request captures the authority it was admitted under by digest. The value is
/// only ever compared with the policy in force when the request runs, and a full
/// copy per request grew an app's database by the policy's size on every request.
/// The policy serializes deterministically (ordered maps and sets only).
fn captured_policy(policy: &Policy) -> Result<String> {
    Ok(crate::digest(serde_json::to_string(policy)?.as_bytes()))
}

/// Rows written before digests keep the policy itself and compare as before.
fn same_policy(captured: &str, policy: &Policy) -> Result<bool> {
    if captured.starts_with("sha256:") {
        Ok(captured == captured_policy(policy)?)
    } else {
        Ok(serde_json::from_str::<Policy>(captured)? == *policy)
    }
}

pub(crate) fn validate_target(
    runtime: &Runtime,
    connection: &Connection,
    id: &str,
    policy: &Policy,
) -> Result<()> {
    let target: Option<(String, String, i64, String, String)> = connection
        .query_row(
            "SELECT r.model,r.target,r.version,r.policy,i.operation FROM day2_command_requests r JOIN day2_invocations i ON i.id=r.id WHERE r.id=?1",
            [id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
        )
        .optional()?;
    if let Some((model, target, version, captured, operation)) = target {
        ensure!(same_policy(&captured, policy)?, "command_authority_changed");
        let row = store::get_operation_target(
            runtime,
            connection,
            &operation,
            &model,
            crate::identity::parse_public_or_legacy(&target)?,
        )?;
        ensure!(row.version == version, crate::error::Failure::Conflict);
    }
    Ok(())
}

pub(crate) fn validate_requests(
    runtime: &Runtime,
    connection: &Connection,
    request: &Request,
) -> Result<()> {
    let parent = &request.context.invocation_id;
    let start = request
        .observations
        .iter()
        .rposition(|entry| entry.instruction.kind == "complete")
        .map_or(0, |at| {
            request.observations[..at]
                .iter()
                .filter(|entry| entry.instruction.kind == "request")
                .count()
        });
    let mut statement = connection.prepare(
        "SELECT r.model,r.target,r.version,i.operation FROM day2_command_requests r JOIN day2_invocations i ON i.id=r.id WHERE r.parent=?1 AND r.ordinal>=?2",
    )?;
    for target in statement.query_map(params![parent, i64::try_from(start)?], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, i64>(2)?,
            row.get::<_, String>(3)?,
        ))
    })? {
        let (model, target, version, operation) = target?;
        let row = store::get_operation_target(
            runtime,
            connection,
            &operation,
            &model,
            crate::identity::parse_public_or_legacy(&target)?,
        )?;
        ensure!(
            row.version == version,
            "command_target_changed_after_request"
        );
    }
    Ok(())
}

pub fn children(runtime: &Runtime, parent: &str) -> Result<Vec<Invocation>> {
    runtime.sql_read(|connection| {
        runtime.check_binding(connection)?;
        children_in(connection, parent)
    })
}

fn children_in(connection: &Connection, parent: &str) -> Result<Vec<Invocation>> {
    let mut statement = connection.prepare("SELECT i.id,r.parent,i.operation,CASE WHEN i.status='pending' AND EXISTS(SELECT 1 FROM day2_authority_blocks b WHERE b.invocation=i.id) THEN 'blocked' ELSE i.status END FROM day2_command_requests r JOIN day2_invocations i ON i.id=r.id WHERE r.parent=?1 ORDER BY r.ordinal")?;
    Ok(statement
        .query_map([parent], |row| {
            Ok(Invocation {
                id: row.get(0)?,
                parent: row.get(1)?,
                operation: row.get(2)?,
                status: row.get(3)?,
                error: String::new(),
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?)
}

/// A bounded scheduler tick. Multiple workers may race; the invocation receipt
/// and SQLite transaction determine the winner, not process-local ownership.
///
/// A one-shot drain has no later tick to wait for, so work the budget ledger
/// refused is reported as its error once the rest of the tick has run. Another
/// failure is reported first.
pub fn drain(runtime: &Runtime, budget: usize) -> Result<Vec<Invocation>> {
    let drained = drain_paced(runtime, budget, &mut Pacing::default())?;
    if let Some(error) = drained.failure.or_else(|| {
        drained
            .refused
            .into_iter()
            .next()
            .map(|refused| refused.error)
    }) {
        return Err(error);
    }
    Ok(drained.completed)
}

/// Pending command work the budget ledger refused, held between the ticks of
/// one long-lived command pump.
///
/// A refused reservation commits nothing and leaves its invocation pending and
/// runnable: an exhausted budget is a wait, never a block. Trying it again on
/// every tick would spend each tick on work that cannot run, starve the work
/// queued behind it and audit an interruption each time. So the pump holds what
/// one account refused and probes that account with exponential backoff: when
/// the hold falls due, one waiting invocation is tried, and its admission
/// releases the rest. The state is process-local on purpose. It decides only
/// when work is tried again, never whether it may run, so a restart or a second
/// worker costs one more probe and changes no outcome.
#[derive(Default)]
pub(crate) struct Pacing {
    /// Each pending invocation whose latest attempt the ledger refused.
    waiting: BTreeMap<String, crate::budget::Wait>,
    /// When each refusing account, or the whole ledger, is next probed.
    holds: BTreeMap<crate::budget::Wait, Hold>,
}

struct Hold {
    due_ms: i64,
    delay_ms: i64,
}

const FIRST_PROBE_MS: i64 = 1_000;
const LONGEST_PROBE_MS: i64 = 60_000;
/// Refusals a tick may try per slot. Each one costs a worker run up to the
/// refused step, so a burst of newly refused work (after a restart, or when an
/// account is first exhausted) is spread over a few ticks, not one long tick.
const REFUSALS_PER_SLOT: usize = 4;

impl Pacing {
    /// Waiting invocations whose hold has not yet fallen due.
    fn held(&self, now: i64) -> impl Iterator<Item = &str> {
        self.waiting
            .iter()
            .filter(move |(_, wait)| self.holds.get(*wait).is_some_and(|hold| hold.due_ms > now))
            .map(|(id, _)| id.as_str())
    }

    fn wait(&self, id: &str) -> BudgetWait {
        if self.waiting.contains_key(id) {
            BudgetWait::Continuing
        } else {
            BudgetWait::New
        }
    }

    /// A refusal once the hold is due is a failed probe and backs the hold
    /// off. Work refused sooner, which the hold did not yet include, joins it.
    fn refused(&mut self, id: String, wait: crate::budget::Wait, now: i64) {
        match self.holds.get_mut(&wait) {
            None => {
                self.holds.insert(
                    wait.clone(),
                    Hold {
                        due_ms: now.saturating_add(FIRST_PROBE_MS),
                        delay_ms: FIRST_PROBE_MS,
                    },
                );
            }
            Some(hold) if hold.due_ms <= now => {
                hold.delay_ms = hold.delay_ms.saturating_mul(2).min(LONGEST_PROBE_MS);
                hold.due_ms = now.saturating_add(hold.delay_ms);
            }
            Some(_) => {}
        }
        self.waiting.insert(id, wait);
    }

    /// The latest attempt was not refused by the ledger, so its wait is over.
    /// An admission proves capacity returned and releases its whole hold.
    fn attempted(&mut self, id: &str, admitted: bool) {
        if let Some(wait) = self.waiting.remove(id)
            && admitted
        {
            self.holds.remove(&wait);
        }
    }

    /// Work that finished, was blocked or was abandoned elsewhere no longer
    /// waits, and a hold without waiting work is forgotten.
    fn retain_runnable(&mut self, connection: &Connection) -> Result<()> {
        let ids: Vec<&String> = self.waiting.keys().collect();
        let runnable = connection
            .prepare(&format!(
                "SELECT i.id FROM day2_invocations i WHERE i.id IN (SELECT value FROM json_each(?1)) AND {}",
                crate::authority_state::RUNNABLE_INVOCATION
            ))?
            .query_map([serde_json::to_string(&ids)?], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<BTreeSet<_>>>()?;
        self.waiting.retain(|id, _| runnable.contains(id));
        let waited: BTreeSet<_> = self.waiting.values().cloned().collect();
        self.holds.retain(|wait, _| waited.contains(wait));
        Ok(())
    }
}

/// What one tick did. Every failure still lets the rest of the tick run.
#[derive(Default)]
pub(crate) struct Drained {
    pub(crate) completed: Vec<Invocation>,
    /// Work the ledger refused that was not already waiting: each starts a wait.
    pub(crate) refused: Vec<Refused>,
    /// The first failure that is not a budget refusal.
    pub(crate) failure: Option<anyhow::Error>,
}

pub(crate) struct Refused {
    pub(crate) id: String,
    pub(crate) error: anyhow::Error,
}

/// One tick of a long-lived command pump, which keeps its `Pacing` across ticks.
pub(crate) fn drain_paced(
    runtime: &Runtime,
    budget: usize,
    pacing: &mut Pacing,
) -> Result<Drained> {
    ensure!(budget <= 1000, "invocation_drain_budget");
    if runtime.rolling() {
        let mut drained = Drained::default();
        for artifact in crate::rollout::pending_artifacts(runtime)? {
            if drained.completed.len() >= budget {
                break;
            }
            let selected = runtime.with_rollout_artifact(&artifact)?;
            let next = drain_artifact(&selected, budget - drained.completed.len(), pacing)?;
            drained.completed.extend(next.completed);
            drained.refused.extend(next.refused);
            if next.failure.is_some() {
                drained.failure = next.failure;
                break;
            }
        }
        return Ok(drained);
    }
    drain_artifact(runtime, budget, pacing)
}

/// The operations whose pending invocations the scheduler resumes for this
/// runtime's artifact: every command, and in a rolling store also every query
/// and page, so a pending read cannot strand source work. A pending invocation
/// of anything else is never resumed: only the request that admitted it was
/// running it.
pub(crate) fn scheduled_operations(runtime: &Runtime) -> Vec<String> {
    runtime
        .artifact()
        .contract()
        .operations
        .iter()
        .filter(|operation| {
            operation.kind == "command" || (runtime.rolling() && operation.kind == "query")
        })
        .map(|operation| operation.name.clone())
        .chain(
            runtime
                .artifact()
                .contract()
                .pages
                .iter()
                .filter(|_| runtime.rolling())
                .map(|page| format!("$page.{}", page.name)),
        )
        .collect()
}

fn drain_artifact(runtime: &Runtime, budget: usize, pacing: &mut Pacing) -> Result<Drained> {
    drain_with(runtime, budget, pacing, |id, wait| {
        runtime.execute_scheduled(id, wait)
    })
}

fn drain_with(
    runtime: &Runtime,
    budget: usize,
    pacing: &mut Pacing,
    mut execute: impl FnMut(&str, BudgetWait) -> Result<Outcome>,
) -> Result<Drained> {
    // Immutable admitted declarations can exclude this pump without opening
    // SQLite. Queue emptiness itself must be read under the SQL-unit guard.
    let operations = scheduled_operations(runtime);
    if operations.is_empty() {
        return Ok(Drained::default());
    }
    if !pacing.waiting.is_empty() {
        runtime.sql_read(|connection| {
            runtime.check_binding(connection)?;
            pacing.retain_runnable(connection)
        })?;
    }
    let mut drained = Drained::default();
    let mut tried = Vec::new();
    // A refusal commits nothing, so it spends none of the tick's slots and
    // other runnable work is still selected. Refusals have their own bound.
    let (mut slots, mut refusals) = (budget, budget.saturating_mul(REFUSALS_PER_SLOT));
    while slots > 0 && refusals > 0 {
        let now = runtime.host().now_ms()?;
        let skipped: Vec<&str> = tried
            .iter()
            .map(String::as_str)
            .chain(pacing.held(now))
            .collect();
        let next = runtime
            .sql_read(|connection| select_ready(runtime, connection, &operations, &skipped))?;
        let Some(ReadyInvocation {
            id,
            parent,
            operation,
            continuing,
        }) = next
        else {
            break;
        };
        let wait = pacing.wait(&id);
        let outcome = match execute(&id, wait) {
            Ok(outcome) => outcome,
            Err(error) => {
                if let Some(on) = crate::budget::wait(&error) {
                    refusals -= 1;
                    pacing.refused(id.clone(), on, runtime.host().now_ms()?);
                    if wait == BudgetWait::New {
                        drained.refused.push(Refused {
                            id: id.clone(),
                            error,
                        });
                    }
                } else {
                    slots -= 1;
                    pacing.attempted(&id, false);
                    drained.failure.get_or_insert(error);
                }
                tried.push(id);
                continue;
            }
        };
        slots -= 1;
        pacing.attempted(&id, true);
        if outcome.status != "pending" {
            drained.completed.push(Invocation {
                id,
                parent,
                operation,
                status: outcome.status,
                error: outcome.error,
            });
        } else if continuing {
            // A waiting continuation must not monopolize this tick. A newly
            // committed effect boundary is ready to continue in this tick.
            tried.push(id);
        }
    }
    Ok(drained)
}

/// Selected queue facts only. Its connection must end before execution can
/// enter its own SQL/provider phases; this cannot carry storage permission.
struct ReadyInvocation {
    id: String,
    parent: String,
    operation: String,
    continuing: bool,
}

fn select_ready(
    runtime: &Runtime,
    connection: &Connection,
    operations: &[String],
    skipped: &[&str],
) -> Result<Option<ReadyInvocation>> {
    runtime.check_binding(connection)?;
    let generation = if runtime.rolling() {
        Some(crate::runtime_generation::selected(runtime, connection)?)
    } else {
        None
    };
    // Native/non-RWO stores do not install the ordinary RWO ownership tables.
    // Keep their query independent of that schema, including at prepare time.
    let ownership = if runtime.rolling() {
        "EXISTS(SELECT 1 FROM day2_invocation_runtime g WHERE g.invocation=i.id AND g.generation=?5)"
    } else {
        "?5 IS NULL"
    };
    let runnable = crate::authority_state::RUNNABLE_INVOCATION;
    let sql = format!(
        "SELECT i.id,COALESCE(r.parent,''),i.operation FROM day2_invocations i LEFT JOIN day2_command_requests r ON i.id=r.id WHERE {runnable} AND i.artifact=?1 AND {ownership} AND i.operation IN (SELECT value FROM json_each(?2)) AND i.id NOT IN (SELECT value FROM json_each(?3)) AND NOT EXISTS(SELECT 1 FROM day2_external_effects e JOIN day2_external_retries q ON q.effect=e.identity WHERE e.invocation=i.id AND e.observation IS NULL AND q.due_ms>?4) ORDER BY i.rowid LIMIT 1"
    );
    let next: Option<(String, String, String)> = connection
        .query_row(
            &sql,
            params![
                runtime.artifact().id(),
                serde_json::to_string(operations)?,
                serde_json::to_string(skipped)?,
                runtime.host().now_ms()?,
                generation
            ],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    next.map(|(id, parent, operation)| {
        Ok(ReadyInvocation {
            continuing: crate::execution::phase(connection, &id)?.is_some(),
            id,
            parent,
            operation,
        })
    })
    .transpose()
}

#[cfg(test)]
mod captured_policy_tests {
    use super::*;

    fn policy(admin: &str) -> Policy {
        serde_json::from_value(serde_json::json!({
            "version": 1, "admins": [admin],
            "operations": {"app.list": {"actors": ["alice"], "mode": {"kind": "read"}, "models": {}}}
        }))
        .unwrap()
    }

    #[test]
    fn requests_capture_a_digest_and_still_accept_legacy_copies() -> Result<()> {
        let current = policy("owner");
        let captured = captured_policy(&current)?;
        assert!(captured.starts_with("sha256:") && captured.len() == 71);
        assert!(captured.len() < serde_json::to_string(&current)?.len());
        assert!(same_policy(&captured, &current)?);
        assert!(!same_policy(&captured, &policy("other"))?);
        // A row written before digests holds the policy JSON itself.
        let legacy = serde_json::to_string(&current)?;
        assert!(same_policy(&legacy, &current)?);
        assert!(!same_policy(&legacy, &policy("other"))?);
        Ok(())
    }
}

#[cfg(test)]
mod pacing_tests {
    use super::*;
    use crate::{
        artifact::LoadedArtifact,
        budget::{self, BudgetContext, Consumption, ReservationRequest, Settlement},
        host_inputs::{Inputs, simulation::VirtualClock},
    };
    use day2_capabilities::resources::{BudgetDefinition, BudgetLimits, BudgetScope};
    use rusqlite::{Transaction, TransactionBehavior};
    use serde_json::json;
    use std::{
        sync::{Arc, Mutex},
        time::Duration,
    };

    /// A command queue on a real store and budget ledger. The executor is the
    /// test's: it reserves on the ledger as a provider step would, so every
    /// refusal is the ledger's own, and it audits exactly as execution does.
    struct Queue {
        _root: tempfile::TempDir,
        runtime: Runtime,
        clock: Arc<VirtualClock>,
        db: Connection,
        attempts: BTreeMap<String, usize>,
    }

    fn serial(scope: BudgetScope) -> BudgetDefinition {
        BudgetDefinition {
            revision: 1,
            scope,
            period_seconds: 60,
            limits: BudgetLimits {
                concurrency: Some(1),
                ..BudgetLimits::default()
            },
        }
    }

    /// Work named `<budget>-...` reserves one serial slot on that budget.
    fn reservation(id: &str, attempt: &str, now: i64) -> Option<ReservationRequest> {
        let (budget, _) = id.split_once('-')?;
        (budget != "other").then(|| ReservationRequest {
            id: attempt.into(),
            binding: "pacing-test".into(),
            context: BudgetContext {
                app: "app".into(),
                actor: "alice".into(),
                connection: "google_workspace/service-account".into(),
                invocation_root: id.into(),
                now,
            },
            budgets: BTreeMap::from([(budget.into(), serial(BudgetScope::Connection))]),
            quote: Consumption {
                calls: 1,
                bytes: 1,
                cost_microunits: 0,
                concurrency: 1,
            },
        })
    }

    fn write(db: &mut Connection) -> Result<Transaction<'_>> {
        Ok(db.transaction_with_behavior(TransactionBehavior::Immediate)?)
    }

    impl Queue {
        fn new() -> Result<Self> {
            let root = tempfile::tempdir()?;
            let instance = root.path().join("instance.json");
            let directory = root.path().join("artifact");
            std::fs::create_dir(&directory)?;
            let contract = serde_json::from_value(json!({
                "format":crate::artifact::CURRENT_FORMAT,
                "verification_limits":crate::artifact::VerificationLimits::QUALIFIED,
                "roc_version":"pacing-test","worker_digest":crate::digest(b"worker"),
                "schema_digest":crate::digest(b"schema"),
                "schema":{"models":{},"inputs":{"input":{"fields":{}}},"foreign_keys":[]},
                "operations":[{"name":"run","kind":"command","input_type":"input","output_type":""}],
                "sources":{"crates/pacing-runtime.rs":crate::digest(b"pacing SDK")},
                "admission":"local-spike-only"
            }))?;
            let artifact = LoadedArtifact::from_contract_for_tests(
                crate::digest(b"artifact"),
                directory.clone(),
                contract,
            );
            std::fs::write(
                &instance,
                serde_json::to_vec(&json!({
                    "installation":"pacing", "environment":"test",
                    "apps":{"app":{"artifact":directory,"readers":["alice"],"writers":["alice"]}}
                }))?,
            )?;
            let path = root.path().join("app.sqlite");
            let clock = Arc::new(VirtualClock(Mutex::new((
                Duration::from_secs(1_000_000),
                Duration::ZERO,
            ))));
            let runtime =
                Runtime::from_artifact_for_tests(instance, "app".into(), path.clone(), artifact)?
                    .with_inputs(Inputs {
                        clock: clock.clone(),
                        ..Inputs::default()
                    });
            let mut db = Connection::open(path)?;
            db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON")?;
            let tx = write(&mut db)?;
            tx.execute_batch(store::PLATFORM_DDL)?;
            for (key, value) in [
                ("scope", runtime.scope().to_owned()),
                (
                    "schema",
                    runtime.artifact().contract().schema_digest.clone(),
                ),
            ] {
                tx.execute("INSERT INTO day2_meta VALUES(?1,?2)", params![key, value])?;
            }
            crate::audit::upgrade(&tx)?;
            crate::authority_state::upgrade(&tx)?;
            upgrade(&tx)?;
            crate::execution::upgrade(&tx)?;
            budget::upgrade(&tx)?;
            let document = json!({"enabled":true,"readers":["alice"],"writers":["alice"],
            "policy":{"version":1,"admins":["operator"],"operations":{
                "run":{"actors":["alice"],"mode":{"kind":"current_state"},"models":{}}
            }}});
            tx.execute(
                "INSERT INTO day2_authority VALUES(1,?1,1,?2,?3,?4)",
                params![
                    crate::digest(b"epoch"),
                    document.to_string(),
                    runtime.artifact().id(),
                    directory.to_string_lossy()
                ],
            )?;
            tx.commit()?;
            Ok(Self {
                _root: root,
                runtime,
                clock,
                db,
                attempts: BTreeMap::new(),
            })
        }

        fn accept(&mut self, ids: &[String]) -> Result<()> {
            let tx = write(&mut self.db)?;
            for id in ids {
                tx.execute(
                    "INSERT INTO day2_invocations(id,operation,actor,input,artifact,now,status,trigger)
                     VALUES(?1,'run','alice','{}',?2,1,'pending','schedule')",
                    params![id, self.runtime.artifact().id()],
                )?;
                crate::authority_state::pin_invocation(
                    &tx,
                    id,
                    &crate::authority_state::current(&tx)?.stamp,
                )?;
            }
            tx.commit()?;
            Ok(())
        }

        fn now(&self) -> Result<i64> {
            self.runtime.host().now_ms()
        }

        fn advance(&self, ms: u64) {
            self.clock.0.lock().unwrap().0 += Duration::from_millis(ms);
        }

        /// Hold one serial slot of `budget` by an attempt whose outcome is unknown.
        fn hold(&mut self, budget: &str) -> Result<budget::Reservation> {
            let now = self.now()? / 1000;
            let request = reservation(&format!("{budget}-held"), &format!("{budget}-held"), now)
                .context("held request")?;
            let tx = write(&mut self.db)?;
            let reserved = budget::reserve_in(&tx, &request)?;
            budget::settle_in(&tx, &reserved, &Settlement::Unknown)?;
            tx.commit()?;
            Ok(reserved)
        }

        fn reconcile(&mut self, held: &budget::Reservation) -> Result<()> {
            let tx = write(&mut self.db)?;
            budget::reconcile_usage_in(
                &tx,
                &crate::authority_state::LocalOperator::assert_local("operator")?,
                &budget::UsageReconciliation {
                    id: format!("reconcile-{}", held.id),
                    ledger_id: held.ledger_id.clone(),
                    reservation: held.id.clone(),
                    actual: Consumption {
                        calls: 1,
                        bytes: 1,
                        ..Consumption::default()
                    },
                    reason: "Drive lists the permission".into(),
                    proof: "drive-permissions-list".into(),
                },
            )?;
            tx.commit()?;
            Ok(())
        }

        fn tick(&mut self, pacing: &mut Pacing) -> Result<Drained> {
            let Self {
                runtime,
                db,
                attempts,
                ..
            } = self;
            drain_with(runtime, 8, pacing, |id, wait| {
                *attempts.entry(id.into()).or_default() += 1;
                let now = runtime.host().now_ms()? / 1000;
                let tx = write(db)?;
                if let Some(request) = reservation(id, &format!("{id}-attempt"), now) {
                    match budget::reserve_in(&tx, &request) {
                        Ok(reserved) => {
                            budget::settle_in(
                                &tx,
                                &reserved,
                                &Settlement::Known {
                                    actual: Consumption {
                                        calls: 1,
                                        bytes: 1,
                                        ..Consumption::default()
                                    },
                                },
                            )?;
                        }
                        Err(error) => {
                            drop(tx);
                            if store::audits_interruption(&error, wait) {
                                runtime.audit_execution_interruption(id)?;
                            }
                            return Err(error);
                        }
                    }
                }
                tx.execute(
                    "UPDATE day2_invocations SET status='success' WHERE id=?1",
                    [id],
                )?;
                tx.commit()?;
                Ok(Outcome {
                    status: "success".into(),
                    result: json!({}),
                    error: String::new(),
                })
            })
        }

        fn attempts(&self) -> usize {
            self.attempts.values().sum()
        }

        fn interruptions(&self) -> Result<i64> {
            Ok(self.db.query_row(
                "SELECT count(*) FROM day2_audit_events WHERE kind='execution_attempt'",
                [],
                |row| row.get(0),
            )?)
        }

        fn pending(&self) -> Result<i64> {
            Ok(self.db.query_row(
                "SELECT count(*) FROM day2_invocations WHERE status='pending'",
                [],
                |row| row.get(0),
            )?)
        }
    }

    fn named(prefix: &str, count: usize) -> Vec<String> {
        (0..count).map(|at| format!("{prefix}-{at:02}")).collect()
    }

    #[test]
    fn refused_work_spends_no_slot_so_the_work_queued_behind_it_runs() -> Result<()> {
        let mut queue = Queue::new()?;
        queue.hold("shares")?;
        // More refused work at the head of the queue than the tick has slots.
        let refused = named("shares", 12);
        let others = named("other", 6);
        queue.accept(&refused)?;
        queue.accept(&others)?;
        let mut pacing = Pacing::default();
        let drained = queue.tick(&mut pacing)?;
        let mut completed: Vec<_> = drained.completed.iter().map(|done| &done.id).collect();
        completed.sort();
        assert_eq!(completed, others.iter().collect::<Vec<_>>());
        assert!(drained.failure.is_none());
        // Each refusal starts one wait, named once, and is the ledger's own.
        assert_eq!(
            drained
                .refused
                .iter()
                .map(|wait| &wait.id)
                .collect::<Vec<_>>(),
            refused.iter().collect::<Vec<_>>()
        );
        for wait in &drained.refused {
            assert_eq!(
                crate::error::classify(&wait.error),
                crate::error::Failure::BudgetExhausted
            );
            assert_eq!(
                wait.error.to_string(),
                "budget_exhausted:shares:concurrency"
            );
        }
        // Refused work stays pending and runnable: it waits and is never blocked.
        assert_eq!(queue.pending()?, 12);
        let blocked: i64 =
            queue
                .db
                .query_row("SELECT count(*) FROM day2_authority_blocks", [], |row| {
                    row.get(0)
                })?;
        assert_eq!(blocked, 0);
        Ok(())
    }

    #[test]
    fn a_one_shot_drain_still_reports_the_refusal_after_running_the_rest() -> Result<()> {
        let mut queue = Queue::new()?;
        queue.hold("shares")?;
        queue.accept(&named("shares", 9))?;
        queue.accept(&named("other", 2))?;
        // drain() is this composition with a fresh Pacing: the rest of the tick
        // runs, then the first refusal is the result.
        let drained = queue.tick(&mut Pacing::default())?;
        assert_eq!(drained.completed.len(), 2);
        let error = drained
            .failure
            .or_else(|| drained.refused.into_iter().next().map(|wait| wait.error))
            .context("refusal")?;
        assert!(
            error
                .chain()
                .any(|cause| cause.to_string() == "budget_exhausted")
        );
        Ok(())
    }

    #[test]
    fn refused_work_is_not_retried_before_its_backoff_and_probes_one_at_a_time() -> Result<()> {
        let mut queue = Queue::new()?;
        queue.hold("shares")?;
        queue.accept(&named("shares", 10))?;
        let mut pacing = Pacing::default();
        queue.tick(&mut pacing)?;
        assert_eq!(queue.attempts(), 10);
        let mut due = queue.now()? + FIRST_PROBE_MS;
        // Before the hold falls due, no tick tries any of it.
        for _ in 0..4 {
            queue.advance(200);
            let drained = queue.tick(&mut pacing)?;
            assert!(drained.completed.is_empty() && drained.refused.is_empty());
        }
        assert_eq!(queue.attempts(), 10);
        // Each time it falls due exactly one waiting invocation probes the
        // account, and each failed probe doubles the delay up to its ceiling.
        let mut delay = FIRST_PROBE_MS;
        for probe in 1..=9 {
            queue.advance(u64::try_from(due - queue.now()? - 1)?);
            queue.tick(&mut pacing)?;
            assert_eq!(queue.attempts(), 9 + probe, "probe {probe} came early");
            queue.advance(1);
            let drained = queue.tick(&mut pacing)?;
            assert_eq!(queue.attempts(), 10 + probe, "probe {probe} missing");
            // A probe continues a wait: it is not reported as a new one.
            assert!(drained.refused.is_empty());
            delay = (delay * 2).min(LONGEST_PROBE_MS);
            due = queue.now()? + delay;
        }
        assert_eq!(delay, LONGEST_PROBE_MS);
        assert_eq!(queue.interruptions()?, 10);
        Ok(())
    }

    #[test]
    fn reconciling_the_held_reservation_runs_the_waiting_work() -> Result<()> {
        let mut queue = Queue::new()?;
        let held = queue.hold("shares")?;
        queue.accept(&named("shares", 10))?;
        let mut pacing = Pacing::default();
        queue.tick(&mut pacing)?;
        queue.advance(1_000);
        queue.tick(&mut pacing)?;
        assert_eq!(queue.pending()?, 10);
        queue.reconcile(&held)?;
        // The hold keeps its schedule; the next probe is admitted and releases
        // every invocation the same account held, within the tick's slots.
        queue.advance(2_000);
        let first = queue.tick(&mut pacing)?;
        assert_eq!(first.completed.len(), 8);
        let second = queue.tick(&mut pacing)?;
        assert_eq!(second.completed.len(), 2);
        assert_eq!(queue.pending()?, 0);
        assert!(pacing.waiting.is_empty() && pacing.holds.is_empty());
        Ok(())
    }

    #[test]
    fn one_held_account_never_holds_work_another_account_refused() -> Result<()> {
        let mut queue = Queue::new()?;
        queue.hold("shares")?;
        // A serial read slot is busy with an attempt still in flight.
        let now = queue.now()? / 1000;
        let busy = reservation("reads-busy", "reads-busy", now).context("busy")?;
        let tx = write(&mut queue.db)?;
        let in_flight = budget::reserve_in(&tx, &busy)?;
        tx.commit()?;
        queue.accept(&named("shares", 3))?;
        queue.accept(&named("reads", 3))?;
        let mut pacing = Pacing::default();
        assert_eq!(queue.tick(&mut pacing)?.refused.len(), 6);
        assert_eq!(pacing.holds.len(), 2);
        let tx = write(&mut queue.db)?;
        budget::settle_in(
            &tx,
            &in_flight,
            &Settlement::Known {
                actual: Consumption {
                    calls: 1,
                    ..Consumption::default()
                },
            },
        )?;
        tx.commit()?;
        queue.advance(1_000);
        let drained = queue.tick(&mut pacing)?;
        let mut completed: Vec<_> = drained.completed.iter().map(|done| &done.id).collect();
        completed.sort();
        assert_eq!(completed, named("reads", 3).iter().collect::<Vec<_>>());
        assert_eq!(queue.pending()?, 3);
        assert_eq!(
            pacing.holds.keys().cloned().collect::<Vec<_>>(),
            vec![pacing.waiting["shares-00"].clone()]
        );
        Ok(())
    }

    #[test]
    fn a_long_wait_audits_each_invocation_once_not_every_tick() -> Result<()> {
        let mut queue = Queue::new()?;
        queue.hold("shares")?;
        queue.accept(&named("shares", 10))?;
        queue.accept(&named("other", 1))?;
        let mut pacing = Pacing::default();
        // Ten minutes of the live 200ms command tick.
        for _ in 0..3_000 {
            queue.tick(&mut pacing)?;
            queue.advance(200);
        }
        // Without pacing this queue made 8 refused attempts, and audited 8
        // interruptions, on every tick.
        assert_eq!(queue.interruptions()?, 10);
        // Probes: 1, 2, 4, 8, 16, 32, then every 60 seconds.
        let probes = queue.attempts() - 11;
        assert!((14..=16).contains(&probes), "{probes} probes");
        assert_eq!(queue.pending()?, 10);
        // A restarted pump starts over: one more audited refusal per invocation,
        // then the same pacing.
        let mut restarted = Pacing::default();
        queue.tick(&mut restarted)?;
        assert_eq!(queue.interruptions()?, 20);
        queue.tick(&mut restarted)?;
        assert_eq!(queue.interruptions()?, 20);
        Ok(())
    }

    #[test]
    fn work_finished_elsewhere_stops_waiting() -> Result<()> {
        let mut queue = Queue::new()?;
        queue.hold("shares")?;
        queue.accept(&named("shares", 2))?;
        let mut pacing = Pacing::default();
        queue.tick(&mut pacing)?;
        assert_eq!(pacing.waiting.len(), 2);
        queue.db.execute(
            "UPDATE day2_invocations SET status='failure' WHERE id='shares-00'",
            [],
        )?;
        let tx = write(&mut queue.db)?;
        crate::authority_state::block_invocation(&tx, "shares-01", "authority_policy_changed")?;
        tx.commit()?;
        queue.tick(&mut pacing)?;
        assert!(pacing.waiting.is_empty() && pacing.holds.is_empty());
        Ok(())
    }

    #[test]
    fn only_a_reservation_refusal_waits_and_only_its_repeats_skip_the_audit() -> Result<()> {
        let mut queue = Queue::new()?;
        queue.hold("shares")?;
        let now = queue.now()? / 1000;
        let request = reservation("shares-00", "shares-00-attempt", now).context("request")?;
        let tx = write(&mut queue.db)?;
        let refused = budget::reserve_in(&tx, &request).unwrap_err();
        drop(tx);
        assert!(matches!(
            budget::wait(&refused),
            Some(budget::Wait::Account(_))
        ));
        assert!(store::audits_interruption(&refused, BudgetWait::New));
        assert!(!store::audits_interruption(
            &refused,
            BudgetWait::Continuing
        ));
        // A restored ledger refuses every reservation alike.
        let tx = write(&mut queue.db)?;
        budget::invalidate_restored(&tx)?;
        let restored = budget::reserve_in(&tx, &request).unwrap_err();
        drop(tx);
        assert_eq!(budget::wait(&restored), Some(budget::Wait::Ledger));
        assert!(!store::audits_interruption(
            &restored,
            BudgetWait::Continuing
        ));
        // The same codes after admission, such as a settlement the ledger
        // refuses once the provider was called, are no wait: always audited.
        let settlement = anyhow::Error::new(crate::error::Failure::BudgetUnavailable)
            .context("budget_restore_reconciliation_required");
        assert_eq!(budget::wait(&settlement), None);
        assert!(store::audits_interruption(
            &settlement,
            BudgetWait::Continuing
        ));
        let crashed = anyhow::Error::new(crate::error::Failure::WorkerCrashed);
        assert!(store::audits_interruption(&crashed, BudgetWait::Continuing));
        Ok(())
    }
}
