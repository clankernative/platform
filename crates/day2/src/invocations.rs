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
/// A tick makes at most `budget` attempts that the budget ledger does not
/// refuse, and up to `REFUSALS_PER_SLOT` refused attempts per slot besides, so
/// the command pump's 8 slots can run as many as 40 workers in one tick when a
/// burst of work is refused at once. A one-shot drain has no later tick to
/// wait for, so work the ledger refused is reported as its error once the rest
/// of the tick has run. Another failure is reported first.
pub fn drain(runtime: &Runtime, budget: usize) -> Result<Vec<Invocation>> {
    let drained = drain_paced(runtime, budget, &mut Pacing::default())?;
    if let Some(error) = drained
        .failure
        .or_else(|| drained.started.into_iter().next().map(|wait| wait.error))
    {
        return Err(error);
    }
    Ok(drained.completed)
}

/// Pending command work the budget ledger refused, held between the ticks of
/// one long-lived command pump.
///
/// A refused reservation commits nothing and leaves its invocation pending and
/// runnable: an exhausted budget is a wait, not a block (the store blocks only a
/// cross-app send). Trying it again on every tick would spend each tick on work
/// that cannot run, starve the work queued behind it and audit an interruption
/// each time. So the pump holds the work one account refused and probes that
/// account with exponential backoff. When the hold falls due, the waiter tried
/// least recently is tried again, so one that cannot fit never keeps one that
/// would from its turn; the admission of the reservation a waiter waits on
/// releases the rest. The state is process-local on purpose. It decides only
/// when work is tried again, never whether it may run, so a restart or a second
/// worker costs one more probe and changes no outcome.
#[derive(Default)]
pub(crate) struct Pacing {
    /// Each pending invocation the ledger refused, and what it refused.
    waiting: BTreeMap<String, Waiting>,
    /// When each refusing account, or the whole ledger, is next probed.
    holds: BTreeMap<crate::budget::Wait, Hold>,
    /// Attempts made so far, which orders the waiters each hold probes.
    attempts: u64,
}

struct Waiting {
    refused: crate::budget::Refused,
    /// When it was last tried, on the `attempts` count.
    tried: u64,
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
    /// The waiting invocations a tick skips at `now`: all a hold keeps, except
    /// the one waiter each due hold probes.
    fn held(&mut self, now: i64) -> Vec<String> {
        for hold in self.holds.values_mut() {
            // A wall clock stepped back never stretches a hold past the
            // longest delay.
            if hold.due_ms.saturating_sub(now) > LONGEST_PROBE_MS {
                hold.due_ms = now.saturating_add(LONGEST_PROBE_MS);
            }
        }
        let mut probes: BTreeMap<&crate::budget::Wait, (&str, u64)> = BTreeMap::new();
        for (id, waiting) in &self.waiting {
            let wait = &waiting.refused.wait;
            if self.holds.get(wait).is_some_and(|hold| hold.due_ms <= now) {
                let probe = probes.entry(wait).or_insert((id, waiting.tried));
                if waiting.tried < probe.1 {
                    *probe = (id, waiting.tried);
                }
            }
        }
        self.waiting
            .iter()
            .filter(|(id, waiting)| {
                let wait = &waiting.refused.wait;
                match self.holds.get(wait) {
                    None => false,
                    Some(hold) if hold.due_ms > now => true,
                    Some(_) => probes
                        .get(wait)
                        .is_none_or(|(probe, _)| *probe != id.as_str()),
                }
            })
            .map(|(id, _)| id.clone())
            .collect()
    }

    /// The reservation that last refused this invocation, while it waits.
    fn waiting_on(&self, id: &str) -> Option<String> {
        self.waiting
            .get(id)
            .map(|waiting| waiting.refused.reservation.clone())
    }

    /// Settle one attempt. `admitted` says the reservation this invocation
    /// waited on now exists: capacity came back for it, so its hold is released
    /// for every waiter. A due probe that proved nothing backs its hold off. A
    /// refusal returns whether it starts a new wait: anything but the same
    /// reservation refused again does.
    fn attempted(
        &mut self,
        id: &str,
        admitted: bool,
        refused: Option<crate::budget::Refused>,
        finished: bool,
        now: i64,
    ) -> bool {
        self.attempts = self.attempts.saturating_add(1);
        let previous = self.waiting.remove(id);
        if let Some(previous) = &previous {
            if admitted {
                self.holds.remove(&previous.refused.wait);
            } else if refused
                .as_ref()
                .is_none_or(|refused| refused.wait != previous.refused.wait)
            {
                self.back_off(&previous.refused.wait, now);
            }
        }
        let Some(refused) = refused else {
            // Still pending without reaching the ledger again: another worker
            // held it, or it failed before its step. It keeps waiting.
            if let Some(previous) = previous
                && !admitted
                && !finished
            {
                self.waiting.insert(
                    id.into(),
                    Waiting {
                        refused: previous.refused,
                        tried: self.attempts,
                    },
                );
            }
            return false;
        };
        let started = previous
            .as_ref()
            .is_none_or(|previous| previous.refused.reservation != refused.reservation);
        if self.holds.contains_key(&refused.wait) {
            // Refused sooner, work the hold did not yet keep simply joins it.
            self.back_off(&refused.wait, now);
        } else {
            self.holds.insert(
                refused.wait.clone(),
                Hold {
                    due_ms: now.saturating_add(FIRST_PROBE_MS),
                    delay_ms: FIRST_PROBE_MS,
                },
            );
        }
        self.waiting.insert(
            id.into(),
            Waiting {
                refused,
                tried: self.attempts,
            },
        );
        started
    }

    /// A due hold whose probe was refused, or proved nothing, waits longer.
    fn back_off(&mut self, wait: &crate::budget::Wait, now: i64) {
        if let Some(hold) = self.holds.get_mut(wait)
            && hold.due_ms <= now
        {
            hold.delay_ms = hold.delay_ms.saturating_mul(2).min(LONGEST_PROBE_MS);
            hold.due_ms = now.saturating_add(hold.delay_ms);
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
        let waited: BTreeSet<_> = self
            .waiting
            .values()
            .map(|waiting| waiting.refused.wait.clone())
            .collect();
        self.holds.retain(|wait, _| waited.contains(wait));
        Ok(())
    }
}

/// Whether the ledger now holds a reservation: one that refused a waiter and
/// has since been admitted.
fn reserved(connection: &Connection, reservation: &str) -> Result<bool> {
    Ok(connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM day2_budget_reservations WHERE id=?1)",
        [reservation],
        |row| row.get(0),
    )?)
}

/// What one tick did. Every failure still lets the rest of the tick run.
#[derive(Default)]
pub(crate) struct Drained {
    pub(crate) completed: Vec<Invocation>,
    /// Refusals that started a wait; a probe refused again starts none.
    pub(crate) started: Vec<StartedWait>,
    /// The first failure that is not a budget refusal.
    pub(crate) failure: Option<anyhow::Error>,
}

pub(crate) struct StartedWait {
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
            drained.started.extend(next.started);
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
    let contract = runtime.artifact().contract();
    scheduled_operation_names(&contract.operations, &contract.pages, runtime.rolling())
}

/// [`scheduled_operations`] of an artifact declaring `operations` and `pages`,
/// in a store that is `rolling` or not.
pub(crate) fn scheduled_operation_names(
    operations: &[crate::artifact::Operation],
    pages: &[crate::artifact::Page],
    rolling: bool,
) -> Vec<String> {
    operations
        .iter()
        .filter(|operation| operation.kind == "command" || (rolling && operation.kind == "query"))
        .map(|operation| operation.name.clone())
        .chain(
            pages
                .iter()
                .filter(|_| rolling)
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
    mut execute: impl FnMut(&str, BudgetWait<'_>) -> Result<Outcome>,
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
        let held = pacing.held(runtime.host().now_ms()?);
        let skipped: Vec<&str> = tried.iter().chain(&held).map(String::as_str).collect();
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
        let waiting_on = pacing.waiting_on(&id);
        let result = execute(
            &id,
            waiting_on
                .as_deref()
                .map_or(BudgetWait::New, |reservation| BudgetWait::Continuing {
                    reservation,
                }),
        );
        // Only the waited-on reservation's admission proves capacity came
        // back. A held execution lock, a blocked send or an abandoned
        // invocation also return, but prove nothing.
        let admitted = match &waiting_on {
            Some(reservation) => {
                runtime.sql_read(|connection| reserved(connection, reservation))?
            }
            None => false,
        };
        let now = runtime.host().now_ms()?;
        let outcome = match result {
            Ok(outcome) => outcome,
            Err(error) => {
                if let Some(refused) = crate::budget::refused(&error) {
                    refusals -= 1;
                    if pacing.attempted(&id, admitted, Some(refused), false, now) {
                        drained.started.push(StartedWait {
                            id: id.clone(),
                            error,
                        });
                    }
                } else {
                    slots -= 1;
                    pacing.attempted(&id, admitted, None, false, now);
                    drained.failure.get_or_insert(error);
                }
                tried.push(id);
                continue;
            }
        };
        slots -= 1;
        let finished = outcome.status != "pending";
        pacing.attempted(&id, admitted, None, finished, now);
        if finished {
            drained.completed.push(Invocation {
                id,
                parent,
                operation,
                status: outcome.status,
                error: outcome.error,
            });
        } else if continuing || (waiting_on.is_some() && !admitted) {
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
    /// test's: each step reserves on the ledger as a provider step would, so
    /// every refusal is the ledger's own, and it audits exactly as execution
    /// does. A refused step commits nothing; an admitted one settles.
    struct Queue {
        _root: tempfile::TempDir,
        runtime: Runtime,
        clock: Arc<VirtualClock>,
        db: Connection,
        attempts: BTreeMap<String, usize>,
        /// Steps each invocation has completed.
        progress: BTreeMap<String, usize>,
        /// Invocations whose execution lock another worker holds.
        locked: BTreeSet<String>,
    }

    fn serial() -> BudgetDefinition {
        BudgetDefinition {
            revision: 1,
            scope: BudgetScope::Connection,
            period_seconds: 60,
            limits: BudgetLimits {
                concurrency: Some(1),
                ..BudgetLimits::default()
            },
        }
    }

    fn ten_calls() -> BudgetDefinition {
        BudgetDefinition {
            revision: 1,
            scope: BudgetScope::Connection,
            period_seconds: 86_400,
            limits: BudgetLimits {
                calls: Some(10),
                ..BudgetLimits::default()
            },
        }
    }

    /// The steps work named `<kind>-NN` takes: the budget each reserves, its
    /// definition and the calls it quotes.
    fn steps(id: &str) -> Vec<(&'static str, BudgetDefinition, u64)> {
        match id.split_once('-').map_or(id, |(kind, _)| kind) {
            "shares" => vec![("shares", serial(), 1)],
            "reads" => vec![("reads", serial(), 1)],
            "big" => vec![("calls", ten_calls(), 5)],
            "small" => vec![("calls", ten_calls(), 1)],
            "multi" => vec![("reads", serial(), 1), ("shares", serial(), 1)],
            _ => Vec::new(),
        }
    }

    fn request(
        budget: &str,
        definition: BudgetDefinition,
        calls: u64,
        attempt: &str,
        root: &str,
        now: i64,
    ) -> ReservationRequest {
        ReservationRequest {
            id: attempt.into(),
            binding: "pacing-test".into(),
            context: BudgetContext {
                app: "app".into(),
                actor: "alice".into(),
                connection: "google_workspace/service-account".into(),
                invocation_root: root.into(),
                now,
            },
            budgets: BTreeMap::from([(budget.into(), definition)]),
            quote: Consumption {
                calls,
                bytes: 1,
                cost_microunits: 0,
                concurrency: 1,
            },
        }
    }

    /// The reservation step `step` of `id` asks for, the same on every try.
    fn step_request(id: &str, step: usize, now: i64) -> Result<ReservationRequest> {
        let (budget, definition, calls) = steps(id).into_iter().nth(step).context("step")?;
        Ok(request(
            budget,
            definition,
            calls,
            &format!("{id}-step{step}"),
            id,
            now,
        ))
    }

    fn known(calls: u64) -> Settlement {
        Settlement::Known {
            actual: Consumption {
                calls,
                bytes: 1,
                ..Consumption::default()
            },
        }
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
                progress: BTreeMap::new(),
                locked: BTreeSet::new(),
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

        /// Hold `calls` of a budget by an attempt whose outcome is unknown.
        fn hold(&mut self, budget: &str, calls: u64) -> Result<budget::Reservation> {
            let now = self.now()? / 1000;
            let definition = if budget == "calls" {
                ten_calls()
            } else {
                serial()
            };
            let attempt = format!("{budget}-held");
            let held = request(budget, definition, calls, &attempt, &attempt, now);
            let tx = write(&mut self.db)?;
            let reserved = budget::reserve_in(&tx, &held)?;
            budget::settle_in(&tx, &reserved, &Settlement::Unknown)?;
            tx.commit()?;
            Ok(reserved)
        }

        /// A serial slot of `budget` taken by an attempt still in flight.
        fn busy(&mut self, budget: &str) -> Result<budget::Reservation> {
            let now = self.now()? / 1000;
            let attempt = format!("{budget}-busy");
            let tx = write(&mut self.db)?;
            let reserved =
                budget::reserve_in(&tx, &request(budget, serial(), 1, &attempt, &attempt, now))?;
            tx.commit()?;
            Ok(reserved)
        }

        fn settle(&mut self, reservation: &budget::Reservation) -> Result<()> {
            let tx = write(&mut self.db)?;
            budget::settle_in(&tx, reservation, &known(1))?;
            tx.commit()?;
            Ok(())
        }

        fn reconcile(&mut self, held: &budget::Reservation, calls: u64) -> Result<()> {
            let tx = write(&mut self.db)?;
            budget::reconcile_usage_in(
                &tx,
                &crate::authority_state::LocalOperator::assert_local("operator")?,
                &budget::UsageReconciliation {
                    id: format!("reconcile-{}", held.id),
                    ledger_id: held.ledger_id.clone(),
                    reservation: held.id.clone(),
                    actual: Consumption {
                        calls,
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
                progress,
                locked,
                ..
            } = self;
            drain_with(runtime, 8, pacing, |id, wait| {
                *attempts.entry(id.into()).or_default() += 1;
                let pending = Outcome {
                    status: "pending".into(),
                    result: json!({"invocation_id":id}),
                    error: String::new(),
                };
                if locked.contains(id) {
                    return Ok(pending);
                }
                let now = runtime.host().now_ms()? / 1000;
                let done = progress.entry(id.into()).or_default();
                while *done < steps(id).len() {
                    let request = step_request(id, *done, now)?;
                    let tx = write(db)?;
                    match budget::reserve_in(&tx, &request) {
                        Ok(reserved) => {
                            budget::settle_in(&tx, &reserved, &known(request.quote.calls))?;
                            tx.commit()?;
                            *done += 1;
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
                db.execute(
                    "UPDATE day2_invocations SET status='success' WHERE id=?1",
                    [id],
                )?;
                Ok(Outcome {
                    status: "success".into(),
                    ..pending
                })
            })
        }

        fn attempts(&self) -> usize {
            self.attempts.values().sum()
        }

        fn interruptions(&self, id: &str) -> Result<i64> {
            Ok(self.db.query_row(
                "SELECT count(*) FROM day2_audit_events WHERE kind='execution_attempt' AND identity LIKE ?1",
                [id],
                |row| row.get(0),
            )?)
        }

        fn pending(&self) -> Result<Vec<String>> {
            Ok(self
                .db
                .prepare("SELECT id FROM day2_invocations WHERE status='pending' ORDER BY id")?
                .query_map([], |row| row.get(0))?
                .collect::<rusqlite::Result<_>>()?)
        }
    }

    fn named(prefix: &str, count: usize) -> Vec<String> {
        (0..count).map(|at| format!("{prefix}-{at:02}")).collect()
    }

    fn ids(drained: &Drained) -> Vec<String> {
        let mut completed: Vec<_> = drained
            .completed
            .iter()
            .map(|done| done.id.clone())
            .collect();
        completed.sort();
        completed
    }

    #[test]
    fn refused_work_spends_no_slot_so_the_work_queued_behind_it_runs() -> Result<()> {
        let mut queue = Queue::new()?;
        queue.hold("shares", 1)?;
        // More refused work at the head of the queue than the tick has slots.
        let refused = named("shares", 12);
        let others = named("other", 6);
        queue.accept(&refused)?;
        queue.accept(&others)?;
        let mut pacing = Pacing::default();
        let drained = queue.tick(&mut pacing)?;
        assert_eq!(ids(&drained), others);
        assert!(drained.failure.is_none());
        // Each refusal starts one wait, named once, and is the ledger's own.
        assert_eq!(
            drained
                .started
                .iter()
                .map(|wait| wait.id.clone())
                .collect::<Vec<_>>(),
            refused
        );
        for wait in &drained.started {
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
        assert_eq!(queue.pending()?, refused);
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
        queue.hold("shares", 1)?;
        queue.accept(&named("shares", 9))?;
        queue.accept(&named("other", 2))?;
        // drain() is this composition with a fresh Pacing: the rest of the tick
        // runs, then the first refusal is the result.
        let drained = queue.tick(&mut Pacing::default())?;
        assert_eq!(drained.completed.len(), 2);
        let error = drained
            .failure
            .or_else(|| drained.started.into_iter().next().map(|wait| wait.error))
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
        queue.hold("shares", 1)?;
        queue.accept(&named("shares", 10))?;
        let mut pacing = Pacing::default();
        queue.tick(&mut pacing)?;
        assert_eq!(queue.attempts(), 10);
        let mut due = queue.now()? + FIRST_PROBE_MS;
        // Before the hold falls due, no tick tries any of it.
        for _ in 0..4 {
            queue.advance(200);
            let drained = queue.tick(&mut pacing)?;
            assert!(drained.completed.is_empty() && drained.started.is_empty());
        }
        assert_eq!(queue.attempts(), 10);
        // Each time it falls due exactly one waiting invocation probes the
        // account, the one tried least recently, and each failed probe doubles
        // the delay up to its ceiling.
        let mut delay = FIRST_PROBE_MS;
        for probe in 1..=12 {
            queue.advance(u64::try_from(due - queue.now()? - 1)?);
            queue.tick(&mut pacing)?;
            assert_eq!(queue.attempts(), 9 + probe, "probe {probe} came early");
            queue.advance(1);
            let drained = queue.tick(&mut pacing)?;
            assert_eq!(queue.attempts(), 10 + probe, "probe {probe} missing");
            // A probe continues a wait: it is not reported as a new one.
            assert!(drained.started.is_empty());
            delay = (delay * 2).min(LONGEST_PROBE_MS);
            due = queue.now()? + delay;
        }
        assert_eq!(delay, LONGEST_PROBE_MS);
        // Rotation: the first ten probes tried each waiter once, in turn.
        assert!(queue.attempts.values().all(|tried| (2..=3).contains(tried)));
        assert_eq!(queue.interruptions("shares-%")?, 10);
        Ok(())
    }

    #[test]
    fn a_waiter_that_cannot_fit_never_keeps_a_smaller_one_from_running() -> Result<()> {
        let mut queue = Queue::new()?;
        // Ten calls, all held by an attempt whose outcome is unknown.
        let held = queue.hold("calls", 10)?;
        queue.accept(&named("big", 1))?;
        queue.accept(&named("small", 1))?;
        let mut pacing = Pacing::default();
        assert_eq!(queue.tick(&mut pacing)?.started.len(), 2);
        // The provider made 7 calls: 3 are free, not enough for big's 5.
        queue.reconcile(&held, 7)?;
        let mut completed = Vec::new();
        for _ in 0..4 {
            queue.advance(LONGEST_PROBE_MS.try_into()?);
            completed.extend(ids(&queue.tick(&mut pacing)?));
        }
        assert_eq!(completed, ["small-00"]);
        assert_eq!(queue.pending()?, ["big-00"]);
        // Each waited once; neither probe started another wait.
        assert_eq!(queue.interruptions("big-00")?, 1);
        assert_eq!(queue.interruptions("small-00")?, 1);
        Ok(())
    }

    #[test]
    fn reconciling_the_held_reservation_runs_the_waiting_work() -> Result<()> {
        let mut queue = Queue::new()?;
        let held = queue.hold("shares", 1)?;
        queue.accept(&named("shares", 10))?;
        let mut pacing = Pacing::default();
        queue.tick(&mut pacing)?;
        queue.advance(1_000);
        queue.tick(&mut pacing)?;
        assert_eq!(queue.pending()?.len(), 10);
        queue.reconcile(&held, 1)?;
        // The hold keeps its schedule; the next probe is admitted and releases
        // every invocation the same account held, within the tick's slots.
        queue.advance(2_000);
        let first = queue.tick(&mut pacing)?;
        assert_eq!(first.completed.len(), 8);
        let second = queue.tick(&mut pacing)?;
        assert_eq!(second.completed.len(), 2);
        assert!(queue.pending()?.is_empty());
        assert!(pacing.waiting.is_empty() && pacing.holds.is_empty());
        assert_eq!(queue.interruptions("shares-%")?, 10);
        Ok(())
    }

    #[test]
    fn one_held_account_never_holds_work_another_account_refused() -> Result<()> {
        let mut queue = Queue::new()?;
        queue.hold("shares", 1)?;
        let in_flight = queue.busy("reads")?;
        queue.accept(&named("shares", 3))?;
        queue.accept(&named("reads", 3))?;
        let mut pacing = Pacing::default();
        assert_eq!(queue.tick(&mut pacing)?.started.len(), 6);
        assert_eq!(pacing.holds.len(), 2);
        queue.settle(&in_flight)?;
        queue.advance(1_000);
        let drained = queue.tick(&mut pacing)?;
        assert_eq!(ids(&drained), named("reads", 3));
        assert_eq!(queue.pending()?, named("shares", 3));
        assert_eq!(
            pacing.holds.keys().cloned().collect::<Vec<_>>(),
            vec![pacing.waiting["shares-00"].refused.wait.clone()]
        );
        Ok(())
    }

    #[test]
    fn a_later_step_refused_after_an_admitted_probe_starts_a_new_wait() -> Result<()> {
        let mut queue = Queue::new()?;
        queue.hold("shares", 1)?;
        let in_flight = queue.busy("reads")?;
        queue.accept(&named("multi", 1))?;
        let mut pacing = Pacing::default();
        assert_eq!(queue.tick(&mut pacing)?.started.len(), 1);
        assert_eq!(queue.interruptions("multi-00")?, 1);
        queue.settle(&in_flight)?;
        queue.advance(1_000);
        // The probe's first step is admitted; its second is refused on another
        // account. That is a new wait, audited and reported as one.
        let drained = queue.tick(&mut pacing)?;
        assert_eq!(drained.started.len(), 1);
        assert_eq!(
            drained.started[0].error.to_string(),
            "budget_exhausted:shares:concurrency"
        );
        assert_eq!(queue.interruptions("multi-00")?, 2);
        assert_eq!(
            pacing.waiting["multi-00"].refused.reservation,
            "multi-00-step1"
        );
        assert_eq!(pacing.holds.len(), 1);
        // The same step refused again continues that wait.
        queue.advance(1_000);
        assert!(queue.tick(&mut pacing)?.started.is_empty());
        assert_eq!(queue.interruptions("multi-00")?, 2);
        Ok(())
    }

    #[test]
    fn only_the_waited_reservation_admitted_releases_a_hold() -> Result<()> {
        let mut queue = Queue::new()?;
        queue.hold("shares", 1)?;
        queue.accept(&named("shares", 3))?;
        let mut pacing = Pacing::default();
        queue.tick(&mut pacing)?;
        // The probe returns pending because another worker holds its lock. That
        // proves no capacity: the hold stays, backed off, and keeps the rest.
        queue.locked.insert("shares-00".into());
        queue.advance(1_000);
        queue.tick(&mut pacing)?;
        assert_eq!(queue.attempts(), 4);
        assert_eq!(pacing.waiting.len(), 3);
        queue.advance(1_999);
        queue.tick(&mut pacing)?;
        assert_eq!(queue.attempts(), 4);
        // Blocked or abandoned elsewhere, a waiter stops waiting.
        let tx = write(&mut queue.db)?;
        crate::authority_state::block_invocation(&tx, "shares-01", "authority_policy_changed")?;
        tx.commit()?;
        queue.tick(&mut pacing)?;
        assert!(!pacing.waiting.contains_key("shares-01"));
        Ok(())
    }

    #[test]
    fn a_wall_clock_stepped_back_never_stretches_a_hold() -> Result<()> {
        let mut queue = Queue::new()?;
        queue.hold("shares", 1)?;
        queue.accept(&named("shares", 1))?;
        let mut pacing = Pacing::default();
        queue.tick(&mut pacing)?;
        queue.clock.0.lock().unwrap().0 -= Duration::from_secs(3_600);
        queue.tick(&mut pacing)?;
        assert_eq!(queue.attempts(), 1);
        queue.advance(LONGEST_PROBE_MS.try_into()?);
        queue.tick(&mut pacing)?;
        assert_eq!(queue.attempts(), 2);
        Ok(())
    }

    #[test]
    fn a_long_wait_audits_each_invocation_once_not_every_tick() -> Result<()> {
        let mut queue = Queue::new()?;
        queue.hold("shares", 1)?;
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
        assert_eq!(queue.interruptions("shares-%")?, 10);
        // Probes: 1, 2, 4, 8, 16, 32, then every 60 seconds.
        let probes = queue.attempts() - 11;
        assert!((14..=16).contains(&probes), "{probes} probes");
        assert_eq!(queue.pending()?.len(), 10);
        // A restarted pump starts over: one more audited refusal per invocation,
        // then the same pacing.
        let mut restarted = Pacing::default();
        queue.tick(&mut restarted)?;
        assert_eq!(queue.interruptions("shares-%")?, 20);
        queue.tick(&mut restarted)?;
        assert_eq!(queue.interruptions("shares-%")?, 20);
        Ok(())
    }

    #[test]
    fn work_finished_elsewhere_stops_waiting() -> Result<()> {
        let mut queue = Queue::new()?;
        queue.hold("shares", 1)?;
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
        queue.hold("shares", 1)?;
        let now = queue.now()? / 1000;
        let step = step_request("shares-00", 0, now)?;
        let tx = write(&mut queue.db)?;
        let refused = budget::reserve_in(&tx, &step).unwrap_err();
        // An installation budget without an allocation waits on its own
        // budget, unit and window, not on the whole ledger.
        let mut unallocated = step.clone();
        unallocated.budgets = BTreeMap::from([(
            "pool".into(),
            BudgetDefinition {
                scope: BudgetScope::Installation,
                ..serial()
            },
        )]);
        let unfunded = budget::reserve_in(&tx, &unallocated).unwrap_err();
        unallocated.budgets = BTreeMap::from([(
            "other-pool".into(),
            BudgetDefinition {
                scope: BudgetScope::Installation,
                ..serial()
            },
        )]);
        let other_unfunded = budget::reserve_in(&tx, &unallocated).unwrap_err();
        drop(tx);
        let found = budget::refused(&refused).context("refused")?;
        assert_eq!(found.reservation, "shares-00-step0");
        assert!(matches!(found.wait, budget::Wait::Account(_)));
        let unfunded = budget::refused(&unfunded).context("unfunded")?;
        assert!(matches!(unfunded.wait, budget::Wait::Account(_)));
        assert_ne!(
            Some(unfunded.wait),
            budget::refused(&other_unfunded).map(|refused| refused.wait)
        );
        assert!(store::audits_interruption(&refused, BudgetWait::New));
        assert!(!store::audits_interruption(
            &refused,
            BudgetWait::Continuing {
                reservation: "shares-00-step0"
            }
        ));
        // Another reservation refused, at a later step, is a new wait.
        assert!(store::audits_interruption(
            &refused,
            BudgetWait::Continuing {
                reservation: "shares-00-step1"
            }
        ));
        // A restored ledger refuses every reservation alike.
        let tx = write(&mut queue.db)?;
        budget::invalidate_restored(&tx)?;
        let restored = budget::reserve_in(&tx, &step).unwrap_err();
        drop(tx);
        assert_eq!(
            budget::refused(&restored).map(|refused| refused.wait),
            Some(budget::Wait::Ledger)
        );
        // The same codes after admission, such as a settlement the ledger
        // refuses once the provider was called, are no refusal: always audited.
        let settlement = anyhow::Error::new(crate::error::Failure::BudgetUnavailable)
            .context("budget_restore_reconciliation_required");
        assert_eq!(budget::refused(&settlement), None);
        assert!(store::audits_interruption(
            &settlement,
            BudgetWait::Continuing {
                reservation: "shares-00-step0"
            }
        ));
        let crashed = anyhow::Error::new(crate::error::Failure::WorkerCrashed);
        assert!(store::audits_interruption(&crashed, BudgetWait::New));
        Ok(())
    }

    /// The simulator's clock and ports, with the App's runtime SQL run under a
    /// simulated native owner that latches refused, as a real one does.
    struct NativeOwner(Arc<crate::oauth::simulation::World>);

    impl crate::oauth::effects::Hooks for NativeOwner {
        fn domain(&self) -> u64 {
            crate::oauth::effects::Hooks::domain(self.0.as_ref())
        }

        fn wall_time(&self) -> Result<i64> {
            crate::oauth::effects::Hooks::wall_time(self.0.as_ref())
        }

        fn monotonic(&self) -> Duration {
            crate::oauth::effects::Hooks::monotonic(self.0.as_ref())
        }

        fn fill(&self, bytes: &mut [u8]) -> Result<()> {
            crate::oauth::effects::Hooks::fill(self.0.as_ref(), bytes)
        }

        fn send(
            &self,
            request: reqwest::blocking::Request,
        ) -> Result<crate::oauth::effects::Response> {
            crate::oauth::effects::Hooks::send(self.0.as_ref(), request)
        }

        fn provider_observation(
            &self,
            data: crate::oauth::shell_oidc::ProviderObservationData,
        ) -> Result<()> {
            crate::oauth::effects::Hooks::provider_observation(self.0.as_ref(), data)
        }

        fn simulate_runtime_owner(&self) -> bool {
            true
        }
    }

    #[test]
    fn a_refusal_ends_its_native_sql_unit_rolled_back_so_the_owner_keeps_serving() -> Result<()> {
        let mut queue = Queue::new()?;
        queue.hold("shares", 1)?;
        queue.accept(&named("shares", 1))?;
        queue
            .db
            .execute_batch("CREATE TABLE pacing_probe(value INTEGER NOT NULL) STRICT")?;
        let step = step_request("shares-00", 0, queue.now()? / 1000)?;
        let mut parts = queue.runtime.scope().split('/').map(str::to_owned);
        let scope = day2_capabilities::security_epoch::AuthorityScope {
            installation: parts.next().context("installation")?.try_into()?,
            environment: parts.next().context("environment")?.try_into()?,
            app: parts.next().context("app")?.try_into()?,
        };
        let runtime = &queue.runtime;
        let owner = Arc::new(NativeOwner(crate::oauth::simulation::World::new(62_517)));
        crate::oauth::effects::scope(owner, || -> Result<()> {
            crate::oauth::native_management::fixtures::select_app_scope(&scope)?;
            let refused = runtime
                .sql_admit(|tx| {
                    tx.execute("INSERT INTO pacing_probe VALUES(1)", [])?;
                    budget::reserve_in(tx, &step)
                })
                .unwrap_err();
            assert_eq!(
                budget::refused(&refused).context("refusal")?.reservation,
                "shares-00-step0"
            );
            // The unit rolled back as a known result, and the owner still
            // serves: the mandatory interruption audit commits after it.
            let probes: i64 = runtime.sql_read(|db| {
                Ok(db.query_row("SELECT count(*) FROM pacing_probe", [], |row| row.get(0))?)
            })?;
            assert_eq!(probes, 0);
            runtime.audit_execution_interruption("shares-00")?;
            // Raised inside the unit, the same refusal ends it unknown, which
            // refuses the owner for good: nothing later can even be audited.
            assert!(
                runtime
                    .sql_write(|tx| budget::reserve_in(tx, &step).map(|_| ()))
                    .is_err()
            );
            assert!(runtime.audit_execution_interruption("shares-00").is_err());
            Ok(())
        })?;
        assert_eq!(queue.interruptions("shares-00")?, 1);
        Ok(())
    }

    /// The real execution path, on the admitted Reports artifact: the notify
    /// command's first capability read is refused by a serial budget that an
    /// unknown outcome holds.
    #[test]
    fn a_reports_refusal_waits_through_real_execution_and_is_audited_once() -> Result<()> {
        let Some(artifact) =
            std::env::var_os("DAY2_TEST_REPORTS_ARTIFACT").map(std::path::PathBuf::from)
        else {
            eprintln!(
                "skipping the real Reports budget wait; set DAY2_TEST_REPORTS_ARTIFACT to an admitted Reports artifact directory"
            );
            return Ok(());
        };
        let directory = tempfile::tempdir()?;
        let policy_json: serde_json::Value = serde_json::from_str(include_str!(
            "../../../fixtures/authority-policies/reports.json"
        ))?;
        let policy: Policy = serde_json::from_value(policy_json.clone())?;
        let (mut resources, resource_policies) = crate::development::local_resource_fixture(
            "reports",
            &policy,
            Some(day2_capabilities::resources::TopicScope::Any),
            None,
        )?;
        let notify_serial = BudgetDefinition {
            scope: BudgetScope::App,
            ..serial()
        };
        let notify = resource_policies
            .iter()
            .find(|attachment| attachment.operation == "reports.notify")
            .context("notify binding")?;
        for slot in resources
            .policies
            .get_mut(&notify.policy.id)
            .context("notify policy")?
            .slots
            .values_mut()
        {
            slot.budgets.push(day2_capabilities::resources::VersionRef {
                id: "notify-serial".into(),
                revision: 1,
            });
        }
        resources
            .budgets
            .insert("notify-serial".into(), notify_serial.clone());
        let instance = directory.path().join("instance.json");
        std::fs::write(
            &instance,
            serde_json::to_vec(&json!({"installation":"pacingco","environment":"test",
                "resources":resources,"apps":{"reports":{"artifact":artifact,"readers":["viewer"],
                "writers":["alice","bob","admin"],"authority":policy_json,
                "resource_policies":resource_policies}}}))?,
        )?;
        let clock = Arc::new(VirtualClock(Mutex::new((
            Duration::from_secs(1_000_000),
            Duration::ZERO,
        ))));
        let runtime = Runtime::load(&instance, "reports")?.with_inputs(Inputs {
            clock: clock.clone(),
            ..Inputs::default()
        });
        runtime.initialize()?;
        let advance = |seconds| clock.0.lock().unwrap().0 += Duration::from_secs(seconds);
        // The same App-scoped account the notify's reservations charge.
        let mut holding = request(
            "notify-serial",
            notify_serial,
            1,
            "notify-held",
            "notify-held",
            runtime.host().now_ms()? / 1000,
        );
        holding.context.app = runtime.app().into();
        let mut db = store::open(runtime.db())?;
        let tx = write(&mut db)?;
        let held = budget::reserve_in(&tx, &holding)?;
        budget::settle_in(&tx, &held, &Settlement::Unknown)?;
        tx.commit()?;
        let submit = |id: &str| {
            runtime.invoke(
                "reports.submit",
                "alice",
                id,
                &json!({"title":"Quarterly report","text":"first line\nsecond line"}),
                100,
                store::Fault::None,
            )
        };
        let notifies = |db: &Connection| -> Result<Vec<(String, String)>> {
            Ok(db
                .prepare("SELECT id,status FROM day2_invocations WHERE operation='reports.notify' ORDER BY rowid")?
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?)
        };
        // Interrupted attempts only: a successful one is audited too.
        let audits = |db: &Connection, id: &str| -> Result<i64> {
            Ok(db.query_row(
                "SELECT count(*) FROM day2_audit_events
                 WHERE kind='execution_attempt' AND outcome='interrupted' AND identity=?1",
                [id],
                |row| row.get(0),
            )?)
        };
        for id in ["first", "second"] {
            submit(id)?;
        }
        let mut pacing = Pacing::default();
        let drained = drain_paced(&runtime, 8, &mut pacing)?;
        assert!(drained.failure.is_none());
        // The analyses ran; each notify's refusal came back through the real
        // execution chain with its reservation, and started one wait.
        assert_eq!(
            drained
                .completed
                .iter()
                .filter(|done| done.operation == "reports.analyze")
                .count(),
            2
        );
        assert_eq!(drained.started.len(), 2);
        for wait in &drained.started {
            let refused = budget::refused(&wait.error).context("refusal lost")?;
            assert!(matches!(refused.wait, budget::Wait::Account(_)));
            assert!(
                wait.error
                    .chain()
                    .any(|cause| cause.to_string() == "budget_exhausted:notify-serial:concurrency")
            );
        }
        let waiting = notifies(&db)?;
        assert_eq!(waiting.len(), 2);
        for (id, status) in &waiting {
            assert_eq!(status, "pending");
            assert!(!crate::authority_state::is_blocked(&db, id)?);
            assert_eq!(audits(&db, id)?, 1);
        }
        // A probe refused again is not audited again.
        advance(1);
        assert!(drain_paced(&runtime, 8, &mut pacing)?.started.is_empty());
        for (id, _) in &waiting {
            assert_eq!(audits(&db, id)?, 1);
        }
        // Other work runs while they wait.
        submit("third")?;
        let drained = drain_paced(&runtime, 8, &mut pacing)?;
        assert!(
            drained
                .completed
                .iter()
                .any(|done| done.operation == "reports.analyze")
        );
        assert_eq!(drained.started.len(), 1);
        // Reconciling the unknown outcome frees the slot; the next probe is
        // admitted, and every waiting notify runs to completion.
        let tx = write(&mut db)?;
        budget::reconcile_usage_in(
            &tx,
            &crate::authority_state::LocalOperator::assert_local("operator")?,
            &budget::UsageReconciliation {
                id: "reconcile-notify".into(),
                ledger_id: held.ledger_id.clone(),
                reservation: held.id.clone(),
                actual: Consumption {
                    calls: 1,
                    bytes: 1,
                    ..Consumption::default()
                },
                reason: "The provider recorded no delivery".into(),
                proof: "notification-mailbox-empty".into(),
            },
        )?;
        tx.commit()?;
        for _ in 0..8 {
            advance(60);
            drain_paced(&runtime, 8, &mut pacing)?;
            if notifies(&db)?.iter().all(|(_, status)| status != "pending") {
                break;
            }
        }
        let finished = notifies(&db)?;
        assert_eq!(finished.len(), 3);
        for (id, status) in &finished {
            assert_eq!(status, "success", "{id}");
            assert_eq!(audits(&db, id)?, 1);
        }
        Ok(())
    }
}
