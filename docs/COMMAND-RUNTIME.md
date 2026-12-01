# Commands and queries with external dependencies

Applications register exactly two kinds of operations: `Api.command` and
`Api.query`. Reports is the executable reference. There is no application job,
queue, worker, retry or workflow definition. The current implementation is a
bounded local durable interpreter backed by SQLite; it does not start a Temporal
workflow for each command.

## Authoring contract

Each operation keeps its nominal request, handler, meaning, execution bounds and
verification together. `App.definition.operations` registers it once.

| Handler | Preparation | Decision | External effects | Completion |
| --- | --- | --- | --- | --- |
| `Handler.local(handle)` | None | `Context, Input -> Tx(Output)` or `Query(Output)` | None | None |
| `Handler.prepared(prepare, decide)` | `Context, Input -> Observe(Facts)` | `Context, Input, Facts -> Tx(Output)` or `Query(Output)` | None | None |
| `Handler.effects(prepare, decide, deliver, complete)` | `Observe(Facts)` | `Tx(Decision)` | `Decision -> Effects(Result)` | `Context, Input, Decision, Result -> Tx(Output)` |

These are typed specifications passed to the same `handler` field, not additional
operation kinds. Pure commands need no empty preparation or completion callbacks.
Effectful commands use explicit completion because their final result may depend
on provider results. A completion that has nothing to save uses `Tx.succeed`.

`Observe.local(Query.get(...))` and `Observe.and_then` support dependent read-only
preparation: read local IDs, query one capability, then use that result in another
read. `Observe` cannot contain a `Tx`. `Effects.and_then` supports dependent
external writes, including returning an earlier provider ID to a later call.
Neither preparation nor delivery exposes arbitrary HTTP, credentials, clocks,
files or processes. Typed capability packs are the integration boundary.

The transactional decision remains a **pure Tx program**, interpreted under one
local transaction. Current local reads and declared writes belong there; external
observations belong in preparation. This preserves read-your-writes and atomic
business invariants without pretending that independently observed external state
is part of a distributed snapshot. App edit declarations and prepared local reads
are checked again when that transaction starts. A stale preparation fails with a
conflict; a fresh business attempt needs a new invocation identity.

Reports demonstrates all three forms:

- [SubmitReport](../examples/reports/commands/submit/SubmitReport.roc) atomically
  creates a pending report and requests `Commands.analyze` with the observed row,
  captured revision and document. Retrying submission reuses both receipts.
- [AnalyzeReport](../examples/reports/commands/analyze/AnalyzeReport.roc) computes
  statistics outside the decision transaction, then updates only the captured
  revision and requests the notification command in that same transaction.
- [NotifyReady](../examples/reports/commands/notify/NotifyReady.roc) prepares the
  recipient, reads the ready report in its decision, sends an external notification
  and returns the receipt through private completion.
- [GetReport](../examples/reports/queries/detail/GetReport.roc) combines a local
  report with a prepared capability read of its notification status.

`Api.internal_command({ ..., execution: Api.edit(...) })` makes a command requestable through generated
`Commands` handles while excluding it from HTTP, forms, OpenAPI and MCP. There is
no public completion operation. Child requests require an authentic observation
from the current transaction and explicit instance-policy grants.

A command may create a supporting record in its decision and finish it in
completion. Declare `Api.create(Data.workflows)` together with
`Api.update_created(Data.workflows, [Api.field(Selectors.workflows_status)])`.
The handler continues to use `Tx.update` with the observed row revision. Native
append-only audit proves creation by this exact invocation in this installation;
worker observations cannot grant this permission. Rolled-back creates grant
nothing. A committed creation remains valid after restart, while stale revisions
still conflict if another command updates the row. Origin does not refresh CAS.

`Api.update_created` also works under `Api.current_state`, with the same origin
restriction. For `Api.edit`, it permits supporting models while the primary model
retains its exact input target. Captured child targets and current operator
authority remain enforced. An operator `Edit` policy intentionally allows only
its single target and forbids creates; this policy cannot authorize supporting
records. An operator `CurrentState` policy with explicit per-model grants can
authorize an application edit with these additional bounded effects.

## Invocation and completion

A parent command completes when **its own** contract completes. A successful
submit means the report and its analysis request committed. The analysis and
notification commands have their own outcomes. Reports' `ready` field expresses
the business state; provider attempts and delivery progress live in host tables.

HTTP callers can send `Prefer: respond-async` with the normal command request to
wait only for durable acceptance. The response is `202` with an invocation ID and
`Location: /api/invocations/{id}`. A normal command request executes immediately;
if external work remains it also returns `202`. `GET` on that status URL is
actor-scoped and checks current authority; it returns status, final result and
child-command receipts, never raw preparation or provider payloads. An HTTP
timeout is not cancellation. Retrying with the same idempotency key reuses the
invocation; changing the operation or payload under that key is rejected.

## Runtime implementation

The native worker stays pure. A sealed SDK lowers phase specifications into a
private pure callback when constructing the command or query definition. That
callback emits the transcript protocol. The supervisor enforces which instructions each phase may
request, independently of the Roc types. The platform stores:

1. Accepted input, actor, stable identity, ID seed and pinned artifact.
2. Command preparation observations, recorded after each bounded read.
3. Local business writes, child invocations and the effect continuation in one
   SQLite transaction.
4. Each external intent and result outside that transaction, using a stable
   capability invocation ID derived from scope, command ID and ordinal.
5. Private completion writes, audit and the final result in a fresh transaction.

Prepared facts and decisions are reconstructed by replaying the pinned pure code
against recorded observations. The runtime does not serialize closures or repeat
past database mutations. There is no checkpoint at every line. Query preparation
is ephemeral: a crash restarts its reads. Queries still retain the existing
completion/audit evidence, but get no durable preparation journal by default.

Local web serving owns the scheduler. It resumes accepted commands independently
of HTTP request capacity; multiple schedulers converge on transaction receipts and
provider idempotency. Work whose budget reservation the ledger refuses commits
nothing and waits, still pending and runnable. Only a cross-app send
(`app.send.v1`) refused by an exhausted budget or grant limit is blocked instead;
one refused by an unavailable budget waits like any other work. The scheduler spends no tick
slot on waiting work, holds it per refusing account and probes that account with
exponential backoff (1 second, doubling to 60), trying the waiter it tried least
recently, so one exhausted budget cannot starve the rest of the queue. A tick
still runs at most four refused attempts per slot, 40 workers in all for the
command pump's 8 slots. Each serving process audits only the first refusal of
each wait; see [OPERATOR-RECOVERY.md](OPERATOR-RECOVERY.md#work-waiting-on-a-budget).
The ordinary same-node rolling profile also drains accepted
queries interrupted before execution. The successor executes them under their
original admitted artifact, so a pending read cannot strand source work and
prevent rollout completion. Queries do not acquire command execution stripes:
their guarded read/completion transaction arbitrates duplicates without deferring
ordinary pages behind unrelated commands. Native storage keeps its command-only pump
and immutable declaration exclusion. Admission captures the active authority epoch and revision.
Every later phase requires that stamp in its database transaction. External
calls require a separate transactional dispatch admission, followed by the
provider call outside the business transaction. A changed stamp or binding blocks
further execution and does not become current again if identical grants are
restored. Already admitted calls may finish; settlement records their outcome
even after revocation without invoking application completion writes. Retries
require fresh admission, a distinct attempt identity and the original effect ID.
For the fixed native App database, a pathname or previously admitted Runtime is
not current storage permission. Each SQL unit borrows the actual enrolled owner
before open/recovery, retains it through its snapshot or FIFO transaction, checks
the same owner at commit, and closes the connection before known settlement.
Command selection, schedule cursors, journal compaction and ordinary execution
phases follow this rule even when their queries find no work. Immutable admitted
declarations can exclude an absent command pump before opening the database;
an earlier empty queue read cannot supply that exclusion.

OAuth's Pending and human consumers use their existing original owner for these
units. Intermediate writes do not finalize the original; the final consumer
commit does so once. SQL handles cannot escape into provider calls. A failed or
unknown commit, rollback, close, policy check or owner check refuses the unit;
another timer, callback or identical selection cannot rearm it. These guards
apply to trusted private Rust callbacks and do not claim hostile native-code
containment. Native-node and live-provider qualification remain separate from
these local ownership and replay controls. Fresh readiness subject lookups borrow
that same owner through a sealed reader; the reader cannot acquire Current,
return a SQL handle, or replace an original clock. Each subject snapshot closes
before edge/key-provider work or the final consumer continuation. Production
approval and credential fresh-owner purposes remain unavailable at this OAuth
receiver; only connect/disconnect and the existing registration handler are
mounted. Standalone ordinary-database approval adapters exist only in tests.

SQLite's authorizer gates statement preparation. A control denial blocks later
preparation and latches failure of the whole unit. A statement prepared before
that denial can still execute inside the trusted callback; the final barrier
refuses its result and requires rollback. A failed rollback remains unknown and
terminal. Callbacks retain query data until this barrier; applications receive
no raw SQL callback API. Internal budget savepoints use fixed commands on the
same connection, with a separate single-command guard that ends before the
accounting body runs.

Migration/activation requires runnable invocations to drain, including commands
whose local decision committed while external delivery remains incomplete.
Runnable means pending and not blocked by an authority change. Rollout
completion and abort wait for the same set on the artifact they retire. Blocked
work never runs again, so it holds neither; it stays pending against the
artifact that admitted it, which is kept for inspection, until an operator
abandons it.

There is no atomic commit across SQLite and an external service. Failure after
the decision commit retains those committed changes. Applications must model any
business compensation explicitly; retry and cancellation cannot undo delivery.

## Shared integrations and deterministic simulation

[`pf.Notifications`](../sdk/contracts/Notifications.roc) is the first reusable
capability pack. Its typed operations are recipient resolution, latest acceptance
status and send. [`capabilities.rs`](../crates/day2/src/capabilities.rs) owns the
semantic model and a durable local mailbox adapter in a separate SQLite file.
Any admitted app can use the same pack and model with explicit instance grants.
No Reports-specific behavior lives in this adapter.

[`pf.Carta`](CARTA.md) hands the application a complete immutable capture: an
explicitly seeded synthetic capture, or a live capture that `Carta.deliver`
collects completely when its resource has a live connection. The application
holds it in its own database, reads bounded ranges of individual stakeholder,
grant, vesting and exercise records locally, and releases it with an effect. Disposable verification
campaigns explicitly supply its shared synthetic model; ordinary runtimes without a
live connection remain unconfigured until a native operator seeds a capture.

The mailbox provides idempotent acceptance for a stable effect identity. Tests
interrupt execution **after provider acceptance but before recording its result**,
restart the runtime and verify one notification. A conformance overlay exercises
two dependent sends: the second consumes the first receipt. Replay uses recorded
observations and never contacts the adapter. Literal domain results, SQLite
rollback tests, authority probes and concurrent schedulers cover the other edges.
The seeded command campaign varies crashes across preparation, decision commit,
provider acceptance and completion. It compares final business and provider state
across schedules against literal domain expectations. Identical scenarios also
compare the complete logical journal, provider state and worker exchanges.
Generated schedules use a fixed proptest seed, shrinking and failure persistence.

The host-only [`Simulation`](../crates/day2/src/simulation.rs) supplies identity
entropy and logical audit time without modifying accepted invocations in SQL.
Entropy is derived per invocation; duplicate acceptance reuses its persisted seed.
Worker timeout/crash outcomes can be scheduled explicitly. Real process watchdogs
remain active; an unexpected adapter failure fails the simulation.

The runtime and simulator share external-effect `claim`, `perform` and `settle`
operations. Tests can hold two claimed effects, interleave provider calls, lose a
response, reverse settlement order, or change authority while a response is in
flight. Settlement preserves knowledge of an already performed effect; subsequent
work reauthorizes. These controls are Rust host interfaces, not app capabilities.

Every campaign saves its scenario before execution and checkpoints partial
evidence under a unique `artifacts/command-simulation/run-*/evidence.json` path.
Expected injected interruptions are typed; unexpected execution failures fail the
campaign. Errors and panics retain the latest evidence, and abrupt process loss
leaves the last persisted checkpoint. A successful rerun cannot overwrite it.

A Twilio, Slack, Linear or Snowflake pack must supply typed operations, an explicit
read/write classification, authority and resource bounds, error semantics, a real
adapter, and a shared deterministic model. Test its adapter against that contract,
then reuse the model in every app's simulation campaign. A simulator models the
admitted operations, not the provider's entire product. External reads are
classified by semantics; an HTTP method alone cannot establish read-only behavior.

Retry guarantees belong to each operation. A provider idempotency key or verified
reconciliation can resolve an acknowledgement loss. A provider lacking both must
retain an **unknown outcome** for reconciliation; the platform cannot manufacture
exactly-once delivery by writing an outbox row. Current executable packs include
the local mailbox, synthetic and live Carta captures, and the typed GoogleDirectory,
Linear and OperatorAlerts [People Ops providers](PEOPLE-PROVIDERS.md). These make
no live provider calls; mailbox or alert "accepted" does not mean delivered.
People Ops uses separate resource-scoped SQLite stores with stable effect ledgers,
immutable directory captures and typed partial-failure outcomes. Synthetic
deduplication does not establish retry safety for a future live adapter. Adding a
real provider is a separate adapter implementation. A recorded preparation error is
currently terminal for that invocation identity; fresh attempts can resume an
application checkpoint, but automatic provider read retries are not implemented.
A blocked invocation, including one that committed its application decision,
never resumes. A local operator can abandon it, finishing it as a failure and
fencing permits that have not started; running it again is not implemented. See
the concrete [operator recovery boundary](OPERATOR-RECOVERY.md).

## Rust enforcement boundaries

`LoadedArtifact` and `Runtime` have private fields and read-only accessors. Runtime
clones share admitted artifact metadata through `Arc`; editable manifests remain
separate records. File integrity, installation bindings and current authority are
still checked at use time. Transaction-only entry points require a SQLite
`Transaction` in their signatures.

Worker messages retain their existing wire representation and replay evidence.
The host decodes them into checked instruction, reply, outcome and phase enums
before interpretation. Pure phase transitions reject observation/mutation
crossings. Database-dependent authorization and revision checks remain inside the
transaction containing the mutation.

Expected host failures carry typed categories and stable codes. HTML, HTTP API
and MCP share one mapping; diagnostic context cannot change the status or public
code. Serialized application failures remain part of the admitted app contract.

## Current scope

This is a local spike with bounded execution: 32 preparation observations, 32
external effects, 64 total interpreter steps, 64 KiB observation results and eight
child requests per invocation. Native computation retains the worker timeout.
Every recorded observation counts as a step: preparation reads, local reads and
writes, child requests and effect results. A transaction that asks for a 65th
step fails with `transaction_step_budget`: the host rolls it back and records
that failure as the invocation's outcome, because replaying the same journal
would ask again. A command that loops over a page of rows must size the page to
fit the budget.
There is no HA scheduler, automatic worker classification, arbitrary hour-long
backfill, public cancellation API for the new engine, timers, external signals,
human approval waits or generic compensation engine yet. The SDK leaves room to
add those deliberately without introducing a second application job primitive.

The app job SDK, registry, dispatcher, storage runner and `background` instance
binding have been removed. Artifact format 14 contains only command/query bindings;
rebuild older app artifacts before using this runtime. Temporal remains an internal
adapter for the platform's source/build/release workflows. Full-workspace `xtask verify`
builds platform-owned relational, migration and HTTP fixtures and runs their ported
suites. Roc's application-contract glue crash currently prevents full acceptance;
see [verification coverage](VERIFICATION-COVERAGE.md). `xtask verify-reports` runs
the narrower Reports campaign, including the migrated command runtime suites.
