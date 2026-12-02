# Operator recovery boundary

Ambiguous external writes cannot be repaired by retrying blindly. Retain the
artifact-bound invocation evidence, identify whether the provider committed the
effect, and reconcile using the provider's admitted contract. Revocation prevents
new authority; it does not prove an already dispatched effect never happened.

## Work waiting on a budget

An exhausted or frozen budget does not block work, with one exception: a
cross-app send (`app.send.v1`) that an exhausted budget or grant limit refuses is blocked
(below), because it may not wait. Otherwise a reservation the budget ledger
refuses commits nothing, and the invocation stays pending and runnable until the
ledger admits it. The refusal is `budget_exhausted`, or `budget_unavailable` for
a frozen account, an installation budget with no allocation for the unit and
window, an unresolved overrun or a restored ledger. This holds for ordinary and
native storage alike: the refused SQL unit rolls back as a known result, so a
native owner keeps serving.

- **Waiting costs the queue nothing.** The command scheduler spends none of a
  tick's slots on refused work, so the work queued behind it still runs. A
  tick still tries at most four refusals per slot, 40 attempts in all for the
  command pump's 8 slots. The scheduler holds refused work per refusing
  account (the whole ledger, when that is what refused it) and probes the
  account with exponential backoff: after 1 second, then 2, 4 and so on up to
  every 60 seconds, it tries the waiting invocation it tried least recently, so
  work too large to fit never keeps smaller work from its turn. When the
  reservation a waiter waits on is admitted, everything that account held is
  released. The pacing lives in the serving process: a restart, or another
  worker, probes once more and changes no outcome.
- **One audit event per wait, per serving process.** The first refusal is
  recorded as an interrupted `execution_attempt`, and the server logs
  `command_budget_wait INVOCATION CODE` once. The same reservation refused again
  while the invocation waits is neither audited nor logged. A refusal of another
  reservation, because the invocation ran a step and was refused at a later
  one, starts a new wait. Each serving process keeps its own record, so a
  restart, or a second worker, audits a waiting invocation once more. A
  one-shot drain, such as the local development server's, still reports the
  refusal as its error after running the rest of the queue.
- **It still counts as pending work.** Waiting work counts toward the 1000
  runnable invocations an app may hold. At that limit a command that requests
  a child command fails with `active_invocation_budget`, so a schedule that
  queues work stops making progress. Waiting work also keeps a migration
  (`migration_requires_drained_invocations`) or an activation
  (`activation_precondition_failed`) from proceeding. Free the capacity first
  and let the work drain. A GKE `maintain activate` waits for work that drains
  on its own, but fails on work that does not (`activation_source_not_drained`,
  naming the count) before it stops anything; see
  [below](#gke-activation-waits-for-work-in-flight).

Capacity that an unknown provider outcome holds never comes back by itself: the
platform cannot tell whether the provider committed the write. An installation
administrator settles it after checking with the provider; an instance that names
none, such as a GKE serving instance without OAuth metadata, lets an
administrator in the app's policy do so instead. See
[RESOURCE-ENFORCEMENT.md](RESOURCE-ENFORCEMENT.md) (**Usage & spending capacity
→ Reconcile unknown usage**, or):

```
day2 platform resources reconcile-usage INSTANCE APP LOCAL_OPERATOR RECONCILIATION_JSON_FILE
```

On GKE, the same reconciliation runs with the app stopped, through `day2 platform
maintain reconcile-usage`, which confirms it against the reservation's quote.

The reconciliation frees the capacity. The scheduler's next probe of that
account comes within a minute; the first waiter that fits is admitted and
releases the rest. Under a serial budget, such as a Google Workspace share's,
any waiter fits. For a Google
Workspace share whose outcome was unknown, see
[GOOGLE-WORKSPACE.md](GOOGLE-WORKSPACE.md) for the proof to give. Resolve an
overrun with `day2 platform resources resolve-overruns`, and recover a restored
ledger as RESOURCE-ENFORCEMENT.md describes.

## Abandoning work that will never finish

Two kinds of pending invocation never finish on their own:

- **Blocked.** An authority change (a policy or binding change, an expired
  resource grant, the effect horizon) blocks pending work permanently, and so
  does an exhausted budget or grant limit on a cross-app send (`app.send.v1`),
  which may not wait. The invocation stays pending, never runs a business phase
  again, and only settles evidence for external attempts admitted before the
  block.
- **Orphaned request.** In an ordinary store with a non-rolling profile, a
  direct request admitted a query or a page load, and the serving process
  stopped before finishing it, for example when maintenance stopped the app
  mid-request. Only that request was running it: that scheduler resumes
  commands, never queries or pages, and a page load's identity is random, so no
  later request repeats it. It stays pending until the next migration abandons
  it (below); an operator does not. A rolling profile drains queries and pages
  too, so nothing there is orphaned; a native-storage app is not supported.

### A migration abandons its orphaned requests

Every activation of a new image migrates the store after the app stops:

```
day2 migration-apply INSTANCE APP TARGET PLAN_FILE LOCAL_OPERATOR
```

The migration holds the migration exclusion: the operation lease and the
exclusive serving lock, which no `day2-serve` (or runtime-pair executor) can
hold beside it. A request cut off by that stop, or by any earlier stop or crash,
is then provably over, so the migration abandons it itself instead of refusing
the store with `migration_requires_drained_invocations`:

- It abandons exactly the orphaned requests: pending, unblocked invocations
  that a direct request admitted (`trigger` `request`), of an operation the
  store's scheduler never resumes, in an ordinary non-rolling store. A command
  never qualifies: the scheduler resumes it, and a client may retry it under
  its key. Neither does work that a schedule, a command request, ingress, a
  delegation or a credential started.
- It abandons under `LOCAL_OPERATOR`, who must be an instance operator or a
  policy administrator when there is something to abandon
  (`recovery_operator_required`). A GKE maintenance session passes its request's
  operator, who already needs that standing to activate.
- The abandonments commit in the migration's own transaction. Work the
  scheduler finishes, such as an accepted command, must still drain first: the
  migration is then refused as before, and any refusal changes nothing.
  Replaying a recorded migration still abandons a request orphaned since, so
  its activation can proceed.
- Blocked work, including a blocked request, is left for an operator.
- Each one is recorded like an operator's, with cause `orphaned_request`, the
  operator as audit actor, `request_id` `migration:` plus the invocation id (a
  prefix operator requests may not use) and a reason saying no server held the
  store. `day2 migration-apply` lists their receipts under `abandoned`.
- The store must already hold `day2_abandonments`, which every runtime from
  `3a29178b` on creates.

GKE activation migrates a copy of the store before its confirmation and
journals that copy's list as `rehearsal-abandoned`, printing any it finds. The
copy taken once the app has stopped lists what the live migration will abandon;
the earlier copy taken while the source still serves also lists reads that
were then in flight and finished there.

### GKE activation waits for work in flight

Work the scheduler finishes is never abandoned, so GKE `day2 platform maintain
activate` waits for the serving source to finish it rather than failing at the
first snapshot that holds some, such as a schedule tick's commands:

- While the source serves, the session declines a rehearsal that the
  migration refuses with `migration_requires_drained_invocations`, journals it
  as `online-not-drained` with the work it held, and the recipe discards its
  copy and retakes it 15 seconds later. The count is the migration's own rule
  (`MigrationAbandons`): what the migration would not abandon, judged by the
  operations the store's activated (source) artifact resumes, never the
  target's; in a rolling store, which abandons nothing, every runnable
  invocation. A copy whose migration plan names another activated artifact
  than the request's fails at once (`activation_count_artifact_differs`). A refusal that rule counts no work in fails at once with
  `activation_drain_count_disagrees`. The session stops the source only after
  a snapshot the target admits, and only when neither an occurrence of a
  schedule the instance binds nor the catch-up a source offers on becoming
  Ready falls between that snapshot and the stop: otherwise it journals
  `online-schedule-ahead`, waits until that moment has passed, and retakes the
  snapshot, which then waits for that work.
- A backlog fails the activation before anything stops, with
  `activation_source_not_drained` naming the count and listing every
  snapshot's: a count that does not fall over three intervals in a row between
  snapshots, none spanning a schedule occurrence (four snapshots at least), or
  that outlasts 10 minutes of snapshots. Work waiting on a budget is such a
  backlog: free the capacity (above), let it drain, then rerun. Blocked work is
  never counted; it is left for `recovery-abandon`.
- Work that reaches the store between that snapshot and the stop, such as a
  command requested meanwhile, an occurrence a run in flight had deferred, or
  a tick of a schedule too frequent to step around, is found by the final
  rehearsal (`final-not-drained`). Before the confirmation and the fence, the
  session restores the source on its image exactly as a failed activation does
  (`restart`). Once the source's rollout is ready it removes its own
  superseded checkpoint copies, and the same run prepares again in a new
  session and journal, whose online snapshots wait for the source to finish
  that work; a source not ready within 300 seconds keeps them and ends the run
  (`activation_restart_source_not_ready`). Each restart repeats the stop's downtime, one
  to two minutes for a 700 MB store. The third session refuses instead, with
  `activation_source_not_drained_at_stop`, and the app restored.
- Each session journals separately. To recover a run that died, use the
  journal of the session that owns the activation checkpoint: the
  StatefulSet's `day2.dev/activation` annotation names it as `owner`
  (`<backup_dir>/<owner>.session.json`). A restarted session stays the owner,
  of a `restored` checkpoint, until the next session's preparation takes it
  over. Once `maintain recover` has claimed the checkpoint, `owner` is
  `recover-…`: rerun `recover` with the same journal, which the checkpoint's
  `pod` (`day2-maintenance-<session>`, lowercased) names.

`day2 activate` and `day2 platform authority activate` refuse while any
runnable work is pending (`activation_precondition_failed`), orphaned requests
included. GKE activation always migrates first. Elsewhere, run `day2
migration-plan` and `day2 migration-apply` onto the target before activating,
and the migration abandons them.

The lock is what keeps servers off the store, so this holds only for processes
that take it. `day2 serve-local`, `day2 invoke`, `day2 resume` and the local
development server do not: never migrate a store one of them is using.

### Abandoning blocked work

A local operator ends blocked work explicitly, as one list of up to 16
invocations:

```
day2 recovery-abandon INSTANCE APP LOCAL_OPERATOR REQUESTS_JSON
```

The operator must be an instance operator or an administrator in the app's
policy. Each request names `request_id` (the operator's idempotency key),
`invocation`, `expected_artifact` (the artifact that admitted it) and `reason`
(at most 200 bytes, no control characters). Each `request_id` and each
invocation appears once. Repeating a request returns its original receipt, with
cause `blocked`; reusing its `request_id` for a different request is refused.

- The list is all or nothing. One transaction decides every item, and one
  refusal leaves every listed invocation as it was.
- Only a pending, blocked invocation qualifies, including one admitted by an
  earlier artifact. Anything else is refused with
  `recovery_requires_blocked_invocation`, an orphaned request included: the
  next migration abandons it.
- An invocation is abandoned at most once.
- Each abandonment finishes the invocation as a failure (`invocation_abandoned`),
  appends a `day2_abandonments` row (operator, reason, the active authority
  stamp and policy, evidence, the request, and the receipt with its cause) and
  records a `recovery` audit event naming the operator. The reason stays in the
  abandonment row, not the event stream.
- A block row stays. Receipts, execution, duplicate requests and cross-app
  status report the abandonment (`invocation_abandoned`, or `refused` across
  apps) under their usual owner, authority and artifact checks; work from an
  artifact the runtime no longer serves still reads as `artifact_binding_changed`.
- A dispatch permit that has not started its provider call is refused. The
  provider was never called, so that attempt and its budget reservation settle as
  not dispatched. An attempt already in flight may finish; its result is recorded
  as evidence and never runs completion.
- The receipt classifies each claimed external effect: never admitted (no
  attempt), known result (the effect's result is recorded and its usage known),
  or unknown outcome (an attempt was admitted and the effect is unresolved, or
  its usage is unknown). Abandoning releases no budget: each reservation stays as
  the attempt left it. Reconcile unknown outcomes with the provider as above, and
  settle an unknown reservation's usage with `reconcile-usage` (on GKE, `day2
  platform maintain reconcile-usage`; see
  [resource enforcement](RESOURCE-ENFORCEMENT.md)). The
  receipt describes the moment of abandonment; a permit refused afterwards is
  recorded on its attempt.
- It never retries, never cascades to the command requests the invocation made
  (the receipt lists them) and never edits business rows.

Running blocked work again, as a fresh invocation or as the same run under current
authority, is not implemented.

On GKE, run it with the app stopped through `day2 platform maintain
recovery-abandon REQUEST_JSON_FILE` (see [deploy/gke](../deploy/gke/README.md),
"Maintenance"). The request file lists the requests under `abandon` and is checked
before anything stops. The session takes a verified backup, asks for a typed
`abandon` that names each invocation, runs `day2 recovery-abandon` in
the maintenance pod with the request's operator, then restores the app. After a
refusal or an interrupted session, rerun the same request file in a new session:
committed requests return their receipts, and a request changed in any field
under the same `request_id` is refused with `recovery_request_conflict`. The
store must already hold `day2_abandonments`, which every runtime from
`3a29178b` on creates, and the tooling image must be a build with this command,
which may be newer than the running app's.

The current runtime does not provide a universal operator command to rewrite
business workflow states. Company-specific recovery policies and runbooks belong
in the private application/instance repository. Do not bypass journals or edit
business tables to force a workflow to appear complete.

See [command execution and recovery](COMMAND-RUNTIME.md),
[secret lifecycle](RUNTIME-SECRET-LIFECYCLE.md) and
[release workflows](RELEASE-WORKFLOW.md) for implemented contracts.
