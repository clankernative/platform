# Host-Enforced Authority

The company instance approves authority independently of the Roc application.
The host checks that approval against the compiled contracts, then enforces it
before returning storage observations or committing writes. A handler omitting
an ownership or caller-version comparison does not remove these guards.

This is a bounded owner/admin edit contract, not a general policy language or a
proof of arbitrary business correctness. See `crates/day2/src/authority.rs` and
`crates/day2/src/store.rs` for the policy and transaction interpreter.

## Ownership And Admission

Each `instance.json` app binding prepares a desired `authority` object, or the
`rendered_authority` that activation renders one from. The
active authorization document lives in the app SQLite database and changes only
through explicit operator activation. Editing the file does not change live grants.
Existing `readers`
and `writers` remain an outer membership gate: writers can be considered for
commands and queries; readers only for queries. Either may admit everyone at the
installation's verified domain ([below](#everyone-at-the-verified-domain)). Passing that gate is insufficient.
The named operation must also explicitly grant the actor in its authority policy.
Managed client keys have an explicit `credential_client:<family-id>` membership
selector for readers, writers and operation actors. It matches only a verified
`client/<family-id>/<stable-id>` principal, never a human email or the credential's
creator. The selector is not itself a principal or an administrator. See
[managed API admission](CREDENTIALS.md#managed-api-admission) for frozen grants
and durable invocation checks.
The platform audit viewer, audit APIs and audit CLI commands are available only
to the enabled app policy's `admins` or `org_admins`. Membership and operation grants
cannot extend that access. Apps may expose their own history through a query
using `Audit.history`, with the query's ordinary operation authority deciding
its audience; see [SDK-CAPABILITIES.md](SDK-CAPABILITIES.md).

The local [app owner CLI](APP-OWNERS.md) can inspect and change the active owner
list with installation-operator authorization, expected stamps and retry receipts.
Audit and the reserved secret-read/snapshot-download permission boundaries share
the same transaction-bound owner guard. Secret values and owner-facing snapshot
export endpoints are separate work.

The former `auditors` instance key is retired: empty lists are accepted and
omitted on serialization; nonempty lists are rejected with migration guidance.
Existing activated documents and backup manifests containing the key still load,
ignore its contents, and serialize without it. Former auditors gain no owner
rights automatically. Local development actors own their disposable app.

An absent policy denies invocations, including for legacy artifacts. The host
does not derive a broad policy from old membership lists or operation names.
Loading an older artifact is not permission to execute it. Existing installation
files and databases are not automatically changed.

Policy version 1 contains:

- `admins`: actor identities that may bypass an owner row predicate, not all
  other checks.
- `org_admins`: approved individual addresses at the verified hosted domain.
  They have the same app permissions and row scope as owners. Their role is
  activated with authority and stays separate from the app's owner list.
- `operations`: an exact entry for every compiled operation, with allowed
  `actors`, an explicit execution `mode`, and per-model grants. An empty actor
  list is an explicit denial; an omitted operation makes the policy incomplete.
- `constraints`: per-model text-field rules enforced by the host on writes.
- `delegations`: named rules permitting an authenticated requester to act for a
  target on explicitly named authentication paths; absent means no impersonation.

Unknown operations, models, fields, incompatible modes and invalid precondition
mappings fail validation. Every nominal text model field requires an explicit
host constraint. Plain text fields may also declare one. The policy is validated
when loading the runtime and on fresh authorization against its pinned artifact.
The company owns who is granted. An application never names a person, a domain
or an installation identity, and never grants itself anything. A binding states
its policy in one of two ways:

- **Rendered.** `rendered_authority` names only the app's administrators, and
  activation renders every other grant and the membership from the declarations
  in the artifact being activated. See [rendered authority](#rendered-authority).
  The GKE app root (`deploy/gke/stacks/day2-app`) binds every app this way and
  offers no other form.
- **Explicit.** An `authority` policy beside `readers` and `writers`, which the
  operator writes in full. Local development, conformance fixtures and the
  platform's own tests use it.

For example, this entry belongs under `authority.operations`:

```json
{
  "links.edit": {
    "actors": ["alice", "bob", "admin"],
    "mode": {
      "kind": "edit",
      "model": "links",
      "id_field": "link_id",
      "version_field": "expected_version"
    },
    "models": {
      "links": {
        "read": true,
        "update_fields": ["title"],
        "rows": {"kind": "owner_or_admin", "field": "owner"}
      }
    }
  }
}
```

For the same policy, `admins` can contain `admin`, and `constraints` contains:

```json
{
  "links": {
    "title": {"nonempty": true, "max_bytes": 200}
  }
}
```

These are policy excerpts, not a complete installation file. The remaining
compiled operations also need explicit entries. See the conformance policies in
[owned-links.json](../fixtures/authority-policies/owned-links.json) and
[relational-conformance.json](../fixtures/authority-policies/relational-conformance.json),
and their use in `crates/day2/tests/owned_web.rs`,
`crates/day2/tests/owned_runtime.rs`, and `crates/day2/tests/runtime.rs`.

A [redirect route](WEB.md#redirect-routes) grants nothing of its own. Following
one invokes its bound command as the admitted person, so that person needs the
command's ordinary entry, and its model grants bound what the visit may write:
the redirect conformance test grants `go.visit` only `"update_fields": ["visits"]`.
A person admitted to the app but not granted the command receives 403, and the
refused attempt is audited like any other.

### Rendered authority

An app binding that names its administrators and nothing else gets an
authority rendered from its artifact:

```json
{"artifact": "artifacts/…", "readers": [], "writers": [],
  "rendered_authority": {"admins": ["ada@example.com", "ci@project.iam.gserviceaccount.com"],
                         "org_admins": ["it@example.com"]}}
```

`authority` is left out and `readers` and `writers` are empty. The installation
must declare its identity provider, and every person among the admins must be
at its hosted domain, as [`day2 platform owners add`](APP-OWNERS.md) requires;
at least one must be a person. A service account may join them as an
administrator. Wherever the app's authority is resolved — first start, release
activation, a rollout's target, a migration — `crate::authority_render` renders
the rest from the [declarations](APP-CONTRACT.md#audiences) in that exact
artifact, so the policy always names that build's operations and nothing is
regenerated by hand:

| Declared | Rendered |
| --- | --- |
| `audience: Employees` | actors `domain:<hosted_domain>` |
| `audience: Owners` | actors [`owners`](#the-apps-owners) |
| `audience: Closed` | no actors |
| internal command | the actors of every operation that requests it, followed through further requests, plus the actor bound to each schedule and endpoint that runs it; none if nothing reaches it |
| request effects | `commands` |
| `.observes(...)` | `observations`, and nothing else |
| external effects | a command's `effects`, and nothing else |
| create and update effects | `create` and `update_fields` on that model; soft deletion uses the model's update fields |
| `owned_by` column | `row_owners`: a create must name its actor there, and no grant may update it |
| update or soft deletion of an owned model | rows `owner_or_admin` on that column, unless the command declares `.any_owner(model)` |

Every operation reads every model, except that a command narrowed to its
caller's rows also reads only those rows of that model. Admins reach every row,
so owner rows narrow employees and the internal commands that employees,
schedules and endpoints reach. Membership is rendered too:
`domain:<hosted_domain>` reads and writes, and each bound schedule's and
endpoint's actor also writes, through the commands it runs. A paused binding
keeps its actor's grants, so resuming it needs no new activation. The rendered
policy has no delegations and the platform's usual text constraints.

An operator may bind a `service_queries` entry to an exact query operation without
observations. The account and its immutable Google IAM ID are rendered as one named
reader and one operation actor. It receives no write membership or owner authority.
See [service-query transport](EDGE-IDENTITY.md#service-queries).

A requested public command keeps its own audience, and the child runs as
whoever reached its parent, so a request its target's audience does not cover
(an `Employees` command requesting an `Owners` one, or a schedule reaching a
public command) is refused rather than left to fail on every call. Admission
renders each application that declares audiences with stand-in inputs and every
schedule and endpoint bound, so such a contract fails when it is built, not when
it is deployed. An artifact built before audiences declares none and is refused,
as is a binding that names an undeclared schedule or endpoint. The desired
authority's request fingerprint covers both administrator lists and the schedule and endpoint
bindings.

An operation that reads an OAuth connection declares the read like any other:
`.observes("connection.resolve.v1")` to resolve one of the app's declared
connections, and also `.observes("google_calendar.list_events.v1")` to list
events through it (see [OAuth connections](OAUTH-INSTANCE.md)). Admission
refuses a connection read the app cannot serve. Only the current human's
connections resolve, so resolution needs one declared, and a Calendar read also
needs resolution and a current-human connection that reads Calendar events.

Resource catalogs and their attachments stay explicit, and a resource grant for
an `Owners` operation names `owners` rather than people. Two grants are not
rendered yet: managed client keys (`credential_client:`) and delegation rules.
The GKE app root binds no explicit policy, so an app deployed there cannot use
them until the renderer can. [`day2 platform owners`](APP-OWNERS.md)
changes the active admins as for any policy. The binding's `admins` apply again
at the next activation, and until they match the active owners a rollout is
refused as `rollout_authority_changed`, as with an explicit policy.

### Everyone at the verified domain

An app's `readers` and `writers`, an operation's `actors` and a resource
grant's `actors` may contain an entry of the exact form
`domain:<hosted_domain>`, for example `domain:example.com`. It admits every
person at that domain without naming them, so a new hire can use an app the day
their account exists:

```json
{
  "identity": {"scheme": "google_iap", "hosted_domain": "example.com"},
  "apps": {"go": {"readers": ["domain:example.com"], "writers": ["domain:example.com"],
    "authority": {"version": 1, "admins": ["owner@example.com"], "operations": {
      "go.visit": {"actors": ["domain:example.com"], "mode": {"kind": "current_state"}, "models": {}}}}}}
}
```

A `domain:D` entry admits an actor only when all of these hold:

- **The installation's edge verifies `D`.** The instance declares
  `identity: {scheme: google_iap, hosted_domain: D}`, so every edge request has
  had its `hd` claim and its address checked against `D` (see
  [EDGE-IDENTITY.md](EDGE-IDENTITY.md)). A domain entry for any other domain, or
  for any domain in an instance without an identity provider, is refused when
  the instance loads and when authority is resolved or activated. Local
  development (`day2 serve-local`, the development sign-in) declares no
  identity provider and so cannot use one.
- **The actor is a plain address at exactly `D`:** one `@`, a non-empty local
  part, then `D` byte for byte, in lowercase ASCII without whitespace.
  `x@evil-D`, `x@D.evil.com`, `x@sub.D`, `X@D` and `x@y@D` are not members.
- **The actor is a person.** `app:` and `svc:` principals and Google service
  accounts (`*.gserviceaccount.com`) are never members of a domain.

Entries are otherwise unchanged: named people keep working beside a domain
entry, and a domain entry in `readers` still admits queries only. Membership and
the operation grant remain two independent gates, so an app that lists the
domain as a reader but names a few people as an operation's actors admits only
those people to that operation.

A domain is never an identity. `domain:` is refused in `admins`, in delegation
rules (`authenticated` and `may_act_as` actors) and as an `X-Day2-Act-As` target,
and an actor spelled as one is never admitted, even by that same entry. Row ownership, the audit and every invocation record hold
the real address the edge verified, and `owner_or_admin` rows are compared with
that address as before.

A resource grant (a reusable resource policy's `actors`, as attached to an
operation) may name `domain:D` so everyone at the domain can use, for example,
a Workspace Directory read. The entry must itself appear in the operation's
`actors` and in the matching membership (`writers`, or `readers` for a query):
named people never cover a whole domain, and activation drops a domain entry
that is not covered. A grant for app delegation (`local_delegation`) may not
name a domain; delegation carries one person's request across an application
boundary, never a domain.

The named Workspace Directory read (`workspace_directory.named_user_path.v1`)
returns someone other than the caller's org-unit path, and whether their account
is active. Admission accepts it only on an internal command. An internal command
still runs as whoever reaches it, so activation refuses a resource grant of
`workspace_directory_named_user_path` that names a domain or the owners: only
individual actors, in practice the actor bound to the schedule that renews, hold
it, and an employee never looks up a colleague.

The activated document records the hosted domain it was resolved under
(`hosted_domain`), and every authorization checks it against the running
installation. If the identity provider is removed or its domain changes, the
app's requests are refused with `installation_changed` until authority is
activated again; domain entries never outlive the verification they rely on.

### The app's owners

An operation's `actors` and a resource grant's `actors` may contain the exact
entry `owners`. It admits the app's current owners and organization
administrators under the active policy, so owner changes apply without
rewriting operation grants:

```json
{"version": 1, "admins": ["ada@example.com"], "operations": {
  "items.configure": {"actors": ["owners"], "mode": {"kind": "current_state"}, "models": {}}}}
```

The entry admits an actor only when all of these hold:

- **The actor is in this policy's `admins` or `org_admins`.** The entry is resolved against
  the app's active authority, read in the same transaction as the decision, and
  never against another app's owners. An owner added or removed with
  [`day2 platform owners`](APP-OWNERS.md) is admitted or refused on the next
  call, with no policy apply.
- **The actor is an individual person.** That is the rule owner management
  enforces: not `app:`, `svc:`, a managed `client/` key or a Google service
  account (`*.gserviceaccount.com`). A service account that a full activation
  placed in `admins` keeps its owner permissions but is never admitted by
  `owners`.
- **The actor passes membership.** `readers` and `writers` remain the outer gate,
  so an owner who is not a member is still refused. A policy that grants owners
  should derive membership that covers them, such as `domain:<hosted_domain>`
  in `writers`.

`owners` is not a principal and takes no argument. It is refused in `admins`, in
`readers` and `writers`, in delegation rules (`authenticated` and `may_act_as`
actors), as an `X-Day2-Act-As` target, and in app-delegation and Freetool
execution resource grants. App delegation carries one named person's request
across an application boundary, and a set of owners is not one person. The
Freetool execution refusal is a deliberate over-restriction, not a technical
limit: those grants already accept `domain:` and are enforced by the same
handle gates that resolve `owners`. Allowing `owners` there is left to a
follow-up with its own Freetool test. Look-alikes such as `owner`,
`Owners`, ` owners` and `owners:x` are refused everywhere, rather than accepted
as a principal that admits nobody. An actor spelled as the entry is never
admitted.

A resource grant may name `owners` only when its operation's `actors` also name
`owners`, since named people never cover future owners, and only while every
owner it currently admits is a member. Activation drops an uncovered entry.
Adding an owner who is not a member is refused while such a grant exists;
removing an owner never is.

An owner change is an authority activation, so it advances the revision like
any other. Work an owner started stays bound to the stamp it was accepted
under. After that owner is removed, the work cannot prepare, decide, request a
child command, dispatch or complete, and a stored outcome is not replayed under
the new revision. Unfinished work for the app is blocked with
`authority_policy_changed`, as for every activation.

## Request Identity And Delegation

Identity is settled by the host before operation authorization. The authenticated
requester is who the host verified; the effective actor is whom the invocation
acts for. Membership, operation/model grants and row predicates use the effective
actor, never the requester's potentially broader privileges. Being an admin or
an installation operator does not itself permit impersonation.

An operator can add this excerpt under `authority.delegations` and activate it
through the ordinary authority workflow:

```json
{
  "customer-support": {
    "authenticated": ["support"],
    "may_act_as": {"kind": "actors", "actors": ["customer"]},
    "paths": ["request"]
  }
}
```

`may_act_as: {"kind":"any_human"}` excludes application admins, installation
operators, and the `app:`/`svc:` namespaces. `actors` instead names an explicit
reviewed target set. Rules only authorize identity selection, not any operation.
The [session JSON API](WEB.md#acting-on-behalf-of-another-actor) accepts the target
in `X-Day2-Act-As`; the requester comes from the session. `paths: ["ingress"]`
cannot be exercised by that request path.

Admission checks the active delegation policy in the same writer transaction
that captures the invocation's authority revision. The pair, rule, cause and
caller chain are immutable retry identity. A request may choose its target only
at the outermost boundary. A subsequent generated imported query carries that effective
actor across the app boundary, is constrained by its resource grant and pinned
callee schema, and requires the callee's own operation authority. The callee
records `app:CALLER` as initiator and the application chain as provenance; it
does not borrow the caller application's grants.

## Model And Row Limits

A model grant allows full-row `read`, `create`, and/or updates to an explicit
`update_fields` set. Missing capabilities deny access. The host compares old and
new values: assigning an unchanged field is harmless, but changing a field
outside that set rejects the effect. Creates supply a complete schema-valid row;
there is no create-field projection in this slice.

Mutations return complete rows through the existing storage protocol, so their
grants must also permit `read`. Write-only grants are rejected rather than
silently revealing fields. These are update-field ceilings, not field-specific
read permissions or redacted projections.

`rows` is either `all` or `owner_or_admin` with a declared text field. Any owner
grant establishes that model's owner field across the whole approved policy;
all owner grants for that model must name the same field. Under an owner grant,
non-admin reads and updates require it to equal the effective actor.
Paginated reads include the owner predicate in SQL before `LIMIT`; the
host does not filter an already selected page. Single-row reads are checked
before the row reaches the worker.
The current single-row adapter distinguishes a missing row from a forbidden
existing row; it withholds values but does not hide row existence completely.

A create on an owned model must assign the current actor, including for admins
and operations whose own grant is `rows: all`. No operation's update grant can
include that model's owner field. Runtime write checks independently enforce
this immutability, so another broader operation cannot transfer ownership and
invalidate the scope of previously returned data. Owner-scoped updates must
also satisfy the scope for both old and new rows. Admins may edit another owner's
row but may not change ownership or another forbidden field. They still need
outer membership and explicit operation/model permissions. A company can approve
`rows: all` for broader row access; it does not remove model-wide ownership rules.

`nonempty` rejects whitespace-only text. `max_bytes` is a UTF-8 byte limit,
bounded by the existing 16 KiB host text budget. These constraints run on the
whole proposed row for every accepted create/update, independently of SDK
factories and the app's `from_str` implementation. They do not execute arbitrary
Roc predicates or infer business rules from a nominal type's name.
Changing a constraint does not scan or migrate existing rows. Validation checks
policy/contract compatibility and proposed writes; automatic existing-data
validation when tightening a policy remains unimplemented.

## Edit And Current State

An operation's mode must match its compiled command/query kind:

| Mode | Meaning |
| --- | --- |
| `read` | A query with no create/update grants. |
| `edit` | A command with one required caller-seen model reference and version. Updates are confined to that exact row; creates are forbidden. |
| `current_state` | A command intentionally operating on current transactional state, within its approved effect/row/field limits. No caller-seen version is inferred. |

The Edit ID input must be a compiled `Ref` to the target model. The version
input must be `I64`. Canonical positive reference strings and positive bounded
versions are checked by the host; field names are explicitly mapped, not guessed.

After accepting the invocation, execution acquires the SQLite transaction and
loads the target before starting the Roc worker. It checks row authority before
comparing the caller's version. Unauthorized callers receive `forbidden`, not
a version-conflict disclosure. A stale authorized caller receives `conflict`.
The original input remains authoritative even if the handler ignores its version
field or reloads the newest row. Each later update must target that same row.

This is separate from the existing SQL compare-and-swap predicate in `Tx.update`.
SQL still checks the entity version supplied by the effect. The Edit guard
additionally checks the version the caller saw, inside the same transaction.
With unchanged policy and current authorization, the same invocation ID returns
its recorded result without repeating writes;
two distinct invocation IDs do not bypass a stale caller precondition.

The bounded Edit mode does not yet support a multi-row precondition set or
derived writes to other models. The CRM four-write move has an explicit
CurrentState approval and retains its app-written caller-version and counter
checks. This is not the same guarantee as the owned Edit fixture. The existing
Links archive uses Edit with `rows: all` for its approved writers.

## Authorization, Recovery And Replay

The host reads current company authority and the active artifact binding from
the same SQLite transaction as protected data. Active authority has an opaque
epoch and a monotonically increasing revision; policy format `version` is
independent. Acceptance persists this stamp on the invocation. Preparation,
decision, completion, child acceptance, external dispatch admission and result
retrieval require that same stamp. Every authority activation advances the
revision, including restoring identical policy contents, so A-to-B-to-A does not
revive old work. An authority change invalidates all unfinished work for that
installed app; it does not select only operations affected by the edited grant.

Policy activation takes the same SQLite writer lock as business mutations. If
the mutation wins the lock, its commit precedes activation. If activation wins,
the old invocation cannot commit further business writes. Readers and audit owners
use an active authorization snapshot in the same read transaction as their
data. Live subscriptions remain bound to their original stamp and terminate
on any activation; they cannot silently capture replacement authority.

Before each external call, a short transaction admits a particular attempt and
commits its authority stamp. The provider call follows outside the database
transaction. Revocation prevents later dispatch admissions, but an attempt
already admitted may finish, including after revocation returns. Settlement
preserves knowledge of that outcome without authorizing additional business
writes. Every retry requires fresh admission with a new attempt identity and
the original effect identity for provider deduplication. An ambiguous provider
result is not permission to blindly send again.

Private `ops/Authority.roc` exposes local operator inspect, apply and artifact
activation workflows. Apply and activation require an expected stamp and an
idempotency request ID; a conflicting or stale request fails closed. The local
operator assertion is not production authentication. See
[TRANSACTIONAL-AUTHORITY.md](TRANSACTIONAL-AUTHORITY.md) for operator commands,
legacy initialization and restore behavior.

An Edit rejection before worker startup becomes a durable failed outcome with
no business writes. New trace format 2 captures the policy, precondition row
when present, and host precondition error. Replay reevaluates this guard using
the captured evidence; it does not start the application to invent a failure
the host originally produced. Successful guard checks retain the normal
worker-observation replay. Existing format-1 traces remain a legacy replay
format, not evidence that these new checks ran.
Normal effect replay checks recorded worker decisions, not a second execution
of every host row/field/constraint decision against a reconstructed database.

Denied later effects abort the transaction, including preceding writes and
their row-change audit records. Failure completion and its audit entry are
durable. Infrastructure interruptions remain recoverable pending invocations.
Current authorization is required even to retrieve a completed outcome. Its
captured authority stamp must equal the current active stamp; changed authority denies
receipt reuse instead of returning historical data under new permissions or
rerunning a completed command. Legacy receipts without captured policy are
also unavailable through `invoke`/`resume`. Their existence is not permission
to expose a historical result under newly approved policy.

The guard snapshot, inputs, rows and replay observations contain business values.
The redacted public audit viewer does not redact this private trace store.
Retention, secret-specific handling and at-rest encryption remain separate work.

## Evidence And Boundaries

[The row-authority web conformance fixture](../fixtures/row-authority-web-conformance/README.md)
is a platform-owned test of reusable authority and HTTP behavior, run against a
fresh database rather than an implicit migration of the existing Links app.
Its edit handler deliberately omits ownership and caller-version checks.
Host guards are exercised by HTTP
and native runtime tests, including other owners, stale versions, retries,
revocation, forbidden fields/targets and rollback after a later denied effect.
The authority unit suite also checks malformed policies, write-only grants,
text byte boundaries and a fixed-seed Unicode property campaign. The `owners`
entry has negative regressions in the authority unit and integration suites
and in `crates/day2/tests/owned_runtime.rs` against real SQLite: another
app's owners, a service-account admin, a domain member who is not an owner,
membership and delegation placement, misspellings, and an owner removed while
their work is pending.

Properties remain a separate verification facility. A mandatory property
catalog does not prove adequate coverage, and arbitrary app predicates are not
evaluated as commit constraints. Keep independent reference models, mutation
fixtures, fault schedules and replay alongside these non-optional host guards.

Native browser JavaScript remains trusted to the authenticated session. It can
submit commands that session is authorized to perform; tickets and these guards
do not prove human intent. This slice does not replace app-owned presentation
with a browser sandbox or change dependency admission into behavioral confinement.

Still outside this contract: field read projections, relationship-target scope,
general role/group policy, ownership transfer, multi-row Edit preconditions,
arbitrary transition/uniqueness constraints, secret/resource capabilities and
production policy signing/distribution. Host constraints narrow app authority;
they do not prove the correctness of every permitted application decision.
