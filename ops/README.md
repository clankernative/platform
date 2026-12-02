# Platform operations

The CLI, operations, SDK and Rust runtime are one platform product. `cli/` owns
arguments and presentation. [Workflow.roc](Workflow.roc) routes operations to
Roc recipes; the recipes select steps, their order, examples, and checks.
[day2-ops](../crates/day2-ops/src/main.rs) supplies native capabilities.
`sdk/` is the only public app API. Apps cannot register operational callbacks.

| Roc source | Operational decisions |
| --- | --- |
| [Build.roc](Build.roc) | Stage → checked schema → bind → admission → ABI → native host → check → link → publish |
| [Check.roc](Check.roc) | Select examples, iterate generated cases, replay, duplicate delivery, invalid inputs, properties and command completion |
| [LocalDev.roc](LocalDev.roc) | Managed development sessions, seed selection, watch/rebuild, checkpoint/migration, recovery and lifecycle commands |
| [Backup.roc](Backup.roc) | Take a consistent snapshot → verify the bundle; verify → restore into a new directory |
| [Maintain.roc](Maintain.roc) | `day2 platform maintain` against one GKE app: open → artifacts → stop → measure → helper → operation claim → the operation's backup, confirmation and workflow → finish. `activate` prepares the helper while the source serves, then takes online checkpoints until the session admits one (drained, with no bound schedule occurrence before the stop): each declined one is discarded, then waited out, then retaken → stop → final checkpoint; one the session declines restarts (the source restored before the fence) and prepares again in a new session, with its own journal → confirm → fence → migrate → activate → mark. `rollout` and `runtime-rollout` keep the incumbent serving; `recover` cleans up a saved journal |
| [SecureRestore.roc](SecureRestore.roc) | Planning-only skeleton for protected restore and its refusal campaign; [operator procedure](SECURE-RESTORE.md); execution is unavailable |
| [ChromeExtension.roc](ChromeExtension.roc) | `day2 instance extension` only, against the extension `day2.json` pins for the app, which the host holds: verify the committed release against its sources; sign a release (injecting the manifest's key and update URL) → verify it; unpacked local build; managed-browser policy; read-only fleet uptake from the instance project's edge request logs |
| [UiDependency.roc](UiDependency.roc) | Inspect verified installation → fetch pinned Clanker release → bounded extraction → verify full closure → atomic publication |
| [Authority.roc](Authority.roc) | Inspect active authority; explicitly activate desired grants or an artifact with an expected stamp and retry identity |
| [AppSecrets.roc](AppSecrets.roc) | Owner-managed create/rotate/reveal/delete transition table embedded in the runtime; opt-in synthetic provider canaries with guarded cleanup |
| [Infra.roc](Infra.roc) | Construct the resource graph → prepare → version → init → validate → plan → show → receipt |
| [InstanceForge.roc](InstanceForge.roc) | The forge step of `day2 instance plan` and `apply`, after the roots are prepared and before their credentials: prepare → (apply: identity, the bot's token from its secret) → repositories → protection → team → workflow → registration. A plan only reads and runs every step; an app repository's failure is scoped to that app, and any other failure stops an apply before any root runs |
| [InstanceRoots.roc](InstanceRoots.roc) | `day2 instance plan` and `apply`: prepare the rendered request → the forge step (InstanceForge.roc) → read credentials once → per root (a day2-app root reads its release first; an unreleased app runs nothing else) init → plan → show (→ apply the saved plan; a failed shared root stops the rest, a failed app edge its app's day2-app root) → receipt. A deploy's day2-app root: `open!` (release, init) → `target!` (unlocked ConfigMap-only plan) → `release!` (selected → locked plan → show → apply) → `receipt!` |
| [InstanceSource.roc](InstanceSource.roc) | `day2 instance source` only: validate the request and the binding → head, archive or controls; verify-controls checks the archive's control digest against the binding → reads the binding's release manifest through the release cache → checks the app's CI configuration against it; checked-artifact waits for the exact main run → its one native job and log receipt → the upload → download and verify → the attempt is unchanged → archive written, proof returned |
| [InstanceCandidate.roc](InstanceCandidate.roc) | `day2 instance candidate` only: validate the request → build: the stored candidate record, else archive → source inputs → CI controls → the checked-inputs record (reuse), else the checked artifact → release evidence → stage the build host's job → native build → collect, then the candidate record; preflight: validate → stage → probe; on the build host, native-build: request → slot → inputs → artifact → tooling → protocol → security → package → push → result |
| [InstanceDeploy.roc](InstanceDeploy.roc) | `day2 instance deploy`: prepare the selected candidate and its root → on a fresh deploy, render the activation target, check the deadline, back up, archive and activate → apply the root → wait for rollout and verify readback → archive evidence and report the outcome |
| [InstanceCiWorkflow.roc](InstanceCiWorkflow.roc) | `day2 instance ci-workflow` only: validate the request's names → the project's number → each app's selected SDK release manifest through the release cache, its tooling image pinned under the registry; the CLI renders the workflow from them |
| [CiCheck.roc](CiCheck.roc) | `day2 ci check` only: validate the request (with `--reuse`, a push run's only: verify `ci reuse`'s result again against the head app, the cases and this tooling's SDK distribution, or refuse) → route the head tree against the base tree with the build's own capture rules (a pull-request gate optimisation; no base, identical trees or a change that selects native: every lane, so only the build is ever skipped and a built receipt never depends on the base) → JavaScript syntax, formatting and the pinned oxlint → native: Roc formatting → the extension check, against the pin the host read from `DAY2_CI_EXTENSION` → the build, tested (the expects of every captured module run after its compile check) with the instance's campaign at seed 42 → bind its selected artifact and, on a qualified SDK's tooling, pack it; a reused result instead: the extension check → write its verified archive, no build or campaign; extension alone: the extension check → the result, with `app.tar.gz` and `receipt.json` when packed or reused |
| [CiFetch.roc](CiFetch.roc) | `day2 ci fetch` only: validate the request, the CI environment, the token and the event (a same-repository pull request or a push to main) → the repository the token reads is the event's → the event's commits (a pull request's current head and its merge base; a push has no base) → the head tree, unpacked with deploy's refusals → a pull request's base tree → the run's record, `event.json` |
| [CiReuse.roc](CiReuse.roc) | `day2 ci reuse` only: validate the request, the run's record against the step's run, the job token and the store inputs (misconfiguration fails; a pull request run reuses nothing) → the forge's record of this run, which names the CI repository → git-oidc's token → Google STS's read-only federated access token → the main lane: the key's listing, at most 10 pages, then each stored attempt, newest first, until one is accepted: its run (scoped, a push on main, of this run's workflow commit, current, successful) → the forge's archive of its commit, whose `app/` source inputs must be this run's → its receipt → its artifact → the artifact's bytes → its run again → only once every main attempt was refused, the pull request lane the same way below `pr/`, each attempt's run a pull request's, then its `run.json` marker (its run's metadata and window, exactly `built: true`: the run claimed its name and built), then its source, then the forge's git tree of its head commit, which must be this run's head commit's (read once), so every file its check read is main's; at most 8 attempts in all; a refusal moves to the next, a transient read or the 300 s deadline misses → the result, `reuse/` with the reused archive and receipt and `reuse.json` last, whose source names its lane |
| [CiStore.roc](CiStore.roc) | `day2 ci store` only: validate the request (the run's directory and the instance's cases), the run's record against the step's run, the store inputs and ci check's output → when it writes anything: git-oidc's token for the run event's provider audience (transient answers retried) → Google STS's storage-only federated access token → a pull request run's `run.json` marker first, create-only, `built: true` or `false`, which claims its name → when ci check wrote an artifact, `artifact.tar.gz`, checked against its receipt again, create-only → `receipt.json` last, in the run's lane (a push run on main under `<sdk>/`, a pull request run below `pr/`); a pull request run that built nothing stores its marker alone, one whose head has no `app/` nothing → the result |
| [InstanceRelease.roc](InstanceRelease.roc) | `day2 instance release publish` and `fetch` only: validate the whole publication → verify both images → create each blob (an existing object only once its pinned generation verifies) → manifest last; fetch the manifest → distribution → native and strict evidence, each verified in the cache → operator CLI, verified file by file |
| [Ci.roc](Ci.roc) | Source-event trigger policy and the mandatory isolated build/admission/check/evidence recipe |
| [Verify.roc](Verify.roc) | Platform fixture selection, regression suites, CLI compilation and verification receipts |
| [Simulation.roc](Simulation.roc) | Run and replay the shared control-world corpus, then generated schedules, before issuing mandatory campaign evidence |
| [Release.roc](Release.roc) | Select the next secret-dependent release step from persisted state; the native host enforces authority and executes it |
| [OAuthRegistration.roc](OAuthRegistration.roc) | Exact secret read → prove S256 rejection/correction and required client credential → code exchange → stable account → refresh → same account → secret re-read and native registration receipt |
| [CartaQualification.roc](CartaQualification.roc) | Read the expiring playground profile and owner-private secret → private scratch store → one native capture through the production pipeline → discard the scratch store → guarded receipt of counts, shapes and classifications with `provider_qualified: false` |
| [ProviderRecording.roc](ProviderRecording.roc) | Explicit human-terminal-only recording: Carta playground token and one page per collection, or one production-prepared OpenAI Responses request → fail-closed in-memory redaction → private redacted files → hash-bound provenance last; no retries or raw scratch store |
| [GoogleWorkspaceQualification.roc](GoogleWorkspaceQualification.roc) | Read the expiring profile and owner-private operator token → six read steps through the native adapter → the one share, with requests fenced → visibility checks until listed or seven → drop the run → guarded receipt of statuses, counts and reviewed classifications with `provider_qualified: false` |
| [NativeEnrollment.roc](NativeEnrollment.roc) | Retained issuer birth → current-child checks → supervision; finite real native enrollment/clock/refusal qualification |
| [RuntimeImage.roc](RuntimeImage.roc) | Resolve immutable images → measure layer inheritance and execution settings → compare the exact read-only app artifact → composition receipt; consumes compiled tooling |

Build the distribution inside `platform/` so rustup selects its pinned toolchain:

```console
cd platform
bazel run //crates/xtask:xtask -- cli
cd ..
./cli/day2 platform --help
./cli/day2 platform build examples/reports
./cli/day2 platform check examples/reports 42 16
./cli/day2 platform local-dev examples/reports
```

App build subprocesses use a 600-second campaign budget by default. Operators can set
`DAY2_BUILD_CAMPAIGN_BUDGET_SECONDS` to an integer from 1 through 3600 to bound larger
builds; values outside that range are rejected. The one-hour ceiling is six times the default,
leaving room for slow builds while preserving a hard stop for runaway subprocesses. The same
budget applies to each compiler, glue-generation and worker-build subprocess in that app build.

`xtask cli` builds the Roc CLI, Roc workflow runner, Rust host and source builder together,
records binary/toolchain and bundled Clanker identities in `cli/distribution.json`,
and checks the pinned compiler. It automatically installs the reviewed target's
Clanker UI executable, package, and legal closure. A validated installed bundle is
reused offline; app builds never download it. `xtask bootstrap-ui` runs just that
same dependency recipe. `day2 platform ui-lock APP_DIRECTORY` initializes an
app-owned, path-free package lock; it refuses an implicit version upgrade.
The distribution binaries and `cli/build-dependencies/` stay together. This is a source-checkout
distribution on Apple Silicon macOS, not a relocatable production installer.
`xtask workflows` bootstraps just the Roc runner. Rust retains compiler bootstrap,
process supervision, admission, transactions, cryptography and evidence storage.
The `xtask` build/verification commands execute these Roc recipes; they do not
maintain separate Rust recipes. App repositories cannot choose them or pass
arbitrary argv.

[Runner.roc](Runner.roc) runs under a native supervisor and requests one capability
at a time over bounded pipes. Compiler and development state stay in that native
supervisor. A failed effect returns to Roc, whose recipe stops before subsequent
effects. Native evidence guards reject omitted checks. Workflow source and binary
hashes are checked before execution and pinned into the CI recipe/builder binding;
isolated builds receive that same pinned runner. Changes require recompilation.
This is private platform code, with no `automation/sdk` or app effect callbacks.

Every build runs required verification in a fresh SQLite instance before
publishing and selecting an artifact: two cases per obligation by default. `check`
and `test` run their requested seed and count as that verification (never fewer
than two cases), instead of a second campaign over the same artifact.
The native host validates typed command/query inputs, checks actual results,
duplicate delivery, rollback and replay, completes requested commands, exercises declared
application failures and evaluates full model property snapshots. A campaign
evaluates properties again only when the live snapshot differs from the last one
that passed; properties see nothing but the artifact and that snapshot.
The receipt points to the selected artifact's protected `verification.json` evidence
with artifact, seed, executed traces, counts and failures. The default is 16 cases per obligation;
requested counts are 1–100 and the complete public-operation campaign is bounded
to 128 steps. Expected and executed obligations must agree. Zero cases cannot
produce a verified receipt. Demo examples are an explicit root choice and are
separate from required operation/error checks.

Reports' examples use generated constructors from its nominal text rules.
Its checks vary Unicode and multiline documents. Rust regression checks independently
check completed byte/line counts. Property assertions that share app code do not
replace independent checks. Seeding always invokes commands and their child invocations.

[Managed local development](LOCAL-DEVELOPMENT.md) builds and watches app code,
keeps local data across restarts, and provides status, stop and logs. It uses
an explicit disposable policy, with
one local actor and broad model grants capped by native constraints. It is not
an instance production-policy template. The underlying Rust harness also accepts
an operator-supplied policy for representative authorization checks. No existing
instance policy or database is rewritten. The foreground server stops on Ctrl-C;
use `--detach` for background operation. Use the printed instance path with
`app describe app --instance PATH` and the backup command below.

```console
./cli/day2 platform backup INSTANCE_PATH app /tmp/reports-backup
./cli/day2 platform restore /tmp/reports-backup /tmp/reports-restored
./cli/day2 platform restore inspect /tmp/reports-backup
./cli/day2 platform infra plan platform/infra/local.json /tmp/reports-infra-plan
```

Backups use SQLite's online backup API, preserve the snapshot's active artifact
bundle, and record database/artifact/scope and authority identities. Desired file
edits cannot change the active grants included in a snapshot. Restore verifies
integrity, writes a new instance, rotates its authority epoch, disables grants,
and fences historical invocations. Supply and explicitly activate current policy
before serving; copied backup grants are never fresh approval. See
[transactional authority](../docs/TRANSACTIONAL-AUTHORITY.md). These are local
app data backups, not fleet disaster recovery: company branding, provider/control
configuration and its journal are separate. No cloud secrets are placed in Roc
inputs, command arguments, examples or generated IaC.

`restore inspect BACKUP` runs the same complete archive verifier and returns only
the versioned semantic manifest commitment, scope, app, artifact and database identities.
Its manifest commitment includes the verified manifest's provider/companion state,
historical authority and instance selection, without exporting those contents.
This is historical DATA for the secure-restore command shell, never current
approval, a trusted epoch, a consumed grant or a new writer. It does not copy an
archive, retain file ownership or execute maintenance. A later accepting consumer
must revalidate that exact graph under its genuine owner; an inspected pathname
is never a reusable file proof. Ordinary restore still refuses managed credential
history; passkey approval and the native secure-restore accepting path remain
separate work.

[Central CI ingress](../crates/day2-control/src/ci.rs) verifies GitHub HMAC
signatures and installation/repository identity. `Ci.roc` selects branch pushes,
same-repo PR updates, merge groups and check reruns; the adapter creates an exact-SHA request for
the existing durable execution host. Delivery IDs are journaled idempotency keys;
changing the SHA under an existing delivery conflicts. The existing GitHub
adapter fetches the pinned source and publishes `day2 / verification` on that
commit. The mandatory recipe includes the development campaign and its hashed
evidence. There is no app-owned `.github/workflows/check.yml`.

The event receiver is a host integration API. A hosted endpoint, GitHub App
installation, production identity and a qualified Linux runner are still needed
to operate it as a live service. Fork PRs require an explicit source binding.
Existing secret-resolution and source/build adapters remain under `day2-control`;
the [bounded release workflow](../docs/RELEASE-WORKFLOW.md) composes durable
dependency preparation, readiness observations, and guarded activation. Its
provider adapters remain synthetic, not a migration of fleet deployment or secret
mutation. Add qualified provider capabilities to that host, not another app SDK.

Verification is centralized; run these inside `platform/`:

```console
bazel run //crates/xtask:xtask -- verify-fast
bazel run //crates/xtask:xtask -- verify-reports
bazel run //crates/xtask:xtask -- verify
```

The fast recipe is for edit-loop feedback: formatting, workspace lint and
fixture-free library tests only. It issues `artifacts/fast-verification.json`, not a release-quality
receipt. The longer recipes retain native fixture, integration and control-plane
obligations. They reuse a previously completed fixture build only for an exact
unchanged input snapshot; tests and simulations are never resumed from cache.

The Reports campaign covers failure injection into the compiled Roc recipes,
platform libraries, CLI process/compile-fail checks,
real OpenTofu planning, Reports runtime/commands/migrations/HTTP, backup/restore and
the control-plane suites including isolated builds and Temporal restart/replay.
The full verifier additionally builds platform-owned relational, migration and
HTTP conformance fixtures and runs their ported suites. Missing artifacts or failed
tests prevent a passing receipt. See the [acceptance record](../docs/VERIFICATION-COVERAGE.md)
for the required fixtures and evidence scope.

The manifest commitment is not the approval contract's `full_archive_digest`.
That contract requires the actual complete captured archive bytes/inventory;
inspection does not produce or authenticate that future capture.

## CI cache survival

Compiler caches are shared acceleration data, never verification receipts. Only
main publishes the Linux bootstrap, Linux test compiler, and Mac compiler caches;
keys are immutable per source SHA rather than per run or retry. Same-run compiler
handoffs use retained artifacts, so Actions cache eviction cannot discard the
producer's work before the admission guard is rebuilt from current source.

The private `Ci.cache_choose` recipe retains two shared source generations per
compiler family, preserves a newer actual main during overlapping publications,
and prefers canonical keys over duplicate retry archives. Closed PR caches and
deleted queue refs are eligible for cleanup; live refs and active/waiting queue
runs and still-running PR workflows are preserved. Unknown refs, foreign cache keys and incomplete or failed
metadata reads never authorize deletion. Plans contain at most 16 numeric IDs per
platform and report deferred work. Main-only cleanup jobs apply them after cache
publication succeeds, checking the new shared cache exists before each deletion,
with one deletion job at a time and isolated Actions write
permission. Cache maintenance failures never waive any verification obligation.

Preview the read-only plan with
`bazel run //crates/xtask:xtask -- ci-cache-preview linux` (or `mac`). The preview
prints IDs and changes neither cache contents nor billing/storage limits.

The [online runtime/SDK upgrade plan](../docs/ONLINE-RUNTIME-UPGRADES.md)
describes proposed runtime-pair admission, recovery and qualification. Existing
`maintain activate` remains exclusive; this document does not enable the proposal.
[Shared activation preparation and recovery](../docs/ACTIVATION-RECOVERY.md)
prepares the helper/images, claims native backup exclusion and rehearses an
online snapshot before stopping, retaking it until the source has drained its
runnable work and no bound schedule occurrence falls before the stop. A fresh
final checkpoint and rehearsal remain exclusive; work found there restores the
source before the fence and prepares again, at most three sessions per run,
each with its own journal. Recover the one the StatefulSet's
`day2.dev/activation` annotation names as `owner`
(`<backup_dir>/<owner>.session.json`); see
[the GKE guide](../deploy/gke/README.md#maintenance-day2-platform-maintain). Recover a saved private journal with
`day2 platform maintain recover SESSION_JOURNAL_FILE`.
