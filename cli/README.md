# Day2 CLI

The Roc CLI now belongs to the platform repository and shares its Rust workspace,
lockfile, toolchain and verification. Arguments, discovery validation, presentation
and operational composition are Roc. The private Rust host owns native effects.
See [platform operations](../ops/README.md) for ownership, commands and limits.

From the platform repository root:

```console
cd platform
bazel run //crates/xtask:xtask -- cli
cd ..
./cli/day2 app describe links --demo
./cli/day2 app describe reports --instance example-instance/instance.json --agent
./cli/day2 instance check ../my-instance
./cli/day2 instance render ../my-instance --agent
./cli/day2 instance plan ../my-instance ../platform-at-pin /tmp/my-instance-plan
./cli/day2 instance apply ../my-instance ../platform-at-pin /tmp/my-instance-plan /tmp/my-instance-apply
./cli/day2 instance release fetch ../my-instance sha256:<manifest digest> <manifest bytes>
./cli/day2 instance source controls /tmp/app-source.tar.gz
./cli/day2 instance candidate check ../my-instance links /tmp/candidate.json
./cli/day2 ci check ../my-app-at-head ../my-app-at-base 4 /tmp/my-app-ci
./cli/day2 platform --help
./cli/day2 platform check examples/reports 42 16
./cli/day2 platform local-dev examples/reports
```

The distribution contains `day2`, `day2-host`, `day2-workflows`, `xtask`,
`day2-workflows.json`, `distribution.json`, and the complete reviewed Clanker UI
build dependency under `build-dependencies/`. Setup obtains and verifies that
bundle automatically. Keep its binaries and dependency directory together.

For new internal-tool presentation, `day2 platform ui-lock APP_DIRECTORY`
initializes the managed Clanker package lock. Existing app builds discover the
bundled tool and assets automatically, without filesystem paths in the lock,
provider environment variables, or per-app dependency installation. Builds stay
offline. The serving runtime does not contain or execute the Clanker builder.
Existing locks require an explicit [app UI lock upgrade](../docs/WEB.md#upgrading-an-app-ui-lock).

It currently requires this source checkout and Apple
Silicon macOS. The pinned upstream basic-cli 0.28.1 provides the native Roc CLI
host; platform operations call only the adjacent Day2 Rust broker, never an
executable found on a project's PATH. It is a versioned private protocol, not an
app SDK. `platform/ops/Workflow.roc` routes to the individual Roc recipes.
The native supervisor executes their bounded capability requests; the same
recipes also drive native `xtask` callers and centralized CI.

`app describe` retains detailed text and `--agent`/`--json` discovery output.
Its versioned envelope contains outcome, context, operation input/output types,
errors and executable argument arrays for suggested actions. Parsing remains
bounded to 128 UTF-8 arguments/16 KiB. Metadata has a 1 MiB, 32-level, 20,000-value
budget and rejects duplicate decoded keys. Names and complete catalogs are
checked before filtering; opaque Roc types protect checked values.

Instance discovery now consumes a read-only projection from the shared Rust
`Instance` decoder, including current control/background contracts. Unknown
provider fields are rejected. Current artifacts pass runtime admission
before their metadata is projected; legacy metadata is still readable without a
current-artifact guarantee. Typed command results, cursors, page sizes and
CollectionPage results are described. Private job completions are omitted from
the public operation catalog. Discovery does not grant invocation authority or
perform remote authentication. Its conservative `artifact_integrity` label remains
`not_verified` for compatibility across legacy/current discovery responses.

Platform operations return JSON receipts, with errors on stderr and a nonzero
exit. `local-dev` prints a login URL, watches app edits and serves until Ctrl-C.
It preserves local data; `--reset` explicitly starts a fresh managed instance.
Use `--detach`, `--status`, `--stop`, `--logs` and `--follow` for background sessions.
`check`/`test` report reproducible evidence paths. Backup and restore preserve
online SQLite data and artifact identities. IaC currently qualifies a local
OpenTofu resource subset. See [coverage](COVERAGE.md) for outstanding integrations.

`ci check HEAD [BASE] CASES NEW_DIRECTORY` is an app repository's CI over local
source trees, with the app in `HEAD/app/`. A push run passes no base, so every
lane runs. Routing against a pull request's `BASE` is only a gate optimisation:
the files that differ select its lanes by the build's own capture rules, and
identical trees run every lane. A change that selects the native lane runs every
lane, so only the build is ever skipped, and a run that builds writes exactly what
a push run of the same head writes: the receipt records nothing of the base. It
runs JavaScript syntax and formatting checks,
the SDK's pinned oxlint with the platform's one ESLint-recommended
configuration ([tools/oxlint](../tools/oxlint/README.md)), Roc formatting with the
SDK's reviewed formatter, the top-level expects of every captured app module
(imported or not) inside its tested build and the instance's campaign at seed 42.
It writes `app.tar.gz` and `receipt.json` only when it built and the tooling
carries a qualified SDK's precompiled distribution, whose identity the receipt
records; otherwise its report's `artifact` says why. A push run on the SDK's
tooling image therefore always produces the artifact. The `--agent` report is
pinned by `cli/fixtures/ci-check-report.json`. It reads no forge or network:
in app CI's required workflow, `ci fetch` writes its trees, `ci reuse` looks for
an earlier run's stored result (main's for the same `app/`, or a pull request's
for the same whole tree) and `ci store` stores its artifact, a pull request
run's below `pr/` (see
[app CI](../docs/INSTANCE.md#app-ci)). Both events pass `--reuse DIRECTORY/reuse`. A push can reuse the
entire checked result. A UI-only pull request uses the merge base's checked
worker only when native inputs and generated UI handles match. It admits the
updated UI, reruns the campaign and writes a new artifact. A result that fails
custody verification refuses reuse (see [Check](../docs/INSTANCE.md#check)). When a bounded mount
hides the platform's generated worker ABI, it is initialized from the tooling
image's reviewed seed, `/usr/local/lib/day2/roc_platform_abi.rs`.

`platform authority inspect` reads active database authority. `authority apply`
and `authority activate` require a local operator assertion, expected authority
stamp and request ID; desired file edits alone never authorize running work.
Restores rotate the authority epoch and disable grants until current policy is
explicitly activated. See [transactional authority](../docs/TRANSACTIONAL-AUTHORITY.md).

`platform owners list|check|add|remove` provides the versioned local operator
entry point for Rust CLI ownership management. It changes only active policy
admins and uses the existing authority stamp, history and idempotency receipts.
See [app owners](../docs/APP-OWNERS.md) for permissions and the JSON contract.

`platform authority admin INSTANCE LOCAL_OPERATOR` starts the separate local
resource administration service. Reusable policies, scoped handles, durable
approvals, allocations and recovery are described in
[Resource enforcement](../docs/RESOURCE-ENFORCEMENT.md). The `platform resources`
commands expose the same enforced authoring/review actions for operator workflows.

Verification belongs to the platform:

```console
cd platform
bazel run //crates/xtask:xtask -- verify-reports
```

This includes native CLI process tests, positive/negative Roc compilation,
malformed metadata, current Reports discovery and a real pinned OpenTofu plan.
The broader `xtask verify` additionally builds and tests the platform's relational,
migration and HTTP conformance fixtures. Their [acceptance status](../docs/VERIFICATION-COVERAGE.md)
defines the required native checks; a Reports-only receipt does not cover them.
There is no independent CLI Cargo workspace or lockfile.
For direct `bazel run //crates/xtask:xtask -- test-rust //cli/checks:unit_lib` runs, build the prerequisites with
`bazel run //crates/xtask:xtask -- cli` first. The process checks use that native host
without rebuilding it inside the test campaign.

See [managed local development](../ops/LOCAL-DEVELOPMENT.md) for repo defaults,
watch/rebuild, persistent data, examples, backup import and lifecycle commands.
