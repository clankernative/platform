# Instance repositories

An instance is one company's installation of this platform. Its repository is
data: one authored file, `day2.json`, at the repository root. The platform owns
every name, layout rule, validator, workflow and recipe that consumes it, at the
platform commit the spec pins. Two companies' instance repositories differ only
in their `day2.json` values.

```console
day2 instance check DIRECTORY [--agent]
day2 instance render DIRECTORY [--agent]
day2 instance plan DIRECTORY PLATFORM NEW_DIRECTORY [--agent]
day2 instance apply DIRECTORY PLATFORM PLAN_DIRECTORY NEW_DIRECTORY [--agent]
day2 instance release publish DIRECTORY REQUEST NEW_MANIFEST [--agent]
day2 instance release fetch DIRECTORY DIGEST BYTES [--agent]
day2 instance source head DIRECTORY BINDING [--agent]
day2 instance source archive DIRECTORY BINDING COMMIT NEW_ARCHIVE [--agent]
day2 instance source controls ARCHIVE [--agent]
day2 instance source verify-controls DIRECTORY BINDING ARCHIVE [--agent]
day2 instance source checked-artifact DIRECTORY BINDING COMMIT INPUTS NEW_ARCHIVE [--agent]
day2 instance candidate build DIRECTORY BINDING COMMIT NEW_CANDIDATE [--agent]
day2 instance candidate preflight DIRECTORY CANDIDATE [--agent]
day2 instance candidate check DIRECTORY APP CANDIDATE [--agent]
day2 instance candidate native-build JOB [--agent]
day2 instance candidate native-probe JOB [--agent]
day2 instance deploy DIRECTORY PLATFORM APP CANDIDATE NEW_DIRECTORY [--deadline UNIX_SECONDS] [--agent]
day2 instance ci-workflow DIRECTORY [--agent]
day2 ci fetch NEW_DIRECTORY [--agent]
day2 ci store DIRECTORY CASES [--agent]
```

`instance check` reads exactly `DIRECTORY/day2.json` and prints every derived
name. It reads no other file. `instance render` validates the same file and
prints the [OpenTofu inputs](#rendered-inputs) the platform renders from it.
`instance plan` runs a [read-only plan](#plan) of the core roots with those
inputs, each app's day2-app root with its [release inputs](#release-inputs),
and `instance apply` [applies](#apply) them. `instance release`
[publishes and fetches](#release) the qualified SDK releases apps pin, and
`instance source` [reads an app's source and checked artifact](#source) from the
forge, and `instance candidate` [builds, probes and checks](#candidate) an app's
deployment candidate. `ci fetch` and `ci store` are steps of [app CI](#app-ci), the
required org-scoped workflow. [InstanceSpec.roc](../cli/InstanceSpec.roc) is the parser and the
derivation; there is no second schema.

## The spec

```json
{
  "kind": "instance",
  "version": 1,
  "installation": "exampleco",
  "platform": "fe4320b189b98ed08fccc183db3e70aee76319ee",
  "gcp": { "project": "exampleco-tools", "region": "us-central1", "zone": "us-central1-a" },
  "forge": {
    "kind": "gitea",
    "server": "https://git.example.com",
    "org": "tools",
    "oidc": "https://git-oidc.example.com"
  },
  "domains": { "people": "example.com", "apps": "apps.example.com" },
  "operators": ["ada@example.com", "grace@example.com"],
  "org_admins": ["ada@example.com"],
  "apps": {
    "go": {
      "sdk": "sha256:<release manifest digest>",
      "delivery": "automatic",
      "extension": "jldmikbinomhomcbmeppagennfohakni",
      "owners": ["grace@example.com"],
      "size": "standard",
      "verification": 4,
      "schedules": "enabled"
    },
    "home": {
      "sdk": "sha256:<release manifest digest>",
      "delivery": "manual",
      "extension": null,
      "owners": ["ada@example.com", "grace@example.com"],
      "size": "large",
      "verification": 6,
      "schedules": "paused"
    }
  }
}
```

- Every object is exact. Each field is required except `forge.oidc`,
  `forge.lightweight_ci_label` and `org_admins`. Unknown fields fail.
- `operators`, `org_admins` and the `apps` keys must be strictly sorted.
  Organization administrators are verified-domain people and the list defaults
  to empty.
- `platform` is a full commit of `github.com/clankernative/platform`. The
  repository is a platform constant, not an input, so an instance cannot select a
  fork.
- `forge.kind` is `gitea`. Other forges become new closed values, never free text.
- `forge.org` is 2–24 lowercase letters, digits or inner hyphens, starting with
  a letter. It also names the instance's apply identity, `<org>-infra`, and GCP
  caps a service-account ID at 30 bytes.
- `forge.oidc` is the instance's OIDC broker for its forge's Actions jobs
  (git-oidc), `https://<host>` other than `forge.server`. Gitea mints no OIDC
  token itself, and which broker an instance federates through is its own
  choice. App CI's store step requests its token there. It is optional, so an
  instance adds it once its platform pin reads it. `instance check` passes
  without it. `instance ci-workflow` refuses to render without it, and so
  does `ci store` when a push run needs the token request. Only with it do
  the rendered roots hold app CI's [infrastructure](#infrastructure).
- `forge.lightweight_ci_label` optionally routes standalone JavaScript checks
  to an enrolled runner pool. The lowercase label starts with `<org>-ci-`.
  Enroll that pool with this label in place of `<org>` and with
  `self-hosted`, `linux` and `X64` before enabling it.
- `domains.people` is not a service-account domain: owners become rendered
  admins, and day2-app requires a person among them.
- Operators are lowercase addresses in `domains.people`. Every address is at
  most 256 bytes, the longest authority actor day2 accepts.
- `delivery` is `automatic`, `manual` or `paused`.
- `extension` is required and is either `null` or the app's pinned Chrome
  extension ID: exactly 32 letters `a`–`p`.
- `owners` lists 1 to 32 people, strictly sorted, as lowercase addresses in
  `domains.people`. Owners are the app's accountable people; they are distinct
  from `operators`, who run the installation.
- `size` is `standard` or `large`. It is a preset, never raw resource numbers.
- `verification` is the number of verification campaign cases, an integer from
  4 to 100.
- `schedules` is `enabled` or `paused`, for every schedule the selected app
  artifact declares.
- App IDs are 2–20 lowercase letters or digits, starting with a letter. They
  have no separators, so the same string is valid as a repository name, DNS
  label, Kubernetes namespace suffix, bucket component and Roc identifier.
  `tofu` and every ID starting with `day2` are reserved. Wherever an app ID
  names something, the platform's own name beside it starts with `day2` (the
  `day2-<name>` repositories and the SDK image repository `<registry>/day2`),
  and the shared state bucket `<project>-tofu-state` sits beside each app's
  `<project>-<id>-state`.

## Derived names

Nothing below can be configured, restated or overridden.

| Name | Value |
| --- | --- |
| Apply identity | `<org>-infra@<project>.iam.gserviceaccount.com` |
| Instance repository | `<org>/day2-instance` |
| CI repository | `<org>/day2-ci` |
| Required app check | `<org>/day2-ci: day2 / verification (pull_request)` |
| Forge bot | `day2-instance`, the forge user `instance apply` reconciles the org as (see [Forge](#forge)) |
| Source team | `day2-application-sources`, the org team every platform repository is in |
| Forge token secret | Secret Manager secret `day2-forge-token` in `<project>`: the forge bot's token and its forge, read only by `instance apply` |
| App CI workload identity | pool `day2-ci` with providers `gitea` (pushes and manual runs on main) and `gitea-pr` (pull request runs), in the `project` root when `forge.oidc` is set; the store step's audience is `https://iam.googleapis.com/projects/<project number>/locations/global/workloadIdentityPools/day2-ci/providers/<provider>`, the run event's provider |
| App CI principal | main runs use `principalSet://iam.googleapis.com/projects/<project number>/locations/global/workloadIdentityPools/day2-ci/attribute.repository_id/<forge ID of <org>/<id>>`. Pull request runs use `attribute.pull_request_repository_id`. |
| App CI token request | `<forge.oidc>/token?v=1&repository=<org>/<id>`, rendered into the store step when `forge.oidc` is set |
| Artifact registry | `<region>-docker.pkg.dev/<project>` |
| SDK image registry | `<region>-docker.pkg.dev/<project>/day2` |
| Shared OpenTofu state bucket | `<project>-tofu-state` |
| Platform root state | bucket `<project>-tofu-state`, prefixes `foundation` (project), `platform/cluster`, `platform/tenancy`, `platform/app` (app edges) and `day2` (roots an instance opts into, such as its CI integration); the security shell's prefix is not derived yet |
| Cluster | `day2`, kube context `gke_<project>_<zone>_day2` |
| Build host | VM `day2-x86-qualify` in `<zone>`, the qualification runner stack's, reached through IAP as the apply identity |
| App admins | the app's `owners` and the apply identity, sorted |
| App repository | `<org>/<id>` |
| App hostname | `<id>.<domains.apps>` |
| App namespace | `app-<id>` (prefix `app-`) |
| App image | `<region>-docker.pkg.dev/<project>/<id>/<id>` |
| App state | bucket `<project>-<id>-state`, prefix `day2-app/<id>` |
| App edge state | bucket `<project>-tofu-state`, prefix `platform/app/<id>` |
| App backups | `<project>-<id>-backups` |
| App CI results | `<project>-<id>-ci` in the app's `app-edge` root when `forge.oidc` is set. Main runs write under `<sdk>/` and pull request runs under `pr/<sdk>/`. |
| App resources | from `size`: `standard` 512 MiB, `large` 2048 MiB; both 1000m CPU, 1024 processes, 4 concurrent requests, 30 s shutdown and a 5 GiB SQLite volume |
| Extension downloads | `/downloads/<id>.crx` (the CRX filename `<id>.crx`) and `/downloads/updates.xml`, when `extension` is set: the app edge's `public_download_paths`, sorted, and the only download paths that bypass IAP |
| Extension update URL | `https://<id>.<domains.apps>/downloads/updates.xml`, when `extension` is set |
| Extension signing key | Secret Manager secret `<id>-chrome-extension-signing-key`, when `extension` is set |

The apply identity is the service account the instance applies its roots and
maintains its apps as. The instance's bootstrap creates it; the platform only
names it. It is one of every app's admins so automatic maintenance can act on
the app after activation. Like every admin it passes the app's owner checks,
which cover audit history, app secrets and SQLite downloads; it already
controls the cluster the app runs on, and it is not among the IAP members. The
`owners` authority selector still admits only the people among the admins.

No two apps may pin the same `extension`: an extension ID is one key, one
update URL and one Admin policy entry.

The required app check is the status Gitea posts for the required org-scoped
workflow in `<org>/day2-ci`. The derived name is the required pattern of that
workflow's registration in the org's Actions settings, not a branch protection
status context: a protection context matches any status by name, so anyone who
can post a status could satisfy it. Through the registration, Gitea counts the
status only when its Actions user produced it for that source workflow, so
neither an app's own workflow nor an API caller can satisfy it. The gate
applies to every branch in the org that has a protection rule, even one with
its own status checks off; a branch with no rule is not gated. `instance
apply` sets the registration through the forge's scoped-workflow API (see
[Forge](#forge)); the derived name is the registration's one required pattern,
so changing the pattern is a change to that one derivation in
[InstanceSpec.roc](../cli/InstanceSpec.roc).

The forge org belongs to the instance: its repositories are exactly
`day2-instance`, `day2-ci` and one repository per app. Every repository the
platform owns is named `day2-<name>`, and no app ID starts with `day2`, so an
app can never take a platform name.

## Forge

`instance plan` and `instance apply` run a forge step before any root: the
project root and each app edge read their repositories' IDs, so those
repositories must exist first. The desired state is derived from `day2.json`
alone, rendered into the plan or apply request by
[InstanceRender.roc](../cli/InstanceRender.roc), validated again by the host
against the roots it renders, and reconciled by
[InstanceForge.roc](../ops/InstanceForge.roc) step by step:

1. **identity** (apply only): the token must belong to the forge bot,
   `day2-instance` (`GET /user`). A credential that could not be read, or that
   names another forge, fails this step before any forge request (see
   **Credential** below).
2. **repositories**: `<org>/day2-ci` and `<org>/<id>` for every app, exactly
   under those names in the org (a redirect is never followed), private, on
   `main` with at least one commit, neither archived nor a mirror, with
   Actions enabled. Apply creates a missing one (`POST /orgs/<org>/repos`:
   private, default branch `main`, `auto_init`), so `main` holds Gitea's
   default README before its rule blocks direct pushes, and the app's first
   change is a gated pull request. It enables Actions where they are off. A
   repository that is public, on another default branch, empty, archived or a
   mirror is `refused`: apply never changes it, and an operator does. There is
   no app template yet; the closed world (roadmap step 5) adds the scaffold.
3. **protection**: every repository has exactly one protection rule, `main`,
   in one canonical shape: direct push disabled, the branch's own status
   checks off (the scoped workflow's gate needs only a rule to exist), no
   required approvals, `block_admin_merge_override`, and every other field at
   Gitea's default. On `<org>/day2-ci` the bot alone may push or merge (push
   and merge allowlists of exactly that user): apply commits the workflow
   there, and nothing else may change it. The rules are listed, so no other
   rule can match `main` ahead of the canonical one: any other rule makes the
   repository `refused` (`other_rules`), and apply never deletes or reorders
   it. Apply creates a missing rule, sends the whole canonical rule when any
   platform-owned field differs, and lists the rules again afterwards. Each
   rule decodes exactly: a field the platform does not know fails the step
   rather than being left unreviewed.
4. **team**: every repository is in the org team `day2-application-sources`,
   whose read access the [deploy reads](#deploy-reads) need. The team must
   already exist; the step fails if it does not, and apply never changes its
   units or members. No other team is touched.
5. **workflow**: with `forge.oidc`, `.gitea/scoped_workflows/verification.yml`
   on `<org>/day2-ci`'s `main` is exactly what `instance ci-workflow` renders.
   The CLI renders it with the same renderer and host inputs before it starts
   the plan or apply. Apply commits it through the contents API when it
   differs, as the bot, with the fixed message `Render app CI's workflow from
   day2.json`, straight to `main`: there is no pull request. Apply commits
   only the file the reviewed plan rendered: right before a commit, its
   rendered digest must equal the reviewed receipt's
   `forge.workflow.rendered` (`forge_workflow_unreviewed`). An apply with
   nothing to commit needs no such match. If the CLI could not read the workflow's
   inputs, this step fails (`forge_workflow_unrendered`) and the CLI's reason
   is written to `forge-workflow.error` beside the receipt.
6. **registration**: with `forge.oidc`, `<org>/day2-ci` is a registered
   scoped-workflow source of the org and `verification.yml` is required with
   exactly the [required app check](#derived-names) as its pattern
   (`/orgs/<org>/actions/scoped-workflows`). Other sources, and the source's
   other workflows, are left alone. The workflow is committed first, because
   the forge requires it before its registration.

Without `forge.oidc` the workflow and its registration are `unrendered`, and
the other steps still run.

- **Credential.** Apply reconciles as the bot. Its token is in the Secret
  Manager secret `day2-forge-token` in `gcp.project`, as exactly
  `{"server": "<forge.server>", "token": "<token>"}`. Apply reads it the way
  it reads the DNS token (`gcloud secrets versions access latest`, with the
  apply identity's ambient credentials) and holds it in memory only. A secret
  whose `server` is not `day2.json`'s `forge.server` is refused before the
  token is sent anywhere, so a change to `forge.server` cannot send the bot's
  token to another host. The token goes only to `forge.server` and never
  reaches OpenTofu, gcloud, docker, a log or the output. It is never an
  environment variable: a CI secret of the instance repository reaches every
  workflow there, pull request jobs included.
  - An operator creates the secret, its container and its version, outside
    OpenTofu. Unlike the DNS token's container, which the `project` root
    renders, no root can own this one: the forge step runs before every root,
    so a fresh instance's first apply needs the secret before any root exists.
  - Only the apply identity may read it, through the project-level secret
    access its bootstrap already grants for the DNS token. The plan identity
    must never: never add `day2-forge-token` to the instance CI integration's
    `plan_secret_ids`. A plan never reads it.
  - The token needs exactly the scopes `read:user` (the identity step),
    `write:repository` (repositories, rules, contents) and
    `write:organization` (the team and the registration). The bot owns the
    org, so an apply treats a 403 on any forge read as a token without them
    (`forge_token_scope`) and stops. An apply never reports a subject as
    `unreadable` (`forge_apply_unreadable`).
- **Failures.** A failure of one app's repository (its repository, its rule
  or its team access is refused or fails) is that app's alone: its later
  forge steps are `skipped`, the other repositories reconcile, and only that
  app's roots stop (its `app-edge` fails as `failed_forge`, with the reason
  in its `forge.error`, so its `day2-app` root is `skipped`). A failure of the
  identity, `<org>/day2-ci`, the team, the workflow or the registration, or
  any read the forge did not answer, stops the apply: no root runs, every
  root is `skipped`, and the apply exits 6. Either way the receipt is not
  `ok`.
- **A new app** takes two runs. Its plan cannot read the repository that does
  not exist yet, so its `app-edge` (and, on a fresh instance, `project`, for a
  missing `<org>/day2-ci`) is `failed_forge`. Apply accepts that reviewed plan:
  its forge step creates the repository, with its rule and team access, and
  the other roots apply as reviewed. The edge has no reviewed changes, so it
  is `refused_unreviewed` (exit 6) and its `day2-app` root is `skipped`. The
  next plan reads the repository, and the next apply applies the edge; the
  app's `day2-app` root applies once the app has a release selection. In
  instance CI that next run is the apply workflow's next run on `main`: the
  next push there, or a `workflow_dispatch` of it right after the first. A
  fresh instance's `project` root is a shared root, so its refusal stops the
  roots after it until that next run.
- **Apply** never deletes, renames, transfers, archives or reorders anything.
  Beyond the workflow's digest it is not bound to the reviewed plan: the rest
  of the desired state is the committed `day2.json`'s (apply already requires
  it at `HEAD`), every action is additive, and a plan cannot read everything
  apply writes.
- **Writes** go through one POST, PUT and PATCH transport, and the host admits
  each one first against the desired state: only a declared repository, only
  the canonical rule, only the one team, only the workflow's path and rendered
  content, only the one source and workflow. A write is never retried; one
  that went unanswered may have happened, and the next apply reads the forge
  before it writes again.
- **Plan** never reads the bot's secret and never writes. It reads with the
  same token as app CI's forge IDs (`AUTODEPLOY_SOURCE_TOKEN`, else
  `GITEA_TOKEN`) and reports what that token can see: each repository's
  settings, team membership when the team is readable, and the workflow
  file's diff. What it cannot read is `unreadable`, never guessed: Gitea
  answers 404 both for a missing repository and for a private one the token
  cannot see, so a plan never reports a repository as missing; a protection
  rule needs repository admin and the registration an org owner, so apply
  reconciles them. A plan whose token can list rules reports another rule as
  apply would. Without any read token a plan reads nothing. A refused read
  token (401) fails the plan (`forge_read_token_refused`). A failed step fails
  the plan (exit 6), and the next steps and every root still plan.
- **Receipt.** The roots receipt's `forge`: the mode, whether every step ran
  without a failure (`ok`), the token (`read`, `none` or the `bot`'s), the
  bot identity apply verified, each failure (its step, the app repository it
  is scoped to or none when it stopped the apply, and a fixed code such as
  `forge_team_missing`), every subject (`repository`, `protection`, `team`,
  `workflow`, `registration` and `required`, each with its repository and
  outcome) and the workflow file's rendered and current digests. A plan's
  outcomes are `unchanged`, `create`, `change`, `unreadable` and `refused`; an
  apply's are `unchanged`, `created`, `changed` and `refused`, with the fields
  that differed and the workflow commit apply made; `failed` and `skipped`
  mark an app repository's failure. The receipt never holds a forge value, a
  decoder's message or the token. The workflow diff holds the forge's current
  file, so it is written to `forge-workflow.diff` beside the receipt, which
  names it.
- **Not reconciled yet:** `<org>/day2-instance` (the live instance repository
  has not been renamed to its derived name), webhooks, and rejecting a
  repository `day2.json` does not declare, which is the closed world of
  roadmap step 5.

## Rendered inputs

`instance render` lists the core roots every instance applies to serve apps, in
apply order, with each root's platform stack and state backend:

| Root | Stack | State |
| --- | --- | --- |
| `project` | `deploy/gke/stacks/project` | `<project>-tofu-state` / `foundation` |
| `cluster` | `deploy/gke/stacks/cluster` | `<project>-tofu-state` / `platform/cluster` |
| `tenancy` | `deploy/gke/stacks/tenancy` | `<project>-tofu-state` / `platform/tenancy` |
| `app-edge`, per app | `deploy/gke/stacks/app-edge` | `<project>-tofu-state` / `platform/app/<id>` |
| `day2-app`, per app | `deploy/gke/stacks/day2-app` | `<project>-<id>-state` / `day2-app/<id>` |

Every value is a derived name. `foundation` predates the `platform/<root>`
scheme and stays because moving it is a state move. The renderer emits no root
the spec cannot yet describe: the installation security shell
(`security-shell-edge`, `security-shell`), opt-in integrations under
`deploy/integrations/` (such as `gitea-instance-ci`), optional stacks (such as
`qualification-runner`) and roots an instance owns itself. Day2 renders an
app's access policy at release activation from day2-app's `admins`, which this
command renders. `instance plan` and `apply` run every root in this table; a
day2-app root's image, artifact and native admission are its app's
[release inputs](#release-inputs), read when it runs.

### Variables

Each root also carries its variables as one `.tfvars.json` document, named
exactly as its stack declares them. Every value is a derived name, the app's
size preset or a fixed platform constant:

| Root | Rendered variables |
| --- | --- |
| `project` | `project_id`, `region`, `state_bucket_name`, `state_prefixes`; `app_ci` with `forge.oidc` |
| `cluster` | `project_id`, `region`, `zone`, `cluster_name`, `cluster_labels`, `subnet_cidr`, `pod_cidr`, `service_cidr`, `shared_node_pod_pids_limit` |
| `tenancy` | `kube_context`, `app_namespace_prefix` |
| `app-edge` | `project_id`, `region`, `cluster_name`, `cluster_location`, `kube_context`, `app_id`, `namespace_prefix`, `domain`, `iap_members`, `deployer_subjects`, `offsite_backup_readers`, `sqlite_storage_gb`, `storage_class_name`, `kube_dns_service_ip`, `cluster_cidrs`, `public_download_paths` (empty without `extension`); `app_ci` with `forge.oidc` |
| `day2-app` | `kube_context`, `app_id`, `namespace`, `installation`, `environment`, `hosted_domain`, `admins`, `org_admins` when selected, `edge_origin`, `runtime_resources`, `pod_pids_limit`, `backup_bucket` |

- **People.** Only the `operators` deploy an app by hand
  (`deployer_subjects`). They also hold every app's off-site backups and are
  named in its IAP members, which also admit `domain:<domains.people>`.
  `owners` get no infrastructure authority. CI service accounts hold
  project-level grants from the instance's bootstrap and are never listed in
  infrastructure inputs. An app's `admins` are its owners and the apply
  identity. The explicitly configured `org_admins` receive app-owner
  permissions on all installed apps, including app secrets and SQLite exports.
  Enable the list after the instance operator and serving runtimes support it.
  The role takes effect when each app activates the updated authority.
- **Sizes.** The app resources row above. Every preset has the same volume
  until resizing is designed: moving an app to a size with a smaller volume
  would try to shrink its PVC, which cannot shrink.
- **Constants.** The cluster network (nodes `10.10.0.0/20`, pods
  `10.20.0.0/16`, services `10.30.0.0/20`, kube-dns `10.30.0.10`), the 1024
  pod PID limit, the `app-sqlite-rwo` storage class and the `production`
  environment. An input at its stack default is rendered only when another
  rendered value is computed from it, so two roots always read the same
  constant.
- **`state_prefixes` is byte-exact.** Each key and value names a conditional
  IAM binding, so changing one replaces that binding.

Everything else is still committed by the instance until the spec can describe
it:
- identity lists that may name its CI service accounts
  (`state_reader_members`, `state_writer_members`,
  `platform_automation_usernames`);
- node counts, the Cloud Asset API opt-in and other project or cluster choices;
- discovered IDs (`project_number`, `cloudflare_zone_id`,
  `backend_service_name`);
- per-app extras: runtime identities, secrets, provider credentials, resource
  catalogs and policies, schedules, pod labels and guardrail overrides
  (`container_max`, `resource_guardrails`).

The instance commits those at fixed paths: `gcp/config/<root>.tfvars` for
`project`, `cluster` and `tenancy`, `gcp/config/app-edge/<id>.tfvars` and
`gcp/config/apps/<id>.tfvars`. Instance CI switches to the rendered variables
before an instance deletes its committed copies.

A committed day2-app input may not set a variable the platform owns: a top-level
assignment (a line that starts with the name, bare or quoted, then `=`) of any
rendered day2-app variable, of `security_requirements`, of the release-profile
switches `release_managed` and `rolling_deploys` (with either, the stack would
ignore the release inputs; the platform deploys only the direct single-app
profile), of `workload_name` (a deploy derives `day2-<id>`) or of
`security_shell_contract` (the security shell is not a rendered root yet). That
root fails with `failed_inputs`. OpenTofu receives the direct release profile,
derived workload name and absent security shell at command-line precedence.
A committed `image` and `artifact_id` are
allowed but never used: the release inputs win over them, and an app with no
release is not run. The instance's own deploy controller still reads the
committed `image` as its source binding's image repository until the
controller moves into the platform.

### Release inputs

A day2-app root's image, artifact and native admission come from its app's
release selection, which the instance's deploy controller writes at
`gs://<project>-tofu-state/day2/app-releases/<id>/selection.json` once a
candidate is approved for deployment. The platform only reads it, in-process,
before the root's init:

- **Read.** The object's generation is read first, then its bytes at exactly
  that generation (at most 1 MiB, no duplicate key at any depth). Only a
  describe that finds the object absent means the app has no release yet; any
  other failure (authentication, network, a server error, a timeout, an object
  replaced between the two reads) fails the root. A failure is never absence,
  and nothing ever falls back to a committed image.
- **Shape.** Exactly `version` (the integer 1), `status` (`activating` or
  `ready`) and `candidate`. A rolling selection is refused: the platform
  deploys only the single-app profile. Plans may inspect an `activating`
  candidate while the stack's activation guards still govern what it can plan.
  A normal apply requires `ready`. The deployment controller finishes
  activations and guarded first installs before recording that status.
- **Candidate.** Checked as [`instance candidate check`](#candidate) checks a
  record, never against the app's current `sdk`, so a selection stays
  deployable across an SDK bump until the next release.
- **SDK release.** The candidate's `qualified_release` manifest is read through
  the [release cache](#release) (only the manifest; a hit after the first
  read). It must be `linux_sqlite_single_v1`, pinned under the registry, and
  the candidate's `security_requirements.containment.evidence.receipt_digest`
  must be its native evidence digest.
- **Rendered.** `release.tfvars.json` holds exactly `image`, `artifact_id` and
  `security_requirements`, values as decoded, keys sorted. It is passed after
  the committed and rendered variables, so it wins.
- **No selection.** The root is `unreleased`: it is not initialized, planned or
  applied, and that is not a failure. A new app is installed by its first
  deploy. `delivery: paused` does not change any of this: it gates promotion,
  not the installed release.
- **Failures** are permanent: the root is `failed_release` with the reason in
  its `release.error`, and the command exits 6. Plan and apply are rerun, not
  retried.
- **Reads.** `gcloud storage` with the ambient credentials, as `instance
  candidate` reads release state: the plan identity needs only object read
  access to the state bucket. The release cache is `$DAY2_RELEASE_CACHE`, else
  `~/.cache/day2-platform-releases`, and must be writable: in instance CI the
  job's environment sets `DAY2_RELEASE_CACHE` to a job-local directory.

## Plan

`instance plan DIRECTORY PLATFORM NEW_DIRECTORY` validates `day2.json`, renders
its inputs, reports the [forge](#forge) org's differences read-only and runs a
read-only OpenTofu plan of every root in apply order: `project`, `cluster`,
`tenancy`, then `app-edge` per app, then `day2-app` per app.

- **Platform.** `PLATFORM` is a git repository that contains the `platform`
  commit. Each root plans a private copy of `deploy/gke/stacks/<stack>` read
  as that commit's git objects. Local or ignored files, replace refs,
  attributes and filters cannot change it. The CLI and its platform host must
  carry exactly that commit's rendering sources (`InstanceSpec`,
  `InstanceRender`, `Names`, `JsonValue`); anything else is refused.
- **Engine.** OpenTofu 1.12.3, found on `PATH` and admitted only if it is the
  official release binary for the host (Linux amd64 or macOS arm64). It is
  copied into `NEW_DIRECTORY` and checked again before every operation, with a
  private CLI configuration, so ambient provider overrides never apply.
- **Inputs.** Each root initializes against its rendered backend and plans with
  a copy of its committed `.tfvars` file, then its rendered variables, so a
  rendered value wins over a committed copy. With `forge.oidc`, the project
  root and each app edge then plan with [app CI's forge IDs](#infrastructure).
  A day2-app root first reads its [release inputs](#release-inputs) and plans
  with them last; an app with no release selection is `unreleased` and not
  planned.
- **New roots.** Each root first lists its exact state object, which needs only
  object read access. If the listing is empty, the root plans against an empty
  local state and is reported as a new root, so no state is created. A missing
  bucket or a denied listing fails the root.
- **Credentials.** Google credentials come from the environment. Only these
  variables pass through: `PATH`, `HOME`, Google credential and account
  selection (including impersonation), and proxy and CA settings. A private
  kubeconfig for the cluster is built from derived names in a temporary
  directory that is removed afterwards. It overrides any committed
  `kubeconfig_path`. App edges read the DNS provider token from the project's
  `cloudflare-api-token` secret, in memory only, and only their plan step sees
  it.
- **Read-only.** It never takes a state lock, never applies, and never writes
  into the platform checkout or the instance. `NEW_DIRECTORY` must be outside
  both and outside the instance's repository, and is created with mode 0700.
- **Output.**
  - Each root's plan, its `tofu show -json` output and logs go to
    `NEW_DIRECTORY`, with `receipt.json`, which records the stacks tree, the
    engine digest and each root's input, plan and show digests, and the
    digest of its changes that a later `instance apply` must match.
  - Each root's `plan.txt` is the plan as OpenTofu prints it, with sensitive
    values masked: what an operator reviews before an apply.
  - The receipt (format 3) records the [forge](#forge) step's report as
    `forge`. Beside it, `forge-workflow.diff` holds the workflow file's diff
    and `forge-workflow.error` why the CLI could not render it, when either
    applies.
  - It also records each day2-app root's `release`: where
    it was read (`selection`, the record's URI, generation, status and digest),
    the candidate record's digest, its source commit, image, artifact, tooling
    image and qualified release, and the digest of its `release.tfvars.json`.
  - Plans hold state values in plain text, so treat the directory like state.
  - Providers are cached once for all roots.
  - Credential material is refused there.
- **Failures.**
  - A root that fails stops only itself; the others still plan. This includes
    a root whose cluster or DNS credentials could not be read, and a project or
    app-edge root whose app CI repository could not be read from the forge
    (`failed_forge`).
  - The command exits 6 if any root or the forge step failed, or if the plan
    could not start.
  - A plan with changes exits 0; its receipt lists every changed resource,
    pending move, import and output change.
- **Not planned:** instances with OAuth workload inputs
  (`gcp/config/oauth-workloads.json`), which fail closed; day2-app's OAuth
  runtime is not in the single-app release profile.
- **Known limits:**
  - Interrupting the command does not yet stop OpenTofu or remove the
    temporary kubeconfig directory; an interrupted apply runs its current root
    to completion without a receipt.
  - Any file in `NEW_DIRECTORY` that the plan did not write fails the receipt.
  - Platform CI pins OpenTofu 1.11.5, while instance plans pin 1.12.3, the
    version that writes instance state.

## Apply

`instance apply DIRECTORY PLATFORM PLAN_DIRECTORY NEW_DIRECTORY` reconciles the
[forge](#forge) org as the forge bot, then runs the same roots with the same
platform, engine, inputs, credentials and output rules as `instance plan`, and
applies them as reviewed. Only operators apply by hand; app owners never do.

- **Reviewed.** `PLAN_DIRECTORY` is a prior `instance plan` output whose
  `plan.txt` files an operator has read. Its receipt records a digest of each
  root's changes: every resource and output change with its actions, its values
  before, after and known only after apply, and their sensitivity. That plan
  must be for the same platform commit and stacks, the same roots, and the same
  backends, committed inputs and rendered variables. A root whose new plan has
  other changes, or that the reviewed plan could not plan, is refused
  (`refused_unreviewed`) unless it has nothing to change; plan and review again.
  A day2-app root's release is read again and compared root by root: a release
  that changed or appeared since the reviewed plan is `refused_unreviewed`, one
  that disappeared is `failed_release`, and one that only moved from
  `activating` to `ready` with the same candidate still applies.
  The receipt is not signed: this binds the apply to a reviewed plan as a
  process step, not as a security boundary against whoever can write the files.
- **One cycle per dependency.** Each root plans again in the apply, after the
  roots before it. A root whose plan depends on what an earlier root just
  applied, such as tenancy right after the cluster is created, differs from the
  reviewed plan and is refused; plan, review and apply again for the next step.
  The same holds for a root whose repository the forge step just created, such
  as a [new app](#forge)'s edge: the reviewed plan recorded it as
  `failed_forge`, which an apply accepts, and it applies on the next run.
- **Committed.** The instance must be a clean git checkout whose `day2.json` and
  every committed input equal their bytes at `HEAD`.
- **day2-app roots,** after their release: init, plan, show and apply as every
  other root; an unreleased app's root runs nothing.
- **Each root, in apply order:** init against its rendered backend, plan with
  the state lock, show, then apply exactly that saved plan. The saved plan's
  digest is checked again before apply, and OpenTofu refuses a saved plan whose
  state changed after it was made, so what was shown is what is applied.
- **New roots.** The real backend is always initialized, and the apply creates
  the root's state. The receipt reports the root as new.
- **Locks and time.** Plans and applies wait up to five minutes for a root's
  state lock. A step that holds the lock (the plan and the apply) and overruns
  (15 minutes for a plan, two hours for an apply) is interrupted so OpenTofu can
  save state and release the lock, and is killed only 30 minutes later.
- **Destructive plans are refused.** A plan that deletes, replaces or forgets a
  resource is never applied; the root reports `refused_destroy` and lists those
  resources. Output removals do not count. Destructive changes need a reviewed
  operator path outside this command.
- **Order.** The forge step runs first, before any credential is read: unless
  it reconciled the forge, no root runs and every root reports `skipped`; an
  app repository it failed stops only that app's `app-edge`
  (`failed_forge`) and so its `day2-app` root.
  `project`, `cluster` and `tenancy` are shared: every later root reads their
  state. The host runs no root until each shared root before it has
  applied, so a failed or refused shared root stops the apply and the roots
  after it report `skipped`. An `app-edge` root reads only the shared roots, so
  its failure stops only itself and its own app's `day2-app` root, which reads
  the edge's platform contract and is then `skipped`. A failed `day2-app` root
  stops nothing else. The host also requires the roots in that order: the core
  roots on one state bucket with distinct prefixes, and each `day2-app` root on
  its app's own `<project>-<id>-state` / `day2-app/<id>`.
- **Cluster credentials.** If the apply changed the cluster root, or the first
  read failed, the kubeconfig is read again once, before the first root that
  needs it.
- **Mode.** The host action fixes plan, apply or deploy, and the request must
  name the same mode, so `instance plan` can never apply.
- **Output.** As for a plan. Root statuses are `no_changes`, `applied`,
  `unreleased`, `refused_destroy`, `refused_unreviewed`, `skipped` and the
  plan's failures (`failed_credentials`, `failed_forge`, `failed_inputs`,
  `failed_release`, `failed_init`, `failed_plan`, `failed_show`) plus
  `failed_apply`. The command
  exits 6 if any root failed or was refused; an unreleased root is not a
  failure. If the output audit fails after an apply, `receipt.json` is still
  written, with `ok: false` and the audit error.
- **Not applied:** the stacks the spec does not model yet; the instance's own
  tooling still applies those.

### Deploy mode

A deploy (`instance deploy`, the stopped-app sequence) runs one app's day2-app
root in a third host mode. Only the deploy's own host action starts it; plan and
apply can never reach it. Its request holds exactly that root, rendered as plan
and apply render it, and the candidate record file being deployed.

- **Stages:** `release` (the candidate file, checked as a selection's candidate
  is, and the committed-input rule), `init` (always the real backend: on a new
  app's first install there is no state yet, and the apply creates it), an
  optional `target`, then `selected`, `plan` (with the state lock), `show` and
  `apply`.
- **Target.** The `instance.json` the root's plan would publish, which `day2
  platform maintain activate` takes as its target: a plan of only
  `kubernetes_config_map_v1.instance`, without the state lock, into its own plan
  file that is never applied. The stack's release admission is not in that
  resource's dependency graph, so it renders while the new image is not yet
  activated. The string's exact bytes go to `instance.json` (mode 0600) in the
  root's directory, with the plan as `target.json` and `target.txt`. It runs at
  most once, after init and before `selected`; a deploy that installs a new
  app skips it. A failure is `failed_target`.
- **Selected.** Just before the locked plan, the app's selection is read again
  at its exact generation and must name exactly the request's candidate, with
  status `activating` or `ready`; otherwise the root is `failed_release` and
  nothing is planned. The selection is the approval record: there is no
  reviewed plan, and destructive plans are still refused.
- **Deadlines.** Shorter than an apply's, because the app is stopped while it
  runs: a lock wait of up to five minutes within each step, 10 minutes for a
  plan and 15 for the apply, then one minute's grace after an interrupt.
  Each OpenTofu show capture has one minute.
- **Output.** As for an apply, with statuses `no_changes`, `applied`,
  `not_applied` (the deploy stopped before the apply), `refused_destroy` and the
  failures, including `failed_target`. The root's `release` records the
  candidate file and the selection `selected` checked, and `target` the
  rendered `instance.json`'s path, digest and size.

## Release

An app's `sdk` is the digest of a qualified SDK release manifest. `instance
release` publishes and fetches those releases in the instance's state bucket,
one object per blob at `gs://<project>-tofu-state/day2/platform-releases/sha256/<hex>`,
named by its sha256. Both names come from `day2.json`.

- **Profile.** `linux_sqlite_single_v1` carries native and strict-admission
  evidence. `linux_sqlite_rwo_v1` adds a passing same-node rolling receipt
  bound to the exact platform commit, images, native qualification and operator.
- **Images.** Each image is digest-pinned in the artifact registry:
  `<region>-docker.pkg.dev/<project>/<repository>/<name>@sha256:<hex>`, in any
  repository there. They are checked against the registry root, not the SDK
  image registry, because existing releases mirror the SDK under an app's
  repository (such as `home/`), the only one app CI's pull credential can read.
- **Publish.** For operators. `REQUEST` names exactly `profile`,
  `platform_commit`, `runtime` and `tooling` (each `{image, config}`), and the
  paths of the `distribution`, `operator` archive and `native` and `strict`
  evidence, relative to the current directory. The rolling profile also
  requires a `rolling` receipt file with all nine acceptance checks and zero
  availability failures.
  - Before anything is pulled or uploaded, the manifest is built from the
    files' identities and checked, and the distribution and evidence must bind
    it: the same commit, images, workflows, toolchain, distribution, operator
    archive and worker.
  - Both images must pull for `linux/amd64` as their qualified image IDs.
  - Each blob is created only if absent. An object that already exists counts
    only once a download of its exact generation has the same digest, so a
    publication resumes but never replaces bytes.
  - The manifest is written to `NEW_MANIFEST`, which must be new, and published
    last, so an incomplete publication is never selectable. Its bytes are its
    fields sorted, indented two spaces, with a final newline. The command prints
    its digest and size; selecting it is a reviewed `day2.json` change.
- **Fetch.** Reads the approved manifest, then the distribution and evidence it
  names, including the rolling receipt for a rolling release. It checks them
  as a publication does and then installs the operator
  CLI and prints its path and the cached manifest, distribution and evidence. It
  needs only read access to the bucket. It verifies integrity and qualification
  evidence, not approval: approval is the digest the caller pinned.
- **Cache.** `$DAY2_RELEASE_CACHE`, else `~/.cache/day2-platform-releases`.
  - Each blob is at `<hex>` (mode 0444) and each operator at `<hex>.operator/`
    (`cli/` executables 0555, other files 0444). Each is guarded by an exclusive
    lock on `<name>.lock`.
  - A miss downloads the object's exact generation into a temporary directory in
    the cache, and renames it in only once verified and synced.
  - Every hit is verified again, operator files one by one, and a changed file
    is refused, never repaired.
  - An operator is extracted with exactly its fixed files, regular files only,
    each of its qualified size and digest.
  - Instance CI images bake an operator at
    `/opt/day2-platform-releases/<hex>.operator/cli/day2` in this layout.
- **Tools.** `gcloud storage` and `docker` from `PATH`, each with a deadline,
  in a cleared environment: only the variables OpenTofu also gets (`PATH`,
  `HOME`, Google credential and account selection, proxy and CA settings),
  and for `docker` the variables that select its daemon and client
  configuration (`DOCKER_HOST`, `DOCKER_CONFIG`, `DOCKER_CONTEXT`,
  `DOCKER_CERT_PATH`, `DOCKER_TLS_VERIFY`). So they keep the ambient Google
  credentials, and no forge or read token reaches them. The same holds for
  `instance ci-workflow`'s reads and the release reads of `instance plan` and
  `apply`.
- **Failures** after the spec validates exit 6 with `release_failed`; argument
  and spec errors exit 2, 3 or 5, as for the other instance commands.
- **Known limits:** an interrupted release command may leave `download-*` or
  `operator-*` temporary directories in the cache root. They are never treated
  as cache hits.

## Source

`instance source` reads an app's source on the instance's Gitea forge for the
instance's existing deploy controller, value for value: a proof either one
writes is valid to the other.

- **Binding.** `BINDING` is a file holding the controller's source binding for
  one app, exactly: `app`, `repository`, `directory`, `runtime_image`,
  `tooling_image`, `image_repository`, `source` (`forge`, `server`,
  `repository`, `repository_id`, `branch`), `qualified_release`,
  `verification` and `ci_artifact`. It is validated as the controller validates
  it (closed objects, integers that are not booleans, no duplicate keys), then
  against `day2.json`: the source server is `forge.server`, the repository is in
  `forge.org` and is not one of the platform's own repositories (a name that
  starts with `day2-`, in any case), the app is one of `apps`, and
  `qualified_release` and `verification.cases` are that app's `sdk` and
  `verification`. Images must be under the app's directory in the artifact
  registry.
  - The binding is the transitional input from the instance's existing deploy
    controller, not a spec field. Its repository and image names restate names
    `day2.json` derives, so they are checked only for ownership (the org and the
    app): one live app still predates the derived names.
  - The binding goes away when the deploy controller moves into the platform;
    the rename to the derived names happens in roadmap step 4.
- **head.** The repository must still have the bound ID; prints the head commit
  of the bound branch, an exact non-zero commit.
- **archive.** Writes `COMMIT`'s Gitea archive (at most 64 MiB) to
  `NEW_ARCHIVE`.
- **controls.** Reads no spec. Prints the CI-control digest of a source archive
  with one root directory: the sha256 of
  `{"files":[[name,bytes,hex],...],"version":1}`, sorted by name, over every
  non-Markdown file under `.ci/` except the app-owned `.ci/roc.json`, and
  `.gitea/workflows/roc.yml`. `.ci/roc.json`, `.ci/platform-release.json`,
  `.ci/publish_artifact.py`, `.ci/sdk_release.py` and the workflow must be
  present. Budgets: 8192 entries, 16 MiB per entry, 128 MiB in all, 2 MiB per
  control file. Decompression stops at 160 MiB, and a pax or GNU long-name
  header may declare at most 1 MiB, checked before it is read. An operator
  approves an app's controls by pinning this digest as `ci_artifact.digest`.
- **verify-controls.** First, with no network read, the archive's control digest
  must be the approved one and `.ci/platform-release.json` must be the binding's
  qualified release manifest. Then it reads that manifest through the
  [release cache](#release) and requires `.ci/roc.json` to name its platform
  commit, the binding's app root and its verification seed and cases, with only
  safe Roc test paths. A failed bucket read is permanent (exit 6).
- **checked-artifact.** Waits within the job, up to 2100 s and reading at most
  every 20 s (it prints `Waiting for the exact main commit's checked artifact`
  to stderr once), for the newest push run of `roc.yml` on main at exactly
  `COMMIT`, which must be this repository's own run and must succeed. Then its
  one `roc` job of that attempt must have succeeded, its log must carry exactly
  one `DAY2_CHECKED_APP_V1` receipt for this repository, commit, `INPUTS`, SDK
  and verification profile, and the upload it names must be this run's and not
  expired. The ZIP must hold exactly one unencrypted `app.tar.gz` of the
  receipt's size and digest. Only once the run is still the same successful
  attempt is the archive written to `NEW_ARCHIVE`; the receipt carries the proof
  `{version, run, attempt, job, receipt}` with the log's receipt exactly as
  decoded. This is the path without `forge.oidc`, unchanged.
  - With `forge.oidc`, the same steps read [app CI's stored
    artifact](#deploy-reads) instead, for every app, and the app repository's
    own workflow, its jobs, logs and Gitea artifacts are never read. The receipt
    carries app CI's proof, version 2;
    [cli/fixtures/source-receipt-app-ci.json](../cli/fixtures/source-receipt-app-ci.json)
    pins its shape.
- **Forge reads.** Only the instance's forge, with `AUTODEPLOY_SOURCE_TOKEN`,
  else `GITEA_TOKEN`, sent as `Authorization: token`, never printed. Each read
  has one 90 s window up to its response headers, then 90 s for each read of its
  body, and is bounded: 1 MiB for JSON, 64 MiB for an archive, 8 MiB for a log
  and 130 MiB for an artifact ZIP. Redirects are never followed, except one 302
  from an artifact's ZIP route to an https URL on the forge itself,
  `storage.googleapis.com` or a bucket host under it, with no userinfo, port or
  fragment; only that artifact's same-origin `/raw` route receives the token.
- **ZIP reader.** Hand-written for the one layout the upload transport writes:
  one stored or deflated entry at offset 0, its data descriptor if it has one,
  one central header and the end record, with no extra fields, comments,
  prepended bytes or ZIP64. Local and central headers must agree, a descriptor
  must repeat the central CRC and sizes, and the CRC-32 is checked.
- **Files.** New files are created exclusively and synced; an existing file is
  refused before anything is read from the forge. If a write fails, the partial
  file the command created is removed, and nothing else.
- **Failures** after the spec validates exit 6 with `source_failed` and the
  controller's own message (`source_metadata_http_<code>`,
  `source_repository_identity_changed`, `source_branch_commit_invalid`,
  `source_archive_http_<code>`, `checked_artifact_download_http_<code>`,
  `checked_artifact_redirect_refused`, `main CI did not succeed; ...` and the
  rest). A platform host that cannot start or crashes also exits 6.
- **Retryable failures** exit 7 with `source_unavailable`, `"retryable": true`
  and the code `checked_main_artifact_not_ready` or
  `source_temporarily_unavailable`: HTTP 408, 429 or 5xx, a failed connection, a
  disconnect before the response headers, a failed or short body read, or a
  timeout. Unlike the earlier controller, which treated a disconnect before the
  headers or during a body as permanent, these are retryable on purpose: a
  network blip during a 64 MiB archive or a 130 MiB ZIP must not block a
  deployment until an operator steps in. Argument and spec errors exit 2, 3
  or 5.
- **Known limits:**
  - Only Gitea, and only the instance's own forge.
  - Some archive shapes are refused that other tar readers interpret
    differently; git never writes them, so only a malicious forge could. They
    are:
    - a pax global header with a record other than `comment`, or after a
      pending extension, and an extension with no member after it;
    - a GNU long name or link beside a different pax path or link path, two
      pax headers for one member, and a duplicate `path`, `size` or
      `linkpath` record;
    - `GNU.sparse.*` records, and a pax `size` that is not canonical decimal or
      differs from the header's;
    - a name with a NUL, and a non-ustar header with a prefix field;
    - sparse and Solaris entries;
    - data on a link, device, FIFO or directory entry.
  - JSON the earlier controller accepted is refused when it holds:
    - a float or boolean where an integer is required;
    - an integer of 2^64 or more;
    - nesting deeper than 32 levels.
  - A `.ci/roc.json` with a UTF-8 byte-order mark, or in UTF-16, is refused; the
    earlier controller accepted it.

## Candidate

`instance candidate` is the instance deploy controller's candidate build, value
for value: a record either one writes serves the other. It runs in the
instance's CI job, from the job image's linux-x86_64 CLI, with the apply
identity's credentials and the forge token of [`instance source`](#source).

- **Binding.** `build` takes the same transitional binding file as `instance
  source`, checked the same way against `day2.json`. A binding without
  `qualified_release` and `verification` is refused: candidates are only ever
  built from a checked main artifact. Repository-local CI also requires the
  `ci_artifact` contract. With `forge.oidc`, the scoped workflow and its
  version 2 proof supply the CI identity, so the binding can omit that contract.
- **Records.** In the state bucket, under
  `gs://<project>-tofu-state/day2/app-releases/<app>/`:
  - `candidates/<binding digest>/<commit>.json`: the candidate for a binding and
    a source commit;
  - `checked-inputs/<binding digest>/<inputs hex>.json`: the same shape, for the
    binding and the app's checked source inputs;
  - `builds/<binding digest>/<commit>.log`: the native build's log, or a reuse
    proof;
  - `extensions/v1/<artifact ID>.json`: the extension pin an artifact's public
    downloads passed against (`{"version": 1, "app", "artifact_id",
    "extension"}`, the pin or null). The check's version is in the path, so a
    change to what the check accepts checks every artifact again.

  A record's bytes are its fields with sorted keys, `", "` and `": "`
  separators, ASCII escapes and a final newline (Python's `json.dumps(value,
  sort_keys=True)`); the binding digest is the sha256 hex of the binding encoded
  the same way, without the newline. A record is read at its exact generation
  and created only while absent (`--if-generation-match=0`); an object that
  cannot be read for any reason other than absence is a refusal. Logs and reuse
  proofs replace what is there.
- **build.**
  - The stored candidate record for the binding and `COMMIT`, validated as
    `check` does and required to be this binding's and commit's, is the answer.
  - Otherwise: read the commit's archive and its source inputs (below).
    For instances using repository-local CI, run `verify-controls` before
    looking up the checked-inputs record. With `forge.oidc`, the source archive
    can omit repository-local workflow files. A cached result must be
    for this binding and inputs and checked at its own commit. For its own
    commit it is the answer as it is; for another commit the answer is the same
    record with this commit and this commit's build log, which receives the
    reuse proof (`kind: checked-input-reuse`, the binding digest, both commits,
    the inputs, the checked log, the image and the artifact).
  - Otherwise: the checked artifact, as `checked-artifact` fetches it (with
    `forge.oidc`, from [app CI](#deploy-reads), and only a version 2 proof is
    accepted; without it, only version 1); the
    binding's release manifest, distribution and evidence through the [release
    cache](#release), bound as a fetch binds them (the operator is not
    installed); then a native build on the build host (below). Its result must
    be this binding's, commit's, inputs' and checked artifact's; its log is
    archived and the checked-inputs record is created.
  - A record's `ci_artifact` is the proof it was built from, and `check`,
    deploys and release reads check either version exactly.
  - Every answer serves a release of the extension day2.json pins for the app
    now ([Chrome extensions](CHROME-EXTENSIONS.md#deploys)). A native build
    checks the artifact it downloaded before the build host is used, and
    `collect` records the result once the build host has admitted it. A stored
    or cached candidate is answered only when its artifact's `extensions/`
    record names the current pin. Without a record, including for every
    candidate built before the check, a cached result is not reused (this
    commit's checked artifact is built) and a stored candidate is refused. A
    mismatch is always a refusal. `check`, `preflight` and `instance deploy`
    don't check the pin: they put an already selected candidate into service.
  - With `forge.oidc`, a build writes only version 2 records. A cached
    checked-inputs record of version 1 is kept as it is but never reused or
    written over: the artifact is read from app CI and built again, and only the
    commit's candidate record is created.
  - Version 1 records written before `forge.oidc` was set stay valid for
    `check`, `preflight` and deploys. With `forge.oidc`, `build` no longer
    answers with a stored one either: only a native build writes an
    `extensions/` record, and none was written for them. They are
    grandfathered under the trust model they were built with, not a downgrade
    path: no new version 1 record can be created once `forge.oidc` is set. A
    record is created once, at a path keyed by the binding digest and the commit
    or the source inputs, so a version 1 record is never replaced; refusing it
    would fail every app's current selection in plan and apply until the app is
    rebuilt and selected again.
  - Last, the candidate record is created if it is new, and its exact bytes are
    written to `NEW_CANDIDATE`. The receipt names the outcome (`stored`,
    `reused` or `built`), the record, the build log, the image and the artifact,
    and, for a native build, the bytes and milliseconds the copy to the build
    host took.
- **Source inputs.** The sha256 of `{"files":[[name,size,hex],...],"version":1}`
  (compact, sorted keys) over the app's files below its directory, in path-part
  order, with tarfile's (surrogateescape) names. The archive is read as
  `instance source` reads one; a member is in the app when the directory is `.`
  or the member is the directory or below it, and a top-level `.ci/` or
  `.gitea/` member never is. Every member counts against 16 MiB each, 128 MiB in
  all and 8192 entries; only directories, regular files and links outside the
  app are allowed; a duplicate file, a file where a directory is or a file below
  a file is refused; at least one file and `<directory>/App.roc` must exist.
- **Build host.** The derived build host, through `gcloud compute ssh` and `scp`
  over IAP as the apply identity. A private job directory
  `/tmp/day2-build-<32 hex>` (`/tmp/day2-sdk-probe-<32 hex>` for `preflight`)
  is created mode 0700 and filled with the request, its inputs and the running
  CLI's four `cli/` files, compressed in transit over the authenticated SSH
  channel; the CLI runs there as root. Each gcloud command runs in its own
  process group, killed whole at its deadline. A failed command's stderr (the
  remote run's included) goes to the job's stderr, the job log, never to an
  error, a receipt or a record. Once the directory exists, a build's failure
  copies its build log back to the build log path as private evidence (`build
  failed; private evidence: <uri>` on stderr). The directory is then removed,
  unless the session there may still be running (this job's deadline passed, or
  ssh lost the connection): it is left in place, said so, and that session ends
  by its own budget.
- **Budgets.** The deploy job allows the remote build 5400 s and gives the build
  host's session a budget of 4800 s, from its start: the slot wait (at most
  900 s) and every Docker command (each at most its own deadline, 60 s to
  3600 s) fit in what is left, and no step starts after it. The 600 s margin
  covers SSH and IAP setup, starting the CLI and the cleanup after a failure (at
  most 120 s of operation logs, then two Docker removals of at most 120 s
  each). A probe has 300 s and a budget of 180 s (a probe lock wait of at most
  60 s, the login and the probe).
- **native-build.** On the build host, as root, in the job directory (which must
  be private):
  - every other job file is checked against the request's identity first
    (which catches a short or corrupt copy; the running CLI cannot vouch for
    itself, and logs its own files' digests), then the binding's release, images
    and native evidence; each file read later is checked again on the bytes
    read;
  - one of two build slots is taken: an exclusive lock on
    `/var/lock/day2-app-builds/<slot>` within 900 s, container
    `day2-app-slot-<slot>`, reaped first;
  - the source inputs are computed again and the checked artifact's provenance
    is validated; the artifact is extracted for transport only (one directory,
    regular files of mode 0444 or 0555, at most 4096 entries and 128 MiB);
  - the binding's tooling image runs with the native profile (no network,
    6 GiB, 4 CPUs, 512 processes, private cgroup namespace, bounded tmpfs), its
    own ABI seed restored when it has one; its maintenance protocol is proven.
    Files copied out of the image (the ABI seed and the Dockerfile) land in the
    slot's root-only staging directory and are used only when each is a single
    regular file within its bound, checked and made read-only on its opened
    descriptor; anything else, a link included, is refused;
    its `linux-artifact-security` admits the artifact against the release's
    native evidence; the artifact is packaged on the runtime image with the
    tooling's own Dockerfile, pushed, and its one exact digest read back;
  - `result.json` and `build.log` belong to the directory's owner, mode 0600.
    The log starts with the promotion header and the provenance proof, then
    names the CLI files' digests. After a Docker failure up to 16 native
    operation logs are kept, and the error is logged last.
- **native-probe.** The tooling image's maintenance protocol, under the probe's
  own lock (`/var/lock/day2-app-builds/probe`) and from its fresh private Docker
  configuration, without a build slot. `preflight` runs it for a candidate
  record before any app is stopped.
- **Registry token.** The build host's own service account token from its
  metadata server, given to `docker login` on stdin only, twice per build (the
  second just before the push). The Docker configuration is in a root-only
  directory under `/run/day2-app-builds` (tmpfs), wiped when a slot or the
  probe lock is taken and on every exit, and the token's bytes are overwritten
  once used. The token never appears in an argument, a log, a receipt or an
  error.
- **Build host directories.** The lock directory `/var/lock/day2-app-builds`
  and `/run/day2-app-builds` must be root-owned with mode 0700; otherwise every
  build is refused with what they are.
- **check.** Reads only `day2.json` and the record: the record's exact fields,
  its binding, its native admission, its checked artifact's provenance, its
  app-local images and its build log path, for `APP`, against the derived
  registry and state bucket only, never the app's current `sdk`. Unlike the
  earlier controller, it also requires the binding's source to be an app
  repository on the instance's forge, as `instance source` does:
  `forge.server`, `forge.org`, and no `day2-` repository. `build` checks stored
  and cached records the same way, and so does `preflight`; the build host
  refuses a `day2-` repository too.
- **Failures** after the spec validates exit 6 with `candidate_failed` and the
  controller's own message (`builder returned another source or toolchain`,
  `checked-input cache identity changed`, `native build pool wait budget
  exhausted`, `SDK lacks the required offline admission protocol; ...` and the
  rest). State reads and writes, IAP copies and commands and Docker failures are
  permanent. Only the forge reads of `instance source` stay retryable: exit 7
  with `source_unavailable`.
- **Known limits:**
  - JSON the earlier controller accepted is refused when a record or the
    tooling's admission output holds a duplicate key, a float (`-0`
    included, which Python reads as the integer 0), a boolean where an integer
    is required or an integer of 2^64 or more. The admission output is checked
    before anything is pushed.
  - The CLI copied to the build host must run there: the job image's operator
    and the build host share the Debian 13 / glibc family.
  - A killed `build`, or one whose session may still be running, leaves its job
    directory on the build host's tmpfs until the next reboot; the next build in
    its slot reaps the container.
  - Build logs have no size bound, as before.

## Deploy

`day2 instance deploy DIRECTORY PLATFORM APP CANDIDATE NEW_DIRECTORY` deploys a
selected, preflighted candidate to a single-replica app. Run it with the
instance's apply identity, tools, and a clean checkout, using the CLI built
from `day2.json`'s `platform` commit. The instance controller owns selection
writes, event delivery, promotion policy and the rolling deploy path.

The deploy checks the record against the instance forge, the app, the registry
and the candidate's qualified SDK release. The candidate's verified SDK CLI
runs maintenance using its matching tooling image. A `ready` or `activating`
selection in the instance state bucket must name the exact candidate before
backup, before activation and before the locked apply.

- **Fresh deploy.** Render the target `instance.json` from the `day2-app` root
  before the first stop. Back up and restore the current app, archive the
  backup, then activate the candidate with the rendered target. Apply the
  saved plan for `day2-app/<app>`, wait for rollout and verify the running
  workload, pod, bound artifact and scheduled backup job. Readback also
  compares `instance.json` with the target used for activation.
- **Previously activated or already serving the target.** Apply or confirm the
  same selected candidate, wait for rollout, then verify readback. The
  maintenance backup and activation steps are skipped on these paths.
- **First install.** When the StatefulSet is absent, apply only if app-edge
  has created the app's `data` claim and it is still unbound. A claim with a
  bound volume requires an operator to restore the existing workload and run
  activation against it.

Archives use create-only objects in the app backup bucket under
`deployments/<commit>/<attempt>/{before,after}-activation/`. The deploy checks
each uploaded object's name, size and CRC32C against its local manifest.
`NEW_DIRECTORY` must be new, private and outside the instance and platform
checkouts. It contains the deploy receipt, the app root's receipt and logs,
the operator's output and a private kubeconfig. A successful receipt also
appears as `result.receipt` with `--agent`.

With `--deadline UNIX_SECONDS`, the deploy checks the upper bound on the
remaining steps just before the first stop or roll. If the job cannot fit the
remaining steps, the command exits 7 before it makes a change. The fresh path
reserves up to 9,420 seconds after this check. Account for build, preflight,
and target rendering separately when allocating CI job time.

| Exit | Agent code | Meaning |
| --- | --- | --- |
| 0 | | The selected release passed rollout and readback. |
| 6 | `deploy_failed` | A permanent refusal, a pre-fence failure, or a verified deploy whose final archive failed. Follow the archived maintenance journal if the workload was not restored. |
| 7 | `deploy_unavailable` | A retryable read or insufficient time before the first change. |
| 8 | `deploy_fenced` | The migration fence was crossed, or the resulting workload state is uncertain. Keep the same candidate and recover or roll forward. |

An active checkpoint with a migration fence needs the operator's recovery
journal. This command can resume a rollout for a candidate that the operator
already stamped as activated, but it does not persist the exact request bytes
needed to resume an interrupted migration. Use `day2 platform maintain
recover` with the archived journal when the error requests recovery. The
failure-injection and first-install checks use local substitutes for the
operator, kubectl, gcloud, and the app-root runner. Production rollout and
recovery behavior still needs live qualification.

## App CI

App CI is the [required check](#derived-names) for every app repository. The
org-scoped workflow in `<org>/day2-ci` controls when Gitea runs the job. Each
job runs four `day2` commands. The YAML chooses the check's optional merge
base (see [Workflow](#workflow)).

1. `day2 ci fetch DIRECTORY` reads the run and its trees from the forge.
2. `day2 ci reuse DIRECTORY CASES` looks, for main's push run, for the result
   an earlier run stored under the same key: an earlier push run on main's, or
   a pull request run's. A UI-only pull request looks up the checked result for
   its exact merge base (see [Reuse](#reuse)).
3. `day2 ci check [--reuse DIRECTORY/reuse] DIRECTORY/head [DIRECTORY/base]
   CASES DIRECTORY/out` checks them, reading only local trees (see
   [Check](#check) and the CLI's [README](../cli/README.md)).
4. `day2 ci store DIRECTORY CASES` stores what the check wrote in the app's CI
   bucket, in the run's lane: a push run on main's in the main lane, a pull
   request run's below `pr/` (see [Store](#store)).

The bucket and the federation it trusts are rendered roots' resources (see
[Infrastructure](#infrastructure)).

### Workflow

`day2 instance ci-workflow DIRECTORY` prints the workflow file,
`.gitea/scoped_workflows/verification.yml` in `<org>/day2-ci`, rendered from
`day2.json` by a pure renderer
([InstanceCiWorkflow.roc](../cli/InstanceCiWorkflow.roc)). The host reads two
inputs for it, with the ambient Google credentials and nothing else of the
environment (as [release](#release) tools run). `--agent` returns the file in
`result.workflow`. [cli/fixtures/ci-workflow.yml](../cli/fixtures/ci-workflow.yml)
pins the fixture instance's file. `instance apply` renders the same file with
the same inputs and commits it to `<org>/day2-ci` whenever it differs, and
`instance plan` shows the diff (see [Forge](#forge)), so the rollout
constraints below hold for the `day2.json` an apply runs.

- **Inputs.** The project's number (`gcloud projects describe`), which the
  provider audience names. Each app's tooling image and tooling distribution:
  the digest-pinned `tooling.image` and the `distribution` digest of the
  release manifest its `sdk` selects, read through the [release cache](#release)
  and pinned under the instance's registry, as a binding's `tooling_image` is.
- **Name.** The workflow is `day2` with one job, `verification`, so the
  statuses are `day2 / verification (pull_request)` and
  `day2 / verification (push)`.
- **Triggers.** `pull_request`, `push` to `main`, and a manual run of scoped
  `verification.yml` on `main`. After selecting a new SDK and applying the
  rendered workflow and federation, an operator can run the app's scoped
  verification from its Actions page on `main` to publish a checked artifact
  on the new SDK without a source commit. The selected SDK tooling must support
  the `workflow_dispatch` event.
- **Documentation.** Gitea's scoped `x-gitea-pull-request-paths-ignore-plain`
  filter compares the PR head to its merge base. If every changed path
  matches the listed prose paths and each change is to a non-executable
  regular file, Gitea posts the required skipped status without allocating
  a runner. An empty or unavailable diff runs verification. Gitea versions
  without the filter run every PR. Pushes to `main` still publish results
  for their exact commit so a deployment with a cache miss can proceed.
- **Standalone JavaScript.** A proved regular-file change limited to
  JavaScript in `tests/` or `tools/` runs the JavaScript lane and fetches
  only the head archive. Gitea supplies the bounded change list before it
  queues the job. When an instance sets `forge.lightweight_ci_label`, Gitea
  selects that runner label when it queues the lightweight job.
- **Concurrency.** A pull request's verification run supersedes earlier runs
  for that pull request. Gitea cancels old work when it updates the PR head,
  including when the replacement head qualifies for a skipped check. Each
  push run has its own group because it can publish a release artifact.
- **Repositories.** A map, keyed by app repository and rendered inline into
  each expression that needs it, gives each app its tooling image, `verification`
  cases, CI bucket, provider audiences (`pull_request` uses `gitea-pr`,
  and main events use `gitea`), `sdk` and
  tooling distribution. The job's `if:` runs only for
  repositories in the map. The map is never a repository or org variable: a
  repository variable overrides an org one, so an app could redirect its own CI.
  Gitea specializes the map before executing the workflow and exposes a digest
  of the executed definition. A change to another app's entry alone preserves
  this app's cache eligibility.
- **Job.** `runs-on: [self-hosted, <org>, linux, X64]`, the SDK tooling image
  as the container, with the apps' earlier `roc` job's options: 6 GiB, 4 CPUs,
  512 processes and the bounded tmpfs mounts over `/workspace/platform/artifacts`
  and `/workspace/platform/crates/worker/generated`. Standalone JavaScript
  jobs use 2 GiB and 2 CPUs. `ci check` initializes that
  generated mount from the image's reviewed ABI seed, and the build still
  requires its glue to equal it. `permissions` are `contents: read` and
  `id-token: write`, as the instance CI workflow has, and `actions: read`,
  which [reuse](#reuse) needs to read the app repository's own run records.
  The block is workflow-wide, so every job token gets it, pull request runs'
  included, and on the app repository it also reads run logs, artifacts and
  tasks: what anyone who can read the repository's Actions already sees.
  Fetch reads the merge base from the event, so no pull request permission
  is needed. Reuse also reads its own repository's commit archives and
  commit records (`git/commits`, for their trees), which `contents: read`
  covers.
- **Steps.** fetch, reuse, check and store, each one
  `/workspace/platform/cli/day2` command in `/tmp/day2-ci`. Only fetch and
  reuse, which run before any app code, receive `GITHUB_TOKEN`, and only reuse
  and store `ACTIONS_ID_TOKEN_REQUEST_TOKEN` (all `${{ secrets.GITHUB_TOKEN }}`)
  and the store inputs. Each of those steps' `env:` holds every store input,
  the token request `ACTIONS_ID_TOKEN_REQUEST_URL: <forge.oidc>/token?v=1&repository=${{
  github.repository }}` included: Gitea mints no OIDC token itself, and a
  value in a step's own `env:` is one an earlier step cannot replace through
  `$GITHUB_ENV`. `DAY2_CI_AUDIENCE` is the run event's
  (`<map>[github.repository].audience[github.event_name]`): store federates a
  push run on main as the push provider and a pull request run as the pull
  request provider; reuse reads it only on a push run. Reuse and store also
  get the `verification` cases, as check does: they are the key's.
- **Extension.** The check step's `env:` holds `DAY2_CI_EXTENSION`, the app's
  extension pin from the map: `null`, or its ID, CRX filename and update URL
  (`${{ toJSON(<map>[github.repository].extension) }}`). Check verifies the
  app's extension release against it, so the release's identity and names
  come from `day2.json`, never from the app repository. An SDK that predates
  the variable ignores it, so the workflow renders it for every app; an SDK
  that reads it refuses a run without it, so render the workflow before any app
  selects such an SDK.
  - Such an SDK also refuses an extension source that still declares the
    names it injects, and CI runs the SDK `apps.<id>.sdk` selects, which an
    app pull request cannot change. Move an extension app in two steps: select
    the SDK, then merge the app's change that drops `extension.json` and the
    manifest's `key` and `update_url`, raises the version and packs the release
    with `day2 instance extension pack`. In between, the app's CI fails, so
    merge that change right after the selection; a deploy meanwhile still takes
    the last checked main commit's stored artifact, whose release still names
    the pinned ID and update URL.
- **Logic.** The check step passes `--reuse /tmp/day2-ci/reuse` for both
  events and `/tmp/day2-ci/base` only for pull requests. The reuse and check
  recipes decide what the current run can reuse. Store chooses the lane
  from the run's event.
- **Rollout.** The workflow runs `ci reuse` and `ci check --reuse` from each
  app's tooling image, the one its selected SDK release (`apps.<id>.sdk`)
  pins. Apply this workflow only once every app's selected SDK carries those
  commands; an app on an older SDK fails its reuse step, and so
  its required check, on every run. Afterwards no app can select an SDK below
  them without failing its CI until the workflow is rendered from an older
  platform again, which drops reuse for every app. The renderer does not
  check this: a release manifest names its `platform_commit`, but telling
  whether that commit carries a command needs the platform's history, which
  neither the pure renderer nor its host inputs (gcloud and the release
  cache) have, and the manifest has no field for it. The pull request lane
  adds two preconditions, in [RELEASING.md](../RELEASING.md#turning-on-the-pull-request-lane):
  the `gitea-pr` provider, its conditioned grants and git-oidc's pull request
  grant must be live, and every app's selected SDK must take `ci store
  DIRECTORY CASES`, store pull request runs with their marker and reuse from
  both lanes, before the workflow with the event-keyed audience is committed.
- **Trust.** Check runs the app's code (its Roc build and tests, its
  verification campaign) in the same container as the other steps, and the
  platform claims no hostile-code containment. Keeping the tokens out of the
  check step's `env:` therefore stops only accidental exposure. Code that
  check runs could still:
  - rewrite `DIRECTORY`, including the artifact, the receipt and the record;
  - set variables for later steps through `$GITHUB_ENV` (such as
    `LD_PRELOAD`);
  - replace platform files that are writable in the image;
  - read a token that a runner exports to every step. act's
    `ACTIONS_RUNTIME_TOKEN` is unverified here.

  So a pull request run's artifact, and anything its store step uploads, is
  its author's evidence, not the platform's. Store keeps it apart: below
  `pr/`, with an identity that can create objects nowhere else and read
  nothing, which a deploy never reads, and main reuses it only through the
  forge's binding of its source ([Reuse](#reuse)). Main's push run runs
  reviewed code. Store checks a run's record, receipt and inputs for
  consistency, not for tampering, and it ignores proxy variables. Running
  check as another user, with the platform and the run directory read-only
  except `out/`, is the open fix. Reuse runs before check, so no app code has
  run when it reads, and a push run that reuses runs no app code at all:
  check's remaining lanes only read and lint the tree.

### Fetch

`ci fetch NEW_DIRECTORY` is the job's first step and the only one, with the
store step, that receives the job token.

- **Run.** It reads the Gitea Actions variables `GITHUB_EVENT_NAME`,
  `GITHUB_EVENT_PATH`, `GITHUB_REPOSITORY`, `GITHUB_SERVER_URL`, `GITHUB_SHA`,
  `GITHUB_RUN_ID` and `GITHUB_RUN_ATTEMPT`, all required, and
  `GITHUB_WORKFLOW_SHA` when the runner exports it. A scoped run's
  repository, commit and token are the consuming app repository's.
  `GITHUB_REPOSITORY` must be `<org>/<id>` for an app ID, never a `day2-`
  repository. A refusal names a variable, never its value.
- **Events.** The payload must describe the same repository and commit.
  - `pull_request`: the head is the pull request's head commit. The base is
    its merge base, as the apps' earlier routing used (`git merge-base` of the
    base and head commits). The event names it: `pull_request.merge_base`, the
    merge base Gitea computed. Gitea's compare API reports none. A pull request
    whose head repository is not the base repository is refused: a fork's, or
    one whose head repository was deleted. Gitea's AGit-flow pull requests
    have the base repository as their head, so they are not refused.
  - `push`: only to `refs/heads/main`, with no base, so every lane runs and
    the run produces its artifact.
  - Any other event is refused.
- **Forge reads.** The job token comes from `GITHUB_TOKEN`, which the workflow
  sets for this step alone, and goes only to the run's own repository on
  `GITHUB_SERVER_URL`. It is never printed. The repository the token reads must
  have the payload's ID and name. A failed connection or HTTP 408, 429 or 5xx is
  retried as the instance workflows wait for git-oidc: a pause of 2 s doubling
  to 16 s plus up to as much jitter, while the pause and 5 s more fit in 120 s.
  Any other status fails at once with [`instance source`](#source)'s code.
- **Trees.** Each tree is its commit's Gitea archive, read by the code deploy
  uses (`instance_source::Forge::archive`, at most 64 MiB). It is unpacked into
  `NEW_DIRECTORY/head` or `NEW_DIRECTORY/base` by the walk that computes deploy's
  source inputs, so `app/` in the head tree has exactly the source inputs a
  deploy of that commit computes. The report prints them. Both trees get the
  walk's refusals: one root directory, safe paths, deploy's budgets, and only
  directories, regular files and symlinks. A symlink is refused inside the
  head's `app/`, where deploy refuses it. Outside `app/` it is kept with its
  target unresolved, as Home's top-level module links are. Beyond deploy,
  every path is written once and nothing is written below a file or a link,
  so no entry leaves the tree. A name must be UTF-8. A file is 0755 when any
  execute bit is set and 0644 otherwise.
- **Record.** `NEW_DIRECTORY/event.json` is written last. It holds exactly
  `format` (1), `repository`, `repository_id`, `event`, `head`, `base` (null for
  a push), `pull_request` (null for a push), `run`, `attempt` and
  `workflow_commit` (null when the runner does not export it).
  `NEW_DIRECTORY` must be new and is created 0700.
- **Failures** exit 6 with `ci_fetch_failed` and the host's message. A forge
  read that stayed transient for 120 s exits 7 with `ci_fetch_unavailable`,
  `"retryable": true` and `source_temporarily_unavailable`, as
  [`instance source`](#source) does.

### Reuse

`ci reuse DIRECTORY CASES` is the job's second step. About half of main's
merges leave `app/` unchanged, so their push run's key matches an earlier
one's, and most of the rest merge an `app/` a pull request run already built
and verified. Reuse finds that earlier result, in either of
[store](#store)'s lanes, so check can verify it again in well under a minute
instead of building the app and running its campaign.

- **UI-only pull requests.** Changes to regular HTML, CSS and JavaScript
  files under `app/ui/` can reuse the native worker. Changes to other app
  inputs take the ordinary path. Reuse asks the forge for the successful
  scoped main run of the exact merge base, under the same workflow commit,
  SDK and profile. It reads that run's receipt and archive by name, using
  the main lane's custody checks. This identity can read main results by
  name and create objects below `pr/`. It has no bucket list permission.
  Check recaptures the head and compares every native input, including the
  generated template and asset handles, compiler and SDK. An absent or
  incompatible cache uses the ordinary build. Roc file imports take the
  ordinary path because they can embed stage file bytes. On a hit, check
  uses the previously checked native worker and types, admits the new
  templates and browser resources, and runs the campaign on the new
  artifact. The resulting receipt binds the head tree's app and the
  newly packaged artifact. Main accepts a PR result through the same
  whole-tree and custody checks as before.
- **Lanes.** The main lane, `<sdk>/<source inputs>-<cases>/`, holds earlier
  push runs on main; the pull request lane, the same key below `pr/`, holds
  same-repository pull request runs, each with its `run.json` marker. Both
  are read with the push identity's read access. The main lane is listed and
  tried to its end first; the pull request lane is listed only once every
  main attempt was refused, so nothing below `pr/` can keep a main result
  from being reused.
- **Trust.** A stored entry's key and its receipt's `source_inputs` were both
  written by that run's own `ci store` from `DIRECTORY/head/app`, which the
  check step's app code could rewrite, and the platform claims no hostile-code
  containment (see [Workflow](#workflow)). Neither proves which source the
  result is for. So a result is reused only when the forge binds it: it was
  built and verified by a successful app CI run of this repository, of its
  lane's kind (a push run on main, or a pull request run), whose current
  attempt stored it, and the forge's archive of that run's own commit has
  exactly this run's `app/` source inputs, computed by the function a deploy
  binds its own commit's archive with. The key's SDK and cases are likewise
  only the receipt's claim, so the run must also have run this run's
  `<org>/day2-ci` workflow commit: that rendered workflow fixed the app's SDK,
  tooling distribution and cases, so the run's own create-only uploads took
  exactly the names a result for it would be found under. A commit that
  plants its archive under another tree's key, or under a key of an SDK the
  app has not selected yet, is therefore refused, and a later commit never
  reuses it. A re-render of the workflow therefore starts reuse over.
  - **Who wrote it.** Custody names the run a result is found under, so it
    must also prove that run wrote it. In the main lane it does: only main's
    own push runs write there, and every successful one must store, so its
    create-only uploads took those names, and one planted first would have
    made them collide and the run fail. A pull request run need not build,
    and the pull request principal is the repository's, not the run's: any
    pull request run's token, after an escape, could create an artifact and a
    receipt under the name of another pull request run that built nothing,
    with its exact metadata and inside its window. So every pull request run
    with a key creates its `run.json` marker first, create-only, saying
    whether it built, and the pull request lane takes a result only beside a
    marker of that run's own metadata and window that says `built: true`.
    The marker, the artifact and the receipt are all create-only, and the
    marker is written first: once the run succeeded, either its own writes
    took every name, or one of them collided with a name created first and
    the run failed. A run that built nothing wrote `built: false`, so
    whatever stands beside it is another writer's.
  - **The pull request lane.** A pull request's code is unreviewed, and code
    the check step runs can rewrite what store uploads. What it can reach is
    bounded by identity: the pull request provider's principal creates objects
    only below `pr/`, and can read main's receipts and artifacts by name
    (see [Infrastructure](#infrastructure)). A pull request run cannot write
    main's lane, and a deploy never reads `pr/`. Within `pr/` it can plant a
    result under any key and any run's name, but the marker refuses one under
    a run that did not write it, and the tree binding decides the rest: main
    reuses a pull request run's result only when the git tree of that run's
    own head commit is exactly the git tree of main's head commit. Main
    then reads and runs every one of those files itself, so a planted result
    gains nothing that code could not take on main's own push run. Only
    same-repository pull requests reach here: fetch refuses a fork's, so its
    run never succeeds, and git-oidc mints no token for one.
  - **The whole tree, not only `app/`.** The source inputs cover `app/`,
    which is all the build and the campaign read, and they still bind both
    lanes. A pull request's check step also parses the head tree's `.roc` and
    JavaScript files outside `app/` with the pinned formatter and linter, and
    one of those files could exploit them. So a pull request run's result is
    reused only when the forge's git tree of its head commit (`commit.tree.sha`
    of `GET /repos/<org>/<id>/git/commits/<commit>`) equals the forge's git
    tree of this run's head commit. Then every file that check read, inside
    `app/` and out, is main's own reviewed file. Equal trees are the case
    reuse exists for: a pull request that was up to date with main merges a
    commit with the same tree. One that was not up to date misses, and main
    builds. A main lane result needs no tree: it ran reviewed code.
- **Run.** `DIRECTORY/event.json` must be this run's record, checked as
  [store](#store) checks it, and `DIRECTORY/reuse` must not exist yet.
- **Key.** `<sdk>/<source inputs>-<cases>/` from `DAY2_CI_SDK`, the source
  inputs of `DIRECTORY/head/app` on main or `DIRECTORY/base/app` on pull
  requests (recomputed), and `CASES`, the app's `verification`. Nothing has run in the job before
  reuse except fetch, which wrote that tree from the forge's archive.
- **Inputs.** `GITHUB_TOKEN` for forge reads, and the store inputs
  (`ACTIONS_ID_TOKEN_REQUEST_URL` and `_TOKEN`, `DAY2_CI_BUCKET`,
  `DAY2_CI_AUDIENCE`, `DAY2_CI_SDK`, `DAY2_CI_DISTRIBUTION`), validated as
  store validates them and bound to the run's app and repository.
- **Steps**, in [CiReuse.roc](../ops/CiReuse.roc)'s order; the host refuses a
  step out of order:
  1. `run`: the forge's record of this run (`GET
     /repos/<org>/<id>/actions/runs/<run>` with the job token) must be app CI's
     scoped verification run of this event: its commit, attempt and workflow
     commit. It names the CI repository's ID; the job token reads only its own
     repository, so `<org>/day2-ci` itself is not read.
  2. `mint` and `exchange`: git-oidc and Google STS, as store mints and
     exchanges, but for `https://www.googleapis.com/auth/devstorage.read_only`.
     The push identity's `roles/storage.objectViewer` includes listing, both
     lanes included.
  3. `list`, for the main lane: every name under the key, one GCS JSON API
     page of at most 1000 names at a time (`fields=items(name),nextPageToken`),
     at most 10 pages. Each `<run>/<attempt>/receipt.json`, the commit marker
     store writes last, is a stored attempt. A lane with more pages is a miss,
     never a partial newest-first. A pull request uses the forge's scoped
     run index for its merge base and takes only that main run's attempt.
  4. For each of its stored attempts, newest run first (then newest attempt),
     the recipe runs the lane's custody steps until one refuses it. Once every
     one is refused, or the lane listed none, `list` runs again for the pull
     request lane, under `pr/` and the key, with its own 10 pages, and its
     attempts follow the same way. At most 8 attempts are tried in all. Main's
     lane goes first, and to its end, because its runs ran reviewed code, and
     so that nothing written below `pr/` can keep a main result from being
     reused: `pr/` is not listed at all when a main attempt is accepted.
     1. `candidate`: the forge's record of that run must be app CI's scoped
        `verification.yml` run of this repository, the run asked for, of this
        run's `<org>/day2-ci` workflow commit or Gitea's digest of the same
        repository-specific workflow, with its current attempt the stored one,
        terminal and successful. In the main lane it is a push or manual
        dispatch on main (`head_branch` `main`, `path`
        `verification.yml@refs/heads/main`); in the pull request lane a pull
        request (`event` `pull_request`, `path`
        `verification.yml@refs/pull/<number>/head` and no `head_branch`,
        which Gitea omits for a pull ref; an empty one is the same). A run of
        the other kind is refused. This run's own earlier attempt is never
        reused.
     2. `marker`, the pull request lane only: the attempt's `run.json` must be
        stored, carry exactly that run's metadata (as the receipt's below),
        have a `timeCreated` inside the attempt's window, be one of the two
        bodies' sizes and then, read at its generation, be exactly
        `{"format":1,"built":true}`. A missing marker ("its run marker is not
        stored"), one that says `built: false` ("its run built nothing") or
        any other body refuses the attempt. It is read before the archive or
        any other object (see "Who wrote it" above).
     3. `source`: the forge's archive of that run's commit (`GET
        /repos/<org>/<id>/archive/<commit>.tar.gz`, at most 64 MiB, as fetch
        and deploy read one) must have exactly this run's `app/` source
        inputs. Reuse uses the archive already fetched when that commit is
        the one used for the cache key. For another commit it fetches the
        archive before reading the attempt's receipt or artifact.
     4. `tree`, the pull request lane only: the forge's record of that run's
        head commit (`GET /repos/<org>/<id>/git/commits/<commit>` with
        `stat`, `verification` and `files` off) must be that commit's
        (`sha`) and name a canonical `commit.tree.sha` equal to the one this
        run's own head commit names, read the same way once, at the first
        pull request attempt. A different tree refuses the attempt ("its
        head's tree is not this run's head tree"), and so does a record that
        names no tree or answers for another commit. The recipe runs this
        step only for a pull request attempt; the host refuses it for a main
        one and refuses to skip it for a pull request one.
     5. `receipt`: it must carry exactly that run's metadata (its commit as
        `head`, its lane's event as `event`), have a `timeCreated` inside the
        attempt's window, and be a complete run's receipt, decoded exactly,
        for the key's source inputs and cases with seed 42 and
        `DAY2_CI_DISTRIBUTION`.
     6. `artifact` and `download`: the artifact, with the same metadata and
        window, must be the receipt's size and then its digest.
     7. `attempt`: the run, read again, must be the same successful attempt
        of the same commit, of the same kind. Only then is the attempt reused.

     The `candidate` identity, object, receipt, archive and re-read checks
     are the [deploy reader's](#deploy-reads) own code
     (`instance_source::app_ci`), in the attempt's lane. Reuse differs from a
     deploy in what it selects: a deploy takes only the newest scoped push run
     on main for its commit and reads the CI repository's ID from
     `<org>/day2-ci`; reuse accepts any current, successful, source-bound
     attempt of this run's workflow commit under the key, in either lane (for
     a pull request, also marked built and tree-bound), and takes the ID from
     this run's own scoped record.
  5. `result`: `DIRECTORY/reuse/` (0700) with the reused `app.tar.gz` and
     `receipt.json` (the stored bytes) and, last, `reuse.json`: `format` (1),
     `reused`, `reason` (why nothing was reused, else null) and `source` (the
     reused attempt's `lane`, `main` or `pull_request`, `run`, `attempt`,
     `head`, `workflow_commit`, `started_at`, `completed_at`, `bucket`, and
     its `receipt` and `artifact` objects' `name`, below `pr/` exactly for the
     pull request lane, `generation` and `time_created`; else null). Store
     stores the check's result in this run's own lane. A push stores the
     checked result it reused. A pull request stores the fresh UI artifact.
- **Deadline.** The lookup ends after 300 s on main and 30 s on a pull
  request. Every forge, git-oidc,
  STS and bucket request, downloads included, is bounded by the time left as
  well as by its own deadline, and retries ([fetch](#fetch)'s wait) stop there
  too. A step that would begin later misses without a request.
- **Misses.** Absence under the key in both lanes, every stored attempt
  refused, a read that stayed transient after its retries, the deadline, and a
  refused mint or exchange (store fails on those itself), and a listing reply
  the bucket's contents shaped (too large, undecodable, a name outside the
  key, more than 10 pages in a lane), which any writer under the key could
  cause, end the lookup. Each is recorded as the reason and the command
  succeeds, so check builds as it always does. Writes below `pr/` cannot
  touch a main result, which is tried before `pr/` is listed; a pull request
  run that floods its lane under a key can cost main only a build it would
  have taken from that lane, never a wrong reuse. A refused mint or exchange
  is recorded by its step only: provider text never enters the record. A
  stored attempt refused by a custody check (a pull request attempt without
  its `built: true` marker included), or by a read the forge or the bucket
  refuses outright (a run or archive the forge no longer has, an object GCS
  refuses), refuses only that attempt; the next is tried.
- **Failures** exit 6 (`ci_reuse_failed`), because they are misconfiguration
  that a rebuild would hide: an unusable request, run record or directory; a
  missing or invalid job token or store input; this run's own forge record
  refused outright (401, 403, 404), not app CI's scoped run of this event, or
  without its workflow commit; this run's own head commit, read at the first
  pull request attempt's `tree` step, refused outright or naming no tree; a
  listing GCS refuses outright (401, 403, 404) in either lane. A transient
  read of this run's head commit is a miss, as any transient read is.
- **Report** (pinned by `cli/fixtures/ci-reuse-report.json`): the run,
  `reused` and `reason`, the `bucket` and `key` (the main lane's; the pull
  request lane's is the same below `pr/`), the stored attempts `listed` in
  both lanes, each attempt `tried` with its `lane` and verdict, in the order
  tried, the `source` with its `lane` and the `output` directory. No token is
  ever printed.

### Check

`ci check [--reuse REUSE] HEAD [BASE] CASES NEW_DIRECTORY` is documented in
the CLI's [README](../cli/README.md). App CI passes `--reuse DIRECTORY/reuse`
for both push and pull request runs.

- **A pull request's base.** Routing against `BASE` only skips what the change
  cannot affect, and the native build is the one lane worth skipping: a change
  that selects the native lane runs every lane. The receipt records the
  source inputs, the build's artifact, archive and counts, the SDK tooling, the
  profile and the lanes, and nothing of the base; with every lane run, a pull
  request run that builds writes byte for byte what a push run of the same
  head on the same tooling writes, which is what lets main reuse it (see
  [Reuse](#reuse)). Without that, the base would decide the receipt's `lanes`,
  and a run that skipped a cheap lane, nearly every pull request, would write
  nothing to reuse. A change that selects no native lane builds nothing, so it
  writes no artifact (`not_built`), and main builds or reuses as before.
- **A miss** (`reuse.json` with a reason, alone in the directory) uses the
  original routing and build. The report's `reuse` is the record.
- **A reused result** is verified again before any step, against what check
  itself knows: the directory holds exactly `app.tar.gz`, `receipt.json` and
  `reuse.json`; the receipt is a complete run's, byte for byte as check writes
  one; its source inputs are `HEAD/app`'s for a push and `BASE/app`'s for a
  pull request, recomputed; its cases are `CASES`
  and its seed 42; its `sdk_distribution` is this tooling image's own
  precompiled distribution (identity and size); the archive is the receipt's;
  and the record's object names end in this key's
  `<source inputs>-<cases>/<run>/<attempt>/` and are below `pr/` exactly when
  its `lane` is `pull_request` (check knows no SDK digest or bucket; reuse,
  which does, chose them). A pull request run's result is verified exactly as
  a main run's. Any failure exits 6 (`the
  reused result fails verification`): only a bad reuse record can produce one,
  so it is never a silent rebuild.
- **On a push hit**, the JavaScript, Roc format and extension checks run; the native
  build and its campaign do not. `NEW_DIRECTORY` gets `app.tar.gz` and then
  `receipt.json`, exactly as a built artifact's would be, and the report says
  `artifact: reused`, with the record as `reuse`.
- **On a UI hit**, the check verifies that the result came from main and
  names the fetched merge base. It still runs the normal lanes, checks
  whether the retained native inputs match, and admits and verifies the
  new artifact. The report records `native_reused` when compilation was
  skipped.

### Store

`ci store DIRECTORY CASES` is the job's last step. It stores the artifact `ci
check` wrote to `DIRECTORY/out`, write-once, in the app's CI bucket, in the
run's lane: for main's push run in the main lane,

```text
gs://<project>-<id>-ci/<sdk>/<source inputs>-<cases>/<run>/<attempt>/artifact.tar.gz
gs://<project>-<id>-ci/<sdk>/<source inputs>-<cases>/<run>/<attempt>/receipt.json
```

and for a pull request run in the pull request lane, below `pr/`, its run
marker first:

```text
gs://<project>-<id>-ci/pr/<sdk>/<source inputs>-<cases>/<run>/<attempt>/run.json
gs://<project>-<id>-ci/pr/<sdk>/<source inputs>-<cases>/<run>/<attempt>/artifact.tar.gz
gs://<project>-<id>-ci/pr/<sdk>/<source inputs>-<cases>/<run>/<attempt>/receipt.json
```

`<sdk>` is the hex of the app's selected release manifest digest, `<source
inputs>` the hex of `DIRECTORY/head/app`'s source inputs, recomputed, and
`<cases>` `CASES`, the app's `verification`, which a receipt must name.
`<run>` and `<attempt>` are the run's.

- **Lanes.** The lanes are kept apart by identity, not by the command: the
  workflow gives a push run the push provider's audience, whose principal may
  create and read objects anywhere in the bucket, and a pull request run the
  pull request provider's, whose principal may only create objects below
  `pr/` (see [Infrastructure](#infrastructure)). A deploy reads only the main
  lane: every name it reads begins with its release's digest, and every
  object it accepts carries `event` `push`. Main's push run [reuses](#reuse)
  from both.
- **The run marker.** Every pull request run that reaches this step with a
  key, that is whose head tree has `app/`, first creates its `run.json`,
  create-only and with the same metadata as its other objects. Its body is
  exactly `{"format":1,"built":true}` when the run stores an artifact and
  `{"format":1,"built":false}` when it built nothing. The pull request
  principal is the repository's, so any pull request run could create names
  under another pull request run's prefix; the marker is how a successful run
  claims its own (see "Who wrote it" in [Reuse](#reuse)). A marker name
  already taken fails the store, and so the run. Main's lane has none: only
  main's own push runs write there, and each one must store.
- **Nothing more to store.** A pull request run whose change selects no
  native lane builds nothing (see [Check](#check)), so `DIRECTORY/out` does
  not exist: it stores its `built: false` marker alone, reports that ci check
  built no artifact and succeeds. A pull request run whose head tree has no
  `app/` has no key, which main's tree, which has one, could never share: it
  writes nothing, reads no store input, mints no token and reaches no
  service. A push run checks every lane, so a missing artifact is a failure.
- **A reused result is stored as this run's own.** When check verified an
  earlier run's result instead of building, whichever lane it came from,
  store stores it unchanged: in the main lane, under this run's
  `<run>/<attempt>/`, with this run's metadata and nothing more. The object
  metadata is the same exact map, so a deploy (which may run an older
  platform than the app's tooling image) reads the entry as any other. Where
  it came from, lane included, is in check's and reuse's reports.
- **Run.** `DIRECTORY/event.json` must be this run's record: its repository,
  event, head commit, run, attempt and workflow commit are checked against the
  step's own `GITHUB_*` variables. `CASES` must be 4 to 100.
- **Inputs.** They come from the rendered workflow, never from the app
  repository, and are read only when there is something to write (an
  artifact, or a pull request run's marker):
  - `ACTIONS_ID_TOKEN_REQUEST_URL` must be exactly
    `https://<host>/token?v=1&repository=<the run's repository>`, with no
    port, credentials or other query.
  - `DAY2_CI_BUCKET` must be `<project>-<id>-ci` for the run's app.
  - `DAY2_CI_AUDIENCE` is the workload identity provider's audience,
    `https://iam.googleapis.com/projects/<number>/locations/global/workloadIdentityPools/<pool>/providers/<provider>`:
    `gitea` for a push run, `gitea-pr` for a pull request run. A wrong one
    fails at git-oidc or STS, which admit each event only for its own
    provider.
  - `DAY2_CI_SDK` is the app's selected release.
  - `DAY2_CI_DISTRIBUTION` is that release's tooling distribution.
- **Output.** When it exists, `DIRECTORY/out` must hold exactly `app.tar.gz`
  and `receipt.json`.
  - The receipt is a complete run's: every lane, seed 42, 4 to 100 cases,
    and an archive of the file's size.
  - Its cases must be `CASES`, and its `sdk_distribution`
    `DAY2_CI_DISTRIBUTION`.
  - Its `source_inputs` must be those of `DIRECTORY/head/app`, recomputed.
- **Credential.** git-oidc mints an OIDC token as the instance workflows
  request it: `GET ${ACTIONS_ID_TOKEN_REQUEST_URL}&audience=<audience>` with
  `Authorization: bearer ${ACTIONS_ID_TOKEN_REQUEST_TOKEN}`, reading `.value`. A failed connection,
  408, 429 or 5xx is retried with the wait [fetch](#fetch) uses; any other
  answer fails at once with git-oidc's reason. Google STS exchanges the token
  for a federated access token: the audience is the provider's resource name
  (`//iam.googleapis.com/...`), the scope only
  `https://www.googleapis.com/auth/devstorage.read_write`. There is no service
  account and no key. No token is ever printed, and proxy variables are
  ignored.
- **Uploads.** Each is a multipart upload with `ifGenerationMatch=0`, so an
  object is never replaced. The object's custom metadata holds `run`,
  `attempt`, `head`, `event` (`push` or `pull_request`) and, when the runner
  exports it, `workflow_commit`: the same keys in both lanes and on every
  object. Uploads go in this order:
  1. `run.json`, a pull request run's only, first.
  2. `artifact.tar.gz`. Its bytes are read once, and their digest must still
     be the receipt's, immediately before they are sent.
  3. `receipt.json` last, the commit marker, unchanged since it was checked.

  The response must name the object in the bucket with its size, a generation
  and the metadata sent.
- **Failures** exit 6 with `ci_store_failed`: a refused mint or exchange, a
  precondition failure (a name already taken: this run and attempt already
  stored, or another writer created it first), a changed artifact or receipt,
  anything, in either lane. The required job fails with it, a pull request's
  as main's: there is no fallback.
  - **Accepted residual.** The pull request principal is per repository and
    run IDs are sequential, so a run that escaped the sandbox could use its
    token to pre-create the names of the repository's upcoming pull request
    runs. Each of those would fail its store step and its required check. It
    can block runs, never stand in for one: a name created before the run
    started is outside its attempt window. Recover by deleting the planted
    objects and re-running.
- **Report** (pinned by `cli/fixtures/ci-store-report.json`): the run,
  `stored` (whether an artifact was) and `reason`, the `bucket`, the
  `prefix` and the `objects` written, in order. A pull request run that built
  nothing names its prefix and its marker alone.

### Infrastructure

`instance plan` and `apply` render app CI's federation and results buckets
only when `day2.json` sets `forge.oidc`. Without it, no root renders an app CI
variable, nothing is read from the forge, every root plans exactly as before,
and `instance render`, `plan` and `apply` say why under `APP CI`.

- **Federation, in `project`.** Workload identity pool `day2-ci` and its two
  OIDC providers, `gitea` for pushes and manual dispatches on main and `gitea-pr` for pull
  request runs, once per instance: the project layer is the instance's
  identity, applied first, so the pool exists before any app edge names its
  principal sets. The pool impersonates no service account and grants nothing.
  - Issuer `forge.oidc` for both; each provider's only allowed audience is its
    own canonical URL, which `ci store` requests for its event.
  - `gitea`'s attribute condition, exactly: `assertion.is_scoped == 'true' &&
    assertion.workflow_repository_id == '<day2-ci ID>' &&
    assertion.repository_owner_id == '<org ID>' &&
    assertion.workflow_ref.startsWith('<org>/day2-ci/.gitea/scoped_workflows/verification.yml@')
    && assertion.event_name in ['push', 'workflow_dispatch'] && assertion.ref == 'refs/heads/main'`.
  - `gitea`'s mapping: `google.subject = 'gitea:' + assertion.sub` (git-oidc's
    `repo:<org>/<app>:ref:refs/heads/main`, at most 76 bytes for an app
    repository, under Google's 127) and `attribute.repository_id`, the app
    repository's ID.
  - `gitea-pr`'s attribute condition is the same scoped-workflow, source and
    org claims with `assertion.event_name == 'pull_request' &&
    assertion.ref.startsWith('refs/pull/')` in place of the push's. git-oidc
    mints such a token only for a same-repository pull request run of a
    scoped workflow it grants exactly: `<org>/day2-ci` as the workflow
    repository, this audience and `.gitea/scoped_workflows/verification.yml`
    as the workflow path (see [RELEASING.md](../RELEASING.md#turning-on-the-pull-request-lane)).
  - `gitea-pr`'s mapping: the same `google.subject` (git-oidc's
    `repo:<org>/<app>:ref:refs/pull/<number>/head`, at most 95 bytes for a
    19-digit number, under Google's 127) and
    `attribute.pull_request_repository_id`, the app repository's ID. A
    principal set names an attribute of the whole pool, so mapping
    `attribute.repository_id` here would let a pull request token match the
    push grant; its own attribute matches only the pull request grant.
- **Results bucket, in each `app-edge`.** `<project>-<id>-ci`, rendered from
  the same derivation `ci store` and the workflow use, in the instance region:
  uniform bucket-level access, public access prevention enforced, no
  versioning, soft delete off (0 s), lifecycle deletion 30 days after an
  object is written, no `force_destroy`. It keeps `prevent_destroy`, so its
  global name is never released while a build may read it; removing
  `forge.oidc` once buckets exist fails those app edges' plans.
- **Grants, per bucket, and nothing else.** `roles/storage.objectCreator` and
  `roles/storage.objectViewer` for the app CI push principal, the principal
  set of the app repository's ID (`attribute.repository_id`) in `day2-ci`;
  `roles/storage.objectCreator` for the app CI pull request principal
  (`attribute.pull_request_repository_id`), conditioned on
  `resource.name.startsWith("projects/_/buckets/<project>-<id>-ci/objects/pr/")`,
  which uniform bucket-level access makes enforceable;
  `roles/storage.objectViewer` for that principal, conditioned on main
  receipt and artifact object names, so it can fetch those objects by name;
  and `roles/storage.objectViewer` for the apply identity, which builds
  candidates. Neither role overwrites or deletes.
- **Forge IDs.** The trust is pinned to native IDs, discovered on every run and
  never configured. After the credentials, plan and apply read
  `<org>/day2-ci` (its ID and its owner's) for the project root and
  `<org>/<id>` (its ID) for each app edge, through `GET
  /api/v1/repos/<repository>` on `forge.server` with `AUTODEPLOY_SOURCE_TOKEN`,
  else `GITEA_TOKEN`, as [`instance source`](#source) reads. Each must exist
  under exactly that name in the org; a redirect is not followed. The IDs reach
  OpenTofu as the root's `forge.tfvars.json`, after the rendered variables.
  - The token must read `day2-ci` and every app repository. A job's own token
    (`GITHUB_TOKEN`, passed as `GITEA_TOKEN`) reads only its own repository,
    so instance CI must set `AUTODEPLOY_SOURCE_TOKEN`.
  - The reads share one retry budget, the wait [fetch](#fetch) uses: a failed
    connection, a timeout, a failed or short body read, 408, 429 or 5xx
    retries the reads still unanswered. Retries begin only within 120 s, and
    each read is bounded by its own 90 s windows.
  - A repository that cannot be read fails its root (`failed_forge`, reason
    in its `forge.error`, which also says when no token was set); in an apply,
    a failed project root stops the apply. So every app's repository must be
    at its derived name before `forge.oidc` is set.
  - A repository deleted and created again has a new ID. Its bucket grants are
    then replaced, which apply refuses as destructive: that change needs the
    reviewed operator path.
- **Owned variables.** `app_ci` (rendered) and `app_ci_forge` (read) belong to
  the platform: a committed `project` or `app-edge` input with a line that
  assigns either, however indented, fails its root (`failed_inputs`, reason in
  its `inputs.error`). A nested key of the same name fails it too.
- **Adoption.** A `day2-ci` pool or `<project>-<id>-ci` bucket made by hand
  before `forge.oidc` is set must be imported, or the first apply fails because
  it already exists.

### Deploy reads

With `forge.oidc`, `instance source checked-artifact`, and so `instance
candidate build`, reads every app's checked main artifact from its results
bucket, with the same steps and the same interface. There is no per-app switch,
and the app repository's own workflow artifacts are never read. Without
`forge.oidc`, the earlier path runs unchanged and its outputs are byte for byte
the same.

- **Repository.** The binding's repository must be the derived `<org>/<id>`:
  `ci store` keys results by the run's repository name.
- **Custody** is the forge's run record, never a commit status, which any writer
  on the app repository can post. Its object, receipt, archive and re-read
  checks are the code [reuse](#reuse) applies to an earlier run's result, here
  for the main lane only.
  `run` reads `<org>/day2-ci` (exactly that
  name, owned by the org) for its ID, then lists
  `GET /repos/<org>/<id>/actions/workflows/verification.yml/runs` with
  `scoped_workflow_source_repo_id=<that ID>`, `event=push`, `branch=main` and
  `head_sha=<COMMIT>`. Runs of other commits are ignored. Every run listed for
  `COMMIT` must be app CI's: `is_scoped` true, `workflow_repository_id` and
  `workflow_repository` the CI repository's ID and name, `path`
  `verification.yml@refs/heads/main`, `event` `push`, `head_branch` `main`, the
  app repository's ID, an attempt and an exact `workflow_commit_sha`; anything
  else fails closed. The newest such run (the highest run ID) is the one: its
  current attempt replaces any earlier one. Until that attempt is terminal the
  step waits as the earlier path does; a terminal attempt that did not succeed
  is a refusal. Its run ID, attempt, `started_at` and `completed_at` are taken
  from that record.
- **Objects.** `gs://<project>-<id>-ci/<sdk>/<source inputs>-<cases>/<run>/<attempt>/`
  with `<sdk>` the binding's release, `<source inputs>` those of `COMMIT`'s
  archive (`INPUTS`) and `<cases>` the binding's. `job` reads `receipt.json`,
  `artifact` describes `artifact.tar.gz` and `download` reads it, each at the
  generation described. Each object's custom metadata must be exactly `run`,
  `attempt`, `head` (`COMMIT`) and `event` (`push`), plus `workflow_commit`, the
  run's, when the runner exported it, and its server-set `timeCreated` must fall
  inside the attempt's start and stop. The forge keeps whole seconds, so the
  comparison is in whole seconds.
- **Receipt.** A complete run's, checked as `ci store` checks it, bound to
  `INPUTS`, the binding's verification profile and the tooling distribution of
  the binding's release (read through the [release cache](#release)). The
  artifact must be the receipt's size and digest.
- **Reads** are the apply identity's, which holds object read access only: its
  token from `gcloud auth print-access-token`, held in memory. Each is one GCS
  JSON API request under its own total deadline (60 s for metadata, 900 s for a
  download), and each reply is closed data: the selected fields, at most 16 KiB,
  decoded exactly, or exactly the bytes asked for. A missing object is waited
  for within the same 2100 s as the run, printing the same waiting line once;
  past the deadline it is retryable (exit 7), as are a failed connection, a
  timeout, 408, 429 and 5xx. Any mismatch is a refusal.
- **attempt.** The run is read again and must still be the same successful
  attempt with the same window; only then is the archive written.
- **Proof** (version 2, exact): `version`, `repository`, `commit`, `run`,
  `attempt`, `started_at` and `completed_at` as the forge reported them (kept
  in UTC, whole seconds),
  `workflow` (`repository`, `repository_id`, `commit`), `objects` (`receipt`
  and `artifact`, each `uri`, `generation` and `time_created`) and `receipt`,
  the receipt as stored. Every check that needs no forge or bucket is checked
  again wherever a record is: the build host, `instance candidate check`,
  deploys and release reads.
- **Clocks.** The window compares the forge's clock with Google's. The receipt
  is the job's last write, so the margin before the recorded stop is small; a
  skew larger than it is a permanent refusal, and the deploy is retried after a
  new push.
- **Rollout.** After `forge.oidc` is set, an app gets a new candidate only once
  app CI has run for a push to its main. The instance's own deploy controller,
  outside this repository, still validates candidate records as the earlier
  Python controller wrote them; it must accept version 2 proofs before
  `forge.oidc` is set, or move into the platform first.

## Selection

`day2 instance selection DIRECTORY APP [--agent]` reads the durable
single-replica release selection for an app declared in `day2.json`. Run it
with read access to the instance's private state bucket. It reports
`unreleased` if the object is absent. An existing selection is read at its
exact generation, and the command checks the saved candidate's app, forge,
artifact and provenance using the same validator as `instance candidate check`.

For an activating selection, the command also reads the saved
`blocked-activation` record. A matching commit and image mean that recovery
requires explicit approval of the selected commit. Malformed records and
failed reads fail the command. The command writes no state and makes no
promotion decision.

## Roadmap

1. **Spec and derivation (done).** `day2.json`, its exact parser and
   `day2 instance check`. Nothing consumes the spec yet.
2. **Render inputs (started: core-root backends and derived variables, a
   read-only `instance plan` and `instance apply` of the core roots except
   `day2-app`).** The platform renders every
   OpenTofu input (variables and backends) from the spec, and instance
   repositories stop committing them.
   Fields are added only for real choices (size presets, verification cases,
   schedules), never to restate a derived name.
3. **Platform-owned control (started: slice 1, publishing and fetching SDK
   releases with `day2 instance release`; slice 2, reading app sources and
   checked artifacts with `day2 instance source`; slice 3, building, probing and
   checking deployment candidates with `day2 instance candidate`; slice 4a,
   planning and applying each app's day2-app root with its release inputs, and
   the deploy mode a deploy runs it in; slice 4b, deploying one selected
   non-rolling candidate with `day2 instance deploy`; slice 5 started with
   checked release selection and recovery reads).** Deployment, promotion, webhook and
   artifact provenance logic moves from instance repositories into `ops/*.roc` recipes
   with narrow Rust capabilities. Instance workflows become rendered shims that
   call `day2 instance plan` and `day2 instance apply`; any edit to a shim fails
   the check.
4. **Fixed forge layout (started: [app CI](#app-ci)'s `ci check`, `ci fetch` and
   `ci store`, its rendered workflow, `instance ci-workflow`, and its federation and results buckets in the
   rendered roots; the [forge](#forge) step of `instance apply`, which creates the fixed repositories, sets each
   one's `main` rule and team access, commits app CI's workflow to `<org>/day2-ci` and registers it as the
   required scoped workflow, and its read-only report in `instance plan`; not yet `<org>/day2-instance` or
   webhooks).** Apply reconciles the forge org: the fixed
   repositories, a protection rule on every app's default branch (which is what
   subjects it to the required org workflow) and webhooks. App CI is the required org-scoped workflow in `<org>/day2-ci`, so an
   app repository can neither edit, skip nor impersonate it. App repositories
   keep only their own `day2.json` (`"kind": "app"`).
5. **Closed world.** The check rejects any file outside the fixed layout and
   any org repository the spec does not declare.

**Roc only, throughout.** The platform's existing rule extends to everything it
renders or runs for an instance or app: no shell, Python, JavaScript or YAML
logic. A rendered workflow is a logic-free shim that runs one `day2` command.
The only exception is the VM first-boot scripts named in AGENTS.md. Each step
deletes the scripts it replaces:
- steps 2 and 3 remove instance-repository validators, deployment controllers
  and bootstrap scripts;
- step 4 removes app `.ci/` scripts and their npm toolchain.

Linting app browser JavaScript becomes part of platform admission or is dropped;
app CI does not install npm.
