# Releasing

The public source repository is `clankernative/platform`. Company instances and
apps are independent private repositories. Never publish a tarball of the parent
workspace, local state, compiler caches or application artifacts.

1. Update dependencies and notices, then run the full stable-snapshot `xtask verify`
   gate. Run Gitleaks on the final source and history, `cargo audit`, and the
   OpenTofu mocked contract tests. Investigate findings; do not blanket-allow a
   directory or disable a scanner.
2. Run `xtask source-export NEW_DIRECTORY`. Verify that isolated export on a clean
   supported machine using only the documented public bootstrap dependencies.
3. Review the release contents, compatibility/migration notes and licenses. Runtime
   images must contain the platform license, third-party notices and native-library
   copyright files. Scan the final container image's OS packages separately.
4. Publish versioned platform binaries/images with checksums, exact source revision,
   toolchain pins and CI provenance. Company app images and artifacts are private.
5. Protect `main` with reviewed pull requests, required `verify`, `secrets`,
   `dependencies` and `infrastructure` checks, blocked force pushes/deletions and
   stale-review dismissal. Enable private vulnerability reporting, dependency
   alerts, secret scanning and push protection. Require approval for fork workflows;
   never use company self-hosted runners or deployment credentials for untrusted PRs.

The formatter release tag is `roc-formatter-2026-09-12`, with asset
`roc-fmt-day2-aarch64-apple-darwin`. Its SHA-256 must match
[the formatter pin](tools/roc-formatter/toolchain.json). Include the source pin,
both patch files, Roc license and provenance with that release. Bootstrap downloads
the exact reviewed binary and rejects a changed digest. A freshly built candidate
does not automatically become a reviewed release.

While this repository is private, GitHub release assets require repository access.
Download the formatter with `gh release download roc-formatter-2026-09-12 --repo
clankernative/platform --pattern roc-fmt-day2-aarch64-apple-darwin`, then pass that
file to `xtask bootstrap-formatter`. Public anonymous bootstrap becomes available
when the repository and release are made public together.

## GitHub activation at publication

The repository can be staged privately. GitHub Free organization repositories
cannot enforce private-repository branch protections; private vulnerability
reporting is available for public repositories. Do not represent either as active
until the API confirms it. After the owner deliberately makes the repo public:

```console
gh api repos/clankernative/platform/branches/main/protection --method PUT --input .github/branch-protection.json
gh api repos/clankernative/platform/private-vulnerability-reporting --method PUT
gh api repos/clankernative/platform/vulnerability-alerts --method PUT
```

Enable secret scanning and push protection in the repository's Code security
settings and verify them. Keep Actions' default token permissions read-only and
disable Actions approval of pull requests. Require every CI check context in
the supplied [branch protection payload](.github/branch-protection.json), including
both security-shell roots and the optional integration's mocked tests. Keep the
payload synchronized with the jobs and expanded infrastructure matrix in
[Platform CI](.github/workflows/ci.yml).
The payload includes administrators, requires review of the latest push, resolves
conversations, and disallows force-pushes and branch deletion. Obtain a passing
first public CI run and verify the private advisory URL before announcing release.

## App CI commands across SDK releases

An instance's app CI workflow (`day2 instance ci-workflow`) is one file for every
app, rendered by the operator's platform, but each app's job runs the `day2`
commands of its own selected SDK release's tooling image. A release that adds
or changes a command the workflow runs therefore couples the two:

- Re-render and commit the workflow only once every app's selected SDK carries
  the commands it renders. `ci reuse` and `ci check --reuse` are such commands:
  an app on an older SDK fails its reuse step, and so its required check. So
  is `ci store DIRECTORY CASES`, which an older SDK's `ci store DIRECTORY`
  refuses.
- After that, no app can roll back to an SDK without those commands while its
  CI passes. Rolling one back means rendering the workflow from an older
  platform, which changes the workflow for every app.

Neither the renderer nor `instance check` enforces this: a release manifest
names its `platform_commit`, but whether that commit carries a command is not
recorded in the manifest. Check each app's selected release before rendering
(see [App CI's workflow](docs/INSTANCE.md#workflow)).

### Turning on the pull request lane

A platform whose `ci store DIRECTORY CASES` stores pull request runs below
`pr/` with their `run.json` marker, whose `ci reuse` reads both lanes and
whose renderer keys `DAY2_CI_AUDIENCE` by event (the `gitea-pr` provider's
audience for `pull_request`) and passes `CASES` to store turns the lane on
when its re-rendered workflow is published: that render pairs each app's
tooling image with the pull request audience in one file. Before publishing
it, in this order:

1. The instance's platform pin must carry the federation and grants, and
   `instance apply` must have applied them: the `gitea-pr` provider in the
   `project` root (applied first) and, in every app edge, the pull request
   principal's `roles/storage.objectCreator` conditioned on `pr/`.
2. git-oidc must hold the scoped pull request grant: a
   `trustedScopedWorkflowPolicies` entry with `workflowRepository:
   <org>/day2-ci`, `audience:
   https://iam.googleapis.com/projects/<number>/locations/global/workloadIdentityPools/day2-ci/providers/gitea-pr`
   and `workflowPaths: [.gitea/scoped_workflows/verification.yml]`. The path
   is relative to the workflow's source repository, which git-oidc checks
   against `^\.gitea/scoped_workflows/...`, so it has no `<org>/day2-ci/`
   prefix. The grant lives in the forge's git-oidc deployment, outside this
   repository. With it, git-oidc mints that
   audience only for a same-repository pull request run of that scoped
   workflow. Such a token carries `event_name` `pull_request`, `ref`
   `refs/pull/<number>/head` (the run's `path` after `@`), `sub`
   `repo:<org>/<app>:ref:refs/pull/<number>/head`, and the same `is_scoped`,
   `workflow_repository_id`, `workflow_ref`, `repository_id` and
   `repository_owner_id` claims a push run's carries: exactly what the
   `gitea-pr` condition admits.
3. Every app must select an SDK release carrying this change. The rendered
   store step now passes `CASES`, which an older SDK's `ci store` refuses, so
   an app still on one would fail its store step, and so its required check,
   on every run.

Then render the workflow from a platform carrying this change and publish it.

- Published before 1 or 2, every pull request run of an app on such an SDK
  that reaches its store step with an `app/` fails it (git-oidc refuses the
  mint, or STS the unknown provider), and so its required check: every such
  run now writes its marker, built or not. There is no fallback.
- Afterwards, never render the workflow from an older platform while any app
  selects such an SDK. That render's store step passes no `CASES`, which this
  SDK's `ci store` refuses, so every run of that app fails its store step,
  push runs on main included; its pull request runs would also get the push
  provider's audience, which git-oidc refuses for a pull request. This is
  step 3's coupling run backwards.
  Rolling the lane back means rendering from an older platform only once
  every app selects an older SDK again.

Neither the renderer nor `instance check` enforces this order, for the reason
above.
