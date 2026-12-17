# Company internal tools on GKE

These public OpenTofu roots create a dedicated project foundation and Standard
GKE cluster, then one IAP-protected edge and single-replica SQLite workload per
app. They define the instance's runtime infrastructure, not its Git hosting,
CI workflows or runner fleet. All company inputs come from a separate private
instance repository; start with the
[synthetic template](../../examples/instance/README.md).

| Root | Ownership |
| --- | --- |
| [project](stacks/project/main.tf) | APIs, the OpenTofu state bucket and its per-prefix IAM, storage audit logs, the DNS provider token's secret, and app CI's workload identity pool when `forge.oidc` is set |
| [cluster](stacks/cluster/main.tf) | Dedicated VPC, zonal Standard cluster with Workload Identity and Calico network policy, one Ubuntu node pool with a pod PID limit, node identity |
| [tenancy](stacks/tenancy/main.tf) | Retained SQLite storage and snapshot classes, admission policies for app namespaces (including the backup Job service account exception) |
| [app-edge](stacks/app-edge/main.tf) | Per app: namespace, runtime service account, retained disk, quotas, Service, IAP BackendConfig, HTTPS redirect, managed certificate, static IP, Cloudflare DNS, Ingress, network policy, image repository, workload state bucket, GKE backup plan, off-cluster backup bucket with its object-create-only Workload Identity uploader, and the platform contract, and app CI's results bucket when `forge.oidc` is set |
| [security-shell-edge](stacks/security-shell-edge/main.tf) | Per installation: dedicated security namespace, shell service account, named secret access, IAP Service/backend, certificate, DNS, routing, network policy and a shell contract consumed by app deployments |
| [security-shell](stacks/security-shell/main.tf) | Separate stateless shell Deployment and read-only instance ConfigMap, consuming the resolved installation edge and exact selected secret-container contract |
| [day2-app](stacks/day2-app/main.tf) | Instance ConfigMap, one-replica StatefulSet and the hourly off-cluster backup CronJob |
| [native-backup-scheduler-guard](stacks/native-backup-scheduler-guard/README.md) | Optional closed native-backup admission defense: suspended CronJob only, no new backup Jobs/Pods; separate later approved cluster-admin plan, never ordinary instance apply |
| [qualification-runner](stacks/qualification-runner/main.tf) | Optional x86_64 native Docker VM, off by default, private IP and IAP SSH |
| [native-enrollment-root](stacks/native-enrollment-root/main.tf) | Optional generated software Ed25519 enrollment root, exact version and key-scoped provisioner Workload Identity grant |

Installed app-call workloads can hand software deployment to the native
`day2-gke-release` command by enabling `release_managed` in the day2-app root.
The root preserves released image/instance fields, including provider-credential
registration, during infrastructure plans; the release command verifies
deployment readback and publishes serving selectors automatically. See
[the normal release workflow](../../docs/RELEASE-WORKFLOW.md) for the two-key
profile with provider credentials, explicit operator approval and durable retry
behavior.

The cluster example is zonal and uses fixed non-overlapping private ranges in a
new dedicated VPC. It is a reference deployment, not a multi-zone HA service.
Review cost, ranges, node sizing and organizational policies before applying.
Provider schemas and mocked plans are tested; **this reference stack has not yet
been exercised end to end in a fresh cloud project**. Qualification below is a
required deployment step, not a claim supplied by the source tests.

## Prepare the private project and identity

1. Use a dedicated Google Cloud project with billing enabled, in the company's
   organization, and a Google Workspace domain. An organization administrator
   creates the project and grants the provisioning operator scoped permissions
   for Service Usage, Compute networking, GKE, Artifact Registry, DNS, service
   accounts, project IAM and IAP policy. Do not give these roles to app pods.
2. Install OpenTofu 1.11.5, gcloud, kubectl and the GKE gcloud authentication plugin.
   Run `gcloud auth login` and `gcloud auth application-default login` as the
   provisioning operator. CI should use workload identity federation with a
   dedicated provisioning identity. Do not create or commit service-account keys.
3. Create a private GCS bucket for OpenTofu state in that project, enable uniform
   bucket-level access, public-access prevention and object versioning. Grant only
   the provisioning identity bucket-scoped object access. State contains private
   configuration. Keep backend configuration and all tfvars in the private repo.
4. The app domain's zone is on Cloudflare. Create an API token scoped to DNS
   edit on that zone, store it in the project's Secret Manager secret the
   project stack creates, and put the zone id and app domain in the private
   edge tfvars. Applies read the token into the process environment only.
5. Configure Google Auth Platform branding/audience for the organization's IAP
   use. This stack uses the Google-managed OAuth client available with GKE
   1.29.4-gke.1043000 and later. It requires no OAuth client secret in Terraform.
   Review [Google's IAP setup](https://docs.cloud.google.com/iap/docs/enabling-kubernetes-howto)
   and [BackendConfig options](https://docs.cloud.google.com/kubernetes-engine/docs/how-to/ingress-configuration).
   Grant explicit user/group IAP access; day2 separately checks the hosted domain
   and its own authority policy. An IAP group grant does not grant app operations.

## Apply order

For installation IAM qualification, select `enable_cloud_asset_api = true` in
the private project's values. It defaults to false; selection adds only the
Cloud Asset API to the foundation. Audit authority is granted separately to an
operator at the analysis scope. See the
[OAuth IAM audit procedure](../../docs/OAUTH-IAM-AUDIT.md).

Run from the platform root. The examples use absolute private paths because
`-chdir` changes OpenTofu's path base. Use a different backend prefix for each
cluster, each app edge and each app workload. Never reuse a saved plan across roots.

```console
tofu -chdir=deploy/gke/stacks/cluster init -lockfile=readonly -backend-config=/private/instance/backend/cluster.hcl
tofu -chdir=deploy/gke/stacks/cluster plan -var-file=/private/instance/cluster.tfvars -out=/private/instance/cluster.tfplan
tofu -chdir=deploy/gke/stacks/cluster apply /private/instance/cluster.tfplan
gcloud container clusters get-credentials CLUSTER --zone ZONE --project PROJECT
```

Apply `project` first, then `cluster`, then `tenancy`, each with its own
backend prefix. The cluster's control-plane endpoint is public and its nodes
have external addresses (no Cloud NAT); making both private is a separate,
planned change. The node pool uses Ubuntu, cgroup v2 and an explicit
`pod_pids_limit` (1024 or more; GKE's minimum). Verify the actual
kernel with the probe before deploying. Do not substitute COS or Autopilot and
assume containment is equivalent.

Initialize, plan and apply `app-edge` using the same three commands with that
root's own backend and tfvars. The live GKE API must exist before planning its
BackendConfig and ManagedCertificate resources. Initially leave
`backend_service_name` empty. This creates the edge but writes an empty audience;
`day2-app` rejects it until bootstrap is complete.

```console
kubectl -n APP_NAMESPACE get ingress app -o jsonpath='{.metadata.annotations.ingress\.kubernetes\.io/backends}'
gcloud compute backend-services describe BACKEND_NAME --global --project PROJECT
```

Select the backend corresponding to this app's Service/port (never the controller's
default backend). Confirm IAP is enabled. Set `backend_service_name` privately and
plan/apply `app-edge` again. It reads the backend's numeric ID, grants IAP access
and publishes the exact `/projects/NUMBER/global/backendServices/ID` audience.
Wait for the managed certificate to become Active and DNS to resolve. Initial
provisioning may take tens of minutes; inspect Ingress events for controller errors.
A FrontendConfig redirects HTTP to HTTPS.

The network policy denies everything by default and allows only GFE health/proxy
ranges to port 8080, kube-dns, the GKE metadata server (Workload Identity), and
public IPv4 egress (including IAP's public signing keys); cluster ranges are
excluded. Kubernetes NetworkPolicy cannot express an FQDN allowlist;
companies needing narrower external egress must supply a controlled proxy. The
runtime receives no Google identity unless explicitly selected. `runtime_identity`
provides a basic keyless GKE workload identity and optional token-creator grants
on only fully qualified, named service-account targets; it cannot be combined
with `app_calls` or `oauth_runtime` and grants no platform readiness, secret, or
app-call capability. The selected Google `serviceAccountTokenCreator` role also
permits signing as each named target, not just access-token creation; review
that authority explicitly. It is never granted project-wide. `image_pushers`
grants Artifact Registry writer only on this app's image repository; it does
not grant workload deployment or state access.

## Installation security origin

The private instance repo selects the shell hostname once, in values for
`security-shell-edge` (for example `config/security-shell.tfvars`). Its required
`domain` input drives DNS, the dedicated GKE certificate, the Ingress host,
`SECURITY_SHELL_ORIGIN` and the reauthentication callback URL. There is no
platform hostname default. A company can use `security.tools.example.com` or
another dedicated hostname under its own domain. DNS stays unproxied so TLS uses
the certificate for that exact hostname.

Initialize and plan this root with its own backend prefix and instance values.
Bootstrap `backend_service_name` empty, then select the backend of
`<security namespace>/security-shell` from the `security-shell` Ingress. A second
apply verifies the Service identity and enabled IAP before publishing its
numeric audience. Until then, the contract's audience is empty and app
deployments refuse to consume it.

After the backend is resolved, an OAuth-enabled app's workload values refer to
the published ConfigMap:

```hcl
security_shell_contract = {
  namespace = "day2-security"
  name      = "security-shell-contract"
}
```

`day2-app` reads this reference during planning and generates the installation's
`security_shell.origin`, `security_shell.iap_audience` and
`oauth_shell_transport.service_account` in `instance.json`.
It rejects an app contract, a malformed or unresolved edge, and reuse of the
app's origin or IAP audience. The hostname is never copied into app source or
per-app tfvars. Use a qualified runtime that supports these instance fields
before enabling this reference on an existing workload.

The root supplies edge infrastructure, a dedicated Google service account,
Kubernetes workload identity binding, and named-secret IAM. Its custom signing
role contains only `iam.serviceAccounts.signJwt` and is bound on that service
account to itself. No service-account key or project-wide signing grant is
created. The Kubernetes service account has token automount disabled and uses
the explicit GKE metadata interface. Egress includes the documented metadata
ports for both standard networking and Dataplane V2; see [Google's network
policy requirements](https://docs.cloud.google.com/kubernetes-engine/docs/how-to/network-policy#network_policy_and_workload_identity_federation_for_gke).
A separately
qualified shell workload, selected approval authority, pinned key provider and
Google web OAuth client are still required to serve approvals. Register the
root's `reauth_callback_url` output with that client. Changing the hostname also
requires a new registration qualification before admitting the replacement
instance; successful DNS/TLS provisioning alone does not qualify OAuth.

The shared `apps[app].oauth_connections` contract selects app-owned requirements,
reviewed profiles and version-pinned key providers. See
[selected outbound OAuth connections](../../docs/OAUTH-INSTANCE.md) for the
instance fields, callback namespace and current readiness checks. `day2-app`
accepts the canonical single-app instance selection as `oauth_instance_json`;
the separate `security-shell` root serves the installation shell.

Private approval transport also selects `oauth_shell_transport.service_account`
from the published shell contract. Pass the same `security_shell_contract`
reference to each selected `app-edge` root to add precisely that service account
to its app backend's IAP access binding. The shell contract must have a resolved
IAP audience distinct from the app's audience. Its locations reuse ordinary
selected app edges; no receiver hostname list is authored separately.

`security-shell-edge.runtime_secret_ids` must include only selected attestation,
reauthentication and provider client-secret containers. Select app custody
verifier/encryption containers in `app-edge.oauth_runtime.custody_secret_ids`
and attestation verification containers in `attestation_secret_ids`. These
native reads use the linked app Google service account. The separate
`app-edge.runtime_secret_ids` remains for ordinary provider credentials read by
the CSI add-on; it must not grant shell client or attestation containers.
The shell secret IAM member changes from
the direct Kubernetes federation principal to its dedicated Google service
account when applying this update; review that policy migration before rollout.
No secret value is read by OpenTofu. Applying these plans still does not qualify
live workload identity, secret custody, provider readiness or OAuth registration.

### Native OAuth app deployment

The app's authority is rendered, so an operation reads a connection only when
it declares the read with `.observes` (see
[rendered authority](../../docs/AUTHORITY.md#rendered-authority)); any other
connection read is refused as `capability_forbidden`.

In the private instance's app-edge inputs, opt into `oauth_runtime` with a
`service_account_id`, `custody_secret_ids` and `attestation_secret_ids`. The
same root also requires `oauth_instance_json`, the canonical single-app snapshot
used by `day2-app`. The edge derives provider-client containers from only that
app's bound registrations; no separate client-secret list is authored. It checks
the selected roles before granting access. The reauthentication client remains
exclusive to the shell, and keys cannot alias any client container across versions.
The edge creates one runtime Google service account, links only the app's `runtime`
Kubernetes service account and grants the exact keys/provider clients plus the
Resource Manager project read and four Compute reads used by native readiness. It grants no OAuth JWT
signing authority. If `app_calls` already selects an identity, use that same
`service_account_id`: its existing resource address and permissions are retained,
and no second Google service account or workload binding is created.

Pass the same resolved `security_shell_contract` to both roots. The published
app contract binds its project, runtime identity, separate key/provider-client
container sets and shell
contract reference. `day2-app.oauth_instance_json` takes the complete canonical
**single-app** native instance JSON from the private company repo, including
`control.secrets`, `oauth_clients`, `oauth_runtime` and `oauth_connections`.
Its app binding is the rendered one: empty `readers` and `writers`, no
`authority`, and `rendered_authority` naming exactly the root's `admins`.
This uses the shared native schema rather than a separate Terraform OAuth
catalog. Use a deployment module's `file(...)` expression or the existing
instance tooling to supply its bytes as this string input; tfvars files do not
evaluate `file(...)` expressions. Keep all company URLs and exact numeric secret
versions in that private selection.

The workload root copies OAuth/control metadata intact and renders the ordinary
app settings from its existing inputs. It checks installation/environment,
artifact, binding namespace, account/client coverage, both edges, project,
selected shell contract, exact key/provider-client grants and the actual KSA's GSA
annotation. Add `iam.gke.io/gke-metadata-server-enabled = "true"` to the selected
node labels. Wrong identities, stale selections, extra grants, floating key
versions, reauthentication grants and any app-key/client container overlap are refused before rollout.
The native launcher still performs closed-schema and admitted-artifact/pin
checks; planned policy cannot create readiness.

OAuth keys and provider-client credentials are read by the trusted native host
using exact numeric versions. Roc app code receives neither. There is no new secret
volume, credential registration init container or secret value in OpenTofu.
The existing provider-credential provisioning instance is composed before
OAuth metadata is added, preserving its operator-only control contract. Backup
jobs retain the configuration references for restore and their separate
object-create-only identity; they receive no OAuth key grant. Review the actual
effective IAM policy, including inherited grants and other KSA/GSA bindings,
before qualifying the live installation. Named container grants apply to every
version; native exact-version selection does not narrow that IAM permission.

### Selected native App and Shell workloads

`control.security_bootstraps` in the canonical admitted instance selects native
mode. There is no deployment flag that grants a native owner. For a selected
App, or the Shell's one selected native OAuth scope, supply
`native_enrollment_json` with the matching public enrollment policy and
`native_enrollment_placement = { pool_name = "...", profile = "..." }` with the
existing dedicated pool and protected label/taint profile. Placement alone grants
no native role; it can mount the read-only issuer socket before bootstrap selection. Keep
the root key non-exportable: these inputs contain public selections, never a
private key or bearer credential. Missing, ambiguous, foreign or unused enrollment
inputs and contradictory node selectors are refused. The native launcher still performs the complete closed-schema,
artifact, code, role and current-provider admission.

The namespace, KSA and workload must already be registered. The roots read their
actual immutable UIDs and require the selected role, image and enrollment/store
to match them. Preserve those workload objects when moving to native mode;
deleting/recreating a StatefulSet to avoid ordinary activation would invalidate
the selected UID. The native Runtime only opens the Controller-owned existing
`/state/day2-native/day2-initial.sqlite` through its real App participant and
current admission. It never opens or upgrades the ordinary application database.
Consequently native deployment uses its mandatory initial-file/first-holder
path rather than an ordinary migration stamp. Ordinary mode retains the existing
maintenance activation guard. `release_managed` cannot select this native mode.

Both workloads use hostPID on the selected protected native node, UID/GID10001,
RuntimeDefault, a read-only root filesystem and dropALL. The public policy is
mounted through a regular read-only ConfigMap subPath at
`/etc/day2/native-enrollment.json`. The App and its scheduled Job share the
immutable `day2-native-enrollment-policy-r<revision>` object. The Shell retains
its separate existing content-addressed immutable policy object. The existing fixed
`/run/day2-native-enrollment` directory is mounted read-only; it is never created
or repaired by these workloads. No containerd, device, KMS or ptrace grant is
added. These initial-namespace processes and the dedicated node remain accepted
TCB; this is not hostile-code containment.

Every serialized `EnrollmentPolicy` requires an independent `revision` integer
from1 through18446744073709551615. It is included in the full policy hash;
`scheduled_backup.generation` remains its separate reviewed Digest. For the
App/Job object, reviewed writers strictly increase revision for changed policy,
create the new immutable object and update template references in the same
reviewed apply, then retire the old object. Creation precedes replacement through
the ConfigMap lifecycle. Source/mock tests do not qualify a live rotation or
authorize an apply. Existing stronger full-policy equality, retained file and
native-owner checks remain; a higher revision supplies no replacement owner or
restart-persistent floor. Other role resources keep their existing ownership.

The optional scheduled selection requires `request` containing the requested
source `epoch` and `artifact`, the adopted per-app private `bucket`, and `readers`
commitment in that same file. Epoch/artifact are expected preconditions checked
against Controller's current snapshot. The destination prefix is derived from
the selected app and exact scheduled UTC slot. No CLI/instance argument selects
a native request destination or source authority.

The suspended native Job gets that same read-only policy and exactly three
read-only downward files: Job name, controller-UID label and Pod UID. A strict
selected CronJob-name/minute suffix supplies earlier slot comparison DATA only.
The issuer independently compares the authenticated actual Job annotation,
UID/owner chain, complete Pod/template specs and exact revision-named policy
mount. Manual-from-CronJob and canonical-looking spoofed names never supply
protected persisted CREATE. That supplier still refuses. The Job retains its
same original and freezes complete canonical Intent/Submit only after actual
Offer lineage and local resource checks; Submit send, capture/clock completion,
Ready forwarding, CREATE and ACK acceptance remain closed.

App mounts the SAME existing PVC at `/state` as well as the installation's state
path. It receives only its own explicit Kubernetes API token/CA and a subject
token with `policy.app.token_review_audience`; token automount stays off. Shell
receives neither of those token projections nor an App database or Controller
credential: its native enrollment and authenticated serving peer need only the
public policy and socket directory. Each Shell currently has one fixed public
enrollment file, so multiple selected native OAuth scopes are refused.

Native mode runs no state-ownership chown init container, no liveness recovery
probe and no ordinary backup CronJob. The CronJob is suspended because its
ordinary store tool has no native original-holder backup path. Readiness remains
a process/lifecycle check, not native permission. A Kubernetes process restart
cannot adopt or recreate a lost original; changing native executors or recovering
an uncertain attempt requires an explicitly owned fresh disposable installation,
with earlier failures retained. Do not clear slots, unlink originals, refresh
deadlines or manufacture activation annotations.

Use the [Controller registration and activation root](stacks/security-epoch-controller/README.md)
and the separately approved instance access plan. Register/read the actual
Controller UID before selecting complete active profiles. Observe the actual
same-disk CSI mount on the protected node, then perform genuine first-holder,
storage/P3, writer, App/Shell serving and product qualification. A mock plan or
matching public JSON cannot supply any of those owners. These roots create no
node, disk, GSA, issuer or IAM grants; native activation is a separate reviewed
deployment, not an automatic consequence of adding these variables.

### Historical native consumer observations

The actual App and Shell serving owners export capped JSON lines to their own
private container stderr with prefix `day2-native-consumer-evidence ` and format
`day2_native_consumer_evidence_v1`. Collect the exact selected Pod and container,
including its UID, image digest and restart count, rather than combining replicas:

```sh
umask 077
kubectl -n APP_NAMESPACE logs APP_POD -c day2 --timestamps > app-native-private.log
kubectl -n SHELL_NAMESPACE logs SHELL_POD -c security-shell --timestamps > shell-native-private.log
```

Each process exports at most 128 consumer lines of at most 2048 bytes. Records
contain fixed outcomes, checked incarnation and request commitments; they contain
no tokens, subjects, URLs, paths or raw errors. `scope_completed` follows the actual
known consumer, final peer acknowledgement and same-stage postchecks. App also
records the final coherent provider snapshot through the existing journal digest.
Its binding is the actual wrapped storage request binding, matching the Controller
record. Shell records its actual serving request binding and has no provider
snapshot or App selection; correlate that binding with the Controller's release.
Other outcomes are terminal failure observations, never completion. A native
scope closed as an exclusion does not produce `scope_completed`. A known read
result can still be rejected by the application (for example, a bad signature
after successful key retrieval); scope completion does not assert acceptance.

`executor_enrolled` is a separate startup observation from the actual final
App/Shell executor after native enrollment and selected-stage checks. It has a
role, selection and incarnation commitment, with null binding, purpose and
snapshot. Shell has connected its actual retained authenticated peer at this
point; no Shell serving consumer has run. There is no supported browser-free
Shell consumer. Pre-browser qualification is therefore limited to the nine
Controller startup records, actual App initial Runtime admission, and actual
App/Shell enrollment and startup. A genuine Shell consumer and OAuth acceptance
remain part of the real human flow; no synthetic request can supply them.

These are historical diagnostic DATA, not a permission, readiness receipt, or an
independent proof of the entire OAuth lifecycle. A matching health response,
stored row, missing/truncated log, or a record from another process cannot replace
the actual joined native qualification. In particular, these security consumer
fences do not claim every generic business SQL read and commit is epoch-fenced.

## Build, qualify and deploy

For a selected managed-credential verifier, `app-edge.credential_api = true`
adds a separate backend for `/_day2/credentials/api/*`. The app host verifies
the bearer token against its current selected authority and frozen grant.
Human routes and the default backend retain IAP. The flag is off by default;
it does not install key, epoch, clock or account-mapping adapters. See
[credential API admission](../../docs/CREDENTIALS.md#managed-api-admission).

Follow [native Linux qualification](../linux-sqlite/README.md) on a real engine of
the target architecture. `xtask qualify-linux` uses public Reports and row-authority
fixtures; those receipts qualify those artifacts and the platform, **not a private
app**. Build and verify each private app with the pinned Linux tooling, retain its
artifact-bound acceptance evidence privately, and exercise its operations and
backup/restore on the deployment kernel before admitting it.

Push the exact qualified runtime image to the private Artifact Registry and record
its digest. Use [the app Dockerfile](images/app/Dockerfile) to bake a write-protected
artifact into that runtime digest, then push and record the app image digest.
Never publish company app artifacts as platform release assets. Platform and native
library notices are retained in the runtime image at `/usr/share/doc/`.

Before deploying, render [the probe Job](k8s/landlock-probe-job.yaml) in the private
instance repo. Substitute only its documented `${DAY2_PROBE_*}` placeholders,
including the exact runtime image, namespace, resources and process bounds.
Run it on the target node pool with `kubectl apply -f PRIVATE_PROBE_FILE`, inspect
its logs and require both sandbox qualification and cgroup preflight to pass.
Landlock ABI 3, seccomp, cgroup v2 and private cgroup namespaces are mandatory.
The reference cannot promise every current GKE kernel supplies them.

Pass the operator-reviewed native Linux `Requirements` object as
`security_requirements` when selecting evidence-bound security admission. The
root checks its artifact and Linux profile, then preserves the object unchanged;
native admission checks its complete evidence, platform inventory and executing
supervisor/sandbox. A mocked Terraform plan is not qualification. Null keeps
existing installations unchanged and does not claim security approval.

Fill workload tfvars with the image digest, artifact ID, hosted domain and the
app's `admins`: at activation day2 renders the operation policy, readers and
writers from the artifact's declared audiences (see
[rendered authority](../../docs/AUTHORITY.md#rendered-authority)). There is no
hand-written policy here: the root binds only a rendered authority, so the app
must be built with audiences. An instance takes `admins` from
`day2 instance render`: the app's owners and the instance's apply identity (see
[rendered inputs](../../docs/INSTANCE.md#rendered-inputs)). Match the node
pool's actual PID bound; a declared value is not a substitute for checking it.
Initialize, plan and apply `day2-app` with its separate backend. Confirm rollout,
readiness, authenticated access, denial for an unauthorized account, app operation
authority and rejection of unsigned direct requests. Retain this evidence privately.

## Deploy the dedicated OAuth shell

After resolving `security-shell-edge`, create the separate Google Web clients
and store their credentials in exact Secret Manager versions. Keep the selected
client IDs, provider references, company origin, resource selectors and
`oauth_runtime.shell_resources` in the private instance repository; see
[OAuth instance setup](../../docs/OAUTH-INSTANCE.md#dedicated-shell-launcher).
Use `day2 oauth-setup INSTANCE` to derive the dependent bindings and exact Google
callback URLs. Desired setup metadata cannot enable provider readiness.

The shell edge's `runtime_secret_ids` must contain exactly the selected
reauthentication and registration client-secret containers and shell attestation
containers. It must exclude all app custody containers, even if selecting another
version. Apply the updated edge contract before planning the workload; the new
workload refuses an unresolved contract or a different declared secret set.

Build `images/security-shell/Dockerfile` using the reviewed digest-pinned
platform runtime image and a context containing only the selected admitted Linux
`artifacts/` tree. Preserve its reviewed read-only file modes. The platform runtime
now includes `day2-security-shell` and its pinned Roc workflow distribution.
It has no shell script, package installation or application build hook.

Initialize and plan `stacks/security-shell` with its own private GCS backend
prefix, the dedicated edge namespace, digest-pinned shell image and
`instance_json = file(...)` input from that same instance repository. The root
consumes the existing edge's service account and selector; it creates no app PVC,
credential mount, identity or alternative URL catalog. Use the actual qualified
metadata-enabled node pool. The selected pod PID limit is a declaration until
verified against that pool; native startup separately checks memory/CPU bounds.

Before claiming live readiness, retain evidence for the exact deployed image,
instance digest, admitted artifact set, node/cgroup bounds, service-account
mapping, effective IAM and namespace/network isolation. Confirm readiness/drain,
unsigned direct-request denial and authenticated routing. Process probes alone
do not qualify a Google client; perform the signed live registration campaign
from the selected canary account and observe the owning app's acknowledgement.
No live shell deployment or Google qualification has been performed by these
source and mocked-plan tests.

## Instance-owned source and CI

An instance chooses where its configuration and app repositories live and how
its infrastructure is provisioned. GitHub Actions, GitLab CI, Gitea Actions and
manual operator provisioning are independent choices; none is required by these
runtime roots. App repositories may use different Git hosts from the instance
configuration repository. The control plane's `remote_git` source binding reads
exact commits over HTTPS from the selected host; see
[source ownership](../../docs/CONTROL-PLANE.md#where-an-apps-source-lives).

Keep workflow triggers, runners, workload identity federation, approvals,
backend inputs and credentials in the private instance repository. CI executes
the platform's pinned operations and verification recipes, not a second app SDK
or app-selected build callbacks. Source fetching does not imply equivalent
provider-specific webhook, check-publication or deployment-CI support.

Reusable [provider integration examples](../integrations/README.md) are separate
from these runtime roots and their apply order. Select one explicitly only when
it matches the instance's provider and security requirements.

## Updates, rollback and data recovery

Keep platform, app source, artifacts, provider locks and image digests versioned
in private deployment records. Review plans before apply; a changed image or
instance configuration rolls the pod. App authority is seeded only once, so
policy changes require explicit activation rather than a ConfigMap edit alone.

Before schema changes, quiesce writes and scheduled/external work and use day2's
backup procedure from [the Linux guide](../linux-sqlite/README.md). Export backups
to restricted storage outside the cluster; exercise restore in a separate private
environment and verify properties before declaring the backup usable. A disk
snapshot alone does not prove cross-provider consistency.

For incompatible changes or recovery tooling against the PVC, scale the workload
to zero and wait for termination before attaching a trusted maintenance pod with
the tooling image. The compatible rolling profile below authorizes a specific
pair of same-node servers and its bounded online maintenance operations. Remove maintenance pods
before restoring the one-replica workload. The runtime image intentionally lacks
operator tools other than the read-only `day2-inspect` and the online
`day2-backup`. Online backups are scheduled (below); restore is an operator
procedure.

### Maintenance: `day2 platform maintain`

`day2 platform maintain OPERATION REQUEST_JSON` runs day2's own operations
against a stopped app, or keeps the incumbent running for `rollout`.
`ops/Maintain.roc` orders the steps; the Rust session
behind its `maintenance-*` capabilities (`crates/day2-ops/src/maintenance.rs`)
does every native action with `kubectl` and the registry API. Operations:

| Operation | What it does | App afterwards |
| --- | --- | --- |
| `rollout` | Online backup and copy rehearsal; admits the exact compatible artifact pair; starts a same-node candidate; proves app-owned read/write/readback; promotes readiness and waits for source termination before completing | serving the target; candidate failures preserve the incumbent |
| `inspect` | Reads the active authority stamp and policy | restored |
| `backup` | Verified backup, copied to `~/day2-backups/<namespace>/<stamp>/` | restored |
| `authority-apply` | Backup, then applies the policy in the current ConfigMap, after a typed `apply` | restored |
| `recovery-abandon` | Backup, then `day2 recovery-abandon` for every pending invocation blocked by an authority change that the request lists, all or nothing, after a typed `abandon` naming each invocation (see [operator recovery](../../docs/OPERATOR-RECOVERY.md)). An orphaned request is not listed: `activate`'s migration abandons it. A refused list changes nothing; rerun the same request file | restored |
| `reconcile-usage` | Backup, then `day2 reconcile-usage` for the one unknown budget reservation the request's `reconcile` names, after a typed `reconcile` naming the reservation, its ledger, its quote (read from the verified backup copy) and the usage being settled (see [resource enforcement](../../docs/RESOURCE-ENFORCEMENT.md)). Settled usage may not exceed the reservation's quote; usage above it is refused before the confirmation. A refusal changes nothing; rerun the same request file | restored |
| `activate` | While the source serves: the helper, then online backups rehearsed until one holds no runnable work and no bound schedule occurrence falls before the stop (see below). Then the stop, a final backup, migration plan, the target's store admission on a rehearsed copy (journaling the requests its migration abandons as `rehearsal-abandoned`), typed `activate`, migration under the request's operator (which abandons any request a stop cut off, once nothing else is runnable; see [operator recovery](../../docs/OPERATOR-RECOVERY.md)), fresh activation of the target artifact, then the `day2.dev/activated-image` stamp naming the target image. Work the final backup still holds restores the source before the fence and prepares again, at most three sessions. The target may keep the running artifact (a new platform build of the same app build); its migration plan is then empty | stopped: release the target image next (release-managed), otherwise apply day2-app for the new image |
| `mark-activated` | Recovery when `activate`'s stamp step failed for a target with a new artifact: reads the database's active artifact and, only if it is the target's, stamps the stopped StatefulSet with the target image. A target that keeps the running artifact is refused (the database proves nothing about it); rerun `activate` instead | stopped, as `activate` leaves it |

The request file names the target exactly:

```json
{
  "namespace": "app-go", "statefulset": "day2-go", "configmap": "day2-go-instance",
  "app": "go", "pvc": "data",
  "app_image": "REGISTRY/go/golinks@sha256:...", "artifact_id": "64 hex",
  "tooling_image": "REGISTRY/go/day2-tooling@sha256:...",
  "operator": "you@example.com",
  "pod_label": {"key": "internal-tools.wonderly.io/service", "value": "background"},
  "request_id": "release-2026-09-26",
  "target": {"instance": "desired-instance.json", "app_image": "REGISTRY/go/golinks@sha256:...", "artifact_id": "64 hex"}
}
```

In the exclusive profile, an initialized app serves only the artifact its database activated. An image
whose artifact differs will not serve until `activate` has run for that
artifact: `day2-serve` refuses with `active_artifact_unavailable`, naming the
activated and the requested artifact. An image that keeps the artifact still
runs its own platform build's `day2-serve`, which admits and upgrades the store
when it starts: the artifact ID commits to the platform sources the artifact was
built from, but nothing binds the runtime an image bakes it into to those
sources. So every image change goes through `activate`, which opens a copy of
the store with the target build first. `day2-gke-release` does not activate; it
refuses an image change with `release_image_requires_activation`, before any
write, until `activate` has stamped the StatefulSet for that image, and the
day2-app stack refuses a direct apply of it (below).

`workload_kind` selects `statefulset` (default) or `deployment` for offline
operations; `rollout` always selects a Deployment. `request_id` is for
`authority-apply`, `activate`, `mark-activated` and `rollout`; `target`
(the desired instance, e.g. rendered from the day2-app plan) is for `activate`
and `mark-activated`, which take the same request file;
`abandon` lists the blocked invocations for `recovery-abandon`, 1 to 16, each
with its own `request_id`, `invocation`, `expected_artifact` and `reason`, each
`request_id` and invocation once, and only that operation takes it (`activate`
abandons orphaned requests itself); the list is checked before the app stops,
and its tooling image must be a build with `day2 recovery-abandon`, which may be
newer than the running app's;
`reconcile` is the reconciliation for `reconcile-usage`, exactly as
`day2 platform resources reconcile-usage` takes it (`id`, `ledger_id`,
`reservation`, `actual` with `concurrency` 0, `reason`, `proof`), and only that
operation takes it; it is checked before the app stops, and the tooling image
must be a build with `day2 reconcile-usage`, which may be newer than the running
app's;
`backup_dir` and `"yes": true` (skip the typed confirmation, recorded) are
optional. The tooling image must come from the same platform build as the
target app image: activation rehearses its `day2 admit-maintenance` with the
request's operator, the same admission used after the live activation.

What the session guarantees, whatever the recipe does:

- The maintenance pod ([k8s/maintenance-pod.yaml](k8s/maintenance-pod.yaml),
  rendered from a fixed placeholder set) is removed on every exit, including
  Ctrl-C; its deadline is the backstop: an hour, and for `activate` 16 minutes
  more, the longest it may wait before its stop (5 for the operation lease, 10
  of online snapshots and one last retake), so those waits never shorten what
  the stop, the migration and the activation have left.
- The pod's `/srv/day2` scratch volume is sized from the store it maintains
  (below), and the container requests that much ephemeral storage, so it is
  scheduled only onto a node with room for it.
  A store that cannot be measured stops the session with
  `maintenance_scratch_unmeasured` before the maintenance pod exists, and the
  app is restored on its image.
- Before the migration fence, any failure restores the StatefulSet's replicas on
  its original image. After the fence the old image is never restarted on the
  migrated volume; the session prints the two ways forward instead.
- Before it asks for the confirmation, `activate` rehearses the fence's work on
  a disposable copy in the pod: the in-pod backup, moved under the target
  instance once its verified local copy exists (`/srv/day2/admission/`, on the
  pod's scratch volume, never the app's) and removed with it afterwards, the
  shown migration plan applied, the target activated, then `day2 admit-maintenance`
  from the target build's tooling image with the same operator. An unauthorized
  operator is refused on this copy before the live migration fence. This runs
  the store admission
  `day2-serve` runs at startup (`deployment::admit_store`: storage binding and
  authority, platform upgrades, the private credential schema, the authority's
  security requirements, and the private OAuth schema of an app with OAuth
  connections). The store admission replaces an empty version-1 credential
  unit, which every store written before the version-2 unit holds (GoLinks'
  among them), with the current one; see
  [OAUTH-SIMULATION.md](../../docs/OAUTH-SIMULATION.md#current-schema-admission).
  If the target would not open the store, for example a credential unit with
  credential rows that is older than its schema (`unsupported credential schema
  version`), the session stops with `target_store_admission_refused` and the
  cause, records `target-admission-refused` in the journal, and restores the
  app on its image. Host checks (kernel, sandbox, security runtime evidence)
  still run only when the new pod starts.
- `activate` stops a serving source only at a quiet moment. While it serves, the
  session declines a rehearsal the migration refuses with
  `migration_requires_drained_invocations`, journalled `online-not-drained`
  with the work it held, counted by the migration's own rule
  (`day2::recovery::MigrationAbandons`): what the migration does not abandon,
  judged by the operations the store's activated (source) artifact resumes, and
  in a rolling store every runnable invocation. That artifact is the one the
  rehearsal's migration plan names as `source_artifact`; a copy activating
  another than the request's `artifact_id` fails at once
  (`activation_count_artifact_differs`), as does a refusal that rule counts no
  work in (`activation_drain_count_disagrees`). An admitted
  snapshot is the last before the stop only if no occurrence of a schedule the
  instance binds, nor the catch-up a source offers on becoming Ready, falls
  between it and the stop, allowing 15 seconds for the source's schedule tick
  and clock skew and 45 for the stop; otherwise the session declines it until
  past that moment (`online-schedule-ahead`). `Maintain.roc` discards each
  declined copy (`checkpoint-discarded`), waits as long as the session says
  (15 seconds, or up to a minute past an occurrence) and retakes it.
  Occurrences come from the source artifact's schedule grid, so this holds for
  every runtime already deployed. A count that does not fall over three
  intervals in a row between snapshots, none spanning an occurrence, or that
  outlasts 10 minutes of snapshots, fails with `activation_source_not_drained`,
  naming it, before anything stops. The grid cannot show work a source offers
  off it: a run in flight defers its schedule's next occurrence until it
  finishes, and a command can arrive at any time. Work the final rehearsal
  finds in the stopped store (`final-not-drained`; that, or a schedule more
  frequent than twice the time from snapshot to stop) restores the source on
  its image before the confirmation and the fence (`restart`), and the run
  prepares again in a new session and journal; the third session fails with
  `activation_source_not_drained_at_stop` instead. Each restart repeats the
  stop's downtime. See [operator recovery](../../docs/OPERATOR-RECOVERY.md#gke-activation-waits-for-work-in-flight).
- The fence needs a verified local backup, a migration plan, the target's store
  admission and a confirmation from the same session, and `migration apply`
  refuses to run without it.
- Artifacts come from the digest-pinned app images: manifest, layer, artifact
  identity and worker digests are checked, and links or devices are refused.
- The local backup copy must match a SHA-256 manifest computed in the pod; a
  mismatching copy is renamed `<stamp>.INCOMPLETE` and refused.
- One session per namespace; the running image must equal `app_image`.
- Only a successful fresh activation stamps the StatefulSet with
  `day2.dev/activated-image: <target app_image>`, after re-reading it stopped
  on `app_image`. If that stamp step fails, the error prints the exact command
  to run once the cause is fixed: `day2 platform maintain mark-activated
  REQUEST_JSON` for a target with a new artifact, `day2 platform maintain
  activate REQUEST_JSON` again for one that keeps the running artifact.
  `mark-activated` stamps only when the target's artifact is new and the
  database's active artifact is it, the StatefulSet is at 0 replicas on
  `app_image`, and it is unstamped or stamped for the same target image (then it
  changes nothing). For a release-managed app, `day2-gke-release` changes the
  image only to the one stamped, restores the replica and removes the stamp in
  the same patch (see
  [the release workflow](../../docs/RELEASE-WORKFLOW.md#image-changes)).
- Every step is journalled to `~/day2-backups/<namespace>/<stamp>.session.json`
  (or the request's `backup_dir`) before it runs, for recovery after the
  operator's machine dies mid-session. One `activate` run writes a journal per
  session, up to three, and prints each one's path as it opens
  (`== activate … journal`, then `== activation attempt N of 3; journal …`) and
  again when an attempt is cleaned up. Recover the session that owns the
  activation checkpoint: the StatefulSet's `day2.dev/activation` annotation
  (`kubectl -n NAMESPACE get statefulset NAME -o
  jsonpath='{.metadata.annotations.day2\.dev/activation}'`) names it as
  `owner`, so its journal is `<backup_dir>/<owner>.session.json`. A restart
  leaves its session the owner of a `restored` checkpoint, whose journal
  `recover` accepts as already restored, until the next session's
  preparation takes the checkpoint over; that session's journal is the one to
  recover from then on. Once `maintain recover` has claimed a checkpoint, its
  `owner` is `recover-…` and names no journal: rerun `recover` with the
  journal it was given, which the checkpoint's `pod`
  (`day2-maintenance-<session>`, lowercased) also names. A restarted session
  removes its own checkpoint copies once the restored source's rollout is
  ready, since nothing changed the store before the fence; the run keeps the
  last session's online and final copies, two copies of the store, beside the
  journals. A source that is not ready within 300 seconds keeps the copies and
  ends the run with `activation_restart_source_not_ready`, starting no further
  attempt.

#### Compatible same-node SQLite rolling releases

Set `rolling_deploys = true` in `day2-app` at installation to select
`linux_sqlite_rwo_v1`. It uses a Deployment with one steady replica,
`maxSurge: 1`, `maxUnavailable: 0`, and required pod affinity to the incumbent's
hostname and state-claim label. Both serving processes hold shared kernel locks
on the same RWO PVC. Offline store admission takes the exclusive lock and fails
while either server owns it. Ordinary rolling startup verifies the complete
SQLite schema and authority without upgrades or repair.

An existing StatefulSet is refused by this setting. Disposable canaries can be
reinstalled; preserving GoLinks' existing links requires a separately reviewed
operator procedure that retains the PVC. This change performs no automatic
controller conversion or production deployment.

Build, verify and publish the target image before running:

```text
day2 platform maintain rollout release-request.json
```

Use the request above with a fresh `request_id`, the current live instance
ConfigMap and image. Capture the live Deployment/PVC UIDs and incumbent node
before selecting the release, and add these top-level fields:

```json
"placement": {
  "controller_uid": "<Deployment UID>", "pvc_uid": "<PVC UID>", "node": "<incumbent node>"
},
"offsite_backup": {
  "cronjob": "day2-example-backup", "bucket": "example-backups", "service_account": "backup"
}
```

The rolling recipe runs the namespace's reviewed backup template on the
incumbent node using the exact source image, instance and PVC. Its create-only
offsite upload must return a verified `COMPLETE` receipt before release
preparation. A changed backup selection or failed upload refuses the release
while the incumbent continues serving. Retries after preparation resume the
same durable release; they do not take a new stopped backup.

Add a probe to `target`, for example:

```json
"probe": {
  "actor": "release-probe@example.com",
  "command": "items.create", "input": {"name": "release-2026-11-04"},
  "query": "items.by_name", "query_input": {"name": "release-2026-11-04"},
  "expected": {"name": "release-2026-11-04"}
}
```

These operations and the exact expected result belong to the application. Use
an authorized actor and dedicated canary data; the command's write persists.
The host refuses external writes, observations, child commands or credential
access in the probe. Its command and query have separate stable idempotency IDs.
The tooling image must be from the reviewed target platform build. Tooling queues
the immutable canary request; the running candidate executes it in its host pump
and records the result. The probe therefore retains the serving supervisor pin.

The compatibility gate requires identical schema, operation/page/routing
contracts, runtime/platform sources, resources, authority and instance bindings.
Only application executable/presentation bytes and the corresponding artifact
security pin may change. OAuth, native enrollment, app-call release bindings and
mutable loopback companion stores use their separate exclusive protocols. A
runtime/private-schema change or rebuilding the same artifact under a different
image requires `maintain activate` with `workload_kind: "deployment"`. That lane
stops both replicas, rehearses the upgrade, fences the source, activates and
exclusively admits the target store before stamping its image. Apply exactly that
image afterwards. For a release-managed RWO Deployment, set `release_managed = false`
for the apply that installs the stamped image, then re-enable it once the target
is ready. Model retirement is refused during copy rehearsal by this
profile's schema verifier; it needs a separately reviewed preservation procedure.
Policy changes continue through explicit authority operations. A policy revision
preserves the admitted artifact pair through draining and immediately fences old
business work; the remaining target continues serving the current grants.

The rolling helper is pinned to the observed node and excluded from all Service
selectors. The durable release binds the exact images/artifacts, authority stamp,
controller UID, PVC UID, node, request digest and exact target instance bytes.
Immutable ConfigMaps plus Kubernetes UID/resource-version tests prevent a retry from changing another
release. Re-run the identical request to recover after a lost response or operator
process exit; prepared, promoted and completed releases reconcile idempotently.
An edit to that request or its referenced target instance requires a new release.
The candidate's private health check admits its store while public readiness stays false. A successful app
probe promotes readiness; the source remains admitted until its pod has drained
and actually terminated. No force deletion, automatic rollback or snapshot
replacement occurs on failure. Investigate a failed candidate and resume the
same request. An operator can abort an unpromoted release with the atomic
`rollout-transition` CLI after its candidate stops and its pending work settles.

HTTP and background execution use the same kernel-held invocation ownership.
Paused processes retain ownership; process death releases it. Pending work runs
under its original retained artifact, and completion waits for source work to
settle. Current business authority still governs both versions: revocation does
not become a new release grant. Existing browser sessions, signed forms and
artifact-scoped resources survive replacement. Retired resource bundles remain
for at least the 30-minute form lifetime and while pending invocations need them;
expired resources return a reload response. Immutable bundles are bounded at
16 MiB/8,192 files per artifact and 512 MiB total, and included in backups.
Restore disables authority, rotates sessions and clears historical overlap.

After the first successful rollout enable `release_managed` so infrastructure
reconciliation preserves the released image, instance, credentials and release
identity. After each completed rollout, review and apply the `day2-app` plan so
scheduled backups use the released image and instance too. The plan must retain
the workload's released software selection and PVC.
Keep enough memory/CPU/ephemeral capacity on the same node for both app
replicas and the helper. Capacity failure leaves the incumbent in place. This
profile addresses planned compatible deploys; it provides no node-failure HA.
Before enabling it for a live app, run continuous read/write traffic through the
real ingress during a rollout, kill the candidate before promotion, interrupt
and resume the operator, and verify old pages plus original-artifact pending
work. Unit and mocked infrastructure checks do not qualify GKE endpoint
propagation, CSI behavior or application-specific version compatibility.

#### The maintenance pod's scratch volume

The backup, the rehearsal's copy and SQLite's temporary files (the pod sets
`SQLITE_TMPDIR=/srv/day2`; the 256 MiB memory-backed `/tmp` holds only the
worker executables day2 materializes) live on the pod's `/srv/day2` emptyDir,
on the node's disk. After stopping the app, the session measures the app's
database, every local provider store the backup takes and their WALs on the
stopped volume, from a short-lived pod of the same template
(`day2-maintenance-<stamp>-measure`, removed before the maintenance pod
starts: the volume is ReadWriteOnce), and journals the result as `scratch`.
The scratch volume is then

```text
max(1 GiB, copies × stores × 1.25 + 2 × artifacts + 256 MiB), in whole MiB
```

where `copies` is the most the operation holds at once: none for `inspect` and
`mark-activated` (nothing is measured), one backup for `backup`,
`authority-apply`, `recovery-abandon` and `reconcile-usage`, and two for `activate` (the backup, which the rehearsal
then migrates as its copy, and the WAL and temporary files that migration
grows; the real migration's WAL is on the app's volume). `artifacts` are the
running and target artifacts copied in (one, when the target keeps the running
artifact), counted twice because a backup holds the running one again. The
emptyDir's `sizeLimit` is that size, and the container's ephemeral-storage
request and limit are 64 MiB more.

A 2.5 GiB store therefore needs about 6.5 GiB for `activate` and 3.4 GiB for
`backup`. The namespace's guardrails must admit it: `app-edge`'s
`resource_guardrails` default to 8 GiB per container
(`container_max.ephemeral_storage`) and a 4 GiB ephemeral-storage request
quota for the namespace, so an app with a large store raises them in its
`app-edge` configuration first. A pod the namespace refuses, or no node can
hold, fails the session before the fence with its size and the scheduler's
reason, and the app is restored on its image.

#### Activation and the day2-app stack

For an instance managed from `day2.json`, [day2 instance deploy](../../docs/INSTANCE.md#deploy)
coordinates backup, activation and the app-root apply for a selected single-replica candidate.

Every ordinary-mode day2-app plan reads the live StatefulSet (none on the first install, which
plans normally). An activation is pending while the StatefulSet carries
`day2.dev/activated-image` and it differs from the image of the template's
`day2` container; a stamp equal to the live image is inert.

- Release-managed apps: a plan while an activation is pending keeps the live
  replicas (0) instead of 1 and warns
  `activation of REGISTRY/…@sha256:… pending; replicas held at 0 until day2-gke-release rolls it`.
  Everything else applies normally. Release the activated image next.
- Directly deployed apps (`release_managed = false`, e.g. GoLinks): the apply
  rolls the app, so it is refused while an activation is pending unless `image`
  (with its `artifact_id`) is the activated build, and refused for any `image`
  other than the live one while none is pending, even with the same
  `artifact_id`. That apply starts the new image at one replica and, since the
  stack does not declare the stamp, removes it (were it kept, it would equal
  the live image: inert). The order for a new build is: open the tfvars change
  for the new `image`/`artifact_id`, run `maintain activate` for it, then merge
  and apply. Any other apply in between is refused, never restarting the old
  image on the migrated state.

To roll back code, plan the prior qualified image and configuration; that is an
image change like any other, so `maintain activate` it first. After a schema
migration, first prove backward compatibility or restore the matching backup;
never point an old artifact at incompatible state. Node upgrades require rerunning
the probe and a representative application acceptance campaign. Namespace/PVC
`prevent_destroy`, Retain storage and cluster deletion protection guard accidents;
removing them is an explicit decommissioning change after verified backups.

## Scheduled off-cluster backups

In ordinary mode, `day2-app` creates the active CronJob `day2-<app>-backup` (schedule `backup_schedule`,
default `17 * * * *`, UTC; `concurrencyPolicy: Forbid`, a 10-minute start
deadline, a 30-minute run deadline, one retry, three successful and three failed
Jobs kept). Each run:

1. is scheduled only onto the app pod's node (required pod affinity on
   `app.kubernetes.io/name=day2-<app>`), because the state disk is
   ReadWriteOnce. While the app is stopped, for example during maintenance, the
   run stays Pending and fails at its deadline instead of taking the volume;
2. runs one container of the StatefulSet's exact app image:
   `/usr/local/bin/day2-backup /srv/day2/instance.json <app_id> /backup/snapshot
   --operation-lock --upload-gcs <project>-<app>-backups --object-prefix <app_id>`, with the same
   instance ConfigMap (`subPath`), state volume and baked artifact.
   `backup_operation_lock = false` omits `--operation-lock` for one app whose
   image predates it ([activation recovery](../../docs/ACTIVATION-RECOVERY.md#backup-and-release-exclusion)). It takes an
   online SQLite snapshot beside the serving pod without its lock and verifies
   the bundle ([Linux guide](../linux-sqlite/README.md#online-backup-in-the-runtime-image));
3. in the same process, takes the pod's access token from the GKE metadata
   server and uploads every file of the verified bundle as its own object
   `<app_id>/<UTC yyyymmddThhmmssZ>/<relative path>` (the binary appends the
   timestamp), streaming each file as a JSON API media upload with
   `ifGenerationMatch=0`, so an existing object is never replaced. Each
   response must name the object with the file's exact size. Only then is
   `<app_id>/<stamp>/COMPLETE` written, listing every object, its size and the
   manifest's sha256. Nothing is retried; any failure fails the Job and leaves
   a prefix without `COMPLETE`, which is never a backup.

The container runs as 10001 with a read-only root, no capabilities,
`RuntimeDefault` seccomp and no mounted token; there is no shell and no second
image in the pod. The pod runs as the Kubernetes
service account `backup` (labels `internal-tools.wonderly.io/service=backup`
plus the app's o11y label), which the tenancy policy admits only for such Jobs
with token automount off. `app-edge` binds it through Workload Identity to the
Google service account `<app>-backup`, whose only grant is
`roles/storage.objectCreator` on the backup bucket: it cannot list, read,
overwrite or delete backups. The bucket has uniform access, enforced public
access prevention, an **unlocked** retention policy of
`offsite_backup_retention_days` (default 30; nobody can delete or replace an
object earlier, and the policy can still be shortened or removed by an
administrator) and a lifecycle rule deleting objects one day later. The bucket
has `prevent_destroy`. Principals in `offsite_backup_readers` get
`roles/storage.objectViewer` to download backups.

Watch for failed `day2-<app>-backup` Jobs (`kubectl -n app-<app> get jobs`) and
for the age of the newest `COMPLETE` object; a missed schedule creates no Job.

A run and `maintain activate` exclude each other through the app's operation
lease (`--operation-lock`), in both directions. A run that starts while an
activation's helper holds the lease fails at once with
`another_backup_or_release_owns_this_app`, retries once, and leaves a failed
Job; an activation holds it from its operation claim until it finishes, which
now includes up to 10 minutes of online snapshots per session while the source
drains, and up to three sessions. Conversely, activation's first claim in each
session waits up to 5 minutes, polling every 10 seconds while the source
serves, for a run that holds the lease, and refuses only then, before anything
stops. That covers a run that starts on the restored source between two
sessions of one activation, after the first session's stop. Dispatch
activations away from `backup_schedule` (default minute 17) to keep both
apart.
Each hourly prefix holds the full, uncompressed bundle (databases and
artifact), so storage is about 24 × 30 bundles at the default settings.

Wire it by applying `app-edge` first and passing its `backup_bucket` output to
`day2-app`'s required `backup_bucket` variable. Both the CronJob and the
`backup` service account are platform-owned objects in the app namespace
(`forbid-platform-resource-mutation`, `forbid-app-service-account-mutation`),
so the identities in the tenancy stack's `platform_automation_usernames` apply
them.

### Restore from an off-cluster backup

A downloaded backup is verified and restored only by the tooling image of the
same platform build (`day2 platform restore` verifies the bundle, then writes a
new directory). Restore never activates historical grants: it disables them,
rotates browser sessions and signing secrets, and requires a fresh authority
activation.

Pick a backup whose prefix has `COMPLETE`, download the whole prefix, and
check it against the marker before trusting it (an x86_64 Docker host; the
restore itself runs with no network):

```console
gcloud storage ls gs://PROJECT-APP-backups/APP_ID/          # one prefix per run
gcloud storage cat gs://PROJECT-APP-backups/APP_ID/STAMP/COMPLETE
mkdir restore && gcloud storage cp -r gs://PROJECT-APP-backups/APP_ID/STAMP restore/
mv restore/STAMP restore/snapshot
```

`COMPLETE` lists every object name and byte count, and the sha256 of
`backup.json`. Require that the downloaded tree has exactly those files and
sizes (plus `COMPLETE` itself) and that `sha256sum restore/snapshot/backup.json`
matches (the marker's value is `sha256:<hex>`). A prefix without `COMPLETE` is
an interrupted upload: do not use it. Then verify and restore with the tooling
image:

```console
rm restore/snapshot/COMPLETE
docker run --rm --network none --user "$(id -u):$(id -g)" -v "$PWD/restore:/work" \
  --entrypoint /workspace/platform/cli/day2 TOOLING_IMAGE@sha256:... \
  platform restore /work/snapshot /work/restored
```

`restored/` then holds `instance.json` (grants cleared), `artifacts/<id>/` and
`.state/` with the app database and provider stores. Exercise it in a separate
private environment before relying on it.

Restoring into the app's own volume replaces its current data, so take a fresh
backup first (`day2 platform maintain backup REQUEST_JSON`, which also copies
it off-cluster). Then, with the app stopped
(`kubectl -n NS scale statefulset day2-APP --replicas=0`, wait for the pod to
terminate; backup runs cannot start without it), attach the maintenance pod
from [k8s/maintenance-pod.yaml](k8s/maintenance-pod.yaml) with its placeholders
filled as `day2 platform maintain` fills them (`DAY2_MAINT_SCRATCH` at least
twice the downloaded snapshot plus 1 GiB, for the snapshot and the restored
copy; `DAY2_MAINT_EPHEMERAL_STORAGE` 64 MiB more), and in it:

1. `kubectl cp` the downloaded, checked `snapshot/` to `/srv/day2/restore-in`, the current
   desired `instance.json` (ConfigMap `day2-APP-instance`) to
   `/srv/day2/instance.json`, and the running artifact (as
   `day2 platform maintain` fetches it from the app image's top layer) to
   `/srv/day2/artifacts/ARTIFACT_ID`;
2. `/workspace/platform/cli/day2 platform restore /srv/day2/restore-in /srv/day2/restored`;
3. remove the app's current `.state/APP.sqlite`, `.state/APP.sqlite-wal` and
   `.state/APP.sqlite-shm` (and the same three files of every provider store in
   `restored/.state/`), then copy `restored/.state/*` into `/srv/day2/.state/`.
   A stale `-wal` left beside a restored database would be replayed into it;
4. activate current authority on the restored database with the `day2-host`
   workflow `authority activate /srv/day2/instance.json APP
   /srv/day2/artifacts/ARTIFACT_ID OPERATOR EXPECTED_STAMP REQUEST_ID`, where
   `EXPECTED_STAMP` is the restored database's stamp from `authority inspect`
   (both as `crates/day2-ops/src/maintenance.rs` invokes them; always check `.ok`);
5. delete the maintenance pod and scale the StatefulSet back to one replica.

Linux qualification exercises this restore-then-fresh-activation sequence
(`linux-runtime-restore`); `day2 platform maintain` has no `restore` operation yet,
and this in-cluster procedure has not been exercised on GKE.

## The rendered instance.json

The JSON matches `crates/day2/src/artifact.rs` (`Instance`, `AppBinding`,
`Edge`, `IdentityProvider`) and `crates/day2-capabilities/src/runtime.rs`.
Every struct denies unknown fields.

```json
{
  "installation": "<installation>", "environment": "<environment>",
  "identity": { "scheme": "google_iap", "hosted_domain": "<hosted_domain>" },
  "apps": { "<app_id>": {
    "artifact": "artifacts/<artifact_id>",
    "readers": [], "writers": [], "rendered_authority": { "admins": [...] },
    "runtime": { "kind": "linux_sqlite_single_v1", "resources": {
      "memory_mib": M, "cpu_millis": C, "process_limit": P,
      "process_limit_enforced_by": "pod", "http_concurrency": H, "shutdown_seconds": S } },
    "edge": { "origin": "<edge_origin>", "iap_audience": "<contract IAP_JWT_AUDIENCE>" } } }
}
```

Several fields are fixed or seeded once:

- `installation`, `environment` and the app key are fixed after the first
  start.
- `readers` and `writers` are always empty and `authority` is absent: day2
  renders membership and every operation grant from the artifact, for the
  sorted, de-duplicated `admins`.
- Admins are lowercase e-mail addresses. At least one is a person, and every
  person is at the hosted domain; a service account may join them.
- The rendered authority is stored in the app's database on the first start.
  A changed binding applies at the next activation (`day2 activate`) or the
  maintenance `authority-apply` operation; editing the file alone changes no
  live grant.
- Platform audit pages and APIs are available only to the enabled authority
  policy's `admins` (app owners). There is no separate audit-access variable.

## How the pod satisfies day2-serve

`day2-serve` checks its own environment before it serves (`deployment.rs`
`kernel_guards`). The pod is shaped to pass each check:

| day2-serve requires | The pod |
| --- | --- |
| `/proc/self/cgroup` is exactly `0::/` | Private cgroup namespace. This is containerd's default with cgroup v2 on GKE. |
| `memory.max` ≤ `memory_mib` MiB | `limits.memory = <memory_mib>Mi`. Requests equal limits. |
| `cpu.max` quota/period ≤ `cpu_millis` | `limits.cpu = <cpu_millis>m`. The default 100 ms CFS period gives `<cpu_millis*100> 100000`. |
| `pids.max` ≤ `process_limit`, **or** any value when the profile says `process_limit_enforced_by: "pod"` | Kubernetes cannot bound a container's processes, only a pod's (kubelet `podPidsLimit`, on the pod cgroup the container cannot see). The container's own value is `max` or whatever the runtime wrote (containerd 2 on COS writes a node-derived one, such as `629145`), and is not the bound. The root renders `"pod"`. It requires the declared `pod_pids_limit` to be **≤ `process_limit`**, so the real bound is at least as tight as the admitted profile. The node pool must be configured with that `podPidsLimit`; the root cannot observe it. |
| Instance file is a regular file on a read-only mount | ConfigMap mounted with `subPath`, read-only. The pod template carries its sha256, so an edit rolls the pod. |
| `artifacts/` read-only, with nothing writable under it | Baked into the image (`images/app`). The read-only root filesystem covers it. |
| `.state` writable, owned by the server | PVC at `/srv/day2/.state`. A root init container with only `CAP_CHOWN` sets `10001:10001` on every start. `day2-serve` runs `chmod 0700` on it, so it must own it; there is no `fsGroup`. |
| `/tmp` writable and executable | 64Mi memory `emptyDir`. The supervisor copies worker executables there. |
| One server per state | `replicas = 1` in a StatefulSet, which never overlaps pods, plus day2's lock on `.state/<app>.serve.lock`. |
| Sandbox qualifies at start (Landlock ABI 3 + seccomp) | Seccomp `RuntimeDefault`. Whether the node kernel qualifies is what `k8s/landlock-probe-job.yaml` finds out. |

Pod and container settings:

- non-root 10001:10001;
- `readOnlyRootFilesystem`;
- drop ALL capabilities;
- `allowPrivilegeEscalation: false`;
- no service account token;
- readiness `/health/ready` and liveness `/health/live` on port 8080. Neither
  needs an IAP assertion.

`day2-serve` prints `{"mode":"edge",...}` once it is serving. It exits with
`day2-serve refused or stopped: …` when a guard fails.

For an app that declares a [private image pack](../../docs/WEB.md#asset-owners), stage
the verified pack on a separate existing PVC in the app namespace. Name the
claim `private-images-` followed by the first 32 hexadecimal characters of the
manifest digest. The volume root must contain `<app-id>/<full-manifest-digest>/`
with the manifest and PNGs readable by UID 10001. Set `private_images_pvc` on
the app root to mount that claim read-only beside the instance file. The app
host verifies the full manifest digest and every image before serving. Stage a
new claim with both the incumbent's pack and the new pack before selecting it.
This keeps both versions available during release and rollback.


## Infrastructure checks

From each root run `tofu init -backend=false -lockfile=readonly`, `tofu validate`
and `tofu test`. Tests use mocked providers and never provision cloud resources.
The qualification VM's existing `startup.sh` installs native host prerequisites;
platform operational recipes remain in Roc. There is no claim that cloud bootstrap
is shell-free. Public CI does not hold cloud credentials or deploy infrastructure.

## Apps with providers and signed webhooks

`day2-app` accepts an operator-owned `resource_catalog`, `resource_policies`,
`schedules` and `ingress`. They use the same contracts as a native Day2 instance;
no credential bytes belong in these inputs. A declared schedule runs only when
bound to an actor. Keep bindings disabled until the fresh app's source coverage
has been initialized. Startup refuses an enabled signed endpoint whose signing
secret is not registered.

Provider credentials come from Secret Manager through the cluster's Secret
Manager CSI add-on; no secret value passes through OpenTofu. For each secret:

1. Store it in Secret Manager in the app's project and note its version number.
2. List the secret id in `app-edge.runtime_secret_ids`. That grants only the
   app's `runtime` Kubernetes service account's Workload Identity principal
   `roles/secretmanager.secretAccessor` on that secret. When `app_calls` or
   `oauth_runtime` links that account to a Google service account, the grant uses
   the linked account that the CSI add-on authenticates as.
3. In `day2-app.provider_credentials`, pair the day2 credential reference that a
   catalog connection declares (`credential_ref` or `signing_secret_ref`) with
   the exact version (`projects/P/secrets/S/versions/N`, never `latest`) and its
   fingerprint: `sha256:` and the hex SHA-256 of the value without trailing
   newlines. Set `credential_operator` to the installation administrator
   recorded as the registrant.

Before `day2-serve` starts, the pod copies each version into memory as a
10001-owned 0400 file and runs the runtime image's `day2-provision-credentials`
against the reviewed plan, exactly as `day2 platform provision-credentials`
does for a Compose package. It refuses a missing, extra or changed secret. To
rotate, add a new version, advance the credential's revision in the catalog,
and update the version and fingerprint together.

A release-managed workload (`release_managed = true`) is released with its
provider credentials by `day2-gke-release`: each release installs the
registration metadata for its own instance and registers from its own image,
after checking that the SecretProviderClass projects the pinned versions and
that each matches its reviewed fingerprint. Name versions by project number
(`projects/123456789/...`) for such a workload. Its credential set is fixed:
this root refuses to add, remove or rotate a provider credential, or change
`credential_operator`, while `release_managed` is enabled. Disable it, apply the
change with the candidate image and artifact, then enable it again. See
[the release workflow](../../docs/RELEASE-WORKFLOW.md#provider-credentials).

## Companion loopback services

`day2-app.loopback_services` is the one generic path for an optional private
service in the day2 pod. It takes a map of named services with a digest-pinned
image, unique non-8080 port, exact Secret Manager config version, safe
`.state/companions/` subpath, health-check declaration, and bounded integer CPU
and memory limits. The companion uses the same UID 10001, read-only root,
RuntimeDefault seccomp, dropped capabilities and no-privilege-escalation posture
as `day2`; requests equal limits. The stack adds no public Service or Ingress
port. Each service must bind only `127.0.0.1:<port>`; a loopback endpoint is a
service contract, not a containerPort firewall rule.

`app-edge.runtime_secret_ids` must include every `config_secret_version` secret
ID and every service-credential secret ID. The CSI add-on reads the exact
numbered config version. A root init container copies it into a memory-backed
regular file owned by 10001 with mode `0600`; the service mounts that file
read-only and receives it as the `serve` argument. Its health-check command runs
inside the container so it can request the loopback health path (a Kubernetes
HTTP probe otherwise targets the pod IP). Set `health_check.command` to an
in-image command that accepts the final health URL argument; the stack appends
`http://127.0.0.1:<port><path>`.

The complete Freetool example below shows the day2 connection, resource,
operation policy, transport-key provider credential, companion, and edge IAM
selection together. Replace all example names, principals, secret versions,
resource scope, fingerprint and image digest with reviewed values.

```hcl
# day2-app workload values
resource_catalog = {
  version = 1
  connections = {
    freetool_executor = {
      revision = 1
      provider = "freetool_executor"
      live = {
        provider       = "freetool_executor"
        endpoint       = "http://127.0.0.1:43210"
        credential_ref = { id = "freetool_transport_key", revision = 1 }
      }
    }
  }
  resources = {
    freetool_resource = {
      revision   = 1
      connection = { id = "freetool_executor", revision = 1 }
      target = {
        kind                = "freetool_executor"
        service_id          = "freetool_executor"
        scope               = { kind = "any_app_resource" }
        credential_managers = ["operator@wonderly.com"]
      }
    }
  }
  policies = {
    freetool_access = {
      revision             = 1
      owner                = "operator@wonderly.com"
      delegates            = []
      # Requires Platform PR #245, merged to main as c4047a21.
      actors               = ["domain:wonderly.com"]
      allowed_apps         = ["freetool"]
      max_duration_seconds = null
      slots = {
        freetool_executor = {
          kind = "freetool_executor_resource"
          allowed_resources = [{ id = "freetool_resource", revision = 1 }]
          actions = [
            "freetool_fingerprint", "freetool_status", "freetool_result_page",
            "freetool_register", "freetool_execute",
          ]
          limits = {
            max_request_bytes        = 65536
            max_response_bytes       = 1048576
            max_calls_per_invocation = 32
          }
          budgets = []
        }
      }
  }
  budgets = {}
}

resource_policies = [{
  policy    = { id = "freetool_access", revision = 1 }
  operation = "freetool.run"
  bindings  = { freetool_executor = { id = "freetool_resource", revision = 1 } }
}]

credential_operator = "operator@wonderly.com"
provider_credentials = [{
  credential_ref = { id = "freetool_transport_key", revision = 1 }
  secret_version = "projects/123456789/secrets/freetool-transport-key/versions/1"
  fingerprint    = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
}]

loopback_services = {
  freetool = {
    image                 = "us-central1-docker.pkg.dev/PROJECT/freetool/executor@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    port                  = 43210
    config_secret_version = "projects/123456789/secrets/freetool-executor-config/versions/1"
    state_subpath         = "companions/freetool-executor"
    state_database_file   = "executor.sqlite"
    health_check = {
      path    = "/healthz"
      command = ["/usr/local/bin/freetool-executor", "healthcheck"]
    }
    resources = { cpu_millis = 250, memory_mib = 256 }
  }
}

# app-edge values (Secret Manager IAM is granted to the pod runtime identity)
runtime_secret_ids = ["freetool-transport-key", "freetool-executor-config"]
```

This production Freetool policy uses `domain:wonderly.com` so employees can
invoke the app's run and result-page operations. Those operations declare
`audience: Employees`, so day2 renders the same domain into the app's
membership and their actors, and the verified identity contract must set
`hosted_domain = "wonderly.com"`. Platform PR #245 is
required because it admits verified domains in non-delegation resource-grant
actors; `freetool_executor_resource` is such a grant. Platform revisions before
#245 must list individual employees in the resource policy.

The Freetool resource target's tagged `scope` is either
`{ kind = "any_app_resource" }` for resources registered by this bound app at
run time or `{ kind = "explicit", allowed_resources = ["resource_id"] }` for
a non-empty allowlist. The executor still enforces its configured exact HTTP and
PostgreSQL targets, approved DNS IPs and read-only database policy; the Platform
binding constrains which app may invoke the executor and which exact actors may
manage credentials.

The config secret is a closed-schema executor JSON document. Set `bind` to
`127.0.0.1:43210` and `database` to
`/var/lib/day2/loopback-state/executor.sqlite`. `transport_key_hex` must match
the bytes of the `freetool_transport_key` Secret Manager version; the distinct
32-byte `credential_vault_key_hex` encrypts user-entered provider credentials.
The executor config also pins allowed installations, actors, artifacts,
operations, approved HTTP targets/IPs/path prefixes and/or bounded PostgreSQL
targets. The Freetool adapter independently refuses a non-loopback endpoint.

The day2 backup job reads the same PVC and now includes each declared companion
subpath. Companion snapshots are bounded to 20 GiB, 16,384 regular files, 65,536
filesystem entries, and ten nested directories. A declared SQLite file is copied
with SQLite's online backup API; other regular files are included and hashed.
Bundle format 3 verifies the full subtree and `day2 platform restore` restores it
beneath `.state/companions/`. Set the PVC size, `backup_scratch_size_limit`, and
backup deadline for the app database, provider stores, companion data and
artifact together. Generic non-SQLite files
are copied without a service-specific transaction; a mutable non-SQLite service
must supply its own consistency procedure before relying on that snapshot.

The Freetool credential page is a native Platform route and is separate from
normal execution grants. Its operation, manager binding, ticket checks, HMAC
transport and key-rotation procedure are described in
[the executor integration guide](../../docs/FREETOOL-EXECUTOR.md).

Size the state volume for the app's invocation rate. A completed invocation keeps
its full trace, which includes the authority it ran under, for 72 hours unless
`journal_trace_hours` is set; an app with frequent schedules should set a few
hours. The hourly backup copies the database online in time proportional to
its size (bounded at 15 s plus 8 MiB/s, see the
[Linux guide](../linux-sqlite/README.md#online-backup-in-the-runtime-image)),
and its scratch volume holds a full copy: as the database grows, keep
`backup_scratch_size_limit` above the database, provider stores, companion state
and artifact together, and `backup_active_deadline_seconds` above the copy,
integrity checks and upload.

Each HTTP request writes one JSON timing line to stdout, which Cloud Logging
keeps as `jsonPayload.event="day2_request"`: its phases, preparation commands,
provider calls, writer waits and trace bytes. Set `request_timing = false` to
turn the lines off. The fields are described in
[request timing lines](../../docs/REQUEST-TIMING.md).

`app-edge.public_download_paths` optionally routes exact
`/downloads/<filename>.crx` and `.xml` URLs through a separate backend without
IAP. Use it for Chrome Enterprise update XML and CRX downloads, whose updater
cannot use a browser login. Empty creates no backend. The app artifact must
independently publish each filename in `public-downloads/`; the host admits
anonymous access only to that exact catalog. Wildcards, traversal, private-key
files and human routes are refused. The default backend retains IAP. See
[application layout](../../docs/APP-LAYOUT.md#public-release-downloads).

`app-edge.signed_webhook_paths` optionally routes exact `/ingress/<endpoint>`
paths through a separate backend without IAP. This is for provider deliveries:
Day2 still requires the configured signature before admission. The ordinary
backend and every other path retain IAP. Prefixes, wildcards, queries and paths
outside `/ingress/` are refused. With no paths configured, no additional Service
or BackendConfig exists. The separate backend is never the default backend.
