# Closed native backup scheduler guard

This opt-in production configuration keeps one selected app's native backup
closed while genuine persisted-CREATE admission is unavailable. It creates
three admission policies and three Deny bindings. It creates no workload,
service account, IAM binding, secret, bucket or native authority.

The normal `day2-app` rendering independently suspends native backup and
disables retries. This root adds API admission defense: the selected CronJob
must remain explicitly suspended with the exact backup KSA, and matching backup Jobs and Pods cannot be
created or have their execution/provenance changed. Updates match both old and new selections; removing or
changing a KSA/owner reference cannot escape an existing match. The Pod policy
also covers ephemeral-container and resize updates. DELETE and status updates
are outside these policies. An unchanged object may remove finalizers, allowing
requested deletion to finish; no finalizer addition, identity, spec, label,
annotation or owner-reference change is permitted by that cleanup branch. It
is available only on the main resource, never an execution subresource.
Orphan deletion is unsupported: its owner-reference removal is deliberately
refused. Use cascading deletion and verify actual closure in the later window.

Inputs are exact namespace, CronJob and existing backup KSA names. Selectors
are negative classification, not authentication: a name, owner reference or
KSA does not prove creator identity. No object-label selector, principal
exception, parameter resource, enable flag or accepting branch exists. Policy
and binding names remain stable when the selected KSA changes. The desired
manifest digest is DATA, not a statement that the policies were enforced.

This is a separate cluster-admin root, outside ordinary instance apply and
per-app deployment authority. Any real apply, cluster-admission write, state
backend or permission change requires the later exact F execution approval.
Do not grant per-app deployers permission to write admission policies. Policy
writers and cluster administrators remain trusted infrastructure paths; this
root cannot protect itself from an authorized policy deletion.

Before a future approved installation, require a suspended, drained baseline
with no old backup Jobs/Pods. Existing Jobs are not erased by this configuration,
and an admission policy cannot attest historical creation or stop work already
running. Preserve suspension and this negative guard until a separately
reviewed genuine supplier and replacement admission design are qualified and
approved. This root has no switch that enables the first F window.

Mocked OpenTofu plans test rendering, not API-server CEL enforcement, native
owners or successful F. Actual schema/type checking, installed Deny bindings,
negative API requests, exact identities and closure belong to the later
approved qualification packet. Use the same supported OpenTofu workflow and a
private backend for any eventual approved plan; no apply has been performed.

Kubernetes documents the distinction between policy matching, failure policy
and Deny bindings in its [Validating Admission Policy reference](https://kubernetes.io/docs/reference/access-authn-authz/validating-admission-policy/).
