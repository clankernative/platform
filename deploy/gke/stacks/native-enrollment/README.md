# Native enrollment issuer

Deploys the fixed `day2-native-enrollment` provisioner and its owned issuer child
on one explicitly selected node of the native pool. It uses the already loaded
`day2-native-enrollment` AppArmor profile, root UID, dropped capabilities except
`SYS_PTRACE` and `CHOWN`, and a read-only root filesystem. App and Shell receive
neither capability, the runtime socket nor the KMS root grant.

Inputs are one immutable runtime image, the bounded public `EnrollmentPolicy`,
pool/profile and exact operator Kubernetes context. The policy ConfigMap is
immutable and mounted read-only at `/etc/day2/native-enrollment.json`. The native
file uses an immutable ConfigMap subPath bind mount: the native loader refuses
the symlink used by a whole-directory ConfigMap projection. The
entrypoint validates its complete typed policy and actual retained process/code
observations; Terraform's input checks do not grant enrollment. Select all
actual workload, namespace and KSA UIDs before starting clients.

The fixed KSA is `day2-native-enrollment/provisioner`, matching the separately
approved KMS root principal. Instance-owned IAM must grant the selected KMS
version's metadata/public-key/signing operations, and separately the selected
project/cluster/GSA metadata reads. This root creates no Google IAM or resource.
Kubernetes RBAC grants `get` only, bounded to the selected namespace, account,
workload and node metadata. Pod/ReplicaSet names are dynamic; the issuer checks
their exact retained task, Pod UID and controlling workload lineage.

`ops/NativeEnrollment.roc` orders start, current-child/storage checks and bounded
waits. The Rust birth capability retains the actual child, pidfds, directories
and original acquisition; the workflow receives none of them. The fixed runner
and its source/toolchain/executable digest metadata must match the image. An
issuer death, recipe failure or unexpected completion terminates that generation.
Abandoned socket state refuses. Recreate a disposable installation's state after
stopping its actual owner; never adopt an old issuer or relax native checks.

Build the runtime target of `deploy/gke/images/native-enrollment/Dockerfile` on native Linux
amd64, retaining the exact source and published image digest. The image includes
`day2-native-enrollment-qualify ROLE` for finite source-bound qualification.
Only `app_host`, `security_shell` and `epoch_controller` are accepted; no caller
PID, policy path, certificate, endpoint or key can be supplied. Select this
disposable executable's actual digest, image and dedicated workload/KSA UIDs in
the qualification policy. It must be the container task init, with hostPID,
UID/GID 10001, RuntimeDefault and all capabilities dropped. Mount the policy and
issuer parent directory read-only. It checks real enrollment, current stages,
original-clock continuity, and permanent refusal after a wrong-role check.

Its receipt is historical supplier test evidence. It establishes neither the
real App/Shell executor lifecycle nor human authentication, a first holder,
storage/P3, writer permission or OAuth success. Production role binaries and
their exact policy still require their own qualification before activation.

Use an instance-owned backend and reviewed values. Keep this root separate from
the root-key and AppArmor loader state; those remain owned by their infra worker.

## Scheduled courier endpoint qualification

The fixed pending listener at
`/run/day2-native-enrollment/backup-issuer.sock` is resource custody only. When
scheduled policy is present, the issuer retains every partial descriptor before
setup and keeps it through the unchanged five-second birth checks. The fixed request root selects physical ingress and can retain a raw courier
greeting and process observation, then refuses at the unavailable ready supplier.
It authenticates no scheduled Job, supplies no CREATE/recipient/forwarding
authority, and cannot complete ACK/Known. The unchanged AppArmor profile does not admit the new
path: an exact profile and deployment/mount change requires later F approval.

The filesystem socket is UID0/GID10001/mode0660 beneath the existing
UID0/GID0/mode0755 root. Existing App/Controller/Shell parent views are not hidden
from it; Controller GID10001 has physical eligibility. Neither a read-only mount
nor socket access authenticates the Job. The proposed Job mount exposes only
the single socket, and still needs genuine profile/peer/stale-bind qualification.

Five real filesystem/socket cases are explicitly isolated from ordinary non-root
tests. In an approved isolated Linux UID/GID0 environment with functional CHOWN
and SO_PASSPIDFD, execute the existing source-bound test recipe:

```text
bazel run //crates/xtask:xtask -- test-rust //crates/day2:unit_lib security_epoch::native_enrollment::channel::issuer_request::tests:: --ignored --test-threads=1
```

Require all five selected cases passed, zero failed and zero ignored, retaining
the exact source, toolchain, dependency, selected executable and case output.
Ordinary ignored listings and cross-target compilation are not qualification.
Tests fail on missing actual privileges/kernel support; there is no successful
setup-refusal path or fabricated native owner. They cover actual file/symlink/
socket collisions, retained partial setup, permission/socket-option mutation,
replacement, permanent refusal, original refusal and cleanup boundaries.
Actual issuer/AppArmor/Kubernetes/Job admission remains a separate F gate.

Cleanup checks the retained parent profile and created-node identity under the
existing trusted UID0 directory-mutator serialization contract. Stat then unlink
is not atomic against an arbitrary concurrent UID0 replacement. A changed parent
profile refuses cleanup; missing/unproven/replacement nodes are not repaired.
Failed cleanup leaves stale state closed; it never authorizes retry or adoption.
