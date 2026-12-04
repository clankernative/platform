use super::NativeRole;
use super::root_kms::KmsRootSelection;
use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use day2_capabilities::{
    Digest,
    security_epoch::{
        EpochStore,
        bootstrap::{GkeRoleSelection, InitialBootstrapPolicy},
    },
};
use serde::{Deserialize, Serialize};

#[cfg(any(target_os = "linux", test))]
pub(super) const MAX_POLICY_BYTES: u64 = 65_536;

/// Operator selections only. Role, workload, container, code and profile have
/// one canonical source in the shared initial-bootstrap contract.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct EnrollmentPolicy {
    /// Independent reviewed immutable-file revision, never a security epoch or
    /// a native lifetime. The whole policy hash continues to cover this field.
    pub revision: u64,
    pub bootstrap: InitialBootstrapPolicy,
    /// Routing/identity DATA; enrollment does not read or require an epoch.
    pub store: EpochStore,
    pub root: KmsRootSelection,
    pub provisioner_code: Digest,
    pub issuer_code: Digest,
    pub runtime: RuntimeSelection,
    /// Fixed scheduled-requester selections only. Absence disables the
    /// purpose; neither presence nor decoding this DATA authorizes a request.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scheduled_backup:
        Option<crate::security_epoch::scheduled_backup::requester::RequesterPolicy>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RuntimeSelection {
    pub containerd_code: Digest,
    pub containerd_version: String,
    pub containerd_revision: String,
    pub cri_version: String,
    pub node_name: String,
    pub node_uid: String,
    pub kernel_release: String,
    pub architecture: String,
}

impl EnrollmentPolicy {
    pub(super) fn validate(&self) -> Result<()> {
        ensure!(self.revision >= 1, "native_enrollment_policy_revision");
        self.bootstrap
            .validate(&std::collections::BTreeMap::from([(
                self.bootstrap.epoch_store.id.clone(),
                self.store.clone(),
            )]))?;
        self.root.validate()?;
        self.root_key()?;
        if let Some(requester_policy) = &self.scheduled_backup {
            requester_policy.validate_data()?;
            ensure!(
                requester_policy.scope == self.bootstrap.scope
                    && requester_policy.cluster == Digest::of(&self.bootstrap.cluster)?
                    && requester_policy.node_name == self.runtime.node_name
                    && requester_policy.node
                        == Digest::of(&(
                            "day2-scheduled-backup-node-v1",
                            &self.runtime.node_name,
                            &self.runtime.node_uid,
                        ))?
                    && requester_policy.namespace == self.bootstrap.app.namespace
                    && requester_policy.image == self.bootstrap.app.container.image,
                "native_backup_requester_policy_selection"
            );
            for role in [
                NativeRole::AppHost,
                NativeRole::EpochController,
                NativeRole::SecurityShell,
            ] {
                let selected = self.workload(role);
                let day2_capabilities::security_epoch::EpochIam::GkeWorkloadIdentityV1 {
                    service_account_uid: uploader,
                    ..
                } = &requester_policy.uploader;
                let day2_capabilities::security_epoch::EpochIam::GkeWorkloadIdentityV1 {
                    service_account_uid: native,
                    ..
                } = &selected.google_service_account;
                ensure!(
                    requester_policy.service_account.uid != selected.kubernetes_service_account.uid
                        && (requester_policy.namespace != selected.namespace
                            || requester_policy.service_account.name
                                != selected.kubernetes_service_account.name)
                        && uploader != native,
                    "native_backup_requester_role_overlap"
                );
            }
        }
        // Some reviewed distro builds report an explicitly empty revision.
        // It remains required selection DATA and is compared exactly at RPC.
        let revision = &self.runtime.containerd_revision;
        ensure!(
            revision.len() <= 253
                && !revision
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace()),
            "native_enrollment_runtime_revision_selection"
        );
        for value in [
            &self.runtime.containerd_version,
            &self.runtime.cri_version,
            &self.runtime.node_name,
            &self.runtime.node_uid,
            &self.runtime.kernel_release,
            &self.runtime.architecture,
        ] {
            ensure!(
                !value.is_empty()
                    && value.len() <= 253
                    && !value.chars().any(|c| c.is_control() || c.is_whitespace()),
                "native_enrollment_runtime_selection"
            );
        }
        Ok(())
    }

    pub(super) fn root_key(&self) -> Result<[u8; 32]> {
        decode_key(&self.root.public_key)
    }

    /// DATA regression check only. The retained native caller must ALSO keep
    /// its stronger whole-policy equality and same actual file/owner checks.
    pub(super) fn require_retained_revision_data(&self, current: &Self) -> Result<()> {
        ensure!(
            current.revision >= self.revision,
            "native_enrollment_policy_revision_rewind"
        );
        ensure!(
            current.revision != self.revision || current.digest()? == self.digest()?,
            "native_enrollment_policy_revision_reused"
        );
        Ok(())
    }

    pub(super) fn digest(&self) -> Result<Digest> {
        self.validate()?;
        Digest::of(&("day2-native-enrollment-policy-v1", self))
    }

    pub(super) fn code(&self, role: NativeRole) -> &Digest {
        self.bootstrap.native_role(role).code
    }

    pub(super) fn workload(&self, role: NativeRole) -> &GkeRoleSelection {
        self.bootstrap.native_role(role).workload
    }
}

pub(super) fn decode_key(value: &str) -> Result<[u8; 32]> {
    ensure!(value.len() == 43, "native_enrollment_key_encoding");
    let bytes = URL_SAFE_NO_PAD.decode(value)?;
    ensure!(
        URL_SAFE_NO_PAD.encode(&bytes) == value,
        "native_enrollment_key_encoding"
    );
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("native_enrollment_key_length"))
}

#[cfg(test)]
mod revision_tests {
    use super::*;

    #[test]
    fn revision_is_required_nonzero_u64_and_is_covered_by_the_whole_policy_hash() -> Result<()> {
        let key = super::super::protocol::KeyOwner::generate()?;
        let policy = super::super::tests::policy(&key);
        policy.validate()?;
        let raw = serde_json::to_value(&policy)?;
        let mut missing = raw.clone();
        missing.as_object_mut().unwrap().remove("revision");
        assert!(serde_json::from_value::<EnrollmentPolicy>(missing).is_err());
        for invalid in [
            serde_json::json!(0),
            serde_json::json!(-1),
            serde_json::json!(1.0),
            serde_json::json!("1"),
            serde_json::json!(null),
            serde_json::json!(true),
        ] {
            let mut changed = raw.clone();
            changed["revision"] = invalid;
            assert!(match serde_json::from_value::<EnrollmentPolicy>(changed) {
                Err(_) => true,
                Ok(parsed) => parsed.validate().is_err(),
            });
        }
        assert!(
            serde_json::from_str::<EnrollmentPolicy>(
                &serde_json::to_string(&raw)?
                    .replace("\"revision\":1", "\"revision\":18446744073709551616")
            )
            .is_err()
        );
        let mut changed = policy.clone();
        changed.revision = u64::MAX;
        changed.validate()?;
        assert_ne!(changed.digest()?, policy.digest()?);
        assert_eq!(
            serde_json::to_value(changed)?["revision"],
            serde_json::json!(u64::MAX)
        );
        Ok(())
    }

    #[test]
    fn retained_revision_and_full_hash_refuse_rewind_and_same_revision_substitution() -> Result<()>
    {
        let key = super::super::protocol::KeyOwner::generate()?;
        let mut retained = super::super::tests::policy(&key);
        retained.revision = 2;
        retained.require_retained_revision_data(&retained)?;
        let mut current = retained.clone();
        current.revision = 1;
        assert_eq!(
            retained
                .require_retained_revision_data(&current)
                .unwrap_err()
                .to_string(),
            "native_enrollment_policy_revision_rewind"
        );
        current = retained.clone();
        current.runtime.containerd_revision = "different reviewed runtime".replace(' ', "-");
        assert_eq!(
            retained
                .require_retained_revision_data(&current)
                .unwrap_err()
                .to_string(),
            "native_enrollment_policy_revision_reused"
        );
        current.revision = 3;
        retained.require_retained_revision_data(&current)?;
        assert_ne!(
            current, retained,
            "a higher revision never passes the separate whole-policy equality or creates an owner"
        );
        Ok(())
    }
}
