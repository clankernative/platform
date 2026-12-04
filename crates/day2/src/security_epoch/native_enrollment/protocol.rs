use crate::security_epoch::native_enrollment::{
    NativeRole,
    policy::{EnrollmentPolicy, decode_key},
};
use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use day2_capabilities::Digest;
use ring::signature::{self, Ed25519KeyPair, KeyPair};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, marker::PhantomData, rc::Rc};

pub(super) mod backup_handoff;
pub(super) mod create_attestation;

#[cfg(test)]
#[path = "protocol/restore_tests.rs"]
mod restore_tests;

pub(super) const MAX_PACKET: usize = 8192;

/// Historical process binding, never an owning process handle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ProcessData {
    pub process: u32,
    pub start_ticks: u64,
    pub code: Digest,
    pub boot: String,
    pub namespaces: BTreeMap<String, (u64, u64)>,
}

/// Strict scalar comparison DATA from a retained PIDFS descriptor. Parsed
/// values carry no descriptor, native role, requester or receiving authority.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(super) struct PidfsComparisonData {
    pub device: u64,
    pub inode: u64,
    pub boot: String,
}

impl<'de> Deserialize<'de> for PidfsComparisonData {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct MapOnly;
        impl<'de> serde::de::Visitor<'de> for MapOnly {
            type Value = PidfsComparisonData;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a PIDFS comparison map")
            }

            fn visit_map<M: serde::de::MapAccess<'de>>(
                self,
                map: M,
            ) -> std::result::Result<Self::Value, M::Error> {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Wire {
                    device: u64,
                    inode: u64,
                    boot: String,
                }
                let wire = Wire::deserialize(serde::de::value::MapAccessDeserializer::new(map))?;
                let data = PidfsComparisonData {
                    device: wire.device,
                    inode: wire.inode,
                    boot: wire.boot,
                };
                data.validate_data()
                    .map_err(|_| serde::de::Error::custom("backup_pidfs_comparison_shape"))?;
                Ok(data)
            }
        }
        deserializer.deserialize_map(MapOnly)
    }
}

impl PidfsComparisonData {
    pub(super) fn validate_data(&self) -> Result<()> {
        ensure!(
            self.inode != 0 && canonical_boot_data(&self.boot),
            "backup_pidfs_comparison_shape"
        );
        Ok(())
    }
}

/// Canonical UUID spelling only. This observes no boot or native authority.
fn canonical_boot_data(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(at, byte)| {
            if [8, 13, 18, 23].contains(&at) {
                byte == b'-'
            } else {
                byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
            }
        })
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct IssuerData {
    pub policy: Digest,
    pub root_version: String,
    pub nonce: Digest,
    pub public_key: String,
    pub process: ProcessData,
    pub provisioner: ProcessData,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct IssuerCertificate {
    pub data: IssuerData,
    pub signature: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StageData {
    pub issuer: Digest,
    pub policy: Digest,
    pub role: NativeRole,
    pub purpose: StagePurpose,
    pub public_key: String,
    pub challenge: Digest,
    pub request: Digest,
    pub process: ProcessData,
    pub runtime: RuntimeBinding,
    pub origin_ns: u64,
    pub deadline_ns: u64,
}

/// Signed closed stage purpose. Each producer and consumer requires its exact
/// purpose; a longer bootstrap/observation interval is never ordinary Current.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(in crate::security_epoch) enum StagePurpose {
    CurrentRole,
    InitialFirstHolder,
    StorageBootstrap,
    StorageMetadataObservation,
}

impl StagePurpose {
    pub(super) fn limit(self) -> std::time::Duration {
        match self {
            Self::CurrentRole => std::time::Duration::from_secs(5),
            Self::InitialFirstHolder => {
                crate::security_epoch::native_clock::INITIAL_FIRST_HOLDER_HANDSHAKE_LIMIT
            }
            Self::StorageBootstrap => crate::security_epoch::native_clock::STORAGE_BOOTSTRAP_LIMIT,
            Self::StorageMetadataObservation => {
                crate::security_epoch::native_clock::STORAGE_METADATA_OBSERVATION_LIMIT
            }
        }
    }

    pub(super) fn require_role(self, role: NativeRole) -> Result<()> {
        let allowed = match self {
            Self::CurrentRole => true,
            Self::InitialFirstHolder | Self::StorageBootstrap => {
                matches!(role, NativeRole::EpochController | NativeRole::AppHost)
            }
            Self::StorageMetadataObservation => role == NativeRole::EpochController,
        };
        ensure!(allowed, "native_enrollment_stage_purpose_role");
        Ok(())
    }

    /// DATA comparison used by the actual native stage gate. Success here
    /// neither constructs nor checks a native stage, clock or permission.
    pub(super) fn require_exact(self, expected: Self) -> Result<()> {
        ensure!(self == expected, "native_enrollment_stage_purpose_changed");
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RuntimeBinding {
    pub container: crate::security_epoch::runtime_profile::ContainerFacts,
    pub node_uid: String,
    pub boot: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SignedStage {
    pub data: StageData,
    pub signature: String,
}

/// Historical comparison only. In particular this is NOT protected CREATE
/// provenance, a Job role, a source loan or proof of final native completion.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BackupObservationData {
    pub issuer: Digest,
    pub policy: Digest,
    pub controller: ProcessData,
    pub controller_key: String,
    pub job: ProcessData,
    pub runtime: RuntimeBinding,
    pub workload: crate::security_epoch::scheduled_backup::requester::WorkloadData,
    pub intent: Digest,
    pub request: Digest,
    pub challenge: Digest,
    pub issuer_original: Digest,
    pub origin_ns: u64,
    pub deadline_ns: u64,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SignedBackupObservation {
    pub data: BackupObservationData,
    pub signature: String,
}

/// Public comparison selections only, not a native stage, key, receipt or
/// authority. The fixed client still retains and checks all actual owners.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct BackupObserverIdentityData {
    pub policy: EnrollmentPolicy,
    pub certificate: IssuerCertificate,
    pub controller: ProcessData,
    pub public_key: String,
}

/// Fixed source-free comparison binding for the pre-observation purpose.
/// A decoded value is neither a protected CREATE witness nor a native owner.
/// The base Offer is private until the actual requester/CREATE observation has
/// completed; no Source epoch/artifact is represented by this record.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BackupPreObservationBindingData {
    policy: Digest,
    issuer: Digest,
    requester_policy: Digest,
    base_offer: crate::security_epoch::scheduled_backup::requester::SubmitOfferData,
    request: Digest,
    challenge: Digest,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
enum BackupPreObservationWireData {
    #[serde(rename = "preobserve_backup_requester_v1")]
    Requester {
        binding: BackupPreObservationBindingData,
    },
}

impl BackupPreObservationBindingData {
    pub(super) fn new_data(
        identity: &BackupObserverIdentityData,
        base_offer: &crate::security_epoch::scheduled_backup::requester::SubmitOfferData,
        nonces: (&Digest, &Digest),
    ) -> Result<Self> {
        identity.certificate.verify(&identity.policy)?;
        let selected = identity
            .policy
            .scheduled_backup
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("native_backup_requester_disabled"))?;
        selected.validate_data()?;
        let controller = Digest::of(&(
            "day2-scheduled-backup-controller-v1",
            &identity.public_key,
            &identity.controller,
        ))?;
        ensure!(
            base_offer.controller == controller
                && identity.controller.code == *identity.policy.code(NativeRole::EpochController),
            "native_backup_preobserve_controller_changed"
        );
        let issuer = identity.certificate.digest()?;
        ensure!(
            base_offer.issuer == issuer,
            "native_backup_preobserve_issuer_changed"
        );
        let value = Self {
            policy: identity.policy.digest()?,
            issuer,
            requester_policy: Digest::of(&(
                "day2-scheduled-backup-preobserve-policy-v1",
                selected,
            ))?,
            base_offer: base_offer.clone(),
            request: nonces.0.clone(),
            challenge: nonces.1.clone(),
        };
        value.require_shape_data()?;
        Ok(value)
    }

    fn require_shape_data(&self) -> Result<()> {
        ensure!(
            self.request != self.challenge
                && self.base_offer.requester_nonce != self.base_offer.controller_nonce,
            "native_backup_preobserve_reflected_nonce"
        );
        ensure!(
            self.base_offer.issuer == self.issuer,
            "native_backup_preobserve_issuer_changed"
        );
        Ok(())
    }

    pub(super) fn encode_data(&self) -> Result<Vec<u8>> {
        self.require_shape_data()?;
        let bytes = serde_json::to_vec(&BackupPreObservationWireData::Requester {
            binding: self.clone(),
        })?;
        ensure!(bytes.len() <= MAX_PACKET, "native_backup_preobserve_bound");
        Ok(bytes)
    }

    pub(super) fn decode_data(bytes: &[u8]) -> Result<Self> {
        ensure!(
            !bytes.is_empty() && bytes.len() <= MAX_PACKET,
            "native_backup_preobserve_bound"
        );
        let packet: BackupPreObservationWireData = crate::json::decode(bytes)
            .map_err(|_| anyhow::anyhow!("native_backup_preobserve_encoding"))?;
        ensure!(
            serde_json::to_vec(&packet)? == bytes,
            "native_backup_preobserve_noncanonical"
        );
        let BackupPreObservationWireData::Requester { binding } = packet;
        binding.require_shape_data()?;
        Ok(binding)
    }

    pub(super) fn require_context_data(
        &self,
        identity: &BackupObserverIdentityData,
        base_offer: &crate::security_epoch::scheduled_backup::requester::SubmitOfferData,
        nonces: (&Digest, &Digest),
    ) -> Result<()> {
        ensure!(
            *self == Self::new_data(identity, base_offer, nonces)?,
            "native_backup_preobserve_context_changed"
        );
        Ok(())
    }

    /// Comparison only: the caller owes the SAME retained native pre-observed
    /// workload/slot and a fresh actual Source selection, not packet-chosen
    /// expected values. This cannot construct admission, a role or completion.
    pub(super) fn require_final_intent_data(
        &self,
        identity: &BackupObserverIdentityData,
        base_offer: &crate::security_epoch::scheduled_backup::requester::SubmitOfferData,
        nonces: (&Digest, &Digest),
        intent: &[u8],
        observed: (
            &ProcessData,
            &RuntimeBinding,
            &crate::security_epoch::scheduled_backup::requester::WorkloadData,
        ),
        source: (day2_capabilities::security_epoch::SecurityEpoch, &Digest),
    ) -> Result<()> {
        use crate::security_epoch::scheduled_backup::requester;
        self.require_context_data(identity, base_offer, nonces)?;
        requester::require_submit_offer_data(intent, &self.base_offer)?;
        let job = Digest::of(&("day2-scheduled-backup-process-v1", observed.0))?;
        ensure!(
            job == self.base_offer.job,
            "native_backup_preobserve_job_changed"
        );
        require_backup_runtime_data(
            &identity.policy,
            &identity.controller,
            observed.0,
            observed.1,
            observed.2,
        )?;
        let selected = identity
            .policy
            .scheduled_backup
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("native_backup_requester_disabled"))?;
        requester::require_observed_workload_data(selected, intent, observed.2)?;
        requester::require_source_selection_data(intent, &identity.policy.store, source.0, source.1)
    }
}

fn require_backup_runtime_data(
    policy: &EnrollmentPolicy,
    controller: &ProcessData,
    job: &ProcessData,
    runtime: &RuntimeBinding,
    workload: &crate::security_epoch::scheduled_backup::requester::WorkloadData,
) -> Result<()> {
    let selected = policy
        .scheduled_backup
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("native_backup_requester_disabled"))?;
    ensure!(
        runtime.node_uid == policy.runtime.node_uid
            && runtime.boot == job.boot
            && runtime.boot == controller.boot
            && runtime.container.pod_name == workload.pod_name
            && runtime.container.pod_uid == workload.pod_uid
            && runtime.container.container_id == workload.container_id
            && runtime.container.restart_count == workload.restart_count
            && runtime.container.node_name == selected.node_name
            && runtime.container.container_name == selected.container
            && runtime.container.image == selected.image,
        "native_backup_observation_runtime_changed"
    );
    Ok(())
}

impl SignedBackupObservation {
    /// Historical comparison DATA only. The caller must separately retain the
    /// actual submitted Job/socket and both actual kernel issuer receipts.
    /// Success never creates a role, original, CREATE proof or source grant.
    #[cfg(any(target_os = "linux", test))]
    pub(super) fn verify_data(
        &self,
        policy: &EnrollmentPolicy,
        certificate: &IssuerCertificate,
        controller: (&ProcessData, &str),
        intent: &[u8],
        nonces: (&Digest, &Digest),
        now: std::time::Duration,
    ) -> Result<()> {
        certificate.verify(policy)?;
        let selected = policy
            .scheduled_backup
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("native_backup_requester_disabled"))?;
        let data = &self.data;
        ensure!(
            data.issuer == certificate.digest()?
                && data.policy == policy.digest()?
                && data.controller == *controller.0
                && data.controller_key == controller.1
                && data.request == *nonces.0
                && data.challenge == *nonces.1,
            "native_backup_observation_changed"
        );
        let job = Digest::of(&("day2-scheduled-backup-process-v1", &data.job))?;
        let controller = Digest::of(&(
            "day2-scheduled-backup-controller-v1",
            &data.controller_key,
            &data.controller,
        ))?;
        ensure!(
            crate::security_epoch::scheduled_backup::requester::validate_process_commitments_data(
                intent,
                &job,
                &controller
            )? == data.intent,
            "native_backup_observation_intent_changed"
        );
        crate::security_epoch::scheduled_backup::requester::require_observed_workload_data(
            selected,
            intent,
            &data.workload,
        )?;
        require_backup_runtime_data(
            policy,
            &data.controller,
            &data.job,
            &data.runtime,
            &data.workload,
        )?;
        let origin = std::time::Duration::from_nanos(data.origin_ns);
        let deadline = std::time::Duration::from_nanos(data.deadline_ns);
        ensure!(
            origin < deadline
                && deadline - origin <= std::time::Duration::from_secs(5)
                && origin <= now
                && now < deadline,
            "native_backup_observation_expired"
        );
        verify(
            &certificate.data.public_key,
            "scheduled-backup-observation",
            data,
            &self.signature,
        )
    }
}

/// Selection DATA for one irreversible issuer-closure attempt. The real
/// requester still needs its retained role key, native message process and
/// original. A signed statement alone is NOT business-rights Stop.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FreezeSelection {
    pub admin_binding: Digest,
    pub stop: crate::security_epoch::kernel::restore::StopSelection,
    pub app: super::storage_peer_wire::StageStatement,
    pub controller: super::storage_peer_wire::StageStatement,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FrozenIssuance {
    pub selection: FreezeSelection,
    pub policy: Digest,
    pub issuer: Digest,
    pub cohort: Digest,
    pub request: Digest,
    pub challenge: Digest,
}

/// Fixed Controller preparation DATA. Only the retained restore driver's
/// authorizer can obtain a Controller signature over this exact binding. A
/// decoded object never supplies the native parent or any file/keeper owner.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::security_epoch) struct RestoreAuthorizationData {
    pub issuer: Digest,
    pub policy: Digest,
    pub frozen: Digest,
    pub controller: Digest,
    pub operation: Digest,
    pub approval: Digest,
    pub grant: Digest,
    pub intent: Digest,
    pub full_archive: Digest,
    /// Digest::of the actual admitted current Instance, not raw file SHA.
    pub desired_instance: Digest,
    pub target: crate::security_epoch::restore_approval::TargetBinding,
    pub report: crate::security_epoch::kernel::restore::completion::TargetReport,
    pub terminal: Digest,
    pub terminal_version: crate::security_epoch::kernel::UpdateTime,
    pub records: Digest,
    pub parent_clock: Digest,
    pub parent_origin_ns: u64,
    pub parent_deadline_ns: u64,
}

impl RestoreAuthorizationData {
    pub(super) fn digest_data(&self) -> Result<Digest> {
        Digest::of(&("day2-restore-controller-authorization-v1", self))
    }

    pub(super) fn validate_data(
        &self,
        policy: &EnrollmentPolicy,
        certificate: &IssuerCertificate,
        now: std::time::Duration,
    ) -> Result<()> {
        certificate.verify(policy)?;
        let now = now.as_nanos();
        ensure!(
            self.issuer == certificate.digest()?
                && self.policy == policy.digest()?
                && self.target.scope == policy.bootstrap.scope
                && self.target.selection == Digest::of(&policy.store)?
                && self.target.authority == policy.store.authority_key()?
                && self.target.binding_generation > 0
                && self.target.security_epoch == 2
                && self.report.intent == self.intent
                && self.report.target_incarnation == self.target.incarnation
                && self.report.target_epoch == self.target.security_epoch
                && self.report.artifact == self.target.artifact
                && self.report.schema == self.target.schema
                && self.parent_origin_ns < self.parent_deadline_ns
                && self.parent_deadline_ns - self.parent_origin_ns <= 5_000_000_000
                && u128::from(self.parent_origin_ns) <= now
                && now < u128::from(self.parent_deadline_ns),
            "native_restore_authorization_data_changed"
        );
        Ok(())
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RestoreAuthorizationStatement {
    pub data: RestoreAuthorizationData,
    pub request: Digest,
    pub challenge: Digest,
    pub effective_deadline_ns: u64,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SignedRestoreAuthorization {
    pub statement: RestoreAuthorizationStatement,
    pub signature: String,
}

impl SignedRestoreAuthorization {
    pub(super) fn digest_data(&self) -> Result<Digest> {
        Digest::of(&("day2-signed-restore-authorization-v1", self))
    }

    pub(super) fn verify_data(
        &self,
        policy: &EnrollmentPolicy,
        certificate: &IssuerCertificate,
        now: std::time::Duration,
    ) -> Result<()> {
        self.statement
            .data
            .validate_data(policy, certificate, now)?;
        ensure!(
            self.statement.effective_deadline_ns <= self.statement.data.parent_deadline_ns
                && u128::from(self.statement.data.parent_origin_ns) <= now.as_nanos()
                && now.as_nanos() < u128::from(self.statement.effective_deadline_ns),
            "native_restore_authorization_expired"
        );
        verify(
            &certificate.data.public_key,
            "restore-controller-authorized-v1",
            &self.statement,
            &self.signature,
        )
    }
}

/// The App supplies these bytes from its ACTUAL own five-second admission
/// original. Native client/server owners independently join/check its kernel
/// process and clock namespace; this DATA cannot reconstruct either clock.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RestoreAppRequest {
    pub public_key: String,
    pub request: Digest,
    pub receiver_clock: Digest,
    pub receiver_origin_ns: u64,
    pub receiver_deadline_ns: u64,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RestoreAdmissionStatement {
    pub issuer: Digest,
    pub policy: Digest,
    pub authorization: Digest,
    pub process: ProcessData,
    pub runtime: RuntimeBinding,
    pub public_key: String,
    pub request: Digest,
    pub challenge: Digest,
    pub receiver_clock: Digest,
    pub receiver_origin_ns: u64,
    pub receiver_deadline_ns: u64,
    pub effective_deadline_ns: u64,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SignedRestoreAdmission {
    pub statement: RestoreAdmissionStatement,
    pub signature: String,
}

impl SignedRestoreAdmission {
    /// Signature/binding comparison only. No normal role, holder, file, P3 or
    /// serving owner is constructed or returned by this DATA validator.
    pub(super) fn verify_data(
        &self,
        policy: &EnrollmentPolicy,
        certificate: &IssuerCertificate,
        authorization: &SignedRestoreAuthorization,
        now: std::time::Duration,
    ) -> Result<()> {
        authorization.verify_data(policy, certificate, now)?;
        let statement = &self.statement;
        ensure!(
            statement.issuer == certificate.digest()?
                && statement.policy == policy.digest()?
                && statement.authorization == authorization.digest_data()?
                && statement.receiver_origin_ns < statement.receiver_deadline_ns
                && statement.receiver_deadline_ns - statement.receiver_origin_ns <= 5_000_000_000
                && statement.effective_deadline_ns <= statement.receiver_deadline_ns
                && statement.effective_deadline_ns <= authorization.statement.effective_deadline_ns
                && u128::from(statement.receiver_origin_ns) <= now.as_nanos()
                && now.as_nanos() < u128::from(statement.effective_deadline_ns)
                && statement.process.code == *policy.code(NativeRole::AppHost),
            "native_restore_app_admission_data_changed"
        );
        decode_key(&statement.public_key)?;
        verify(
            &certificate.data.public_key,
            "restore-app-admission-v1",
            statement,
            &self.signature,
        )
    }
}

/// Fixed final-exchange DATA. Only the actual native Controller peer may
/// assemble it from its retained authorization, accepted App, activation and
/// authenticated keeper acknowledgement. Decoding never supplies those owners.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RestoreIssuerCompletionData {
    pub frozen: Digest,
    pub authorization: Digest,
    pub app: Digest,
    pub activation: Digest,
    pub cohort: super::storage_peer_wire::SqliteCohort,
}

impl RestoreIssuerCompletionData {
    pub(super) fn digest_data(&self) -> Result<Digest> {
        Digest::of(&("day2-restore-issuer-completion-data-v1", self))
    }

    /// Signed-chain and exact-identity comparison only. Native callers must
    /// independently retain/check the actual process and file cohort.
    pub(super) fn validate_data(
        &self,
        policy: &EnrollmentPolicy,
        certificate: &IssuerCertificate,
        app: &super::restore_peer_wire::RestoreAppStatement,
        now: std::time::Duration,
    ) -> Result<()> {
        app.validate(policy, certificate, &app.admission.statement.process, now)?;
        ensure!(
            self.frozen == app.authorization.statement.data.frozen
                && self.authorization == app.authorization.digest_data()?
                && self.app == app.digest()?,
            "native_restore_completion_binding_changed"
        );
        self.cohort.validate()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RestoreIssuerCompletionStatement {
    pub data: RestoreIssuerCompletionData,
    pub request: Digest,
    pub challenge: Digest,
    pub effective_deadline_ns: u64,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SignedRestoreIssuerCompletion {
    pub statement: RestoreIssuerCompletionStatement,
    pub signature: String,
}

impl SignedRestoreIssuerCompletion {
    pub(super) fn verify_data(
        &self,
        policy: &EnrollmentPolicy,
        certificate: &IssuerCertificate,
        expected: &RestoreIssuerCompletionData,
        app: &super::restore_peer_wire::RestoreAppStatement,
        now: std::time::Duration,
    ) -> Result<()> {
        self.statement
            .data
            .validate_data(policy, certificate, app, now)?;
        ensure!(
            &self.statement.data == expected
                && self.statement.effective_deadline_ns <= app.original.deadline_ns
                && self.statement.effective_deadline_ns
                    <= app.admission.statement.effective_deadline_ns
                && now.as_nanos() < u128::from(self.statement.effective_deadline_ns),
            "native_restore_completion_expired_or_changed"
        );
        verify(
            &certificate.data.public_key,
            "restore-issuer-completed-v1",
            &self.statement,
            &self.signature,
        )
    }
}

/// Final role-activation DATA. Validation cannot install a role, reopen the
/// issuer, complete Controller posts, or adopt an App/SQLite owner.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RestoreRoleActivationStatement {
    pub completion: Digest,
    pub stage: SignedStage,
    pub request: Digest,
    pub challenge: Digest,
    pub effective_deadline_ns: u64,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SignedRestoreRoleActivation {
    pub statement: RestoreRoleActivationStatement,
    pub signature: String,
}

impl SignedRestoreIssuerCompletion {
    pub(super) fn digest_data(&self) -> Result<Digest> {
        Digest::of(&("day2-restore-issuer-completed-data-v1", self))
    }
}

impl SignedRestoreRoleActivation {
    /// Signature and exact comparison only. The actual producer and App must
    /// independently retain/check their original clocks, kernel peers, key,
    /// writer authority and first keeper; DATA cannot substitute for them.
    pub(super) fn verify_data(
        &self,
        policy: &EnrollmentPolicy,
        certificate: &IssuerCertificate,
        completion: &SignedRestoreIssuerCompletion,
        app: &super::restore_peer_wire::RestoreAppStatement,
        exchange: (&Digest, &Digest),
        now: std::time::Duration,
    ) -> Result<()> {
        let (request, challenge) = exchange;
        completion.verify_data(policy, certificate, &completion.statement.data, app, now)?;
        let statement = &self.statement;
        let stage = &statement.stage.data;
        ensure!(
            statement.completion == completion.digest_data()?
                && &statement.request == request
                && &statement.challenge == challenge
                && stage.request == *request
                && stage.challenge == *challenge
                && stage.issuer == certificate.digest()?
                && stage.policy == policy.digest()?
                && stage.role == NativeRole::AppHost
                && stage.purpose == StagePurpose::CurrentRole
                && stage.public_key == app.admission.statement.public_key
                && stage.process == app.admission.statement.process
                && stage.runtime == app.admission.statement.runtime
                && stage.origin_ns == app.original.origin_ns
                && stage.deadline_ns == statement.effective_deadline_ns
                && stage.origin_ns < stage.deadline_ns
                && stage.deadline_ns - stage.origin_ns <= 5_000_000_000
                && statement.effective_deadline_ns <= completion.statement.effective_deadline_ns
                && statement.effective_deadline_ns <= app.original.deadline_ns
                && u128::from(stage.origin_ns) <= now.as_nanos()
                && now.as_nanos() < u128::from(statement.effective_deadline_ns),
            "native_restore_role_activation_binding_changed"
        );
        verify(
            &certificate.data.public_key,
            "role-stage",
            stage,
            &statement.stage.signature,
        )?;
        verify(
            &certificate.data.public_key,
            "restore-app-role-activated-v1",
            statement,
            &self.signature,
        )
    }
}

/// Prepared App confirmation comparison DATA only. A valid signature neither
/// completes Controller resource posts nor admits an ordinary role or keeper.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RestorePreparedConfirmationStatement {
    pub issuer: Digest,
    pub decision: Digest,
    pub completion: Digest,
    pub app: Digest,
    pub request: Digest,
    pub challenge: Digest,
    pub effective_deadline_ns: u64,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SignedRestorePreparedConfirmation {
    pub statement: RestorePreparedConfirmationStatement,
    pub signature: String,
}

impl SignedRestoreRoleActivation {
    pub(super) fn digest_data(&self) -> Result<Digest> {
        Digest::of(&("day2-restore-app-role-decision-data-v1", self))
    }
}

impl SignedRestorePreparedConfirmation {
    pub(super) fn digest_data(&self) -> Result<Digest> {
        Digest::of(&("day2-restore-app-prepared-confirmation-data-v1", self))
    }

    pub(super) fn verify_data(
        &self,
        policy: &EnrollmentPolicy,
        certificate: &IssuerCertificate,
        chain: (&SignedRestoreRoleActivation, &SignedRestoreIssuerCompletion),
        app: &super::restore_peer_wire::RestoreAppStatement,
        exchange: (&Digest, &Digest),
        now: std::time::Duration,
    ) -> Result<()> {
        let (decision, completion) = chain;
        decision.verify_data(
            policy,
            certificate,
            completion,
            app,
            (&decision.statement.request, &decision.statement.challenge),
            now,
        )?;
        let statement = &self.statement;
        ensure!(
            statement.issuer == certificate.digest()?
                && statement.decision == decision.digest_data()?
                && statement.completion == completion.digest_data()?
                && statement.app == app.digest()?
                && &statement.request == exchange.0
                && &statement.challenge == exchange.1
                && statement.effective_deadline_ns <= decision.statement.effective_deadline_ns
                && now.as_nanos() < u128::from(statement.effective_deadline_ns),
            "native_restore_prepared_confirmation_expired_or_changed"
        );
        verify(
            &certificate.data.public_key,
            "restore-app-prepared-confirmed-v1",
            statement,
            &self.signature,
        )
    }
}

impl FreezeSelection {
    /// Request interval DATA only. The actual freeze handler separately binds
    /// the complete selection to its enrolled actors, fresh signed transcript,
    /// kernel sender and issuer. This never reconstructs a clock or renews a
    /// cold grant; the retained native acquisition supplies the other ceiling.
    pub(super) fn current_deadline_data(
        &self,
        now: std::time::Duration,
    ) -> Result<std::time::Duration> {
        self.controller
            .original
            .validate_request(now, StagePurpose::CurrentRole)?;
        self.app
            .original
            .validate_request(now, StagePurpose::CurrentRole)?;
        Ok(std::time::Duration::from_nanos(
            self.controller
                .original
                .deadline_ns
                .min(self.app.original.deadline_ns),
        ))
    }

    pub(super) fn history_digest(&self) -> Result<Digest> {
        let mut members = [&self.app, &self.controller];
        members.sort_by_key(|s| {
            (
                s.stage.data.process.process,
                s.stage.data.process.start_ticks,
                s.stage.data.role,
            )
        });
        Digest::of(&(
            "day2-native-issuer-cohort-v1",
            members.map(|s| {
                (
                    &s.stage.data.public_key,
                    &s.stage.data.process,
                    &s.stage.data.runtime,
                    s.stage.data.role,
                )
            }),
        ))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Packet {
    BirthChallenge {
        policy: Digest,
        nonce: Digest,
    },
    BirthKey {
        nonce: Digest,
        public_key: String,
        signature: String,
    },
    BirthGrant {
        certificate: IssuerCertificate,
    },
    FreezeHello {
        selection: Box<FreezeSelection>,
        request: Digest,
    },
    FreezeNonce {
        request: Digest,
        challenge: Digest,
    },
    FreezeBind {
        selection: Box<FreezeSelection>,
        request: Digest,
        challenge: Digest,
        signature: String,
    },
    FreezeGrant {
        statement: Box<FrozenIssuance>,
        signature: String,
    },
    RestorePrepareHello {
        authorization: Box<RestoreAuthorizationData>,
        request: Digest,
    },
    RestorePrepareNonce {
        authorization: Digest,
        request: Digest,
        challenge: Digest,
    },
    RestorePrepareBind {
        authorization: Box<RestoreAuthorizationData>,
        request: Digest,
        challenge: Digest,
        signature: String,
    },
    RestorePrepareGrant {
        authorization: Box<SignedRestoreAuthorization>,
    },
    RestoreAppHello {
        request: Box<RestoreAppRequest>,
    },
    RestoreAppNonce {
        certificate: IssuerCertificate,
        authorization: Box<SignedRestoreAuthorization>,
        request: Digest,
        challenge: Digest,
    },
    RestoreAppBind {
        authorization: Digest,
        request: Box<RestoreAppRequest>,
        challenge: Digest,
        signature: String,
    },
    RestoreAppGrant {
        certificate: IssuerCertificate,
        admission: Box<SignedRestoreAdmission>,
    },
    RestoreFinishHello {
        completion: Box<RestoreIssuerCompletionData>,
        request: Digest,
    },
    RestoreFinishNonce {
        completion: Digest,
        request: Digest,
        challenge: Digest,
    },
    RestoreFinishBind {
        completion: Box<RestoreIssuerCompletionData>,
        request: Digest,
        challenge: Digest,
        signature: String,
    },
    RestoreFinishGrant {
        completion: Box<SignedRestoreIssuerCompletion>,
    },
    RestoreRoleHello {
        completion: Box<SignedRestoreIssuerCompletion>,
        request: Digest,
    },
    RestoreRoleNonce {
        completion: Digest,
        request: Digest,
        challenge: Digest,
    },
    RestoreRoleBind {
        completion: Box<SignedRestoreIssuerCompletion>,
        request: Digest,
        challenge: Digest,
        signature: String,
    },
    RestoreRoleGrant {
        activation: Box<SignedRestoreRoleActivation>,
    },
    RestoreAppConfirmHello {
        decision: Box<SignedRestoreRoleActivation>,
        request: Digest,
    },
    RestoreAppConfirmNonce {
        decision: Digest,
        request: Digest,
        challenge: Digest,
    },
    RestoreAppConfirmBind {
        decision: Box<SignedRestoreRoleActivation>,
        request: Digest,
        challenge: Digest,
        signature: String,
    },
    RestoreAppConfirmGrant {
        confirmation: Box<SignedRestorePreparedConfirmation>,
    },
    BackupObserveHello {
        policy: Digest,
        public_key: String,
        request: Digest,
        intent: String,
    },
    BackupObserveNonce {
        request: Digest,
        challenge: Digest,
    },
    BackupObserveBind {
        request: Digest,
        challenge: Digest,
        signature: String,
    },
    BackupObserveGrant {
        observation: Box<SignedBackupObservation>,
    },
    StageHello {
        policy: Digest,
        role: NativeRole,
        purpose: StagePurpose,
        public_key: String,
        request: Digest,
    },
    StageNonce {
        request: Digest,
        challenge: Digest,
    },
    StageBind {
        policy: Digest,
        role: NativeRole,
        purpose: StagePurpose,
        public_key: String,
        request: Digest,
        challenge: Digest,
        signature: String,
    },
    StageGrant {
        certificate: IssuerCertificate,
        stage: Box<SignedStage>,
    },
}

#[cfg(target_os = "linux")]
impl Packet {
    pub(super) fn frame(&self) -> Option<super::handshake::Frame> {
        use super::handshake::{Frame, Protocol, Step};
        let step = match self {
            Self::BackupObserveHello { .. }
            | Self::StageHello { .. }
            | Self::FreezeHello { .. }
            | Self::RestorePrepareHello { .. }
            | Self::RestoreAppHello { .. }
            | Self::RestoreFinishHello { .. }
            | Self::RestoreRoleHello { .. }
            | Self::RestoreAppConfirmHello { .. } => Step::Hello,
            Self::BackupObserveNonce { .. }
            | Self::StageNonce { .. }
            | Self::FreezeNonce { .. }
            | Self::RestorePrepareNonce { .. }
            | Self::RestoreAppNonce { .. }
            | Self::RestoreFinishNonce { .. }
            | Self::RestoreRoleNonce { .. }
            | Self::RestoreAppConfirmNonce { .. } => Step::Challenge,
            Self::BackupObserveBind { .. }
            | Self::StageBind { .. }
            | Self::FreezeBind { .. }
            | Self::RestorePrepareBind { .. }
            | Self::RestoreAppBind { .. }
            | Self::RestoreFinishBind { .. }
            | Self::RestoreRoleBind { .. }
            | Self::RestoreAppConfirmBind { .. } => Step::Bind,
            Self::BackupObserveGrant { .. }
            | Self::StageGrant { .. }
            | Self::FreezeGrant { .. }
            | Self::RestorePrepareGrant { .. }
            | Self::RestoreAppGrant { .. }
            | Self::RestoreFinishGrant { .. }
            | Self::RestoreRoleGrant { .. }
            | Self::RestoreAppConfirmGrant { .. } => Step::Grant,
            Self::BirthChallenge { .. } | Self::BirthKey { .. } | Self::BirthGrant { .. } => {
                return None;
            }
        };
        Some(Frame {
            protocol: Protocol::Enrollment,
            step,
            sequence: None,
        })
    }
}

/// Key possession belongs to one native executor. It is never a wire value.
pub(super) struct KeyOwner {
    key: Ed25519KeyPair,
    local: PhantomData<Rc<()>>,
}

impl KeyOwner {
    pub(super) fn generate() -> Result<Self> {
        let mut seed = zeroize::Zeroizing::new([0_u8; 32]);
        crate::host_inputs::Entropy::fill(&crate::host_inputs::SecureEntropy, seed.as_mut())?;
        let key = Ed25519KeyPair::from_seed_unchecked(seed.as_ref())
            .map_err(|_| anyhow::anyhow!("native_enrollment_key_generation"))?;
        Ok(Self {
            key,
            local: PhantomData,
        })
    }

    pub(super) fn public(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.key.public_key().as_ref())
    }

    pub(super) fn sign<T: Serialize>(&self, purpose: &str, value: &T) -> Result<String> {
        let bytes = frame(purpose, value)?;
        Ok(URL_SAFE_NO_PAD.encode(self.key.sign(&bytes).as_ref()))
    }
}

fn frame<T: Serialize>(purpose: &str, value: &T) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(&("day2-native-enrollment-v1", purpose, value))?;
    ensure!(bytes.len() <= MAX_PACKET, "native_enrollment_frame_bound");
    Ok(bytes)
}

pub(super) fn issuer_birth_frame(data: &IssuerData) -> Result<Vec<u8>> {
    frame("issuer-birth", data)
}

pub(super) fn verify<T: Serialize>(
    key: &str,
    purpose: &str,
    value: &T,
    encoded: &str,
) -> Result<()> {
    let key = decode_key(key)?;
    ensure!(encoded.len() == 86, "native_enrollment_signature_encoding");
    let bytes = URL_SAFE_NO_PAD.decode(encoded)?;
    ensure!(
        bytes.len() == 64 && URL_SAFE_NO_PAD.encode(&bytes) == encoded,
        "native_enrollment_signature_encoding"
    );
    signature::UnparsedPublicKey::new(&signature::ED25519, key)
        .verify(&frame(purpose, value)?, &bytes)
        .map_err(|_| anyhow::anyhow!("native_enrollment_signature_refused"))
}

impl IssuerCertificate {
    pub(super) fn verify(&self, policy: &EnrollmentPolicy) -> Result<()> {
        ensure!(
            self.data.policy == policy.digest()?
                && self.data.root_version == policy.root.version
                && self.data.process.code == policy.issuer_code
                && self.data.provisioner.code == policy.provisioner_code,
            "native_enrollment_issuer_selection"
        );
        decode_key(&self.data.public_key)?;
        verify(
            &policy.root.public_key,
            "issuer-birth",
            &self.data,
            &self.signature,
        )
    }

    pub(super) fn digest(&self) -> Result<Digest> {
        Digest::of(&("day2-native-issuer-certificate-v1", self))
    }
}

pub(super) fn nonce(purpose: &str) -> Result<Digest> {
    let mut bytes = [0_u8; 32];
    crate::host_inputs::Entropy::fill(&crate::host_inputs::SecureEntropy, &mut bytes)?;
    Digest::of(&("day2-native-enrollment-nonce-v1", purpose, bytes))
}

pub(super) fn decode(bytes: &[u8]) -> Result<Packet> {
    ensure!(
        !bytes.is_empty() && bytes.len() <= MAX_PACKET,
        "native_enrollment_packet_bound"
    );
    let value: serde_json::Value = crate::json::decode(bytes)?;
    ensure!(
        value.is_object(),
        "native_enrollment_packet_object_required"
    );
    // Keep the new restore wire closed to JSON sequences at every record
    // boundary, including nested target/scope, native identity and runtime.
    // The unique raw JSON decoder above still rejects duplicate keys before
    // any Value-to-typed conversion can discard them.
    let objects: &[&str] = match value.get("kind").and_then(serde_json::Value::as_str) {
        Some("backup_observe_grant") => &[
            "/observation",
            "/observation/data",
            "/observation/data/controller",
            "/observation/data/controller/namespaces",
            "/observation/data/job",
            "/observation/data/job/namespaces",
            "/observation/data/runtime",
            "/observation/data/runtime/container",
            "/observation/data/workload",
        ],
        Some("restore_app_confirm_hello" | "restore_app_confirm_bind") => &[
            "/decision",
            "/decision/statement",
            "/decision/statement/stage",
            "/decision/statement/stage/data",
            "/decision/statement/stage/data/process",
            "/decision/statement/stage/data/process/namespaces",
            "/decision/statement/stage/data/runtime",
            "/decision/statement/stage/data/runtime/container",
        ],
        Some("restore_app_confirm_grant") => &["/confirmation", "/confirmation/statement"],
        Some("restore_role_hello" | "restore_role_bind") => &[
            "/completion",
            "/completion/statement",
            "/completion/statement/data",
            "/completion/statement/data/cohort",
        ],
        Some("restore_role_grant") => &[
            "/activation",
            "/activation/statement",
            "/activation/statement/stage",
            "/activation/statement/stage/data",
            "/activation/statement/stage/data/process",
            "/activation/statement/stage/data/process/namespaces",
            "/activation/statement/stage/data/runtime",
            "/activation/statement/stage/data/runtime/container",
        ],
        Some("restore_finish_hello" | "restore_finish_bind") => {
            &["/completion", "/completion/cohort"]
        }
        Some("restore_finish_grant") => &[
            "/completion",
            "/completion/statement",
            "/completion/statement/data",
            "/completion/statement/data/cohort",
        ],
        Some("restore_prepare_hello" | "restore_prepare_bind") => &[
            "/authorization",
            "/authorization/target",
            "/authorization/target/scope",
            "/authorization/report",
        ],
        Some("restore_prepare_grant") => &[
            "/authorization",
            "/authorization/statement",
            "/authorization/statement/data",
            "/authorization/statement/data/target",
            "/authorization/statement/data/target/scope",
            "/authorization/statement/data/report",
        ],
        Some("restore_app_nonce") => &[
            "/authorization",
            "/authorization/statement",
            "/authorization/statement/data",
            "/authorization/statement/data/target",
            "/authorization/statement/data/target/scope",
            "/authorization/statement/data/report",
            "/certificate",
            "/certificate/data",
            "/certificate/data/process",
            "/certificate/data/process/namespaces",
            "/certificate/data/provisioner",
            "/certificate/data/provisioner/namespaces",
        ],
        Some("restore_app_hello" | "restore_app_bind") => &["/request"],
        Some("restore_app_grant") => &[
            "/admission",
            "/admission/statement",
            "/admission/statement/process",
            "/admission/statement/process/namespaces",
            "/admission/statement/runtime",
            "/admission/statement/runtime/container",
            "/certificate",
            "/certificate/data",
            "/certificate/data/process",
            "/certificate/data/process/namespaces",
            "/certificate/data/provisioner",
            "/certificate/data/provisioner/namespaces",
        ],
        _ => &[],
    };
    for path in objects {
        ensure!(
            value
                .pointer(path)
                .is_some_and(serde_json::Value::is_object),
            "native_restore_packet_object_required"
        );
    }
    let selection = match value.get("kind").and_then(serde_json::Value::as_str) {
        Some("freeze_hello" | "freeze_bind") => Some("/selection"),
        Some("freeze_grant") => {
            ensure!(
                value
                    .pointer("/statement")
                    .is_some_and(serde_json::Value::is_object),
                "native_enrollment_freeze_object_required"
            );
            Some("/statement/selection")
        }
        _ => None,
    };
    if let Some(path) = selection {
        ensure!(
            value
                .pointer(path)
                .is_some_and(serde_json::Value::is_object),
            "native_enrollment_freeze_object_required"
        );
        ensure!(
            value
                .pointer(&format!("{path}/stop"))
                .is_some_and(serde_json::Value::is_object),
            "native_enrollment_freeze_object_required"
        );
        for role in ["app", "controller"] {
            super::storage_peer_wire::require_stage_objects(&value, &format!("{path}/{role}"))?;
        }
    }
    Ok(serde_json::from_value(value)?)
}

#[cfg(test)]
mod backup_pre_observation_tests {
    use super::*;
    use crate::security_epoch::scheduled_backup::requester;
    use serde_json::json;

    #[test]
    fn pidfs_comparison_is_strict_full_width_scalar_data_not_a_process_owner() {
        let data = PidfsComparisonData {
            device: u64::MAX,
            inode: u64::MAX,
            boot: "01234567-89ab-cdef-0123-456789abcdef".into(),
        };
        data.validate_data().unwrap();
        let wire = serde_json::to_vec(&data).unwrap();
        assert_eq!(
            crate::json::decode::<PidfsComparisonData>(&wire).unwrap(),
            data
        );
        // A zero device number is not a surrogate for a pathname/type check;
        // only the actual retained-file inspector proves PIDFS and liveness.
        PidfsComparisonData {
            device: 0,
            ..data.clone()
        }
        .validate_data()
        .unwrap();
        for boot in [
            "",
            "01234567-89AB-cdef-0123-456789abcdef",
            "0123456789ab-cdef-0123-456789abcdef",
            "01234567-89ab-cdef-0123-456789abcdeg",
        ] {
            assert!(
                PidfsComparisonData {
                    boot: boot.into(),
                    ..data.clone()
                }
                .validate_data()
                .is_err()
            );
        }
        assert!(
            PidfsComparisonData {
                inode: 0,
                ..data.clone()
            }
            .validate_data()
            .is_err()
        );
        for wire in [
            br#"{"device":1,"inode":2,"boot":"01234567-89ab-cdef-0123-456789abcdef","owner":true}"#
                .as_slice(),
            br#"{"device":1,"device":1,"inode":2,"boot":"01234567-89ab-cdef-0123-456789abcdef"}"#,
            br#"{"device":1,"inode":2.5,"boot":"01234567-89ab-cdef-0123-456789abcdef"}"#,
            br#"{"device":1,"inode":2,"boot":null}"#,
            br#"{"device":1,"inode":0,"boot":"01234567-89ab-cdef-0123-456789abcdef"}"#,
            br#"{"device":1,"inode":2,"boot":"01234567-89AB-cdef-0123-456789abcdef"}"#,
            br#"[1,2,"01234567-89ab-cdef-0123-456789abcdef"]"#,
        ] {
            assert!(crate::json::decode::<PidfsComparisonData>(wire).is_err());
        }
    }

    #[test]
    fn complete_policy_and_request_data_at_new_field_bounds_keep_existing_caps() -> Result<()> {
        let fixture = Fixture::new()?;
        let mut policy = fixture.identity.policy.clone();
        policy.revision = u64::MAX;
        let selected = policy
            .scheduled_backup
            .as_mut()
            .expect("selected fixture purpose");
        selected.request.epoch = u64::MAX.try_into()?;
        selected.request.bucket = "b".repeat(63);
        policy.validate()?;
        let raw = serde_json::to_vec(&policy)?;
        let intent = requester::complete_offer_intent_data(
            policy.scheduled_backup.as_ref().unwrap(),
            &policy.store,
            &fixture.workload.job_name,
            &fixture.workload.job_uid,
            &fixture.workload.pod_uid,
            &fixture.offer,
        )?;
        let submit = requester::encode_submit_data(&intent)?;
        assert!(
            raw.len() as u64 <= crate::security_epoch::native_enrollment::policy::MAX_POLICY_BYTES
        );
        assert!(intent.len() <= crate::security_epoch::scheduled_backup::MAX_PAYLOAD);
        assert!(submit.len() <= requester::MAX_SUBMIT_BYTES);
        assert_eq!(requester::decode_submit_data(&submit)?, intent);
        // Sizes only. This comparison DATA test does not verify the old fixture
        // certificate against changed policy or qualify any native owner.
        println!(
            "bounded comparison bytes: policy={} intent={} submit={}",
            raw.len(),
            intent.len(),
            submit.len()
        );
        Ok(())
    }

    // Synthetic comparison DATA only: no native stage, issuer, Job, CREATE,
    // Source, original or upload owner is constructed by these codec fixtures.
    struct Fixture {
        root: KeyOwner,
        identity: BackupObserverIdentityData,
        offer: requester::SubmitOfferData,
        request: Digest,
        challenge: Digest,
        intent: Vec<u8>,
        job: ProcessData,
        runtime: RuntimeBinding,
        workload: requester::WorkloadData,
        artifact: Digest,
    }

    impl Fixture {
        fn new() -> Result<Self> {
            let root = KeyOwner::generate()?;
            let issuer = KeyOwner::generate()?;
            let public_key = KeyOwner::generate()?.public();
            let mut policy = crate::security_epoch::native_enrollment::tests::policy(&root);
            for role in [
                &mut policy.bootstrap.app,
                &mut policy.bootstrap.controller,
                &mut policy.bootstrap.shell,
            ] {
                role.namespace.uid = "00000000-0000-0000-0000-000000000002".into();
            }
            let (mut selected, _intent, mut workload) = requester::comparison_fixture_data()?;
            let artifact = Digest::new(b"actual-source-artifact-fixture");
            selected.request.artifact = artifact.clone();
            selected.scope = policy.bootstrap.scope.clone();
            selected.cluster = Digest::of(&policy.bootstrap.cluster)?;
            selected.node_name = policy.runtime.node_name.clone();
            selected.node = Digest::of(&(
                "day2-scheduled-backup-node-v1",
                &policy.runtime.node_name,
                &policy.runtime.node_uid,
            ))?;
            selected.namespace = policy.bootstrap.app.namespace.clone();
            selected.image = policy.bootstrap.app.container.image.clone();
            policy.scheduled_backup = Some(selected.clone());
            policy.validate()?;
            let process = |code| ProcessData {
                process: 71,
                start_ticks: 123,
                code,
                boot: "boot-one".into(),
                namespaces: ["time", "time_for_children", "pid", "mnt", "user", "cgroup"]
                    .into_iter()
                    .map(|name| (name.to_owned(), (7, 9)))
                    .collect(),
            };
            let controller = process(policy.code(NativeRole::EpochController).clone());
            let mut job = process(selected.executable.clone());
            job.process += 1;
            job.start_ticks += 1;
            let issuer_data = IssuerData {
                policy: policy.digest()?,
                root_version: policy.root.version.clone(),
                nonce: Digest::new(b"preobserve-fixture-issuer"),
                public_key: issuer.public(),
                process: process(policy.issuer_code.clone()),
                provisioner: process(policy.provisioner_code.clone()),
            };
            let certificate = IssuerCertificate {
                signature: root.sign("issuer-birth", &issuer_data)?,
                data: issuer_data,
            };
            let offer = requester::SubmitOfferData::new_data(
                Digest::of(&(
                    "day2-scheduled-backup-controller-v1",
                    &public_key,
                    &controller,
                ))?,
                certificate.digest()?,
                Digest::of(&("day2-scheduled-backup-process-v1", &job))?,
                57,
                (
                    Digest::new(b"preobserve-fixture-hello"),
                    Digest::new(b"preobserve-fixture-controller"),
                ),
                Digest::new(b"preobserve-fixture-original"),
            )?;
            workload.admission_generation = selected.admission_generation_data()?;
            let intent = requester::complete_offer_intent_data(
                &selected,
                &policy.store,
                &workload.job_name,
                &workload.job_uid,
                &workload.pod_uid,
                &offer,
            )?;
            let runtime = RuntimeBinding {
                node_uid: policy.runtime.node_uid.clone(),
                boot: job.boot.clone(),
                container: crate::security_epoch::runtime_profile::ContainerFacts {
                    pod_name: workload.pod_name.clone(),
                    pod_uid: workload.pod_uid.clone(),
                    node_name: selected.node_name.clone(),
                    container_name: selected.container.clone(),
                    container_id: workload.container_id.clone(),
                    image: selected.image.clone(),
                    restart_count: 0,
                },
            };
            Ok(Self {
                root,
                identity: BackupObserverIdentityData {
                    policy,
                    certificate,
                    controller,
                    public_key,
                },
                offer,
                request: Digest::new(b"preobserve-fixture-request"),
                challenge: Digest::new(b"preobserve-fixture-challenge"),
                intent,
                job,
                runtime,
                workload,
                artifact,
            })
        }

        fn binding(&self) -> Result<BackupPreObservationBindingData> {
            BackupPreObservationBindingData::new_data(
                &self.identity,
                &self.offer,
                (&self.request, &self.challenge),
            )
        }

        fn check(&self, binding: &BackupPreObservationBindingData, intent: &[u8]) -> Result<()> {
            binding.require_final_intent_data(
                &self.identity,
                &self.offer,
                (&self.request, &self.challenge),
                intent,
                (&self.job, &self.runtime, &self.workload),
                (7.try_into()?, &self.artifact),
            )
        }
    }

    #[test]
    fn fixed_pre_observation_codec_is_source_free_strict_and_not_a_final_purpose() -> Result<()> {
        let f = Fixture::new()?;
        let binding = f.binding()?;
        let encoded = binding.encode_data()?;
        assert!(encoded.len() < MAX_PACKET);
        assert!(BackupPreObservationBindingData::decode_data(&encoded)? == binding);
        assert_eq!(encoded, binding.encode_data()?);
        let value: serde_json::Value = serde_json::from_slice(&encoded)?;
        assert_eq!(value["type"], "preobserve_backup_requester_v1");
        let body = value["binding"].as_object().unwrap();
        assert_eq!(body.len(), 6);
        for field in [
            "source",
            "epoch",
            "artifact",
            "intent",
            "signature",
            "owner",
            "completed",
        ] {
            assert!(!body.contains_key(field));
            let mut changed = value.clone();
            changed["binding"][field] = json!("injected");
            assert!(
                BackupPreObservationBindingData::decode_data(&serde_json::to_vec(&changed)?)
                    .is_err()
            );
        }
        assert!(decode(&encoded).is_err());
        assert!(requester::decode_submit_data(&encoded).is_err());
        assert!(super::backup_handoff::decode_controller_offer_data(&encoded).is_err());
        for bad in [
            json!({"type":"backup_observe_hello", "binding":value["binding"]}),
            json!({"type":"preobserve_backup_requester_v1"}),
            json!({"type":"preobserve_backup_requester_v1", "binding":null}),
            json!({"type":"preobserve_backup_requester_v1", "binding":[]}),
            json!({"type":"preobserve_backup_requester_v1", "binding":value["binding"], "extra":true}),
            json!([value.clone()]),
            serde_json::Value::Null,
        ] {
            assert!(
                BackupPreObservationBindingData::decode_data(&serde_json::to_vec(&bad)?).is_err()
            );
        }
        let text = String::from_utf8(encoded.clone())?;
        for key in ["type", "policy", "controller", "requester_nonce"] {
            let needle = format!("\"{key}\":");
            assert_eq!(text.matches(&needle).count(), 1);
            let duplicate = text.replacen(&needle, &format!("\"{key}\":null,{needle}"), 1);
            assert!(BackupPreObservationBindingData::decode_data(duplicate.as_bytes()).is_err());
        }
        let mut trailing = encoded;
        trailing.push(b'\n');
        assert!(BackupPreObservationBindingData::decode_data(&trailing).is_err());
        assert!(BackupPreObservationBindingData::decode_data(&vec![b' '; MAX_PACKET + 1]).is_err());
        Ok(())
    }

    #[test]
    fn pre_observation_context_pins_whole_policy_issuer_base_offer_and_both_fresh_nonces()
    -> Result<()> {
        let f = Fixture::new()?;
        let good = f.binding()?;
        good.require_context_data(&f.identity, &f.offer, (&f.request, &f.challenge))?;
        for cut in 0..11 {
            let mut changed = good.clone();
            let foreign = Digest::new(b"changed-preobserve-context");
            match cut {
                0 => changed.policy = foreign,
                1 => {
                    changed.issuer = foreign.clone();
                    changed.base_offer.issuer = foreign;
                }
                2 => changed.requester_policy = foreign,
                3 => changed.base_offer.controller = foreign,
                4 => changed.base_offer.job = foreign,
                5 => changed.base_offer.connection = foreign,
                6 => changed.base_offer.requester_nonce = foreign,
                7 => changed.base_offer.controller_nonce = foreign,
                8 => changed.base_offer.original = foreign,
                9 => changed.request = foreign,
                _ => changed.challenge = foreign,
            }
            // Validly encoded changed DATA still cannot match the actual context.
            let changed = BackupPreObservationBindingData::decode_data(&changed.encode_data()?)?;
            assert!(
                changed
                    .require_context_data(&f.identity, &f.offer, (&f.request, &f.challenge))
                    .is_err(),
                "cut {cut}"
            );
        }
        assert!(
            BackupPreObservationBindingData::new_data(
                &f.identity,
                &f.offer,
                (&f.request, &f.request)
            )
            .is_err()
        );
        let mut reflected = good;
        reflected.base_offer.controller_nonce = reflected.base_offer.requester_nonce.clone();
        assert!(reflected.encode_data().is_err());
        let mut other = f.identity.clone();
        other.controller.start_ticks += 1;
        assert!(
            f.binding()?
                .require_context_data(&other, &f.offer, (&f.request, &f.challenge))
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn pre_observation_refuses_a_root_valid_generation_with_the_same_key_and_process() -> Result<()>
    {
        let f = Fixture::new()?;
        let mut changed = f.identity.clone();
        changed.certificate.data.nonce =
            Digest::new(b"different root-valid certificate generation");
        changed.certificate.signature = f.root.sign("issuer-birth", &changed.certificate.data)?;
        f.identity.certificate.verify(&f.identity.policy)?;
        changed.certificate.verify(&changed.policy)?;
        assert!(changed.certificate.data.public_key == f.identity.certificate.data.public_key);
        assert!(changed.certificate.data.process == f.identity.certificate.data.process);
        assert_ne!(
            changed.certificate.digest()?,
            f.identity.certificate.digest()?
        );
        assert!(
            BackupPreObservationBindingData::new_data(
                &changed,
                &f.offer,
                (&f.request, &f.challenge),
            )
            .is_err()
        );
        let binding = f.binding()?;
        assert!(
            binding
                .require_context_data(&changed, &f.offer, (&f.request, &f.challenge),)
                .is_err()
        );
        // Shape refusal is separate from a well-formed, wrong-current context.
        for outer in [false, true] {
            let mut bad = binding.clone();
            if outer {
                bad.issuer = changed.certificate.digest()?;
            } else {
                bad.base_offer.issuer = changed.certificate.digest()?;
            }
            assert!(bad.encode_data().is_err());
            let wire =
                serde_json::to_vec(&BackupPreObservationWireData::Requester { binding: bad })?;
            assert!(BackupPreObservationBindingData::decode_data(&wire).is_err());
        }
        Ok(())
    }

    #[test]
    fn final_pre_observation_join_keeps_winning_workload_slot_runtime_and_fresh_source()
    -> Result<()> {
        let f = Fixture::new()?;
        let binding = f.binding()?;
        f.check(&binding, &f.intent)?;
        for pointer in [
            "/source/store",
            "/source/authority",
            "/source/artifact",
            "/transport/connection",
            "/transport/issuer",
            "/transport/original",
            "/requester/process",
        ] {
            let mut changed: serde_json::Value = serde_json::from_slice(&f.intent)?;
            *changed.pointer_mut(pointer).unwrap() =
                serde_json::to_value(Digest::new(b"foreign-final-field"))?;
            assert!(
                f.check(&binding, &requester::fixture_intent_bytes(changed)?)
                    .is_err(),
                "{pointer}"
            );
        }
        for (pointer, value) in [
            ("/source/epoch", json!(8)),
            ("/slot/scheduled_at", json!("2026-11-22T18:00:00Z")),
            (
                "/requester/job_uid",
                json!("00000000-0000-0000-0000-000000000090"),
            ),
            (
                "/requester/pod_uid",
                json!("00000000-0000-0000-0000-000000000091"),
            ),
            (
                "/requester/ksa_uid",
                json!("00000000-0000-0000-0000-000000000092"),
            ),
        ] {
            let mut changed: serde_json::Value = serde_json::from_slice(&f.intent)?;
            *changed.pointer_mut(pointer).unwrap() = value;
            assert!(
                f.check(&binding, &requester::fixture_intent_bytes(changed)?)
                    .is_err(),
                "{pointer}"
            );
        }
        for cut in 0..6 {
            let mut changed = Fixture::new()?;
            let binding = changed.binding()?;
            match cut {
                0 => changed.workload.pod_uid = "00000000-0000-0000-0000-000000000093".into(),
                1 => changed.workload.scheduled_slot = "2026-11-22T18:00:00Z".into(),
                2 => changed.workload.admission_generation = Digest::new(b"foreign-enforcement"),
                3 => changed.job.start_ticks += 1,
                4 => {
                    changed.runtime.container.container_id =
                        format!("containerd://{}", "b".repeat(64))
                }
                _ => changed.runtime.boot = "replaced-boot".into(),
            }
            assert!(
                changed.check(&binding, &changed.intent).is_err(),
                "observed cut {cut}"
            );
        }
        Ok(())
    }
}
