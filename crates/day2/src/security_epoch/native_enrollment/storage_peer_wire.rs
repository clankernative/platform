//! Purpose-bound initial-holder wire DATA. None of these values can adopt a
//! native stage, process handle, prepared file, first holder or writer.

use super::{
    NativeRole, StoragePeerPurpose,
    policy::{EnrollmentPolicy, decode_key},
    protocol::{self, IssuerCertificate, ProcessData, SignedStage, StagePurpose},
};
use crate::security_epoch::PreparedFileProjection;
use anyhow::{Result, ensure};
use day2_capabilities::Digest;
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::security_epoch::native_enrollment) struct OriginalInterval {
    pub purpose: StagePurpose,
    pub domain: Digest,
    pub origin_ns: u64,
    pub deadline_ns: u64,
}

impl OriginalInterval {
    pub(super) fn validate_request(&self, now: Duration, purpose: StagePurpose) -> Result<()> {
        let origin = Duration::from_nanos(self.origin_ns);
        let deadline = Duration::from_nanos(self.deadline_ns);
        ensure!(
            self.purpose == purpose
                && purpose != StagePurpose::StorageMetadataObservation
                && origin <= now
                && now < deadline
                && deadline > origin
                && deadline - origin <= purpose.limit(),
            "storage_peer_original_interval"
        );
        Ok(())
    }

    pub(super) fn require_later_request(&self, previous: &Self) -> Result<()> {
        ensure!(
            self.domain != previous.domain && self.origin_ns > previous.origin_ns,
            "storage_peer_new_request_required"
        );
        Ok(())
    }

    /// Interval DATA continuity, never replay permission. Only an actual
    /// retained peer can authenticate another exchange on this original, with
    /// its next sequence, fresh nonces, signed binding and fresh counters.
    /// A callback cannot restart the original or increase its earlier ceiling.
    pub(super) fn require_request_continuity(&self, previous: &Self) -> Result<()> {
        if self.domain != previous.domain {
            return self.require_later_request(previous);
        }
        ensure!(
            self.purpose == previous.purpose
                && self.origin_ns == previous.origin_ns
                && self.deadline_ns > self.origin_ns
                && self.deadline_ns <= previous.deadline_ns,
            "storage_peer_request_original_changed"
        );
        Ok(())
    }

    pub(super) fn validate(
        &self,
        now: Duration,
        issuer_deadline_ns: u64,
        purpose: StagePurpose,
    ) -> Result<()> {
        self.validate_request(now, purpose)?;
        ensure!(
            self.deadline_ns <= issuer_deadline_ns,
            "storage_peer_original_interval"
        );
        Ok(())
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::security_epoch::native_enrollment) struct StageStatement {
    pub certificate: IssuerCertificate,
    pub stage: SignedStage,
    pub original: OriginalInterval,
}

impl StageStatement {
    /// Historical candidate DATA only. Native callers retain the actual
    /// authenticated sender/channel; these hashes cannot recreate that owner.
    pub(super) fn app_holder(&self) -> Result<crate::security_epoch::kernel::Holder> {
        ensure!(
            self.stage.data.role == NativeRole::AppHost,
            "storage_peer_app_holder_role"
        );
        let data = &self.stage.data;
        let holder = crate::security_epoch::kernel::Holder {
            principal: Digest::of(&(
                "day2-enrolled-app-principal-v1",
                &data.policy,
                &data.runtime.container.pod_uid,
            ))?,
            pod_uid: data.runtime.container.pod_uid.clone(),
            process_incarnation: Digest::of(&(
                "day2-enrolled-app-process-v1",
                &data.process,
                &data.runtime,
            ))?,
            ephemeral_key: Digest::new(&decode_key(&data.public_key)?),
        };
        holder.validate()?;
        Ok(holder)
    }

    /// DATA replay check only. The actual retained peer and signed request
    /// transcript remain mandatory; this cannot admit a new connection.
    pub(super) fn require_new_request(&self, previous: &OriginalInterval) -> Result<()> {
        self.original.require_later_request(previous)
    }

    pub(super) fn require_request_continuity(&self, previous: &OriginalInterval) -> Result<()> {
        self.original.require_request_continuity(previous)
    }

    /// Stable admission identity, never request permission by itself.
    pub(super) fn same_enrollment(&self, other: &Self) -> bool {
        self.certificate == other.certificate
            && self.stage.data.issuer == other.stage.data.issuer
            && self.stage.data.policy == other.stage.data.policy
            && self.stage.data.role == other.stage.data.role
            && self.stage.data.public_key == other.stage.data.public_key
            && self.stage.data.process == other.stage.data.process
            && self.stage.data.runtime == other.stage.data.runtime
    }

    pub(in crate::security_epoch::native_enrollment) fn digest(&self) -> Result<Digest> {
        Digest::of(&("day2-initial-holder-stage-v1", self))
    }

    /// Historical identity plus fresh request DATA. Only a caller retaining
    /// the actual admitted native peer may use this instead of cold validate.
    /// The message signature binds this interval, purpose and exchange; the
    /// old issuer grant's deadline is never reinterpreted or extended.
    pub(super) fn validate_request(
        &self,
        admitted: &Self,
        now: Duration,
        purpose: StagePurpose,
    ) -> Result<()> {
        ensure!(
            self.same_enrollment(admitted),
            "storage_peer_admission_changed"
        );
        purpose.require_role(self.stage.data.role)?;
        self.original.validate_request(now, purpose)?;
        protocol::verify(
            &self.certificate.data.public_key,
            "role-stage",
            &self.stage.data,
            &self.stage.signature,
        )
    }

    /// Validate DATA against the actual message process and local issuer. The
    /// native caller must retain/recheck those owners and the original clock;
    /// this helper itself returns no peer or current permission.
    pub(in crate::security_epoch::native_enrollment) fn validate(
        &self,
        policy: &EnrollmentPolicy,
        local_issuer: &IssuerCertificate,
        expected_role: NativeRole,
        message_process: &ProcessData,
        now: Duration,
        purpose: StagePurpose,
    ) -> Result<()> {
        ensure!(
            self.stage.data.process == *message_process,
            "storage_peer_message_process_changed"
        );
        self.validate_sender(
            policy,
            local_issuer,
            expected_role,
            message_process.process,
            now,
            purpose,
        )
    }

    /// Controller observations belong to the actual trusted issuer: the App
    /// has no ptrace/containerd privilege over that privileged process. The
    /// native caller additionally owns the received sender pidfd, verifies the
    /// fresh transcript/key possession and retains the same live issuer.
    pub(in crate::security_epoch::native_enrollment) fn validate_attested_controller(
        &self,
        policy: &EnrollmentPolicy,
        local_issuer: &IssuerCertificate,
        kernel_process: u32,
        now: Duration,
        purpose: StagePurpose,
    ) -> Result<()> {
        self.validate_sender(
            policy,
            local_issuer,
            NativeRole::EpochController,
            kernel_process,
            now,
            purpose,
        )
    }

    /// Historical signed enrollment plus CURRENT request DATA only. The
    /// issuer separately compares its actual retained enrollment table and
    /// authenticates the Controller's whole selection transcript. No new cold
    /// admission, grant deadline or live App ownership is inferred here.
    pub(super) fn validate_issued_request_data(
        &self,
        policy: &EnrollmentPolicy,
        issuer: &IssuerCertificate,
        role: NativeRole,
        now: Duration,
    ) -> Result<()> {
        self.certificate.verify(policy)?;
        ensure!(
            self.certificate == *issuer
                && self.stage.data.issuer == issuer.digest()?
                && self.stage.data.policy == policy.digest()?
                && self.stage.data.role == role
                && self.stage.data.process.code == *policy.code(role),
            "native_restore_issued_selection_changed"
        );
        self.stage.data.purpose.require_role(role)?;
        self.original
            .validate_request(now, StagePurpose::CurrentRole)?;
        protocol::verify(
            &self.certificate.data.public_key,
            "role-stage",
            &self.stage.data,
            &self.stage.signature,
        )
    }

    fn validate_sender(
        &self,
        policy: &EnrollmentPolicy,
        local_issuer: &IssuerCertificate,
        expected_role: NativeRole,
        kernel_process: u32,
        now: Duration,
        purpose: StagePurpose,
    ) -> Result<()> {
        ensure!(
            purpose != StagePurpose::StorageMetadataObservation,
            "storage_peer_metadata_purpose_refused"
        );
        purpose.require_role(expected_role)?;
        self.certificate.verify(policy)?;
        ensure!(
            self.certificate == *local_issuer
                && self.stage.data.issuer == self.certificate.digest()?
                && self.stage.data.policy == policy.digest()?
                && self.stage.data.role == expected_role
                && self.stage.data.purpose == purpose
                && self.stage.data.process.process == kernel_process
                && self.stage.data.process.code == *policy.code(expected_role),
            "storage_peer_role_issuer_process"
        );
        decode_key(&self.stage.data.public_key)?;
        let origin = Duration::from_nanos(self.stage.data.origin_ns);
        let deadline = Duration::from_nanos(self.stage.data.deadline_ns);
        ensure!(
            origin <= now
                && now < deadline
                && deadline > origin
                && deadline - origin <= purpose.limit(),
            "storage_peer_signed_stage_interval"
        );
        ensure!(
            self.original.origin_ns <= self.stage.data.origin_ns,
            "storage_peer_original_origin_changed"
        );
        self.original
            .validate(now, self.stage.data.deadline_ns, purpose)?;
        protocol::verify(
            &self.certificate.data.public_key,
            "role-stage",
            &self.stage.data,
            &self.stage.signature,
        )
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::security_epoch::native_enrollment) struct Exchange {
    pub app_stage: Digest,
    pub controller_stage: Digest,
    pub app_nonce: Digest,
    pub controller_nonce: Digest,
    pub projection: Digest,
}

impl Exchange {
    /// DATA-only continuity with the already authenticated readiness packet.
    /// This neither authenticates a sender nor constructs a native owner.
    pub(super) fn require_initial_ready(
        &self,
        ready: &StageStatement,
        nonce: &Digest,
        offered: &StageStatement,
    ) -> Result<()> {
        ensure!(
            offered == ready
                && self.controller_stage == ready.digest()?
                && self.controller_nonce == *nonce,
            "storage_peer_ready_stage_or_nonce_changed"
        );
        Ok(())
    }

    pub(super) fn digest(&self) -> Result<Digest> {
        Digest::of(&("day2-initial-holder-exchange-v1", self))
    }
}

/// A closed request binding is DATA. It creates neither a current peer phase
/// nor a file, P3, epoch, writer or consumer permission.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "purpose", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum StoragePeerRequest {
    BootstrapCreate {
        binding: Digest,
    },
    BootstrapComplete {
        binding: Digest,
    },
    CurrentServing {
        binding: Digest,
    },
    AdminRead {
        binding: Digest,
        cohort: SqliteCohort,
        action: AdminReadAction,
    },
    ScheduledBackupSource {
        binding: Digest,
        cohort: SqliteCohort,
        action: Digest,
    },
}

/// Captured request DATA, distinct from authentication and authority. Restore
/// execution carries BOTH the policy-selection intent and its original action
/// operation; a plain administrative observation cannot be relabelled a stop.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum AdminReadAction {
    Inspect { operation: Digest },
    Restore { intent: Digest, operation: Digest },
}

impl AdminReadAction {
    pub(crate) fn admin_operation_data(&self) -> &Digest {
        match self {
            Self::Inspect { operation } => operation,
            Self::Restore { intent, .. } => intent,
        }
    }

    pub(crate) fn restore_operation_data(&self) -> Result<&Digest> {
        match self {
            Self::Restore { operation, .. } => Ok(operation),
            Self::Inspect { .. } => anyhow::bail!("native_restore_execution_action_required"),
        }
    }

    pub(crate) fn require_admin_operation_data(&self, operation: &Digest) -> Result<()> {
        ensure!(
            self.admin_operation_data() == operation,
            "native_admin_operation_changed"
        );
        Ok(())
    }

    pub(crate) fn require_restore_operation_data(&self, operation: &Digest) -> Result<()> {
        ensure!(
            self.restore_operation_data()? == operation,
            "native_restore_original_operation_changed"
        );
        Ok(())
    }
}

/// Cross-process identity DATA for the actual retained SQLite cohort. File
/// descriptor numbers are deliberately absent: they are local to each process.
/// Only a dedicated authenticated live loan may use this comparison DATA;
/// the value itself creates no native reader, source or keeper.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SqliteCohort {
    main: (u64, u64),
    wal: (u64, u64),
    shm: (u64, u64),
}

impl SqliteCohort {
    /// Comparison DATA only, before lazy SQLite WAL/SHM activation. Missing
    /// sidecars do not prove a complete cohort; every present member must match.
    pub(crate) fn require_opened_members(
        &self,
        main: (u64, u64),
        wal: Option<(u64, u64)>,
        shm: Option<(u64, u64)>,
    ) -> Result<()> {
        self.validate()?;
        ensure!(
            main == self.main
                && wal.is_none_or(|actual| actual == self.wal)
                && shm.is_none_or(|actual| actual == self.shm),
            "storage_admin_opened_sqlite_member_changed"
        );
        Ok(())
    }

    /// Comparison DATA only. Every present candidate must be distinct from
    /// every authenticated App member, including cross-role aliases.
    pub(crate) fn require_disjoint_members(
        &self,
        main: (u64, u64),
        wal: Option<(u64, u64)>,
        shm: Option<(u64, u64)>,
    ) -> Result<()> {
        self.validate()?;
        let candidates = [Some(main), wal, shm];
        for (index, candidate) in candidates.iter().enumerate() {
            if let Some(candidate) = candidate {
                ensure!(
                    candidate.1 > 0 && candidate.0 == main.0,
                    "restore_auth_sqlite_candidate_shape"
                );
                ensure!(
                    ![self.main, self.wal, self.shm].contains(candidate),
                    "restore_auth_sqlite_app_alias"
                );
                ensure!(
                    !candidates[..index].contains(&Some(*candidate)),
                    "restore_auth_sqlite_candidate_alias"
                );
            }
        }
        Ok(())
    }

    pub(crate) fn from_identities(
        main: (u64, u64),
        wal: (u64, u64),
        shm: (u64, u64),
    ) -> Result<Self> {
        let data = Self { main, wal, shm };
        data.validate()?;
        Ok(data)
    }

    pub(in crate::security_epoch::native_enrollment) fn validate(&self) -> Result<()> {
        ensure!(
            self.main.1 > 0
                && self.wal.1 > 0
                && self.shm.1 > 0
                && self.main.0 == self.wal.0
                && self.main.0 == self.shm.0
                && self.main != self.wal
                && self.main != self.shm
                && self.wal != self.shm,
            "storage_admin_sqlite_cohort_shape"
        );
        Ok(())
    }
}

impl StoragePeerRequest {
    pub(crate) fn purpose(&self) -> StoragePeerPurpose {
        match self {
            Self::BootstrapCreate { .. } => StoragePeerPurpose::BootstrapCreate,
            Self::BootstrapComplete { .. } => StoragePeerPurpose::BootstrapComplete,
            Self::CurrentServing { .. } => StoragePeerPurpose::CurrentServing,
            Self::AdminRead { .. } => StoragePeerPurpose::AdminRead,
            Self::ScheduledBackupSource { .. } => StoragePeerPurpose::ScheduledBackupSource,
        }
    }

    pub(crate) fn binding(&self) -> &Digest {
        match self {
            Self::BootstrapCreate { binding }
            | Self::BootstrapComplete { binding }
            | Self::CurrentServing { binding }
            | Self::AdminRead { binding, .. }
            | Self::ScheduledBackupSource { binding, .. } => binding,
        }
    }

    /// DATA-only constructor for ordinary requests. Admin-read requires its
    /// distinct variant with the actual authenticated App cohort.
    pub(crate) fn operation(purpose: StoragePeerPurpose, binding: Digest) -> Result<Self> {
        Ok(match purpose {
            StoragePeerPurpose::BootstrapCreate => Self::BootstrapCreate { binding },
            StoragePeerPurpose::BootstrapComplete => Self::BootstrapComplete { binding },
            StoragePeerPurpose::CurrentServing => Self::CurrentServing { binding },
            StoragePeerPurpose::AdminRead => anyhow::bail!("storage_admin_cohort_required"),
            StoragePeerPurpose::ScheduledBackupSource => {
                anyhow::bail!("storage_backup_source_context_required")
            }
        })
    }

    pub(crate) fn admin_cohort(&self) -> Result<&SqliteCohort> {
        let Self::AdminRead { cohort, .. } = self else {
            anyhow::bail!("storage_admin_purpose_required")
        };
        cohort.validate()?;
        Ok(cohort)
    }

    pub(crate) fn admin_action_data(&self) -> Result<&AdminReadAction> {
        let Self::AdminRead { action, .. } = self else {
            anyhow::bail!("storage_admin_purpose_required");
        };
        Ok(action)
    }

    /// Complete authenticated-cohort comparison only. As with admin reads,
    /// preactivation opened-member checks alone do not admit an active source.
    pub(crate) fn backup_source_data(&self) -> Result<(&SqliteCohort, &Digest)> {
        let Self::ScheduledBackupSource { cohort, action, .. } = self else {
            anyhow::bail!("storage_backup_source_purpose_required");
        };
        cohort.validate()?;
        Ok((cohort, action))
    }
}

/// Request selection DATA; actual peer authentication is still mandatory.
pub(super) enum CurrentExpectation<'a> {
    Serving,
    Exact(&'a StoragePeerRequest),
    AdminRead(&'a Digest),
    ScheduledBackupSource {
        binding: &'a Digest,
        action: &'a Digest,
    },
}
impl CurrentExpectation<'_> {
    pub(super) fn purpose(&self) -> StoragePeerPurpose {
        match self {
            Self::Serving => StoragePeerPurpose::CurrentServing,
            Self::Exact(request) => request.purpose(),
            Self::AdminRead(_) => StoragePeerPurpose::AdminRead,
            Self::ScheduledBackupSource { .. } => StoragePeerPurpose::ScheduledBackupSource,
        }
    }
    fn matches(&self, request: &StoragePeerRequest) -> bool {
        match self {
            Self::Serving => matches!(request, StoragePeerRequest::CurrentServing { .. }),
            Self::Exact(expected) => {
                !matches!(expected, StoragePeerRequest::ScheduledBackupSource { .. })
                    && request == *expected
            }
            Self::AdminRead(binding) => {
                matches!(request, StoragePeerRequest::AdminRead { binding: actual, cohort, .. } if actual == *binding && cohort.validate().is_ok())
            }
            Self::ScheduledBackupSource { binding, action } => {
                matches!(request, StoragePeerRequest::ScheduledBackupSource { binding: actual, cohort, action: actual_action } if actual == *binding && actual_action == *action && cohort.validate().is_ok())
            }
        }
    }
}

impl StoragePeerPurpose {
    pub(in crate::security_epoch) fn stage_purpose(self) -> StagePurpose {
        match self {
            Self::BootstrapCreate | Self::BootstrapComplete => StagePurpose::StorageBootstrap,
            Self::CurrentServing | Self::AdminRead | Self::ScheduledBackupSource => {
                StagePurpose::CurrentRole
            }
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CurrentExchange {
    pub initial: Digest,
    pub sequence: u64,
    pub request: StoragePeerRequest,
    pub app_stage: Digest,
    pub controller_stage: Digest,
    pub app_nonce: Digest,
    pub controller_nonce: Digest,
}

impl CurrentExchange {
    pub(super) fn require_begin_ready(
        &self,
        ready: &StageStatement,
        nonce: &Digest,
        offered: &StageStatement,
    ) -> Result<()> {
        ensure!(
            offered == ready
                && ready.original.purpose == self.request.purpose().stage_purpose()
                && self.controller_stage == ready.digest()?
                && self.controller_nonce == *nonce,
            "storage_peer_current_ready_stage_or_nonce_changed"
        );
        Ok(())
    }

    pub(super) fn digest(&self) -> Result<Digest> {
        Digest::of(&("day2-current-storage-peer-exchange-v1", self))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "snake_case", deny_unknown_fields)]
pub(in crate::security_epoch::native_enrollment) enum Body {
    Restore {
        payload: super::restore_peer_wire::RestoreBody,
    },
    InitialReady {
        controller: Box<StageStatement>,
        nonce: Digest,
    },
    Hello {
        app: Box<StageStatement>,
        nonce: Digest,
        controller_nonce: Digest,
    },
    Offer {
        controller: Box<StageStatement>,
        exchange: Exchange,
        projection: Box<PreparedFileProjection>,
    },
    Confirm {
        exchange: Digest,
        projection: Digest,
    },
    Complete {
        exchange: Digest,
    },
    Accepted {
        exchange: Digest,
    },
    CurrentBeginReady {
        controller: Box<StageStatement>,
        initial: Digest,
        sequence: u64,
        nonce: Digest,
    },
    /// Selection DATA from the actual authenticated Controller. It is not
    /// native source admission or an App original; generic readiness rejects it.
    BackupSourceBeginReady {
        controller: Box<StageStatement>,
        initial: Digest,
        sequence: u64,
        nonce: Digest,
        binding: Digest,
        action: Digest,
    },
    CurrentHello {
        app: Box<StageStatement>,
        initial: Digest,
        sequence: u64,
        request: StoragePeerRequest,
        nonce: Digest,
        controller_nonce: Digest,
    },
    CurrentOffer {
        controller: Box<StageStatement>,
        exchange: CurrentExchange,
    },
    CurrentAck {
        exchange: Digest,
    },
    CurrentReady {
        exchange: Digest,
    },
    CurrentStop {
        exchange: Digest,
        frozen: Box<protocol::FrozenIssuance>,
        signature: String,
    },
    /// Only reader-close progress on the exact source exchange. This is not
    /// source disposal, consumer completion, an ACK or upload permission.
    BackupSourceClosed {
        exchange: Digest,
    },
    /// Comparison DATA from the consuming Controller Source join only. The
    /// closed producer must bind the actual frozen signed handoff after
    /// recipient validation and Source closure. That producer remains absent;
    /// decoding or a caller-chosen digest cannot supply native authority.
    BackupSourceStopped {
        exchange: Digest,
        transfer: Digest,
    },
    /// Exact acknowledgement of the authenticated stopped-source body after
    /// genuine App disposal. This is not ordinary Current completion or Known.
    BackupAppDisposed {
        exchange: Digest,
        stopped: Digest,
    },
    CurrentStopped {
        exchange: Digest,
        stopped: Digest,
    },
    CurrentFence {
        exchange: Digest,
        stopped: Digest,
        confirmation: Box<crate::security_epoch::firestore::ReservationConfirmation>,
    },
    CurrentFenceConfirmed {
        exchange: Digest,
        stopped: Digest,
        confirmation: Digest,
    },
    CurrentStopReleased {
        exchange: Digest,
        stopped: Digest,
    },
    CurrentResult {
        exchange: Digest,
    },
    CurrentConsumed {
        exchange: Digest,
    },
    CurrentReleased {
        exchange: Digest,
    },
}

#[derive(Clone, Copy)]
pub(super) enum CompletionKind {
    Result,
    Consumed,
    Released,
}

impl Body {
    // Portable conformance executes this same DATA mapping; production keeps
    // the unchanged Linux-only native caller boundary.
    #[cfg(any(test, target_os = "linux"))]
    pub(super) fn frame(&self) -> super::handshake::Frame {
        use super::handshake::{Frame, Protocol, Step};
        let (protocol, step, sequence) = match self {
            Self::Restore { payload } => (
                match payload {
                    super::restore_peer_wire::RestoreBody::RoleReady { .. } => {
                        Protocol::RestoredRole
                    }
                    super::restore_peer_wire::RestoreBody::RoleDecision { .. } => {
                        Protocol::RestoredDecision
                    }
                    super::restore_peer_wire::RestoreBody::AppPrepared { .. }
                    | super::restore_peer_wire::RestoreBody::PreparedAccepted { .. } => {
                        Protocol::RestoredConfirmation
                    }
                    super::restore_peer_wire::RestoreBody::AppInstalled { .. }
                    | super::restore_peer_wire::RestoreBody::InstalledAccepted { .. } => {
                        Protocol::RestoredInstallation
                    }
                    _ => Protocol::RestoredStorage,
                },
                payload.step(),
                None,
            ),
            Self::InitialReady { .. } => (Protocol::InitialStorage, Step::BeginReady, None),
            Self::Hello { .. } => (Protocol::InitialStorage, Step::Hello, None),
            Self::Offer { .. } => (Protocol::InitialStorage, Step::Offer, None),
            Self::Confirm { .. } => (Protocol::InitialStorage, Step::Confirm, None),
            Self::Complete { .. } => (Protocol::InitialStorage, Step::Complete, None),
            Self::Accepted { .. } => (Protocol::InitialStorage, Step::Accepted, None),
            Self::CurrentBeginReady { sequence, .. }
            | Self::BackupSourceBeginReady { sequence, .. } => {
                (Protocol::CurrentStorage, Step::BeginReady, Some(*sequence))
            }
            Self::CurrentHello { sequence, .. } => {
                (Protocol::CurrentStorage, Step::Hello, Some(*sequence))
            }
            Self::CurrentOffer { exchange, .. } => (
                Protocol::CurrentStorage,
                Step::Offer,
                Some(exchange.sequence),
            ),
            Self::CurrentAck { .. } => (Protocol::CurrentStorage, Step::Ack, None),
            Self::CurrentReady { .. } => (Protocol::CurrentStorage, Step::Ready, None),
            Self::CurrentResult { .. } => (Protocol::CurrentStorage, Step::Known, None),
            Self::CurrentConsumed { .. } => (Protocol::CurrentStorage, Step::Consumed, None),
            Self::CurrentReleased { .. } => (Protocol::CurrentStorage, Step::Released, None),
            Self::CurrentStop { .. } => (Protocol::CurrentStorage, Step::Frozen, None),
            Self::BackupSourceClosed { .. } => (Protocol::CurrentStorage, Step::SourceClosed, None),
            Self::BackupSourceStopped { .. } => {
                (Protocol::CurrentStorage, Step::SourceStopped, None)
            }
            Self::BackupAppDisposed { .. } => (Protocol::CurrentStorage, Step::AppDisposed, None),
            Self::CurrentStopped { .. } => (Protocol::CurrentStorage, Step::Drained, None),
            Self::CurrentFence { .. } => (Protocol::CurrentStorage, Step::Fenced, None),
            Self::CurrentFenceConfirmed { .. } => {
                (Protocol::CurrentStorage, Step::FenceConfirmed, None)
            }
            Self::CurrentStopReleased { .. } => {
                (Protocol::CurrentStorage, Step::StopReleased, None)
            }
        };
        Frame {
            protocol,
            step,
            sequence,
        }
    }

    /// Validate purpose DATA against the native caller's expected purpose.
    /// Completion signatures bind the exact stage statement and exchange;
    /// metadata-observation grants never enter this peer protocol.
    pub(super) fn require_stage_purpose(&self, expected: StagePurpose) -> Result<()> {
        let current = || -> Result<()> {
            ensure!(
                matches!(
                    expected,
                    StagePurpose::CurrentRole | StagePurpose::StorageBootstrap
                ),
                "storage_peer_stage_purpose"
            );
            Ok(())
        };
        match self {
            Self::Restore { payload } => payload.require_stage_purpose(expected)?,
            Self::InitialReady { controller, .. } | Self::Offer { controller, .. } => ensure!(
                expected == StagePurpose::InitialFirstHolder
                    && controller.original.purpose == expected,
                "storage_peer_stage_purpose"
            ),
            Self::Hello { app, .. } => ensure!(
                expected == StagePurpose::InitialFirstHolder && app.original.purpose == expected,
                "storage_peer_stage_purpose"
            ),
            Self::Confirm { .. } | Self::Complete { .. } | Self::Accepted { .. } => ensure!(
                expected == StagePurpose::InitialFirstHolder,
                "storage_peer_stage_purpose"
            ),
            Self::CurrentHello { app, request, .. } => {
                current()?;
                ensure!(
                    request.purpose().stage_purpose() == expected
                        && app.original.purpose == expected,
                    "storage_peer_stage_purpose"
                );
            }
            Self::CurrentOffer {
                controller,
                exchange,
            } => {
                current()?;
                ensure!(
                    exchange.request.purpose().stage_purpose() == expected
                        && controller.original.purpose == expected,
                    "storage_peer_stage_purpose"
                );
            }
            Self::BackupSourceBeginReady { controller, .. } => {
                ensure!(
                    expected == StagePurpose::CurrentRole
                        && controller.original.purpose == StagePurpose::CurrentRole
                        && controller.stage.data.purpose == StagePurpose::CurrentRole,
                    "backup_source_current_role_required"
                );
            }
            Self::CurrentBeginReady { controller, .. } => {
                current()?;
                ensure!(
                    controller.original.purpose == expected,
                    "storage_peer_stage_purpose"
                );
            }
            Self::CurrentAck { .. }
            | Self::CurrentReady { .. }
            | Self::CurrentResult { .. }
            | Self::CurrentConsumed { .. }
            | Self::CurrentReleased { .. } => current()?,
            Self::CurrentStop { .. }
            | Self::CurrentStopped { .. }
            | Self::CurrentFence { .. }
            | Self::CurrentFenceConfirmed { .. }
            | Self::CurrentStopReleased { .. } => {
                ensure!(
                    expected == StagePurpose::CurrentRole,
                    "restore_stop_current_original_required"
                );
            }
            Self::BackupSourceClosed { .. }
            | Self::BackupSourceStopped { .. }
            | Self::BackupAppDisposed { .. } => ensure!(
                expected == StagePurpose::CurrentRole,
                "backup_source_close_current_original_required"
            ),
        }
        Ok(())
    }

    pub(super) fn matches_completion(&self, expected: &Digest, kind: CompletionKind) -> bool {
        match (self, kind) {
            (Self::CurrentResult { exchange }, CompletionKind::Result)
            | (Self::CurrentConsumed { exchange }, CompletionKind::Consumed)
            | (Self::CurrentReleased { exchange }, CompletionKind::Released) => {
                exchange == expected
            }
            _ => false,
        }
    }

    /// Comparison only, after actual retained-peer authentication. Binding all
    /// fields of the same exchange does not prove native source disposal.
    pub(super) fn require_backup_source_closed(&self, expected: &CurrentExchange) -> Result<()> {
        expected.request.backup_source_data()?;
        let digest = expected.digest()?;
        ensure!(
            matches!(self, Self::BackupSourceClosed { exchange } if *exchange == digest),
            "backup_source_close_exchange_changed"
        );
        Ok(())
    }

    /// DATA comparison only, after the retained peer's native authentication.
    /// A transfer digest or parsed frame never supplies a consumed Source.
    pub(super) fn require_backup_source_stopped(&self, expected: &CurrentExchange) -> Result<()> {
        expected.request.backup_source_data()?;
        let exchange = expected.digest()?;
        ensure!(
            matches!(self, Self::BackupSourceStopped { exchange: actual, .. } if *actual == exchange),
            "backup_source_stopped_exchange_changed"
        );
        Ok(())
    }

    pub(super) fn require_backup_app_disposed(
        &self,
        expected: &CurrentExchange,
        stopped: &Body,
    ) -> Result<()> {
        stopped.require_backup_source_stopped(expected)?;
        let exchange = expected.digest()?;
        let seal = Digest::of(&("day2-backup-app-disposed-stopped-body-v1", stopped))?;
        ensure!(
            matches!(self, Self::BackupAppDisposed { exchange: actual, stopped: actual_seal }
                if *actual == exchange && *actual_seal == seal),
            "backup_app_disposed_source_changed"
        );
        Ok(())
    }

    pub(in crate::security_epoch::native_enrollment) fn sender_role(&self) -> NativeRole {
        match self {
            Self::Restore { payload } => payload.sender_role(),
            Self::Hello { .. }
            | Self::Confirm { .. }
            | Self::Accepted { .. }
            | Self::CurrentHello { .. }
            | Self::CurrentAck { .. }
            | Self::CurrentConsumed { .. }
            | Self::CurrentStopped { .. }
            | Self::CurrentFenceConfirmed { .. }
            | Self::BackupAppDisposed { .. } => NativeRole::AppHost,
            Self::InitialReady { .. }
            | Self::Offer { .. }
            | Self::Complete { .. }
            | Self::CurrentBeginReady { .. }
            | Self::BackupSourceBeginReady { .. }
            | Self::BackupSourceClosed { .. }
            | Self::BackupSourceStopped { .. }
            | Self::CurrentOffer { .. }
            | Self::CurrentReady { .. }
            | Self::CurrentResult { .. }
            | Self::CurrentReleased { .. }
            | Self::CurrentStop { .. }
            | Self::CurrentFence { .. }
            | Self::CurrentStopReleased { .. } => NativeRole::EpochController,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::security_epoch::native_enrollment) struct Message {
    pub sender: Digest,
    pub body: Body,
    pub signature: String,
}

impl Message {
    /// Comparison DATA only. The native receiver must FIRST authenticate the
    /// same retained Controller enrollment and actual SCM peer, keep its old
    /// interval/current checks, and capture its App original BEFORE waiting.
    /// Neither this projection nor verify(supplied_statement) supplies those
    /// owners. The action is echoed later and independently matched by Controller.
    pub(super) fn backup_source_begin_data(
        &self,
        expected_initial: &Digest,
        expected_sequence: u64,
        expected_binding: &Digest,
    ) -> Result<(&StageStatement, &Digest, &Digest)> {
        match &self.body {
            Body::BackupSourceBeginReady {
                controller,
                initial,
                sequence,
                nonce,
                binding,
                action,
            } => {
                self.body.require_stage_purpose(StagePurpose::CurrentRole)?;
                ensure!(
                    initial == expected_initial
                        && *sequence == expected_sequence
                        && binding == expected_binding,
                    "backup_source_begin_selection_changed"
                );
                Ok((controller, nonce, action))
            }
            _ => anyhow::bail!("backup_source_begin_required"),
        }
    }

    /// Closed current-request selection DATA. Actual sender, signature and
    /// original-role validation remain mandatory in the native receiver.
    pub(super) fn current_hello(
        &self,
        initial: &Digest,
        sequence: u64,
        controller_nonce: &Digest,
        expected: Option<&StoragePeerRequest>,
    ) -> Result<(&StageStatement, &Digest, &StoragePeerRequest)> {
        let expected = expected.map_or(CurrentExpectation::Serving, CurrentExpectation::Exact);
        self.current_hello_expected(initial, sequence, controller_nonce, &expected)
    }

    pub(super) fn current_hello_expected(
        &self,
        initial: &Digest,
        sequence: u64,
        controller_nonce: &Digest,
        expected: &CurrentExpectation<'_>,
    ) -> Result<(&StageStatement, &Digest, &StoragePeerRequest)> {
        match &self.body {
            Body::CurrentHello {
                app,
                initial: selected,
                sequence: number,
                request,
                nonce,
                controller_nonce: echoed,
            } => {
                self.body.require_stage_purpose(app.original.purpose)?;
                ensure!(
                    selected == initial
                        && *number == sequence
                        && echoed == controller_nonce
                        && expected.matches(request),
                    "storage_peer_current_request_changed"
                );
                Ok((app, nonce, request))
            }
            _ => anyhow::bail!("storage_peer_expected_current_hello"),
        }
    }

    /// Checked wire DATA only. The real receiver still authenticates the
    /// signature, actual sender handles, current role and both native clocks.
    pub(super) fn initial_hello(
        &self,
        expected_controller_nonce: &Digest,
    ) -> Result<(&StageStatement, &Digest)> {
        match &self.body {
            Body::Hello {
                app,
                nonce,
                controller_nonce,
            } => {
                ensure!(
                    controller_nonce == expected_controller_nonce,
                    "storage_peer_ready_nonce_changed"
                );
                Ok((app, nonce))
            }
            _ => anyhow::bail!("storage_peer_expected_hello"),
        }
    }

    pub(super) fn verify(&self, statement: &StageStatement) -> Result<()> {
        ensure!(
            !matches!(&self.body, Body::Restore { payload } if payload.sender_role() == NativeRole::AppHost),
            "restore_peer_distinct_app_admission_required"
        );
        self.body
            .require_stage_purpose(statement.original.purpose)?;
        ensure!(
            self.sender == statement.digest()?
                && self.body.sender_role() == statement.stage.data.role,
            "storage_peer_message_sender"
        );
        protocol::verify(
            &statement.stage.data.public_key,
            "initial-storage-message",
            &(&self.sender, &self.body),
            &self.signature,
        )
    }

    /// Restore candidates do not have an ordinary StageStatement. This
    /// verifies only their signed DATA; the native adapter must additionally
    /// retain and recheck the actual SCM sender and the same original.
    pub(super) fn verify_restored_app(
        &self,
        statement: &super::restore_peer_wire::RestoreAppStatement,
    ) -> Result<()> {
        ensure!(
            matches!(&self.body, Body::Restore { payload } if payload.sender_role() == NativeRole::AppHost),
            "restore_peer_app_message_required"
        );
        ensure!(
            self.sender == statement.digest()?,
            "restore_peer_app_sender_changed"
        );
        protocol::verify(
            &statement.admission.statement.public_key,
            "restored-storage-message",
            &(&self.sender, &self.body),
            &self.signature,
        )
    }
}

/// Closed verification/observation ordering. The statement is public DATA;
/// the native caller alone supplies the actual final sender observation.
/// No native owner or successful observation is cached or constructed here.
pub(super) fn verify_message_then_observe<Owner>(
    owner: &mut Owner,
    message: &Message,
    statement: impl FnOnce(&Owner) -> &StageStatement,
    observe: impl FnOnce(&mut Owner) -> Result<()>,
) -> Result<()> {
    message.verify(statement(owner))?;
    observe(owner)
}

/// The fixed boundary rejects struct-as-sequence JSON as well as duplicate,
/// unknown and oversized fields. Namespace identities alone intentionally use
/// typed two-element tuples; no native owner is decoded from this DATA.
pub(super) fn decode(bytes: &[u8]) -> Result<Message> {
    ensure!(
        !bytes.is_empty() && bytes.len() <= protocol::MAX_PACKET,
        "storage_peer_packet_bound"
    );
    let value: serde_json::Value = crate::json::decode(bytes)?;
    require_object(&value, "")?;
    require_object(&value, "/body")?;
    match value
        .pointer("/body/step")
        .and_then(serde_json::Value::as_str)
    {
        Some("initial_ready" | "current_begin_ready" | "backup_source_begin_ready") => {
            require_stage_objects(&value, "/body/controller")?
        }
        Some("hello") => require_stage_objects(&value, "/body/app")?,
        Some("restore") => {
            require_object(&value, "/body/payload")?;
            match value
                .pointer("/body/payload/phase")
                .and_then(serde_json::Value::as_str)
            {
                Some("ready" | "offer") => {
                    require_stage_objects(&value, "/body/payload/controller")?
                }
                Some("hello") => require_restore_app_objects(&value, "/body/payload/app")?,
                Some("activated_ack") => require_object(&value, "/body/payload/cohort")?,
                Some("role_ready") => {
                    for path in [
                        "/body/payload/completion",
                        "/body/payload/completion/statement",
                        "/body/payload/completion/statement/data",
                        "/body/payload/completion/statement/data/cohort",
                    ] {
                        require_object(&value, path)?;
                    }
                }
                Some("role_decision") => {
                    for path in [
                        "/body/payload/decision",
                        "/body/payload/decision/statement",
                        "/body/payload/decision/statement/stage",
                        "/body/payload/decision/statement/stage/data",
                        "/body/payload/decision/statement/stage/data/process",
                        "/body/payload/decision/statement/stage/data/process/namespaces",
                        "/body/payload/decision/statement/stage/data/runtime",
                        "/body/payload/decision/statement/stage/data/runtime/container",
                    ] {
                        require_object(&value, path)?;
                    }
                }
                Some("app_prepared") => {
                    for path in [
                        "/body/payload/confirmation",
                        "/body/payload/confirmation/statement",
                        "/body/payload/cohort",
                    ] {
                        require_object(&value, path)?;
                    }
                }
                Some("app_installed") => {
                    require_object(&value, "/body/payload/cohort")?;
                    require_stage_objects(&value, "/body/payload/app")?;
                }
                Some("prepared_accepted" | "installed_accepted") => {}
                Some("confirm" | "durable" | "accepted" | "activated" | "released") => {}
                _ => anyhow::bail!("storage_restore_phase"),
            }
        }
        Some("offer") => {
            require_stage_objects(&value, "/body/controller")?;
            for path in [
                "/body/exchange",
                "/body/projection",
                "/body/projection/core",
                "/body/projection/core/scope",
                "/body/projection/core/incarnations",
                "/body/projection/marker",
                "/body/projection/identity",
            ] {
                require_object(&value, path)?;
            }
        }
        Some("current_hello") => {
            require_stage_objects(&value, "/body/app")?;
            require_request_object(&value, "/body/request")?;
        }
        Some("current_offer") => {
            require_stage_objects(&value, "/body/controller")?;
            require_object(&value, "/body/exchange")?;
            require_request_object(&value, "/body/exchange/request")?;
        }
        Some("current_stop") => {
            require_object(&value, "/body/frozen")?;
            require_object(&value, "/body/frozen/selection")?;
            require_object(&value, "/body/frozen/selection/stop")?;
            require_stage_objects(&value, "/body/frozen/selection/app")?;
            require_stage_objects(&value, "/body/frozen/selection/controller")?;
        }
        Some("current_fence") => require_object(&value, "/body/confirmation")?,
        Some(
            "current_stopped"
            | "current_fence_confirmed"
            | "current_stop_released"
            | "backup_source_closed"
            | "backup_source_stopped"
            | "backup_app_disposed",
        ) => {}
        Some(
            "confirm" | "complete" | "accepted" | "current_ack" | "current_ready"
            | "current_result" | "current_consumed" | "current_released",
        ) => {}
        _ => anyhow::bail!("storage_peer_step"),
    }
    Ok(serde_json::from_value(value)?)
}

fn require_request_object(value: &serde_json::Value, path: &str) -> Result<()> {
    require_object(value, path)?;
    match value
        .pointer(&format!("{path}/purpose"))
        .and_then(serde_json::Value::as_str)
    {
        Some("admin_read") => {
            require_object(value, &format!("{path}/cohort"))?;
            require_object(value, &format!("{path}/action"))?;
        }
        Some("scheduled_backup_source") => {
            require_object(value, &format!("{path}/cohort"))?;
        }
        _ => (),
    }
    Ok(())
}

fn require_restore_app_objects(value: &serde_json::Value, prefix: &str) -> Result<()> {
    for suffix in [
        "",
        "/certificate",
        "/certificate/data",
        "/certificate/data/process",
        "/certificate/data/process/namespaces",
        "/certificate/data/provisioner",
        "/certificate/data/provisioner/namespaces",
        "/authorization",
        "/authorization/statement",
        "/authorization/statement/data",
        "/authorization/statement/data/target",
        "/authorization/statement/data/target/scope",
        "/authorization/statement/data/report",
        "/admission",
        "/admission/statement",
        "/admission/statement/process",
        "/admission/statement/process/namespaces",
        "/admission/statement/runtime",
        "/admission/statement/runtime/container",
        "/original",
    ] {
        require_object(value, &format!("{prefix}{suffix}"))?;
    }
    Ok(())
}

fn require_object(value: &serde_json::Value, path: &str) -> Result<()> {
    ensure!(
        value
            .pointer(path)
            .is_some_and(serde_json::Value::is_object),
        "storage_peer_record_object_required"
    );
    Ok(())
}

pub(super) fn require_stage_objects(value: &serde_json::Value, prefix: &str) -> Result<()> {
    for suffix in [
        "",
        "/certificate",
        "/certificate/data",
        "/certificate/data/process",
        "/certificate/data/process/namespaces",
        "/certificate/data/provisioner",
        "/certificate/data/provisioner/namespaces",
        "/stage",
        "/stage/data",
        "/stage/data/process",
        "/stage/data/process/namespaces",
        "/stage/data/runtime",
        "/stage/data/runtime/container",
        "/original",
    ] {
        require_object(value, &format!("{prefix}{suffix}"))?;
    }
    Ok(())
}

#[cfg(test)]
pub(in crate::security_epoch::native_enrollment) mod tests;
