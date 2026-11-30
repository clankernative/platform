//! Own the SAME joined durable initial file and authenticated App peer. This
//! is conditional PD/ext4 durability, not effective IAM or active writer proof.

use super::preparation::{PendingPhysicalAcquisition, PendingPhysicalFilePhase};
use super::{
    AppFileContinuity, AuthenticationStoreFiles, CurrentPhysicalFilePhase,
    CurrentPreparedFilePhase, NativeApprovalSource, PreparedFileContinuity,
};
use crate::security_epoch::{
    authenticated_reads::{
        AuthenticatedReads, ControllerEpochReads, CounterConnectionSlot, CounterRequest,
        PendingCounterRequest,
    },
    bootstrap::{ActiveLineage, ActiveObservation},
    controller::{
        bootstrap_timing::BootstrapTiming,
        evidence::{PreparationFailure, PreparationStep},
        preparation_timing::{Operation, Timings},
    },
    kernel::{Bootstrap, Holder, Request},
    native_enrollment::{
        AppHolderPeerContinuity, AuthenticatedAppFirstHolder, ControllerHolderPeerContinuity,
        CurrentStoragePeerPhase, EnrolledRoleStage, InitialHolderListener, QueuedAppCurrentPeer,
        StoragePeerPurpose, StoragePeerRequest,
    },
};
use anyhow::{Result, ensure};
use day2_capabilities::{
    Digest,
    security_epoch::{
        EpochStore,
        bootstrap::{InitialBootstrapPolicy, NativeRole},
    },
};

mod backup_source;
pub(in crate::security_epoch) use backup_source::{
    AppBackupPhysical, AppBackupPhysicalTail, ControllerBackupPhysical,
};

/// Failure retains the actual file/volume owners, including an uncertain
/// exchange or synchronization. There is no retry/adoption conversion.
pub(crate) enum InitialStorageOutcome {
    Established(Box<InitialStorageContinuity>),
    Refused {
        file: Box<PreparedFileContinuity>,
        error: anyhow::Error,
    },
}

pub(crate) struct InitialStorageContinuity {
    file: PreparedFileContinuity,
    peer: ControllerHolderPeerContinuity,
    ready: bool,
}

/// The actual initial App file and same connected peer stay together. This is
/// the unprivileged participant, not a Controller, provider or counter writer.
pub(crate) struct AppInitialStorageContinuity {
    file: AppFileContinuity,
    peer: AppHolderPeerContinuity,
    ready: AppContinuation,
}

enum AppContinuation {
    Ready,
    Queued(QueuedAppCurrentPeer),
    Busy,
    Refused,
}

#[cfg(test)]
mod app_continuation_tests {
    use super::AppContinuation;

    #[test]
    fn absent_queue_and_unknown_completion_cannot_restore_file_continuity() {
        let mut state = AppContinuation::Ready;
        assert!(state.complete().is_err());
        assert!(state.begin().is_err());
        assert!(matches!(state, AppContinuation::Refused));
        assert!(!state.data_available());
        assert!(state.begin().is_err());
        assert!(state.complete().is_err());
        let mut busy = AppContinuation::Busy;
        assert!(!busy.data_available());
        busy.complete().unwrap();
        assert!(busy.data_available());
        assert!(busy.begin().is_err());
        assert!(!busy.data_available());
    }
}

impl AppContinuation {
    fn begin(&mut self) -> Result<QueuedAppCurrentPeer> {
        let Self::Queued(queued) = std::mem::replace(self, Self::Refused) else {
            anyhow::bail!("app_storage_notification_missing_or_spent");
        };
        *self = Self::Busy;
        Ok(queued)
    }

    fn check(&self) -> Result<()> {
        ensure!(
            matches!(self, Self::Busy),
            "app_storage_current_phase_refused"
        );
        Ok(())
    }

    fn complete(&mut self) -> Result<()> {
        self.check()?;
        *self = Self::Ready;
        Ok(())
    }

    fn data_available(&self) -> bool {
        matches!(self, Self::Ready | Self::Queued(_))
    }
}

pub(crate) struct CurrentAppStorageBootstrapPhase<'storage> {
    file: &'storage mut AppFileContinuity,
    peer: CurrentStoragePeerPhase<'storage>,
    continuation: &'storage mut AppContinuation,
}

/// The actual fresh role is owned by the physical phase. The peer retains its
/// own actual narrowed acquisition and received sender handles on the same
/// channel. Dropping either cannot rearm the enclosing continuation.
pub(crate) struct CurrentStorageBootstrapPhase<'storage, 'role> {
    file: CurrentPreparedFilePhase<'storage, 'role>,
    peer: CurrentStoragePeerPhase<'storage>,
    continuation: &'storage mut bool,
    request: Request,
}

/// Physical inputs only. Active admission additionally requires the genuine
/// active owner, exact current provider observation and purpose-bound scope.
pub(crate) struct CurrentAppStoragePhase<'storage> {
    file: &'storage mut AppFileContinuity,
    peer: CurrentStoragePeerPhase<'storage>,
    continuation: &'storage mut AppContinuation,
}

pub(crate) struct CurrentControllerStoragePhase<'storage, 'role> {
    file: CurrentPhysicalFilePhase<'storage, 'role>,
    peer: PeerFence<'storage>,
    continuation: &'storage mut bool,
}

/// Closed original file/parent continuity before Shell readiness I/O. No
/// native role or provider permission is constructed until acquire consumes it.
pub(in crate::security_epoch) struct PendingControllerStoragePhase<'storage> {
    file: PendingPhysicalFilePhase<'storage>,
    peer: &'storage mut ControllerHolderPeerContinuity,
    continuation: &'storage mut bool,
    entry_ready: bool,
}

/// Partial custody for the actual initial Controller/file/peer acquisition.
/// The actual stage lives in the physical root, never in a self-borrowed owner.
pub(in crate::security_epoch) struct PendingControllerStorageAcquisition<'storage, 'role> {
    file: PendingPhysicalAcquisition<'storage, 'role>,
    peer: Option<&'storage mut ControllerHolderPeerContinuity>,
    continuation: Option<&'storage mut bool>,
    phase: Option<CurrentControllerStoragePhase<'storage, 'role>>,
    state: ControllerAcquisitionState,
    entry_ready: bool,
}

#[derive(PartialEq, Eq)]
enum ControllerAcquisitionState {
    Fresh,
    Entered,
    Assembled,
    Checked,
    Transferred,
    Refused,
}

fn settle_controller_acquisition_posts(
    requested: std::thread::Result<Result<()>>,
    owner: std::thread::Result<Result<()>>,
    peer: std::thread::Result<Result<()>>,
) -> Result<()> {
    // Every actual operation already ran while its actual fields were held.
    for result in [requested, owner, peer] {
        match result {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result?,
        }
    }
    Ok(())
}

impl<'storage, 'role> PendingControllerStorageAcquisition<'storage, 'role> {
    /// Owed post through this actual retained stage, including partial failure.
    /// No file/disposition precheck, stage getter or replacement owner is used.
    pub(in crate::security_epoch) fn post_scheduled_backup_source(
        &mut self,
        source_post: &mut crate::security_epoch::bootstrap::ScheduledBackupSourcePostLoan<
            '_,
            '_,
            '_,
            '_,
        >,
    ) -> Result<()> {
        let posted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if let Some(phase) = &mut self.phase {
                phase.file.post_scheduled_backup_source(source_post)
            } else {
                self.file.post_scheduled_backup_source(source_post)
            }
        }));
        if !matches!(&posted, Ok(Ok(()))) {
            source_post.refuse();
            self.refuse();
        }
        match posted {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }

    /// Fixed selection/requester/counter preparation through this root's
    /// actual retained input stage. Shares the old counter-entry spend gate.
    pub(in crate::security_epoch) fn prepare_scheduled_backup_source(
        &mut self,
        source: &mut crate::security_epoch::bootstrap::ScheduledBackupSourcePrepareLoan<'_, '_, '_>,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ensure!(
                self.state == ControllerAcquisitionState::Fresh && self.phase.is_none(),
                "controller_storage_counter_preparation_spent"
            );
            self.file.prepare_scheduled_backup_source(source)
        }));
        if !matches!(&requested, Ok(Ok(()))) {
            source.refuse();
            self.refuse();
        }
        match requested {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }

    pub(in crate::security_epoch) fn prepare_counter(
        &mut self,
        counter: &mut PendingCounterRequest<'_>,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ensure!(
                self.state == ControllerAcquisitionState::Fresh && self.phase.is_none(),
                "controller_storage_counter_preparation_spent"
            );
            self.file.prepare_counter(counter)
        }));
        if !matches!(&requested, Ok(Ok(()))) {
            counter.refuse();
            self.refuse();
        }
        match requested {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }

    pub(in crate::security_epoch) fn post_counter(
        &mut self,
        counter: &mut PendingCounterRequest<'_>,
    ) -> Result<()> {
        let posted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if let Some(phase) = &mut self.phase {
                phase.file.post_counter(counter)
            } else {
                self.file.post_counter(counter)
            }
        }));
        if !matches!(&posted, Ok(Ok(()))) {
            counter.refuse();
            self.refuse();
        }
        match posted {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }

    pub(in crate::security_epoch) fn prepare(&mut self) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ensure!(
                self.state == ControllerAcquisitionState::Fresh
                    && self.peer.is_some()
                    && self.continuation.is_some()
                    && self.phase.is_none(),
                "controller_storage_acquisition_spent"
            );
            self.state = ControllerAcquisitionState::Entered;
            ensure!(self.entry_ready, "controller_storage_continuation_refused");
            ensure!(
                !**self
                    .continuation
                    .as_ref()
                    .expect("actual retained continuation"),
                "controller_storage_phase_released"
            );
            self.file.prepare()?;
            self.file.check_complete()?;
            self.file.check_peer_complete(
                self.peer
                    .as_deref_mut()
                    .expect("actual retained Controller peer"),
            )?;
            // All fallible validation precedes the first take. No callback or
            // I/O intervenes before the complete actual phase is installed.
            self.file.require_checked()?;
            ensure!(
                self.peer.is_some() && self.continuation.is_some() && self.phase.is_none(),
                "controller_storage_acquisition_inputs_missing"
            );
            let peer = self
                .peer
                .take()
                .expect("prevalidated actual Controller peer");
            let continuation = self
                .continuation
                .take()
                .expect("prevalidated actual continuation");
            let file = self.file.move_checked();
            self.phase = Some(CurrentControllerStoragePhase {
                file,
                peer: PeerFence::Retained(peer),
                continuation,
            });
            self.state = ControllerAcquisitionState::Assembled;
            self.phase
                .as_mut()
                .expect("installed whole Controller phase")
                .check()
        }));
        let owner_post =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.post_owner()));
        let peer_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.post_peer()));
        if !matches!(&requested, Ok(Ok(())))
            || !matches!(&owner_post, Ok(Ok(())))
            || !matches!(&peer_post, Ok(Ok(())))
        {
            self.refuse();
        }
        settle_controller_acquisition_posts(requested, owner_post, peer_post)?;
        self.state = ControllerAcquisitionState::Checked;
        Ok(())
    }

    pub(in crate::security_epoch) fn post_owner(&mut self) -> Result<()> {
        let posted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if let Some(phase) = &mut self.phase {
                phase.file.post_retained_owner()
            } else {
                self.file.post_owner()
            }
        }));
        if !matches!(&posted, Ok(Ok(()))) {
            self.refuse();
        }
        match posted {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }

    pub(in crate::security_epoch) fn post_peer(&mut self) -> Result<()> {
        let posted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if let Some(phase) = &mut self.phase {
                let PeerFence::Retained(peer) = &mut phase.peer else {
                    anyhow::bail!("controller_storage_retained_peer_required");
                };
                phase.file.post_controller_peer(peer)
            } else {
                let peer = self
                    .peer
                    .as_deref_mut()
                    .ok_or_else(|| anyhow::anyhow!("controller_storage_peer_missing"))?;
                self.file.post_controller_peer(peer)
            }
        }));
        if !matches!(&posted, Ok(Ok(()))) {
            self.refuse();
        }
        match posted {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }

    pub(in crate::security_epoch) fn require_checked(&mut self) -> Result<()> {
        if self.state != ControllerAcquisitionState::Checked || self.phase.is_none() {
            self.refuse();
            anyhow::bail!("controller_storage_acquisition_not_checked");
        }
        Ok(())
    }

    pub(in crate::security_epoch) fn move_checked(
        &mut self,
    ) -> CurrentControllerStoragePhase<'storage, 'role> {
        if self.state != ControllerAcquisitionState::Checked || self.phase.is_none() {
            self.refuse();
            panic!("prevalidated whole Controller phase required");
        }
        let phase = self
            .phase
            .take()
            .expect("prevalidated whole Controller phase");
        self.state = ControllerAcquisitionState::Transferred;
        phase
    }

    pub(in crate::security_epoch) fn refuse(&mut self) {
        self.state = ControllerAcquisitionState::Refused;
        self.file.refuse();
        if let Some(peer) = self.peer.as_deref_mut() {
            peer.refuse();
        }
        if let Some(continuation) = self.continuation.as_deref_mut() {
            *continuation = false;
        }
        if let Some(phase) = &mut self.phase {
            phase.refuse();
            phase.file.refuse_retained_resources();
        }
    }
}

impl Drop for PendingControllerStorageAcquisition<'_, '_> {
    fn drop(&mut self) {
        if self.state != ControllerAcquisitionState::Transferred {
            self.refuse();
        }
    }
}

const _: () = {
    macro_rules! assert_not_impl {
        ($owner:ty, $bound:path) => {{
            trait Ambiguous<T> {
                fn check() {}
            }
            impl<T: ?Sized> Ambiguous<()> for T {}
            impl<T: ?Sized + $bound> Ambiguous<u8> for T {}
            let _ = <$owner as Ambiguous<_>>::check;
        }};
    }
    assert_not_impl!(PendingControllerStorageAcquisition<'static, 'static>, Clone);
    assert_not_impl!(PendingControllerStorageAcquisition<'static, 'static>, Copy);
    assert_not_impl!(
        PendingControllerStorageAcquisition<'static, 'static>,
        Default
    );
    assert_not_impl!(PendingControllerStorageAcquisition<'static, 'static>, Send);
    assert_not_impl!(PendingControllerStorageAcquisition<'static, 'static>, Sync);
    assert_not_impl!(
        PendingControllerStorageAcquisition<'static, 'static>,
        std::fmt::Debug
    );
    assert_not_impl!(
        PendingControllerStorageAcquisition<'static, 'static>,
        serde::Serialize
    );
    assert_not_impl!(
        PendingControllerStorageAcquisition<'static, 'static>,
        serde::Deserialize<'static>
    );
    assert_not_impl!(PendingControllerStoragePhase<'static>, Clone);
    assert_not_impl!(PendingControllerStoragePhase<'static>, Copy);
    assert_not_impl!(PendingControllerStoragePhase<'static>, Default);
    assert_not_impl!(PendingControllerStoragePhase<'static>, Send);
    assert_not_impl!(PendingControllerStoragePhase<'static>, Sync);
    assert_not_impl!(PendingControllerStoragePhase<'static>, serde::Serialize);
    assert_not_impl!(
        PendingControllerStoragePhase<'static>,
        serde::Deserialize<'static>
    );
};

enum PeerFence<'storage> {
    Current(Box<CurrentStoragePeerPhase<'storage>>),
    Retained(&'storage mut ControllerHolderPeerContinuity),
}

impl InitialStorageContinuity {
    /// This fixed native operation performs the real first-holder exchange,
    /// selected PD/ext4 checks, file+directory synchronization and readback.
    /// No caller assertion, descriptor, projection or completed receipt enters
    /// as a substitute. A filesystem fixture cannot supply the required phase.
    pub(in crate::security_epoch) fn establish(
        mut file: PreparedFileContinuity,
        listener: InitialHolderListener,
        mut stage: EnrolledRoleStage<'_>,
        timings: &Timings,
    ) -> InitialStorageOutcome {
        let result = (|| {
            let pending = file.begin_pending_initial_phase()?;
            // The file is already closed to any other phase. Readiness opens
            // no file and grants no P3; the SAME actual stage remains live.
            let rendezvous = timings
                .measure(Operation::FirstReady, || listener.prepare(&mut stage))
                .map_err(|error| PreparationFailure::at(PreparationStep::FirstReady, error))?;
            let phase = timings
                .measure(Operation::FirstFile, || pending.acquire_first_holder(stage))
                .map_err(|error| PreparationFailure::at(PreparationStep::FirstFile, error))?;
            timings.measure(Operation::FirstExchange, || {
                let server = rendezvous
                    .start(phase)
                    .map_err(|error| PreparationFailure::at(PreparationStep::FirstStart, error))?;
                let mut holder = server.exchange().map_err(|error| {
                    PreparationFailure::at(PreparationStep::FirstExchange, error)
                })?;
                holder.check_initial_durability().map_err(|error| {
                    PreparationFailure::at(PreparationStep::FirstDurability, error)
                })?;
                holder
                    .retain_for_activation()
                    .map_err(|error| PreparationFailure::at(PreparationStep::FirstRetain, error))
            })
        })();
        match result {
            Ok(peer) => InitialStorageOutcome::Established(Box::new(Self {
                file,
                peer,
                ready: true,
            })),
            Err(error) => InitialStorageOutcome::Refused {
                file: Box::new(file),
                error,
            },
        }
    }

    /// Each bootstrap operation needs a NEW actual Controller stage and fresh
    /// peer handshake. The historical durability completion never renews a
    /// grant. Request DATA must match the original seed and actual first App.
    pub(in crate::security_epoch) fn begin_bootstrap<'storage, 'role>(
        &'storage mut self,
        mut stage: EnrolledRoleStage<'role>,
        policy: &InitialBootstrapPolicy,
        selection: &EpochStore,
        request: &Request,
        trace: &BootstrapTiming,
    ) -> Result<(
        CurrentStorageBootstrapPhase<'storage, 'role>,
        ControllerEpochReads,
    )> {
        ensure!(self.ready, "initial_storage_continuation_refused");
        self.ready = false;
        let expected = self.peer.initial_projection().clone();
        let binding = request_binding(
            &expected.initial_core().bootstrap()?,
            self.peer.first_holder(),
            selection,
            request,
        )?;
        let pending = self.file.begin_pending_initial_phase()?;
        let rendezvous = trace
            .measure(Operation::BootstrapReady, || {
                self.peer.prepare_current(&mut stage, binding.purpose())
            })
            .map_err(|error| PreparationFailure::at(PreparationStep::BootstrapReady, error))?;
        // Read-only authentication overlaps the App's fresh role acquisition
        // after the real Ready message. It retains THIS already-spent original
        // stage; neither these reads nor their material can dispatch a write.
        // The fixed writer is installed only after the file and peer join below.
        let (reads, provider) = trace.measure(Operation::BootstrapAuthentication, || {
            let retained = AuthenticatedReads::acquire_storage_bootstrap(
                policy,
                selection,
                NativeRole::EpochController,
                &mut stage,
            )
            .and_then(AuthenticatedReads::retain_storage_bootstrap)
            .map_err(|error| PreparationFailure::at(PreparationStep::BootstrapTransport, error))?;
            retained
                .into_controller(&mut stage, policy, selection, trace.timings())
                .map_err(|error| PreparationFailure::at(PreparationStep::BootstrapTransport, error))
        })?;
        let mut file = trace
            .measure(Operation::BootstrapFile, || {
                pending.acquire_authenticated(stage, provider, trace)
            })
            .map_err(|error| PreparationFailure::at(PreparationStep::BootstrapFile, error))?;
        ensure!(
            trace.measure(Operation::BootstrapProjection, || file.projection())? == expected,
            "initial_storage_file_projection_changed"
        );
        // The historical establishment is not a current configuration lease.
        // Rejoin/check and synchronize under THIS already-spent fresh stage,
        // before the new peer transcript can advertise a bootstrap phase.
        trace
            .measure(Operation::BootstrapDurability, || {
                file.check_initial_durability()
            })
            .map_err(|error| PreparationFailure::at(PreparationStep::BootstrapDurability, error))?;
        let peer = trace
            .measure(Operation::BootstrapPeer, || {
                rendezvous.accept_current(file.controller_stage()?, Some(&binding))
            })
            .map_err(|error| PreparationFailure::at(PreparationStep::BootstrapPeer, error))?;
        let mut phase = CurrentStorageBootstrapPhase {
            file,
            peer,
            continuation: &mut self.ready,
            request: request.clone(),
        };
        trace
            .measure(Operation::BootstrapPeerCheck, || phase.check())
            .map_err(|error| PreparationFailure::at(PreparationStep::BootstrapPeerCheck, error))?;
        Ok((phase, reads))
    }

    pub(in crate::security_epoch) fn app_pending(&mut self) -> Result<bool> {
        ensure!(self.ready, "controller_storage_continuation_refused");
        self.peer.pending()
    }

    pub(in crate::security_epoch) fn begin_current_app<'storage, 'role>(
        &'storage mut self,
        mut stage: EnrolledRoleStage<'role>,
        policy: &InitialBootstrapPolicy,
        selection: &EpochStore,
        counter: &'storage mut CounterConnectionSlot,
        trace: &crate::security_epoch::controller::serving_timing::ServingTiming,
    ) -> Result<(
        CurrentControllerStoragePhase<'storage, 'role>,
        CounterRequest<'storage>,
    )> {
        ensure!(self.ready, "controller_storage_continuation_refused");
        self.ready = false;
        use crate::security_epoch::controller::serving_timing::ServingStep;
        // Bind the credential ceiling before CurrentReady/statement/signature
        // construction. Later checks meet this SAME fixed cap, never a newly
        // interpreted interval inside an already-created peer exchange.
        let reads = trace.measure(ServingStep::ProviderAcquire, || {
            counter.request(&mut stage, policy, selection, NativeRole::EpochController)
        })?;
        let pending = trace.measure(ServingStep::PhysicalPending, || {
            self.file.begin_pending_physical_phase()
        })?;
        let rendezvous = trace.measure(ServingStep::PeerPrepare, || {
            self.peer
                .prepare_current(&mut stage, StoragePeerPurpose::CurrentServing)
        })?;
        let mut file = trace.measure(ServingStep::PhysicalAcquire, || pending.acquire(stage))?;
        let peer = trace.measure(ServingStep::PeerAccept, || {
            rendezvous.accept_current(file.controller_stage_after_check()?, None)
        })?;
        let phase = CurrentControllerStoragePhase {
            file,
            peer: PeerFence::Current(Box::new(peer)),
            continuation: &mut self.ready,
        };
        let mut phase = phase;
        trace.measure(ServingStep::PhysicalCheck, || phase.check())?;
        Ok((phase, reads))
    }

    pub(in crate::security_epoch) fn begin_app_admin_read<'storage, 'role>(
        &'storage mut self,
        mut stage: EnrolledRoleStage<'role>,
        policy: &InitialBootstrapPolicy,
        selection: &EpochStore,
        counter: &'storage mut CounterConnectionSlot,
        binding: &Digest,
    ) -> Result<(
        CurrentControllerStoragePhase<'storage, 'role>,
        CounterRequest<'storage>,
    )> {
        ensure!(self.ready, "controller_storage_continuation_refused");
        self.ready = false;
        let reads = counter.request(&mut stage, policy, selection, NativeRole::EpochController)?;
        let pending = self.file.begin_pending_physical_phase()?;
        let rendezvous = self
            .peer
            .prepare_current(&mut stage, StoragePeerPurpose::AdminRead)?;
        let mut file = pending.acquire(stage)?;
        let peer = rendezvous.accept_admin_read(file.controller_stage_after_check()?, binding)?;
        let mut phase = CurrentControllerStoragePhase {
            file,
            peer: PeerFence::Current(Box::new(peer)),
            continuation: &mut self.ready,
        };
        phase.check()?;
        Ok((phase, reads))
    }

    /// Historical first-App identity is not a fresh App role/file permission.
    /// Shell gets its OWN role/channel and only a current Controller fence.
    pub(in crate::security_epoch) fn begin_pending_current_controller(
        &mut self,
    ) -> Result<PendingControllerStoragePhase<'_>> {
        ensure!(self.ready, "controller_storage_continuation_refused");
        let captured = self.retain_pending_current_controller();
        captured.require_entry()?;
        Ok(captured)
    }

    /// Only external input custody. The actual pre-capture readiness is saved
    /// privately and must pass the unchanged entry checks before preparation.
    pub(in crate::security_epoch) fn retain_pending_current_controller(
        &mut self,
    ) -> PendingControllerStoragePhase<'_> {
        let entry_ready = self.ready;
        self.ready = false;
        let file = self.file.retain_pending_physical_phase();
        PendingControllerStoragePhase {
            file,
            peer: &mut self.peer,
            continuation: &mut self.ready,
            entry_ready,
        }
    }

    pub(in crate::security_epoch) fn bootstrap_core(
        &self,
    ) -> Result<crate::security_epoch::seed_core::OriginalSeedCore> {
        ensure!(self.ready, "initial_storage_continuation_refused");
        Ok(self.peer.initial_projection().initial_core().clone())
    }

    pub(in crate::security_epoch) fn first_holder_data(&self) -> Result<Holder> {
        ensure!(self.ready, "initial_storage_continuation_refused");
        Ok(self.peer.first_holder().clone())
    }

    pub(crate) fn refuse(&mut self) {
        self.ready = false;
        self.peer.refuse();
    }
}

#[cfg(test)]
mod current_acquisition_tests {
    use syn::visit::Visit;

    // Admission is now cold setup. Bind its already-known credential ceiling
    // before any immutable peer statement, not after a physical handshake.
    // These finite source controls create no native owner or positive proof.
    fn calls(source: &str, owner: &str, method: &str) -> Vec<String> {
        struct Calls(Vec<String>);
        impl<'ast> Visit<'ast> for Calls {
            fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
                self.0.push(node.method.to_string());
                syn::visit::visit_expr_method_call(self, node);
            }
        }
        let file = syn::parse_file(source).unwrap();
        let function = file
            .items
            .iter()
            .filter_map(|item| match item {
                syn::Item::Impl(item)
                    if matches!(&*item.self_ty, syn::Type::Path(path)
                if path.path.segments.last().is_some_and(|part| part.ident==owner)) =>
                {
                    Some(item)
                }
                _ => None,
            })
            .flat_map(|item| &item.items)
            .find_map(|item| match item {
                syn::ImplItem::Fn(function) if function.sig.ident == method => Some(function),
                _ => None,
            })
            .unwrap();
        let mut calls = Calls(Vec::new());
        calls.visit_block(&function.block);
        calls.0
    }

    fn request_first(calls: &[String], boundaries: &[&str]) -> bool {
        let first = calls.iter().position(|call| call == "request");
        calls
            .iter()
            .filter(|call| call.as_str() == "request")
            .count()
            == 1
            && boundaries.iter().all(|boundary| {
                let later = calls.iter().position(|call| call == boundary);
                later.is_some() && first < later
            })
    }

    #[test]
    fn counter_ceiling_precedes_the_controller_app_peer_and_physical_scope() {
        assert!(request_first(
            &calls(
                include_str!("initial.rs"),
                "InitialStorageContinuity",
                "begin_current_app"
            ),
            &[
                "prepare_current",
                "begin_pending_physical_phase",
                "acquire",
                "accept_current"
            ]
        ));
    }

    #[test]
    fn counter_ceiling_precedes_the_app_and_controller_shell_transcripts() {
        assert!(request_first(
            &calls(
                include_str!("../bootstrap/app_serving.rs"),
                "ActiveAppStorageContinuity",
                "begin_serving"
            ),
            &["begin_current", "await_known"]
        ));
        assert!(request_first(
            &calls(
                include_str!("../bootstrap.rs"),
                "ActiveControllerStorageContinuity",
                "serve_shell_current"
            ),
            &["prepare_current", "acquire", "accept_current"]
        ));
    }

    #[test]
    fn moving_counter_acquisition_back_after_the_peer_is_rejected() {
        let source = include_str!("initial.rs");
        let start = source
            .find("        let reads = trace.measure(ServingStep::ProviderAcquire")
            .unwrap();
        let end = start
            + source[start..]
                .find("        let pending = trace.measure(ServingStep::PhysicalPending")
                .unwrap();
        let block = &source[start..end];
        let cut = source.replacen(block, "", 1);
        let late = cut.replacen(
            "        let mut phase = phase;",
            &format!(
                "        let mut phase = phase;\n{}",
                block.replace("&mut stage", "phase.file.controller_stage_after_check()?")
            ),
            1,
        );
        assert_ne!(source, late);
        assert!(!request_first(
            &calls(&late, "InitialStorageContinuity", "begin_current_app"),
            &[
                "prepare_current",
                "begin_pending_physical_phase",
                "acquire",
                "accept_current"
            ]
        ));
    }
}

impl<'storage> PendingControllerStoragePhase<'storage> {
    pub(in crate::security_epoch) fn post_owner_input(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<()> {
        let posted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.file.post_owner_input(stage)
        }));
        if !matches!(&posted, Ok(Ok(()))) {
            self.refuse();
        }
        match posted {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }

    pub(in crate::security_epoch) fn post_peer_input(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<()> {
        let posted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.peer.check_retained_identity(stage)
        }));
        if !matches!(&posted, Ok(Ok(()))) {
            self.refuse();
        }
        match posted {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }

    pub(in crate::security_epoch) fn refuse(&mut self) {
        self.entry_ready = false;
        *self.continuation = false;
        self.file.refuse_entry();
        self.peer.refuse();
    }

    fn require_entry(&self) -> Result<()> {
        ensure!(self.entry_ready, "controller_storage_continuation_refused");
        self.file.require_entry()
    }

    pub(in crate::security_epoch) fn retain_acquisition<'role>(
        self,
        stage: EnrolledRoleStage<'role>,
    ) -> PendingControllerStorageAcquisition<'storage, 'role> {
        PendingControllerStorageAcquisition {
            file: self.file.retain_acquisition(stage),
            peer: Some(self.peer),
            continuation: Some(self.continuation),
            phase: None,
            state: ControllerAcquisitionState::Fresh,
            entry_ready: self.entry_ready,
        }
    }

    pub(in crate::security_epoch) fn acquire<'role>(
        self,
        stage: EnrolledRoleStage<'role>,
    ) -> Result<CurrentControllerStoragePhase<'storage, 'role>> {
        let mut pending = self.retain_acquisition(stage);
        pending.prepare()?;
        pending.require_checked()?;
        Ok(pending.move_checked())
    }
}

/// Request-selection DATA only. This cannot construct the native file, peer,
/// phase, durability owner or an epoch dispatch context.
fn request_binding(
    expected: &Bootstrap,
    first: &Holder,
    selection: &EpochStore,
    request: &Request,
) -> Result<StoragePeerRequest> {
    request.validate(selection)?;
    ensure!(
        *request.bootstrap() == *expected,
        "initial_storage_request_seed_changed"
    );
    let purpose = match request {
        Request::CreateInitialAuthority { .. } => StoragePeerPurpose::BootstrapCreate,
        Request::CompleteInitialFirstActivation { holder, .. } => {
            ensure!(holder == first, "initial_storage_first_holder_changed");
            StoragePeerPurpose::BootstrapComplete
        }
    };
    StoragePeerRequest::operation(purpose, request.digest()?)
}

/// Test access to the existing pure request/holder binding, never a peer or
/// writer constructor. All arguments and results remain ordinary DATA.
#[cfg(test)]
pub(in crate::security_epoch) fn request_binding_fixture(
    expected: &Bootstrap,
    first: &Holder,
    selection: &EpochStore,
    request: &Request,
) -> Result<StoragePeerRequest> {
    request_binding(expected, first, selection, request)
}

impl<'role> CurrentStorageBootstrapPhase<'_, 'role> {
    /// Closed authentication DATA leaf. The transport must release this leaf's
    /// material borrow, then run the unchanged FULL composite check before any
    /// returned clock DATA, effect or authority transfer.
    pub(in crate::security_epoch) fn check_authentication(
        &mut self,
        reads: &mut ControllerEpochReads,
    ) -> Result<()> {
        let result = (|| {
            self.check_budget_liveness()?;
            self.file.check_authentication(reads)
        })();
        if result.is_err() {
            self.refuse();
        }
        result
    }

    /// A pure decoder may inspect local refusal before borrowing the original
    /// clock. This never substitutes for `check` at I/O or ownership transfer.
    pub(in crate::security_epoch) fn check_budget_liveness(&self) -> Result<()> {
        ensure!(
            !*self.continuation,
            "initial_storage_phase_already_released"
        );
        self.file.check_budget_liveness()
    }

    pub(in crate::security_epoch) fn check_authenticated_reads(
        &mut self,
        reads: &ControllerEpochReads,
    ) -> Result<()> {
        self.check()?;
        self.file.check_authenticated_reads(reads)
    }

    pub(crate) fn check(&mut self) -> Result<()> {
        let result = (|| {
            ensure!(
                !*self.continuation,
                "initial_storage_phase_already_released"
            );
            self.file.check()?;
            ensure!(
                *self.peer.request().binding() == self.request.digest()?,
                "initial_storage_peer_request_changed"
            );
            self.peer.check(self.file.controller_stage()?)?;
            self.file.check()
        })();
        if result.is_err() {
            self.refuse();
        }
        result
    }

    pub(in crate::security_epoch) fn controller_stage(
        &mut self,
    ) -> Result<&mut EnrolledRoleStage<'role>> {
        self.check()?;
        self.file.controller_stage()
    }

    pub(in crate::security_epoch) fn request_digest(&self) -> Result<Digest> {
        self.request.digest()
    }

    /// This releases only the storage scope, after a known operation and ALL
    /// composite postchecks. It grants no epoch/write/serving permission. The
    /// enclosing ready gate stays false if either final owner check fails,
    /// including after the peer has recorded its own known completion.
    pub(in crate::security_epoch) fn announce_known(&mut self) -> Result<()> {
        self.check()?;
        self.peer.announce_known(self.file.controller_stage()?)?;
        self.check()
    }

    pub(in crate::security_epoch) fn finish_checked(
        mut self,
        timings: &crate::security_epoch::controller::preparation_timing::Timings,
    ) -> Result<()> {
        self.check()?;
        timings.measure(Operation::BootstrapAcknowledgement, || {
            self.peer
                .await_acknowledgement(self.file.controller_stage()?)
        })?;
        self.check()?;
        timings.measure(Operation::BootstrapPeerRelease, || {
            self.peer.release_known(self.file.controller_stage()?)
        })?;
        timings.measure(Operation::BootstrapPeerFinish, || {
            self.peer.finish_checked(self.file.controller_stage()?)
        })?;
        // Preserve the final native file guard as the last I/O before transfer.
        self.file.finish_checked()?;
        *self.continuation = true;
        Ok(())
    }

    pub(in crate::security_epoch) fn finish_activated(
        mut self,
        timings: &crate::security_epoch::controller::preparation_timing::Timings,
    ) -> Result<()> {
        self.check()?;
        timings.measure(Operation::BootstrapAcknowledgement, || {
            self.peer
                .await_acknowledgement(self.file.controller_stage()?)
        })?;
        self.check()?;
        // The App remains blocked on release until this last initial-byte
        // check. Once released, only physical identity is required here.
        let mut physical = self.file.into_bootstrap_physical_checked()?;
        timings.measure(Operation::BootstrapPeerRelease, || {
            self.peer.release_known(physical.controller_stage()?)
        })?;
        timings.measure(Operation::BootstrapPeerFinish, || {
            self.peer.finish_checked(physical.controller_stage()?)
        })?;
        // No diagnostic ending clock read between the final guard and transfer.
        physical.finish_checked()?;
        *self.continuation = true;
        Ok(())
    }

    pub(crate) fn refuse(&mut self) {
        *self.continuation = false;
        self.file.refuse();
        self.peer.refuse();
    }
}

impl AppInitialStorageContinuity {
    /// Cold counter setup still joins the actual admitted file and first
    /// holder. This does not start a peer request or lend serving permission.
    pub(in crate::security_epoch) fn check_counter_admission(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<()> {
        let result = (|| {
            ensure!(
                matches!(self.ready, AppContinuation::Ready),
                "app_storage_counter_admission_busy_or_refused"
            );
            self.file.check_current(stage)?;
            self.peer.check_retained_identity(stage)?;
            self.file.check_current(stage)
        })();
        if result.is_err() {
            self.refuse();
        }
        result
    }

    /// Complete only a fixed wakeup and readiness wait before the caller
    /// acquires its fresh role. This never opens the file or grants permission.
    pub(in crate::security_epoch) fn prepare_current(&mut self) -> Result<()> {
        ensure!(
            matches!(self.ready, AppContinuation::Ready),
            "app_storage_continuation_refused"
        );
        self.ready = AppContinuation::Refused;
        let queued = self.peer.notify_current()?.wait()?;
        self.ready = AppContinuation::Queued(queued);
        Ok(())
    }

    pub(in crate::security_epoch) fn begin_current<'storage>(
        &'storage mut self,
        stage: &mut EnrolledRoleStage<'_>,
        request: StoragePeerRequest,
    ) -> Result<CurrentAppStoragePhase<'storage>> {
        let queued = self.ready.begin()?;
        ensure!(
            request.purpose() == StoragePeerPurpose::CurrentServing,
            "app_storage_serving_purpose_required"
        );
        self.file.check_current(stage)?;
        let peer = self.peer.begin_current(queued, stage, request)?;
        let mut phase = CurrentAppStoragePhase {
            file: &mut self.file,
            peer,
            continuation: &mut self.ready,
        };
        phase.check(stage)?;
        Ok(phase)
    }

    pub(in crate::security_epoch) fn bootstrap_core(
        &self,
    ) -> Result<crate::security_epoch::seed_core::OriginalSeedCore> {
        ensure!(
            self.ready.data_available(),
            "app_initial_storage_continuation_refused"
        );
        Ok(self.peer.initial_projection().initial_core().clone())
    }

    /// Closed App half: the same exclusive file/peer borrow stays Busy until
    /// Controller SQL, acceptance, cleanup and the final ACK/release complete.
    pub(in crate::security_epoch) fn begin_admin_read<'storage>(
        &'storage mut self,
        stage: &mut EnrolledRoleStage<'_>,
        binding: Digest,
        action: &crate::security_epoch::native_enrollment::AdminReadAction,
    ) -> Result<CurrentAppStoragePhase<'storage>> {
        let queued = self.ready.begin()?;
        let cohort = self.file.sqlite_cohort(stage)?;
        let request = StoragePeerRequest::AdminRead {
            binding,
            cohort,
            action: action.clone(),
        };
        let peer = self.peer.begin_current(queued, stage, request)?;
        let mut phase = CurrentAppStoragePhase {
            file: &mut self.file,
            peer,
            continuation: &mut self.ready,
        };
        phase.check(stage)?;
        Ok(phase)
    }

    pub(in crate::security_epoch) fn first_holder_data(&self) -> Result<Holder> {
        ensure!(
            self.ready.data_available(),
            "app_initial_storage_continuation_refused"
        );
        Ok(self.peer.first_holder().clone())
    }

    pub(crate) fn retain(holder: AuthenticatedAppFirstHolder<'_, '_>) -> Result<Self> {
        let (file, peer) = holder.retain_for_activation()?;
        Ok(Self {
            file,
            peer,
            ready: AppContinuation::Ready,
        })
    }

    /// This side validates its own SAME retained read-only image before/after
    /// the fresh handshake. It neither borrows the Controller's stage nor uses
    /// a caller projection in place of the original file or participant.
    pub(in crate::security_epoch) fn begin_bootstrap<'storage>(
        &'storage mut self,
        stage: &mut EnrolledRoleStage<'_>,
        selection: &EpochStore,
        request: &Request,
    ) -> Result<CurrentAppStorageBootstrapPhase<'storage>> {
        let queued = self.ready.begin()?;
        let binding = request_binding(
            &self.peer.initial_projection().initial_core().bootstrap()?,
            self.peer.first_holder(),
            selection,
            request,
        )?;
        self.file.check_bootstrap(stage)?;
        let peer = self.peer.begin_current(queued, stage, binding)?;
        let mut phase = CurrentAppStorageBootstrapPhase {
            file: &mut self.file,
            peer,
            continuation: &mut self.ready,
        };
        phase.check(stage)?;
        Ok(phase)
    }

    pub(crate) fn refuse(&mut self) {
        self.ready = AppContinuation::Refused;
        self.file.refuse();
        self.peer.refuse();
    }
}

impl CurrentAppStorageBootstrapPhase<'_> {
    pub(in crate::security_epoch) fn await_known(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<()> {
        self.check(stage)?;
        self.peer.await_known(stage)?;
        self.check(stage)
    }

    pub(crate) fn check(&mut self, stage: &mut EnrolledRoleStage<'_>) -> Result<()> {
        let result = (|| {
            self.continuation.check()?;
            self.file.check_bootstrap(stage)?;
            self.peer.check(stage)?;
            self.file.check_bootstrap(stage)
        })();
        if result.is_err() {
            self.refuse();
        }
        result
    }

    pub(in crate::security_epoch) fn finish_checked(
        mut self,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<()> {
        self.check(stage)?;
        self.peer.acknowledge_known(stage)?;
        self.check(stage)?;
        self.peer.await_release(stage)?;
        self.peer.finish_checked(stage)?;
        self.file.check_bootstrap(stage)?;
        self.continuation.complete()?;
        Ok(())
    }

    pub(in crate::security_epoch) fn finish_activated(
        mut self,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<()> {
        self.check(stage)?;
        self.peer.acknowledge_known(stage)?;
        self.peer.await_release(stage)?;
        // The Controller may now finalize activation. Future writes need
        // their own active serving fence; initial bytes are never re-adopted.
        self.peer.finish_checked(stage)?;
        self.file.check_bootstrap_physical(stage)?;
        self.continuation.complete()?;
        Ok(())
    }

    pub(crate) fn refuse(&mut self) {
        *self.continuation = AppContinuation::Refused;
        self.file.refuse();
        self.peer.refuse();
    }
}

impl CurrentAppStoragePhase<'_> {
    pub(in crate::security_epoch) fn begin_sqlite(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<()> {
        self.check(stage)?;
        self.file.begin_sqlite(stage)
    }

    pub(in crate::security_epoch) fn check_opened_sqlite(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        db: &rusqlite::Connection,
    ) -> Result<()> {
        self.check(stage)?;
        self.file.check_opened_sqlite(stage, db)
    }

    pub(in crate::security_epoch) fn retain_sqlite(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        keeper: crate::store::NativeSqliteKeeper,
    ) -> Result<()> {
        self.check(stage)?;
        self.file.retain_sqlite(stage, keeper)
    }

    pub(in crate::security_epoch) fn require_sqlite(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<()> {
        self.check(stage)?;
        self.file.require_sqlite(stage)
    }

    pub(in crate::security_epoch) fn check(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<()> {
        let result = (|| {
            self.continuation.check()?;
            self.file.check_current(stage)?;
            self.peer.check(stage)?;
            self.file.check_current(stage)
        })();
        if result.is_err() {
            self.refuse();
        }
        result
    }

    pub(in crate::security_epoch) fn await_known(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<()> {
        self.check(stage)?;
        self.peer.await_known(stage)?;
        self.check(stage)
    }

    pub(in crate::security_epoch) fn await_admin_result(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<crate::security_epoch::native_enrollment::AdminPeerResult> {
        self.check(stage)?;
        let requested = self.peer.await_admin_result(stage);
        let checked = self.check(stage);
        if requested.is_err() || checked.is_err() {
            self.refuse();
        }
        let result = requested?;
        checked?;
        Ok(result)
    }

    pub(in crate::security_epoch) fn acknowledge_restore_stop(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        stopped: &crate::security_epoch::native_enrollment::AuthorityStopData,
    ) -> Result<()> {
        self.check(stage)?;
        let requested = self.peer.acknowledge_restore_stop(stage, stopped);
        let checked = self.check(stage);
        if requested.is_err() || checked.is_err() {
            self.refuse();
        }
        requested?;
        checked
    }

    pub(in crate::security_epoch) fn await_restore_fence(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        stopped: &crate::security_epoch::native_enrollment::AuthorityStopData,
    ) -> Result<crate::security_epoch::firestore::ReservationConfirmation> {
        self.check(stage)?;
        let requested = self.peer.await_restore_fence(stage, stopped);
        let checked = self.check(stage);
        if requested.is_err() || checked.is_err() {
            self.refuse();
        }
        let confirmation = requested?;
        checked?;
        Ok(confirmation)
    }

    pub(in crate::security_epoch) fn acknowledge_restore_fence(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        stopped: &crate::security_epoch::native_enrollment::AuthorityStopData,
        confirmation: &crate::security_epoch::firestore::ReservationConfirmation,
    ) -> Result<()> {
        self.check(stage)?;
        let requested = self
            .peer
            .acknowledge_restore_fence(stage, stopped, confirmation);
        let checked = self.check(stage);
        if requested.is_err() || checked.is_err() {
            self.refuse();
        }
        requested?;
        checked
    }

    pub(in crate::security_epoch) fn await_restore_release(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        stopped: &crate::security_epoch::native_enrollment::AuthorityStopData,
    ) -> Result<()> {
        self.check(stage)?;
        let requested = self.peer.await_restore_release(stage, stopped);
        let checked = self.check(stage);
        if requested.is_err() || checked.is_err() {
            self.refuse();
        }
        requested?;
        checked
    }

    pub(in crate::security_epoch) fn finish_restore_stopped(
        mut self,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<()> {
        self.check(stage)?;
        self.peer.finish_restore_stopped(stage)?;
        self.file.check_current(stage)?;
        // The stopped old App is never returned to the Active first-holder.
        *self.continuation = AppContinuation::Refused;
        Ok(())
    }

    pub(in crate::security_epoch) fn finish_checked(
        mut self,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<()> {
        self.check(stage)?;
        self.peer.acknowledge_known(stage)?;
        self.peer.await_release(stage)?;
        self.check(stage)?;
        self.peer.finish_checked(stage)?;
        self.file.check_current(stage)?;
        self.continuation.complete()?;
        Ok(())
    }

    pub(in crate::security_epoch) fn refuse(&mut self) {
        *self.continuation = AppContinuation::Refused;
        self.file.refuse();
        self.peer.refuse();
    }
}

impl<'role> CurrentControllerStoragePhase<'_, 'role> {
    /// Fixed old-peer release only. The accepting owner calls it after its
    /// final installed ACK/posts and old counter completion, passing the SAME
    /// retained stop data. Actual protocol state and independent physical
    /// postchecks remain mandatory even when the send itself fails.
    pub(in crate::security_epoch) fn release_restore_stop(
        &mut self,
        stopped: &crate::security_epoch::native_enrollment::AuthorityStopData,
    ) -> Result<()> {
        let requested = (|| {
            self.check()?;
            let PeerFence::Current(peer) = &mut self.peer else {
                anyhow::bail!("native_restore_same_admin_peer_required");
            };
            peer.release_restore_stop(self.file.controller_stage_after_check()?, stopped)
        })();
        let checked = self.check();
        if requested.is_err() || checked.is_err() {
            self.refuse();
        }
        requested?;
        checked
    }

    /// Close THIS genuine terminal old peer and physical phase, then consume
    /// the actual owned native stage last. This returns only the same native
    /// role borrow; it is no installed ACK, storage, epoch or writer result.
    pub(in crate::security_epoch) fn retire_restore_native(
        mut self,
    ) -> Result<crate::security_epoch::native_enrollment::RetainedControllerNative<'role>> {
        self.check()?;
        if !matches!(&self.peer, PeerFence::Current(_)) {
            self.refuse();
            anyhow::bail!("native_restore_same_admin_peer_required");
        }
        let PeerFence::Current(peer) = self.peer else {
            unreachable!();
        };
        let finished = peer.finish_restore_stopped(self.file.controller_stage_after_check()?);
        if finished.is_err() {
            self.file.refuse();
        }
        finished?;
        *self.continuation = false;
        self.file.retire_restore_native()
    }

    pub(in crate::security_epoch) fn capture_approval_source(
        &mut self,
        scope: &day2_capabilities::security_epoch::AuthorityScope,
    ) -> Result<NativeApprovalSource> {
        let requested = (|| {
            self.check()?;
            ensure!(
                self.app_request()?.purpose() == StoragePeerPurpose::AdminRead,
                "restore_approval_admin_read_required"
            );
            let clock =
                crate::security_epoch::restore_host_clock::UnfencedControllerClock::capture(
                    self, scope,
                )?;
            self.file.capture_approval_source(clock)
        })();
        let checked = self.check();
        if requested.is_err() || checked.is_err() {
            self.refuse();
        }
        let mut source = requested?;
        checked?;
        source.check_phase(self)?;
        Ok(source)
    }

    pub(in crate::security_epoch) fn check(&mut self) -> Result<()> {
        use crate::security_epoch::self_check_profile::{self, PhysicalStep};
        let _profile = self_check_profile::enter(self_check_profile::Category::PhysicalLocal);
        let result = (|| {
            ensure!(!*self.continuation, "controller_storage_phase_released");
            self_check_profile::physical(PhysicalStep::FinalFile, || self.file.check())?;
            self_check_profile::physical(PhysicalStep::Peer, || match &mut self.peer {
                PeerFence::Current(peer) => peer.check(self.file.controller_stage_after_check()?),
                PeerFence::Retained(peer) => {
                    peer.check_retained_identity(self.file.controller_stage_after_check()?)
                }
            })?;
            self_check_profile::physical(PhysicalStep::FinalFile, || self.file.check())
        })();
        if result.is_err() {
            self.refuse();
        }
        result
    }

    pub(in crate::security_epoch) fn controller_stage(
        &mut self,
    ) -> Result<&mut EnrolledRoleStage<'role>> {
        self.check()?;
        self.file.controller_stage_after_check()
    }

    /// Owed Source posts use the actual held stage even after this phase's
    /// positive guard refuses. No stage or owner is returned to the caller.
    pub(in crate::security_epoch) fn post_scheduled_backup_source(
        &mut self,
        source_post: &mut crate::security_epoch::bootstrap::ScheduledBackupSourcePostLoan<
            '_,
            '_,
            '_,
            '_,
        >,
    ) -> Result<()> {
        let posted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.file.post_scheduled_backup_source(source_post)
        }));
        if !matches!(&posted, Ok(Ok(()))) {
            source_post.refuse();
            self.refuse();
        }
        match posted {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }

    pub(in crate::security_epoch) fn admit_authentication_store(
        &mut self,
    ) -> Result<AuthenticationStoreFiles> {
        self.check()?;
        let cohort = self.app_request()?.admin_cohort()?.clone();
        let requested = self.file.admit_authentication_store(&cohort);
        let checked = self.check();
        if requested.is_err() || checked.is_err() {
            self.refuse();
        }
        let files = requested?;
        checked?;
        Ok(files)
    }

    pub(in crate::security_epoch) fn prepare_scheduled_backup_root(
        &mut self,
    ) -> Result<super::PendingBackupRoot> {
        self.check()?;
        ensure!(
            matches!(self.peer, PeerFence::Retained(_)),
            "backup_root_requires_controller_only_phase"
        );
        let requested = self.file.prepare_scheduled_backup_root();
        let checked = self.check();
        if requested.is_err() || checked.is_err() {
            self.refuse();
        }
        let pending = requested?;
        checked?;
        Ok(pending)
    }

    pub(in crate::security_epoch) fn check_scheduled_backup_root(
        &mut self,
        pending: &mut super::PendingBackupRoot,
    ) -> Result<()> {
        self.check()?;
        let requested = self.file.check_scheduled_backup_root(pending);
        let checked = self.check();
        if requested.is_err() || checked.is_err() {
            self.refuse();
        }
        requested?;
        checked
    }

    /// Fixed pre-creation admission through the actual retained physical owner.
    /// The restore-loan facade must bind its own Fenced target before this call.
    pub(in crate::security_epoch) fn admit_restore_creator_root(
        &mut self,
        held_root: &std::fs::File,
    ) -> Result<super::RestoreCreatorRoot> {
        self.check()?;
        let requested = self.file.admit_restore_creator_root(held_root);
        let checked = self.check();
        if requested.is_err() || checked.is_err() {
            self.refuse();
        }
        let root = requested?;
        checked?;
        Ok(root)
    }

    pub(in crate::security_epoch) fn check_opened_admin_database(
        &mut self,
        db: &rusqlite::Connection,
    ) -> Result<()> {
        self.check()?;
        let cohort = self.app_request()?.admin_cohort()?.clone();
        let requested = self.file.check_opened_admin_database(db, &cohort);
        let checked = self.check();
        if requested.is_err() || checked.is_err() {
            self.refuse();
        }
        requested?;
        checked
    }

    pub(in crate::security_epoch) fn check_admin_database(
        &mut self,
        db: &rusqlite::Connection,
    ) -> Result<()> {
        self.check()?;
        let cohort = self.app_request()?.admin_cohort()?.clone();
        let requested = self.file.check_admin_database(db, &cohort);
        let checked = self.check();
        requested?;
        checked
    }

    pub(in crate::security_epoch) fn app_request(&self) -> Result<&StoragePeerRequest> {
        match &self.peer {
            PeerFence::Current(peer) => Ok(peer.request()),
            PeerFence::Retained(_) => anyhow::bail!("controller_storage_has_no_app_request"),
        }
    }

    /// Announce, await the actual App consumer and reobserve the fixed epoch
    /// through the SAME phase. The last full check is both post-wait and
    /// pre-read admission; no checked permission or stage escapes the join.
    pub(in crate::security_epoch) fn announce_and_read_app_consumed(
        &mut self,
        reads: &mut CounterRequest<'_>,
        selection: &EpochStore,
        lineage: &ActiveLineage,
        observed: &mut ActiveObservation,
        trace: &crate::security_epoch::controller::serving_timing::ServingTiming,
    ) -> Result<ActiveObservation> {
        use crate::security_epoch::controller::serving_timing::ServingStep;
        let result = (|| {
            trace.measure(ServingStep::Announcement, || {
                self.check()?;
                match &mut self.peer {
                    PeerFence::Current(peer) => {
                        peer.announce_known(self.file.controller_stage_after_check()?)?
                    }
                    PeerFence::Retained(_) => {
                        anyhow::bail!("controller_storage_has_no_app_request")
                    }
                }
                // Post-send and immediately following pre-wait admission.
                self.check()
            })?;
            trace.measure(ServingStep::Acknowledgement, || {
                match &mut self.peer {
                    PeerFence::Current(peer) => {
                        peer.await_acknowledgement(self.file.controller_stage_after_check()?)?
                    }
                    PeerFence::Retained(_) => {
                        anyhow::bail!("controller_storage_has_no_app_request")
                    }
                }
                // Post-wait and immediately following pre-read admission. The
                // fixed retained reader keeps all its own native and I/O checks.
                self.check()
            })?;
            trace.measure(ServingStep::CounterAfter, || {
                // The wait spent the SAME original. Check the OLD bound
                // observation here before any fresh reply can replace it.
                lineage.check(
                    selection,
                    reads,
                    self.file.controller_stage_after_check()?,
                    observed,
                )?;
                lineage.read(selection, reads, self.file.controller_stage_after_check()?)
            })
        })();
        if result.is_err() {
            self.refuse();
        }
        result
    }

    pub(in crate::security_epoch) fn freeze_restore_issuer(
        &mut self,
        stop: &crate::security_epoch::kernel::restore::StopSelection,
    ) -> Result<crate::security_epoch::native_enrollment::FrozenRoleIssuer> {
        let requested = (|| {
            self.check()?;
            let PeerFence::Current(peer) = &mut self.peer else {
                anyhow::bail!("native_restore_same_admin_peer_required");
            };
            peer.freeze_restore_issuer(self.file.controller_stage_after_check()?, stop)
        })();
        let checked = self.check();
        if requested.is_err() || checked.is_err() {
            self.refuse();
        }
        let issuer = requested?;
        checked?;
        Ok(issuer)
    }

    pub(in crate::security_epoch) fn announce_restore_stop(
        &mut self,
        issuer: &mut crate::security_epoch::native_enrollment::FrozenRoleIssuer,
    ) -> Result<()> {
        let requested = (|| {
            self.check()?;
            let PeerFence::Current(peer) = &mut self.peer else {
                anyhow::bail!("native_restore_same_admin_peer_required");
            };
            peer.announce_restore_stop(self.file.controller_stage_after_check()?, issuer)
        })();
        let checked = self.check();
        if requested.is_err() || checked.is_err() {
            self.refuse();
        }
        requested?;
        checked
    }

    pub(in crate::security_epoch) fn await_restore_stopped(
        &mut self,
    ) -> Result<crate::security_epoch::native_enrollment::AuthorityStopData> {
        let requested = (|| {
            self.check()?;
            let PeerFence::Current(peer) = &mut self.peer else {
                anyhow::bail!("native_restore_same_admin_peer_required");
            };
            peer.await_restore_stopped(self.file.controller_stage_after_check()?)
        })();
        let checked = self.check();
        if requested.is_err() || checked.is_err() {
            self.refuse();
        }
        let stopped = requested?;
        checked?;
        Ok(stopped)
    }

    pub(in crate::security_epoch) fn announce_restore_fence(
        &mut self,
        stopped: &crate::security_epoch::native_enrollment::AuthorityStopData,
        confirmation: &crate::security_epoch::firestore::ReservationConfirmation,
    ) -> Result<()> {
        let requested = (|| {
            self.check()?;
            let PeerFence::Current(peer) = &mut self.peer else {
                anyhow::bail!("native_restore_same_admin_peer_required");
            };
            peer.announce_restore_fence(
                self.file.controller_stage_after_check()?,
                stopped,
                confirmation,
            )
        })();
        let checked = self.check();
        if requested.is_err() || checked.is_err() {
            self.refuse();
        }
        requested?;
        checked
    }

    pub(in crate::security_epoch) fn await_restore_fence_confirmed(
        &mut self,
        stopped: &crate::security_epoch::native_enrollment::AuthorityStopData,
        confirmation: &crate::security_epoch::firestore::ReservationConfirmation,
    ) -> Result<()> {
        let requested = (|| {
            self.check()?;
            let PeerFence::Current(peer) = &mut self.peer else {
                anyhow::bail!("native_restore_same_admin_peer_required");
            };
            peer.await_restore_fence_confirmed(
                self.file.controller_stage_after_check()?,
                stopped,
                confirmation,
            )
        })();
        let checked = self.check();
        if requested.is_err() || checked.is_err() {
            self.refuse();
        }
        requested?;
        checked
    }

    pub(in crate::security_epoch) fn require_restore_stopped(
        &mut self,
        stopped: &crate::security_epoch::native_enrollment::AuthorityStopData,
    ) -> Result<()> {
        let requested = (|| {
            self.check()?;
            let PeerFence::Current(peer) = &mut self.peer else {
                anyhow::bail!("native_restore_same_admin_peer_required");
            };
            peer.require_restore_stopped(self.file.controller_stage_after_check()?, stopped)
        })();
        let checked = self.check();
        if requested.is_err() || checked.is_err() {
            self.refuse();
        }
        requested?;
        checked
    }

    pub(in crate::security_epoch) fn finish_app_known(mut self) -> Result<()> {
        self.check()?;
        let PeerFence::Current(mut peer) = self.peer else {
            anyhow::bail!("controller_storage_has_no_app_request")
        };
        self.file.check()?;
        peer.release_known(self.file.controller_stage_after_check()?)?;
        peer.finish_checked(self.file.controller_stage()?)?;
        self.file.finish_checked()?;
        *self.continuation = true;
        Ok(())
    }

    pub(in crate::security_epoch) fn finish_controller_known(mut self) -> Result<()> {
        self.check()?;
        ensure!(
            matches!(self.peer, PeerFence::Retained(_)),
            "controller_storage_app_scope_requires_peer_settlement"
        );
        self.file.finish_checked()?;
        *self.continuation = true;
        Ok(())
    }

    pub(in crate::security_epoch) fn refuse(&mut self) {
        *self.continuation = false;
        self.file.refuse();
        match &mut self.peer {
            PeerFence::Current(peer) => peer.refuse(),
            PeerFence::Retained(peer) => peer.refuse(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security_epoch::{kernel::Versions, tests as epoch_tests};

    fn first() -> Holder {
        Holder {
            principal: Digest::new(b"actual participant fixture principal"),
            pod_uid: "a6b27e63-16d8-4b99-92f6-2437e5b20f43".into(),
            process_incarnation: Digest::new(b"actual participant fixture process"),
            ephemeral_key: Digest::new(b"actual participant fixture key"),
        }
    }

    #[test]
    fn bootstrap_request_data_rejects_other_seed_artifact_and_selection() {
        let selection = epoch_tests::selection();
        let create = epoch_tests::create();
        let expected = create.bootstrap().clone();
        let binding = request_binding(&expected, &first(), &selection, &create).unwrap();
        assert!(binding.purpose() == StoragePeerPurpose::BootstrapCreate);
        assert_eq!(*binding.binding(), create.digest().unwrap());
        let mut changed = expected.clone();
        changed.manifest.artifact = Digest::new(b"other artifact");
        assert!(
            request_binding(
                &expected,
                &first(),
                &selection,
                &Request::CreateInitialAuthority { bootstrap: changed }
            )
            .is_err()
        );
        let mut changed = expected.clone();
        changed.record_incarnation = Digest::new(b"other seed");
        assert!(
            request_binding(
                &expected,
                &first(),
                &selection,
                &Request::CreateInitialAuthority { bootstrap: changed }
            )
            .is_err()
        );
        let mut other_store = selection;
        other_store.key_set = Digest::new(b"other keys");
        assert!(request_binding(&expected, &first(), &other_store, &create).is_err());
    }

    #[test]
    fn completion_request_data_must_keep_the_exact_initial_native_participant() {
        let selection = epoch_tests::selection();
        let create = epoch_tests::create();
        let holder = first();
        let request = Request::CompleteInitialFirstActivation {
            bootstrap: create.bootstrap().clone(),
            operation: Digest::new(b"complete operation"),
            parent_receipt: create.receipt().unwrap().digest().unwrap(),
            before: Versions {
                root: "2026-10-20T07:00:00Z".to_owned().try_into().unwrap(),
                sentinel: "2026-10-20T07:00:00Z".to_owned().try_into().unwrap(),
            },
            holder: holder.clone(),
        };
        let binding = request_binding(create.bootstrap(), &holder, &selection, &request).unwrap();
        assert!(binding.purpose() == StoragePeerPurpose::BootstrapComplete);
        assert_eq!(*binding.binding(), request.digest().unwrap());
        let mut other = holder.clone();
        other.ephemeral_key = Digest::new(b"other process key");
        assert!(request_binding(create.bootstrap(), &other, &selection, &request).is_err());
        let mut other = holder.clone();
        other.process_incarnation = Digest::new(b"restarted process");
        assert!(request_binding(create.bootstrap(), &other, &selection, &request).is_err());
        let mut changed = request;
        let Request::CompleteInitialFirstActivation { parent_receipt, .. } = &mut changed else {
            unreachable!()
        };
        *parent_receipt = Digest::new(b"unrelated receipt");
        assert!(request_binding(create.bootstrap(), &holder, &selection, &changed).is_err());
    }
}

#[cfg(test)]
mod settlement_boundary_tests {
    use syn::visit::Visit;

    fn native_method(source: &str, name: &str) -> Option<syn::ImplItemFn> {
        for item in syn::parse_file(source).unwrap().items {
            let syn::Item::Impl(owner) = item else {
                continue;
            };
            if !matches!(&*owner.self_ty, syn::Type::Path(path)
                if path.path.segments.last().is_some_and(|part| part.ident == "CurrentControllerStoragePhase"))
            {
                continue;
            }
            for item in owner.items {
                if let syn::ImplItem::Fn(method) = item
                    && method.sig.ident == name
                {
                    return Some(method);
                }
            }
        }
        None
    }

    fn settlement_operations(source: &str) -> Vec<String> {
        #[derive(Default)]
        struct Operations(Vec<String>);
        impl<'ast> Visit<'ast> for Operations {
            fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
                if (node.method == "check"
                    && matches!(&*node.receiver, syn::Expr::Path(path) if path.path.is_ident("self")))
                    || node.method == "announce_known"
                    || node.method == "await_acknowledgement"
                    || node.method == "read"
                {
                    self.0.push(node.method.to_string());
                }
                syn::visit::visit_expr_method_call(self, node);
            }
        }
        let method = native_method(source, "announce_and_read_app_consumed")
            .expect("actual closed native settlement");
        let mut operations = Operations::default();
        operations.visit_block(&method.block);
        operations.0
    }

    fn terminal_entry_is_full_check(source: &str) -> bool {
        let method = native_method(source, "finish_app_known").expect("actual native finisher");
        matches!(method.block.stmts.first(), Some(syn::Stmt::Expr(syn::Expr::Try(guard), _))
            if matches!(&*guard.expr, syn::Expr::MethodCall(call) if call.method == "check"
                && matches!(&*call.receiver, syn::Expr::Path(path) if path.path.is_ident("self"))))
    }

    #[test]
    fn native_send_ack_and_read_share_only_adjacent_full_checks() {
        let source = include_str!("initial.rs");
        assert_eq!(
            settlement_operations(source),
            [
                "check",
                "announce_known",
                "check",
                "await_acknowledgement",
                "check",
                "read"
            ]
        );
        assert!(native_method(source, "announce_app_known").is_none());
        assert!(native_method(source, "await_app_consumed").is_none());
        assert!(native_method(source, "announce_and_await_app_consumed").is_none());
    }

    #[test]
    fn native_settlement_guard_rejects_an_extra_or_missing_full_check() {
        let source = include_str!("initial.rs");
        let start = source.find("fn announce_and_read_app_consumed(").unwrap();
        let check = start + source[start..].find("self.check()?;").unwrap();
        let mut repeated = source.to_owned();
        repeated.insert_str(check, "self.check()?; ");
        assert_ne!(
            settlement_operations(&repeated),
            settlement_operations(source)
        );
        let mut missing = source.to_owned();
        missing.replace_range(check..check + "self.check()?;".len(), "");
        assert_ne!(
            settlement_operations(&missing),
            settlement_operations(source)
        );
    }

    fn ack_read_has_one_checked_stage_handoff(source: &str) -> bool {
        #[derive(Default)]
        struct Handoff {
            reads: usize,
            exact_stage: usize,
            repeated_getter: usize,
        }
        impl<'ast> Visit<'ast> for Handoff {
            fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
                self.repeated_getter += usize::from(node.method == "controller_stage");
                if node.method == "read" {
                    self.reads += 1;
                    self.exact_stage += usize::from(matches!(node.args.iter().nth(2),
                        Some(syn::Expr::Try(stage)) if matches!(&*stage.expr,
                            syn::Expr::MethodCall(call) if call.method == "controller_stage_after_check"
                            && matches!(&*call.receiver, syn::Expr::Field(field)
                                if field.member == syn::Member::Named(syn::parse_quote!(file))
                                && matches!(&*field.base, syn::Expr::Path(path) if path.path.is_ident("self"))))));
                }
                syn::visit::visit_expr_method_call(self, node);
            }
        }
        let method = native_method(source, "announce_and_read_app_consumed").unwrap();
        let mut handoff = Handoff::default();
        handoff.visit_block(&method.block);
        handoff.reads == 1 && handoff.exact_stage == 1 && handoff.repeated_getter == 0
    }

    #[test]
    fn actual_ack_read_uses_the_same_stage_without_reentering_the_full_check() {
        let source = include_str!("initial.rs");
        assert!(ack_read_has_one_checked_stage_handoff(source));
        let start = source.find("fn announce_and_read_app_consumed(").unwrap();
        let original = "lineage.read(selection, reads, self.file.controller_stage_after_check()?)";
        let offset = start + source[start..].find(original).unwrap();
        let mut repeated = source.to_owned();
        repeated.replace_range(
            offset..offset + original.len(),
            "lineage.read(selection, reads, self.controller_stage()?)",
        );
        assert!(!ack_read_has_one_checked_stage_handoff(&repeated));
    }

    fn ack_read_refuses_on_error(source: &str) -> bool {
        let method = native_method(source, "announce_and_read_app_consumed").unwrap();
        method.block.stmts.iter().any(|statement| {
            let syn::Stmt::Expr(syn::Expr::If(branch), _) = statement else {
                return false;
            };
            matches!(&*branch.cond, syn::Expr::MethodCall(call)
                if call.method == "is_err"
                && matches!(&*call.receiver, syn::Expr::Path(path) if path.path.is_ident("result")))
                && matches!(branch.then_branch.stmts.first(), Some(syn::Stmt::Expr(syn::Expr::MethodCall(call), _))
                    if call.method == "refuse"
                    && matches!(&*call.receiver, syn::Expr::Path(path) if path.path.is_ident("self")))
        })
    }

    fn old_observation_precedes_actual_reread(source: &str) -> bool {
        struct Calls(Vec<String>);
        impl<'ast> Visit<'ast> for Calls {
            fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
                if matches!(&*call.receiver,syn::Expr::Path(path) if path.path.is_ident("lineage"))
                    && (call.method == "check" || call.method == "read")
                {
                    self.0.push(format!("lineage_{}", call.method));
                } else if call.method == "check"
                    && matches!(&*call.receiver,syn::Expr::Path(path) if path.path.is_ident("self"))
                {
                    self.0.push("physical_check".to_owned());
                } else if call.method == "announce_known" || call.method == "await_acknowledgement"
                {
                    self.0.push(call.method.to_string());
                }
                syn::visit::visit_expr_method_call(self, call);
            }
        }
        let method = native_method(source, "announce_and_read_app_consumed").unwrap();
        let mut calls = Calls(Vec::new());
        calls.visit_block(&method.block);
        calls.0
            == [
                "physical_check",
                "announce_known",
                "physical_check",
                "await_acknowledgement",
                "physical_check",
                "lineage_check",
                "lineage_read",
            ]
    }

    #[test]
    fn actual_consumed_wait_checks_old_observation_before_replacing_it() {
        use quote::ToTokens;
        let source = include_str!("initial.rs");
        assert!(old_observation_precedes_actual_reread(source));
        let method = native_method(source, "announce_and_read_app_consumed").unwrap();
        let actual = method.to_token_stream().to_string();
        let wrap = |body: &str| format!("impl CurrentControllerStoragePhase<'_, '_> {{{body}}}");
        assert!(old_observation_precedes_actual_reread(&wrap(&actual)));
        let target = "lineage . check";
        assert_eq!(actual.matches(target).count(), 1);
        let missing = actual.replacen(target, "lineage . unchecked", 1);
        assert!(!old_observation_precedes_actual_reread(&wrap(&missing)));
        struct ReadCall(Vec<String>);
        impl<'ast> Visit<'ast> for ReadCall {
            fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
                if call.method == "read"
                    && matches!(&*call.receiver,syn::Expr::Path(p) if p.path.is_ident("lineage"))
                {
                    self.0.push(call.to_token_stream().to_string());
                }
                syn::visit::visit_expr_method_call(self, call);
            }
        }
        let mut read = ReadCall(Vec::new());
        read.visit_block(&method.block);
        assert_eq!(read.0.len(), 1);
        let target = &read.0[0];
        assert_eq!(actual.matches(target).count(), 1);
        let repeated = actual.replacen(target, &format!("{{{target}?;{target}}}"), 1);
        assert!(!old_observation_precedes_actual_reread(&wrap(&repeated)));
        let missing_wait = actual.replacen("await_acknowledgement", "unchecked_wait", 1);
        assert!(!old_observation_precedes_actual_reread(&wrap(
            &missing_wait
        )));
    }

    #[test]
    fn actual_ack_read_failure_permanently_refuses_its_physical_owner() {
        let source = include_str!("initial.rs");
        assert!(ack_read_refuses_on_error(source));
        let start = source.find("fn announce_and_read_app_consumed(").unwrap();
        let offset = start + source[start..].find("self.refuse();").unwrap();
        let mut missing = source.to_owned();
        missing.replace_range(offset..offset + "self.refuse();".len(), "");
        assert!(!ack_read_refuses_on_error(&missing));
    }

    #[test]
    fn terminal_release_keeps_its_own_full_entry_check() {
        let source = include_str!("initial.rs");
        assert!(terminal_entry_is_full_check(source));
        let start = source.find("fn finish_app_known(").unwrap();
        let check = start + source[start..].find("self.check()?;").unwrap();
        let mut missing = source.to_owned();
        missing.replace_range(check..check + "self.check()?;".len(), "");
        assert!(!terminal_entry_is_full_check(&missing));
    }

    #[test]
    fn actual_controller_validates_then_settles_then_validates_and_finishes() {
        #[derive(Default)]
        struct Operations(Vec<String>);
        impl<'ast> Visit<'ast> for Operations {
            fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
                if matches!(&*node.receiver,syn::Expr::Field(field)
                    if matches!(&*field.base,syn::Expr::Path(p) if p.path.is_ident("self"))
                        && matches!(&field.member,syn::Member::Named(id) if id=="lineage"))
                    && (node.method == "check"
                        || node.method == "read"
                        || node.method == "snapshot_data")
                {
                    self.0.push(format!("lineage_{}", node.method));
                } else if node.method == "announce_and_read_app_consumed"
                    || node.method == "finish_app_known"
                    || node.method == "announce_app_known"
                    || node.method == "await_app_consumed"
                    || node.method == "read"
                    || node.method == "check_observation"
                {
                    self.0.push(node.method.to_string());
                }
                syn::visit::visit_expr_method_call(self, node);
            }
            fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
                if matches!(&*node.func, syn::Expr::Path(path)
                    if path.path.segments.last().is_some_and(|part| part.ident == "snapshot_digest"))
                {
                    self.0.push("raw_snapshot_digest".to_owned());
                }
                syn::visit::visit_expr_call(self, node);
            }
        }
        let file = syn::parse_file(include_str!("../bootstrap.rs")).unwrap();
        let method = file
            .items
            .iter()
            .filter_map(|item| match item {
                syn::Item::Impl(owner) => Some(owner),
                _ => None,
            })
            .flat_map(|owner| &owner.items)
            .find_map(|item| match item {
                syn::ImplItem::Fn(method) if method.sig.ident == "serve_app_current" => {
                    Some(method)
                }
                _ => None,
            })
            .unwrap();
        let mut operations = Operations::default();
        operations.visit_block(&method.block);
        assert_eq!(
            operations.0,
            [
                "lineage_read",
                "lineage_check",
                "announce_and_read_app_consumed",
                "lineage_check",
                "lineage_snapshot_data",
                "finish_app_known"
            ]
        );
    }
    #[test]
    fn restore_release_preserves_full_independent_posts_and_send_error_primary() {
        use quote::ToTokens;
        let actual = native_method(include_str!("initial.rs"), "release_restore_stop").unwrap();
        let expected: syn::Block = syn::parse_quote!({
            let requested = (|| {
                self.check()?;
                let PeerFence::Current(peer) = &mut self.peer else {
                    anyhow::bail!("native_restore_same_admin_peer_required");
                };
                peer.release_restore_stop(self.file.controller_stage_after_check()?, stopped)
            })();
            let checked = self.check();
            if requested.is_err() || checked.is_err() {
                self.refuse();
            }
            requested?;
            checked
        });
        let same = |body: &syn::Block| {
            body.to_token_stream().to_string() == expected.to_token_stream().to_string()
        };
        assert!(same(&actual.block));
        for index in 0..actual.block.stmts.len() {
            let mut changed = actual.block.clone();
            changed.stmts.remove(index);
            assert!(!same(&changed));
        }
        let mut late_post = actual.block.clone();
        late_post.stmts.swap(1, 3);
        assert!(!same(&late_post));
        let mut reverse_primary = actual.block.clone();
        reverse_primary.stmts.swap(3, 4);
        assert!(!same(&reverse_primary));
    }

    #[test]
    fn restore_native_finish_requires_real_terminal_peer_before_final_old_physical_close() {
        use quote::ToTokens;
        let actual = native_method(include_str!("initial.rs"), "retire_restore_native").unwrap();
        let expected: syn::Block = syn::parse_quote!({
            self.check()?;
            if !matches!(&self.peer, PeerFence::Current(_)) {
                self.refuse();
                anyhow::bail!("native_restore_same_admin_peer_required");
            }
            let PeerFence::Current(peer) = self.peer else {
                unreachable!();
            };
            let finished = peer.finish_restore_stopped(self.file.controller_stage_after_check()?);
            if finished.is_err() {
                self.file.refuse();
            }
            finished?;
            *self.continuation = false;
            self.file.retire_restore_native()
        });
        let same = |body: &syn::Block| {
            body.to_token_stream().to_string() == expected.to_token_stream().to_string()
        };
        assert!(same(&actual.block));
        assert_eq!(actual.sig.inputs.len(), 1);
        assert!(
            matches!(actual.sig.inputs.first(),Some(syn::FnArg::Receiver(receiver)) if receiver.reference.is_none())
        );
        for index in 0..actual.block.stmts.len() {
            let mut changed = actual.block.clone();
            changed.stmts.remove(index);
            assert!(!same(&changed));
        }
        let mut premature = actual.block.clone();
        let end = premature.stmts.len() - 1;
        premature.stmts.swap(3, end);
        assert!(!same(&premature));
        let terminal = include_str!("../native_enrollment/storage_peer/continuation.rs");
        let method = syn::parse_file(terminal)
            .unwrap()
            .items
            .into_iter()
            .filter_map(|item| match item {
                syn::Item::Impl(item) => Some(item),
                _ => None,
            })
            .flat_map(|item| item.items)
            .filter_map(|item| match item {
                syn::ImplItem::Fn(method) if method.sig.ident == "finish_restore_stopped" => {
                    Some(method)
                }
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(method.len(), 1);
        let expected: syn::Block = syn::parse_quote!({
            self.check(stage)?;
            ensure!(
                matches!(
                    self.completion,
                    Completion::AppStoppedTerminal | Completion::ControllerStoppedTerminal
                ),
                "native_restore_stop_not_terminal"
            );
            self.owner.disposition.refuse();
            Ok(())
        });
        assert_eq!(
            method[0].block.to_token_stream().to_string(),
            expected.to_token_stream().to_string()
        );
    }
}

#[cfg(test)]
mod retained_controller_source_tests {
    use quote::ToTokens as _;

    fn method(source: &str, owner: &str, name: &str) -> syn::ImplItemFn {
        let mut found = Vec::new();
        for item in syn::parse_file(source).unwrap().items {
            let syn::Item::Impl(item) = item else {
                continue;
            };
            if !matches!(&*item.self_ty,syn::Type::Path(p) if p.path.segments.len()==1 && p.path.segments[0].ident==owner)
            {
                continue;
            }
            for member in item.items {
                if let syn::ImplItem::Fn(f) = member
                    && f.sig.ident == name
                {
                    found.push(f);
                }
            }
        }
        assert_eq!(found.len(), 1);
        found.pop().unwrap()
    }

    fn same(source: &str, owner: &str, name: &str, expected: &str) -> bool {
        method(source, owner, name)
            .block
            .to_token_stream()
            .to_string()
            == syn::parse_str::<syn::Block>(expected)
                .unwrap()
                .to_token_stream()
                .to_string()
    }

    fn preparation_shape(source: &str) -> bool {
        same(
            source,
            "PendingControllerStoragePhase",
            "retain_acquisition",
            r#"{
            PendingControllerStorageAcquisition {file:self.file.retain_acquisition(stage),peer:Some(self.peer),continuation:Some(self.continuation),phase:None,state:ControllerAcquisitionState::Fresh,entry_ready:self.entry_ready,}
        }"#,
        ) && same(
            source,
            "PendingControllerStoragePhase",
            "acquire",
            r#"{let mut pending=self.retain_acquisition(stage);pending.prepare()?;pending.require_checked()?;Ok(pending.move_checked())}"#,
        ) && same(
            source,
            "PendingControllerStorageAcquisition",
            "prepare",
            r#"{
            let requested=std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                ensure!(self.state==ControllerAcquisitionState::Fresh && self.peer.is_some() && self.continuation.is_some() && self.phase.is_none(),"controller_storage_acquisition_spent");
                self.state=ControllerAcquisitionState::Entered;
                ensure!(self.entry_ready,"controller_storage_continuation_refused");
                ensure!(!**self.continuation.as_ref().expect("actual retained continuation"),"controller_storage_phase_released");
                self.file.prepare()?;
                self.file.check_complete()?;
                self.file.check_peer_complete(self.peer.as_deref_mut().expect("actual retained Controller peer"),)?;
                self.file.require_checked()?;
                ensure!(self.peer.is_some() && self.continuation.is_some() && self.phase.is_none(),"controller_storage_acquisition_inputs_missing");
                let peer=self.peer.take().expect("prevalidated actual Controller peer");
                let continuation=self.continuation.take().expect("prevalidated actual continuation");
                let file=self.file.move_checked();
                self.phase=Some(CurrentControllerStoragePhase {file,peer:PeerFence::Retained(peer),continuation,});
                self.state=ControllerAcquisitionState::Assembled;
                self.phase.as_mut().expect("installed whole Controller phase").check()
            }));
            let owner_post=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||self.post_owner()));
            let peer_post=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||self.post_peer()));
            if !matches!(&requested,Ok(Ok(()))) || !matches!(&owner_post,Ok(Ok(()))) || !matches!(&peer_post,Ok(Ok(()))) {self.refuse();}
            settle_controller_acquisition_posts(requested,owner_post,peer_post)?;
            self.state=ControllerAcquisitionState::Checked;
            Ok(())
        }"#,
        ) && same(
            source,
            "PendingControllerStorageAcquisition",
            "prepare_counter",
            r#"{
            let requested=std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                ensure!(self.state==ControllerAcquisitionState::Fresh && self.phase.is_none(),"controller_storage_counter_preparation_spent");
                self.file.prepare_counter(counter)
            }));
            if !matches!(&requested,Ok(Ok(()))) {counter.refuse();self.refuse();}
            match requested {Err(panic)=>std::panic::resume_unwind(panic),Ok(result)=>result,}
        }"#,
        ) && same(
            source,
            "PendingControllerStorageAcquisition",
            "post_counter",
            r#"{
            let posted=std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                if let Some(phase)=&mut self.phase {phase.file.post_counter(counter)}else{self.file.post_counter(counter)}
            }));
            if !matches!(&posted,Ok(Ok(()))) {counter.refuse();self.refuse();}
            match posted {Err(panic)=>std::panic::resume_unwind(panic),Ok(result)=>result,}
        }"#,
        ) && same(
            source,
            "PendingControllerStorageAcquisition",
            "move_checked",
            r#"{
            if self.state!=ControllerAcquisitionState::Checked || self.phase.is_none(){self.refuse();panic!("prevalidated whole Controller phase required");}
            let phase=self.phase.take().expect("prevalidated whole Controller phase");self.state=ControllerAcquisitionState::Transferred;phase
        }"#,
        )
    }

    #[test]
    fn actual_controller_preparation_holds_stage_first_and_installs_whole_before_checks_and_all_posts()
     {
        let source = include_str!("initial.rs");
        assert!(preparation_shape(source));
        for (owner, name, from, to) in [
            (
                "PendingControllerStoragePhase",
                "retain_acquisition",
                "entry_ready : self . entry_ready",
                "entry_ready : true",
            ),
            (
                "PendingControllerStorageAcquisition",
                "prepare",
                "self . entry_ready",
                "true",
            ),
            (
                "PendingControllerStorageAcquisition",
                "prepare_counter",
                "self . file . prepare_counter (counter)",
                "foreign.prepare_counter(counter)",
            ),
            (
                "PendingControllerStorageAcquisition",
                "post_counter",
                "phase . file . post_counter (counter)",
                "Ok(())",
            ),
            (
                "PendingControllerStoragePhase",
                "retain_acquisition",
                "self . file . retain_acquisition (stage)",
                "foreign.retain_acquisition(stage)",
            ),
            (
                "PendingControllerStoragePhase",
                "acquire",
                "pending . prepare ()",
                "Ok(())",
            ),
            (
                "PendingControllerStorageAcquisition",
                "prepare",
                "self . file . check_complete ()",
                "Ok(())",
            ),
            (
                "PendingControllerStorageAcquisition",
                "prepare",
                "check_peer_complete",
                "post_controller_peer",
            ),
            (
                "PendingControllerStorageAcquisition",
                "prepare",
                "self . file . require_checked ()",
                "Ok(())",
            ),
            (
                "PendingControllerStorageAcquisition",
                "prepare",
                "self . post_owner ()",
                "Ok(())",
            ),
            (
                "PendingControllerStorageAcquisition",
                "prepare",
                "self . post_peer ()",
                "Ok(())",
            ),
            (
                "PendingControllerStorageAcquisition",
                "prepare",
                "self . state = ControllerAcquisitionState :: Checked ;",
                "",
            ),
            (
                "PendingControllerStorageAcquisition",
                "prepare",
                "PeerFence :: Retained (peer)",
                "PeerFence::Current(peer)",
            ),
            (
                "PendingControllerStorageAcquisition",
                "move_checked",
                "self . state != ControllerAcquisitionState :: Checked",
                "false",
            ),
        ] {
            let mut file = syn::parse_file(source).unwrap();
            let mut selected = 0;
            for item in &mut file.items {
                let syn::Item::Impl(item) = item else {
                    continue;
                };
                if !matches!(&*item.self_ty,syn::Type::Path(p)if p.path.segments.len()==1 && p.path.segments[0].ident==owner)
                {
                    continue;
                }
                for member in &mut item.items {
                    if let syn::ImplItem::Fn(f) = member
                        && f.sig.ident == name
                    {
                        selected += 1;
                        let text = f.block.to_token_stream().to_string();
                        assert_eq!(
                            text.matches(from).count(),
                            1,
                            "actual{owner}::{name} mutation"
                        );
                        f.block = syn::parse_str(&text.replacen(from, to, 1)).unwrap();
                    }
                }
            }
            assert_eq!(selected, 1);
            assert!(!preparation_shape(&file.to_token_stream().to_string()));
        }
    }

    fn captured_entry_shape(source: &str, physical: &str) -> bool {
        let controller = same(
            source,
            "InitialStorageContinuity",
            "retain_pending_current_controller",
            r#"{
            let entry_ready=self.ready;
            self.ready=false;
            let file=self.file.retain_pending_physical_phase();
            PendingControllerStoragePhase {file,peer:&mut self.peer,continuation:&mut self.ready,entry_ready,}
        }"#,
        ) && same(
            source,
            "InitialStorageContinuity",
            "begin_pending_current_controller",
            r#"{
            ensure!(self.ready,"controller_storage_continuation_refused");
            let captured=self.retain_pending_current_controller();
            captured.require_entry()?;
            Ok(captured)
        }"#,
        ) && same(
            source,
            "PendingControllerStoragePhase",
            "require_entry",
            r#"{
            ensure!(self.entry_ready,"controller_storage_continuation_refused");
            self.file.require_entry()
        }"#,
        );
        let file = same(
            physical,
            "FilePhaseDisposition",
            "retain",
            r#"{
            let active=*continuation; *continuation=false; Self {continuation,active,}
        }"#,
        ) && same(
            physical,
            "FilePhaseDisposition",
            "require_entry",
            r#"{
            ensure!(self.active,"retained_preparation_refused");Ok(())
        }"#,
        ) && same(
            physical,
            "PreparedFileContinuity",
            "retain_pending_initial_phase",
            r#"{
                let disposition=FilePhaseDisposition::retain(&mut self.valid);
                PendingPreparedFilePhase {
                    volume:&mut self.volume,selection:&self.selection,directory:&self.directory,
                    anchor:&self.anchor,file:&self.file,identity:&self.identity,layout:&self.layout,
                    process:self.process,thread:self.thread,disposition,
                }
            }"#,
        ) && same(
            physical,
            "PreparedFileContinuity",
            "begin_pending_initial_phase",
            r#"{
            let captured=self.retain_pending_initial_phase();captured.disposition.require_entry()?;Ok(captured)
        }"#,
        ) && same(
            physical,
            "PreparedFileContinuity",
            "begin_pending_physical_phase",
            r#"{
            let captured=self.retain_pending_physical_phase();captured.require_entry()?;Ok(captured)
        }"#,
        ) && same(
            physical,
            "PreparedFileContinuity",
            "retain_pending_physical_phase",
            r#"{
            PendingPhysicalFilePhase {inputs:self.retain_pending_initial_phase(),}
        }"#,
        ) && same(
            physical,
            "PendingPhysicalFilePhase",
            "require_entry",
            r#"{
            self.inputs.disposition.require_entry()
        }"#,
        );
        let physical_prepare = method(physical, "PendingPhysicalAcquisition", "prepare");
        let Some(syn::Stmt::Local(local)) = physical_prepare.block.stmts.first() else {
            return false;
        };
        let Some(init) = &local.init else {
            return false;
        };
        let syn::Expr::Call(catch) = &*init.expr else {
            return false;
        };
        let Some(syn::Expr::Call(safe)) = catch.args.first() else {
            return false;
        };
        let Some(syn::Expr::Closure(closure)) = safe.args.first() else {
            return false;
        };
        let syn::Expr::Block(body) = &*closure.body else {
            return false;
        };
        let expected: syn::Block = syn::parse_quote!({
            ensure!(
                self.state == PhysicalAcquisitionState::Fresh
                    && self.inputs.is_some()
                    && self.phase.is_none(),
                "retained_physical_acquisition_spent"
            );
            self.state = PhysicalAcquisitionState::Entered;
            self.inputs
                .as_ref()
                .expect("actual retained physical inputs")
                .disposition
                .require_entry()?;
            self.inputs
                .as_ref()
                .expect("actual retained physical inputs")
                .disposition
                .check()?;
            self.volume.prepare()?;
        });
        controller
            && file
            && body.block.stmts.len() >= expected.stmts.len()
            && body.block.stmts[..expected.stmts.len()]
                .iter()
                .zip(&expected.stmts)
                .all(|(a, b)| a.to_token_stream().to_string() == b.to_token_stream().to_string())
    }

    #[test]
    fn actual_input_capture_retains_both_prior_readiness_states_and_refuses_before_physical_work() {
        let source = include_str!("initial.rs");
        let physical = include_str!("preparation/continuity.rs");
        assert!(captured_entry_shape(source, physical));
        for (is_file, owner, name, from, to) in [
            (
                true,
                "PreparedFileContinuity",
                "retain_pending_initial_phase",
                "let disposition =",
                "self.valid=true;let disposition =",
            ),
            (
                true,
                "PreparedFileContinuity",
                "retain_pending_initial_phase",
                "FilePhaseDisposition :: retain (& mut self . valid)",
                "{let mut foreign=true; FilePhaseDisposition::retain(&mut foreign)}",
            ),
            (
                true,
                "PreparedFileContinuity",
                "retain_pending_initial_phase",
                "identity : & self . identity",
                "identity : foreign.identity",
            ),
            (
                false,
                "InitialStorageContinuity",
                "retain_pending_current_controller",
                "let entry_ready = self . ready ;",
                "let entry_ready = true ;",
            ),
            (
                false,
                "InitialStorageContinuity",
                "retain_pending_current_controller",
                "self . ready = false ;",
                "",
            ),
            (
                false,
                "InitialStorageContinuity",
                "begin_pending_current_controller",
                "ensure ! (self . ready , \"controller_storage_continuation_refused\") ;",
                "",
            ),
            (
                false,
                "InitialStorageContinuity",
                "begin_pending_current_controller",
                "captured . require_entry () ? ;",
                "",
            ),
            (
                false,
                "PendingControllerStoragePhase",
                "require_entry",
                "self . entry_ready",
                "true",
            ),
            (
                false,
                "PendingControllerStoragePhase",
                "require_entry",
                "self . file . require_entry ()",
                "Ok(())",
            ),
            (
                true,
                "FilePhaseDisposition",
                "retain",
                "let active = * continuation ;",
                "let active = true ;",
            ),
            (
                true,
                "FilePhaseDisposition",
                "retain",
                "* continuation = false ;",
                "",
            ),
            (
                true,
                "FilePhaseDisposition",
                "require_entry",
                "self . active",
                "true",
            ),
            (
                true,
                "PreparedFileContinuity",
                "begin_pending_initial_phase",
                "captured . disposition . require_entry () ? ;",
                "",
            ),
            (
                true,
                "PreparedFileContinuity",
                "begin_pending_physical_phase",
                "captured . require_entry () ? ;",
                "",
            ),
            (
                true,
                "PendingPhysicalFilePhase",
                "require_entry",
                "self . inputs . disposition . require_entry ()",
                "Ok(())",
            ),
            (
                true,
                "PendingPhysicalAcquisition",
                "prepare",
                ". disposition . require_entry () ? ;",
                ". disposition . check () ? ;",
            ),
        ] {
            let mut file = syn::parse_file(if is_file { physical } else { source }).unwrap();
            let mut targets = 0;
            for item in &mut file.items {
                let syn::Item::Impl(item) = item else {
                    continue;
                };
                if !matches!(&*item.self_ty,syn::Type::Path(p)if p.path.segments.last().is_some_and(|s|s.ident==owner))
                {
                    continue;
                }
                for member in &mut item.items {
                    if let syn::ImplItem::Fn(f) = member
                        && f.sig.ident == name
                    {
                        targets += 1;
                        let text = f.block.to_token_stream().to_string();
                        assert_eq!(text.matches(from).count(), 1, "actual{owner}::{name}");
                        f.block = syn::parse_str(&text.replacen(from, to, 1)).unwrap();
                    }
                }
            }
            assert_eq!(targets, 1);
            let changed = file.to_token_stream().to_string();
            assert!(!if is_file {
                captured_entry_shape(source, &changed)
            } else {
                captured_entry_shape(&changed, physical)
            });
        }
    }

    fn negative_and_posts(source: &str, physical: &str) -> bool {
        same(
            source,
            "PendingControllerStorageAcquisition",
            "refuse",
            r#"{
            self.state=ControllerAcquisitionState::Refused;
            self.file.refuse();
            if let Some(peer)=self.peer.as_deref_mut(){peer.refuse();}
            if let Some(continuation)=self.continuation.as_deref_mut(){*continuation=false;}
            if let Some(phase)=&mut self.phase {phase.refuse();phase.file.refuse_retained_resources();}
        }"#,
        ) && same(
            source,
            "PendingControllerStorageAcquisition",
            "drop",
            r#"{if self.state!=ControllerAcquisitionState::Transferred{self.refuse();}}"#,
        ) && same(
            physical,
            "CurrentPhysicalFilePhase",
            "refuse_retained_resources",
            r#"{self.inner.disposition.refuse();self.inner.phase.refuse();}"#,
        ) && same(
            source,
            "PendingControllerStorageAcquisition",
            "post_owner",
            r#"{
            let posted=std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                if let Some(phase)=&mut self.phase {phase.file.post_retained_owner()}else{self.file.post_owner()}
            }));
            if !matches!(&posted,Ok(Ok(()))){self.refuse();}
            match posted {Err(panic)=>std::panic::resume_unwind(panic),Ok(result)=>result,}
        }"#,
        ) && same(
            source,
            "PendingControllerStorageAcquisition",
            "post_peer",
            r#"{
            let posted=std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                if let Some(phase)=&mut self.phase {
                    let PeerFence::Retained(peer)=&mut phase.peer else {anyhow::bail!("controller_storage_retained_peer_required");};
                    phase.file.post_controller_peer(peer)
                }else {
                    let peer=self.peer.as_deref_mut().ok_or_else(||anyhow::anyhow!("controller_storage_peer_missing"))?;
                    self.file.post_controller_peer(peer)
                }
            }));
            if !matches!(&posted,Ok(Ok(()))){self.refuse();}
            match posted {Err(panic)=>std::panic::resume_unwind(panic),Ok(result)=>result,}
        }"#,
        )
    }

    fn fixed_adapters(physical: &str, volume: &str) -> bool {
        same(
            physical,
            "PendingPhysicalAcquisition",
            "check_complete",
            r#"{let checked=(||{self.require_checked()?;self.phase.as_mut().expect("checked actual physical phase").check()})();if checked.is_err(){self.refuse();}checked}"#,
        ) && same(
            physical,
            "PendingPhysicalAcquisition",
            "check_peer_complete",
            r#"{
            let checked=(|| {self.require_checked()?;peer.check_retained_identity(self.phase.as_mut().expect("checked actual physical phase").controller_stage_after_check()?,)})();
            if checked.is_err(){peer.refuse();self.refuse();}checked
        }"#,
        ) && same(
            physical,
            "PendingPhysicalAcquisition",
            "post_controller_peer",
            r#"{
            let posted=std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                if let Some(phase)=&mut self.phase {phase.post_controller_peer(peer)}else{self.volume.post_controller_peer(peer)}
            }));
            if !matches!(&posted,Ok(Ok(()))) {peer.refuse();self.refuse();}
            match posted {Err(panic)=>std::panic::resume_unwind(panic),Ok(result)=>result,}
        }"#,
        ) && same(
            physical,
            "CurrentPhysicalFilePhase",
            "post_counter",
            r#"{self.inner.phase.post_counter(counter)}"#,
        ) && same(
            physical,
            "CurrentPhysicalFilePhase",
            "post_retained_owner",
            r#"{self.inner.phase.post_retained_owner()}"#,
        ) && same(
            physical,
            "CurrentPhysicalFilePhase",
            "post_controller_peer",
            r#"{self.inner.phase.post_controller_peer(peer)}"#,
        ) && same(
            volume,
            "CurrentVolumePhase",
            "post_controller_peer",
            r#"{
            let posted=std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {peer.check_retained_identity(&mut self.reader.stage)}));
            if !matches!(&posted,Ok(Ok(()))){peer.refuse();self.refuse();}
            match posted{Err(panic)=>std::panic::resume_unwind(panic),Ok(result)=>result,}
        }"#,
        ) && same(
            volume,
            "PendingCurrentVolume",
            "post_controller_peer",
            r#"{
            let posted=std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                if let Some(phase)=&mut self.phase {phase.post_controller_peer(peer)}
                else if let Some(reader)=&mut self.request.reader {peer.check_retained_identity(&mut reader.stage)}
                else {peer.check_retained_identity(self.request.stage.as_mut().ok_or_else(||anyhow::anyhow!("storage_native_input_stage_missing"))?,)}
            }));
            if !matches!(&posted,Ok(Ok(()))){peer.refuse();self.refuse();}
            match posted{Err(panic)=>std::panic::resume_unwind(panic),Ok(result)=>result,}
        }"#,
        )
    }

    #[test]
    fn actual_controller_fixed_adapters_keep_positive_guards_separate_from_owed_peer_posts() {
        let physical = include_str!("preparation/continuity.rs");
        let volume = include_str!("native_volume.rs");
        assert!(fixed_adapters(physical, volume));
        for (in_volume, owner, name, from, to) in [
            (
                false,
                "PendingPhysicalAcquisition",
                "post_controller_peer",
                "self . volume . post_controller_peer (peer)",
                "Ok(())",
            ),
            (
                false,
                "CurrentPhysicalFilePhase",
                "post_counter",
                "self . inner . phase . post_counter (counter)",
                "Ok(())",
            ),
            (
                false,
                "PendingPhysicalAcquisition",
                "check_peer_complete",
                "controller_stage_after_check",
                "controller_stage",
            ),
            (
                false,
                "PendingPhysicalAcquisition",
                "check_complete",
                "self . require_checked ()",
                "Ok(())",
            ),
            (
                false,
                "CurrentPhysicalFilePhase",
                "post_retained_owner",
                "self . inner . phase . post_retained_owner ()",
                "Ok(())",
            ),
            (
                true,
                "CurrentVolumePhase",
                "post_controller_peer",
                "& mut self . reader . stage",
                "unrelated_stage",
            ),
            (
                true,
                "CurrentVolumePhase",
                "post_controller_peer",
                "peer . refuse () ;",
                "",
            ),
            (
                true,
                "PendingCurrentVolume",
                "post_controller_peer",
                "self . request . reader",
                "foreign.reader",
            ),
            (
                true,
                "PendingCurrentVolume",
                "post_controller_peer",
                "self . request . stage",
                "foreign.stage",
            ),
            (
                true,
                "PendingCurrentVolume",
                "post_controller_peer",
                "self . refuse () ;",
                "",
            ),
        ] {
            let mut file = syn::parse_file(if in_volume { volume } else { physical }).unwrap();
            let mut selected = 0;
            for item in &mut file.items {
                let syn::Item::Impl(item) = item else {
                    continue;
                };
                if !matches!(&*item.self_ty,syn::Type::Path(p)if p.path.segments.len()==1 && p.path.segments[0].ident==owner)
                {
                    continue;
                }
                for member in &mut item.items {
                    if let syn::ImplItem::Fn(f) = member
                        && f.sig.ident == name
                    {
                        selected += 1;
                        let text = f.block.to_token_stream().to_string();
                        assert_eq!(
                            text.matches(from).count(),
                            1,
                            "actual{owner}::{name} mutation"
                        );
                        f.block = syn::parse_str(&text.replacen(from, to, 1)).unwrap();
                    }
                }
            }
            assert_eq!(selected, 1);
            let changed = file.to_token_stream().to_string();
            assert!(!fixed_adapters(
                if in_volume { physical } else { &changed },
                if in_volume { &changed } else { volume }
            ));
        }
    }

    #[test]
    fn actual_controller_negative_dispatch_reaches_moved_volume_and_independent_posts_without_file_guards()
     {
        let source = include_str!("initial.rs");
        let physical = include_str!("preparation/continuity.rs");
        assert!(negative_and_posts(source, physical));
        for (in_physical, owner, name, from, to) in [
            (
                false,
                "PendingControllerStorageAcquisition",
                "refuse",
                "phase . file . refuse_retained_resources () ;",
                "",
            ),
            (
                false,
                "PendingControllerStorageAcquisition",
                "refuse",
                "self . file . refuse () ;",
                "",
            ),
            (
                false,
                "PendingControllerStorageAcquisition",
                "refuse",
                "peer . refuse () ;",
                "",
            ),
            (
                false,
                "PendingControllerStorageAcquisition",
                "drop",
                "self . refuse () ;",
                "",
            ),
            (
                false,
                "PendingControllerStorageAcquisition",
                "post_owner",
                "phase . file . post_retained_owner ()",
                "Ok(())",
            ),
            (
                false,
                "PendingControllerStorageAcquisition",
                "post_peer",
                "phase . file . post_controller_peer (peer)",
                "Ok(())",
            ),
            (
                false,
                "PendingControllerStorageAcquisition",
                "post_peer",
                r#"let PeerFence :: Retained (peer) = & mut phase . peer else { anyhow :: bail ! ("controller_storage_retained_peer_required") ; } ;"#,
                r#"let PeerFence::Current(peer)=&mut phase.peer else {anyhow::bail!("wrong");};"#,
            ),
            (
                true,
                "CurrentPhysicalFilePhase",
                "refuse_retained_resources",
                "self . inner . phase . refuse () ;",
                "",
            ),
        ] {
            let mut file = syn::parse_file(if in_physical { physical } else { source }).unwrap();
            let mut selected = 0;
            for item in &mut file.items {
                let syn::Item::Impl(item) = item else {
                    continue;
                };
                if !matches!(&*item.self_ty,syn::Type::Path(p)if p.path.segments.len()==1 && p.path.segments[0].ident==owner)
                {
                    continue;
                }
                for member in &mut item.items {
                    if let syn::ImplItem::Fn(f) = member
                        && f.sig.ident == name
                    {
                        selected += 1;
                        let text = f.block.to_token_stream().to_string();
                        assert_eq!(
                            text.matches(from).count(),
                            1,
                            "actual{owner}::{name} mutation"
                        );
                        f.block = syn::parse_str(&text.replacen(from, to, 1)).unwrap();
                    }
                }
            }
            assert_eq!(selected, 1);
            let changed = file.to_token_stream().to_string();
            assert!(!negative_and_posts(
                if in_physical { source } else { &changed },
                if in_physical { &changed } else { physical }
            ));
        }
    }

    #[test]
    fn actual_controller_parent_settlement_preserves_first_error_and_unwind_after_all_results_exist()
     {
        #[derive(Debug)]
        struct Primary(std::sync::Arc<()>);
        impl std::fmt::Display for Primary {
            fn fmt(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                panic!("foreign formatting forbidden")
            }
        }
        impl std::error::Error for Primary {}
        let identity = std::sync::Arc::new(());
        let primary = anyhow::Error::new(Primary(identity.clone()));
        let result = super::settle_controller_acquisition_posts(
            Ok(Err(primary)),
            Err(Box::new(41u32)),
            Ok(Err(anyhow::anyhow!("later peer refused"))),
        );
        assert!(std::sync::Arc::ptr_eq(
            &result.unwrap_err().downcast_ref::<Primary>().unwrap().0,
            &identity
        ));
        let raised = std::panic::catch_unwind(|| {
            super::settle_controller_acquisition_posts(
                Err(Box::new(43u32)),
                Err(Box::new(47u32)),
                Ok(Ok(())),
            )
        });
        assert_eq!(*raised.unwrap_err().downcast::<u32>().unwrap(), 43);
        assert!(
            super::settle_controller_acquisition_posts(Ok(Ok(())), Ok(Ok(())), Ok(Ok(()))).is_ok()
        );
        // Every position can be the only failure. Later typed errors or
        // panics also cannot replace the first actual failure/payload.
        for first in 0..3 {
            for panic in [false, true] {
                for later_kind in 0..3 {
                    let mut results: [std::thread::Result<anyhow::Result<()>>; 3] =
                        std::array::from_fn(|_| Ok(Ok(())));
                    let error = anyhow::Error::new(Primary(identity.clone()));
                    let error_pointer = error.downcast_ref::<Primary>().unwrap() as *const Primary;
                    let payload = Box::new(59_u32);
                    let panic_pointer = &*payload as *const u32;
                    results[first] = if panic { Err(payload) } else { Ok(Err(error)) };
                    for later in results.iter_mut().skip(first + 1) {
                        *later = match later_kind {
                            0 => Ok(Ok(())),
                            1 => Ok(Err(anyhow::anyhow!("later refused"))),
                            _ => Err(Box::new(61_u32)),
                        };
                    }
                    let [requested, owner, peer] = results;
                    let actual = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        super::settle_controller_acquisition_posts(requested, owner, peer)
                    }));
                    if panic {
                        let Err(payload) = actual else {
                            panic!("first actual parent panic required");
                        };
                        assert_eq!(
                            payload.downcast_ref::<u32>().unwrap() as *const u32,
                            panic_pointer
                        );
                    } else {
                        let error = actual
                            .expect("earlier typed error cannot be displaced")
                            .unwrap_err();
                        assert_eq!(
                            error.downcast_ref::<Primary>().unwrap() as *const Primary,
                            error_pointer
                        );
                    }
                }
            }
        }
    }

    fn source_post_signature(method: &syn::ImplItemFn) -> bool {
        let inputs = method.sig.inputs.iter().collect::<Vec<_>>();
        let [syn::FnArg::Receiver(receiver), syn::FnArg::Typed(input)] = inputs.as_slice() else {
            return false;
        };
        if receiver.reference.is_none() || receiver.mutability.is_none() {
            return false;
        }
        let syn::Type::Reference(reference) = &*input.ty else {
            return false;
        };
        if reference.mutability.is_none() {
            return false;
        }
        let syn::Type::Path(path) = &*reference.elem else {
            return false;
        };
        let Some(last) = path.path.segments.last() else {
            return false;
        };
        if last.ident != "ScheduledBackupSourcePostLoan" {
            return false;
        }
        let syn::PathArguments::AngleBracketed(arguments) = &last.arguments else {
            return false;
        };
        arguments.args.len() == 4
            && arguments
                .args
                .iter()
                .all(|arg| matches!(arg, syn::GenericArgument::Lifetime(_)))
    }

    #[test]
    fn retained_backup_source_posts_keep_actual_partial_stages_and_primary_errors() {
        let source = include_str!("initial.rs");
        let native_volume = include_str!("native_volume.rs");
        let physical = include_str!("preparation/continuity.rs");
        for (source, owner, expected) in [
            (
                native_volume,
                "PendingCurrentVolume",
                r#"{
        let posted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if let Some(phase) = &mut self.phase {
                phase.post_scheduled_backup_source(source_post)
            } else if let Some(reader) = &mut self.request.reader {
                source_post.post(&mut reader.stage)
            } else {
                let stage = self.request.stage.as_mut()
                    .ok_or_else(|| anyhow::anyhow!("storage_native_input_stage_missing"))?;
                source_post.post(stage)
            }
        }));
        if !matches!(&posted, Ok(Ok(()))) {
            source_post.refuse();
            self.refuse();
        }
        match posted {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }"#,
            ),
            (
                native_volume,
                "CurrentVolumePhase",
                r#"{
        let posted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            source_post.post(&mut self.reader.stage)
        }));
        if !matches!(&posted, Ok(Ok(()))) {
            source_post.refuse();
            self.refuse();
        }
        match posted {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }"#,
            ),
            (
                physical,
                "PendingPhysicalAcquisition",
                r#"{
        let posted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if let Some(phase) = &mut self.phase {
                phase.inner.phase.post_scheduled_backup_source(source_post)
            } else {
                self.volume.post_scheduled_backup_source(source_post)
            }
        }));
        if !matches!(&posted, Ok(Ok(()))) {
            source_post.refuse();
            self.refuse();
        }
        match posted {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }"#,
            ),
            (
                physical,
                "CurrentPhysicalFilePhase",
                r#"{ self.inner.phase.post_scheduled_backup_source(source_post) }"#,
            ),
            (
                source,
                "PendingControllerStorageAcquisition",
                r#"{
        let posted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if let Some(phase) = &mut self.phase {
                phase.file.post_scheduled_backup_source(source_post)
            } else {
                self.file.post_scheduled_backup_source(source_post)
            }
        }));
        if !matches!(&posted, Ok(Ok(()))) {
            source_post.refuse();
            self.refuse();
        }
        match posted {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }"#,
            ),
        ] {
            assert!(same(
                source,
                owner,
                "post_scheduled_backup_source",
                expected
            ));
            let actual = method(source, owner, "post_scheduled_backup_source");
            assert!(source_post_signature(&actual));
            let mut bad_signature = actual.clone();
            let syn::FnArg::Typed(input) = &mut bad_signature.sig.inputs[1] else {
                unreachable!()
            };
            let syn::Type::Reference(reference) = &mut *input.ty else {
                unreachable!()
            };
            let syn::Type::Path(path) = &mut *reference.elem else {
                unreachable!()
            };
            let syn::PathArguments::AngleBracketed(arguments) =
                &mut path.path.segments.last_mut().unwrap().arguments
            else {
                unreachable!()
            };
            *arguments.args.last_mut().unwrap() =
                syn::GenericArgument::Const(syn::parse_quote!('_'));
            assert!(!source_post_signature(&bad_signature));

            let rejects = |changed: syn::Block| {
                let mut file = syn::parse_file(source).unwrap();
                let mut count = 0;
                for item in &mut file.items {
                    let syn::Item::Impl(item) = item else {
                        continue;
                    };
                    if !matches!(&*item.self_ty,syn::Type::Path(p) if p.path.segments.len()==1 && p.path.segments[0].ident==owner)
                    {
                        continue;
                    }
                    for member in &mut item.items {
                        if let syn::ImplItem::Fn(f) = member
                            && f.sig.ident == "post_scheduled_backup_source"
                        {
                            f.block = changed.clone();
                            count += 1;
                        }
                    }
                }
                assert_eq!(count, 1);
                !same(
                    &file.to_token_stream().to_string(),
                    owner,
                    "post_scheduled_backup_source",
                    expected,
                )
            };
            // The actual matcher must reject both a deleted dispatch and a
            // forged replacement stage, without constructing any native owner.
            assert!(rejects(syn::parse_quote!({ Ok(()) })));
            assert!(rejects(syn::parse_quote!({
                source_post.post(&mut foreign_stage)
            })));
            if owner != "CurrentPhysicalFilePhase" {
                for (from, to) in [
                    ("source_post . refuse () ;", ""),
                    ("self . refuse () ;", ""),
                    ("std :: panic :: resume_unwind (panic)", "Ok(())"),
                ] {
                    let text = actual.block.to_token_stream().to_string();
                    assert_eq!(
                        text.matches(from).count(),
                        1,
                        "actual {owner}::{from} target"
                    );
                    assert!(rejects(
                        syn::parse_str(&text.replacen(from, to, 1)).unwrap()
                    ));
                }
            }
        }
    }
}
