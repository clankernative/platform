//! Preserve the actual authenticated channel/handles across KNOWN initial
//! completion. Historical grants remain identity DATA, never later permission.
//! Each new phase exchanges fresh signed stages on that SAME retained socket.

use super::super::{RestoredCurrentPeerPort, RestoredPeerTail};
use super::{AuthenticatedAppFirstHolder, AuthenticatedControllerFirstHolder};
use crate::security_epoch::native_enrollment::storage_peer_wire::{
    CurrentExchange, StageStatement,
};
#[cfg(target_os = "linux")]
use crate::security_epoch::native_enrollment::{
    channel::Channel,
    protocol,
    storage_peer_native::{Peer, PeerAnchor},
    storage_peer_wire::Body,
};
use crate::security_epoch::{
    AppFileContinuity, PreparedFileProjection,
    native_clock::{NativeAcquisition, PendingNativeNarrow, STORAGE_BOOTSTRAP_LIMIT},
    native_enrollment::{
        EnrolledRoleStage, NativeRole, SameEnrolledOwner, StoragePeerPurpose, StoragePeerRequest,
    },
};
use anyhow::{Result, ensure};
use day2_capabilities::Digest;

/// Local socket replay/disposition state only, not a distributed permit
/// journal, storage authority, P3 proof or native owner constructor.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Disposition {
    Ready(u64),
    Pending(u64),
    Busy(u64),
    Refused,
}

impl Disposition {
    fn notify(&mut self) -> Result<u64> {
        let sequence = self.begin()?;
        *self = Self::Pending(sequence);
        Ok(sequence)
    }

    fn begin_notified(&mut self, sequence: u64) -> Result<()> {
        if *self != Self::Pending(sequence) {
            self.refuse();
            anyhow::bail!("storage_peer_notification_changed_or_spent");
        }
        *self = Self::Busy(sequence);
        Ok(())
    }

    fn begin(&mut self) -> Result<u64> {
        let Self::Ready(previous) = *self else {
            anyhow::bail!("storage_peer_continuation_busy_or_refused");
        };
        let Some(sequence) = previous.checked_add(1) else {
            self.refuse();
            anyhow::bail!("storage_peer_sequence_exhausted");
        };
        *self = Self::Busy(sequence);
        Ok(sequence)
    }

    fn check(&self, sequence: u64) -> Result<()> {
        ensure!(
            *self == Self::Busy(sequence),
            "storage_peer_current_phase_refused"
        );
        Ok(())
    }

    fn complete(&mut self, sequence: u64) -> Result<()> {
        self.check(sequence)?;
        *self = Self::Ready(sequence);
        Ok(())
    }

    fn refuse(&mut self) {
        *self = Self::Refused;
    }
}

/// Closed provenance of the single operational cursor, never request permission.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ConnectionOrigin {
    Initial,
    RestoredFirst,
    RestoredCurrent,
}

impl ConnectionOrigin {
    fn require_purpose(self, purpose: StoragePeerPurpose) -> Result<()> {
        ensure!(
            self == Self::Initial
                || matches!(
                    purpose,
                    StoragePeerPurpose::CurrentServing | StoragePeerPurpose::AdminRead
                ),
            "restore_current_initial_purpose_refused"
        );
        Ok(())
    }

    fn require_interval(
        self,
        current: &super::super::storage_peer_wire::OriginalInterval,
        previous: &super::super::storage_peer_wire::OriginalInterval,
    ) -> Result<()> {
        if self == Self::RestoredFirst {
            current.require_later_request(previous)
        } else {
            current.require_request_continuity(previous)
        }
    }
}

struct RetainedPeer {
    same: SameEnrolledOwner,
    local: StageStatement,
    initial: Digest,
    last_local_request: super::super::storage_peer_wire::OriginalInterval,
    last_remote_request: super::super::storage_peer_wire::OriginalInterval,
    disposition: Disposition,
    origin: ConnectionOrigin,
    #[cfg(target_os = "linux")]
    peer: PeerAnchor,
    #[cfg(target_os = "linux")]
    channel: Channel,
}

pub(crate) struct AppHolderPeerContinuity {
    owner: RetainedPeer,
    projection: PreparedFileProjection,
    first_holder: crate::security_epoch::kernel::Holder,
}

pub(crate) struct ControllerHolderPeerContinuity {
    owner: RetainedPeer,
    projection: PreparedFileProjection,
    first_holder: crate::security_epoch::kernel::Holder,
    identity_attempt: Option<RetainedPeerIdentityAttempt>,
}

/// Actual attempted child only. No peer/stage getter or native permission.
struct RetainedPeerIdentityAttempt {
    narrow: PendingNativeNarrow,
    child: Option<NativeAcquisition>,
    checked: bool,
}

impl RetainedPeerIdentityAttempt {
    fn empty() -> Self {
        Self {
            narrow: PendingNativeNarrow::empty(),
            child: None,
            checked: false,
        }
    }

    fn refuse(&mut self) {
        self.checked = false;
        self.narrow.refuse();
        if let Some(child) = &mut self.child {
            child.refuse();
        }
    }
}

impl Drop for RetainedPeerIdentityAttempt {
    fn drop(&mut self) {
        if !self.checked {
            self.refuse();
        }
    }
}

const _: () = {
    macro_rules! assert_not_impl {
        ($owner:ty, $bound:path) => {{
            trait Ambiguous<A> {
                fn check() {}
            }
            impl<T: ?Sized> Ambiguous<()> for T {}
            impl<T: ?Sized + $bound> Ambiguous<u8> for T {}
            let _ = <$owner as Ambiguous<_>>::check;
        }};
    }
    assert_not_impl!(RetainedPeerIdentityAttempt, Clone);
    assert_not_impl!(RetainedPeerIdentityAttempt, Copy);
    assert_not_impl!(RetainedPeerIdentityAttempt, Default);
    assert_not_impl!(RetainedPeerIdentityAttempt, std::fmt::Debug);
    assert_not_impl!(RetainedPeerIdentityAttempt, serde::Serialize);
    assert_not_impl!(RetainedPeerIdentityAttempt, serde::Deserialize<'static>);
    assert_not_impl!(RetainedPeerIdentityAttempt, Send);
    assert_not_impl!(RetainedPeerIdentityAttempt, Sync);
    assert_not_impl!(RetainedPeerIdentityAttempt, AsRef<NativeAcquisition>);
    assert_not_impl!(
        RetainedPeerIdentityAttempt,
        std::borrow::Borrow<NativeAcquisition>
    );
    assert_not_impl!(AppCurrentExchangeStart<'static>, Clone);
    assert_not_impl!(AppCurrentExchangeStart<'static>, Copy);
    assert_not_impl!(AppCurrentExchangeStart<'static>, Default);
    assert_not_impl!(AppCurrentExchangeStart<'static>, std::fmt::Debug);
    assert_not_impl!(AppCurrentExchangeStart<'static>, Send);
    assert_not_impl!(AppCurrentExchangeStart<'static>, Sync);
    assert_not_impl!(AppCurrentExchangeStart<'static>, serde::Serialize);
    assert_not_impl!(
        AppCurrentExchangeStart<'static>,
        serde::Deserialize<'static>
    );
    assert_not_impl!(AppCurrentExchangeStart<'static>, std::os::fd::AsFd);
    assert_not_impl!(AppCurrentExchangeStart<'static>, std::os::fd::AsRawFd);
    assert_not_impl!(AppCurrentExchangeStart<'static>, std::os::fd::IntoRawFd);
    assert_not_impl!(AppCurrentExchangeStart<'static>, std::os::fd::FromRawFd);
    assert_not_impl!(AppCurrentExchangeStart<'static>, std::ops::Deref);
    assert_not_impl!(AppCurrentExchangeStart<'static>, AsRef<std::fs::File>);
    assert_not_impl!(
        AppCurrentExchangeStart<'static>,
        std::borrow::Borrow<std::fs::File>
    );
    assert_not_impl!(FrozenBackupAppDisposed, Clone);
    assert_not_impl!(FrozenBackupAppDisposed, Copy);
    assert_not_impl!(FrozenBackupAppDisposed, Default);
    assert_not_impl!(FrozenBackupAppDisposed, std::fmt::Debug);
    assert_not_impl!(FrozenBackupAppDisposed, Send);
    assert_not_impl!(FrozenBackupAppDisposed, Sync);
    assert_not_impl!(FrozenBackupAppDisposed, std::ops::Deref);
    assert_not_impl!(FrozenBackupAppDisposed, std::os::fd::AsFd);
    assert_not_impl!(FrozenBackupAppDisposed, std::os::fd::AsRawFd);
    assert_not_impl!(FrozenBackupAppDisposed, std::os::fd::IntoRawFd);
    assert_not_impl!(FrozenBackupAppDisposed, AsRef<std::fs::File>);
    assert_not_impl!(FrozenBackupAppDisposed, serde::Serialize);
    assert_not_impl!(FrozenBackupAppDisposed, serde::Deserialize<'static>);
    assert_not_impl!(AppDisposedSigningLoan<'static>, Clone);
    assert_not_impl!(AppDisposedSigningLoan<'static>, Copy);
    assert_not_impl!(AppDisposedSigningLoan<'static>, Default);
    assert_not_impl!(AppDisposedSigningLoan<'static>, std::fmt::Debug);
    assert_not_impl!(AppDisposedSigningLoan<'static>, Send);
    assert_not_impl!(AppDisposedSigningLoan<'static>, Sync);
    assert_not_impl!(AppDisposedSigningLoan<'static>, std::ops::Deref);
    assert_not_impl!(AppDisposedSigningLoan<'static>, std::os::fd::AsFd);
    assert_not_impl!(AppDisposedSigningLoan<'static>, std::os::fd::AsRawFd);
    assert_not_impl!(AppDisposedSigningLoan<'static>, std::os::fd::IntoRawFd);
    assert_not_impl!(AppDisposedSigningLoan<'static>, AsRef<std::fs::File>);
    assert_not_impl!(AppDisposedSigningLoan<'static>, serde::Serialize);
    assert_not_impl!(AppDisposedSigningLoan<'static>, serde::Deserialize<'static>);
};

/// A single sent wakeup and the same retained peer. No role, clock, file or
/// action permission is live while this waits for signed readiness DATA.
pub(crate) struct PendingAppCurrentPeer<'peer> {
    owner: PeerPhaseOwner<'peer>,
    sequence: u64,
}

/// Queued notification DATA only. The actual retained peer, fresh role and
/// original Ready transcript must still be joined before any current phase.
pub(crate) struct QueuedAppCurrentPeer {
    initial: Digest,
    sequence: u64,
}

/// The actual Controller stage and channel stay bound to this readiness
/// transcript while its caller acquires the physical/provider phase.
pub(crate) struct ControllerCurrentRendezvous<'peer> {
    owner: PeerPhaseOwner<'peer>,
    acquisition: NativeAcquisition,
    local: StageStatement,
    sequence: u64,
    nonce: Digest,
    purpose: StoragePeerPurpose,
}

/// Identity/channel phase only. This owns no active file, P3, epoch, writer,
/// original human phase or consumer permission. The real narrowed acquisition
/// remains bound to the exact initial stage domain/origin and signed grant.
/// Each check requires that SAME actual stage as a temporary borrow, so the
/// physical/provider owner can run its own checks without aliased borrows.
/// The storage composite must
/// retain/recheck all those other owners around every use of this same stage.
pub(crate) struct CurrentStoragePeerPhase<'peer> {
    owner: PeerPhaseOwner<'peer>,
    acquisition: NativeAcquisition,
    local: StageStatement,
    exchange: CurrentExchange,
    remote_request: super::super::storage_peer_wire::OriginalInterval,
    completion: Completion,
    // Exact authenticated Controller body, retained for the later fixed ACK.
    // Neither parsed body nor completion DATA can create a disposal owner.
    backup_stopped: Option<super::super::storage_peer_wire::Message>,
    stopped: Option<super::super::AuthorityStopData>,
    fence: Option<crate::security_epoch::firestore::ReservationConfirmation>,
    #[cfg(target_os = "linux")]
    peer: Peer,
}

/// Privately prepared terminal DATA, never a Source/hold/retirement permit.
/// The real packet stays opaque and there is deliberately no sender yet.
pub(in crate::security_epoch) struct FrozenBackupAppDisposed {
    #[cfg(target_os = "linux")]
    native: super::super::channel::FrozenBackupAppDisposedPacket,
    last_local_request: super::super::storage_peer_wire::OriginalInterval,
    last_remote_request: super::super::storage_peer_wire::OriginalInterval,
    sequence: u64,
    local: std::marker::PhantomData<std::rc::Rc<()>>,
}

/// Only the concrete same-phase factory below lends this fixed key operation.
/// Retained authenticated message and peer, not a caller body/digest, select it.
pub(in crate::security_epoch::native_enrollment) struct AppDisposedSigningLoan<'phase> {
    local: &'phase StageStatement,
    exchange: &'phase CurrentExchange,
    stopped: &'phase super::super::storage_peer_wire::Message,
    acquisition: &'phase mut NativeAcquisition,
    #[cfg(target_os = "linux")]
    peer: &'phase mut Peer,
    attempted: bool,
}

impl AppDisposedSigningLoan<'_> {
    pub(in crate::security_epoch::native_enrollment) fn begin_signing(&mut self) -> Result<()> {
        if std::mem::replace(&mut self.attempted, true) {
            self.refuse();
            anyhow::bail!("backup_app_disposal_signing_spent");
        }
        Ok(())
    }

    pub(in crate::security_epoch::native_enrollment) fn check(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<()> {
        let result = (|| {
            ensure!(
                self.attempted
                    && self.local.stage.data.role == NativeRole::AppHost
                    && self.exchange.request.purpose() == StoragePeerPurpose::ScheduledBackupSource,
                "backup_app_disposal_signer_context"
            );
            stage.require_current_role()?;
            ensure!(
                self.local == &stage.storage()?.storage_statement()?,
                "backup_app_disposal_stage_changed"
            );
            stage
                .storage()?
                .check_storage_acquisition(self.acquisition)?;
            #[cfg(not(target_os = "linux"))]
            {
                anyhow::bail!("storage_peer_platform_unsupported");
            }
            #[cfg(target_os = "linux")]
            {
                self.peer.check(stage, self.acquisition)?;
                self.stopped.verify(self.peer.statement())?;
                self.stopped
                    .body
                    .require_backup_source_stopped(self.exchange)
            }
        })();
        if result.is_err() {
            self.refuse();
        }
        result
    }

    /// Closed comparison DATA for the one fixed body, never a general signer.
    pub(in crate::security_epoch::native_enrollment) fn prepare_data(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<(Digest, Digest, Digest)> {
        self.check(stage)?;
        Ok((
            self.local.digest()?,
            self.exchange.digest()?,
            Digest::of(&(
                "day2-backup-app-disposed-stopped-body-v1",
                &self.stopped.body,
            ))?,
        ))
    }

    pub(in crate::security_epoch::native_enrollment) fn refuse(&mut self) {
        self.attempted = true;
        self.acquisition.refuse();
        #[cfg(target_os = "linux")]
        self.peer.refuse();
    }
}

/// The same engine either borrows its existing connection or temporarily owns
/// a genuinely transferred restore connection. Neither branch creates socket,
/// native role, file or epoch authority. Only the closed restore producer may
/// construct the owning branch; it must also retain the complete old tail.
enum PeerPhaseOwner<'peer> {
    Borrowed(&'peer mut RetainedPeer),
    Restored(Box<RestoredPeerConnection<'peer>>),
}

impl CurrentStoragePeerPhase<'_> {
    pub(in crate::security_epoch) fn bind_backup_source_close_signer(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        signing: &mut crate::security_epoch::native_backup::SourceCloseSigningState,
    ) -> Result<()> {
        let result = (|| {
            self.check(stage)?;
            ensure!(
                self.completion == Completion::Waiting
                    && self.local.stage.data.role == NativeRole::EpochController
                    && self.exchange.request.purpose() == StoragePeerPurpose::ScheduledBackupSource,
                "backup_source_close_binding_required"
            );
            signing.bind_actual(stage, self.local.digest()?, self.exchange.digest()?)
        })();
        if result.is_err() {
            self.refuse();
        }
        result
    }

    /// Fixed Controller-only DATA selection. The complete actual phase keeps
    /// its historical tail; no borrowed initial/App owner can supply this.
    pub(in crate::security_epoch::native_enrollment) fn checked_restored_controller_reader(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        selected: &day2_capabilities::security_epoch::EpochStore,
    ) -> Result<crate::security_epoch::firestore::RestoreWriterPeerRead> {
        let requested = (|| {
            ensure!(
                self.request().purpose() == StoragePeerPurpose::CurrentServing,
                "restore_controller_reader_serving_required"
            );
            match &self.owner {
                PeerPhaseOwner::Restored(connection)
                    if matches!(&connection.tail, RestoredPeerTail::Controller { .. }) => {}
                _ => anyhow::bail!("restore_controller_reader_tail_required"),
            }
            self.check(stage)?;
            let PeerPhaseOwner::Restored(connection) = &mut self.owner else {
                anyhow::bail!("restore_controller_reader_tail_required");
            };
            let RestoredPeerTail::Controller { peer, installed } = &mut connection.tail else {
                anyhow::bail!("restore_controller_reader_tail_required");
            };
            installed.current_reader_data(peer, selected)
        })();
        let checked = self.check(stage);
        if requested.is_err() || checked.is_err() {
            self.refuse();
            stage.refuse_serving();
        }
        let reader = requested?;
        checked?;
        Ok(reader)
    }
}

impl std::ops::Deref for PeerPhaseOwner<'_> {
    type Target = RetainedPeer;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Borrowed(owner) => owner,
            Self::Restored(owner) => &owner.owner,
        }
    }
}

impl std::ops::DerefMut for PeerPhaseOwner<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self {
            Self::Borrowed(owner) => owner,
            Self::Restored(owner) => &mut owner.owner,
        }
    }
}

/// Whole historical owner tail plus the sole operational cursor. A lexical
/// Controller connection cannot outlive its real Installed owners. The App
/// form retains its whole original keeper/history through the actual Rc loan.
pub(in crate::security_epoch) struct RestoredPeerConnection<'tail> {
    owner: RetainedPeer,
    tail: RestoredPeerTail<'tail>,
    #[cfg(target_os = "linux")]
    original: Option<NativeAcquisition>,
    #[cfg(target_os = "linux")]
    native_refusal: crate::security_epoch::native_clock::NativeOriginalRefusal,
    #[cfg(target_os = "linux")]
    channel_refusal: std::rc::Rc<std::cell::Cell<bool>>,
}

impl Drop for RestoredPeerConnection<'_> {
    fn drop(&mut self) {
        self.owner.disposition.refuse();
        self.tail.refuse();
        #[cfg(target_os = "linux")]
        {
            self.channel_refusal.set(true);
            self.native_refusal.refuse();
            if let Some(original) = &mut self.original {
                original.refuse();
            }
        }
    }
}

impl<'tail> RestoredPeerConnection<'tail> {
    fn from_port(
        mut input: RestoredCurrentPeerPort<'tail>,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<Self> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (&mut input, stage);
            anyhow::bail!("storage_peer_platform_unsupported");
        }
        #[cfg(target_os = "linux")]
        {
            use anyhow::Context;
            let mut acquisition = stage.narrow_io_acquisition(5)?;
            let channel = Channel::take_restored(&mut input, stage, &mut acquisition)?;
            let peer = PeerAnchor::from_restored(&mut input, stage, &mut acquisition)?;
            let same = input.same.take().context("restore_current_owner_missing")?;
            let original = input
                .original
                .take()
                .context("restore_current_original_missing")?;
            let native_refusal = input
                .native_refusal
                .take()
                .context("restore_current_refusal_missing")?;
            let tail = input.tail.take().context("restore_current_tail_missing")?;
            let mut connection = Self {
                owner: RetainedPeer {
                    same,
                    local: input.local.clone(),
                    initial: input.binding.clone(),
                    last_local_request: input.local.original.clone(),
                    last_remote_request: input.remote.original.clone(),
                    disposition: Disposition::Ready(0),
                    origin: ConnectionOrigin::RestoredFirst,
                    peer,
                    channel,
                },
                tail,
                original: Some(original),
                native_refusal,
                channel_refusal: std::rc::Rc::clone(&input.channel_refusal),
            };
            // The entire negative tail is already installed before any final
            // fallible post. Only this complete ownership move disarms input.
            let requested = connection.check_resources(stage, &mut acquisition);
            let checked = stage.check();
            requested?;
            checked?;
            input.completed = true;
            Ok(connection)
        }
    }

    fn check_resources(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        acquisition: &mut NativeAcquisition,
    ) -> Result<()> {
        let requested: Result<()> = (|| {
            #[cfg(target_os = "linux")]
            {
                let original = self
                    .original
                    .as_mut()
                    .ok_or_else(|| anyhow::anyhow!("restore_current_request_missing"))?;
                self.owner.same.meet_current_read_view(stage, original)?;
                original.exchange_current_views(acquisition)?;
            }
            self.owner.check_resources(stage, acquisition)?;
            #[cfg(target_os = "linux")]
            self.owner.channel.check_restored_source(
                &mut self.tail,
                &self.owner.local,
                self.owner.peer.statement(),
                &self.owner.initial,
                stage,
                acquisition,
            )?;
            Ok(())
        })();
        let tail = self
            .tail
            .check_current(&self.owner.initial, stage, acquisition);
        let checked = stage.check();
        if requested.is_err() || tail.is_err() || checked.is_err() {
            self.owner.disposition.refuse();
            self.tail.refuse();
            acquisition.refuse();
            stage.refuse_serving();
        }
        requested?;
        tail?;
        checked
    }

    /// Only the genuine whole App history can supply this connection. Raw
    /// transfer parts never cross the private accepting factory boundary.
    pub(in crate::security_epoch::native_enrollment) fn from_app_history(
        history: &std::rc::Rc<super::super::restored::RestoredAppHistory>,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<RestoredPeerConnection<'static>> {
        let port = history.take_current_peer(stage)?;
        RestoredPeerConnection::from_port(port, stage)
    }

    /// Readiness DATA only. No stage, original, packet decode or permission is
    /// created while the actual retained Controller waits for an App wakeup.
    pub(in crate::security_epoch) fn pending(&mut self) -> Result<bool> {
        let requested = (|| {
            ensure!(
                matches!(self.owner.disposition, Disposition::Ready(_)),
                "storage_peer_retained_busy_or_refused"
            );
            #[cfg(not(target_os = "linux"))]
            anyhow::bail!("storage_peer_platform_unsupported");
            #[cfg(target_os = "linux")]
            self.owner.channel.idle_pending()
        })();
        if requested.is_err() {
            self.owner.disposition.refuse();
            self.tail.refuse();
        }
        requested
    }

    pub(in crate::security_epoch) fn prepare_controller(
        peer: &'tail mut super::super::owner::RestoredWriterPeer,
        installed: &'tail mut super::super::owner::InstalledRestoredAppConfirmation,
        stage: &mut EnrolledRoleStage<'_>,
        purpose: StoragePeerPurpose,
    ) -> Result<ControllerCurrentRendezvous<'tail>> {
        let port = peer.take_current_peer(installed, stage)?;
        Self::from_port(port, stage)?.prepare_current(stage, purpose)
    }

    /// Only a completed Controller connection may enter this fixed warm
    /// preparation. First-transfer and App tails cannot substitute for it.
    pub(in crate::security_epoch::native_enrollment) fn prepare_retained_controller(
        self,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<ControllerCurrentRendezvous<'tail>> {
        let requested = (|| {
            ensure!(
                self.owner.origin == ConnectionOrigin::RestoredCurrent
                    && matches!(&self.tail, RestoredPeerTail::Controller { .. }),
                "restore_controller_completed_peer_required"
            );
            self.prepare_current(stage, StoragePeerPurpose::CurrentServing)
        })();
        if requested.is_err() {
            stage.refuse_serving();
        }
        requested
    }

    pub(in crate::security_epoch) fn prepare_current(
        self,
        stage: &mut EnrolledRoleStage<'_>,
        purpose: StoragePeerPurpose,
    ) -> Result<ControllerCurrentRendezvous<'tail>> {
        ControllerCurrentRendezvous::prepare(
            PeerPhaseOwner::Restored(Box::new(self)),
            stage,
            purpose,
        )
    }

    pub(in crate::security_epoch::native_enrollment) fn begin_app(
        self,
        stage: &mut EnrolledRoleStage<'_>,
        request: StoragePeerRequest,
    ) -> Result<CurrentStoragePeerPhase<'tail>> {
        let mut owner = PeerPhaseOwner::Restored(Box::new(self));
        #[cfg(target_os = "linux")]
        if let PeerPhaseOwner::Restored(connection) = &mut owner
            && connection.original.is_none()
        {
            connection.original = Some(stage.narrow_io_acquisition(5)?);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = &request;
        let mut acquisition = stage.narrow_io_acquisition(5)?;
        owner.check_resources(stage, &mut acquisition)?;
        let mut pending = PendingAppCurrentPeer::notify(owner)?;
        // The wakeup itself is real transport and gets its own posts.
        pending.owner.check_resources(stage, &mut acquisition)?;
        #[cfg(not(target_os = "linux"))]
        anyhow::bail!("storage_peer_platform_unsupported");
        #[cfg(target_os = "linux")]
        {
            let requested = pending
                .owner
                .channel
                .wait_storage_pending(stage, &mut acquisition);
            let checked = pending.owner.check_resources(stage, &mut acquisition);
            requested?;
            checked?;
            pending.begin_current(stage, request)
        }
    }
}

impl<'peer> PeerPhaseOwner<'peer> {
    fn check_resources(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        acquisition: &mut NativeAcquisition,
    ) -> Result<()> {
        match self {
            Self::Borrowed(owner) => owner.check_resources(stage, acquisition),
            Self::Restored(owner) => owner.check_resources(stage, acquisition),
        }
    }

    fn start(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        role: NativeRole,
        purpose: StoragePeerPurpose,
    ) -> Result<(NativeAcquisition, StageStatement, u64)> {
        let sequence = self.disposition.begin()?;
        self.start_phase(stage, role, sequence, purpose)
    }

    fn start_phase(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        role: NativeRole,
        sequence: u64,
        purpose: StoragePeerPurpose,
    ) -> Result<(NativeAcquisition, StageStatement, u64)> {
        #[cfg(target_os = "linux")]
        if let Self::Restored(owner) = self
            && owner.original.is_none()
        {
            owner.original = Some(stage.narrow_io_acquisition(5)?);
        }
        let (mut acquisition, local, sequence) = match self {
            Self::Borrowed(owner) => owner.start_phase(stage, role, sequence, purpose)?,
            Self::Restored(owner) => owner.owner.start_phase(stage, role, sequence, purpose)?,
        };
        // start_phase advances only cursor DATA. The full historical native
        // tail is checked before the first actual receive, send or signature.
        self.check_resources(stage, &mut acquisition)?;
        Ok((acquisition, local, sequence))
    }
}

impl AuthenticatedAppFirstHolder<'_, '_> {
    pub(crate) fn retain_for_activation(
        mut self,
    ) -> Result<(AppFileContinuity, AppHolderPeerContinuity)> {
        self.check()?;
        let same = self.file.app_stage()?.capture_same_owner()?;
        let projection = self.file.projection()?;
        self.check()?;
        let initial = self.offer.exchange.digest()?;
        let last_local_request = self.offer.local.original.clone();
        let last_remote_request = self.offer.remote.original.clone();
        let first_holder = self.offer.local.app_holder()?;
        // The storage owner moves the SAME descriptors after its own final
        // original checks. No file/key/channel is reopened or reconstructed.
        let file = self.file.retain_physical()?;
        Ok((
            file,
            AppHolderPeerContinuity {
                projection,
                first_holder,
                owner: RetainedPeer {
                    same,
                    local: self.offer.local,
                    initial,
                    last_local_request,
                    last_remote_request,
                    disposition: Disposition::Ready(0),
                    origin: ConnectionOrigin::Initial,
                    #[cfg(target_os = "linux")]
                    peer: self.offer.peer.into_anchor(),
                    #[cfg(target_os = "linux")]
                    channel: self.offer.channel,
                },
            },
        ))
    }
}

impl AuthenticatedControllerFirstHolder<'_, '_> {
    pub(crate) fn retain_for_activation(mut self) -> Result<ControllerHolderPeerContinuity> {
        self.check()?;
        let same = self.phase.controller_stage()?.capture_same_owner()?;
        let projection = self.phase.projection()?;
        self.check()?;
        let initial = self.exchange.digest()?;
        let last_local_request = self.local.original.clone();
        let last_remote_request = self.remote.original.clone();
        let first_holder = self.remote.app_holder()?;
        // Only known initial exchange completion closes this original phase.
        // Its caller still owns the SAME PreparedFileContinuity; it may now
        // move that owner into its storage composite. This peer is not a file.
        self.phase.finish_checked()?;
        Ok(ControllerHolderPeerContinuity {
            projection,
            first_holder,
            identity_attempt: None,
            owner: RetainedPeer {
                same,
                local: self.local,
                initial,
                last_local_request,
                last_remote_request,
                disposition: Disposition::Ready(0),
                origin: ConnectionOrigin::Initial,
                #[cfg(target_os = "linux")]
                peer: self.peer.into_anchor(),
                #[cfg(target_os = "linux")]
                channel: self.channel,
            },
        })
    }
}

impl RetainedPeer {
    fn start(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        role: NativeRole,
        purpose: StoragePeerPurpose,
    ) -> Result<(NativeAcquisition, StageStatement, u64)> {
        // Close before ANY fallible current work. No destructor, timeout or
        // later role can rearm an abandoned/unknown exchange.
        let sequence = self.disposition.begin()?;
        self.start_phase(stage, role, sequence, purpose)
    }

    fn start_phase(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        role: NativeRole,
        sequence: u64,
        purpose: StoragePeerPurpose,
    ) -> Result<(NativeAcquisition, StageStatement, u64)> {
        self.origin.require_purpose(purpose)?;
        stage.require_purpose(purpose.stage_purpose())?;
        self.same.check(stage)?;
        ensure!(
            self.local.stage.data.role == role,
            "storage_peer_local_role"
        );
        let mut acquisition = match purpose {
            StoragePeerPurpose::CurrentServing | StoragePeerPurpose::AdminRead => {
                stage.narrow_io_acquisition(5)?
            }
            StoragePeerPurpose::BootstrapCreate | StoragePeerPurpose::BootstrapComplete => {
                stage.storage()?.narrow_storage_bootstrap_io_acquisition(
                    STORAGE_BOOTSTRAP_LIMIT.as_secs().try_into()?,
                )?
            }
            StoragePeerPurpose::ScheduledBackupSource => {
                anyhow::bail!("native_backup_source_supplier_unavailable")
            }
        };
        let local = stage.storage()?.storage_statement()?;
        ensure!(
            self.local.same_enrollment(&local),
            "storage_peer_enrollment_changed"
        );
        self.origin
            .require_interval(&local.original, &self.last_local_request)?;
        self.check_resources(stage, &mut acquisition)?;
        // The actual signed stage matched this purpose above, and the
        // purpose-specific clock/peer guards just succeeded. The DATA reducer
        // records that checked class; it never guesses from a scalar deadline.
        #[cfg(target_os = "linux")]
        self.channel.begin_current_handshake(
            sequence,
            purpose.stage_purpose(),
            &mut acquisition,
        )?;
        Ok((acquisition, local, sequence))
    }

    fn check_resources(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        acquisition: &mut NativeAcquisition,
    ) -> Result<()> {
        self.same.check(stage)?;
        {
            // One lexical facade; each operation still performs its own full
            // native checks. No message/process I/O occurs between these calls.
            let mut storage = stage.storage()?;
            let local = storage.storage_statement()?;
            ensure!(
                self.local.same_enrollment(&local),
                "storage_peer_enrollment_changed"
            );
            storage.check_storage_acquisition(acquisition)?;
        }
        #[cfg(not(target_os = "linux"))]
        anyhow::bail!("storage_peer_platform_unsupported");
        #[cfg(target_os = "linux")]
        {
            self.channel.check_storage_open(stage, acquisition)?;
            // Only original identity/liveness here. NEW grant validation is
            // mandatory in the fresh Peer below, not historical-stage replay.
            self.peer.check_continuity(stage, acquisition)?;
            self.channel.check_storage_open(stage, acquisition)
        }
    }

    fn notify_current(&mut self) -> Result<PendingAppCurrentPeer<'_>> {
        PendingAppCurrentPeer::notify(PeerPhaseOwner::Borrowed(self))
    }

    fn begin_current<'peer>(
        &'peer mut self,
        queued: QueuedAppCurrentPeer,
        stage: &mut EnrolledRoleStage<'_>,
        request: StoragePeerRequest,
    ) -> Result<CurrentStoragePeerPhase<'peer>> {
        if queued.initial != self.initial {
            self.disposition.refuse();
            anyhow::bail!("storage_peer_notification_original_changed");
        }
        PendingAppCurrentPeer {
            owner: PeerPhaseOwner::Borrowed(self),
            sequence: queued.sequence,
        }
        .begin_current(stage, request)
    }

    fn prepare_current(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        purpose: StoragePeerPurpose,
    ) -> Result<ControllerCurrentRendezvous<'_>> {
        ControllerCurrentRendezvous::prepare(PeerPhaseOwner::Borrowed(self), stage, purpose)
    }
}

impl AppHolderPeerContinuity {
    /// Rejoin the original admitted App owner and peer without starting a
    /// packet exchange or issuing request/serving authority.
    pub(in crate::security_epoch) fn check_retained_identity(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<()> {
        let result = (|| {
            ensure!(
                matches!(self.owner.disposition, Disposition::Ready(_)),
                "storage_peer_retained_busy_or_refused"
            );
            let mut acquisition = stage.narrow_io_acquisition(5)?;
            self.owner.check_resources(stage, &mut acquisition)
        })();
        if result.is_err() {
            self.refuse();
        }
        result
    }

    pub(in crate::security_epoch) fn first_holder(&self) -> &crate::security_epoch::kernel::Holder {
        &self.first_holder
    }

    /// This is the original selection DATA, not a refreshed image or permission.
    pub(crate) fn initial_projection(&self) -> &PreparedFileProjection {
        &self.projection
    }

    pub(crate) fn refuse(&mut self) {
        self.owner.disposition.refuse();
    }

    pub(crate) fn notify_current(&mut self) -> Result<PendingAppCurrentPeer<'_>> {
        self.owner.notify_current()
    }

    pub(crate) fn begin_current<'peer>(
        &'peer mut self,
        queued: QueuedAppCurrentPeer,
        stage: &mut EnrolledRoleStage<'_>,
        request: StoragePeerRequest,
    ) -> Result<CurrentStoragePeerPhase<'peer>> {
        self.owner.begin_current(queued, stage, request)
    }
    /// Idle queued-DATA observation only; never consume a preamble or create
    /// a role/original/permission before the final executor's actual safepoint.
    pub(in crate::security_epoch) fn backup_source_pending(&mut self) -> Result<bool> {
        ensure!(
            matches!(self.owner.disposition, Disposition::Ready(_)),
            "backup_source_peer_not_idle"
        );
        #[cfg(not(target_os = "linux"))]
        {
            anyhow::bail!("storage_peer_platform_unsupported");
        }
        #[cfg(target_os = "linux")]
        {
            self.owner.channel.idle_pending()
        }
    }

    pub(in crate::security_epoch) fn begin_backup_source<'peer>(
        &'peer mut self,
        stage: &mut EnrolledRoleStage<'_>,
        file: &mut AppFileContinuity,
        hold: &mut crate::oauth::native_management::AppBackupExclusion<'_>,
        observation: &mut crate::security_epoch::bootstrap::AppBackupSourceObservation<'_, '_>,
    ) -> Result<CurrentStoragePeerPhase<'peer>> {
        begin_app_backup_source(&mut self.owner, stage, file, hold, observation)
    }
}

impl<'peer> PendingAppCurrentPeer<'peer> {
    fn notify(mut owner: PeerPhaseOwner<'peer>) -> Result<Self> {
        let sequence = owner.disposition.notify()?;
        #[cfg(not(target_os = "linux"))]
        {
            owner.disposition.refuse();
            let _ = sequence;
            anyhow::bail!("storage_peer_platform_unsupported");
        }
        #[cfg(target_os = "linux")]
        {
            let initial = owner.initial.clone();
            if let Err(error) = owner.channel.notify_idle(
                super::super::peer_idle::PeerChannel::Storage,
                &initial,
                sequence,
            ) {
                owner.disposition.refuse();
                return Err(error);
            }
            Ok(PendingAppCurrentPeer { owner, sequence })
        }
    }

    pub(crate) fn wait(mut self) -> Result<QueuedAppCurrentPeer> {
        if !matches!(&self.owner, PeerPhaseOwner::Borrowed(_)) {
            self.owner.disposition.refuse();
            anyhow::bail!("storage_peer_owned_notification_requires_parent");
        }
        while !self.idle_ready()? {
            std::thread::park_timeout(std::time::Duration::from_millis(5));
        }
        Ok(QueuedAppCurrentPeer {
            initial: self.owner.initial.clone(),
            sequence: self.sequence,
        })
    }

    pub(crate) fn idle_ready(&mut self) -> Result<bool> {
        let result = (|| {
            ensure!(
                self.owner.disposition == Disposition::Pending(self.sequence),
                "storage_peer_notification_changed_or_spent"
            );
            #[cfg(not(target_os = "linux"))]
            anyhow::bail!("storage_peer_platform_unsupported");
            #[cfg(target_os = "linux")]
            self.owner.channel.idle_pending()
        })();
        if result.is_err() {
            self.owner.disposition.refuse();
        }
        result
    }

    pub(crate) fn begin_current(
        mut self,
        stage: &mut EnrolledRoleStage<'_>,
        request: StoragePeerRequest,
    ) -> Result<CurrentStoragePeerPhase<'peer>> {
        if request.purpose() == StoragePeerPurpose::ScheduledBackupSource {
            self.owner.disposition.refuse();
            stage.refuse_serving();
            anyhow::bail!("storage_peer_dedicated_backup_source_required");
        }
        self.owner.disposition.begin_notified(self.sequence)?;
        let (acquisition, local, sequence) =
            self.owner
                .start_phase(stage, NativeRole::AppHost, self.sequence, request.purpose())?;
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (acquisition, local, sequence, request);
            anyhow::bail!("storage_peer_platform_unsupported");
        }
        #[cfg(target_os = "linux")]
        {
            let mut acquisition = acquisition;
            let (ready, process) = self
                .owner
                .channel
                .receive_storage(stage, &mut acquisition)?;
            let (remote, controller_nonce) = match &ready.body {
                Body::CurrentBeginReady {
                    controller,
                    initial,
                    sequence: selected,
                    nonce,
                } if *initial == self.owner.initial && *selected == sequence => {
                    (controller.as_ref().clone(), nonce.clone())
                }
                _ => anyhow::bail!("storage_peer_current_begin_ready_changed"),
            };
            ensure!(
                self.owner.peer.statement().same_enrollment(&remote),
                "storage_peer_remote_enrollment_changed"
            );
            self.owner
                .origin
                .require_interval(&remote.original, &self.owner.last_remote_request)?;
            let peer = Peer::authenticate_request(
                &mut self.owner.peer,
                &ready,
                remote,
                process,
                stage,
                &mut acquisition,
            )?;
            AppCurrentExchangeStart {
                owner: self.owner,
                acquisition,
                local,
                sequence,
                purpose: request.purpose(),
                controller_nonce,
                peer,
            }
            .finish(stage, request)
        }
    }
}

/// One consuming Source factory: the preamble, notification, bounded wait and
/// signed handshake share THIS one acquisition from the saved App original.
fn begin_app_backup_source<'peer>(
    peer: &'peer mut RetainedPeer,
    stage: &mut EnrolledRoleStage<'_>,
    file: &mut AppFileContinuity,
    hold: &mut crate::oauth::native_management::AppBackupExclusion<'_>,
    observation: &mut crate::security_epoch::bootstrap::AppBackupSourceObservation<'_, '_>,
) -> Result<CurrentStoragePeerPhase<'peer>> {
    observation.check(stage)?;
    let sequence = peer.disposition.begin()?;
    let mut owner = PeerPhaseOwner::Borrowed(peer);
    let purpose = StoragePeerPurpose::ScheduledBackupSource;
    // The owning endpoint captured this App's stage BEFORE the idle wait;
    // this narrows that SAME original and never captures a new clock.
    let (acquisition, local, sequence) =
        owner.start_phase(stage, NativeRole::AppHost, sequence, purpose)?;
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (acquisition, local, sequence, file, hold, observation);
        anyhow::bail!("storage_peer_platform_unsupported");
    }
    #[cfg(target_os = "linux")]
    {
        let mut acquisition = acquisition;
        let wake = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            hold.check_drained()?;
            observation.check(stage)?;
            owner.check_resources(stage, &mut acquisition)?;
            let peer = &mut *owner;
            peer.channel.receive_idle(
                super::super::peer_idle::PeerChannel::BackupSourceWake,
                &peer.initial,
                sequence,
                &mut acquisition,
            )
        }));
        source_preamble_post(&mut owner, stage, &mut acquisition, hold, observation, wake)?;
        let notified = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            owner.check_resources(stage, &mut acquisition)?;
            hold.check_drained()?;
            let peer = &mut *owner;
            peer.channel.notify_idle(
                super::super::peer_idle::PeerChannel::Storage,
                &peer.initial,
                sequence,
            )
        }));
        source_preamble_post(
            &mut owner,
            stage,
            &mut acquisition,
            hold,
            observation,
            notified,
        )?;
        loop {
            observation.check(stage)?;
            hold.check_drained()?;
            acquisition.remaining()?;
            let polled = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                owner.channel.idle_pending()
            }));
            let native = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                owner.check_resources(stage, &mut acquisition)
            }));
            let held =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| hold.check_drained()));
            let old =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| observation.check(stage)));
            let posts = crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
                native, held, old,
            ]);
            if !matches!(&polled, Ok(Ok(_))) || !matches!(&posts, Ok(Ok(()))) {
                owner.disposition.refuse();
                acquisition.refuse();
                stage.refuse_serving();
                hold.refuse();
            }
            if source_wait_ready(polled, posts)? {
                break;
            }
            std::thread::park_timeout(std::time::Duration::from_millis(5));
        }
        let ready = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let (ready, process) = owner.channel.receive_storage(stage, &mut acquisition)?;
            let (remote, controller_nonce, binding, action) = match &ready.body {
                Body::BackupSourceBeginReady {
                    controller,
                    initial,
                    sequence: selected,
                    nonce,
                    binding,
                    action,
                } if *initial == owner.initial && *selected == sequence => (
                    controller.as_ref().clone(),
                    nonce.clone(),
                    binding.clone(),
                    action.clone(),
                ),
                _ => anyhow::bail!("storage_peer_backup_source_ready_changed"),
            };
            ready
                .body
                .require_stage_purpose(super::super::StagePurpose::CurrentRole)?;
            ensure!(
                owner.peer.statement().same_enrollment(&remote),
                "storage_peer_remote_enrollment_changed"
            );
            owner
                .origin
                .require_interval(&remote.original, &owner.last_remote_request)?;
            // This projection is only DATA. Authentication below is mandatory
            // before the complete action can reach the keeper consumer.
            let (_, signed_nonce, signed_action) =
                ready.backup_source_begin_data(&owner.initial, sequence, &binding)?;
            ensure!(
                signed_nonce == &controller_nonce && signed_action == &action,
                "backup_source_ready_projection_changed"
            );
            Ok((ready, process, remote, controller_nonce, binding, action))
        }));
        let (ready, process, remote, controller_nonce, binding, action) = source_preamble_post(
            &mut owner,
            stage,
            &mut acquisition,
            hold,
            observation,
            ready,
        )?;
        let authenticated = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            Peer::authenticate_request(
                &mut owner.peer,
                &ready,
                remote,
                process,
                stage,
                &mut acquisition,
            )
        }));
        let peer = match authenticated {
            Ok(Ok(peer)) => peer,
            failure => match source_preamble_post(
                &mut owner,
                stage,
                &mut acquisition,
                hold,
                observation,
                failure,
            ) {
                Err(error) => return Err(error),
                Ok(_) => unreachable!(),
            },
        };
        // No fallible work separates successful peer birth from the fixed
        // consumer retaining it through independent native/OLD/hold posts.
        AppCurrentExchangeStart {
            owner,
            acquisition,
            local,
            sequence,
            purpose,
            controller_nonce,
            peer,
        }
        .finish_backup_source(stage, file, hold, observation, binding, action)
    }
}

/// Mandatory independent native/hold posts after each actual preamble action.
/// This private guard creates no acquisition or operational callback surface.
#[cfg(target_os = "linux")]
fn source_preamble_post<T>(
    owner: &mut PeerPhaseOwner<'_>,
    stage: &mut EnrolledRoleStage<'_>,
    acquisition: &mut NativeAcquisition,
    hold: &mut crate::oauth::native_management::AppBackupExclusion<'_>,
    observation: &mut crate::security_epoch::bootstrap::AppBackupSourceObservation<'_, '_>,
    requested: std::thread::Result<Result<T>>,
) -> Result<T> {
    let native = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        owner.check_resources(stage, acquisition)
    }));
    let held = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| hold.check_drained()));
    let old = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| observation.check(stage)));
    let posts =
        crate::security_epoch::bootstrap::settle_scheduled_backup_posts([native, held, old]);
    if !matches!(&requested, Ok(Ok(_))) || !matches!(&posts, Ok(Ok(()))) {
        owner.disposition.refuse();
        acquisition.refuse();
        stage.refuse_serving();
        hold.refuse();
    }
    match requested {
        Err(panic) => std::panic::resume_unwind(panic),
        Ok(Err(error)) => Err(error),
        Ok(Ok(value)) => {
            match posts {
                Err(panic) => std::panic::resume_unwind(panic),
                Ok(result) => result?,
            }
            Ok(value)
        }
    }
}

fn source_wait_ready(
    polled: std::thread::Result<Result<bool>>,
    posts: std::thread::Result<Result<()>>,
) -> Result<bool> {
    match polled {
        Err(panic) => std::panic::resume_unwind(panic),
        Ok(Err(error)) => Err(error),
        Ok(Ok(ready)) => {
            match posts {
                Err(panic) => std::panic::resume_unwind(panic),
                Ok(result) => result?,
            }
            Ok(ready)
        }
    }
}

/// The authenticated ready boundary, never a DATA factory or permission from
/// a statement. Both App routes use this ONE fixed packet completion body.
struct AppCurrentExchangeStart<'peer> {
    owner: PeerPhaseOwner<'peer>,
    acquisition: NativeAcquisition,
    local: StageStatement,
    sequence: u64,
    purpose: StoragePeerPurpose,
    controller_nonce: Digest,
    #[cfg(target_os = "linux")]
    peer: Peer,
    #[cfg(not(target_os = "linux"))]
    unavailable: std::convert::Infallible,
}

impl<'peer> AppCurrentExchangeStart<'peer> {
    fn finish_backup_source(
        mut self,
        stage: &mut EnrolledRoleStage<'_>,
        file: &mut AppFileContinuity,
        hold: &mut crate::oauth::native_management::AppBackupExclusion<'_>,
        observation: &mut crate::security_epoch::bootstrap::AppBackupSourceObservation<'_, '_>,
        binding: Digest,
        action: Digest,
    ) -> Result<CurrentStoragePeerPhase<'peer>> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (&mut self, stage, file, hold, observation, binding, action);
            anyhow::bail!("storage_peer_platform_unsupported");
        }
        #[cfg(target_os = "linux")]
        {
            let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                ensure!(
                    self.purpose == StoragePeerPurpose::ScheduledBackupSource,
                    "backup_source_purpose_required"
                );
                hold.check_drained()?;
                self.owner.check_resources(stage, &mut self.acquisition)?;
                self.peer.check(stage, &mut self.acquisition)?;
                observation.check(stage)?;
                file.require_sqlite(stage)?;
                let cohort = file.sqlite_cohort(stage)?;
                Ok(StoragePeerRequest::ScheduledBackupSource {
                    binding,
                    cohort,
                    action,
                })
            }));
            let owner_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.owner.check_resources(stage, &mut self.acquisition)
            }));
            let peer_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.peer.check(stage, &mut self.acquisition)
            }));
            let file_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                file.check_current(stage)
            }));
            let hold_post =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| hold.check_drained()));
            let old_post =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| observation.check(stage)));
            let posts = crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
                owner_post, peer_post, file_post, hold_post, old_post,
            ]);
            if !matches!(&requested, Ok(Ok(_))) || !matches!(&posts, Ok(Ok(()))) {
                self.owner.disposition.refuse();
                self.peer.refuse();
                self.acquisition.refuse();
                file.refuse();
                hold.refuse();
                stage.refuse_serving();
            }
            let request = match requested {
                Err(panic) => std::panic::resume_unwind(panic),
                Ok(Err(error)) => return Err(error),
                Ok(Ok(request)) => {
                    match posts {
                        Err(panic) => std::panic::resume_unwind(panic),
                        Ok(result) => result?,
                    }
                    request
                }
            };
            self.finish(stage, request)
        }
    }

    fn finish(
        self,
        stage: &mut EnrolledRoleStage<'_>,
        request: StoragePeerRequest,
    ) -> Result<CurrentStoragePeerPhase<'peer>> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (stage, request);
            anyhow::bail!("storage_peer_platform_unsupported");
        }
        #[cfg(target_os = "linux")]
        {
            ensure!(
                self.purpose == request.purpose(),
                "storage_peer_ready_purpose_changed"
            );
            let mut owner = self.owner;
            let mut acquisition = self.acquisition;
            let local = self.local;
            let sequence = self.sequence;
            let mut peer = self.peer;
            let controller_nonce = self.controller_nonce;
            let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                || -> Result<CurrentExchange> {
                    let nonce = protocol::nonce("current-storage-peer-app")?;
                    owner.check_resources(stage, &mut acquisition)?;
                    let hello = stage.storage()?.sign_storage_message(Body::CurrentHello {
                        app: Box::new(local.clone()),
                        initial: owner.initial.clone(),
                        sequence,
                        request: request.clone(),
                        nonce: nonce.clone(),
                        controller_nonce: controller_nonce.clone(),
                    })?;
                    owner
                        .channel
                        .send_storage(&hello, stage, &mut acquisition)?;
                    owner.check_resources(stage, &mut acquisition)?;
                    let (offer, process) =
                        owner.channel.receive_storage(stage, &mut acquisition)?;
                    let (remote, exchange) = match &offer.body {
                        Body::CurrentOffer {
                            controller,
                            exchange,
                        } => (controller.as_ref().clone(), exchange.clone()),
                        _ => anyhow::bail!("storage_peer_expected_current_offer"),
                    };
                    ensure!(
                        owner.peer.statement().same_enrollment(&remote),
                        "storage_peer_remote_enrollment_changed"
                    );
                    exchange.require_begin_ready(peer.statement(), &controller_nonce, &remote)?;
                    peer.accept_message(&offer, process, stage, &mut acquisition)?;
                    ensure!(
                        exchange.initial == owner.initial
                            && exchange.sequence == sequence
                            && exchange.request == request
                            && exchange.app_stage == local.digest()?
                            && exchange.controller_stage == peer.statement().digest()?
                            && exchange.app_nonce == nonce,
                        "storage_peer_current_offer_changed"
                    );
                    owner.check_resources(stage, &mut acquisition)?;
                    peer.check(stage, &mut acquisition)?;
                    let digest = exchange.digest()?;
                    let ack = stage.storage()?.sign_storage_message(Body::CurrentAck {
                        exchange: digest.clone(),
                    })?;
                    owner.channel.send_storage(&ack, stage, &mut acquisition)?;
                    owner.check_resources(stage, &mut acquisition)?;
                    let (ready, process) =
                        owner.channel.receive_storage(stage, &mut acquisition)?;
                    peer.accept_message(&ready, process, stage, &mut acquisition)?;
                    ensure!(
                        matches!(&ready.body, Body::CurrentReady { exchange } if *exchange == digest),
                        "storage_peer_current_ready_changed"
                    );
                    Ok(exchange)
                },
            ));
            let exchange = match requested {
                Ok(Ok(exchange)) => exchange,
                failure => {
                    let owner_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        owner.check_resources(stage, &mut acquisition)
                    }));
                    let peer_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        peer.check(stage, &mut acquisition)
                    }));
                    let native_post =
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| stage.check()));
                    let posts = crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
                        owner_post,
                        peer_post,
                        native_post,
                    ]);
                    owner.disposition.refuse();
                    peer.refuse();
                    acquisition.refuse();
                    stage.refuse_serving();
                    match failure {
                        Err(panic) => {
                            let _ = posts;
                            std::panic::resume_unwind(panic)
                        }
                        Ok(Err(error)) => {
                            let _ = posts;
                            return Err(error);
                        }
                        Ok(Ok(_)) => unreachable!(),
                    }
                }
            };
            let mut phase = CurrentStoragePeerPhase {
                completion: Completion::Waiting,
                backup_stopped: None,
                stopped: None,
                fence: None,
                remote_request: peer.statement().original.clone(),
                owner,
                acquisition,
                local,
                exchange,
                peer,
            };
            let checked =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| phase.check(stage)));
            match checked {
                Ok(Ok(())) => Ok(phase),
                failure => {
                    // Retain THIS successfully constructed phase/fresh Peer
                    // across every independent failure post; never replace it
                    // with retained historical identity or a new acquisition.
                    let phase_owner_post =
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            phase.owner.check_resources(stage, &mut phase.acquisition)
                        }));
                    let phase_peer_post =
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            phase.peer.check(stage, &mut phase.acquisition)
                        }));
                    let phase_native_post =
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| stage.check()));
                    let posts = crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
                        phase_owner_post,
                        phase_peer_post,
                        phase_native_post,
                    ]);
                    phase.refuse();
                    stage.refuse_serving();
                    match failure {
                        Err(panic) => {
                            let _ = posts;
                            std::panic::resume_unwind(panic)
                        }
                        Ok(Err(error)) => {
                            let _ = posts;
                            Err(error)
                        }
                        Ok(Ok(())) => unreachable!(),
                    }
                }
            }
        }
    }
}

impl ControllerHolderPeerContinuity {
    /// Candidate DATA captured from the actual initial App participant.
    pub(in crate::security_epoch) fn first_holder(&self) -> &crate::security_epoch::kernel::Holder {
        &self.first_holder
    }

    pub(crate) fn initial_projection(&self) -> &PreparedFileProjection {
        &self.projection
    }

    pub(crate) fn refuse(&mut self) {
        self.owner.disposition.refuse();
        if let Some(attempt) = &mut self.identity_attempt {
            attempt.refuse();
        }
    }

    pub(in crate::security_epoch) fn pending(&mut self) -> Result<bool> {
        ensure!(
            matches!(self.owner.disposition, Disposition::Ready(_)),
            "storage_peer_retained_busy_or_refused"
        );
        #[cfg(not(target_os = "linux"))]
        {
            self.refuse();
            anyhow::bail!("storage_peer_platform_unsupported")
        }
        #[cfg(target_os = "linux")]
        {
            let result = self.owner.channel.idle_pending();
            if result.is_err() {
                self.refuse();
            }
            result
        }
    }

    /// Identity/liveness of the original App holder only. This deliberately
    /// grants no fresh App role/file possession or serving authority.
    pub(in crate::security_epoch) fn check_retained_identity(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<()> {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ensure!(
                matches!(self.owner.disposition, Disposition::Ready(_)),
                "storage_peer_retained_busy_or_refused"
            );
            ensure!(
                self.identity_attempt
                    .as_ref()
                    .is_none_or(|attempt| attempt.checked),
                "storage_peer_retained_identity_attempt_refused"
            );
            // Only a previous WHOLE successful local body may retire. This
            // does not select a new Source original or release its parent.
            self.identity_attempt = Some(RetainedPeerIdentityAttempt::empty());
            let attempt = self
                .identity_attempt
                .as_mut()
                .expect("installed actual peer identity attempt");
            attempt.child = Some(stage.narrow_io_acquisition_retained(5, &mut attempt.narrow)?);
            self.owner.check_resources(
                stage,
                attempt
                    .child
                    .as_mut()
                    .expect("installed actual peer identity child"),
            )?;
            self.identity_attempt
                .as_mut()
                .expect("actual completed peer identity attempt")
                .checked = true;
            Ok(())
        }));
        if !matches!(&result, Ok(Ok(()))) {
            self.refuse();
        }
        match result {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }

    pub(crate) fn prepare_current(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        purpose: StoragePeerPurpose,
    ) -> Result<ControllerCurrentRendezvous<'_>> {
        self.owner.prepare_current(stage, purpose)
    }

    pub(in crate::security_epoch) fn prepare_backup_source(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        binding: &Digest,
        action: &Digest,
    ) -> Result<ControllerCurrentRendezvous<'_>> {
        ControllerCurrentRendezvous::prepare_backup_source(
            PeerPhaseOwner::Borrowed(&mut self.owner),
            stage,
            binding,
            action,
        )
    }
}

impl<'peer> ControllerCurrentRendezvous<'peer> {
    fn prepare(
        mut owner: PeerPhaseOwner<'peer>,
        stage: &mut EnrolledRoleStage<'_>,
        purpose: StoragePeerPurpose,
    ) -> Result<Self> {
        if purpose == StoragePeerPurpose::ScheduledBackupSource {
            owner.disposition.refuse();
            stage.refuse_serving();
            anyhow::bail!("storage_peer_dedicated_backup_source_required");
        }
        let (acquisition, local, sequence) =
            owner.start(stage, NativeRole::EpochController, purpose)?;
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (acquisition, local, sequence);
            anyhow::bail!("storage_peer_platform_unsupported");
        }
        #[cfg(target_os = "linux")]
        {
            let mut acquisition = acquisition;
            let initial = owner.initial.clone();
            owner.channel.receive_idle(
                super::super::peer_idle::PeerChannel::Storage,
                &initial,
                sequence,
                &mut acquisition,
            )?;
            owner.check_resources(stage, &mut acquisition)?;
            let nonce = protocol::nonce("current-storage-peer-controller")?;
            let ready = stage
                .storage()?
                .sign_storage_message(Body::CurrentBeginReady {
                    controller: Box::new(local.clone()),
                    initial: owner.initial.clone(),
                    sequence,
                    nonce: nonce.clone(),
                })?;
            owner
                .channel
                .send_storage(&ready, stage, &mut acquisition)?;
            owner.check_resources(stage, &mut acquisition)?;
            Ok(ControllerCurrentRendezvous {
                owner,
                acquisition,
                local,
                sequence,
                nonce,
                purpose,
            })
        }
    }

    fn prepare_backup_source(
        mut owner: PeerPhaseOwner<'peer>,
        stage: &mut EnrolledRoleStage<'_>,
        binding: &Digest,
        action: &Digest,
    ) -> Result<Self> {
        let purpose = StoragePeerPurpose::ScheduledBackupSource;
        let (acquisition, local, sequence) =
            owner.start(stage, NativeRole::EpochController, purpose)?;
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (acquisition, local, sequence, binding, action);
            anyhow::bail!("storage_peer_platform_unsupported");
        }
        #[cfg(target_os = "linux")]
        {
            let mut acquisition = acquisition;
            let initial = owner.initial.clone();
            owner.check_resources(stage, &mut acquisition)?;
            let wake = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                owner.channel.notify_idle(
                    super::super::peer_idle::PeerChannel::BackupSourceWake,
                    &initial,
                    sequence,
                )
            }));
            let wake_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                owner.check_resources(stage, &mut acquisition)
            }));
            if !matches!(&wake, Ok(Ok(()))) || !matches!(&wake_post, Ok(Ok(()))) {
                owner.disposition.refuse();
                acquisition.refuse();
                stage.refuse_serving();
            }
            match wake {
                Err(panic) => std::panic::resume_unwind(panic),
                Ok(Err(error)) => return Err(error),
                Ok(Ok(())) => match wake_post {
                    Err(panic) => std::panic::resume_unwind(panic),
                    Ok(result) => result?,
                },
            }
            owner.channel.receive_idle(
                super::super::peer_idle::PeerChannel::Storage,
                &initial,
                sequence,
                &mut acquisition,
            )?;
            owner.check_resources(stage, &mut acquisition)?;
            let nonce = protocol::nonce("backup-source-peer-controller")?;
            let ready = stage
                .storage()?
                .sign_storage_message(Body::BackupSourceBeginReady {
                    controller: Box::new(local.clone()),
                    initial: owner.initial.clone(),
                    sequence,
                    nonce: nonce.clone(),
                    binding: binding.clone(),
                    action: action.clone(),
                })?;
            owner
                .channel
                .send_storage(&ready, stage, &mut acquisition)?;
            owner.check_resources(stage, &mut acquisition)?;
            Ok(ControllerCurrentRendezvous {
                owner,
                acquisition,
                local,
                sequence,
                nonce,
                purpose,
            })
        }
    }

    pub(crate) fn accept_current(
        self,
        stage: &mut EnrolledRoleStage<'_>,
        expected: Option<&StoragePeerRequest>,
    ) -> Result<CurrentStoragePeerPhase<'peer>> {
        let expected = expected.map_or(
            super::super::storage_peer_wire::CurrentExpectation::Serving,
            super::super::storage_peer_wire::CurrentExpectation::Exact,
        );
        self.accept_expected(stage, expected)
    }

    pub(crate) fn accept_admin_read(
        self,
        stage: &mut EnrolledRoleStage<'_>,
        binding: &Digest,
    ) -> Result<CurrentStoragePeerPhase<'peer>> {
        self.accept_expected(
            stage,
            super::super::storage_peer_wire::CurrentExpectation::AdminRead(binding),
        )
    }

    pub(in crate::security_epoch) fn accept_backup_source(
        self,
        stage: &mut EnrolledRoleStage<'_>,
        binding: &Digest,
        action: &Digest,
    ) -> Result<CurrentStoragePeerPhase<'peer>> {
        self.accept_expected(
            stage,
            super::super::storage_peer_wire::CurrentExpectation::ScheduledBackupSource {
                binding,
                action,
            },
        )
    }

    fn accept_expected(
        mut self,
        stage: &mut EnrolledRoleStage<'_>,
        expected: super::super::storage_peer_wire::CurrentExpectation<'_>,
    ) -> Result<CurrentStoragePeerPhase<'peer>> {
        self.owner.disposition.check(self.sequence)?;
        stage.require_purpose(self.purpose.stage_purpose())?;
        ensure!(
            expected.purpose() == self.purpose,
            "storage_peer_current_expected_request_required"
        );
        // Keep exactly the already-spent Ready acquisition. A different
        // actual stage cannot satisfy the original-origin and statement checks.
        let mut acquisition = self.acquisition;
        self.owner.check_resources(stage, &mut acquisition)?;
        let local = self.local;
        let sequence = self.sequence;
        ensure!(
            local == stage.storage()?.storage_statement()?,
            "storage_peer_current_ready_stage_changed"
        );
        stage
            .storage()?
            .check_storage_acquisition(&mut acquisition)?;
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (acquisition, local, sequence, expected);
            anyhow::bail!("storage_peer_platform_unsupported");
        }
        #[cfg(target_os = "linux")]
        {
            let (hello, process) = self
                .owner
                .channel
                .receive_storage(stage, &mut acquisition)?;
            let (remote, nonce, request) = hello.current_hello_expected(
                &self.owner.initial,
                sequence,
                &self.nonce,
                &expected,
            )?;
            let (remote, nonce, request) = (remote.clone(), nonce.clone(), request.clone());
            ensure!(
                request.purpose() == self.purpose,
                "storage_peer_current_purpose_changed"
            );
            ensure!(
                self.owner.peer.statement().same_enrollment(&remote),
                "storage_peer_remote_enrollment_changed"
            );
            self.owner
                .origin
                .require_interval(&remote.original, &self.owner.last_remote_request)?;
            let mut peer = Peer::authenticate_request(
                &mut self.owner.peer,
                &hello,
                remote,
                process,
                stage,
                &mut acquisition,
            )?;
            let exchange = CurrentExchange {
                initial: self.owner.initial.clone(),
                sequence,
                request,
                app_stage: peer.statement().digest()?,
                controller_stage: local.digest()?,
                app_nonce: nonce,
                controller_nonce: self.nonce,
            };
            self.owner.check_resources(stage, &mut acquisition)?;
            peer.check(stage, &mut acquisition)?;
            let offer = stage.storage()?.sign_storage_message(Body::CurrentOffer {
                controller: Box::new(local.clone()),
                exchange: exchange.clone(),
            })?;
            self.owner
                .channel
                .send_storage(&offer, stage, &mut acquisition)?;
            self.owner.check_resources(stage, &mut acquisition)?;
            let (ack, process) = self
                .owner
                .channel
                .receive_storage(stage, &mut acquisition)?;
            peer.accept_message(&ack, process, stage, &mut acquisition)?;
            let digest = exchange.digest()?;
            ensure!(
                matches!(&ack.body, Body::CurrentAck { exchange } if *exchange == digest),
                "storage_peer_current_ack_changed"
            );
            self.owner.check_resources(stage, &mut acquisition)?;
            peer.check(stage, &mut acquisition)?;
            let ready = stage
                .storage()?
                .sign_storage_message(Body::CurrentReady { exchange: digest })?;
            self.owner
                .channel
                .send_storage(&ready, stage, &mut acquisition)?;
            let mut phase = CurrentStoragePeerPhase {
                completion: Completion::Waiting,
                backup_stopped: None,
                stopped: None,
                fence: None,
                remote_request: peer.statement().original.clone(),
                owner: self.owner,
                acquisition,
                local,
                exchange,
                peer,
            };
            phase.check(stage)?;
            Ok(phase)
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Completion {
    Waiting,
    ControllerAnnounced,
    AppObserved,
    AppAcknowledged,
    ControllerAcknowledged,
    AppReleased,
    ControllerReleased,
    ControllerStopAnnounced,
    AppStopObserved,
    AppStopAcknowledged,
    ControllerStopped,
    AppFenceObserved,
    ControllerFenceAnnounced,
    AppFenceAcknowledged,
    ControllerFenceConfirmed,
    AppStoppedTerminal,
    ControllerStoppedTerminal,
    ControllerSourceClosed,
    AppSourceClosed,
    AppSourceStopped,
    AppDisposed,
    Refused,
}

impl CurrentStoragePeerPhase<'_> {
    /// Dedicated source-close progress only. Neither terminal state can enter
    /// ordinary completion or release the App hold. Spend before any fallible
    /// native/sign/receive/send operation; uncertainty is permanent refusal.
    fn backup_source_close_packet(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        role: NativeRole,
        closing: Option<&mut crate::security_epoch::native_backup::SourceCloseSigningLoan<'_>>,
    ) -> Result<()> {
        let result = (|| {
            ensure!(
                self.completion == Completion::Waiting
                    && self.local.stage.data.role == role
                    && matches!(role, NativeRole::EpochController | NativeRole::AppHost)
                    && closing.is_some() == (role == NativeRole::EpochController)
                    && self.exchange.request.purpose() == StoragePeerPurpose::ScheduledBackupSource,
                "backup_source_close_order_role_or_purpose"
            );
            self.completion = Completion::Refused;
            self.check(stage)?;
            #[cfg(not(target_os = "linux"))]
            {
                let _ = closing;
                anyhow::bail!("storage_peer_platform_unsupported");
            }
            #[cfg(target_os = "linux")]
            {
                let exchange = self.exchange.digest()?;
                if role == NativeRole::EpochController {
                    let closing = closing
                        .ok_or_else(|| anyhow::anyhow!("backup_source_close_supplier_missing"))?;
                    let message = stage
                        .storage()?
                        .sign_backup_source_closed(closing, &exchange)?;
                    self.owner
                        .channel
                        .send_storage(&message, stage, &mut self.acquisition)?;
                } else {
                    let (message, process) = self
                        .owner
                        .channel
                        .receive_storage(stage, &mut self.acquisition)?;
                    self.peer
                        .accept_message(&message, process, stage, &mut self.acquisition)?;
                    message.body.require_backup_source_closed(&self.exchange)?;
                }
                self.check(stage)?;
                self.completion = if role == NativeRole::EpochController {
                    Completion::ControllerSourceClosed
                } else {
                    Completion::AppSourceClosed
                };
                Ok(())
            }
        })();
        if result.is_err() {
            self.refuse();
        }
        result
    }

    pub(in crate::security_epoch) fn announce_backup_source_closed(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        closing: &mut crate::security_epoch::native_backup::SourceCloseSigningLoan<'_>,
    ) -> Result<()> {
        self.backup_source_close_packet(stage, NativeRole::EpochController, Some(closing))
    }

    pub(in crate::security_epoch) fn await_backup_source_closed(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<()> {
        self.backup_source_close_packet(stage, NativeRole::AppHost, None)
    }

    /// Receive only on the same actual Source phase after SourceClosed. The
    /// Controller's consuming producer remains unavailable. A caller-built
    /// body, another completion, or a parsed digest cannot supply this state.
    pub(in crate::security_epoch) fn await_backup_source_stopped(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ensure!(
                self.completion == Completion::AppSourceClosed
                    && self.backup_stopped.is_none()
                    && self.local.stage.data.role == NativeRole::AppHost
                    && self.exchange.request.purpose() == StoragePeerPurpose::ScheduledBackupSource,
                "backup_source_stopped_order_role_or_purpose"
            );
            self.completion = Completion::Refused;
            self.check(stage)?;
            #[cfg(not(target_os = "linux"))]
            {
                anyhow::bail!("storage_peer_platform_unsupported");
            }
            #[cfg(target_os = "linux")]
            {
                let (message, process) = self
                    .owner
                    .channel
                    .receive_storage(stage, &mut self.acquisition)?;
                self.peer
                    .accept_message(&message, process, stage, &mut self.acquisition)?;
                message.body.require_backup_source_stopped(&self.exchange)?;
                // Retain THIS authenticated complete message before the final
                // independent native post. No body/digest getter is provided.
                self.backup_stopped = Some(message);
                Ok(())
            }
        }));
        let post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check(stage)));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&post, Ok(Ok(()))) {
            self.refuse();
            stage.refuse_serving();
        }
        match requested {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(Err(error)) => Err(error),
            Ok(Ok(())) => match post {
                Err(panic) => std::panic::resume_unwind(panic),
                Ok(result) => {
                    result?;
                    self.completion = Completion::AppSourceStopped;
                    Ok(())
                }
            },
        }
    }

    /// Freeze signed bytes and a prevalidated delivered cursor while the SAME
    /// original is live. No bytes, channel, role or general callback escapes.
    /// The missing terminal join has no sender/disposal implementation yet.
    pub(in crate::security_epoch) fn freeze_backup_app_disposed(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<FrozenBackupAppDisposed> {
        let requested: std::thread::Result<Result<FrozenBackupAppDisposed>> =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                ensure!(
                    self.completion == Completion::AppSourceStopped
                        && self.local.stage.data.role == NativeRole::AppHost
                        && self.exchange.request.purpose()
                            == StoragePeerPurpose::ScheduledBackupSource,
                    "backup_app_disposal_freeze_context"
                );
                self.owner.disposition.check(self.exchange.sequence)?;
                ensure!(
                    matches!(&self.owner, PeerPhaseOwner::Borrowed(_))
                        && self.owner.origin == ConnectionOrigin::Initial,
                    "backup_app_disposal_initial_owner_required"
                );
                self.completion = Completion::Refused;
                self.check(stage)?;
                #[cfg(not(target_os = "linux"))]
                {
                    anyhow::bail!("storage_peer_platform_unsupported");
                }
                #[cfg(target_os = "linux")]
                {
                    let stopped = self
                        .backup_stopped
                        .as_ref()
                        .ok_or_else(|| anyhow::anyhow!("backup_app_disposal_stopped_missing"))?;
                    let mut signing = AppDisposedSigningLoan {
                        local: &self.local,
                        exchange: &self.exchange,
                        stopped,
                        acquisition: &mut self.acquisition,
                        peer: &mut self.peer,
                        attempted: false,
                    };
                    let message = stage.storage()?.sign_backup_app_disposed(&mut signing)?;
                    let native = self.owner.channel.freeze_backup_app_disposed(
                        &message,
                        stage,
                        &mut self.acquisition,
                    )?;
                    Ok(FrozenBackupAppDisposed {
                        native,
                        last_local_request: self.local.original.clone(),
                        last_remote_request: self.remote_request.clone(),
                        sequence: self.exchange.sequence,
                        local: std::marker::PhantomData,
                    })
                }
            }));
        let post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check(stage)));
        if !matches!(&requested, Ok(Ok(_))) || !matches!(&post, Ok(Ok(()))) {
            self.refuse();
            stage.refuse_serving();
        }
        match requested {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(Err(error)) => Err(error),
            Ok(Ok(frozen)) => match post {
                Err(panic) => std::panic::resume_unwind(panic),
                Ok(result) => result.map(|()| frozen),
            },
        }
    }

    /// The actual root supplies only its own frozen value, prepared from this
    /// same borrowed peer before counter finish. No post-retirement live check.
    pub(in crate::security_epoch) fn send_and_publish_backup_app_disposed(
        &mut self,
        frozen: FrozenBackupAppDisposed,
    ) -> Result<()> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = frozen;
            anyhow::bail!("storage_peer_platform_unsupported");
        }
        #[cfg(target_os = "linux")]
        {
            self.owner
                .channel
                .send_frozen_backup_app_disposed(frozen.native)?;
            self.owner.last_local_request = frozen.last_local_request;
            self.owner.last_remote_request = frozen.last_remote_request;
            self.owner.disposition = Disposition::Ready(frozen.sequence);
            self.completion = Completion::AppDisposed;
            Ok(())
        }
    }

    pub(in crate::security_epoch) fn freeze_restore_issuer(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        stop: &crate::security_epoch::kernel::restore::StopSelection,
    ) -> Result<super::super::FrozenRoleIssuer> {
        let requested = (|| {
            self.check(stage)?;
            ensure!(
                matches!(
                    self.exchange.request,
                    super::super::storage_peer_wire::StoragePeerRequest::AdminRead { .. }
                ) && self.completion == Completion::Waiting
                    && self.local.stage.data.role == NativeRole::EpochController,
                "native_restore_same_admin_peer_required"
            );
            self.exchange
                .request
                .admin_action_data()?
                .require_restore_operation_data(&stop.restore_operation)?;
            #[cfg(not(target_os = "linux"))]
            {
                let _ = stop;
                anyhow::bail!("native_restore_peer_platform_unsupported");
            }
            #[cfg(target_os = "linux")]
            {
                // The statement comes ONLY from this actual authenticated,
                // retained App peer, not from an operator/caller projection.
                let app = self.peer.statement().clone();
                super::super::FrozenRoleIssuer::capture_restore(
                    &mut stage.storage()?,
                    &app,
                    self.exchange.request.binding(),
                    stop,
                )
            }
        })();
        let checked = self.check(stage);
        if requested.is_err() || checked.is_err() {
            self.refuse();
        }
        let frozen = requested?;
        checked?;
        Ok(frozen)
    }

    pub(in crate::security_epoch) fn announce_restore_stop(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        issuer: &mut super::super::FrozenRoleIssuer,
    ) -> Result<()> {
        let result = (|| {
            ensure!(
                self.completion == Completion::Waiting
                    && self.exchange.request.purpose() == StoragePeerPurpose::AdminRead,
                "native_restore_stop_peer_order"
            );
            self.completion = Completion::Refused;
            self.check(stage)?;
            #[cfg(not(target_os = "linux"))]
            {
                let _ = issuer;
                anyhow::bail!("native_restore_peer_platform_unsupported");
            }
            #[cfg(target_os = "linux")]
            {
                let body = issuer.stop_message(&mut stage.storage()?, &self.exchange)?;
                let Body::CurrentStop {
                    frozen, signature, ..
                } = &body
                else {
                    anyhow::bail!("native_restore_stop_message_required");
                };
                let data = stop_data(&self.exchange, frozen, signature)?;
                let message = stage.storage()?.sign_storage_message(body)?;
                self.owner
                    .channel
                    .send_storage(&message, stage, &mut self.acquisition)?;
                self.check(stage)?;
                issuer.check(&mut stage.storage()?)?;
                self.stopped = Some(data);
                self.completion = Completion::ControllerStopAnnounced;
                Ok(())
            }
        })();
        if result.is_err() {
            self.refuse();
        }
        result
    }

    pub(in crate::security_epoch) fn await_admin_result(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<super::super::AdminPeerResult> {
        let result = (|| {
            ensure!(
                self.completion == Completion::Waiting
                    && self.local.stage.data.role == NativeRole::AppHost
                    && self.exchange.request.purpose() == StoragePeerPurpose::AdminRead,
                "native_restore_admin_peer_required"
            );
            self.completion = Completion::Refused;
            self.check(stage)?;
            #[cfg(not(target_os = "linux"))]
            anyhow::bail!("native_restore_peer_platform_unsupported");
            #[cfg(target_os = "linux")]
            {
                let (message, process) = self
                    .owner
                    .channel
                    .receive_storage(stage, &mut self.acquisition)?;
                self.peer
                    .accept_message(&message, process, stage, &mut self.acquisition)?;
                self.check(stage)?;
                let digest = self.exchange.digest()?;
                match message.body {
                    Body::CurrentResult { exchange } if exchange == digest => {
                        self.completion = Completion::AppObserved;
                        Ok(super::super::AdminPeerResult::Known)
                    }
                    Body::CurrentStop {
                        exchange,
                        frozen,
                        signature,
                    } if exchange == digest => {
                        ensure!(
                            frozen.selection.app == self.local
                                && &frozen.selection.controller == self.peer.statement()
                                && frozen.policy == self.local.stage.data.policy
                                && frozen.issuer == self.local.certificate.digest()?
                                && frozen.cohort == frozen.selection.history_digest()?,
                            "native_restore_stop_actor_changed"
                        );
                        super::super::protocol::verify(
                            &self.local.certificate.data.public_key,
                            "restore-issuer-frozen",
                            &*frozen,
                            &signature,
                        )?;
                        let data = stop_data(&self.exchange, &frozen, &signature)?;
                        self.stopped = Some(data.clone());
                        self.completion = Completion::AppStopObserved;
                        Ok(super::super::AdminPeerResult::Stop(data))
                    }
                    _ => anyhow::bail!("native_restore_admin_result_changed"),
                }
            }
        })();
        if result.is_err() {
            self.refuse();
        }
        result
    }

    // All stop packets use the existing SAME-original current transcript but
    // distinct signed bodies/states. Ordinary known/ACK/release cannot settle it.
    fn stop_packet(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        data: &super::super::AuthorityStopData,
        expected: Completion,
        next: Completion,
        send: bool,
    ) -> Result<()> {
        let result = (|| {
            ensure!(
                self.completion == expected && self.stopped.as_ref() == Some(data),
                "native_restore_stop_changed_or_spent"
            );
            self.completion = Completion::Refused;
            self.check(stage)?;
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (next, send);
                anyhow::bail!("native_restore_peer_platform_unsupported");
            }
            #[cfg(target_os = "linux")]
            {
                let exchange = self.exchange.digest()?;
                if send {
                    let body = if next == Completion::ControllerStoppedTerminal {
                        Body::CurrentStopReleased {
                            exchange,
                            stopped: data.stopped.clone(),
                        }
                    } else {
                        Body::CurrentStopped {
                            exchange,
                            stopped: data.stopped.clone(),
                        }
                    };
                    let message = stage.storage()?.sign_storage_message(body)?;
                    self.owner
                        .channel
                        .send_storage(&message, stage, &mut self.acquisition)?;
                } else {
                    let (message, process) = self
                        .owner
                        .channel
                        .receive_storage(stage, &mut self.acquisition)?;
                    self.peer
                        .accept_message(&message, process, stage, &mut self.acquisition)?;
                    ensure!(
                        match message.body {
                            Body::CurrentStopped {
                                exchange: actual,
                                stopped,
                            } if next == Completion::ControllerStopped =>
                                actual == exchange && stopped == data.stopped,
                            Body::CurrentStopReleased {
                                exchange: actual,
                                stopped,
                            } if next == Completion::AppStoppedTerminal =>
                                actual == exchange && stopped == data.stopped,
                            _ => false,
                        },
                        "native_restore_stop_packet_changed"
                    );
                }
                self.check(stage)?;
                self.completion = next;
                Ok(())
            }
        })();
        if result.is_err() {
            self.refuse();
        }
        result
    }

    pub(in crate::security_epoch) fn acknowledge_restore_stop(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        data: &super::super::AuthorityStopData,
    ) -> Result<()> {
        self.stop_packet(
            stage,
            data,
            Completion::AppStopObserved,
            Completion::AppStopAcknowledged,
            true,
        )
    }
    pub(in crate::security_epoch) fn await_restore_stopped(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<super::super::AuthorityStopData> {
        let data = self
            .stopped
            .clone()
            .ok_or_else(|| anyhow::anyhow!("native_restore_stop_missing"))?;
        self.stop_packet(
            stage,
            &data,
            Completion::ControllerStopAnnounced,
            Completion::ControllerStopped,
            false,
        )?;
        Ok(data)
    }
    /// A distinct message AFTER the Controller's actual known reservation.
    /// This projection never supplies the native known-send owner itself.
    pub(in crate::security_epoch) fn announce_restore_fence(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        data: &super::super::AuthorityStopData,
        confirmation: &crate::security_epoch::firestore::ReservationConfirmation,
    ) -> Result<()> {
        let result = (|| {
            ensure!(
                self.completion == Completion::ControllerStopped
                    && self.stopped.as_ref() == Some(data)
                    && self.fence.is_none()
                    && self.local.stage.data.role == NativeRole::EpochController,
                "native_restore_fence_peer_order"
            );
            self.completion = Completion::Refused;
            self.check(stage)?;
            #[cfg(not(target_os = "linux"))]
            {
                let _ = confirmation;
                anyhow::bail!("native_restore_peer_platform_unsupported");
            }
            #[cfg(target_os = "linux")]
            {
                let message = stage.storage()?.sign_storage_message(Body::CurrentFence {
                    exchange: self.exchange.digest()?,
                    stopped: data.stopped.clone(),
                    confirmation: Box::new(confirmation.clone()),
                })?;
                self.owner
                    .channel
                    .send_storage(&message, stage, &mut self.acquisition)?;
                self.check(stage)?;
                self.fence = Some(confirmation.clone());
                self.completion = Completion::ControllerFenceAnnounced;
                Ok(())
            }
        })();
        if result.is_err() {
            self.refuse();
        }
        result
    }

    /// The App remains drained and owns the same exclusion while it waits.
    pub(in crate::security_epoch) fn await_restore_fence(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        data: &super::super::AuthorityStopData,
    ) -> Result<crate::security_epoch::firestore::ReservationConfirmation> {
        let result = (|| {
            ensure!(
                self.completion == Completion::AppStopAcknowledged
                    && self.stopped.as_ref() == Some(data)
                    && self.fence.is_none()
                    && self.local.stage.data.role == NativeRole::AppHost,
                "native_restore_fence_peer_order"
            );
            self.completion = Completion::Refused;
            self.check(stage)?;
            #[cfg(not(target_os = "linux"))]
            anyhow::bail!("native_restore_peer_platform_unsupported");
            #[cfg(target_os = "linux")]
            {
                let (message, process) = self
                    .owner
                    .channel
                    .receive_storage(stage, &mut self.acquisition)?;
                self.peer
                    .accept_message(&message, process, stage, &mut self.acquisition)?;
                self.check(stage)?;
                let Body::CurrentFence {
                    exchange,
                    stopped,
                    confirmation,
                } = message.body
                else {
                    anyhow::bail!("native_restore_fence_message_required");
                };
                ensure!(
                    exchange == self.exchange.digest()? && stopped == data.stopped,
                    "native_restore_fence_peer_changed"
                );
                self.fence = Some((*confirmation).clone());
                self.completion = Completion::AppFenceObserved;
                Ok(*confirmation)
            }
        })();
        if result.is_err() {
            self.refuse();
        }
        result
    }

    /// Only the fixed App caller, after its independent complete fresh read
    /// and cohort check, reaches this distinct acknowledgement operation.
    pub(in crate::security_epoch) fn acknowledge_restore_fence(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        data: &super::super::AuthorityStopData,
        confirmation: &crate::security_epoch::firestore::ReservationConfirmation,
    ) -> Result<()> {
        let result = (|| {
            ensure!(
                self.completion == Completion::AppFenceObserved
                    && self.stopped.as_ref() == Some(data)
                    && self.fence.as_ref() == Some(confirmation)
                    && self.local.stage.data.role == NativeRole::AppHost,
                "native_restore_fence_ack_order"
            );
            self.completion = Completion::Refused;
            self.check(stage)?;
            #[cfg(not(target_os = "linux"))]
            anyhow::bail!("native_restore_peer_platform_unsupported");
            #[cfg(target_os = "linux")]
            {
                let message =
                    stage
                        .storage()?
                        .sign_storage_message(Body::CurrentFenceConfirmed {
                            exchange: self.exchange.digest()?,
                            stopped: data.stopped.clone(),
                            confirmation: confirmation.digest_data()?,
                        })?;
                self.owner
                    .channel
                    .send_storage(&message, stage, &mut self.acquisition)?;
                self.check(stage)?;
                self.completion = Completion::AppFenceAcknowledged;
                Ok(())
            }
        })();
        if result.is_err() {
            self.refuse();
        }
        result
    }

    pub(in crate::security_epoch) fn await_restore_fence_confirmed(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        data: &super::super::AuthorityStopData,
        confirmation: &crate::security_epoch::firestore::ReservationConfirmation,
    ) -> Result<()> {
        let result = (|| {
            ensure!(
                self.completion == Completion::ControllerFenceAnnounced
                    && self.stopped.as_ref() == Some(data)
                    && self.fence.as_ref() == Some(confirmation)
                    && self.local.stage.data.role == NativeRole::EpochController,
                "native_restore_fence_ack_order"
            );
            self.completion = Completion::Refused;
            self.check(stage)?;
            #[cfg(not(target_os = "linux"))]
            anyhow::bail!("native_restore_peer_platform_unsupported");
            #[cfg(target_os = "linux")]
            {
                let (message, process) = self
                    .owner
                    .channel
                    .receive_storage(stage, &mut self.acquisition)?;
                self.peer
                    .accept_message(&message, process, stage, &mut self.acquisition)?;
                self.check(stage)?;
                ensure!(
                    matches!(message.body, Body::CurrentFenceConfirmed { exchange, stopped, confirmation: actual }
                    if exchange == self.exchange.digest()? && stopped == data.stopped && actual == confirmation.digest_data()?),
                    "native_restore_fence_ack_changed"
                );
                self.completion = Completion::ControllerFenceConfirmed;
                Ok(())
            }
        })();
        if result.is_err() {
            self.refuse();
        }
        result
    }

    pub(in crate::security_epoch) fn require_restore_stopped(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        data: &super::super::AuthorityStopData,
    ) -> Result<()> {
        let result = (|| {
            self.check(stage)?;
            ensure!(
                self.completion == Completion::ControllerFenceConfirmed
                    && self.stopped.as_ref() == Some(data)
                    && self.fence.is_some(),
                "native_restore_stop_not_retained"
            );
            Ok(())
        })();
        if result.is_err() {
            self.refuse();
        }
        result
    }
    pub(in crate::security_epoch) fn release_restore_stop(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        data: &super::super::AuthorityStopData,
    ) -> Result<()> {
        self.stop_packet(
            stage,
            data,
            Completion::ControllerFenceConfirmed,
            Completion::ControllerStoppedTerminal,
            true,
        )
    }
    pub(in crate::security_epoch) fn await_restore_release(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        data: &super::super::AuthorityStopData,
    ) -> Result<()> {
        self.stop_packet(
            stage,
            data,
            Completion::AppFenceAcknowledged,
            Completion::AppStoppedTerminal,
            false,
        )
    }
    pub(in crate::security_epoch) fn finish_restore_stopped(
        mut self,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<()> {
        self.check(stage)?;
        ensure!(
            matches!(
                self.completion,
                Completion::AppStoppedTerminal | Completion::ControllerStoppedTerminal
            ),
            "native_restore_stop_not_terminal"
        );
        // Closing old authority never makes this old first-holder reusable.
        self.owner.disposition.refuse();
        Ok(())
    }

    /// Close before the actual packet operation. An uncertain send/receive
    /// cannot be repeated or converted into a completion by time or DATA.
    fn completion_packet(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        expected: Completion,
        next: Completion,
        role: NativeRole,
        send: bool,
    ) -> Result<()> {
        let result = (|| {
            ensure!(
                self.completion == expected
                    && self.local.stage.data.role == role
                    && self.exchange.request.purpose() != StoragePeerPurpose::ScheduledBackupSource,
                "storage_peer_completion_order_or_role"
            );
            self.completion = Completion::Refused;
            self.check(stage)?;
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (next, send);
                anyhow::bail!("storage_peer_platform_unsupported");
            }
            #[cfg(target_os = "linux")]
            {
                let digest = self.exchange.digest()?;
                if send {
                    let body = if next == Completion::ControllerReleased {
                        Body::CurrentReleased { exchange: digest }
                    } else if role == NativeRole::EpochController {
                        Body::CurrentResult { exchange: digest }
                    } else {
                        Body::CurrentConsumed { exchange: digest }
                    };
                    let message = stage.storage()?.sign_storage_message(body)?;
                    self.owner
                        .channel
                        .send_storage(&message, stage, &mut self.acquisition)?;
                } else {
                    let (message, process) = self
                        .owner
                        .channel
                        .receive_storage(stage, &mut self.acquisition)?;
                    self.peer
                        .accept_message(&message, process, stage, &mut self.acquisition)?;
                    let kind = match next {
                        Completion::AppObserved => {
                            super::super::storage_peer_wire::CompletionKind::Result
                        }
                        Completion::ControllerAcknowledged => {
                            super::super::storage_peer_wire::CompletionKind::Consumed
                        }
                        Completion::AppReleased => {
                            super::super::storage_peer_wire::CompletionKind::Released
                        }
                        _ => anyhow::bail!("storage_peer_completion_receive_state"),
                    };
                    ensure!(
                        message.body.matches_completion(&digest, kind),
                        "storage_peer_completion_transcript_changed"
                    );
                }
                self.check(stage)?;
                self.completion = next;
                Ok(())
            }
        })();
        if result.is_err() {
            self.refuse();
        }
        result
    }

    pub(crate) fn announce_known(&mut self, stage: &mut EnrolledRoleStage<'_>) -> Result<()> {
        self.completion_packet(
            stage,
            Completion::Waiting,
            Completion::ControllerAnnounced,
            NativeRole::EpochController,
            true,
        )
    }

    pub(crate) fn await_known(&mut self, stage: &mut EnrolledRoleStage<'_>) -> Result<()> {
        self.completion_packet(
            stage,
            Completion::Waiting,
            Completion::AppObserved,
            NativeRole::AppHost,
            false,
        )
    }

    pub(crate) fn acknowledge_known(&mut self, stage: &mut EnrolledRoleStage<'_>) -> Result<()> {
        self.completion_packet(
            stage,
            Completion::AppObserved,
            Completion::AppAcknowledged,
            NativeRole::AppHost,
            true,
        )
    }

    pub(crate) fn await_acknowledgement(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<()> {
        self.completion_packet(
            stage,
            Completion::ControllerAnnounced,
            Completion::ControllerAcknowledged,
            NativeRole::EpochController,
            false,
        )
    }

    pub(crate) fn release_known(&mut self, stage: &mut EnrolledRoleStage<'_>) -> Result<()> {
        self.completion_packet(
            stage,
            Completion::ControllerAcknowledged,
            Completion::ControllerReleased,
            NativeRole::EpochController,
            true,
        )
    }

    pub(crate) fn await_release(&mut self, stage: &mut EnrolledRoleStage<'_>) -> Result<()> {
        self.completion_packet(
            stage,
            Completion::AppAcknowledged,
            Completion::AppReleased,
            NativeRole::AppHost,
            false,
        )
    }

    pub(crate) fn check(&mut self, stage: &mut EnrolledRoleStage<'_>) -> Result<()> {
        let result = (|| {
            self.owner.disposition.check(self.exchange.sequence)?;
            stage.require_purpose(self.exchange.request.purpose().stage_purpose())?;
            self.owner.check_resources(stage, &mut self.acquisition)?;
            ensure!(
                self.local == stage.storage()?.storage_statement()?,
                "storage_peer_current_stage_replaced"
            );
            #[cfg(not(target_os = "linux"))]
            anyhow::bail!("storage_peer_platform_unsupported");
            #[cfg(target_os = "linux")]
            self.peer.check(stage, &mut self.acquisition)
        })();
        if result.is_err() {
            self.refuse();
        }
        result
    }

    pub(crate) fn request(&self) -> &StoragePeerRequest {
        &self.exchange.request
    }

    /// Call only AFTER the storage composite's known result and ALL final
    /// physical/provider/original/consumer checks. This is NOT finish_known of
    /// a consumer: it releases the peer scope and must follow those postchecks.
    pub(crate) fn finish_checked(mut self, stage: &mut EnrolledRoleStage<'_>) -> Result<()> {
        if !matches!(&self.owner, PeerPhaseOwner::Borrowed(_)) {
            self.refuse();
            anyhow::bail!("storage_peer_owned_completion_requires_parent_return");
        }
        self.finish_owner(stage).map(|_| ())
    }

    /// Terminal refusal has no live clock, stage check, network or replacement.
    pub(crate) fn refuse(&mut self) {
        self.completion = Completion::Refused;
        self.owner.disposition.refuse();
        self.acquisition.refuse();
    }
}

impl<'peer> CurrentStoragePeerPhase<'peer> {
    fn finish_owner(mut self, stage: &mut EnrolledRoleStage<'_>) -> Result<PeerPhaseOwner<'peer>> {
        self.check(stage)?;
        ensure!(
            matches!(
                (self.local.stage.data.role, self.completion),
                (NativeRole::AppHost, Completion::AppReleased)
                    | (NativeRole::EpochController, Completion::ControllerReleased)
            ),
            "storage_peer_completion_not_consumed"
        );
        self.owner.last_local_request = self.local.original.clone();
        self.owner.last_remote_request = self.remote_request.clone();
        self.owner.disposition.complete(self.exchange.sequence)?;
        if self.owner.origin == ConnectionOrigin::RestoredFirst {
            self.owner.origin = ConnectionOrigin::RestoredCurrent;
        }
        #[cfg(target_os = "linux")]
        if let PeerPhaseOwner::Restored(owner) = &mut self.owner {
            owner.original = None;
        }
        Ok(self.owner)
    }

    /// Identity/channel return only, after real completion. Its enclosing
    /// restore parent must run all S3 file/counter/original posts before it
    /// restores its private slot. No external parts or permission are returned.
    pub(in crate::security_epoch) fn finish_restored(
        mut self,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<RestoredPeerConnection<'peer>> {
        if !matches!(&self.owner, PeerPhaseOwner::Restored(_)) {
            self.refuse();
            anyhow::bail!("storage_peer_restored_owner_required");
        }
        match self.finish_owner(stage)? {
            PeerPhaseOwner::Restored(owner) => Ok(*owner),
            PeerPhaseOwner::Borrowed(_) => unreachable!("checked restored owner"),
        }
    }
}

#[cfg(target_os = "linux")]
fn stop_data(
    exchange: &super::super::storage_peer_wire::CurrentExchange,
    frozen: &super::super::protocol::FrozenIssuance,
    signature: &str,
) -> Result<super::super::AuthorityStopData> {
    ensure!(
        frozen.selection.admin_binding == *exchange.request.binding()
            && frozen.selection.app.digest()? == exchange.app_stage
            && frozen.selection.controller.digest()? == exchange.controller_stage,
        "native_restore_stop_exchange_changed"
    );
    Ok(super::super::AuthorityStopData {
        admin_binding: frozen.selection.admin_binding.clone(),
        selection: frozen.selection.stop.clone(),
        stopped: Digest::of(&(
            "day2-native-stopped-peer-v1",
            exchange.digest()?,
            frozen,
            signature,
        ))?,
    })
}

#[cfg(test)]
mod restored_origin_tests {
    use super::{ConnectionOrigin, StoragePeerPurpose};
    use crate::security_epoch::native_enrollment::{
        protocol::StagePurpose, storage_peer_wire::OriginalInterval,
    };
    use day2_capabilities::Digest;

    #[test]
    fn restored_connections_admit_only_current_purposes_and_a_strictly_new_first_original() {
        let old = OriginalInterval {
            purpose: StagePurpose::CurrentRole,
            domain: Digest::of(&"old").unwrap(),
            origin_ns: 100,
            deadline_ns: 105,
        };
        let fresh = OriginalInterval {
            domain: Digest::of(&"fresh").unwrap(),
            origin_ns: 900,
            deadline_ns: 905,
            ..old.clone()
        };
        for origin in [
            ConnectionOrigin::Initial,
            ConnectionOrigin::RestoredFirst,
            ConnectionOrigin::RestoredCurrent,
        ] {
            for purpose in [
                StoragePeerPurpose::AdminRead,
                StoragePeerPurpose::CurrentServing,
                StoragePeerPurpose::BootstrapCreate,
                StoragePeerPurpose::BootstrapComplete,
            ] {
                let expected = origin == ConnectionOrigin::Initial
                    || matches!(
                        purpose,
                        StoragePeerPurpose::AdminRead | StoragePeerPurpose::CurrentServing
                    );
                assert_eq!(origin.require_purpose(purpose).is_ok(), expected);
            }
            assert!(origin.require_interval(&fresh, &old).is_ok());
            assert_eq!(
                origin.require_interval(&old, &old).is_ok(),
                origin != ConnectionOrigin::RestoredFirst
            );
        }
        for bad in [
            old.clone(),
            OriginalInterval {
                origin_ns: 100,
                ..fresh.clone()
            },
            OriginalInterval {
                origin_ns: 99,
                ..fresh.clone()
            },
            OriginalInterval {
                domain: old.domain.clone(),
                ..fresh.clone()
            },
        ] {
            assert!(
                ConnectionOrigin::RestoredFirst
                    .require_interval(&bad, &old)
                    .is_err()
            );
        }
        let narrowed = OriginalInterval {
            deadline_ns: 904,
            ..fresh.clone()
        };
        assert!(
            ConnectionOrigin::RestoredCurrent
                .require_interval(&narrowed, &fresh)
                .is_ok()
        );
        let expanded = OriginalInterval {
            deadline_ns: 906,
            ..fresh.clone()
        };
        assert!(
            ConnectionOrigin::RestoredCurrent
                .require_interval(&expanded, &fresh)
                .is_err()
        );
    }
}

#[cfg(test)]
mod disposition_tests {
    use super::Disposition;

    #[test]
    fn notification_is_not_a_phase_and_only_its_exact_sequence_can_begin() {
        let mut state = Disposition::Ready(0);
        assert_eq!(state.notify().unwrap(), 1);
        assert_eq!(state, Disposition::Pending(1));
        assert!(state.complete(1).is_err());
        assert!(state.begin().is_err());
        assert_eq!(state, Disposition::Pending(1));
        state.begin_notified(1).unwrap();
        state.check(1).unwrap();
        assert!(state.begin_notified(1).is_err());
        assert_eq!(state, Disposition::Refused);
        assert!(state.complete(1).is_err());

        let mut changed = Disposition::Ready(7);
        assert_eq!(changed.notify().unwrap(), 8);
        assert!(changed.begin_notified(7).is_err());
        assert_eq!(changed, Disposition::Refused);
        assert!(changed.begin_notified(8).is_err());
    }

    #[test]
    fn only_known_current_completion_allows_a_later_notification() {
        let mut state = Disposition::Ready(0);
        state.notify().unwrap();
        state.begin_notified(1).unwrap();
        state.complete(1).unwrap();
        assert_eq!(state.notify().unwrap(), 2);
        assert!(state.complete(1).is_err());
        state.refuse();
        assert!(state.begin_notified(2).is_err());
        assert!(state.notify().is_err());
    }

    #[test]
    fn unknown_or_abandoned_phase_never_reopens_from_time_or_another_begin() {
        let mut state = Disposition::Ready(0);
        assert_eq!(state.begin().unwrap(), 1);
        assert!(state.begin().is_err());
        assert_eq!(state, Disposition::Busy(1));
        assert!(state.complete(2).is_err());
        assert_eq!(state, Disposition::Busy(1));
        state.refuse();
        assert!(state.complete(1).is_err());
        assert!(state.begin().is_err());
        assert_eq!(state, Disposition::Refused);
    }

    #[test]
    fn late_known_completion_cannot_settle_a_different_paused_phase() {
        let mut state = Disposition::Ready(0);
        let first = state.begin().unwrap();
        state.complete(first).unwrap();
        let second = state.begin().unwrap();
        assert!(state.complete(first).is_err());
        assert!(state.begin().is_err());
        assert_eq!(state, Disposition::Busy(second));
        state.complete(second).unwrap();
        assert_eq!(state, Disposition::Ready(second));
    }

    #[test]
    fn refusal_after_known_result_stays_terminal() {
        let mut state = Disposition::Ready(0);
        let sequence = state.begin().unwrap();
        state.complete(sequence).unwrap();
        state.refuse();
        assert!(state.complete(sequence).is_err());
        assert!(state.begin().is_err());
        assert_eq!(state, Disposition::Refused);
    }

    #[test]
    fn sequence_exhaustion_refuses_before_another_exchange() {
        let mut state = Disposition::Ready(u64::MAX);
        assert!(state.begin().is_err());
        assert_eq!(state, Disposition::Refused);
        assert!(state.complete(0).is_err());
    }
}

#[cfg(test)]
mod restored_transfer_source_tests {
    use quote::ToTokens;

    fn method(source: &str, owner: &str, name: &str) -> syn::ImplItemFn {
        let file = syn::parse_file(source).unwrap();
        let found=file.items.iter().filter_map(|item|match item {
            syn::Item::Impl(item) if matches!(item.self_ty.as_ref(),syn::Type::Path(path) if path.path.segments.last().is_some_and(|p|p.ident==owner))=>Some(item),
            _=>None,
        }).flat_map(|item|item.items.iter()).filter_map(|item|match item {
            syn::ImplItem::Fn(item) if item.sig.ident==name=>Some(item.clone()),_=>None,
        }).collect::<Vec<_>>();
        assert_eq!(found.len(), 1);
        found.into_iter().next().unwrap()
    }

    fn normalized(item: &syn::ImplItemFn) -> String {
        item.to_token_stream()
            .to_string()
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect()
    }

    fn ordered(text: &str, parts: &[&str]) -> bool {
        let mut tail = text;
        for part in parts {
            let Some((_, after)) = tail.split_once(part) else {
                return false;
            };
            tail = after;
        }
        true
    }

    fn private_input(item: &syn::ImplItemFn) -> bool {
        matches!(item.vis, syn::Visibility::Inherited)
            && normalized(item).contains("input:RestoredCurrentPeerPort<'tail>")
    }

    fn app_factory(text: &str) -> bool {
        ordered(
            text,
            &[
                "history.take_current_peer(stage)?",
                "RestoredPeerConnection::from_port(port,stage)",
            ],
        )
    }

    fn leaf_source(text: &str) -> bool {
        text.contains("original.exchange_current_views(acquisition)?")
            && ordered(
                text,
                &[
                    "self.owner.check_resources(stage,acquisition)?",
                    "self.owner.channel.check_restored_source(",
                    "self.tail.check_current(",
                    "letchecked=stage.check()",
                    "requested?",
                    "tail?",
                    "checked",
                ],
            )
    }

    fn source_fields(item: &syn::ImplItemFn) -> Option<&syn::ExprStruct> {
        item.block.stmts.iter().find_map(|statement| {
            let syn::Stmt::Local(local) = statement else {
                return None;
            };
            let syn::Pat::Ident(name) = &local.pat else {
                return None;
            };
            if name.ident != "source" {
                return None;
            }
            let syn::Expr::Struct(value) = local.init.as_ref()?.expr.as_ref() else {
                return None;
            };
            Some(value)
        })
    }

    fn source_shape(value: &syn::ExprStruct) -> bool {
        if !value.path.is_ident("RestoredPeerSource") || value.rest.is_some() {
            return false;
        }
        let actual = value
            .fields
            .iter()
            .map(|field| {
                let name = field.member.to_token_stream().to_string();
                let expression = field
                    .expr
                    .to_token_stream()
                    .to_string()
                    .chars()
                    .filter(|c| !c.is_whitespace())
                    .collect::<String>();
                (name, expression)
            })
            .collect::<Vec<_>>();
        let expected = [
            ("socket", "&self.socket"),
            ("refusal", "&self.refused"),
            ("local", "local"),
            ("remote", "remote"),
            ("binding", "binding"),
        ]
        .map(|(a, b)| (a.to_owned(), b.to_owned()))
        .to_vec();
        actual == expected
    }

    fn controller_source(text: &str) -> bool {
        [
            "Rc::ptr_eq(retained,source.socket)",
            "Rc::ptr_eq(&state.refused,source.refusal)",
            "state.socket.is_none()",
            "self.transcript.is_none()",
            "Some(source.local)==state.controller.as_ref()",
            "app.as_ref()==source.remote",
        ]
        .iter()
        .all(|part| text.matches(part).count() == 1)
    }

    #[test]
    fn transient_transfer_drop_keeps_all_actual_negative_roots_without_positive_work() {
        let actual = method(
            include_str!("../../native_enrollment.rs"),
            "RestoredCurrentPeerPort",
            "drop",
        );
        let expected: syn::Block = syn::parse_quote!({
            if !self.completed {
                #[cfg(target_os = "linux")]
                {
                    self.channel_refusal.set(true);
                    if let Some(original) = &self.native_refusal {
                        original.refuse();
                    }
                }
                if let Some(tail) = &mut self.tail {
                    tail.refuse();
                }
            }
        });
        let guarded = |item: &syn::ImplItemFn| {
            item.block.to_token_stream().to_string() == expected.to_token_stream().to_string()
        };
        assert!(guarded(&actual));
        let mut missing = actual.clone();
        missing.block.stmts.clear();
        assert!(!guarded(&missing));
        let mut disarmed = actual.clone();
        let syn::Stmt::Expr(syn::Expr::If(condition), _) = &mut disarmed.block.stmts[0] else {
            panic!("actual drop condition");
        };
        *condition.cond = syn::parse_quote!(false);
        assert!(!guarded(&disarmed));
        for removed in 0..2 {
            let mut changed = actual.clone();
            let syn::Stmt::Expr(syn::Expr::If(condition), _) = &mut changed.block.stmts[0] else {
                unreachable!();
            };
            let syn::Stmt::Expr(syn::Expr::Block(linux), _) = &mut condition.then_branch.stmts[0]
            else {
                unreachable!();
            };
            linux.block.stmts.remove(removed);
            assert!(!guarded(&changed));
        }
    }

    #[test]
    fn accepting_factories_are_leaf_private_for_parts_and_join_actual_historical_owners() {
        let source = include_str!("continuation.rs");
        let input = method(source, "RestoredPeerConnection", "from_port");
        assert!(private_input(&input));
        let mut public = input.clone();
        public.vis = syn::parse_quote!(pub(in crate::security_epoch::native_enrollment));
        assert!(!private_input(&public));
        let app = normalized(&method(
            source,
            "RestoredPeerConnection",
            "from_app_history",
        ));
        assert!(app_factory(&app));
        let controller = normalized(&method(
            source,
            "RestoredPeerConnection",
            "prepare_controller",
        ));
        assert!(ordered(
            &controller,
            &[
                "peer.take_current_peer(installed,stage)?",
                "Self::from_port(port,stage)?",
                "prepare_current(stage,purpose)"
            ]
        ));
        assert!(!app_factory(&app.replace(
            "history.take_current_peer(stage)?",
            "foreign_port()?"
        )));
        let leaf = method(source, "RestoredPeerConnection", "check_resources");
        // Parse the actual native source; a portable fake owner is not evidence
        // for this Linux resource boundary.
        let text = normalized(&leaf);
        assert!(leaf_source(&text));
        let target = "self.owner.channel.check_restored_source(";
        assert_eq!(text.matches(target).count(), 1);
        let missing = text.replacen(target, "bypassed_source(", 1);
        assert!(!leaf_source(&missing));
    }

    #[test]
    fn actual_socket_provenance_and_one_shot_controller_takes_are_bound_to_the_negative_loan() {
        let source = include_str!("../owner/restore_receiver.rs");
        let transfer = normalized(&method(source, "RestoredWriterPeer", "take_current_peer"));
        assert!(ordered(
            &transfer,
            &[
                "RestoredControllerPortTransfer{",
                "current_transfer_binding(peer,attempt.stage,&mutoriginal)?",
                "current_socket.is_none()",
                "socket.take()",
                "current_socket=Some(Rc::clone(&socket))",
                "transcript.take()",
                "attempt.peer.take()",
                "letchecked=attempt.stage.check()",
                "checked?",
                "attempt.done=true"
            ]
        ));
        assert!(transfer.contains("Rc::clone(&peer.receiver.receiver.refused)"));
        let check = normalized(&method(
            source,
            "InstalledRestoredAppConfirmation",
            "check_current_source",
        ));
        assert!(controller_source(&check));
        for exact in [
            "Rc::ptr_eq(retained,source.socket)",
            "Rc::ptr_eq(&state.refused,source.refusal)",
            "state.socket.is_none()",
            "self.transcript.is_none()",
            "Some(source.local)==state.controller.as_ref()",
            "app.as_ref()==source.remote",
        ] {
            assert!(check.contains(exact), "missing actual source join: {exact}");
            assert_eq!(check.matches(exact).count(), 1);
            assert!(!controller_source(&check.replacen(exact, "unrelated()", 1)));
        }
        let channel_method = method(
            include_str!("../channel.rs"),
            "Channel",
            "check_restored_source",
        );
        let actual = source_fields(&channel_method).unwrap();
        assert!(source_shape(actual));
        for omitted in 0..actual.fields.len() {
            let mut changed = actual.clone();
            changed.fields = changed
                .fields
                .into_iter()
                .enumerate()
                .filter_map(|(index, field)| (index != omitted).then_some(field))
                .collect();
            assert!(!source_shape(&changed));
        }
        let mut foreign = actual.clone();
        foreign.fields[0].expr = syn::parse_quote!(&unrelated.socket);
        assert!(!source_shape(&foreign));
        let channel = normalized(&channel_method);
        assert!(ordered(
            &channel,
            &[
                "tail.check_source(&source)",
                "self.check_storage_open(stage,acquisition)",
                "requested?",
                "checked"
            ]
        ));
    }
}

#[cfg(test)]
mod retained_identity_source_tests {
    use super::*;
    use quote::ToTokens as _;

    fn body(source: &str, owner: &str, name: &str) -> syn::Block {
        let mut found = Vec::new();
        for item in syn::parse_file(source).unwrap().items {
            let syn::Item::Impl(item) = item else {
                continue;
            };
            if !matches!(&*item.self_ty,syn::Type::Path(p)if p.path.segments.len()==1 && p.path.segments[0].ident==owner)
            {
                continue;
            }
            for member in item.items {
                if let syn::ImplItem::Fn(f) = member
                    && f.sig.ident == name
                {
                    found.push(f.block);
                }
            }
        }
        assert_eq!(found.len(), 1);
        found.pop().unwrap()
    }

    fn shape(source: &str) -> bool {
        let expected = [
            (
                "ControllerHolderPeerContinuity",
                "check_retained_identity",
                r#"{
                let result=std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    ensure!(matches!(self.owner.disposition,Disposition::Ready(_)),"storage_peer_retained_busy_or_refused");
                    ensure!(self.identity_attempt.as_ref().is_none_or(|attempt|attempt.checked),"storage_peer_retained_identity_attempt_refused");
                    self.identity_attempt=Some(RetainedPeerIdentityAttempt::empty());
                    let attempt=self.identity_attempt.as_mut().expect("installed actual peer identity attempt");
                    attempt.child=Some(stage.narrow_io_acquisition_retained(5,&mut attempt.narrow)?);
                    self.owner.check_resources(stage,attempt.child.as_mut().expect("installed actual peer identity child"),)?;
                    self.identity_attempt.as_mut().expect("actual completed peer identity attempt").checked=true;
                    Ok(())
                }));
                if !matches!(&result,Ok(Ok(()))) {self.refuse();}
                match result {Err(panic)=>std::panic::resume_unwind(panic),Ok(result)=>result,}
            }"#,
            ),
            (
                "ControllerHolderPeerContinuity",
                "refuse",
                r#"{self.owner.disposition.refuse();if let Some(attempt)=&mut self.identity_attempt {attempt.refuse();}}"#,
            ),
            (
                "RetainedPeerIdentityAttempt",
                "empty",
                r#"{Self{narrow:PendingNativeNarrow::empty(),child:None,checked:false,}}"#,
            ),
            (
                "RetainedPeerIdentityAttempt",
                "refuse",
                r#"{self.checked=false;self.narrow.refuse();if let Some(child)=&mut self.child {child.refuse();}}"#,
            ),
            (
                "RetainedPeerIdentityAttempt",
                "drop",
                r#"{if !self.checked {self.refuse();}}"#,
            ),
        ];
        expected.into_iter().all(|(owner, name, expected)| {
            body(source, owner, name).to_token_stream().to_string()
                == syn::parse_str::<syn::Block>(expected)
                    .unwrap()
                    .to_token_stream()
                    .to_string()
        })
    }

    #[test]
    fn actual_retained_controller_peer_keeps_narrow_before_resources_and_all_negative_roots() {
        let source = include_str!("continuation.rs");
        assert!(shape(source));
        for (owner, name, from, to) in [
            (
                "ControllerHolderPeerContinuity",
                "check_retained_identity",
                "matches ! (self . owner . disposition , Disposition :: Ready (_))",
                "true",
            ),
            (
                "ControllerHolderPeerContinuity",
                "check_retained_identity",
                "narrow_io_acquisition_retained (5 ,",
                "narrow_io_acquisition_retained(6,",
            ),
            (
                "ControllerHolderPeerContinuity",
                "check_retained_identity",
                "self . owner . check_resources",
                "foreign.owner.check_resources",
            ),
            (
                "ControllerHolderPeerContinuity",
                "check_retained_identity",
                "self . identity_attempt = Some (RetainedPeerIdentityAttempt :: empty ()) ;",
                "",
            ),
            (
                "ControllerHolderPeerContinuity",
                "check_retained_identity",
                "self . identity_attempt . as_ref () . is_none_or (| attempt | attempt . checked)",
                "true",
            ),
            (
                "ControllerHolderPeerContinuity",
                "check_retained_identity",
                "narrow_io_acquisition_retained",
                "narrow_io_acquisition",
            ),
            (
                "ControllerHolderPeerContinuity",
                "check_retained_identity",
                "check_resources",
                "unchecked_resources",
            ),
            (
                "ControllerHolderPeerContinuity",
                "check_retained_identity",
                r#"self . identity_attempt . as_mut () . expect ("actual completed peer identity attempt") . checked = true ;"#,
                "",
            ),
            (
                "ControllerHolderPeerContinuity",
                "check_retained_identity",
                "self . refuse () ;",
                "",
            ),
            (
                "ControllerHolderPeerContinuity",
                "refuse",
                "self . owner . disposition . refuse () ;",
                "",
            ),
            (
                "ControllerHolderPeerContinuity",
                "refuse",
                "if let Some (attempt) = & mut self . identity_attempt { attempt . refuse () ; }",
                "",
            ),
            (
                "RetainedPeerIdentityAttempt",
                "refuse",
                "self . narrow . refuse () ;",
                "",
            ),
            (
                "RetainedPeerIdentityAttempt",
                "refuse",
                "child . refuse () ;",
                "",
            ),
            (
                "RetainedPeerIdentityAttempt",
                "drop",
                "self . refuse () ;",
                "",
            ),
        ] {
            let mut parsed = syn::parse_file(source).unwrap();
            let mut count = 0;
            for item in &mut parsed.items {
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
                        count += 1;
                        let actual = f.block.to_token_stream().to_string();
                        assert_eq!(
                            actual.matches(from).count(),
                            1,
                            "actual{owner}::{name} mutation"
                        );
                        f.block = syn::parse_str(&actual.replacen(from, to, 1)).unwrap();
                    }
                }
            }
            assert_eq!(count, 1);
            assert!(!shape(&parsed.to_token_stream().to_string()));
        }
        // Sole actual Controller factory starts without a fabricated child.
        let factory = body(
            source,
            "AuthenticatedControllerFirstHolder",
            "retain_for_activation",
        );
        let text = factory.to_token_stream().to_string();
        assert_eq!(text.matches("identity_attempt : None").count(), 1);
        assert!(!shape(&source.replace(
            "storage_peer_retained_busy_or_refused",
            "removed_ready_guard"
        )));
    }

    #[test]
    fn actual_peer_identity_attempt_drop_preserves_success_and_refuses_uncertain_child() {
        // Actual lower clock/negative primitives only. No peer, enrolled role,
        // Source, file, socket or first-holder owner is constructed.
        for checked in [false, true] {
            let mut original = NativeAcquisition::fixture(
                Digest::new(b"peer-attempt-clock"),
                std::process::id(),
                std::time::Duration::from_secs(10),
                std::time::Duration::from_secs(5),
            );
            let child = original
                .narrow(5, std::time::Duration::from_secs(15))
                .unwrap();
            let actual = RetainedPeerIdentityAttempt {
                narrow: PendingNativeNarrow::empty(),
                child: Some(child),
                checked,
            };
            drop(actual);
            assert_eq!(original.sample().is_ok(), checked);
        }
    }

    #[test]
    fn actual_peer_negative_cleanup_reaches_transferred_narrow_and_held_child() {
        let mut original = NativeAcquisition::fixture(
            Digest::new(b"peer-transferred-negative"),
            std::process::id(),
            std::time::Duration::from_secs(10),
            std::time::Duration::from_secs(5),
        );
        let mut narrow = PendingNativeNarrow::empty();
        let child = original
            .narrow_retained(5, std::time::Duration::from_secs(15), &mut narrow)
            .unwrap();
        let mut actual = RetainedPeerIdentityAttempt {
            narrow,
            child: Some(child),
            checked: true,
        };
        actual.refuse();
        assert!(!actual.checked);
        assert!(actual.child.is_some());
        assert!(original.sample().is_err());
        assert!(actual.child.as_mut().unwrap().sample().is_err());
        actual.refuse();
        assert!(actual.child.is_some() && !actual.checked);
    }
}

#[cfg(test)]
mod backup_source_wait_controls {
    // Compare complete syntax while ignoring only optional trailing commas.
    // Literal contents, call targets, blocks and every statement remain intact.
    trait LayoutTokens: quote::ToTokens {
        fn layout_tokens(&self) -> String {
            fn trim(stream: proc_macro2::TokenStream) -> proc_macro2::TokenStream {
                stream.into_iter().map(|token| match token {
                    proc_macro2::TokenTree::Group(group) => {
                        let mut inner=trim(group.stream()).into_iter().collect::<Vec<_>>();
                        if group.delimiter()!=proc_macro2::Delimiter::Parenthesis && matches!(inner.last(),Some(proc_macro2::TokenTree::Punct(p)) if p.as_char()==',') {inner.pop();}
                        proc_macro2::TokenTree::Group(proc_macro2::Group::new(group.delimiter(),inner.into_iter().collect()))
                    }
                    other => other,
                }).collect()
            }
            trim(self.to_token_stream()).to_string()
        }
    }
    impl<T: quote::ToTokens> LayoutTokens for T {}

    #[test]
    fn optional_layout_commas_preserve_tuple_shape_literals_calls_and_nonterminal_items() {
        let shape = |text: &str| {
            text.parse::<proc_macro2::TokenStream>()
                .unwrap()
                .layout_tokens()
        };
        assert_ne!(shape("(owner,)"), shape("(owner)"));
        assert_ne!(shape("[(owner,)]"), shape("[(owner)]"));
        assert_eq!(shape("[owner,]"), shape("[owner]"));
        assert_eq!(
            shape("Record { field: owner, }"),
            shape("Record { field: owner }")
        );
        assert_ne!(shape("[owner, other]"), shape("[owner]"));
        assert_ne!(shape("checked(owner)"), shape("unchecked(owner)"));
        assert_eq!(shape("call(owner,)"), "call (owner ,)");
        assert_eq!(shape(r#""[owner,]""#), r#""[owner,]""#);
        assert_ne!(shape("|| { checked(); other() }"), shape("|| checked()"));
    }

    use super::source_wait_ready;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    #[derive(Debug)]
    struct Expired;
    impl std::fmt::Display for Expired {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("model expiry")
        }
    }
    impl std::error::Error for Expired {}

    #[test]
    fn model_empty_polls_never_override_expiry_and_ready_at_expiry_is_refused() {
        // DATA-only outcomes for the SAME selector used by the actual loop.
        // This does not construct a stage, clock, pending peer, or native owner.
        for ready in [false, true] {
            for _ in 0..3 {
                assert!(!source_wait_ready(Ok(Ok(false)), Ok(Ok(()))).unwrap());
            }
            let error: anyhow::Error = Expired.into();
            let original = std::ptr::from_ref(error.downcast_ref::<Expired>().unwrap());
            let refused = source_wait_ready(Ok(Ok(ready)), Ok(Err(error))).unwrap_err();
            assert_eq!(
                original,
                std::ptr::from_ref(refused.downcast_ref::<Expired>().unwrap())
            );
        }
    }

    #[test]
    fn model_actual_poll_error_or_panic_remains_primary_after_failed_posts() {
        let error: anyhow::Error = Expired.into();
        let original = std::ptr::from_ref(error.downcast_ref::<Expired>().unwrap());
        let refused = source_wait_ready(
            Ok(Err(error)),
            Ok(Err(anyhow::anyhow!("model hold refused"))),
        )
        .unwrap_err();
        assert_eq!(
            original,
            std::ptr::from_ref(refused.downcast_ref::<Expired>().unwrap())
        );
        let payload: Box<dyn std::any::Any + Send> = Box::new(73_u64);
        let original = std::ptr::from_ref(&*payload);
        let panic = catch_unwind(AssertUnwindSafe(|| {
            source_wait_ready(Err(payload), Ok(Err(Expired.into())))
        }))
        .unwrap_err();
        assert!(std::ptr::addr_eq(original, std::ptr::from_ref(&*panic)));
        assert_eq!(*panic.downcast::<u64>().unwrap(), 73);
    }

    fn method(source: &str, owner: &str, name: &str) -> syn::ImplItemFn {
        let file = syn::parse_file(source).unwrap();
        let methods = file
            .items
            .into_iter()
            .filter_map(|item| match item {
                syn::Item::Impl(item)
                    if matches!(&*item.self_ty,syn::Type::Path(path)
                if path.path.segments.last().is_some_and(|part|part.ident==owner)) =>
                {
                    Some(item)
                }
                _ => None,
            })
            .flat_map(|item| item.items)
            .filter_map(|item| match item {
                syn::ImplItem::Fn(item) if item.sig.ident == name => Some(item),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(methods.len(), 1);
        methods.into_iter().next().unwrap()
    }

    fn function(source: &str, name: &str) -> syn::ItemFn {
        let items = syn::parse_file(source)
            .unwrap()
            .items
            .into_iter()
            .filter_map(|item| match item {
                syn::Item::Fn(item) if item.sig.ident == name => Some(item),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(items.len(), 1);
        items.into_iter().next().unwrap()
    }

    fn exact_ready_loop(actual: &syn::ItemFn) -> bool {
        use syn::visit::Visit;
        #[derive(Default)]
        struct Loops(Vec<syn::ExprLoop>);
        impl<'ast> Visit<'ast> for Loops {
            fn visit_expr_loop(&mut self, item: &'ast syn::ExprLoop) {
                self.0.push(item.clone());
                syn::visit::visit_expr_loop(self, item);
            }
        }
        let expected: syn::ExprLoop = syn::parse_quote!(loop {
            observation.check(stage)?;
            hold.check_drained()?;
            acquisition.remaining()?;
            let polled = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                owner.channel.idle_pending()
            }));
            let native = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                owner.check_resources(stage, &mut acquisition)
            }));
            let held =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| hold.check_drained()));
            let old =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| observation.check(stage)));
            let posts = crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
                native, held, old,
            ]);
            if !matches!(&polled, Ok(Ok(_))) || !matches!(&posts, Ok(Ok(()))) {
                owner.disposition.refuse();
                acquisition.refuse();
                stage.refuse_serving();
                hold.refuse();
            }
            if source_wait_ready(polled, posts)? {
                break;
            }
            std::thread::park_timeout(std::time::Duration::from_millis(5));
        });
        let mut loops = Loops::default();
        loops.visit_block(&actual.block);
        loops.0.len() == 1 && loops.0[0].layout_tokens() == expected.layout_tokens()
    }

    fn closed_source_start(actual: &syn::ImplItemFn) -> bool {
        let Some(syn::Stmt::Local(local))=actual.block.stmts.iter().find(|s|
            matches!(s,syn::Stmt::Local(l)if matches!(&l.pat,syn::Pat::Ident(p)if p.ident=="acquisition"))
        ) else {return false;};
        let Some(init) = &local.init else {
            return false;
        };
        let syn::Expr::Match(selected) = &*init.expr else {
            return false;
        };
        let expected: syn::ExprMatch = syn::parse_quote!(match purpose {
            StoragePeerPurpose::CurrentServing | StoragePeerPurpose::AdminRead => {
                stage.narrow_io_acquisition(5)?
            }
            StoragePeerPurpose::BootstrapCreate | StoragePeerPurpose::BootstrapComplete => {
                stage.storage()?.narrow_storage_bootstrap_io_acquisition(
                    STORAGE_BOOTSTRAP_LIMIT.as_secs().try_into()?,
                )?
            }
            StoragePeerPurpose::ScheduledBackupSource => {
                anyhow::bail!("native_backup_source_supplier_unavailable")
            }
        });
        selected.layout_tokens() == expected.layout_tokens()
    }

    #[test]
    fn actual_source_peer_start_stays_closed_instead_of_borrowing_an_ordinary_clock() {
        let source = include_str!("continuation.rs");
        let actual = method(source, "RetainedPeer", "start_phase");
        assert!(closed_source_start(&actual));
        let at=actual.block.stmts.iter().position(|s|
            matches!(s,syn::Stmt::Local(l)if matches!(&l.pat,syn::Pat::Ident(p)if p.ident=="acquisition"))
        ).unwrap();
        for mode in 0..4 {
            let mut changed = actual.clone();
            let syn::Stmt::Local(local) = &mut changed.block.stmts[at] else {
                unreachable!()
            };
            let syn::Expr::Match(selected) = &mut *local.init.as_mut().unwrap().expr else {
                unreachable!()
            };
            assert_eq!(selected.arms.len(), 3);
            match mode {
                0 => {
                    selected.arms.pop();
                }
                1 => {
                    selected.arms[2].body = syn::parse_quote!({ stage.narrow_io_acquisition(5)? });
                }
                2 => {
                    selected.arms[0].pat = syn::parse_quote!(
                        StoragePeerPurpose::CurrentServing
                            | StoragePeerPurpose::AdminRead
                            | StoragePeerPurpose::ScheduledBackupSource
                    );
                }
                _ => {
                    selected.arms[2].pat = syn::parse_quote!(_);
                }
            }
            assert!(
                !closed_source_start(&changed),
                "closed Source mutant {mode}"
            );
        }
    }

    fn final_phase_posts(source: &str) -> bool {
        let body = method(source, "AppCurrentExchangeStart", "finish")
            .block
            .layout_tokens();
        use syn::visit::Visit;
        #[derive(Default)]
        struct Posts(Vec<String>);
        impl<'ast> Visit<'ast> for Posts {
            fn visit_local(&mut self, item: &'ast syn::Local) {
                if matches!(&item.pat,syn::Pat::Ident(name) if ["phase_owner_post","phase_peer_post","phase_native_post"].iter().any(|v|name.ident==*v))
                {
                    self.0.push(item.layout_tokens());
                }
                syn::visit::visit_local(self, item);
            }
        }
        let mut posts = Posts::default();
        posts.visit_block(&method(source, "AppCurrentExchangeStart", "finish").block);
        let expected: [syn::Stmt; 3] = [
            syn::parse_quote!(let phase_owner_post=std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { phase.owner.check_resources(stage,&mut phase.acquisition) }));),
            syn::parse_quote!(let phase_peer_post=std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { phase.peer.check(stage,&mut phase.acquisition) }));),
            syn::parse_quote!(let phase_native_post=std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| stage.check()));),
        ];
        if posts.0
            != expected
                .iter()
                .map(|stmt| stmt.layout_tokens())
                .collect::<Vec<_>>()
        {
            return false;
        }
        let required = [
            "phase . check (stage)",
            "phase . owner . check_resources (stage , & mut phase . acquisition)",
            "phase . peer . check (stage , & mut phase . acquisition)",
            "[phase_owner_post , phase_peer_post , phase_native_post]",
            "phase . refuse ()",
        ];
        required
            .iter()
            .all(|needle| body.matches(needle).count() == 1)
            && body.find(required[0]) < body.find(required[1])
            && body.find(required[1]) < body.find(required[2])
            && body.find(required[2]) < body.find(required[3])
            && body.find(required[3]) < body.find(required[4])
    }

    #[test]
    fn actual_final_validation_keeps_the_same_fresh_peer_until_failure_posts_finish() {
        let source = include_str!("continuation.rs");
        assert!(final_phase_posts(source));
        // Bind mutations to the one ACTUAL production method. Searching the
        // whole file also matches this test's quoted expectations and strings.
        let actual = method(source, "AppCurrentExchangeStart", "finish");
        let normalized =
            quote::quote! { impl AppCurrentExchangeStart<'_> { #actual } }.layout_tokens();
        let native: syn::Stmt = syn::parse_quote!(let phase_native_post=std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| stage.check())););
        let native = native.layout_tokens();
        let constant: syn::Stmt = syn::parse_quote!(let phase_native_post=Ok(Ok(())););
        assert_eq!(normalized.matches(&native).count(), 1);
        assert!(!final_phase_posts(&normalized.replacen(
            &native,
            &constant.layout_tokens(),
            1
        )));
        for old in [
            "phase . owner . check_resources (stage , & mut phase . acquisition)",
            "phase . peer . check (stage , & mut phase . acquisition)",
            "[phase_owner_post , phase_peer_post , phase_native_post]",
        ] {
            assert_eq!(normalized.matches(old).count(), 1);
            assert!(!final_phase_posts(&normalized.replacen(
                old,
                "unrelated ()",
                1
            )));
        }
    }

    #[test]
    fn actual_ready_loop_mutants_change_the_real_pre_post_and_refusal_statements() {
        use syn::visit::Visit;
        #[derive(Default)]
        struct Loops(Vec<syn::ExprLoop>);
        impl<'ast> Visit<'ast> for Loops {
            fn visit_expr_loop(&mut self, item: &'ast syn::ExprLoop) {
                self.0.push(item.clone());
                syn::visit::visit_expr_loop(self, item);
            }
        }
        let source = include_str!("continuation.rs");
        let actual = function(source, "begin_app_backup_source");
        let mut loops = Loops::default();
        loops.visit_block(&actual.block);
        assert_eq!(loops.0.len(), 1);
        let loop_text = loops.0[0].layout_tokens();
        for (old, new) in [
            ("observation . check", "observation . unchecked"),
            ("hold . check_drained", "hold . unchecked"),
            ("owner . check_resources", "owner . unchecked"),
            ("owner . disposition . refuse", "unrelated"),
            ("[native , held , old]", "[native , held]"),
            ("source_wait_ready (polled , posts)", "Ok (true)"),
        ] {
            assert!(loop_text.contains(old));
            let mutation: syn::ExprLoop = syn::parse_str(&loop_text.replacen(old, new, 1)).unwrap();
            let mut changed = actual.clone();
            let mut replacements = 0;
            for stmt in &mut changed.block.stmts {
                if let syn::Stmt::Expr(syn::Expr::Block(block), _) = stmt {
                    for inner in &mut block.block.stmts {
                        if let syn::Stmt::Expr(syn::Expr::Loop(item), _) = inner {
                            *item = mutation.clone();
                            replacements += 1;
                        }
                    }
                }
            }
            assert_eq!(replacements, 1, "actual loop mutation target {old}");
            assert!(!exact_ready_loop(&changed), "real loop mutant {old}");
        }
    }

    fn guarded_source(source: &str) -> bool {
        let actual = function(source, "begin_app_backup_source");
        let body = actual.block.layout_tokens();
        let post = function(source, "source_preamble_post")
            .block
            .layout_tokens();
        exact_ready_loop(&actual)
            && body.matches(". start_phase").count() == 1
            && body.matches("observation . check (stage)").count() == 4
            && body.matches("hold . check_drained").count() == 4
            && body.matches(". receive_idle").count() == 1
            && body.matches(". notify_idle").count() == 1
            && body.matches("source_preamble_post").count() == 4
            && body.matches("source_wait_ready (polled , posts)").count() == 1
            && matches!((body.find("PeerChannel :: BackupSourceWake"),body.find("PeerChannel :: Storage")),(Some(wake),Some(reply)) if wake<reply)
            && matches!((body.find("Peer :: authenticate_request"),body.find(". finish_backup_source")),(Some(auth),Some(finish)) if auth<finish)
            && !body.contains(". require_sqlite")
            && !body.contains(". sqlite_cohort")
            && body.contains("from_millis (5)")
            && !body.contains("begin_current_stage")
            && !body.contains("NativeAcquisition ::")
            && !body.contains(". complete")
            && !body.contains("Disposition :: Ready")
            && post.matches("owner . check_resources").count() == 1
            && post.matches("hold . check_drained").count() == 1
            && post.matches("observation . check (stage)").count() == 1
            && post.contains("[native , held , old]")
            && post.contains("owner . disposition . refuse")
            && post.contains("stage . refuse_serving")
            && post.contains("hold . refuse")
    }

    #[test]
    fn actual_source_factory_consumes_only_its_wake_under_one_original_and_cannot_rearm() {
        let source = include_str!("continuation.rs");
        assert!(guarded_source(source));
        let parsed = syn::parse_file(source).unwrap();
        let actual = function(source, "begin_app_backup_source");
        for (old, new) in [
            ("PeerChannel :: BackupSourceWake", "PeerChannel :: Storage"),
            ("source_preamble_post", "unchecked"),
            ("source_wait_ready (polled , posts)", "Ok (true)"),
        ] {
            let body = actual.block.layout_tokens();
            assert!(body.contains(old));
            let mut mutation = actual.clone();
            *mutation.block = syn::parse_str(&body.replacen(old, new, 1)).unwrap();
            let mut changed = parsed.clone();
            for item in &mut changed.items {
                if let syn::Item::Fn(item) = item
                    && item.sig.ident == "begin_app_backup_source"
                {
                    *item = mutation.clone();
                }
            }
            assert!(
                !guarded_source(&changed.layout_tokens()),
                "actual source mutant {old}"
            );
        }
        let shared = method(source, "AppCurrentExchangeStart", "finish")
            .block
            .layout_tokens();
        assert_eq!(shared.matches("self . owner").count(), 1);
        assert_eq!(
            shared.matches("owner . channel . receive_storage").count(),
            2
        );
        let selected = method(source, "AppCurrentExchangeStart", "finish_backup_source")
            .block
            .layout_tokens();
        assert!(
            selected.find("file . require_sqlite").unwrap()
                < selected.find("let peer_post").unwrap()
        );
        assert!(selected.find("let hold_post").unwrap() < selected.find("self . finish").unwrap());
    }

    fn keeper_observation_guard(source: &str) -> bool {
        let body = method(source, "AppCurrentExchangeStart", "finish_backup_source")
            .block
            .layout_tokens();
        let before = "observation . check (stage)";
        let keeper = "file . require_sqlite (stage)";
        let old: syn::Stmt = syn::parse_quote!(let old_post=std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| observation.check(stage))););
        body.matches(before).count() == 2
            && body.matches(keeper).count() == 1
            && body.find(before) < body.find(keeper)
            && body.contains(&old.layout_tokens())
            && body.contains("[owner_post , peer_post , file_post , hold_post , old_post]")
            && body.find("let old_post") < body.find("self . finish")
    }

    #[test]
    fn actual_saved_old_observation_is_checked_after_wait_before_keeper_and_in_independent_posts() {
        let source = include_str!("continuation.rs");
        assert!(keeper_observation_guard(source));
        let normalized = syn::parse_file(source).unwrap().layout_tokens();
        let actual =
            method(source, "AppCurrentExchangeStart", "finish_backup_source").layout_tokens();
        for (old, new) in [
            ("observation . check (stage)", "Ok (())"),
            (
                "[owner_post , peer_post , file_post , hold_post , old_post]",
                "[owner_post , peer_post , file_post , hold_post]",
            ),
        ] {
            assert!(actual.contains(old));
            let changed = actual.replacen(old, new, 1);
            assert_eq!(normalized.matches(&actual).count(), 1);
            assert!(!keeper_observation_guard(
                &normalized.replacen(&actual, &changed, 1)
            ));
        }
        let old: syn::Stmt = syn::parse_quote!(let old_post=std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| observation.check(stage))););
        let replacement: syn::Stmt = syn::parse_quote!(let old_post=Ok(Ok(())););
        assert_eq!(actual.matches(&old.layout_tokens()).count(), 1);
        let changed = actual.replace(&old.layout_tokens(), &replacement.layout_tokens());
        assert!(!keeper_observation_guard(
            &normalized.replacen(&actual, &changed, 1)
        ));
    }
}

// The factored native packet owner is closed material, never a transferable
// signer, permission, descriptor getter or DATA-constructible role.

#[cfg(test)]
mod backup_disposal_receiver_controls {
    use quote::ToTokens;

    fn selected(source: &str, owner: &str, name: &str) -> syn::ImplItemFn {
        let file = syn::parse_file(source).unwrap();
        let methods = file.items.into_iter().filter_map(|item| match item {
            syn::Item::Impl(item) if matches!(&*item.self_ty,syn::Type::Path(path) if path.path.segments.last().is_some_and(|part|part.ident==owner)) => Some(item), _ => None,
        }).flat_map(|item|item.items).filter_map(|item|match item {syn::ImplItem::Fn(item) if item.sig.ident==name=>Some(item),_=>None}).collect::<Vec<_>>();
        assert_eq!(methods.len(), 1);
        methods.into_iter().next().unwrap()
    }

    fn replace_receiver(source: &str, body: &str) -> String {
        let mut file = syn::parse_file(source).unwrap();
        let mut count = 0;
        for item in &mut file.items {
            if let syn::Item::Impl(item) = item
                && matches!(&*item.self_ty,syn::Type::Path(path) if path.path.segments.last().is_some_and(|part|part.ident=="CurrentStoragePeerPhase"))
            {
                for member in &mut item.items {
                    if let syn::ImplItem::Fn(member) = member
                        && member.sig.ident == "await_backup_source_stopped"
                    {
                        count += 1;
                        member.block = syn::parse_str(body).unwrap();
                    }
                }
            }
        }
        assert_eq!(count, 1, "the actual unique receiver");
        file.to_token_stream().to_string()
    }

    fn ordered(body: &str, parts: &[&str]) -> bool {
        let mut remaining = body;
        for part in parts {
            let Some(index) = remaining.find(part) else {
                return false;
            };
            remaining = &remaining[index + part.len()..];
        }
        true
    }

    fn receiver_shape(source: &str) -> bool {
        let actual = selected(
            source,
            "CurrentStoragePeerPhase",
            "await_backup_source_stopped",
        );
        let body = actual.block.to_token_stream().to_string();
        actual.sig.inputs.len() == 2
            && ordered(
                &body,
                &[
                    "self . completion == Completion :: AppSourceClosed",
                    "self . backup_stopped . is_none ()",
                    "self . local . stage . data . role == NativeRole :: AppHost",
                    "self . exchange . request . purpose () == StoragePeerPurpose :: ScheduledBackupSource",
                    "self . completion = Completion :: Refused",
                    "self . check (stage) ?",
                    "self . owner . channel . receive_storage",
                    "self . peer . accept_message (& message , process , stage , & mut self . acquisition",
                    "message . body . require_backup_source_stopped (& self . exchange",
                    "self . backup_stopped = Some (message)",
                    "let post = std :: panic :: catch_unwind",
                    "self . check (stage)",
                    "if ! matches !",
                    "self . refuse ()",
                    "stage . refuse_serving ()",
                    "match requested",
                    "Err (panic) => std :: panic :: resume_unwind (panic)",
                    "Ok (Err (error)) => Err (error)",
                    "Ok (Ok (())) => match post",
                    "result ?",
                    "self . completion = Completion :: AppSourceStopped",
                ],
            )
            && body.matches("self . check (stage)").count() == 2
            && body.matches("receive_storage").count() == 1
            && body.matches("accept_message").count() == 1
            && body.matches("require_backup_source_stopped").count() == 1
            && body
                .matches("self . backup_stopped = Some (message)")
                .count()
                == 1
            && ![
                "sign_storage_message",
                "finish_checked",
                "begin_current",
                "finish_known",
                "clear (",
                "take (",
                "Ready",
            ]
            .iter()
            .any(|part| body.contains(part))
    }

    #[test]
    fn actual_stopped_receiver_authenticates_before_projection_and_keeps_packet_before_all_exit_posts()
     {
        let source = include_str!("continuation.rs");
        assert!(receiver_shape(source));
        let actual = selected(
            source,
            "CurrentStoragePeerPhase",
            "await_backup_source_stopped",
        );
        let body = actual.block.to_token_stream().to_string();
        for (old, new) in [
            ("self . completion == Completion :: AppSourceClosed", "true"),
            ("self . backup_stopped . is_none ()", "true"),
            (
                "self . local . stage . data . role == NativeRole :: AppHost",
                "true",
            ),
            (
                "self . exchange . request . purpose () == StoragePeerPurpose :: ScheduledBackupSource",
                "true",
            ),
            ("self . completion = Completion :: Refused", "unrelated ()"),
            (
                "self . peer . accept_message (& message , process , stage , & mut self . acquisition",
                "Ok::<(),anyhow::Error>(()",
            ),
            (
                "message . body . require_backup_source_stopped (& self . exchange",
                "Ok::<(),anyhow::Error>(()",
            ),
            (
                "self . backup_stopped = Some (message)",
                "self . backup_stopped = None",
            ),
            (
                "let post = std :: panic :: catch_unwind",
                "let post = unrelated",
            ),
            ("self . refuse ()", "unrelated ()"),
            ("stage . refuse_serving ()", "unrelated ()"),
            ("result ?", "Ok::<(),anyhow::Error>(())?"),
        ] {
            assert_eq!(body.matches(old).count(), 1, "actual mutation {old}");
            assert!(
                !receiver_shape(&replace_receiver(source, &body.replacen(old, new, 1))),
                "{old}"
            );
        }
        for index in 0..2 {
            let old = "self . check (stage)";
            let at = body.match_indices(old).nth(index).unwrap().0;
            let mut changed = body.clone();
            changed.replace_range(at..at + old.len(), "unrelated (stage)");
            assert!(!receiver_shape(&replace_receiver(source, &changed)));
        }
    }

    #[test]
    fn stopped_wait_keeps_the_actual_physical_old_and_native_parents_and_never_disposes() {
        for (source, owner, callee, stage) in [
            (
                include_str!("../../storage_authority/initial/backup_source.rs"),
                "AppBackupPhysical",
                "self . peer . await_backup_source_stopped (stage)",
                "stage",
            ),
            (
                include_str!("../../bootstrap/scheduled_backup/source.rs"),
                "AppBackupSourcePhase",
                "self . physical . await_source_stopped (self . stage)",
                "self . stage",
            ),
        ] {
            let actual = selected(source, owner, "await_source_stopped");
            let body = actual.block.to_token_stream().to_string();
            assert!(ordered(
                &body,
                &[
                    "let requested = std :: panic :: catch_unwind",
                    "self . check",
                    callee,
                    "let post = std :: panic :: catch_unwind",
                    "self . check",
                    "if ! matches !",
                    "self . refuse ()"
                ]
            ));
            assert_eq!(body.matches("self . check").count(), 2);
            assert_eq!(body.matches(callee).count(), 1);
            assert!(!body.contains("Ready"));
            if stage == "stage" {
                assert!(body.contains("settle_scheduled_backup_posts ([requested , post])"));
                assert!(body.contains("stage . refuse_serving ()"));
            } else {
                assert!(body.contains("settle_source_result (requested , post)"));
            }
        }
        let bootstrap = include_str!("../../bootstrap/scheduled_backup/source.rs");
        let actual = selected(bootstrap, "AppBackupSourcePhase", "dispose");
        let body = actual.block.to_token_stream().to_string();
        assert!(ordered(
            &body,
            &[
                "self . check () ?",
                "self . await_source_closed () ?",
                "self . await_source_stopped () ?",
                "self . check () ?",
                "AppBackupSourceObservation",
                "self . physical . finish_source",
            ]
        ));
        assert_eq!(body.matches("self . await_source_stopped ()").count(), 1);
        assert!(!body.contains("Ready") && !body.contains("finish_known"));
    }
    fn mutate_method(source: &str, owner: &str, name: &str, old: &str, new: &str) -> String {
        let actual = selected(source, owner, name);
        let body = actual.block.to_token_stream().to_string();
        assert_eq!(body.matches(old).count(), 1, "actual target {name}/{old}");
        let mut file = syn::parse_file(source).unwrap();
        let mut count = 0;
        for item in &mut file.items {
            if let syn::Item::Impl(item) = item
                && matches!(&*item.self_ty,syn::Type::Path(path) if path.path.segments.last().is_some_and(|part|part.ident==owner))
            {
                for member in &mut item.items {
                    if let syn::ImplItem::Fn(member) = member
                        && member.sig.ident == name
                    {
                        count += 1;
                        member.block = syn::parse_str(&body.replacen(old, new, 1)).unwrap();
                    }
                }
            }
        }
        assert_eq!(count, 1);
        file.to_token_stream().to_string()
    }

    fn fields(method: &syn::ImplItemFn, name: &str, expected: &[(&str, &str)]) -> bool {
        use syn::visit::Visit;
        struct Records<'name> {
            name: &'name str,
            found: Vec<syn::ExprStruct>,
        }
        impl<'ast> Visit<'ast> for Records<'_> {
            fn visit_expr_struct(&mut self, record: &'ast syn::ExprStruct) {
                if record
                    .path
                    .segments
                    .last()
                    .is_some_and(|part| part.ident == self.name)
                {
                    self.found.push(record.clone());
                }
                syn::visit::visit_expr_struct(self, record);
            }
        }
        fn expression(expression: &syn::Expr) -> String {
            let mut expression = expression.clone();
            match &mut expression {
                syn::Expr::Call(call) if call.args.trailing_punct() => {
                    call.args.pop_punct();
                }
                syn::Expr::MethodCall(call) if call.args.trailing_punct() => {
                    call.args.pop_punct();
                }
                _ => {}
            }
            expression.to_token_stream().to_string()
        }
        let mut records = Records {
            name,
            found: Vec::new(),
        };
        records.visit_block(&method.block);
        let [record] = records.found.as_slice() else {
            return false;
        };
        record.rest.is_none()
            && record.fields.len() == expected.len()
            && record
                .fields
                .iter()
                .zip(expected)
                .all(|(actual, (name, value))| {
                    matches!(&actual.member,syn::Member::Named(actual) if actual==name)
                        && expression(&actual.expr)
                            == expression(&syn::parse_str::<syn::Expr>(value).unwrap())
                })
    }

    fn freeze_shape(source: &str) -> bool {
        let actual = selected(
            source,
            "CurrentStoragePeerPhase",
            "freeze_backup_app_disposed",
        );
        let body = actual.block.to_token_stream().to_string();
        actual.sig.inputs.len() == 2
            && ordered(
                &body,
                &[
                    "self . completion == Completion :: AppSourceStopped",
                    "self . local . stage . data . role == NativeRole :: AppHost",
                    "self . exchange . request . purpose () == StoragePeerPurpose :: ScheduledBackupSource",
                    "self . completion = Completion :: Refused",
                    "self . check (stage)",
                    "self . backup_stopped . as_ref ()",
                    "AppDisposedSigningLoan {",
                    "local : & self . local",
                    "exchange : & self . exchange",
                    "stopped",
                    "acquisition : & mut self . acquisition",
                    "peer : & mut self . peer",
                    "attempted : false",
                    "sign_backup_app_disposed (& mut signing)",
                    "self . owner . channel . freeze_backup_app_disposed (& message , stage , & mut self . acquisition",
                    "Ok (FrozenBackupAppDisposed {",
                    "local : std :: marker :: PhantomData",
                    "let post = std :: panic :: catch_unwind",
                    "self . check (stage)",
                    "if ! matches !",
                    "self . refuse ()",
                    "stage . refuse_serving ()",
                    "match requested",
                    "Ok (Err (error)) => Err (error)",
                    "Ok (Ok (frozen)) => match post",
                    "result . map (| () | frozen)",
                ],
            )
            && fields(
                &actual,
                "AppDisposedSigningLoan",
                &[
                    ("local", "&self.local"),
                    ("exchange", "&self.exchange"),
                    ("stopped", "stopped"),
                    ("acquisition", "&mut self.acquisition"),
                    ("peer", "&mut self.peer"),
                    ("attempted", "false"),
                ],
            )
            && fields(
                &actual,
                "FrozenBackupAppDisposed",
                &[
                    ("native", "native"),
                    ("last_local_request", "self.local.original.clone()"),
                    ("last_remote_request", "self.remote_request.clone()"),
                    ("sequence", "self.exchange.sequence"),
                    ("local", "std::marker::PhantomData"),
                ],
            )
            && body.matches("self . check (stage)").count() == 2
            && body.matches("AppDisposedSigningLoan {").count() == 1
            && body.matches("sign_backup_app_disposed").count() == 1
            && ![
                "send_storage",
                "net :: send",
                "finish_known",
                "Ready",
                "begin_current",
            ]
            .iter()
            .any(|word| body.contains(word))
    }

    fn key_shape(source: &str) -> bool {
        let actual = selected(source, "EnrolledStorageStage", "sign_backup_app_disposed");
        let body = actual.block.to_token_stream().to_string();
        actual.sig.inputs.len() == 2
            && ordered(
                &body,
                &[
                    "signing . begin_signing ()",
                    "self . stage . require_current_role ()",
                    "self . stage . owner . role == NativeRole :: AppHost",
                    "signing . prepare_data (self . stage)",
                    "Body :: BackupAppDisposed { exchange , stopped }",
                    "self . stage . check ()",
                    "self . stage . owner . key . sign (\"initial-storage-message\" , & (& sender , & body)",
                    "self . stage . check ()",
                    "Ok (Message {",
                    "let post = std :: panic :: catch_unwind",
                    "signing . check (self . stage)",
                    "signing . refuse ()",
                    "self . stage . refuse_serving ()",
                    "match requested",
                    "Ok (Err (error)) => Err (error)",
                    "Ok (Ok (message)) => match post",
                    "result . map (| () | message)",
                ],
            )
            && fields(
                &actual,
                "Message",
                &[
                    ("sender", "sender"),
                    ("body", "body"),
                    ("signature", "signature"),
                ],
            )
            && body.matches("self . stage . check ()").count() == 2
            && body.matches(". key . sign (").count() == 1
            && !body.contains("sign_storage_message")
    }

    fn packet_shape(source: &str) -> bool {
        let actual = selected(source, "Channel", "freeze_backup_app_disposed");
        let body = actual.block.to_token_stream().to_string();
        actual.sig.inputs.len() == 4
            && ordered(
                &body,
                &[
                    "self . check_storage_open (stage , acquisition)",
                    "stage . require_current_role ()",
                    "stage . storage () ? . storage_statement ()",
                    "local . stage . data . role == NativeRole :: AppHost",
                    "Body :: BackupAppDisposed",
                    "message . verify (& local)",
                    "serde_json :: to_vec (message)",
                    "! bytes . is_empty () && bytes . len () <= MAX_PACKET",
                    "self . transcript . as_ref ()",
                    ". clone ()",
                    "let frame = message . body . frame ()",
                    "delivered . select_frame (frame)",
                    "delivered . begin (Direction :: Send , Self :: observation (acquisition)",
                    "delivered . delivered (frame , Self :: observation (acquisition)",
                    "self . check_storage_open (stage , acquisition)",
                    "Ok (FrozenBackupAppDisposedPacket {",
                    "socket : Rc :: clone (& self . socket)",
                    "refused : Rc :: clone (& self . refused)",
                    "bytes",
                    "delivered",
                    "if result . is_err ()",
                    "self . refuse ()",
                    "acquisition . refuse ()",
                ],
            )
            && fields(
                &actual,
                "FrozenBackupAppDisposedPacket",
                &[
                    ("socket", "Rc::clone(&self.socket)"),
                    ("refused", "Rc::clone(&self.refused)"),
                    ("bytes", "bytes"),
                    ("delivered", "delivered"),
                    (
                        "failure",
                        "Some(anyhow::Error::new(super::BackupAppDisposedSendFailure { errno: None, short: None, }))",
                    ),
                ],
            )
            && body
                .matches("self . check_storage_open (stage , acquisition)")
                .count()
                == 2
            && ![
                "net :: send",
                "receive_storage",
                "wait (",
                "poll (",
                "self . transcript =",
                "FreshPage",
                "begin_current",
            ]
            .iter()
            .any(|word| body.contains(word))
    }

    #[test]
    fn actual_terminal_freeze_uses_same_authenticated_source_key_and_socket_without_publishing() {
        let peer = include_str!("continuation.rs");
        let key = include_str!("../owner/storage.rs");
        let channel = include_str!("../channel/storage.rs");
        assert!(freeze_shape(peer));
        assert!(key_shape(key));
        assert!(packet_shape(channel));
        for (source, owner, name, old, new, guard) in [
            (
                peer,
                "CurrentStoragePeerPhase",
                "freeze_backup_app_disposed",
                "self . completion == Completion :: AppSourceStopped",
                "true",
                freeze_shape as fn(&str) -> bool,
            ),
            (
                peer,
                "CurrentStoragePeerPhase",
                "freeze_backup_app_disposed",
                "self . completion = Completion :: Refused",
                "unrelated ()",
                freeze_shape,
            ),
            (
                peer,
                "CurrentStoragePeerPhase",
                "freeze_backup_app_disposed",
                "local : & self . local",
                "local : & other",
                freeze_shape,
            ),
            (
                peer,
                "CurrentStoragePeerPhase",
                "freeze_backup_app_disposed",
                "exchange : & self . exchange",
                "exchange : & other",
                freeze_shape,
            ),
            (
                peer,
                "CurrentStoragePeerPhase",
                "freeze_backup_app_disposed",
                "self . backup_stopped . as_ref ()",
                "other . as_ref ()",
                freeze_shape,
            ),
            (
                key,
                "EnrolledStorageStage",
                "sign_backup_app_disposed",
                "signing . begin_signing ()",
                "Ok::<(),anyhow::Error>(())",
                key_shape,
            ),
            (
                key,
                "EnrolledStorageStage",
                "sign_backup_app_disposed",
                "signing . prepare_data (self . stage)",
                "other_data ()",
                key_shape,
            ),
            (
                key,
                "EnrolledStorageStage",
                "sign_backup_app_disposed",
                "Body :: BackupAppDisposed",
                "Body :: CurrentConsumed",
                key_shape,
            ),
            (
                key,
                "EnrolledStorageStage",
                "sign_backup_app_disposed",
                "let post = std :: panic :: catch_unwind",
                "let post = unrelated",
                key_shape,
            ),
            (
                channel,
                "Channel",
                "freeze_backup_app_disposed",
                "message . verify (& local)",
                "Ok::<(),anyhow::Error>(())",
                packet_shape,
            ),
            (
                channel,
                "Channel",
                "freeze_backup_app_disposed",
                "bytes . len () <= MAX_PACKET",
                "true",
                packet_shape,
            ),
            (
                channel,
                "Channel",
                "freeze_backup_app_disposed",
                "socket : Rc :: clone (& self . socket)",
                "socket : Rc :: clone (& other)",
                packet_shape,
            ),
            (
                channel,
                "Channel",
                "freeze_backup_app_disposed",
                "delivered . select_frame (frame)",
                "Ok::<(),anyhow::Error>(())",
                packet_shape,
            ),
        ] {
            assert!(
                !guard(&mutate_method(source, owner, name, old, new)),
                "{name}/{old}"
            );
        }
    }

    fn body_with_parsed_ensures(method: &syn::ImplItemFn) -> String {
        use syn::{parse::Parser, visit::Visit};
        #[derive(Default)]
        struct Ensures(Vec<(String, String)>);
        impl<'ast> Visit<'ast> for Ensures {
            fn visit_macro(&mut self, mac: &'ast syn::Macro) {
                if mac.path.is_ident("ensure") {
                    let args =
                        syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated
                            .parse2(mac.tokens.clone())
                            .unwrap();
                    self.0.push((
                        mac.to_token_stream().to_string(),
                        quote::quote!(ensure!(#args)).to_string(),
                    ));
                }
                syn::visit::visit_macro(self, mac);
            }
        }
        let mut ensures = Ensures::default();
        ensures.visit_block(&method.block);
        let mut body = method.block.to_token_stream().to_string();
        for (raw, parsed) in ensures.0 {
            body = body.replace(&raw, &parsed);
        }
        body
    }

    fn loan_data_shape(source: &str) -> bool {
        use syn::visit::Visit;
        let method = selected(source, "AppDisposedSigningLoan", "prepare_data");
        let body = method.block.to_token_stream().to_string();
        #[derive(Default)]
        struct Hashes(Vec<syn::ExprCall>);
        impl<'ast> Visit<'ast> for Hashes {
            fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
                if matches!(&*call.func,syn::Expr::Path(path) if path.path.segments.iter().map(|part|part.ident.to_string()).collect::<Vec<_>>()==["Digest","of"])
                {
                    self.0.push(call.clone());
                }
                syn::visit::visit_expr_call(self, call);
            }
        }
        let mut hashes = Hashes::default();
        hashes.visit_block(&method.block);
        let [hash] = hashes.0.as_slice() else {
            return false;
        };
        let Some(syn::Expr::Reference(reference)) = hash.args.first() else {
            return false;
        };
        let syn::Expr::Tuple(tuple) = &*reference.expr else {
            return false;
        };
        hash.args.len() == 1
            && tuple.elems.len() == 2
            && matches!(&tuple.elems[0],syn::Expr::Lit(value) if matches!(&value.lit,syn::Lit::Str(value) if value.value()=="day2-backup-app-disposed-stopped-body-v1"))
            && tuple.elems[1].to_token_stream().to_string() == "& self . stopped . body"
            && ordered(
                &body,
                &[
                    "self . check (stage)",
                    "self . local . digest ()",
                    "self . exchange . digest ()",
                    "Digest :: of",
                ],
            )
    }

    #[test]
    fn actual_signing_loan_spends_before_native_checks_and_never_selects_from_incoming_ack() {
        let source = include_str!("continuation.rs");
        let begin = selected(source, "AppDisposedSigningLoan", "begin_signing")
            .block
            .to_token_stream()
            .to_string();
        assert!(ordered(
            &begin,
            &[
                "std :: mem :: replace (& mut self . attempted , true)",
                "self . refuse ()",
                "backup_app_disposal_signing_spent"
            ]
        ));
        let check = body_with_parsed_ensures(&selected(source, "AppDisposedSigningLoan", "check"));
        assert!(ordered(
            &check,
            &[
                "self . attempted",
                "self . local . stage . data . role == NativeRole :: AppHost",
                "self . exchange . request . purpose () == StoragePeerPurpose :: ScheduledBackupSource",
                "stage . require_current_role ()",
                "self . local == & stage . storage () ? . storage_statement ()",
                "check_storage_acquisition (self . acquisition)",
                "self . peer . check (stage , self . acquisition)",
                "self . stopped . verify (self . peer . statement ())",
                "self . stopped . body . require_backup_source_stopped (self . exchange)",
                "if result . is_err ()",
                "self . refuse ()",
            ]
        ));
        assert!(loan_data_shape(source));
        for (old, new) in [
            ("self . check (stage)", "Ok::<(),anyhow::Error>(())"),
            (
                "\"day2-backup-app-disposed-stopped-body-v1\"",
                "\"other domain\"",
            ),
            ("& self . stopped . body", "& other_body"),
        ] {
            assert!(!loan_data_shape(&mutate_method(
                source,
                "AppDisposedSigningLoan",
                "prepare_data",
                old,
                new
            )));
        }
        let final_parents = include_str!("../../bootstrap/scheduled_backup/source.rs");
        let finish = selected(
            final_parents,
            "AppBackupSourceObservation",
            "finish_counter",
        )
        .block
        .to_token_stream()
        .to_string();
        assert!(ordered(
            &finish,
            &[
                "let requested = std :: panic :: catch_unwind",
                "self . reads . finish (stage)",
                "let native = std :: panic :: catch_unwind",
                "stage . check_current_selection",
                "if ! matches !",
                "self . refuse ()",
                "stage . refuse_serving ()",
                "settle_source_result (requested , native)"
            ]
        ));
        assert_eq!(finish.matches("self . reads . finish").count(), 1);
        assert!(!finish.contains("self . check"));
        assert!(!finish.contains("lineage"));
    }
}
