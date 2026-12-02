//! A nested borrow, never a self-referential replacement of PeerFence. The
//! original pending Controller phase remains closed throughout source use.
use super::{
    AppContinuation, AppFileContinuity, AppInitialStorageContinuity, CurrentControllerStoragePhase,
    CurrentPhysicalFilePhase, CurrentStoragePeerPhase, Digest, EnrolledRoleStage, PeerFence,
};
use crate::security_epoch::bootstrap::{
    AppBackupSourceObservation, ScheduledBackupSourceGuards, settle_scheduled_backup_posts,
};
use anyhow::{Result, ensure};

pub(in crate::security_epoch) struct ControllerBackupPhysical<'source, 'storage, 'role> {
    file: &'source mut CurrentPhysicalFilePhase<'storage, 'role>,
    peer: CurrentStoragePeerPhase<'source>,
    continuation: &'source mut bool,
    binding: Digest,
    action: Digest,
    exclusion: super::super::native_volume::PendingBackupOperationLock,
}

impl<'storage, 'role> CurrentControllerStoragePhase<'storage, 'role> {
    /// The distinct source route uses this same retained peer and saved stage.
    /// It cannot admit a generic Current/admin peer or a restored file.
    pub(in crate::security_epoch) fn begin_scheduled_backup_source<'source>(
        &'source mut self,
        guards: &mut ScheduledBackupSourceGuards<'_, '_, '_, '_>,
        binding: Digest,
        action: Digest,
    ) -> Result<ControllerBackupPhysical<'source, 'storage, 'role>> {
        self.file.require_scheduled_backup_warm_source()?;
        self.check()?;
        guards.check(&mut self.file)?;
        guards.require_request_selection_data(&binding, &action)?;
        let PeerFence::Retained(peer) = &mut self.peer else {
            self.file.refuse();
            anyhow::bail!("backup_source_initial_retained_peer_required");
        };
        let stage = self.file.controller_stage_after_check()?;
        // This producer still reaches the closed native Source-purpose gate.
        // The complete App keeper/exclusion route must qualify before opening it.
        let ready = peer.prepare_backup_source(stage, &binding, &action)?;
        let peer = ready.accept_backup_source(stage, &binding, &action)?;
        let mut source = ControllerBackupPhysical {
            file: &mut self.file,
            peer,
            continuation: &mut *self.continuation,
            binding,
            action,
            exclusion: super::super::native_volume::PendingBackupOperationLock::capture_data(),
        };
        source.prepare_exclusion(guards)?;
        source.check(guards)?;
        Ok(source)
    }
}

impl ControllerBackupPhysical<'_, '_, '_> {
    pub(in crate::security_epoch) fn capture_ack_attempt_fixed(
        &mut self,
        guards: &mut ScheduledBackupSourceGuards<'_, '_, '_, '_>,
        transfer: &mut crate::security_epoch::native_backup::PendingArchiveTransferState,
    ) -> Result<std::convert::Infallible> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check(guards)?;
            guards.capture_ack_attempt_fixed(self.file.controller_stage_after_check()?, transfer)
        }));
        let post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check(guards)));
        self.refuse();
        guards.refuse();
        transfer.refuse_data();
        match requested {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(Err(error)) => Err(error),
            Ok(Ok(unavailable)) => {
                // Uninhabited even if the fixed callee were accidentally
                // replaced: there is no successful custody-only completion.
                let _ = post;
                match unavailable {}
            }
        }
    }

    pub(in crate::security_epoch) fn announce_source_closed(
        &mut self,
        guards: &mut ScheduledBackupSourceGuards<'_, '_, '_, '_>,
        closing: &mut crate::security_epoch::native_backup::SourceCloseSigningLoan<'_>,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check(guards)?;
            self.peer
                .announce_backup_source_closed(self.file.controller_stage_after_check()?, closing)
        }));
        let post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check(guards)));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&post, Ok(Ok(()))) {
            self.refuse();
            guards.refuse();
            closing.refuse();
        }
        match settle_scheduled_backup_posts([requested, post]) {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }

    pub(in crate::security_epoch) fn bind_source_close_signer(
        &mut self,
        guards: &mut ScheduledBackupSourceGuards<'_, '_, '_, '_>,
        signing: &mut crate::security_epoch::native_backup::SourceCloseSigningState,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check(guards)?;
            self.peer
                .bind_backup_source_close_signer(self.file.controller_stage_after_check()?, signing)
        }));
        let post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check(guards)));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&post, Ok(Ok(()))) {
            self.refuse();
            guards.refuse();
        }
        match settle_scheduled_backup_posts([requested, post]) {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }

    fn prepare_exclusion(
        &mut self,
        guards: &mut ScheduledBackupSourceGuards<'_, '_, '_, '_>,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ensure!(!*self.continuation, "backup_source_parent_released");
            guards.require_request_selection_data(&self.binding, &self.action)?;
            guards.check(self.file)?;
            self.file.check()?;
            self.peer.check(self.file.controller_stage_after_check()?)?;
            self.file.prepare_backup_operation_lock(&mut self.exclusion)
        }));
        // Even failed/partial lock admission retains every actual File through
        // the same independent source checks before any disposal.
        let posted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check(guards)));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&posted, Ok(Ok(()))) {
            self.refuse();
            guards.refuse();
        }
        match settle_scheduled_backup_posts([requested, posted]) {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }

    pub(in crate::security_epoch) fn send_capture_fixed(
        &mut self,
        guards: &mut ScheduledBackupSourceGuards<'_, '_, '_, '_>,
        transfer: &mut crate::security_epoch::native_backup::PendingArchiveTransferState,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check(guards)?;
            guards.send_capture_fixed(
                self.file.controller_stage_after_check()?,
                transfer,
                &mut self.exclusion,
            )
        }));
        let post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check(guards)));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&post, Ok(Ok(()))) {
            self.refuse();
            guards.refuse();
            transfer.refuse_data();
        }
        match requested {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(Err(error)) => Err(error),
            Ok(Ok(())) => match post {
                Err(panic) => std::panic::resume_unwind(panic),
                Ok(result) => result,
            },
        }
    }

    pub(in crate::security_epoch) fn send_page_fixed(
        &mut self,
        guards: &mut ScheduledBackupSourceGuards<'_, '_, '_, '_>,
        transfer: &mut crate::security_epoch::native_backup::PendingArchiveTransferState,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check(guards)?;
            guards.send_page_fixed(self.file.controller_stage_after_check()?, transfer)
        }));
        let post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check(guards)));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&post, Ok(Ok(()))) {
            self.refuse();
            guards.refuse();
            transfer.refuse_data();
        }
        match requested {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(Err(error)) => Err(error),
            Ok(Ok(())) => match post {
                Err(panic) => std::panic::resume_unwind(panic),
                Ok(result) => result,
            },
        }
    }

    pub(in crate::security_epoch) fn send_controller_response_fixed(
        &mut self,
        guards: &mut ScheduledBackupSourceGuards<'_, '_, '_, '_>,
        transfer: &mut crate::security_epoch::native_backup::PendingArchiveTransferState,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check(guards)?;
            guards
                .send_controller_response_fixed(self.file.controller_stage_after_check()?, transfer)
        }));
        let post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check(guards)));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&post, Ok(Ok(()))) {
            self.refuse();
            guards.refuse();
            transfer.refuse_data();
        }
        match requested {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(Err(error)) => Err(error),
            Ok(Ok(())) => match post {
                Err(panic) => std::panic::resume_unwind(panic),
                Ok(result) => result,
            },
        }
    }

    pub(in crate::security_epoch) fn receive_issuer_challenge_fixed(
        &mut self,
        guards: &mut ScheduledBackupSourceGuards<'_, '_, '_, '_>,
        transfer: &mut crate::security_epoch::native_backup::PendingArchiveTransferState,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check(guards)?;
            guards
                .receive_issuer_challenge_fixed(self.file.controller_stage_after_check()?, transfer)
        }));
        let post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check(guards)));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&post, Ok(Ok(()))) {
            self.refuse();
            guards.refuse();
            transfer.refuse_data();
        }
        match requested {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(Err(error)) => Err(error),
            Ok(Ok(())) => match post {
                Err(panic) => std::panic::resume_unwind(panic),
                Ok(result) => result,
            },
        }
    }

    pub(in crate::security_epoch) fn sign_controller_source_fixed(
        &mut self,
        guards: &mut ScheduledBackupSourceGuards<'_, '_, '_, '_>,
        transfer: &mut crate::security_epoch::native_backup::PendingArchiveTransferState,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check(guards)?;
            guards.sign_controller_source_fixed(self.file.controller_stage_after_check()?, transfer)
        }));
        let post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check(guards)));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&post, Ok(Ok(()))) {
            self.refuse();
            guards.refuse();
            transfer.refuse_data();
        }
        match requested {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(Err(error)) => Err(error),
            Ok(Ok(())) => match post {
                Err(panic) => std::panic::resume_unwind(panic),
                Ok(result) => result,
            },
        }
    }

    pub(in crate::security_epoch) fn sign_pending(
        &mut self,
        guards: &mut ScheduledBackupSourceGuards<'_, '_, '_, '_>,
        transfer: &mut crate::security_epoch::native_backup::PendingArchiveTransferState,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check(guards)?;
            guards.sign_pending(self.file.controller_stage_after_check()?, transfer)
        }));
        let post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check(guards)));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&post, Ok(Ok(()))) {
            self.refuse();
            guards.refuse();
            transfer.refuse_data();
        }
        match requested {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(Err(error)) => Err(error),
            Ok(Ok(())) => match post {
                Err(panic) => std::panic::resume_unwind(panic),
                Ok(result) => result,
            },
        }
    }

    pub(in crate::security_epoch) fn check_archive_graph(
        &mut self,
        guards: &mut ScheduledBackupSourceGuards<'_, '_, '_, '_>,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check(guards)?;
            guards.check_archive_graph(self.file, &mut self.exclusion)
        }));
        let post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check(guards)));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&post, Ok(Ok(()))) {
            self.refuse();
            guards.refuse();
        }
        match requested {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(Err(error)) => Err(error),
            Ok(Ok(())) => match post {
                Err(panic) => std::panic::resume_unwind(panic),
                Ok(result) => result,
            },
        }
    }
    /// Native file/current-peer and all actual outer parents bracket the
    /// named read. Every old observation and budget remains in its own slot.
    pub(in crate::security_epoch) fn read_before_source(
        &mut self,
        guards: &mut ScheduledBackupSourceGuards<'_, '_, '_, '_>,
    ) -> Result<()> {
        self.check(guards)?;
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            guards.read_before_source(self.file)
        }));
        let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check(guards)));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&checked, Ok(Ok(()))) {
            self.refuse();
            guards.refuse();
        }
        match requested {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(Err(error)) => Err(error),
            Ok(Ok(())) => match checked {
                Err(panic) => std::panic::resume_unwind(panic),
                Ok(result) => result,
            },
        }
    }

    /// Native file/current-peer and all actual outer parents bracket the
    /// named read. Every old observation and budget remains in its own slot.
    pub(in crate::security_epoch) fn read_after_close(
        &mut self,
        guards: &mut ScheduledBackupSourceGuards<'_, '_, '_, '_>,
    ) -> Result<()> {
        self.check(guards)?;
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            guards.read_after_close(self.file)
        }));
        let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check(guards)));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&checked, Ok(Ok(()))) {
            self.refuse();
            guards.refuse();
        }
        match requested {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(Err(error)) => Err(error),
            Ok(Ok(())) => match checked {
                Err(panic) => std::panic::resume_unwind(panic),
                Ok(result) => result,
            },
        }
    }

    pub(in crate::security_epoch) fn check(
        &mut self,
        guards: &mut ScheduledBackupSourceGuards<'_, '_, '_, '_>,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ensure!(!*self.continuation, "backup_source_parent_released");
            guards.require_request_selection_data(&self.binding, &self.action)?;
            self.file.check()?;
            self.peer.check(self.file.controller_stage_after_check()?)?;
            let request = self.peer.request();
            let (_, action) = request.backup_source_data()?;
            ensure!(
                request.binding() == &self.binding && action == &self.action,
                "backup_source_peer_action_changed"
            );
            self.file.check_backup_operation_lock(&mut self.exclusion)?;
            Ok(())
        }));
        let parents =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| guards.check(self.file)));
        let peer = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.peer.check(self.file.controller_stage()?)
        }));
        let file = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.file.check()));
        let exclusion = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.file.post_backup_operation_lock(&mut self.exclusion)
        }));
        let posts = settle_scheduled_backup_posts([parents, peer, file, exclusion]);
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&posts, Ok(Ok(()))) {
            self.refuse();
            guards.refuse();
        }
        match requested {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(Err(error)) => Err(error),
            Ok(Ok(())) => match posts {
                Err(panic) => std::panic::resume_unwind(panic),
                Ok(result) => result,
            },
        }
    }

    /// Static opened-file comparisons run before the Backup handle exists.
    /// They never replace the source Connection or open an auxiliary MAIN.
    pub(in crate::security_epoch) fn check_opened_database(
        &mut self,
        guards: &mut ScheduledBackupSourceGuards<'_, '_, '_, '_>,
        db: &rusqlite::Connection,
    ) -> Result<()> {
        self.check(guards)?;
        let (cohort, _) = self.peer.request().backup_source_data()?;
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.file.check_opened_admin_database(db, cohort)
        }));
        let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check(guards)));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&checked, Ok(Ok(()))) {
            self.refuse();
            guards.refuse();
        }
        match requested {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(Err(error)) => Err(error),
            Ok(Ok(())) => match checked {
                Err(panic) => std::panic::resume_unwind(panic),
                Ok(result) => result,
            },
        }
    }

    /// Complete activated MAIN/WAL/SHM comparison, outside live Backup steps.
    pub(in crate::security_epoch) fn check_activated_database(
        &mut self,
        guards: &mut ScheduledBackupSourceGuards<'_, '_, '_, '_>,
        db: &rusqlite::Connection,
    ) -> Result<()> {
        self.check(guards)?;
        let (cohort, _) = self.peer.request().backup_source_data()?;
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.file.check_admin_database(db, cohort)
        }));
        let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check(guards)));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&checked, Ok(Ok(()))) {
            self.refuse();
            guards.refuse();
        }
        match requested {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(Err(error)) => Err(error),
            Ok(Ok(())) => match checked {
                Err(panic) => std::panic::resume_unwind(panic),
                Ok(result) => result,
            },
        }
    }

    pub(in crate::security_epoch) fn refuse(&mut self) {
        *self.continuation = false;
        self.exclusion.refuse();
        self.file.refuse();
        self.peer.refuse();
    }
}

impl Drop for ControllerBackupPhysical<'_, '_, '_> {
    fn drop(&mut self) {
        self.refuse();
    }
}

const _: () = {
    macro_rules! assert_not_impl {
        ($owner:ty,$bound:path) => {{
            trait Ambiguous<T> {
                fn check() {}
            }
            impl<T: ?Sized> Ambiguous<()> for T {}
            impl<T: ?Sized + $bound> Ambiguous<u8> for T {}
            let _ = <$owner as Ambiguous<_>>::check;
        }};
    }
    assert_not_impl!(ControllerBackupPhysical<'static, 'static, 'static>, Clone);
    assert_not_impl!(ControllerBackupPhysical<'static, 'static, 'static>, Copy);
    assert_not_impl!(ControllerBackupPhysical<'static, 'static, 'static>, Default);
    assert_not_impl!(
        ControllerBackupPhysical<'static, 'static, 'static>,
        std::fmt::Debug
    );
    assert_not_impl!(ControllerBackupPhysical<'static, 'static, 'static>, Send);
    assert_not_impl!(ControllerBackupPhysical<'static, 'static, 'static>, Sync);
    assert_not_impl!(
        ControllerBackupPhysical<'static, 'static, 'static>,
        serde::Serialize
    );
    assert_not_impl!(
        ControllerBackupPhysical<'static, 'static, 'static>,
        serde::Deserialize<'static>
    );
    assert_not_impl!(
        ControllerBackupPhysical<'static, 'static, 'static>,
        std::os::fd::AsFd
    );
    assert_not_impl!(
        ControllerBackupPhysical<'static, 'static, 'static>,
        std::os::fd::AsRawFd
    );
    assert_not_impl!(
        ControllerBackupPhysical<'static, 'static, 'static>,
        std::os::fd::IntoRawFd
    );
    assert_not_impl!(
        ControllerBackupPhysical<'static, 'static, 'static>,
        std::ops::Deref
    );
    assert_not_impl!(
        ControllerBackupPhysical<'static, 'static, 'static>,
        AsRef<std::fs::File>
    );
    assert_not_impl!(
        ControllerBackupPhysical<'static, 'static, 'static>,
        std::borrow::Borrow<std::fs::File>
    );
    assert_not_impl!(AppBackupPhysical<'static, 'static>, Clone);
    assert_not_impl!(AppBackupPhysical<'static, 'static>, Copy);
    assert_not_impl!(AppBackupPhysical<'static, 'static>, Default);
    assert_not_impl!(AppBackupPhysical<'static, 'static>, std::fmt::Debug);
    assert_not_impl!(AppBackupPhysical<'static, 'static>, Send);
    assert_not_impl!(AppBackupPhysical<'static, 'static>, Sync);
    assert_not_impl!(AppBackupPhysical<'static, 'static>, serde::Serialize);
    assert_not_impl!(
        AppBackupPhysical<'static, 'static>,
        serde::Deserialize<'static>
    );
    assert_not_impl!(AppBackupPhysical<'static, 'static>, std::os::fd::AsFd);
    assert_not_impl!(AppBackupPhysical<'static, 'static>, std::os::fd::AsRawFd);
    assert_not_impl!(AppBackupPhysical<'static, 'static>, std::os::fd::IntoRawFd);
    assert_not_impl!(AppBackupPhysical<'static, 'static>, std::os::fd::FromRawFd);
    assert_not_impl!(AppBackupPhysical<'static, 'static>, AsRef<std::fs::File>);
    assert_not_impl!(
        AppBackupPhysical<'static, 'static>,
        std::borrow::Borrow<std::fs::File>
    );
    assert_not_impl!(AppBackupPhysical<'static, 'static>, std::ops::Deref);
    assert_not_impl!(AppBackupPhysicalTail<'static, 'static>, Clone);
    assert_not_impl!(AppBackupPhysicalTail<'static, 'static>, Copy);
    assert_not_impl!(AppBackupPhysicalTail<'static, 'static>, Default);
    assert_not_impl!(AppBackupPhysicalTail<'static, 'static>, std::fmt::Debug);
    assert_not_impl!(AppBackupPhysicalTail<'static, 'static>, Send);
    assert_not_impl!(AppBackupPhysicalTail<'static, 'static>, Sync);
    assert_not_impl!(AppBackupPhysicalTail<'static, 'static>, std::ops::Deref);
    assert_not_impl!(AppBackupPhysicalTail<'static, 'static>, std::os::fd::AsFd);
    assert_not_impl!(
        AppBackupPhysicalTail<'static, 'static>,
        std::os::fd::AsRawFd
    );
    assert_not_impl!(
        AppBackupPhysicalTail<'static, 'static>,
        std::os::fd::IntoRawFd
    );
    assert_not_impl!(
        AppBackupPhysicalTail<'static, 'static>,
        AsRef<std::fs::File>
    );
    assert_not_impl!(AppBackupPhysicalTail<'static, 'static>, serde::Serialize);
    assert_not_impl!(
        AppBackupPhysicalTail<'static, 'static>,
        serde::Deserialize<'static>
    );
};

/// The real first RW keeper and actual installed negative hold stay borrowed
/// for this exact authenticated Source exchange. No generic Current completion
/// or SQL/getter can escape through this owner.
pub(in crate::security_epoch) struct AppBackupPhysical<'storage, 'ledger> {
    file: &'storage mut AppFileContinuity,
    peer: CurrentStoragePeerPhase<'storage>,
    continuation: &'storage mut AppContinuation,
    hold: &'storage mut crate::oauth::native_management::AppBackupExclusion<'ledger>,
    request: crate::security_epoch::native_enrollment::StoragePeerRequest,
    completed: bool,
}

impl AppInitialStorageContinuity {
    pub(in crate::security_epoch) fn backup_source_pending(&mut self) -> Result<bool> {
        ensure!(
            matches!(self.ready, AppContinuation::Ready),
            "app_backup_source_not_idle"
        );
        self.peer.backup_source_pending()
    }

    /// Construction failure still posts the actual parents, including the
    /// Busy/refused peer. It never creates a replacement request or rearms it.
    pub(in crate::security_epoch) fn check_backup_source_attempt(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        hold: &mut crate::oauth::native_management::AppBackupExclusion<'_>,
    ) -> Result<()> {
        let held = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| hold.check_drained()));
        let file = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.file.check_current(stage)
        }));
        let peer = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.peer.check_retained_identity(stage)
        }));
        let posts = settle_scheduled_backup_posts([held, file, peer]);
        if !matches!(&posts, Ok(Ok(()))) {
            self.refuse();
            hold.refuse();
        }
        match posts {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }

    /// The same first keeper, actual installed issuance hold and native peer
    /// remain exclusively borrowed. The source phase exposes no ordinary
    /// completion, reader, role, or hold-disposal method.
    pub(in crate::security_epoch) fn begin_backup_source<'storage, 'ledger>(
        &'storage mut self,
        stage: &mut EnrolledRoleStage<'_>,
        hold: &'storage mut crate::oauth::native_management::AppBackupExclusion<'ledger>,
        observation: &mut AppBackupSourceObservation<'_, '_>,
    ) -> Result<AppBackupPhysical<'storage, 'ledger>> {
        hold.check_drained()?;
        let ready = std::mem::replace(&mut self.ready, AppContinuation::Refused);
        ensure!(
            matches!(ready, AppContinuation::Ready),
            "app_backup_source_ready_required"
        );
        self.ready = AppContinuation::Busy;
        let peer = self
            .peer
            .begin_backup_source(stage, &mut self.file, hold, observation)?;
        // Inert copy of the actual immutable request, with no fallible work
        // between peer birth and retaining it in the complete physical owner.
        let request = peer.request().clone();
        let mut physical = AppBackupPhysical {
            file: &mut self.file,
            peer,
            continuation: &mut self.ready,
            hold,
            request,
            completed: false,
        };
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            // Common completion performed real packet I/O. Recheck the SAME
            // OLD observation before this second keeper/cohort boundary.
            observation.check(stage)?;
            physical.check(stage)
        }));
        let old =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| observation.check(stage)));
        let current =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| physical.check(stage)));
        let native = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| stage.check()));
        let posts = settle_scheduled_backup_posts([old, current, native]);
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&posts, Ok(Ok(()))) {
            physical.refuse();
            stage.refuse_serving();
        }
        match requested {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(Err(error)) => return Err(error),
            Ok(Ok(())) => match posts {
                Err(panic) => std::panic::resume_unwind(panic),
                Ok(result) => result?,
            },
        }
        Ok(physical)
    }
}

impl AppBackupPhysical<'_, '_> {
    pub(in crate::security_epoch) fn await_source_closed(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check(stage)?;
            self.peer.await_backup_source_closed(stage)
        }));
        let post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check(stage)));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&post, Ok(Ok(()))) {
            self.refuse();
            stage.refuse_serving();
        }
        match settle_scheduled_backup_posts([requested, post]) {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }

    pub(in crate::security_epoch) fn await_source_stopped(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check(stage)?;
            self.peer.await_backup_source_stopped(stage)
        }));
        let post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check(stage)));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&post, Ok(Ok(()))) {
            self.refuse();
            stage.refuse_serving();
        }
        match settle_scheduled_backup_posts([requested, post]) {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }

    pub(in crate::security_epoch) fn check(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.continuation.check()?;
            self.hold.check_drained()?;
            self.file.require_sqlite(stage)?;
            self.peer.check(stage)?;
            let request = self.peer.request();
            ensure!(
                request == &self.request,
                "app_backup_source_request_changed"
            );
            let (cohort, _) = request.backup_source_data()?;
            ensure!(
                &self.file.sqlite_cohort(stage)? == cohort,
                "app_backup_source_keeper_changed"
            );
            Ok(())
        }));
        let hold =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.hold.check_drained()));
        let file = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.file.check_current(stage)
        }));
        let peer =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.peer.check(stage)));
        let posts = settle_scheduled_backup_posts([hold, file, peer]);
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&posts, Ok(Ok(()))) {
            self.refuse();
            stage.refuse_serving();
        }
        match requested {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(Err(error)) => Err(error),
            Ok(Ok(())) => match posts {
                Err(panic) => std::panic::resume_unwind(panic),
                Ok(result) => result,
            },
        }
    }

    pub(in crate::security_epoch) fn refuse(&mut self) {
        *self.continuation = AppContinuation::Refused;
        self.hold.refuse();
        self.file.refuse();
        self.peer.refuse();
    }
}

impl Drop for AppBackupPhysical<'_, '_> {
    fn drop(&mut self) {
        if !self.completed {
            self.refuse();
        }
    }
}

/// Nonescaping actual physical custody, split only inside finish_source. It
/// contains no hold: the original hold retains its exact borrowed ledger slot
/// through the terminal call. No reader, descriptor, stage or packet is lent.
pub(in crate::security_epoch) struct AppBackupPhysicalTail<'terminal, 'storage> {
    file: &'terminal mut AppFileContinuity,
    peer: &'terminal mut CurrentStoragePeerPhase<'storage>,
    continuation: &'terminal mut AppContinuation,
    physical_completed: &'terminal mut bool,
    request: &'terminal crate::security_epoch::native_enrollment::StoragePeerRequest,
    completed: bool,
}

impl AppBackupPhysicalTail<'_, '_> {
    pub(in crate::security_epoch) fn check(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.continuation.check()?;
            self.file.require_sqlite(stage)?;
            self.peer.check(stage)?;
            ensure!(
                self.peer.request() == self.request,
                "app_backup_terminal_request_changed"
            );
            let (cohort, _) = self.request.backup_source_data()?;
            ensure!(
                &self.file.sqlite_cohort(stage)? == cohort,
                "app_backup_terminal_keeper_changed"
            );
            Ok(())
        }));
        let file = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.file.check_current(stage)
        }));
        let peer =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.peer.check(stage)));
        let posts = settle_scheduled_backup_posts([file, peer]);
        crate::security_epoch::bootstrap::settle_source_result(requested, posts)
    }

    pub(in crate::security_epoch) fn freeze(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<crate::security_epoch::native_enrollment::FrozenBackupAppDisposed> {
        self.peer.freeze_backup_app_disposed(stage)
    }

    pub(in crate::security_epoch) fn send_and_publish(
        &mut self,
        frozen: crate::security_epoch::native_enrollment::FrozenBackupAppDisposed,
    ) -> Result<()> {
        self.peer.send_and_publish_backup_app_disposed(frozen)
    }

    pub(in crate::security_epoch) fn commit_ready(&mut self) {
        *self.continuation = AppContinuation::Ready;
        *self.physical_completed = true;
        self.completed = true;
    }

    pub(in crate::security_epoch) fn refuse(&mut self) {
        *self.continuation = AppContinuation::Refused;
        self.file.refuse();
        self.peer.refuse();
    }
}

impl Drop for AppBackupPhysicalTail<'_, '_> {
    fn drop(&mut self) {
        if !self.completed {
            self.refuse();
        }
    }
}

impl<'storage, 'ledger> AppBackupPhysical<'storage, 'ledger> {
    pub(in crate::security_epoch) fn finish_source<
        'terminal,
        'counter,
        'parents,
        'stage,
        'role,
        'carrier,
    >(
        &'terminal mut self,
        observation: AppBackupSourceObservation<'counter, 'parents>,
        stage: &'stage mut EnrolledRoleStage<'role>,
        carrier: crate::security_epoch::native_enrollment::AppBackupCarrierTail<'carrier>,
        source_completed: &'terminal mut bool,
        app_valid: &'terminal mut bool,
    ) -> Result<()> {
        let physical = AppBackupPhysicalTail {
            file: self.file,
            peer: &mut self.peer,
            continuation: self.continuation,
            physical_completed: &mut self.completed,
            request: &self.request,
            completed: false,
        };
        let mut terminal = crate::security_epoch::native_enrollment::AppBackupTerminal::capture(
            physical,
            observation,
            stage,
            carrier,
            source_completed,
            app_valid,
        );
        let prepared =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| terminal.prepare()));
        self.hold.post_source_action(prepared)?;
        self.hold.finish_source(&mut terminal)
    }
}
