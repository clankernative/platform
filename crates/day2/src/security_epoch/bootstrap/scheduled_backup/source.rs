//! A nonescaping reborrow of the actual pending capture parents. These checks
//! are not a native source factory, a receipt or a replacement observation.
use super::super::ActiveAppStorageContinuity;
use super::super::{ActiveLineage, ActiveObservation};
use super::retained_reads::ScheduledBackupReadSlots;
use super::{
    CounterRequest, EpochStore, KnownScheduledBackupRoot, PendingScheduledBackupCapture,
    settle_scheduled_backup_posts,
};
use crate::security_epoch::storage_authority::{AppBackupPhysical, ControllerBackupPhysical};
use crate::security_epoch::{
    native_enrollment::{
        EnrolledRoleStage, NativeRole, RootAttemptActionPermit, ScheduledBackupRequesterLoan,
    },
    storage_authority::CurrentPhysicalFilePhase,
};
use anyhow::{Result, ensure};

/// The SQL consumer borrows this concrete whole source, not a callback, DTO,
/// raw reader or native authority getter.
pub(in crate::security_epoch) struct ControllerBackupSourceLoan<
    'source,
    'storage,
    'original,
    'seal,
    'role,
> {
    physical: ControllerBackupPhysical<'source, 'storage, 'role>,
    guards: ScheduledBackupSourceGuards<'source, 'storage, 'original, 'seal>,
    reader: ReaderState,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReaderState {
    Fresh,
    Opening,
    Opened(*const rusqlite::Connection),
    Transaction(*const rusqlite::Connection),
    Closed,
    Refused,
}

/// The source consumer must hold these exact objects throughout every bounded
/// snapshot operation, not merely keep a copy of their earlier DATA alive.
pub(in crate::security_epoch) struct ScheduledBackupSourceGuards<
    'source,
    'storage,
    'original,
    'seal,
> {
    reads: &'source mut CounterRequest<'storage>,
    read_slots: &'source mut ScheduledBackupReadSlots<'storage>,
    selection: &'source EpochStore,
    policy: &'source day2_capabilities::security_epoch::bootstrap::InitialBootstrapPolicy,
    continuation: &'source mut bool,
    root: &'source mut KnownScheduledBackupRoot,
    requester: &'source mut ScheduledBackupRequesterLoan<'original>,
    action_seal: &'source mut RootAttemptActionPermit<'seal>,
    intent: &'source [u8],
    action: &'source day2_capabilities::Digest,
    metadata: &'source crate::store::InitialStoreMetadata,
}

impl ScheduledBackupSourceGuards<'_, '_, '_, '_> {
    pub(in crate::security_epoch) fn sign_controller_source_fixed(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        transfer: &mut crate::security_epoch::native_backup::PendingArchiveTransferState,
    ) -> Result<()> {
        self.requester.sign_controller_source_fixed(stage, transfer)
    }

    pub(in crate::security_epoch) fn send_controller_response_fixed(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        transfer: &mut crate::security_epoch::native_backup::PendingArchiveTransferState,
    ) -> Result<()> {
        transfer.send_controller_response_fixed(self.requester, stage)
    }

    pub(in crate::security_epoch) fn capture_ack_attempt_fixed(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        transfer: &mut crate::security_epoch::native_backup::PendingArchiveTransferState,
    ) -> Result<std::convert::Infallible> {
        transfer.capture_ack_attempt_fixed(self.requester, stage)
    }

    pub(in crate::security_epoch) fn check_archive_graph(
        &mut self,
        file: &mut CurrentPhysicalFilePhase<'_, '_>,
        exclusion: &mut crate::security_epoch::storage_authority::PendingBackupOperationLock,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check(file)?;
            self.root.check_source_inventory(file, exclusion)
        }));
        let posted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check(file)));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&posted, Ok(Ok(()))) {
            self.refuse();
            file.refuse();
        }
        settle_scheduled_backup_posts([requested, posted])
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    }

    pub(in crate::security_epoch) fn send_capture_fixed(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        transfer: &mut crate::security_epoch::native_backup::PendingArchiveTransferState,
        exclusion: &mut crate::security_epoch::storage_authority::PendingBackupOperationLock,
    ) -> Result<()> {
        transfer.send_capture_fixed(self.requester, stage, exclusion)
    }

    pub(in crate::security_epoch) fn send_page_fixed(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        transfer: &mut crate::security_epoch::native_backup::PendingArchiveTransferState,
    ) -> Result<()> {
        transfer.send_page_fixed(self.requester, stage)
    }

    pub(in crate::security_epoch) fn receive_issuer_challenge_fixed(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        transfer: &mut crate::security_epoch::native_backup::PendingArchiveTransferState,
    ) -> Result<()> {
        transfer.receive_issuer_challenge_fixed(self.requester, stage)
    }

    pub(in crate::security_epoch) fn sign_pending(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        transfer: &mut crate::security_epoch::native_backup::PendingArchiveTransferState,
    ) -> Result<()> {
        self.requester.sign_pending(stage, transfer)
    }

    /// The one before-open read retains every earlier budget. No observation
    /// is replaced, exposed, or reused to repair an earlier refusal.
    pub(in crate::security_epoch) fn read_before_source(
        &mut self,
        file: &mut CurrentPhysicalFilePhase<'_, '_>,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check(file)?;
            self.read_slots
                .read_before_source(self.reads, file.controller_stage()?)
        }));
        let old_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check(file)));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&old_post, Ok(Ok(()))) {
            self.refuse();
            file.refuse();
        }
        settle_source_result(requested, old_post)
    }

    /// A distinct, final read opportunity after successful Connection close.
    /// The same four-slot holder and every old budget remain retained.
    pub(in crate::security_epoch) fn read_after_close(
        &mut self,
        file: &mut CurrentPhysicalFilePhase<'_, '_>,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check(file)?;
            self.read_slots
                .read_after_close(self.reads, file.controller_stage()?)
        }));
        let old_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check(file)));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&old_post, Ok(Ok(()))) {
            self.refuse();
            file.refuse();
        }
        settle_source_result(requested, old_post)
    }

    /// Exact comparison against the actual retained Submit, never caller-chosen
    /// source selection or a way to construct its native parent.
    pub(in crate::security_epoch) fn require_request_selection_data(
        &mut self,
        binding: &day2_capabilities::Digest,
        action: &day2_capabilities::Digest,
    ) -> Result<()> {
        let valid =
            *binding == day2_capabilities::Digest::new(self.intent) && action == self.action;
        if !valid {
            self.refuse();
        }
        ensure!(valid, "backup_source_frozen_request_changed");
        Ok(())
    }

    /// SQL-safe checks of the actual saved original, authenticated counter and
    /// OLD observation. No RPC, fresh observation or stage is acquired here.
    pub(in crate::security_epoch) fn check(
        &mut self,
        file: &mut CurrentPhysicalFilePhase<'_, '_>,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ensure!(!*self.continuation, "backup_capture_parent_released");
            self.action_seal.check_retained()?;
            file.check()?;
            let stage = file.controller_stage()?;
            self.requester.check(stage)?;
            self.read_slots.check_all(self.reads, stage)?;
            self.require_selection_data()?;
            self.root
                .pending
                .require_attempt_created_data(self.intent, self.action)?;
            Ok(())
        }));
        // Each independent parent is attempted even if another check refused
        // or panicked. Preserve the actual first error, never a repair/read.
        let requester_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.requester.check(file.controller_stage()?)
        }));
        let lineage_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut post = super::ScheduledBackupSourcePostLoan::prepared(
                &mut *self.requester,
                &mut *self.reads,
                &mut *self.read_slots,
            );
            file.post_scheduled_backup_source(&mut post)
        }));
        let root_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            file.check_scheduled_backup_root(&mut self.root.pending)
        }));
        let file_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| file.check()));
        let posts =
            settle_scheduled_backup_posts([requester_post, lineage_post, root_post, file_post]);
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&posts, Ok(Ok(()))) {
            self.refuse();
            file.refuse();
        }
        settle_source_result(requested, posts)
    }

    fn require_selection_data(&self) -> Result<()> {
        let (epoch, artifact) = self.read_slots.selected_data()?;
        crate::security_epoch::scheduled_backup::requester::require_source_selection_data(
            self.intent,
            self.selection,
            epoch,
            &artifact,
        )?;
        ensure!(
            self.metadata.scope()
                == format!(
                    "{}/{}/{}",
                    self.selection.scope.installation.as_str(),
                    self.selection.scope.environment.as_str(),
                    self.selection.scope.app.as_str()
                )
                && self.metadata.artifact().id() == artifact.as_str(),
            "backup_source_metadata_changed"
        );
        Ok(())
    }

    /// Instance/configuration I/O is outside the source transaction and the
    /// live Backup interval. This does not replace any local per-step check.
    pub(in crate::security_epoch) fn check_metadata(&mut self) -> Result<()> {
        self.selected_instance_data().map(|_| ())
    }

    /// Historical configuration DATA only, from this actual retained metadata
    /// and exact source selection. It supplies no role, reader or writer.
    fn selected_instance_data(&mut self) -> Result<crate::artifact::Instance> {
        let checked = (|| {
            self.require_selection_data()?;
            let (_, artifact) = self.read_slots.selected_data()?;
            self.metadata
                .require_native_selection(self.selection, &artifact, self.policy)
        })();
        if checked.is_err() {
            self.refuse();
        }
        checked
    }

    pub(in crate::security_epoch) fn refuse(&mut self) {
        *self.continuation = false;
        self.action_seal.refuse();
        self.requester.refuse();
        self.root.refuse();
        self.reads.refuse();
        self.read_slots.refuse();
    }
}

impl Drop for ScheduledBackupSourceGuards<'_, '_, '_, '_> {
    fn drop(&mut self) {
        self.refuse();
    }
}

impl PendingScheduledBackupCapture<'_, '_, '_, '_, '_, '_> {
    pub(super) fn capture_fixed_source(
        &mut self,
        metadata: &crate::store::InitialStoreMetadata,
    ) -> Result<std::convert::Infallible> {
        self.check_reserved()?;
        let physical = self
            .physical
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("backup_capture_phase_closed"))?;
        let mut guards = ScheduledBackupSourceGuards {
            reads: self
                .reads
                .as_mut()
                .ok_or_else(|| anyhow::anyhow!("backup_capture_counter_missing"))?,
            read_slots: &mut self.read_slots,
            selection: self.selection,
            policy: self.policy,
            continuation: &mut *self.continuation,
            root: &mut *self.root,
            requester: &mut *self.requester,
            action_seal: &mut self.action_seal,
            intent: &self.intent,
            action: &self.action,
            metadata,
        };
        guards.check_metadata()?;
        let physical = physical.begin_scheduled_backup_source(
            &mut guards,
            day2_capabilities::Digest::new(&self.intent),
            self.action.clone(),
        )?;
        let mut loan = ControllerBackupSourceLoan {
            physical,
            guards,
            reader: ReaderState::Fresh,
        };
        let mut captured = crate::security_epoch::native_backup::capture_source(&mut loan)?;
        captured.check_source()?;
        captured.announce_closed_fixed()?;
        let mut archive = captured.archive_fixed(metadata, &mut *self.transfer_resources)?;
        archive.check_source()?;
        archive.handoff_fixed()
    }
}

impl ControllerBackupSourceLoan<'_, '_, '_, '_, '_> {
    pub(in crate::security_epoch) fn sign_controller_source_fixed(
        &mut self,
        transfer: &mut crate::security_epoch::native_backup::PendingArchiveTransferState,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check_closed_source()?;
            self.physical
                .sign_controller_source_fixed(&mut self.guards, transfer)
        }));
        let post =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check_closed_source()));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&post, Ok(Ok(()))) {
            self.refuse();
            transfer.refuse_data();
        }
        settle_source_result(requested, post)
    }

    pub(in crate::security_epoch) fn send_controller_response_fixed(
        &mut self,
        transfer: &mut crate::security_epoch::native_backup::PendingArchiveTransferState,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check_closed_source()?;
            self.physical
                .send_controller_response_fixed(&mut self.guards, transfer)
        }));
        let post =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check_closed_source()));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&post, Ok(Ok(()))) {
            self.refuse();
            transfer.refuse_data();
        }
        settle_source_result(requested, post)
    }

    pub(in crate::security_epoch) fn capture_ack_attempt_fixed(
        &mut self,
        transfer: &mut crate::security_epoch::native_backup::PendingArchiveTransferState,
    ) -> Result<std::convert::Infallible> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check_closed_source()?;
            self.physical
                .capture_ack_attempt_fixed(&mut self.guards, transfer)
        }));
        let post =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check_closed_source()));
        self.refuse();
        transfer.refuse_data();
        settle_source_result(requested, post)
    }

    /// The sole fixed caller is the captured source returned AFTER actual
    /// Connection close and all close/native/read/metadata posts succeeded.
    /// This packet cannot supply final source retirement or App disposal.
    pub(in crate::security_epoch) fn announce_source_closed(
        &mut self,
        closing: &mut crate::security_epoch::native_backup::SourceCloseSigningLoan<'_>,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check_closed_source()?;
            self.physical
                .announce_source_closed(&mut self.guards, closing)
        }));
        let post =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check_closed_source()));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&post, Ok(Ok(()))) {
            self.refuse();
            closing.refuse();
        }
        settle_source_result(requested, post)
    }

    pub(in crate::security_epoch) fn bind_source_close_signer(
        &mut self,
        signing: &mut crate::security_epoch::native_backup::SourceCloseSigningState,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check_closed_source()?;
            self.physical
                .bind_source_close_signer(&mut self.guards, signing)
        }));
        let post =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check_closed_source()));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&post, Ok(Ok(()))) {
            self.refuse();
        }
        settle_source_result(requested, post)
    }

    pub(in crate::security_epoch) fn send_capture_fixed(
        &mut self,
        transfer: &mut crate::security_epoch::native_backup::PendingArchiveTransferState,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check_closed_source()?;
            self.physical.send_capture_fixed(&mut self.guards, transfer)
        }));
        let post =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check_closed_source()));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&post, Ok(Ok(()))) {
            self.refuse();
            transfer.refuse_data();
        }
        settle_source_result(requested, post)
    }

    pub(in crate::security_epoch) fn send_page_fixed(
        &mut self,
        transfer: &mut crate::security_epoch::native_backup::PendingArchiveTransferState,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check_closed_source()?;
            self.physical.send_page_fixed(&mut self.guards, transfer)
        }));
        let post =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check_closed_source()));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&post, Ok(Ok(()))) {
            self.refuse();
            transfer.refuse_data();
        }
        settle_source_result(requested, post)
    }

    pub(in crate::security_epoch) fn receive_issuer_challenge_fixed(
        &mut self,
        transfer: &mut crate::security_epoch::native_backup::PendingArchiveTransferState,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check_closed_source()?;
            self.physical
                .receive_issuer_challenge_fixed(&mut self.guards, transfer)
        }));
        let post =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check_closed_source()));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&post, Ok(Ok(()))) {
            self.refuse();
            transfer.refuse_data();
        }
        settle_source_result(requested, post)
    }

    pub(in crate::security_epoch) fn sign_pending(
        &mut self,
        transfer: &mut crate::security_epoch::native_backup::PendingArchiveTransferState,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check_closed_source()?;
            self.physical.sign_pending(&mut self.guards, transfer)
        }));
        let post =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check_closed_source()));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&post, Ok(Ok(()))) {
            self.refuse();
            transfer.refuse_data();
        }
        settle_source_result(requested, post)
    }

    /// Public binding DATA only, from this same retained full Submit after
    /// actual source Connection close. No source/role/current/page getter.
    pub(in crate::security_epoch) fn completion_binding_data(
        &mut self,
        image: &day2_capabilities::Digest,
    ) -> Result<day2_completion_page::Binding> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check_closed_source()?;
            crate::security_epoch::scheduled_backup::requester::completion_binding_data(
                self.guards.intent,
                image,
            )
        }));
        let post =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check_closed_source()));
        if !matches!(&requested, Ok(Ok(_))) || !matches!(&post, Ok(Ok(()))) {
            self.refuse();
        }
        settle_source_result(requested, post)
    }

    pub(in crate::security_epoch) fn archive_instance_data(
        &mut self,
        metadata: &crate::store::InitialStoreMetadata,
    ) -> Result<crate::artifact::Instance> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ensure!(
                std::ptr::eq(metadata, self.guards.metadata),
                "backup_source_archive_metadata_substituted"
            );
            self.check_closed_source()?;
            self.guards.selected_instance_data()
        }));
        let post =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check_closed_source()));
        if !matches!(&requested, Ok(Ok(_))) || !matches!(&post, Ok(Ok(()))) {
            self.refuse();
        }
        settle_source_result(requested, post)
    }

    pub(in crate::security_epoch) fn read_before_source(&mut self) -> Result<()> {
        let outside = self.reader == ReaderState::Opening;
        if !outside {
            self.refuse();
        }
        self.check_local()?;
        ensure!(outside, "backup_source_read_before_source_state_required");
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.physical.read_before_source(&mut self.guards)
        }));
        let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check_local()));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&checked, Ok(Ok(()))) {
            self.refuse();
        }
        settle_source_result(requested, checked)
    }

    pub(in crate::security_epoch) fn read_after_close(&mut self) -> Result<()> {
        let outside = self.reader == ReaderState::Closed;
        if !outside {
            self.refuse();
        }
        self.check_local()?;
        ensure!(outside, "backup_source_read_after_close_state_required");
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.physical.read_after_close(&mut self.guards)
        }));
        let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check_local()));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&checked, Ok(Ok(()))) {
            self.refuse();
        }
        settle_source_result(requested, checked)
    }

    pub(in crate::security_epoch) fn check_closed_source(&mut self) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check_local()?;
            ensure!(
                self.reader == ReaderState::Closed,
                "backup_source_known_close_required"
            );
            self.physical.check_archive_graph(&mut self.guards)
        }));
        let post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check_local()));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&post, Ok(Ok(()))) {
            self.refuse();
        }
        settle_source_result(requested, post)
    }

    /// Spend the one source-open opportunity before configuration I/O or open.
    /// A failed/uncertain attempt can never reopen or recover this owner.
    pub(in crate::security_epoch) fn begin_source(&mut self) -> Result<()> {
        self.check_local()?;
        if self.reader != ReaderState::Fresh {
            self.refuse();
            anyhow::bail!("backup_source_open_already_attempted");
        }
        self.reader = ReaderState::Opening;
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.physical.check_archive_graph(&mut self.guards)
        }));
        let post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check_local()));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&post, Ok(Ok(()))) {
            self.refuse();
        }
        settle_source_result(requested, post)
    }

    pub(in crate::security_epoch) fn check_local(&mut self) -> Result<()> {
        // Always attempt the native parents, including after local refusal.
        let checked = self.physical.check(&mut self.guards);
        if checked.is_err() {
            self.refuse();
        }
        checked?;
        ensure!(
            self.reader != ReaderState::Refused,
            "backup_source_reader_refused"
        );
        Ok(())
    }

    pub(in crate::security_epoch) fn check_metadata(&mut self) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ensure!(
                matches!(
                    self.reader,
                    ReaderState::Fresh | ReaderState::Opening | ReaderState::Closed
                ),
                "backup_source_metadata_with_live_reader"
            );
            self.guards.check_metadata()
        }));
        let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check_local()));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&checked, Ok(Ok(()))) {
            self.refuse();
        }
        settle_source_result(requested, checked)
    }

    pub(in crate::security_epoch) fn admit_opened(
        &mut self,
        db: &rusqlite::Connection,
    ) -> Result<()> {
        self.check_local()?;
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ensure!(
                self.reader == ReaderState::Opening
                    && db.is_autocommit()
                    && db.is_readonly(rusqlite::MAIN_DB)?,
                "backup_source_readonly_first_connection_required"
            );
            self.physical.check_opened_database(&mut self.guards, db)
        }));
        let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check_local()));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&checked, Ok(Ok(()))) {
            self.refuse();
        }
        settle_source_result(requested, checked)?;
        self.reader = ReaderState::Opened(std::ptr::from_ref(db));
        Ok(())
    }

    pub(in crate::security_epoch) fn admit_activated(
        &mut self,
        db: &rusqlite::Connection,
    ) -> Result<()> {
        self.check_reader(db, false)?;
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.physical.check_activated_database(&mut self.guards, db)
        }));
        let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check_local()));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&checked, Ok(Ok(()))) {
            self.refuse();
        }
        settle_source_result(requested, checked)
    }

    pub(in crate::security_epoch) fn begin_transaction(
        &mut self,
        db: &rusqlite::Connection,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ensure!(
                self.reader == ReaderState::Opened(std::ptr::from_ref(db)) && !db.is_autocommit(),
                "backup_source_transaction_not_actual"
            );
            self.reader = ReaderState::Transaction(std::ptr::from_ref(db));
            Ok(())
        }));
        let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check_local()));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&checked, Ok(Ok(()))) {
            self.refuse();
        }
        settle_source_result(requested, checked)
    }

    pub(in crate::security_epoch) fn check_transaction(
        &mut self,
        db: &rusqlite::Connection,
    ) -> Result<()> {
        self.check_reader(db, true)
    }

    fn check_reader(&mut self, db: &rusqlite::Connection, transaction: bool) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let state = if transaction {
                ReaderState::Transaction(std::ptr::from_ref(db))
            } else {
                ReaderState::Opened(std::ptr::from_ref(db))
            };
            ensure!(
                self.reader == state
                    && db.is_autocommit() != transaction
                    && db.is_readonly(rusqlite::MAIN_DB)?,
                "backup_source_reader_changed"
            );
            Ok(())
        }));
        let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check_local()));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&checked, Ok(Ok(()))) {
            self.refuse();
        }
        settle_source_result(requested, checked)
    }

    pub(in crate::security_epoch) fn end_transaction(
        &mut self,
        db: &rusqlite::Connection,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ensure!(
                self.reader == ReaderState::Transaction(std::ptr::from_ref(db))
                    && db.is_autocommit(),
                "backup_source_transaction_close_unknown"
            );
            self.reader = ReaderState::Opened(std::ptr::from_ref(db));
            self.physical.check_activated_database(&mut self.guards, db)
        }));
        let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check_local()));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&checked, Ok(Ok(()))) {
            self.refuse();
        }
        settle_source_result(requested, checked)
    }

    /// Called only after the actual fixed consumer has attempted Connection
    /// close. An error keeps this owner permanently refused, never recoverable.
    pub(in crate::security_epoch) fn source_closed(
        &mut self,
        closed: crate::security_epoch::native_backup::KnownClosedBackupSource,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let ReaderState::Opened(reader) = self.reader else {
                anyhow::bail!("backup_source_connection_close_unknown");
            };
            closed.require_reader(reader)?;
            self.reader = ReaderState::Closed;
            Ok(())
        }));
        let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check_local()));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&checked, Ok(Ok(()))) {
            self.refuse();
        }
        settle_source_result(requested, checked)
    }

    pub(in crate::security_epoch) fn refuse(&mut self) {
        self.reader = ReaderState::Refused;
        self.physical.refuse();
        self.guards.refuse();
    }
}

impl Drop for ControllerBackupSourceLoan<'_, '_, '_, '_, '_> {
    fn drop(&mut self) {
        self.refuse();
    }
}

/// All checks have already run, including the independent post. The helper
/// only selects the actual original result; it cannot perform guarded work.
pub(in crate::security_epoch) fn settle_source_result<T>(
    requested: std::thread::Result<Result<T>>,
    post: std::thread::Result<Result<()>>,
) -> Result<T> {
    match requested {
        Err(panic) => std::panic::resume_unwind(panic),
        Ok(Err(error)) => Err(error),
        Ok(Ok(value)) => match post {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result.map(|()| value),
        },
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
    assert_not_impl!(
        ScheduledBackupSourceGuards<'static, 'static, 'static, 'static>,
        Clone
    );
    assert_not_impl!(
        ScheduledBackupSourceGuards<'static, 'static, 'static, 'static>,
        Copy
    );
    assert_not_impl!(
        ScheduledBackupSourceGuards<'static, 'static, 'static, 'static>,
        Default
    );
    assert_not_impl!(
        ScheduledBackupSourceGuards<'static, 'static, 'static, 'static>,
        std::fmt::Debug
    );
    assert_not_impl!(
        ScheduledBackupSourceGuards<'static, 'static, 'static, 'static>,
        Send
    );
    assert_not_impl!(
        ScheduledBackupSourceGuards<'static, 'static, 'static, 'static>,
        Sync
    );
    assert_not_impl!(
        ScheduledBackupSourceGuards<'static, 'static, 'static, 'static>,
        serde::Serialize
    );
    assert_not_impl!(
        ScheduledBackupSourceGuards<'static, 'static, 'static, 'static>,
        serde::Deserialize<'static>
    );
    assert_not_impl!(
        ScheduledBackupSourceGuards<'static, 'static, 'static, 'static>,
        std::os::fd::AsFd
    );
    assert_not_impl!(
        ScheduledBackupSourceGuards<'static, 'static, 'static, 'static>,
        std::os::fd::AsRawFd
    );
    assert_not_impl!(
        ScheduledBackupSourceGuards<'static, 'static, 'static, 'static>,
        std::os::fd::IntoRawFd
    );
    assert_not_impl!(
        ScheduledBackupSourceGuards<'static, 'static, 'static, 'static>,
        std::ops::Deref
    );
    assert_not_impl!(
        ScheduledBackupSourceGuards<'static, 'static, 'static, 'static>,
        AsRef<std::fs::File>
    );
    assert_not_impl!(
        ScheduledBackupSourceGuards<'static, 'static, 'static, 'static>,
        std::borrow::Borrow<std::fs::File>
    );
    assert_not_impl!(
        ControllerBackupSourceLoan<'static, 'static, 'static, 'static, 'static>,
        Clone
    );
    assert_not_impl!(
        ControllerBackupSourceLoan<'static, 'static, 'static, 'static, 'static>,
        Copy
    );
    assert_not_impl!(
        ControllerBackupSourceLoan<'static, 'static, 'static, 'static, 'static>,
        Default
    );
    assert_not_impl!(
        ControllerBackupSourceLoan<'static, 'static, 'static, 'static, 'static>,
        std::fmt::Debug
    );
    assert_not_impl!(
        ControllerBackupSourceLoan<'static, 'static, 'static, 'static, 'static>,
        Send
    );
    assert_not_impl!(
        ControllerBackupSourceLoan<'static, 'static, 'static, 'static, 'static>,
        Sync
    );
    assert_not_impl!(
        ControllerBackupSourceLoan<'static, 'static, 'static, 'static, 'static>,
        serde::Serialize
    );
    assert_not_impl!(
        ControllerBackupSourceLoan<'static, 'static, 'static, 'static, 'static>,
        serde::Deserialize<'static>
    );
    assert_not_impl!(
        ControllerBackupSourceLoan<'static, 'static, 'static, 'static, 'static>,
        std::os::fd::AsFd
    );
    assert_not_impl!(
        ControllerBackupSourceLoan<'static, 'static, 'static, 'static, 'static>,
        std::os::fd::AsRawFd
    );
    assert_not_impl!(
        ControllerBackupSourceLoan<'static, 'static, 'static, 'static, 'static>,
        std::os::fd::IntoRawFd
    );
    assert_not_impl!(
        ControllerBackupSourceLoan<'static, 'static, 'static, 'static, 'static>,
        std::ops::Deref
    );
    assert_not_impl!(
        ControllerBackupSourceLoan<'static, 'static, 'static, 'static, 'static>,
        AsRef<std::fs::File>
    );
    assert_not_impl!(
        ControllerBackupSourceLoan<'static, 'static, 'static, 'static, 'static>,
        std::borrow::Borrow<std::fs::File>
    );
    assert_not_impl!(
        AppBackupSourcePhase<'static, 'static, 'static, 'static, 'static, 'static>,
        Clone
    );
    assert_not_impl!(
        AppBackupSourcePhase<'static, 'static, 'static, 'static, 'static, 'static>,
        Copy
    );
    assert_not_impl!(
        AppBackupSourcePhase<'static, 'static, 'static, 'static, 'static, 'static>,
        Default
    );
    assert_not_impl!(
        AppBackupSourcePhase<'static, 'static, 'static, 'static, 'static, 'static>,
        std::fmt::Debug
    );
    assert_not_impl!(
        AppBackupSourcePhase<'static, 'static, 'static, 'static, 'static, 'static>,
        Send
    );
    assert_not_impl!(
        AppBackupSourcePhase<'static, 'static, 'static, 'static, 'static, 'static>,
        Sync
    );
    assert_not_impl!(
        AppBackupSourcePhase<'static, 'static, 'static, 'static, 'static, 'static>,
        serde::Serialize
    );
    assert_not_impl!(
        AppBackupSourcePhase<'static, 'static, 'static, 'static, 'static, 'static>,
        serde::Deserialize<'static>
    );
    assert_not_impl!(
        AppBackupSourcePhase<'static, 'static, 'static, 'static, 'static, 'static>,
        std::os::fd::AsFd
    );
    assert_not_impl!(
        AppBackupSourcePhase<'static, 'static, 'static, 'static, 'static, 'static>,
        std::os::fd::AsRawFd
    );
    assert_not_impl!(
        AppBackupSourcePhase<'static, 'static, 'static, 'static, 'static, 'static>,
        std::os::fd::IntoRawFd
    );
    assert_not_impl!(
        AppBackupSourcePhase<'static, 'static, 'static, 'static, 'static, 'static>,
        std::os::fd::FromRawFd
    );
    assert_not_impl!(
        AppBackupSourcePhase<'static, 'static, 'static, 'static, 'static, 'static>,
        AsRef<std::fs::File>
    );
    assert_not_impl!(
        AppBackupSourcePhase<'static, 'static, 'static, 'static, 'static, 'static>,
        std::borrow::Borrow<std::fs::File>
    );
    assert_not_impl!(
        AppBackupSourcePhase<'static, 'static, 'static, 'static, 'static, 'static>,
        std::ops::Deref
    );
    assert_not_impl!(AppBackupSourceObservation<'static, 'static>, Clone);
    assert_not_impl!(AppBackupSourceObservation<'static, 'static>, Copy);
    assert_not_impl!(AppBackupSourceObservation<'static, 'static>, Default);
    assert_not_impl!(
        AppBackupSourceObservation<'static, 'static>,
        std::fmt::Debug
    );
    assert_not_impl!(AppBackupSourceObservation<'static, 'static>, Send);
    assert_not_impl!(AppBackupSourceObservation<'static, 'static>, Sync);
    assert_not_impl!(
        AppBackupSourceObservation<'static, 'static>,
        serde::Serialize
    );
    assert_not_impl!(
        AppBackupSourceObservation<'static, 'static>,
        serde::Deserialize<'static>
    );
    assert_not_impl!(
        AppBackupSourceObservation<'static, 'static>,
        std::os::fd::AsFd
    );
    assert_not_impl!(
        AppBackupSourceObservation<'static, 'static>,
        std::os::fd::AsRawFd
    );
    assert_not_impl!(
        AppBackupSourceObservation<'static, 'static>,
        std::os::fd::IntoRawFd
    );
    assert_not_impl!(
        AppBackupSourceObservation<'static, 'static>,
        std::os::fd::FromRawFd
    );
    assert_not_impl!(
        AppBackupSourceObservation<'static, 'static>,
        AsRef<std::fs::File>
    );
    assert_not_impl!(
        AppBackupSourceObservation<'static, 'static>,
        std::borrow::Borrow<std::fs::File>
    );
    assert_not_impl!(
        AppBackupSourceObservation<'static, 'static>,
        std::ops::Deref
    );
};

/// Nonescaping checks of the App's actual already-born counter and OLD view.
/// The only constructor is the fixed App operation below. The actual request
/// and observation outlive this borrow and remain subject to its outer posts
/// and unconditional refusal. No observation, policy, or authority getter is lent.
pub(in crate::security_epoch) struct AppBackupSourceObservation<'counter, 'parents> {
    reads: &'parents mut CounterRequest<'counter>,
    observed: &'parents mut ActiveObservation,
    lineage: &'parents ActiveLineage,
    selection: &'parents EpochStore,
    policy: &'parents day2_capabilities::security_epoch::bootstrap::InitialBootstrapPolicy,
}

impl AppBackupSourceObservation<'_, '_> {
    /// The fixed terminal root calls this only after every final OLD/physical
    /// post and frozen-packet preparation. A completed counter cannot be used
    /// for an ordinary lineage post, so only the independent native parent is
    /// sampled after finish, including its error and unwind paths.
    pub(in crate::security_epoch) fn finish_counter(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<()> {
        let requested =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.reads.finish(stage)));
        let native = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            stage.check_current_selection(self.policy, self.selection, NativeRole::AppHost)
        }));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&native, Ok(Ok(()))) {
            self.refuse();
            stage.refuse_serving();
        }
        settle_source_result(requested, native)
    }

    pub(in crate::security_epoch) fn refuse(&mut self) {
        self.reads.refuse();
        self.observed.refuse();
    }

    pub(in crate::security_epoch) fn check(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            stage.check_current_selection(self.policy, self.selection, NativeRole::AppHost)?;
            self.lineage
                .check(self.selection, self.reads, stage, self.observed)
        }));
        // Both independent parents post even if selection/OLD validation failed.
        let old = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.lineage
                .check(self.selection, self.reads, stage, self.observed)
        }));
        let native = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            stage.check_current_selection(self.policy, self.selection, NativeRole::AppHost)
        }));
        let posts = settle_scheduled_backup_posts([old, native]);
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&posts, Ok(Ok(()))) {
            self.reads.refuse();
            self.observed.refuse();
            stage.refuse_serving();
        }
        settle_source_result(requested, posts)
    }
}

/// One fixed App operation retains the SAME first RW keeper/issuance hold,
/// native peer, admitted counter, OLD observation, and original stage. None
/// can be borrowed through ordinary serving/admin completion methods.
struct AppBackupSourcePhase<'storage, 'ledger, 'counter, 'parents, 'stage, 'role> {
    physical: &'parents mut AppBackupPhysical<'storage, 'ledger>,
    reads: &'parents mut CounterRequest<'counter>,
    observed: &'parents mut ActiveObservation,
    lineage: &'parents ActiveLineage,
    selection: &'parents EpochStore,
    policy: &'parents day2_capabilities::security_epoch::bootstrap::InitialBootstrapPolicy,
    continuation: &'parents mut bool,
    stage: &'stage mut EnrolledRoleStage<'role>,
    completed: bool,
}

impl ActiveAppStorageContinuity {
    /// There is no consumer callback and no release yet. The concrete native
    /// stopped-source join must replace the closed leaf before this operation
    /// can succeed. The actual negative hold stays installed on all refusals.
    pub(in crate::security_epoch) fn backup_source(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        hold: &mut crate::oauth::native_management::AppBackupExclusion<'_>,
        carrier: crate::security_epoch::native_enrollment::AppBackupCarrierTail<'_>,
    ) -> Result<()> {
        ensure!(self.valid, "active_app_storage_refused");
        self.valid = false;
        hold.check_drained()?;
        // Capture the actual partial counter before preparation can narrow or
        // fail. Its old/native children remain owned until every independent
        // storage/hold/stage post has run, including Err and unwind paths.
        let mut pending_reads = self.counter.retain_request();
        let prepared = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            pending_reads.prepare(stage, &self.policy, &self.store, NativeRole::AppHost)?;
            pending_reads.require_checked()
        }));
        let counter_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            pending_reads.post_retained(stage)
        }));
        let storage_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.storage.check_backup_source_attempt(stage, hold)
        }));
        let native_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            stage.check_current_selection(&self.policy, &self.store, NativeRole::AppHost)
        }));
        let posts = settle_scheduled_backup_posts([counter_post, storage_post, native_post]);
        if !matches!(&prepared, Ok(Ok(()))) || !matches!(&posts, Ok(Ok(()))) {
            pending_reads.refuse();
            self.storage.refuse();
            hold.refuse();
            stage.refuse_serving();
        }
        settle_source_result(prepared, posts)?;
        // Pure prevalidation followed by the same whole move, with no effect,
        // callback, allocation or replacement between the two operations.
        pending_reads.require_checked()?;
        let mut reads = pending_reads.move_checked();
        drop(pending_reads);
        let mut observed = None;
        let selected = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            observed = Some(self.lineage.read(&self.store, &mut reads, stage)?);
            let observed = observed
                .as_mut()
                .ok_or_else(|| anyhow::anyhow!("app_backup_observation_missing"))?;
            self.lineage
                .check(&self.store, &mut reads, stage, observed)?;
            ensure!(
                matches!(observed.kind, super::super::ObservationKind::Initial(_)),
                "app_backup_initial_lineage_required"
            );
            Ok(())
        }));
        let result = match selected {
            Ok(Ok(())) => {
                {
                    let failure = {
                        let policy = &self.policy;
                        let store = &self.store;
                        let lineage = &self.lineage;
                        let birth_reads = &mut reads;
                        let birth_observed = &mut observed;
                        let storage = &mut self.storage;
                        let birth_stage = &mut *stage;
                        let birth_hold = &mut *hold;
                        let born =
                            std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                                // Consume the actual borrows into this once-only
                                // closure; no FnMut loan may escape its captures.
                                let (storage, stage, hold) = (storage, birth_stage, birth_hold);
                                let observed = birth_observed.as_mut().ok_or_else(|| {
                                    anyhow::anyhow!("app_backup_observation_missing")
                                })?;
                                let mut observation = AppBackupSourceObservation {
                                    reads: birth_reads,
                                    observed,
                                    lineage,
                                    selection: store,
                                    policy,
                                };
                                storage.begin_backup_source(stage, hold, &mut observation)
                            }));
                        match born {
                            Ok(Ok(mut physical)) => {
                                // Every entered Source operation owns its own
                                // independent posts. The terminal path finishes
                                // counter/OLD BEFORE native retirement, so the
                                // old unconditional outer live posts cannot run
                                // after it. Its armed root owns all failure duty.
                                let observed =
                                    observed.as_mut().expect("selected initial OLD observation");
                                let mut source = AppBackupSourcePhase {
                                    physical: &mut physical,
                                    reads: &mut reads,
                                    observed,
                                    lineage: &self.lineage,
                                    selection: &self.store,
                                    policy: &self.policy,
                                    continuation: &mut self.valid,
                                    stage,
                                    completed: false,
                                };
                                return source.dispose(carrier);
                            }
                            Err(panic) => Err(panic),
                            Ok(Err(error)) => Ok(Err(error)),
                        }
                    };
                    // The error value contains no physical owner. Original
                    // file/peer/hold and successfully born counter/OLD state
                    // all remain live until these independent posts finish.
                    let old_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        match observed.as_mut() {
                            Some(observed) => {
                                self.lineage.check(&self.store, &mut reads, stage, observed)
                            }
                            None => reads.check(stage),
                        }
                    }));
                    let storage_post =
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            self.storage.check_backup_source_attempt(stage, hold)
                        }));
                    let native_post =
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            stage.check_current_selection(
                                &self.policy,
                                &self.store,
                                NativeRole::AppHost,
                            )
                        }));
                    let posts =
                        settle_scheduled_backup_posts([old_post, storage_post, native_post]);
                    settle_source_result(failure, posts)
                }
            }
            failure => {
                let old_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    match observed.as_mut() {
                        Some(observed) => {
                            self.lineage.check(&self.store, &mut reads, stage, observed)
                        }
                        None => reads.check(stage),
                    }
                }));
                let storage_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    self.storage.check_backup_source_attempt(stage, hold)
                }));
                let native_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    stage.check_current_selection(&self.policy, &self.store, NativeRole::AppHost)
                }));
                let posts = settle_scheduled_backup_posts([old_post, storage_post, native_post]);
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
        };
        reads.refuse();
        if let Some(observed) = &mut observed {
            observed.refuse();
        }
        drop(reads);
        self.valid = false;
        self.storage.refuse();
        self.counter.refuse();
        stage.refuse_serving();
        result
    }

    pub(in crate::security_epoch) fn backup_source_pending(&mut self) -> Result<bool> {
        ensure!(self.valid, "active_app_storage_refused");
        self.storage.backup_source_pending()
    }

    pub(in crate::security_epoch) fn check_backup_source_attempt(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        hold: &mut crate::oauth::native_management::AppBackupExclusion<'_>,
    ) -> Result<()> {
        self.storage.check_backup_source_attempt(stage, hold)
    }
}

impl AppBackupSourcePhase<'_, '_, '_, '_, '_, '_> {
    fn dispose(
        &mut self,
        carrier: crate::security_epoch::native_enrollment::AppBackupCarrierTail<'_>,
    ) -> Result<()> {
        self.check()?;
        self.await_source_closed()?;
        self.await_source_stopped()?;
        self.check()?;
        let observation = AppBackupSourceObservation {
            reads: self.reads,
            observed: self.observed,
            lineage: self.lineage,
            selection: self.selection,
            policy: self.policy,
        };
        self.physical.finish_source(
            observation,
            self.stage,
            carrier,
            &mut self.completed,
            self.continuation,
        )
    }

    fn await_source_closed(&mut self) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check()?;
            self.physical.await_source_closed(self.stage)
        }));
        let post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check()));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&post, Ok(Ok(()))) {
            self.refuse();
        }
        settle_source_result(requested, post)
    }

    fn await_source_stopped(&mut self) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check()?;
            self.physical.await_source_stopped(self.stage)
        }));
        let post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check()));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&post, Ok(Ok(()))) {
            self.refuse();
        }
        settle_source_result(requested, post)
    }

    fn check(&mut self) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ensure!(!*self.continuation, "app_backup_source_parent_released");
            self.stage
                .check_current_selection(self.policy, self.selection, NativeRole::AppHost)?;
            self.lineage
                .check(self.selection, self.reads, self.stage, self.observed)?;
            self.physical.check(self.stage)
        }));
        let physical = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.physical.check(self.stage)
        }));
        let observation = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.lineage
                .check(self.selection, self.reads, self.stage, self.observed)
        }));
        let native = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.stage
                .check_current_selection(self.policy, self.selection, NativeRole::AppHost)
        }));
        let posts = settle_scheduled_backup_posts([physical, observation, native]);
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&posts, Ok(Ok(()))) {
            self.refuse();
        }
        settle_source_result(requested, posts)
    }

    fn refuse(&mut self) {
        *self.continuation = false;
        self.physical.refuse();
        self.reads.refuse();
        self.observed.refuse();
        self.stage.refuse_serving();
    }
}

impl Drop for AppBackupSourcePhase<'_, '_, '_, '_, '_, '_> {
    fn drop(&mut self) {
        if !self.completed {
            self.refuse();
        }
    }
}

#[cfg(test)]
mod source_parent_tests {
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

    fn method(source: &str, owner: &str, name: &str) -> syn::ImplItemFn {
        let file = syn::parse_file(source).unwrap();
        let found=file.items.into_iter().filter_map(|item|match item {syn::Item::Impl(item) if matches!(&*item.self_ty,syn::Type::Path(p) if p.path.segments.last().is_some_and(|s|s.ident==owner))=>Some(item),_=>None}).flat_map(|i|i.items).filter_map(|m|match m{syn::ImplItem::Fn(f) if f.sig.ident==name=>Some(f),_=>None}).collect::<Vec<_>>();
        assert_eq!(found.len(), 1);
        found.into_iter().next().unwrap()
    }

    fn app_counter_prefix(body: &syn::Block) -> Option<&[syn::Stmt]> {
        let end = body
            .stmts
            .iter()
            .position(|statement| statement.layout_tokens() == "let mut observed = None ;")?;
        Some(&body.stmts[..end])
    }

    fn app_counter_birth_guard(source: &str) -> bool {
        let body = method(source, "ActiveAppStorageContinuity", "backup_source").block;
        let Some(prefix) = app_counter_prefix(&body) else {
            return false;
        };
        let expected: syn::Block = syn::parse_quote!({
            ensure!(self.valid, "active_app_storage_refused");
            self.valid = false;
            hold.check_drained()?;
            let mut pending_reads = self.counter.retain_request();
            let prepared = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                pending_reads.prepare(stage, &self.policy, &self.store, NativeRole::AppHost)?;
                pending_reads.require_checked()
            }));
            let counter_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                pending_reads.post_retained(stage)
            }));
            let storage_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.storage.check_backup_source_attempt(stage, hold)
            }));
            let native_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                stage.check_current_selection(&self.policy, &self.store, NativeRole::AppHost)
            }));
            let posts = settle_scheduled_backup_posts([counter_post, storage_post, native_post]);
            if !matches!(&prepared, Ok(Ok(()))) || !matches!(&posts, Ok(Ok(()))) {
                pending_reads.refuse();
                self.storage.refuse();
                hold.refuse();
                stage.refuse_serving();
            }
            settle_source_result(prepared, posts)?;
            pending_reads.require_checked()?;
            let mut reads = pending_reads.move_checked();
            drop(pending_reads);
        });
        prefix
            .iter()
            .map(LayoutTokens::layout_tokens)
            .collect::<Vec<_>>()
            == expected
                .stmts
                .iter()
                .map(LayoutTokens::layout_tokens)
                .collect::<Vec<_>>()
    }

    #[test]
    fn actual_app_counter_birth_retains_partial_and_whole_before_every_outer_post() {
        let source = include_str!("source.rs");
        assert!(app_counter_birth_guard(source));
        let normal = syn::parse_file(source).unwrap().layout_tokens();
        for (old, new) in [
            ("self . counter . retain_request ()", "unrelated ()"),
            ("pending_reads . prepare", "unrelated"),
            ("pending_reads . post_retained", "unrelated"),
            (
                "self . storage . check_backup_source_attempt (stage , hold)",
                "unrelated ()",
            ),
            (
                "let native_post =",
                "drop (pending_reads) ; let native_post =",
            ),
            (
                "[counter_post , storage_post , native_post]",
                "[storage_post , native_post]",
            ),
            ("settle_source_result (prepared , posts)", "Ok (())"),
            (
                "let mut reads = pending_reads . move_checked () ;",
                "let mut reads = unrelated () ;",
            ),
        ] {
            // Match this actual body only: another source function cannot keep
            // an obsolete oracle alive after the production bridge is removed.
            let method = method(source, "ActiveAppStorageContinuity", "backup_source");
            let real = app_counter_prefix(&method.block)
                .unwrap()
                .iter()
                .map(LayoutTokens::layout_tokens)
                .collect::<Vec<_>>()
                .join(" ");
            assert_eq!(real.matches(old).count(), 1, "actual mutation target");
            let changed = real.replacen(old, new, 1);
            assert_eq!(normal.matches(&real).count(), 1);
            assert!(!app_counter_birth_guard(
                &normal.replacen(&real, &changed, 1)
            ));
        }
        let method = method(source, "ActiveAppStorageContinuity", "backup_source");
        let real = app_counter_prefix(&method.block)
            .unwrap()
            .iter()
            .map(LayoutTokens::layout_tokens)
            .collect::<Vec<_>>()
            .join(" ");
        let before = "pending_reads . require_checked () ? ; let mut reads = pending_reads . move_checked () ;";
        assert_eq!(real.matches(before).count(), 1);
        let changed = real.replacen(before, "let mut reads = pending_reads . move_checked () ; pending_reads . require_checked () ? ;", 1);
        assert!(!app_counter_birth_guard(
            &normal.replacen(&real, &changed, 1)
        ));
    }

    fn after_handshake_guard(source: &str) -> bool {
        let body = method(source, "AppInitialStorageContinuity", "begin_backup_source")
            .block
            .layout_tokens();
        let ordered = [
            "let mut physical",
            "observation . check (stage)",
            "physical . check (stage)",
            "let old",
            "let current",
            "let native",
            "[old , current , native]",
            "match requested",
            "Ok (physical)",
        ];
        let mut remaining = body.as_str();
        for part in ordered {
            let Some((_, tail)) = remaining.split_once(part) else {
                return false;
            };
            remaining = tail;
        }
        let actual: syn::Stmt = syn::parse_quote!(let old=std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| observation.check(stage))););
        let requested: syn::Stmt = syn::parse_quote!(let requested=std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            observation.check(stage)?;
            physical.check(stage)
        })););
        body.contains(&requested.layout_tokens())
            && body.contains(&actual.layout_tokens())
            && body.contains("physical . refuse ()")
            && body.contains("stage . refuse_serving ()")
    }

    #[test]
    fn actual_second_keeper_boundary_retains_fresh_peer_across_old_validation_and_all_posts() {
        let source = include_str!("../../storage_authority/initial/backup_source.rs");
        assert!(after_handshake_guard(source));
        let normalized = syn::parse_file(source).unwrap().layout_tokens();
        let actual =
            method(source, "AppInitialStorageContinuity", "begin_backup_source").layout_tokens();
        for (old, new) in [
            ("observation . check (stage)", "Ok (())"),
            ("[old , current , native]", "[current , native]"),
            ("physical . refuse ()", "unrelated ()"),
        ] {
            assert!(actual.contains(old));
            assert_eq!(normalized.matches(&actual).count(), 1);
            assert!(!after_handshake_guard(&normalized.replacen(
                &actual,
                &actual.replacen(old, new, 1),
                1
            )));
        }
        let old: syn::Stmt = syn::parse_quote!(let old=std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| observation.check(stage))););
        let replacement: syn::Stmt = syn::parse_quote!(let old=Ok(Ok(())););
        assert_eq!(actual.matches(&old.layout_tokens()).count(), 1);
        let changed = actual.replace(&old.layout_tokens(), &replacement.layout_tokens());
        assert!(!after_handshake_guard(
            &normalized.replacen(&actual, &changed, 1)
        ));
    }
    fn ordered(mut source: &str, parts: &[&str]) -> bool {
        for part in parts {
            let Some((_, tail)) = source.split_once(part) else {
                return false;
            };
            source = tail;
        }
        true
    }
    fn closed_factory(source: &str) -> bool {
        let f = method(
            source,
            "PendingScheduledBackupCapture",
            "capture_fixed_source",
        );
        let body = f.block.layout_tokens();
        f.sig.output.layout_tokens() == "-> Result < std :: convert :: Infallible >"
            && ordered(
                &body,
                &[
                    "self . check_reserved",
                    "let mut guards = ScheduledBackupSourceGuards",
                    "reads : self . reads . as_mut ()",
                    "read_slots : & mut self . read_slots",
                    "selection : self . selection",
                    "policy : self . policy",
                    "continuation : & mut * self . continuation",
                    "root : & mut * self . root",
                    "requester : & mut * self . requester",
                    "action_seal : & mut self . action_seal",
                    "intent : & self . intent",
                    "action : & self . action",
                    "guards . check_metadata",
                    "begin_scheduled_backup_source",
                    "ControllerBackupSourceLoan",
                    "capture_source",
                    "captured . check_source",
                    "captured . archive_fixed (metadata , & mut * self . transfer_resources)",
                    "archive . check_source",
                    "archive . handoff_fixed ()",
                ],
            )
            && body.matches("ControllerBackupSourceLoan {").count() == 1
            && !body.contains(". finish (")
            && !body.contains("finish_controller_known")
            && !body.contains("self . valid = true")
    }
    #[test]
    fn actual_source_factory_borrows_all_pending_parents_and_never_returns_fabricated_retirement() {
        let source = include_str!("source.rs");
        assert!(closed_factory(source));
        let normal = syn::parse_file(source.split("#[cfg(test)]").next().unwrap())
            .unwrap()
            .layout_tokens();
        let actual = method(
            source,
            "PendingScheduledBackupCapture",
            "capture_fixed_source",
        )
        .layout_tokens();
        assert_eq!(normal.matches(&actual).count(), 1);
        for (old, new) in [
            ("reads: self.reads.as_mut()", "reads: foreign"),
            ("read_slots: &mut self.read_slots", "read_slots: foreign"),
            ("requester: &mut *self.requester", "requester: foreign"),
            ("action_seal: &mut self.action_seal", "action_seal: foreign"),
            ("captured.check_source()", "Ok::<(),anyhow::Error>(())"),
            (
                "captured.archive_fixed(metadata, &mut *self.transfer_resources)",
                "captured.archive_fixed(metadata, &mut *foreign)",
            ),
            (
                "captured.archive_fixed(metadata, &mut *self.transfer_resources)",
                "captured.archive_fixed(metadata)",
            ),
            ("archive.handoff_fixed()", "fabricated_success()"),
        ] {
            let old = old.parse::<proc_macro2::TokenStream>().unwrap().to_string();
            let new = new.parse::<proc_macro2::TokenStream>().unwrap().to_string();
            assert_eq!(actual.matches(&old).count(), 1, "real target {old}");
            assert!(
                !closed_factory(&normal.replacen(&actual, &actual.replacen(&old, &new, 1), 1)),
                "mutant {old}"
            );
        }
        // The continuation moved in place to the same archive owner. Pin its
        // actual closed leaf too; forwarding alone may never fabricate success.
        let archive = include_str!("../../native_backup/source.rs");
        let actual = method(archive, "CapturedNativeBackupArchive", "handoff_fixed");
        let expected: syn::Block = syn::parse_quote!({
            let requested = catch_unwind(AssertUnwindSafe(|| {
                self.prepare_completion_fixed()?;
                let source = &mut *self.source;
                let transfer = &mut self.transfer;
                source.loan.sign_pending(transfer)?;
                source.loan.send_capture_fixed(transfer)?;
                self.check_source()?;
                self.transfer.capture_posts_complete = true;
                let source = &mut *self.source;
                source.loan.send_page_fixed(self.transfer)?;
                self.check_source()?;
                let source = &mut *self.source;
                source.loan.receive_issuer_challenge_fixed(self.transfer)?;
                self.check_source()?;
                let source = &mut *self.source;
                source.loan.sign_controller_source_fixed(self.transfer)?;
                self.check_source()?;
                let source = &mut *self.source;
                source.loan.send_controller_response_fixed(self.transfer)?;
                self.check_source()?;
                self.transfer.prepare_publication_fixed()?;
                self.check_source()?;
                self.source.loan.capture_ack_attempt_fixed(self.transfer)
            }));
            let source = catch_unwind(AssertUnwindSafe(|| self.check_source()));
            let descriptor = catch_unwind(AssertUnwindSafe(|| {
                self.transfer
                    .image
                    .post_descriptor_data(&self.transfer.image_attempt)
            }));
            let posts = settle_scheduled_backup_posts([source, descriptor]);
            if !matches!(&requested, Ok(Ok(_))) || !matches!(&posts, Ok(Ok(()))) {
                self.source.loan.refuse();
                self.transfer.refuse_data();
            }
            settle(requested, posts)
        });
        assert_eq!(actual.block.layout_tokens(), expected.layout_tokens());
        for removed in [
            "source.loan.sign_pending(transfer)?;",
            "source.loan.send_capture_fixed(transfer)?;",
            "source.loan.send_page_fixed(self.transfer)?;",
            "source.loan.sign_controller_source_fixed(self.transfer)?;",
            "source.loan.send_controller_response_fixed(self.transfer)?;",
            "self.transfer.prepare_publication_fixed()?;",
            "source.loan.receive_issuer_challenge_fixed(self.transfer)?;",
        ] {
            let removed: syn::Stmt = syn::parse_str(removed).unwrap();
            let target = removed.layout_tokens();
            let body = actual.block.layout_tokens();
            assert_eq!(body.matches(&target).count(), 1);
            let mutant: syn::Block = syn::parse_str(&body.replacen(&target, "", 1)).unwrap();
            assert_ne!(mutant.layout_tokens(), expected.layout_tokens());
        }
        assert_eq!(actual.sig.inputs.len(), 1);
        assert_eq!(
            actual.sig.output.layout_tokens(),
            "-> Result < std :: convert :: Infallible >"
        );
    }

    #[test]
    fn actual_completion_binding_uses_closed_source_and_independent_post_not_caller_intent() {
        let source = include_str!("source.rs");
        let actual = method(
            source,
            "ControllerBackupSourceLoan",
            "completion_binding_data",
        );
        // Pin the actual unbraced closure explicitly; formatting parse_quote
        // bodies may otherwise add a transparent block absent from production.
        let post: syn::Stmt = syn::parse_str("let post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check_closed_source()));").unwrap();
        let expected: syn::Block = syn::parse_quote!({
            let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.check_closed_source()?;
                crate::security_epoch::scheduled_backup::requester::completion_binding_data(
                    self.guards.intent,
                    image,
                )
            }));
            #post
            if !matches!(&requested, Ok(Ok(_))) || !matches!(&post, Ok(Ok(()))) {
                self.refuse();
            }
            settle_source_result(requested, post)
        });
        assert_eq!(actual.block.layout_tokens(), expected.layout_tokens());
        for (old, new) in [
            ("self . check_closed_source () ?", "self . check_local () ?"),
            ("self . guards . intent", "other_intent"),
            ("self . check_closed_source ()", "Ok (())"),
            ("self . refuse ()", "unrelated ()"),
        ] {
            let block = actual.block.layout_tokens();
            assert!(block.contains(old));
            let changed: syn::Block = syn::parse_str(&block.replacen(old, new, 1)).unwrap();
            assert_ne!(changed.layout_tokens(), expected.layout_tokens());
        }
    }
    fn closed_reader_guard(source: &str) -> bool {
        let actual = method(source, "ControllerBackupSourceLoan", "check_closed_source");
        let expected: syn::Block = syn::parse_quote!({
            let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.check_local()?;
                ensure!(
                    self.reader == ReaderState::Closed,
                    "backup_source_known_close_required"
                );
                self.physical.check_archive_graph(&mut self.guards)
            }));
            let post =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check_local()));
            if !matches!(&requested, Ok(Ok(()))) || !matches!(&post, Ok(Ok(()))) {
                self.refuse();
            }
            settle_source_result(requested, post)
        });
        actual.block.layout_tokens() == expected.layout_tokens()
    }

    #[test]
    fn actual_completed_source_rechecks_the_closed_reader_as_well_as_native_parents() {
        let source = include_str!("source.rs");
        assert!(closed_reader_guard(source));
        let mut file = syn::parse_file(source.split("#[cfg(test)]").next().unwrap()).unwrap();
        for item in &mut file.items {
            if let syn::Item::Impl(item) = item
                && matches!(&*item.self_ty,syn::Type::Path(p) if p.path.segments.last().is_some_and(|s|s.ident=="ControllerBackupSourceLoan"))
            {
                for item in &mut item.items {
                    if let syn::ImplItem::Fn(f) = item
                        && f.sig.ident == "check_closed_source"
                    {
                        let changed = f
                            .block
                            .layout_tokens()
                            .replace("self . reader == ReaderState :: Closed", "true");
                        assert_ne!(changed, f.block.layout_tokens());
                        f.block = syn::parse_str(&changed).unwrap();
                    }
                }
            }
        }
        assert!(!closed_reader_guard(&file.layout_tokens()));
        let actual = method(source, "ControllerBackupSourceLoan", "check_closed_source");
        for (old, new) in [
            (
                "self . physical . check_archive_graph (& mut self . guards)",
                "Ok (())",
            ),
            (
                "let post = std :: panic :: catch_unwind",
                "let post = unrelated",
            ),
            ("self . check_local ()", "Ok (())"),
            ("self . refuse ()", "unrelated ()"),
        ] {
            let block = actual.block.layout_tokens();
            assert_eq!(
                block.matches(old).count(),
                if old == "self . check_local ()" { 2 } else { 1 }
            );
            let mut changed = actual.clone();
            changed.block = syn::parse_str(&block.replacen(old, new, 1)).unwrap();
            let fixture =
                quote::quote! {impl ControllerBackupSourceLoan<'_, '_, '_, '_, '_> {#changed}}
                    .layout_tokens();
            assert!(!closed_reader_guard(&fixture));
        }
        let captured = include_str!("../../native_backup/source.rs");
        let actual = method(captured, "CapturedNativeBackupSource", "check_source");
        let expected: syn::Block = syn::parse_quote!({ self.loan.check_closed_source() });
        assert_eq!(actual.block.layout_tokens(), expected.layout_tokens());
        let local: syn::Block = syn::parse_quote!({ self.loan.check_local() });
        assert_ne!(actual.block.layout_tokens(), local.layout_tokens());
    }

    fn named_read_guard(source: &str, name: &str) -> bool {
        let actual = method(source, "ScheduledBackupSourceGuards", name);
        let call = syn::Ident::new(name, proc_macro2::Span::call_site());
        let expected: syn::Block = syn::parse_quote!({
            let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.check(file)?;
                self.read_slots.#call(self.reads, file.controller_stage()?)
            }));
            let old_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check(file)));
            if !matches!(&requested, Ok(Ok(()))) || !matches!(&old_post, Ok(Ok(()))) {
                self.refuse();
                file.refuse();
            }
            settle_source_result(requested, old_post)
        });
        actual.block.layout_tokens() == expected.layout_tokens()
    }

    #[test]
    fn actual_named_reads_retain_all_old_candidates_and_budgets_through_independent_posts() {
        let source = include_str!("source.rs");
        let file = syn::parse_file(source.split("#[cfg(test)]").next().unwrap()).unwrap();
        let normal = file.layout_tokens();
        for name in ["read_before_source", "read_after_close"] {
            assert!(named_read_guard(source, name));
            let actual = method(source, "ScheduledBackupSourceGuards", name);
            let body = actual.block.layout_tokens();
            for (old, new) in [
                ("self.check(file)?;".to_string(), ""),
                (format!("self.read_slots.{name}"), "unrelated"),
                (
                    "let old_post=std::panic::catch_unwind".to_string(),
                    "let old_post=unrelated",
                ),
                ("self.refuse();".to_string(), ""),
                ("file.refuse();".to_string(), ""),
                (
                    "settle_source_result(requested,old_post)".to_string(),
                    "requested.unwrap()",
                ),
            ] {
                let tokens = |text: &str| {
                    if text.ends_with(';') {
                        syn::parse_str::<syn::Stmt>(text).unwrap().layout_tokens()
                    } else {
                        text.parse::<proc_macro2::TokenStream>()
                            .unwrap()
                            .layout_tokens()
                    }
                };
                let old = tokens(&old);
                let new = if new.is_empty() {
                    String::new()
                } else {
                    tokens(new)
                };
                assert_eq!(body.matches(&old).count(), 1, "actual {name} target {old}");
                let changed = body.replacen(&old, &new, 1);
                let replacement =
                    quote::quote!(impl ScheduledBackupSourceGuards<'_,'_,'_,'_> {#actual})
                        .layout_tokens();
                let replacement = replacement.replacen(&body, &changed, 1);
                assert!(
                    !named_read_guard(&replacement, name),
                    "actual {name} mutant {old}"
                );
            }
            assert_eq!(normal.matches(&actual.layout_tokens()).count(), 1);
            let state = if name == "read_before_source" {
                "Opening"
            } else {
                "Closed"
            };
            let state = syn::Ident::new(state, proc_macro2::Span::call_site());
            let call = syn::Ident::new(name, proc_macro2::Span::call_site());
            let expected: syn::Block = syn::parse_quote!({
                let outside = self.reader == ReaderState::#state;
                if !outside {
                    self.refuse();
                }
                self.check_local()?;
                ensure!(outside, concat!("backup_source_", stringify!(#call), "_state_required"));
                let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    self.physical.#call(&mut self.guards)
                }));
                let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check_local()));
                if !matches!(&requested, Ok(Ok(()))) || !matches!(&checked, Ok(Ok(()))) {
                    self.refuse();
                }
                settle_source_result(requested, checked)
            });
            // The refusal message is concrete DATA, not a semantic mode flag.
            let message = syn::LitStr::new(
                &format!("backup_source_{name}_state_required"),
                proc_macro2::Span::call_site(),
            );
            let mut expected = expected.layout_tokens();
            let placeholder = quote::quote!(concat!(
                "backup_source_",
                stringify!(#call),
                "_state_required"
            ))
            .layout_tokens();
            assert_eq!(expected.matches(&placeholder).count(), 1);
            expected = expected.replacen(&placeholder, &message.layout_tokens(), 1);
            let real = method(source, "ControllerBackupSourceLoan", name);
            assert_eq!(real.block.layout_tokens(), expected);
            let real_body = real.block.layout_tokens();
            for (old, new) in [
                (
                    format!("self . reader == ReaderState :: {state}"),
                    "true".to_string(),
                ),
                (format!("self . physical . {name}"), "unrelated".to_string()),
                (
                    "let checked = std :: panic :: catch_unwind".into(),
                    "let checked = unrelated".into(),
                ),
            ] {
                assert_eq!(real_body.matches(&old).count(), 1);
                assert_ne!(real_body.replacen(&old, &new, 1), expected);
            }
        }
    }
}
