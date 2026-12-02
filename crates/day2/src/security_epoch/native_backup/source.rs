//! Fixed nonescaping snapshot consumer. The only caller supplies the actual
//! retained Controller/App/keeper loan, not a path, connection or callback.
use super::{Connection, CopyProgress, MemorySnapshot, SnapshotContent};
use crate::security_epoch::bootstrap::{ControllerBackupSourceLoan, settle_scheduled_backup_posts};
use anyhow::{Result, ensure};
use rusqlite::OpenFlags;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};

/// Mechanical close witness from the actual Connection::close result only.
/// This is neither source admission nor a native completion. The still-live
/// source loan must compare its exact reader and independently post all owners.
pub(in crate::security_epoch) struct KnownClosedBackupSource {
    reader: *const Connection,
    local: std::marker::PhantomData<std::rc::Rc<()>>,
}

/// Owns the snapshot together with a borrow of its EXACT native source loan.
/// Only the fixed consumer constructs it after actual known close/all posts.
/// No caller can pair an image from A with B's native owner or extract parts.
pub(in crate::security_epoch) struct CapturedNativeBackupSource<
    'capture,
    'source,
    'storage,
    'original,
    'seal,
    'role,
> {
    loan: &'capture mut ControllerBackupSourceLoan<'source, 'storage, 'original, 'seal, 'role>,
    content: Option<SnapshotContent>,
    close_signing: SourceCloseSigningState,
}

/// Born only in capture after successful close and every independent post.
/// It stays in the SAME captured source; another short loan cannot rearm it.
pub(in crate::security_epoch) struct SourceCloseSigningState {
    same: Option<crate::security_epoch::native_enrollment::SameEnrolledOwner>,
    statement: Option<day2_capabilities::Digest>,
    exchange: Option<day2_capabilities::Digest>,
    attempted: bool,
    key_attempted: bool,
    refused: bool,
}

/// Short disjoint borrow of the actual captured content and persistent state.
/// The actual native source/reader/guards/peer/exclusion stay in the other
/// exclusive captured-source field through every independent outer post.
pub(in crate::security_epoch) struct SourceCloseSigningLoan<'closed> {
    state: &'closed mut SourceCloseSigningState,
    content: &'closed mut Option<SnapshotContent>,
}

impl SourceCloseSigningState {
    pub(in crate::security_epoch) fn bind_actual(
        &mut self,
        stage: &mut crate::security_epoch::native_enrollment::EnrolledRoleStage<'_>,
        statement: day2_capabilities::Digest,
        exchange: day2_capabilities::Digest,
    ) -> Result<()> {
        let result = (|| {
            ensure!(
                !self.refused
                    && !self.attempted
                    && !self.key_attempted
                    && self.same.is_none()
                    && self.statement.is_none()
                    && self.exchange.is_none(),
                "backup_source_close_binding_spent"
            );
            stage.require_current_role()?;
            self.same = Some(stage.capture_same_owner()?);
            self.statement = Some(statement);
            self.exchange = Some(exchange);
            Ok(())
        })();
        if result.is_err() {
            self.refused = true;
            stage.refuse_serving();
        }
        result
    }
}

impl SourceCloseSigningLoan<'_> {
    /// The fixed key boundary also spends its own persistent opportunity.
    /// Reusing this SAME short borrow cannot repeat a successful/uncertain key
    /// operation, even if a caller accidentally invokes the signer twice.
    pub(in crate::security_epoch) fn begin_signing(&mut self) -> Result<()> {
        let spent = std::mem::replace(&mut self.state.key_attempted, true);
        if spent || !self.state.attempted || self.state.refused {
            self.refuse();
            anyhow::bail!("backup_source_close_key_spent");
        }
        Ok(())
    }

    fn spend(&mut self) -> Result<()> {
        let spent = std::mem::replace(&mut self.state.attempted, true);
        if spent || self.state.refused {
            self.refuse();
            anyhow::bail!("backup_source_close_signing_spent");
        }
        Ok(())
    }

    pub(in crate::security_epoch) fn check(
        &mut self,
        stage: &mut crate::security_epoch::native_enrollment::EnrolledRoleStage<'_>,
        statement: &day2_capabilities::Digest,
        exchange: &day2_capabilities::Digest,
    ) -> Result<()> {
        let result = (|| {
            ensure!(
                self.state.attempted
                    && self.state.key_attempted
                    && !self.state.refused
                    && self.content.is_some()
                    && self.state.statement.as_ref() == Some(statement)
                    && self.state.exchange.as_ref() == Some(exchange),
                "backup_source_close_signer_changed"
            );
            self.state
                .same
                .as_mut()
                .ok_or_else(|| anyhow::anyhow!("backup_source_close_owner_missing"))?
                .check(stage)
        })();
        if result.is_err() {
            self.refuse();
            stage.refuse_serving();
        }
        result
    }

    pub(in crate::security_epoch) fn refuse(&mut self) {
        self.state.refused = true;
    }
}

/// The complete sealed historical image remains paired with the exact source
/// that was known closed. No image, FD, signing or transfer getter is lent.
pub(in crate::security_epoch) struct CapturedNativeBackupArchive<
    'archive,
    'capture,
    'source,
    'storage,
    'original,
    'seal,
    'role,
> {
    source: &'archive mut CapturedNativeBackupSource<
        'capture,
        'source,
        'storage,
        'original,
        'seal,
        'role,
    >,
    transfer: &'archive mut PendingArchiveTransferState,
}

/// Disjoint DATA/resource state inside the whole source-owning archive. Its
/// constructor is private to archive_fixed and it has no input/getter API.
/// The source is still borrowed by CapturedNativeBackupArchive, never replaced
/// with an address token. Newly created page ownership stays here across posts.
pub(in crate::security_epoch) struct PendingArchiveTransferState {
    image: super::archive::ImmutableArchiveImage,
    attempted: bool,
    binding: Option<day2_completion_page::Binding>,
    signing_attempted: bool,
    page_sending_attempted: bool,
    capture_posts_complete: bool,
    capture_sending_attempted: bool,
    response_signing_attempted: bool,
    publication_preparation_attempted: bool,
    refused: bool,
    pending: Option<crate::security_epoch::native_enrollment::ScheduledBackupPendingData>,
    envelope: Option<[u8; day2_completion_page::FRAME_BYTES]>,
    image_attempt: super::archive::ImageDescriptorAttempt,
    local: std::marker::PhantomData<std::rc::Rc<()>>,
    #[cfg(all(target_os = "linux", target_arch = "x86_64", target_has_atomic = "8"))]
    sending: Option<day2_completion_page::PendingPublication>,
    #[cfg(all(target_os = "linux", target_arch = "x86_64", target_has_atomic = "8"))]
    prepared: Option<
        Result<day2_completion_page::ReadyPublication, day2_completion_page::FailedPublication>,
    >,
}

/// Resource-only storage owned by the actual outer saved action. It supplies
/// no source, role, Current or completion permission. The whole published
/// transfer stays here through that action's independent Err/panic posts.
pub(in crate::security_epoch) struct PendingTransferResources {
    state: Option<PendingArchiveTransferState>,
    attempted: bool,
    refused: bool,
}

impl PendingTransferResources {
    pub(in crate::security_epoch) fn capture_data() -> Self {
        Self {
            state: None,
            attempted: false,
            refused: false,
        }
    }

    pub(in crate::security_epoch) fn begin_data(&mut self) -> Result<()> {
        let spent = std::mem::replace(&mut self.attempted, true);
        if spent || self.refused || self.state.is_some() {
            self.refuse_data();
            anyhow::bail!("backup_transfer_resource_spent");
        }
        Ok(())
    }

    fn require_capture_data(&self) -> Result<()> {
        ensure!(
            self.attempted && !self.refused && self.state.is_none(),
            "backup_transfer_resource_not_empty"
        );
        Ok(())
    }

    pub(in crate::security_epoch) fn refuse_data(&mut self) {
        self.refused = true;
        if let Some(state) = &mut self.state {
            state.refuse_data();
        }
    }
}

/// Nonescaping mechanical page borrow, not a native/source permission or a
/// socket owner. Only the fixed SourceState callsite constructs it from its
/// actual preinstalled ABI attempt. No field, constructor or getter is lent.
pub(in crate::security_epoch) struct PendingPageBorrow<'page> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64", target_has_atomic = "8"))]
    page: &'page mut day2_completion_page::PendingPublication,
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64", target_has_atomic = "8")))]
    unavailable: std::convert::Infallible,
    local: std::marker::PhantomData<&'page mut std::rc::Rc<()>>,
}

/// Nonescaping borrow of this actual source-owned immutable image attempt and
/// its retained Fresh-page envelope. Neither comparison bytes nor this borrow
/// can construct a native requester, original, receiver or completion grant.
pub(in crate::security_epoch) struct PendingImageBorrow<'image> {
    attempt: &'image mut super::archive::ImageDescriptorAttempt,
    binding: &'image day2_completion_page::Binding,
    envelope: &'image [u8; day2_completion_page::FRAME_BYTES],
    local: std::marker::PhantomData<&'image mut std::rc::Rc<()>>,
}

impl PendingImageBorrow<'_> {
    pub(in crate::security_epoch) fn require_envelope_data(
        &mut self,
        envelope: [u8; day2_completion_page::FRAME_BYTES],
    ) -> Result<()> {
        let checked = (|| {
            ensure!(envelope == *self.envelope, "backup_image_envelope_changed");
            self.attempt.require_binding_data(self.binding)
        })();
        if checked.is_err() {
            self.attempt.refuse_data();
        }
        checked
    }

    pub(in crate::security_epoch) fn send_once_data(
        &mut self,
        socket: std::os::fd::BorrowedFd<'_>,
        pending: &crate::security_epoch::native_enrollment::ScheduledBackupPendingData,
        exclusion: &std::fs::File,
    ) -> Result<()> {
        self.attempt.send_once_data(socket, pending, exclusion)
    }

    pub(in crate::security_epoch) fn refuse_data(&mut self) {
        self.attempt.refuse_data();
    }
}

impl PendingPageBorrow<'_> {
    /// The same one-shot mechanical ABI adapter only. Actual socket/native
    /// admission, original and posts belong to the fixed native caller.
    pub(in crate::security_epoch) fn send_pending(
        &mut self,
        socket: std::os::fd::BorrowedFd<'_>,
    ) -> Result<()> {
        #[cfg(all(target_os = "linux", target_arch = "x86_64", target_has_atomic = "8"))]
        {
            self.page.send_pending(socket)?;
            Ok(())
        }
        #[cfg(not(all(target_os = "linux", target_arch = "x86_64", target_has_atomic = "8")))]
        {
            let _ = socket;
            anyhow::bail!("backup_completion_platform_unsupported");
        }
    }
}

impl PendingArchiveTransferState {
    pub(in crate::security_epoch) fn send_controller_response_fixed(
        &mut self,
        requester: &mut crate::security_epoch::native_enrollment::ScheduledBackupRequesterLoan<'_>,
        stage: &mut crate::security_epoch::native_enrollment::EnrolledRoleStage<'_>,
    ) -> Result<()> {
        let requested = catch_unwind(AssertUnwindSafe(|| {
            ensure!(
                !self.refused
                    && self.response_signing_attempted
                    && self.capture_posts_complete
                    && self.page_sending_attempted,
                "backup_response_before_source_posts"
            );
            requester.send_controller_response_fixed(stage)
        }));
        if !matches!(&requested, Ok(Ok(()))) {
            self.refuse_data();
            requester.refuse();
            stage.refuse_serving();
        }
        match requested {
            Err(panic) => resume_unwind(panic),
            Ok(result) => result,
        }
    }

    pub(in crate::security_epoch) fn response_pending_data(
        &mut self,
    ) -> Result<(
        Vec<u8>,
        crate::security_epoch::native_enrollment::ScheduledBackupPendingData,
        [u8; day2_completion_page::FRAME_BYTES],
    )> {
        let requested = (|| {
            ensure!(
                !std::mem::replace(&mut self.response_signing_attempted, true)
                    && !self.refused
                    && self.capture_posts_complete
                    && self.page_sending_attempted,
                "backup_response_signing_spent"
            );
            let raw = self.image_attempt.captured_pending_wire_data()?.to_vec();
            let value: serde_json::Value = crate::json::decode(&raw)?;
            let actual: crate::security_epoch::native_enrollment::ScheduledBackupPendingData =
                serde_json::from_value(value)?;
            let pending = self
                .pending
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("backup_pending_missing"))?;
            ensure!(&actual == pending, "backup_response_pending_changed");
            Ok((
                raw,
                actual,
                self.envelope
                    .ok_or_else(|| anyhow::anyhow!("backup_pending_envelope_missing"))?,
            ))
        })();
        if requested.is_err() {
            self.refuse_data();
        }
        requested
    }

    pub(in crate::security_epoch) fn receive_issuer_challenge_fixed(
        &mut self,
        requester: &mut crate::security_epoch::native_enrollment::ScheduledBackupRequesterLoan<'_>,
        stage: &mut crate::security_epoch::native_enrollment::EnrolledRoleStage<'_>,
    ) -> Result<()> {
        let requested = catch_unwind(AssertUnwindSafe(|| {
            ensure!(
                !self.refused && self.page_sending_attempted && self.capture_posts_complete,
                "backup_source_challenge_before_page"
            );
            requester.receive_issuer_challenge_fixed(
                stage,
                self.pending
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("backup_pending_missing"))?,
                self.envelope
                    .ok_or_else(|| anyhow::anyhow!("backup_pending_envelope_missing"))?,
            )
        }));
        if !matches!(&requested, Ok(Ok(()))) {
            self.refuse_data();
            requester.refuse();
            stage.refuse_serving();
        }
        match requested {
            Err(panic) => resume_unwind(panic),
            Ok(result) => result,
        }
    }

    /// The actual fixed transfer selects its SAME retained requester. This is
    /// untrusted ACK custody only and cannot return successful completion.
    pub(in crate::security_epoch) fn capture_ack_attempt_fixed(
        &mut self,
        requester: &mut crate::security_epoch::native_enrollment::ScheduledBackupRequesterLoan<'_>,
        stage: &mut crate::security_epoch::native_enrollment::EnrolledRoleStage<'_>,
    ) -> Result<std::convert::Infallible> {
        let requested = catch_unwind(AssertUnwindSafe(|| {
            ensure!(
                !self.refused
                    && self.capture_posts_complete
                    && self.capture_sending_attempted
                    && self.page_sending_attempted
                    && self.signing_attempted
                    && self.pending.is_some(),
                "backup_ack_transfer_not_sent"
            );
            requester.capture_ack_attempt_fixed(stage)
        }));
        self.refuse_data();
        requester.refuse();
        stage.refuse_serving();
        match requested {
            Err(panic) => resume_unwind(panic),
            Ok(result) => result,
        }
    }

    /// Fixed mechanical preparation on the actual sent page. Ready/Failed is
    /// retained whole in this same outer action BEFORE any enclosing post,
    /// including when prepare returns Err or unwinds. This is not ACK evidence
    /// and has no publication, native-owner or successful handoff API.
    fn prepare_publication_fixed(&mut self) -> Result<()> {
        let requested = catch_unwind(AssertUnwindSafe(|| -> Result<()> {
            let spent = std::mem::replace(&mut self.publication_preparation_attempted, true);
            ensure!(
                !spent
                    && !self.refused
                    && self.capture_posts_complete
                    && self.capture_sending_attempted
                    && self.page_sending_attempted
                    && self.signing_attempted
                    && self.pending.is_some(),
                "backup_publication_preparation_spent"
            );
            #[cfg(not(all(target_os = "linux", target_arch = "x86_64", target_has_atomic = "8")))]
            {
                anyhow::bail!("backup_completion_platform_unsupported");
            }
            #[cfg(all(target_os = "linux", target_arch = "x86_64", target_has_atomic = "8"))]
            {
                ensure!(
                    self.prepared.is_none(),
                    "backup_publication_outcome_occupied"
                );
                self.sending
                    .as_mut()
                    .ok_or_else(|| anyhow::anyhow!("backup_pending_page_missing"))?
                    .prepare()?;
                Ok(())
            }
        }));
        self.retain_publication_preparation(requested)
    }

    /// Only the fixed producer above supplies this actual caught result. This
    /// private result join returns no page, owner or publication permission.
    fn retain_publication_preparation(
        &mut self,
        requested: std::thread::Result<Result<()>>,
    ) -> Result<()> {
        // prepare borrows the page. Its failed or panicked attempt still owns
        // the same backing; move the ENTIRE into_ready result, never only its
        // error. No source/descriptor post or rethrow precedes installation.
        #[cfg(all(target_os = "linux", target_arch = "x86_64", target_has_atomic = "8"))]
        if self.publication_preparation_attempted
            && self.prepared.is_none()
            && let Some(page) = self.sending.take()
        {
            self.prepared = Some(page.into_ready());
        }
        if !matches!(&requested, Ok(Ok(()))) {
            self.refuse_data();
        }
        match requested {
            Err(panic) => resume_unwind(panic),
            Ok(Err(error)) => Err(error),
            Ok(Ok(())) => {
                #[cfg(not(all(
                    target_os = "linux",
                    target_arch = "x86_64",
                    target_has_atomic = "8"
                )))]
                {
                    unreachable!("unsupported platform refused above")
                }
                #[cfg(all(target_os = "linux", target_arch = "x86_64", target_has_atomic = "8"))]
                {
                    match self.prepared.as_ref() {
                        Some(Ok(_)) => Ok(()),
                        Some(Err(failed)) => {
                            let error = failed.error_data();
                            self.refuse_data();
                            Err(error.into())
                        }
                        None => {
                            self.refuse_data();
                            anyhow::bail!("backup_publication_outcome_missing")
                        }
                    }
                }
            }
        }
    }

    // Infallible field moves only. Caller installs this whole result before
    // any independent post; the actual Source remains a separate fixed loan.
    fn capture_data(image: super::archive::ImmutableArchiveImage) -> Self {
        Self {
            image,
            attempted: false,
            binding: None,
            signing_attempted: false,
            page_sending_attempted: false,
            capture_posts_complete: false,
            capture_sending_attempted: false,
            response_signing_attempted: false,
            publication_preparation_attempted: false,
            refused: false,
            pending: None,
            envelope: None,
            image_attempt: super::archive::ImageDescriptorAttempt::capture_data(),
            local: std::marker::PhantomData,
            #[cfg(all(target_os = "linux", target_arch = "x86_64", target_has_atomic = "8"))]
            sending: None,
            #[cfg(all(target_os = "linux", target_arch = "x86_64", target_has_atomic = "8"))]
            prepared: None,
        }
    }

    pub(in crate::security_epoch) fn send_capture_fixed(
        &mut self,
        requester: &mut crate::security_epoch::native_enrollment::ScheduledBackupRequesterLoan<'_>,
        stage: &mut crate::security_epoch::native_enrollment::EnrolledRoleStage<'_>,
        exclusion: &mut crate::security_epoch::storage_authority::PendingBackupOperationLock,
    ) -> Result<()> {
        let requested = catch_unwind(AssertUnwindSafe(|| {
            ensure!(
                !std::mem::replace(&mut self.capture_sending_attempted, true)
                    && !self.refused
                    && self.signing_attempted
                    && self.pending.is_some(),
                "backup_image_native_send_spent"
            );
            let pending = self
                .pending
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("backup_image_pending_missing"))?;
            let envelope = self
                .envelope
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("backup_image_envelope_missing"))?;
            let binding = self
                .binding
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("backup_image_binding_missing"))?;
            let mut image = PendingImageBorrow {
                attempt: &mut self.image_attempt,
                binding,
                envelope,
                local: std::marker::PhantomData,
            };
            requester.send_capture_fixed(stage, pending, &mut image, *envelope, exclusion)
        }));
        if !matches!(&requested, Ok(Ok(()))) {
            self.refuse_data();
            requester.refuse();
            stage.refuse_serving();
        }
        match requested {
            Err(panic) => resume_unwind(panic),
            Ok(result) => result,
        }
    }

    /// Packet two is only the unchanged Pending-page ABI. Packet one and
    /// every one of its source/requester/exclusion posts must already be known.
    /// Failure retains the WHOLE PendingPublication through outer posts.
    pub(in crate::security_epoch) fn send_page_fixed(
        &mut self,
        requester: &mut crate::security_epoch::native_enrollment::ScheduledBackupRequesterLoan<'_>,
        stage: &mut crate::security_epoch::native_enrollment::EnrolledRoleStage<'_>,
    ) -> Result<()> {
        let requested = catch_unwind(AssertUnwindSafe(|| {
            ensure!(
                !std::mem::replace(&mut self.page_sending_attempted, true)
                    && !self.refused
                    && self.signing_attempted
                    && self.pending.is_some()
                    && self.capture_sending_attempted
                    && self.capture_posts_complete,
                "backup_page_send_spent"
            );
            #[cfg(not(all(target_os = "linux", target_arch = "x86_64", target_has_atomic = "8")))]
            {
                let _ = (&*requester, &*stage);
                anyhow::bail!("backup_completion_platform_unsupported");
            }
            #[cfg(all(target_os = "linux", target_arch = "x86_64", target_has_atomic = "8"))]
            {
                let mut page = PendingPageBorrow {
                    page: self
                        .sending
                        .as_mut()
                        .ok_or_else(|| anyhow::anyhow!("backup_pending_page_missing"))?,
                    local: std::marker::PhantomData,
                };
                requester.send_page_fixed(
                    stage,
                    self.pending.as_ref().expect("checked fixed Pending"),
                    &mut page,
                    self.envelope
                        .ok_or_else(|| anyhow::anyhow!("backup_pending_envelope_missing"))?,
                )
            }
        }));
        if !matches!(&requested, Ok(Ok(()))) {
            self.refuse_data();
            requester.refuse();
            stage.refuse_serving();
        }
        match requested {
            Err(panic) => resume_unwind(panic),
            Ok(result) => result,
        }
    }

    /// Only public comparison bytes, derived from this state's actual freshly
    /// created page. Native signing still checks the actual requester/stage.
    /// No page, descriptor, signer or source permission is returned.
    pub(in crate::security_epoch) fn signing_envelope_data(
        &mut self,
        frozen_intent: &[u8],
    ) -> Result<[u8; day2_completion_page::FRAME_BYTES]> {
        let result = (|| {
            ensure!(
                !self.refused
                    && self.attempted
                    && self.pending.is_none()
                    && !std::mem::replace(&mut self.signing_attempted, true),
                "backup_pending_signing_spent"
            );
            let expected =
                crate::security_epoch::scheduled_backup::requester::completion_binding_data(
                    frozen_intent,
                    &self.image.commitment_data(),
                )?;
            ensure!(
                self.binding == Some(expected),
                "backup_pending_request_changed"
            );
            #[cfg(not(all(target_os = "linux", target_arch = "x86_64", target_has_atomic = "8")))]
            anyhow::bail!("backup_completion_platform_unsupported");
            #[cfg(all(target_os = "linux", target_arch = "x86_64", target_has_atomic = "8"))]
            {
                ensure!(self.sending.is_some(), "backup_pending_page_missing");
                self.envelope
                    .ok_or_else(|| anyhow::anyhow!("backup_pending_envelope_missing"))
            }
        })();
        if result.is_err() {
            self.refuse_data();
        }
        result
    }

    pub(in crate::security_epoch) fn retain_pending_data(
        &mut self,
        pending: crate::security_epoch::native_enrollment::ScheduledBackupPendingData,
    ) -> Result<()> {
        let result = (|| {
            ensure!(
                !self.refused && self.signing_attempted && self.pending.is_none(),
                "backup_pending_statement_spent"
            );
            // The actual native signer writes this before any independent post.
            self.pending = Some(pending);
            Ok(())
        })();
        if result.is_err() {
            self.refuse_data();
        }
        result
    }

    pub(in crate::security_epoch) fn refuse_data(&mut self) {
        self.refused = true;
        self.image_attempt.refuse_data();
    }
}

impl CapturedNativeBackupArchive<'_, '_, '_, '_, '_, '_, '_> {
    pub(in crate::security_epoch) fn check_source(&mut self) -> Result<()> {
        verify_image(self.source, &self.transfer.image)
    }

    /// Fixed continuation only. No second requester, image, role, Current,
    /// page, original or callback can be supplied. Fixed public Pending signing
    /// and descriptor publication do not complete custody; the genuine recipient and terminal retirement
    /// remain unavailable, so no completed handoff or Known is returned.
    pub(in crate::security_epoch) fn handoff_fixed(&mut self) -> Result<std::convert::Infallible> {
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
        // These posts run even when preparation/signing/requester checks fail
        // before either send. The separately reopened readonly File stays in
        // this same whole transfer through both independent catches.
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
    }

    fn prepare_completion_fixed(&mut self) -> Result<()> {
        self.check_source()?;
        let binding = self
            .source
            .loan
            .completion_binding_data(&self.transfer.image.commitment_data())?;
        let source = &mut *self.source;
        let transfer = &mut self.transfer;
        checked_closed(source, || {
            ensure!(
                !std::mem::replace(&mut transfer.attempted, true),
                "backup_completion_attempt_spent"
            );
            transfer
                .image
                .prepare_readonly_image_data(&mut transfer.image_attempt)
        })?;
        checked_closed(source, || {
            #[cfg(not(all(target_os = "linux", target_arch = "x86_64", target_has_atomic = "8")))]
            {
                let _ = binding;
                anyhow::bail!("backup_completion_platform_unsupported");
            }
            #[cfg(all(target_os = "linux", target_arch = "x86_64", target_has_atomic = "8"))]
            {
                let fresh = day2_completion_page::FreshPage::create(binding)?;
                // Only infallible DATA/owner moves intervene before the actual
                // PendingPublication is installed ahead of signing/packet one.
                transfer.envelope = Some(fresh.pending_envelope_data());
                transfer.sending = Some(fresh.into_pending_attempt());
                transfer.binding = Some(binding);
                Ok(())
            }
        })
    }
}

impl Drop for CapturedNativeBackupArchive<'_, '_, '_, '_, '_, '_, '_> {
    fn drop(&mut self) {
        self.source.loan.refuse();
    }
}

impl CapturedNativeBackupSource<'_, '_, '_, '_, '_, '_> {
    pub(in crate::security_epoch) fn announce_closed_fixed(&mut self) -> Result<()> {
        let mut closing = SourceCloseSigningLoan {
            state: &mut self.close_signing,
            content: &mut self.content,
        };
        let source = &mut self.loan;
        let requested = catch_unwind(AssertUnwindSafe(|| {
            closing.spend()?;
            source.check_closed_source()?;
            source.announce_source_closed(&mut closing)
        }));
        let post = catch_unwind(AssertUnwindSafe(|| source.check_closed_source()));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&post, Ok(Ok(()))) {
            source.refuse();
            closing.refuse();
        }
        settle(requested, post)
    }

    pub(in crate::security_epoch) fn check_source(&mut self) -> Result<()> {
        self.loan.check_closed_source()
    }
}

impl<'capture, 'source, 'storage, 'original, 'seal, 'role>
    CapturedNativeBackupSource<'capture, 'source, 'storage, 'original, 'seal, 'role>
{
    /// Fixed continuation only: BOTH the real source TX and Connection have
    /// closed and posted before this owner can exist. Every output operation
    /// stays bracketed by that same loan, original and installed App denial.
    pub(in crate::security_epoch) fn archive_fixed<'archive>(
        &'archive mut self,
        metadata: &crate::store::InitialStoreMetadata,
        transfer_resources: &'archive mut PendingTransferResources,
    ) -> Result<
        CapturedNativeBackupArchive<'archive, 'capture, 'source, 'storage, 'original, 'seal, 'role>,
    > {
        self.check_source()?;
        checked_closed(self, || transfer_resources.require_capture_data())?;
        let instance = self.loan.archive_instance_data(metadata)?;
        // Spend before any output I/O. Missing content cannot be restored or
        // replaced after a failed/partial image, archive or seal operation.
        let Some(mut content) = self.content.take() else {
            self.loan.refuse();
            anyhow::bail!("backup_source_archive_spent");
        };
        let active = checked_closed(self, || {
            crate::store::validate_storage_snapshot(
                &mut content.db,
                metadata.artifact(),
                metadata.scope(),
            )?;
            let active = crate::authority_state::current(&content.db)?;
            ensure!(
                active.artifact_id == metadata.artifact().id(),
                "backup_source_archive_artifact_changed"
            );
            Ok(active)
        })?;
        // This is the FIRST filesystem output operation after actual source
        // close/all posts. It never opens or copies the live MAIN pathname.
        let mut standalone = checked_closed(self, super::standalone::StandaloneSnapshot::new)?;
        {
            let mut copy = checked_closed(self, || standalone.start(content))?;
            loop {
                if checked_closed(self, || copy.step())? == CopyProgress::Complete {
                    break;
                }
            }
        }
        let image = checked_closed(self, || standalone.finish())?;
        let manifest = checked_closed(self, || {
            let mut binding = instance
                .apps
                .get(metadata.app())
                .ok_or_else(|| anyhow::anyhow!("backup_source_archive_app_missing"))?
                .clone();
            binding.artifact =
                format!("artifacts/{}", day2_assets::hash_part(&active.artifact_id)?);
            binding.readers = active.document.readers;
            binding.writers = active.document.writers;
            binding.authority = active.document.policy;
            binding.rendered_authority = None;
            binding.resource_policies.clear();
            let projected =
                crate::backup_archive::historical_projection(instance, metadata.app(), binding);
            let encoded = zeroize::Zeroizing::new(serde_json::to_vec(&projected)?);
            ensure!(
                encoded.len() <= 1024 * 1024,
                "backup_source_archive_instance_bound"
            );
            let projected = crate::artifact::Instance::from_bytes(&encoded)?;
            Ok(crate::backup_archive::Manifest {
                format: 3,
                scope: metadata.scope().to_owned(),
                artifact: active.artifact_id,
                database: crate::digest(&image.bytes),
                provider_databases: Default::default(),
                rollout_artifacts: None,
                companion_state: Default::default(),
                app: metadata.app().to_owned(),
                authority: active.stamp,
                resources: active.document.resources,
                instance: projected,
            })
        })?;
        let mut writer = checked_closed(self, || {
            super::archive::ArchiveWriter::new(image, manifest, metadata.artifact())
        })?;
        loop {
            if checked_closed(self, || writer.step())? == CopyProgress::Complete {
                break;
            }
        }
        let archive = checked_closed(self, || writer.finish())?;
        let mut copy = checked_closed(self, || super::archive::ArchiveImageCopy::new(&archive))?;
        loop {
            if checked_closed(self, || copy.step())? {
                break;
            }
        }
        // Install the WHOLE finished image/state directly in the actual outer
        // action BEFORE the independent source post or later verification.
        // Unshared partial-copy scratch above may clean up on construction
        // failure; no exclusion/custody or externally shared handle lives there.
        checked_closed(self, || {
            transfer_resources.require_capture_data()?;
            transfer_resources.state =
                Some(PendingArchiveTransferState::capture_data(copy.finish()?));
            Ok(())
        })?;
        let transfer = transfer_resources
            .state
            .as_mut()
            .expect("installed root transfer");
        verify_image(self, &transfer.image)?;
        Ok(CapturedNativeBackupArchive {
            source: self,
            transfer,
        })
    }
}

fn verify_image(
    source: &mut CapturedNativeBackupSource<'_, '_, '_, '_, '_, '_>,
    image: &super::archive::ImmutableArchiveImage,
) -> Result<()> {
    let mut check = checked_closed(source, || Ok(image.begin_check()))?;
    loop {
        if checked_closed(source, || check.step())? {
            break;
        }
    }
    checked_closed(source, || check.finish())
}

/// Private concrete-operation guard, never an exported operational callback.
/// A returned image/writer remains owned in requested until the actual post.
fn checked_closed<T>(
    source: &mut CapturedNativeBackupSource<'_, '_, '_, '_, '_, '_>,
    operation: impl FnOnce() -> Result<T>,
) -> Result<T> {
    let requested = catch_unwind(AssertUnwindSafe(|| {
        source.check_source()?;
        operation()
    }));
    let post = catch_unwind(AssertUnwindSafe(|| source.check_source()));
    if !matches!(&requested, Ok(Ok(_))) || !matches!(&post, Ok(Ok(()))) {
        source.loan.refuse();
    }
    settle(requested, post)
}

impl Drop for CapturedNativeBackupSource<'_, '_, '_, '_, '_, '_> {
    fn drop(&mut self) {
        self.loan.refuse();
    }
}

impl KnownClosedBackupSource {
    pub(in crate::security_epoch) fn require_reader(self, reader: *const Connection) -> Result<()> {
        ensure!(self.reader == reader, "backup_source_closed_reader_changed");
        Ok(())
    }
}

// This concrete fixed leaf is independently compared against the genuine
// admitted source file before any configuration or activation SQL.
fn open_readonly() -> Result<Connection> {
    open_readonly_at(std::path::Path::new(
        "/state/day2-native/day2-initial.sqlite",
    ))
}

fn open_readonly_at(path: &std::path::Path) -> Result<Connection> {
    Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(|_| anyhow::anyhow!("backup_source_sql_open_refused"))
}

/// Private implementation helper only. Callers in this fixed module supply
/// concrete SQLite operations; no operational callback or native loan escapes.
fn checked<T>(
    loan: &mut ControllerBackupSourceLoan<'_, '_, '_, '_, '_>,
    operation: impl FnOnce() -> Result<T>,
) -> Result<T> {
    let requested = catch_unwind(AssertUnwindSafe(|| {
        loan.check_local()?;
        operation()
    }));
    let post = catch_unwind(AssertUnwindSafe(|| loan.check_local()));
    if !matches!(&requested, Ok(Ok(_))) || !matches!(&post, Ok(Ok(()))) {
        loan.refuse();
    }
    settle(requested, post)
}

/// The captured content retains its exact loan, with no separate image/owner
/// inputs. The fixed caller keeps that borrow through archive and handoff.
pub(in crate::security_epoch) fn capture<'capture, 'source, 'storage, 'original, 'seal, 'role>(
    loan: &'capture mut ControllerBackupSourceLoan<'source, 'storage, 'original, 'seal, 'role>,
) -> Result<CapturedNativeBackupSource<'capture, 'source, 'storage, 'original, 'seal, 'role>> {
    loan.begin_source()?;
    loan.read_before_source()?;
    loan.check_metadata()?;
    let mut connection = None;
    let requested = catch_unwind(AssertUnwindSafe(|| -> Result<SnapshotContent> {
        loan.check_local()?;
        // Store the actual Connection BEFORE the independent post. No failure
        // can silently drop it in a generic returned-value cleanup path.
        let opened = catch_unwind(AssertUnwindSafe(|| {
            loan.check_local()?;
            connection = Some(open_readonly()?);
            Ok(())
        }));
        let opened_post = catch_unwind(AssertUnwindSafe(|| loan.check_local()));
        if !matches!(&opened, Ok(Ok(()))) || !matches!(&opened_post, Ok(Ok(()))) {
            loan.refuse();
        }
        settle(opened, opened_post)?;
        let db = connection
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("backup_source_sql_missing"))?;
        loan.admit_opened(db)?;
        // Disable the busy handler BEFORE all configuration SQL. Real RO
        // flags, not query_only on a writable connection, establish the mode.
        checked(loan, || crate::store::configure_connection_no_wait(db))?;
        let _: i64 = checked(loan, || {
            Ok(
                db.query_row("SELECT count(*) FROM main.sqlite_schema", [], |row| {
                    row.get(0)
                })?,
            )
        })?;
        loan.admit_activated(db)?;
        let mut tx = checked(loan, {
            let db = &mut *db;
            move || Ok(db.transaction()?)
        })?;
        loan.begin_transaction(&tx)?;
        let mut snapshot = checked(loan, MemorySnapshot::new)?;
        {
            loan.check_transaction(&tx)?;
            let mut copy = checked(loan, {
                let snapshot = &mut snapshot;
                let tx = &mut tx;
                move || snapshot.start(tx)
            })?;
            loop {
                // Actual parent checks surround EVERY bounded SQLite step,
                // including error/panic. No SQL handle/path observation runs
                // while this exclusive Backup borrow is alive.
                if checked(loan, || copy.step())? == CopyProgress::Complete {
                    break;
                }
            }
            drop(copy);
        }
        loan.check_transaction(&tx)?;
        checked(loan, || Ok(tx.rollback()?))?;
        loan.end_transaction(db)?;
        checked(loan, || snapshot.finish())
    }));
    // The read transaction/Backup locals have left scope before actual source
    // close. Keep a returned Connection on close error until all native posts
    // have been attempted; no reopen, retry, archive I/O or signing here.
    let closed = close_source_slot(&mut connection);
    if !matches!(&requested, Ok(Ok(_))) || closed.is_err() {
        loan.refuse();
    }
    let close_post = catch_unwind(AssertUnwindSafe(|| match closed {
        Ok(witness) => loan.source_closed(witness),
        Err(error) => Err(error),
    }));
    let native_post = catch_unwind(AssertUnwindSafe(|| loan.check_local()));
    let refresh_post = catch_unwind(AssertUnwindSafe(|| loan.read_after_close()));
    let metadata_post = catch_unwind(AssertUnwindSafe(|| loan.check_metadata()));
    let posts =
        settle_scheduled_backup_posts([close_post, native_post, refresh_post, metadata_post]);
    if !matches!(&posts, Ok(Ok(()))) {
        loan.refuse();
    }
    drop(connection);
    let content = settle(requested, posts)?;
    loan.check_closed_source()?;
    let mut close_signing = SourceCloseSigningState {
        same: None,
        statement: None,
        exchange: None,
        attempted: false,
        key_attempted: false,
        refused: false,
    };
    loan.bind_source_close_signer(&mut close_signing)?;
    Ok(CapturedNativeBackupSource {
        loan,
        content: Some(content),
        close_signing,
    })
}

// Mechanical resource close only; it neither samples native authority nor
// releases the App hold. Only the fixed consumer owns this source slot.
fn close_source_slot(connection: &mut Option<Connection>) -> Result<KnownClosedBackupSource> {
    let retained = connection.as_ref().map(std::ptr::from_ref);
    match (retained, connection.take()) {
        (Some(reader), Some(db)) => match db.close() {
            Ok(()) => Ok(KnownClosedBackupSource {
                reader,
                local: std::marker::PhantomData,
            }),
            Err((db, _)) => {
                *connection = Some(db);
                Err(anyhow::anyhow!("backup_source_sql_close_unknown"))
            }
        },
        _ => Err(anyhow::anyhow!("backup_source_sql_not_opened")),
    }
}

fn settle<T>(
    requested: std::thread::Result<Result<T>>,
    post: std::thread::Result<Result<()>>,
) -> Result<T> {
    match requested {
        Err(panic) => resume_unwind(panic),
        Ok(Err(error)) => Err(error),
        Ok(Ok(value)) => match post {
            Err(panic) => resume_unwind(panic),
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
    assert_not_impl!(PendingPageBorrow<'static>, Clone);
    assert_not_impl!(PendingPageBorrow<'static>, Copy);
    assert_not_impl!(PendingPageBorrow<'static>, Default);
    assert_not_impl!(PendingPageBorrow<'static>, std::fmt::Debug);
    assert_not_impl!(PendingPageBorrow<'static>, Send);
    assert_not_impl!(PendingPageBorrow<'static>, Sync);
    assert_not_impl!(PendingPageBorrow<'static>, std::ops::Deref);
    assert_not_impl!(PendingPageBorrow<'static>, std::os::fd::AsFd);
    assert_not_impl!(PendingPageBorrow<'static>, std::os::fd::AsRawFd);
    assert_not_impl!(PendingPageBorrow<'static>, std::os::fd::IntoRawFd);
    assert_not_impl!(PendingPageBorrow<'static>, AsRef<std::fs::File>);
    assert_not_impl!(
        PendingPageBorrow<'static>,
        std::borrow::Borrow<std::fs::File>
    );
    assert_not_impl!(PendingImageBorrow<'static>, Clone);
    assert_not_impl!(PendingImageBorrow<'static>, Copy);
    assert_not_impl!(PendingImageBorrow<'static>, Default);
    assert_not_impl!(PendingImageBorrow<'static>, std::fmt::Debug);
    assert_not_impl!(PendingImageBorrow<'static>, Send);
    assert_not_impl!(PendingImageBorrow<'static>, Sync);
    assert_not_impl!(PendingImageBorrow<'static>, std::ops::Deref);
    assert_not_impl!(PendingImageBorrow<'static>, std::os::fd::AsFd);
    assert_not_impl!(PendingImageBorrow<'static>, std::os::fd::AsRawFd);
    assert_not_impl!(PendingImageBorrow<'static>, std::os::fd::IntoRawFd);
    assert_not_impl!(PendingImageBorrow<'static>, AsRef<std::fs::File>);
    assert_not_impl!(
        PendingImageBorrow<'static>,
        std::borrow::Borrow<std::fs::File>
    );
    assert_not_impl!(PendingArchiveTransferState, Clone);
    assert_not_impl!(PendingArchiveTransferState, Copy);
    assert_not_impl!(PendingArchiveTransferState, Default);
    assert_not_impl!(PendingArchiveTransferState, std::fmt::Debug);
    assert_not_impl!(PendingArchiveTransferState, Send);
    assert_not_impl!(PendingArchiveTransferState, Sync);
    assert_not_impl!(PendingArchiveTransferState, serde::Serialize);
    assert_not_impl!(PendingArchiveTransferState, serde::Deserialize<'static>);
    assert_not_impl!(PendingArchiveTransferState, std::os::fd::AsFd);
    assert_not_impl!(PendingArchiveTransferState, std::os::fd::AsRawFd);
    assert_not_impl!(PendingArchiveTransferState, AsRef<std::fs::File>);
    assert_not_impl!(
        PendingArchiveTransferState,
        std::borrow::Borrow<std::fs::File>
    );
    assert_not_impl!(PendingArchiveTransferState, std::ops::Deref);
    assert_not_impl!(KnownClosedBackupSource, Clone);
    assert_not_impl!(SourceCloseSigningState, Clone);
    assert_not_impl!(SourceCloseSigningState, Copy);
    assert_not_impl!(SourceCloseSigningState, Default);
    assert_not_impl!(SourceCloseSigningState, std::fmt::Debug);
    assert_not_impl!(SourceCloseSigningState, Send);
    assert_not_impl!(SourceCloseSigningState, Sync);
    assert_not_impl!(SourceCloseSigningState, serde::Serialize);
    assert_not_impl!(SourceCloseSigningState, serde::Deserialize<'static>);
    assert_not_impl!(SourceCloseSigningState, std::os::fd::AsFd);
    assert_not_impl!(SourceCloseSigningState, std::os::fd::AsRawFd);
    assert_not_impl!(SourceCloseSigningState, std::os::fd::IntoRawFd);
    assert_not_impl!(SourceCloseSigningState, std::ops::Deref);
    assert_not_impl!(SourceCloseSigningState, AsRef<std::fs::File>);
    assert_not_impl!(SourceCloseSigningLoan<'static>, Clone);
    assert_not_impl!(SourceCloseSigningLoan<'static>, Copy);
    assert_not_impl!(SourceCloseSigningLoan<'static>, Default);
    assert_not_impl!(SourceCloseSigningLoan<'static>, std::fmt::Debug);
    assert_not_impl!(SourceCloseSigningLoan<'static>, Send);
    assert_not_impl!(SourceCloseSigningLoan<'static>, Sync);
    assert_not_impl!(SourceCloseSigningLoan<'static>, serde::Serialize);
    assert_not_impl!(SourceCloseSigningLoan<'static>, serde::Deserialize<'static>);
    assert_not_impl!(SourceCloseSigningLoan<'static>, std::os::fd::AsFd);
    assert_not_impl!(SourceCloseSigningLoan<'static>, std::os::fd::AsRawFd);
    assert_not_impl!(SourceCloseSigningLoan<'static>, std::os::fd::IntoRawFd);
    assert_not_impl!(SourceCloseSigningLoan<'static>, std::ops::Deref);
    assert_not_impl!(SourceCloseSigningLoan<'static>, AsRef<std::fs::File>);
    assert_not_impl!(KnownClosedBackupSource, Copy);
    assert_not_impl!(KnownClosedBackupSource, Default);
    assert_not_impl!(KnownClosedBackupSource, std::fmt::Debug);
    assert_not_impl!(KnownClosedBackupSource, Send);
    assert_not_impl!(KnownClosedBackupSource, Sync);
    assert_not_impl!(KnownClosedBackupSource, serde::Serialize);
    assert_not_impl!(KnownClosedBackupSource, serde::Deserialize<'static>);
    assert_not_impl!(KnownClosedBackupSource, std::os::fd::AsFd);
    assert_not_impl!(KnownClosedBackupSource, std::os::fd::AsRawFd);
    assert_not_impl!(KnownClosedBackupSource, std::os::fd::IntoRawFd);
    assert_not_impl!(KnownClosedBackupSource, std::ops::Deref);
    assert_not_impl!(KnownClosedBackupSource, AsRef<std::fs::File>);
    assert_not_impl!(KnownClosedBackupSource, std::borrow::Borrow<std::fs::File>);
    assert_not_impl!(
        CapturedNativeBackupSource<'static, 'static, 'static, 'static, 'static, 'static>,
        Clone
    );
    assert_not_impl!(
        CapturedNativeBackupSource<'static, 'static, 'static, 'static, 'static, 'static>,
        Copy
    );
    assert_not_impl!(
        CapturedNativeBackupSource<'static, 'static, 'static, 'static, 'static, 'static>,
        Default
    );
    assert_not_impl!(
        CapturedNativeBackupSource<'static, 'static, 'static, 'static, 'static, 'static>,
        std::fmt::Debug
    );
    assert_not_impl!(
        CapturedNativeBackupSource<'static, 'static, 'static, 'static, 'static, 'static>,
        Send
    );
    assert_not_impl!(
        CapturedNativeBackupSource<'static, 'static, 'static, 'static, 'static, 'static>,
        Sync
    );
    assert_not_impl!(
        CapturedNativeBackupSource<'static, 'static, 'static, 'static, 'static, 'static>,
        serde::Serialize
    );
    assert_not_impl!(
        CapturedNativeBackupSource<'static, 'static, 'static, 'static, 'static, 'static>,
        serde::Deserialize<'static>
    );
    assert_not_impl!(
        CapturedNativeBackupSource<'static, 'static, 'static, 'static, 'static, 'static>,
        std::os::fd::AsFd
    );
    assert_not_impl!(
        CapturedNativeBackupSource<'static, 'static, 'static, 'static, 'static, 'static>,
        std::os::fd::AsRawFd
    );
    assert_not_impl!(
        CapturedNativeBackupSource<'static, 'static, 'static, 'static, 'static, 'static>,
        std::os::fd::IntoRawFd
    );
    assert_not_impl!(
        CapturedNativeBackupSource<'static, 'static, 'static, 'static, 'static, 'static>,
        std::ops::Deref
    );
    assert_not_impl!(
        CapturedNativeBackupSource<'static, 'static, 'static, 'static, 'static, 'static>,
        AsRef<std::fs::File>
    );
    assert_not_impl!(
        CapturedNativeBackupSource<'static, 'static, 'static, 'static, 'static, 'static>,
        std::borrow::Borrow<std::fs::File>
    );
    assert_not_impl!(
        CapturedNativeBackupArchive<'static, 'static, 'static, 'static, 'static, 'static, 'static>,
        Clone
    );
    assert_not_impl!(
        CapturedNativeBackupArchive<'static, 'static, 'static, 'static, 'static, 'static, 'static>,
        Copy
    );
    assert_not_impl!(
        CapturedNativeBackupArchive<'static, 'static, 'static, 'static, 'static, 'static, 'static>,
        Default
    );
    assert_not_impl!(
        CapturedNativeBackupArchive<'static, 'static, 'static, 'static, 'static, 'static, 'static>,
        std::fmt::Debug
    );
    assert_not_impl!(
        CapturedNativeBackupArchive<'static, 'static, 'static, 'static, 'static, 'static, 'static>,
        Send
    );
    assert_not_impl!(
        CapturedNativeBackupArchive<'static, 'static, 'static, 'static, 'static, 'static, 'static>,
        Sync
    );
    assert_not_impl!(
        CapturedNativeBackupArchive<'static, 'static, 'static, 'static, 'static, 'static, 'static>,
        serde::Serialize
    );
    assert_not_impl!(
        CapturedNativeBackupArchive<'static, 'static, 'static, 'static, 'static, 'static, 'static>,
        serde::Deserialize<'static>
    );
    assert_not_impl!(
        CapturedNativeBackupArchive<'static, 'static, 'static, 'static, 'static, 'static, 'static>,
        std::os::fd::AsFd
    );
    assert_not_impl!(
        CapturedNativeBackupArchive<'static, 'static, 'static, 'static, 'static, 'static, 'static>,
        std::os::fd::AsRawFd
    );
    assert_not_impl!(
        CapturedNativeBackupArchive<'static, 'static, 'static, 'static, 'static, 'static, 'static>,
        std::os::fd::IntoRawFd
    );
    assert_not_impl!(
        CapturedNativeBackupArchive<'static, 'static, 'static, 'static, 'static, 'static, 'static>,
        std::ops::Deref
    );
    assert_not_impl!(
        CapturedNativeBackupArchive<'static, 'static, 'static, 'static, 'static, 'static, 'static>,
        AsRef<std::fs::File>
    );
    assert_not_impl!(
        CapturedNativeBackupArchive<'static, 'static, 'static, 'static, 'static, 'static, 'static>,
        std::borrow::Borrow<std::fs::File>
    );
};
#[cfg(test)]
mod tests {
    use super::*;
    use quote::ToTokens;

    fn inert_transfer_capture_guard(source: &str, immutable: &str) -> bool {
        let expected: syn::Block = syn::parse_quote!({
            Self {
                image,
                attempted: false,
                binding: None,
                signing_attempted: false,
                page_sending_attempted: false,
                capture_posts_complete: false,
                capture_sending_attempted: false,
                response_signing_attempted: false,
                publication_preparation_attempted: false,
                refused: false,
                pending: None,
                envelope: None,
                image_attempt: super::archive::ImageDescriptorAttempt::capture_data(),
                local: std::marker::PhantomData,
                #[cfg(all(target_os = "linux", target_arch = "x86_64", target_has_atomic = "8"))]
                sending: None,
                #[cfg(all(target_os = "linux", target_arch = "x86_64", target_has_atomic = "8"))]
                prepared: None,
            }
        });
        let expected_attempt: syn::Block = syn::parse_quote!({
            Self {
                readonly: None,
                identity: None,
                commitment: None,
                frame: None,
                capture_packet: None,
                attempted: false,
                send_attempted: false,
                refused: false,
                local: std::marker::PhantomData,
            }
        });
        owned_method(source, "PendingArchiveTransferState", "capture_data")
            .block
            .to_token_stream()
            .to_string()
            == expected.to_token_stream().to_string()
            && owned_method(immutable, "ImageDescriptorAttempt", "capture_data")
                .block
                .to_token_stream()
                .to_string()
                == expected_attempt.to_token_stream().to_string()
    }

    fn publication_preparation_guard(source: &str) -> bool {
        let prepare = owned_method(
            source,
            "PendingArchiveTransferState",
            "prepare_publication_fixed",
        );
        let retain = owned_method(
            source,
            "PendingArchiveTransferState",
            "retain_publication_preparation",
        );
        let handoff = owned_method(source, "CapturedNativeBackupArchive", "handoff_fixed");
        let p = prepare.block.to_token_stream().to_string();
        let r = retain.block.to_token_stream().to_string();
        let h = handoff.block.to_token_stream().to_string();
        let field: syn::Type = syn::parse_quote!(
            Option<
                Result<
                    day2_completion_page::ReadyPublication,
                    day2_completion_page::FailedPublication,
                >,
            >
        );
        // A trailing generic comma is layout only. Keep every type/path and
        // generic argument exact while accepting native formatter layout.
        let type_tokens = |value: &syn::Type| {
            value
                .to_token_stream()
                .to_string()
                .replace(", >", " >")
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
        };
        let parsed = syn::parse_file(source).unwrap();
        let whole_outcome = parsed.items.iter().any(|item| match item {
            syn::Item::Struct(item) if item.ident == "PendingArchiveTransferState" => {
                item.fields.iter().any(|f| {
                    f.ident.as_ref().is_some_and(|n| n == "prepared")
                        && type_tokens(&f.ty) == type_tokens(&field)
                })
            }
            _ => false,
        });
        whole_outcome
            && matches!(prepare.vis, syn::Visibility::Inherited)
            && matches!(retain.vis, syn::Visibility::Inherited)
            && ordered(
                &p,
                &[
                    "let requested = catch_unwind",
                    "std :: mem :: replace (& mut self . publication_preparation_attempted , true)",
                    "! spent && ! self . refused",
                    "self . capture_posts_complete",
                    "self . page_sending_attempted",
                    "self . prepared . is_none",
                    "self . sending . as_mut",
                    ". prepare () ?",
                    "self . retain_publication_preparation (requested)",
                ],
            )
            && p.matches(". prepare ()").count() == 1
            && p.matches("self . retain_publication_preparation (requested)")
                .count()
                == 1
            && ordered(
                &r,
                &[
                    "self . publication_preparation_attempted && self . prepared . is_none",
                    "let Some (page) = self . sending . take ()",
                    "self . prepared = Some (page . into_ready ())",
                    "if ! matches ! (& requested",
                    "self . refuse_data ()",
                    "match requested",
                    "Err (panic) => resume_unwind (panic)",
                    "Ok (Err (error)) => Err (error)",
                    "match self . prepared . as_ref ()",
                    "Some (Ok (_)) => Ok (())",
                    "failed . error_data ()",
                ],
            )
            && r.matches("self . prepared =").count() == 1
            && r.matches("self . sending . take ()").count() == 1
            && !r.contains(" ?")
            && ![
                "prepared = None",
                "publication_preparation_attempted = false",
                ". publish (",
                "drop (",
                "dispose (",
                "unwrap_err (",
            ]
            .iter()
            .any(|bad| p.contains(bad) || r.contains(bad))
            && ordered(
                &h,
                &[
                    "source . loan . send_page_fixed (self . transfer) ?",
                    "self . check_source () ?",
                    "self . transfer . prepare_publication_fixed () ?",
                    "self . check_source () ?",
                    "self . source . loan . capture_ack_attempt_fixed (self . transfer)",
                    "let source = catch_unwind",
                    "let descriptor = catch_unwind",
                ],
            )
            && h.matches("self . transfer . prepare_publication_fixed ()")
                .count()
                == 1
    }

    #[test]
    fn actual_publication_preparation_retains_whole_outcome_before_every_post_and_primary_return() {
        let source = include_str!("source.rs")
            .split("\n#[cfg(test)]\nmod tests")
            .next()
            .unwrap();
        assert!(publication_preparation_guard(source));
        for (from, to) in [
            (".prepare()?;", ";"),
            ("self.retain_publication_preparation(requested)", "Ok(())"),
            (
                "self.prepared = Some(page.into_ready());",
                "self.prepared = Some(page.into_ready()); self.prepared = None;",
            ),
            (
                "self.prepared = Some(page.into_ready());",
                "self.prepared = Some(Ok(page.into_ready().map_err(|failure| failure.error_data())?));",
            ),
            (
                "self.prepared = Some(page.into_ready());",
                "drop(page.into_ready());",
            ),
            (
                "self.prepared = Some(page.into_ready());",
                "self.prepared = Some(page.into_ready()); self.publication_preparation_attempted = false;",
            ),
            ("self.transfer.prepare_publication_fixed()?;", ""),
            (
                "self.transfer.prepare_publication_fixed()?;",
                "self.transfer.prepare_publication_fixed()?; self.transfer.prepare_publication_fixed()?;",
            ),
        ] {
            assert_eq!(source.matches(from).count(), 1, "mutation target changed");
            assert!(
                !publication_preparation_guard(&source.replacen(from, to, 1)),
                "preparation mutation admitted"
            );
        }
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64", target_has_atomic = "8"))]
    fn real_mechanical_preparation_fixture() -> Result<(
        PendingArchiveTransferState,
        day2_completion_page::ReceivedData,
    )> {
        use base64::Engine;
        use rustix::fd::AsFd;
        let (image, _unused_peer) = super::super::archive::resource_lifetime_fixture_data()?;
        // Deliberately invalid historical image/signature DATA: no Source,
        // enrolled role, CREATE owner or recipient authority is constructed.
        let binding = day2_completion_page::Binding {
            controller: [1; 32],
            requester: [2; 32],
            connection: [3; 32],
            requester_nonce: [4; 32],
            controller_nonce: [5; 32],
            original: [6; 32],
            operation: [7; 32],
            intent: [8; 32],
            image: [9; 32],
            destination: [10; 32],
        };
        let fresh = day2_completion_page::FreshPage::create(binding)?;
        let frame = fresh.pending_envelope_data();
        let (left, right) = rustix::net::socketpair(
            rustix::net::AddressFamily::UNIX,
            rustix::net::SocketType::SEQPACKET,
            rustix::net::SocketFlags::CLOEXEC,
            None,
        )?;
        rustix::net::sockopt::set_socket_passcred(&right, true)?;
        rustix::net::sockopt::set_socket_passpidfd(&right, true)?;
        let mut page = fresh.into_pending_attempt();
        page.send_pending(left.as_fd())?;
        let mut actual_frame = [0; day2_completion_page::FRAME_BYTES];
        let packet = rustix::net::recv_pidfd_rights_packet(
            &right,
            &mut [std::io::IoSliceMut::new(&mut actual_frame)],
            rustix::net::PidfdRightsCount::One,
        )?;
        assert_eq!(packet.packet.bytes, actual_frame.len());
        let rustix::net::ReceivedPidfdRights::One(descriptor) = packet.rights else {
            anyhow::bail!("wrong mechanical page fixture rights")
        };
        let mut observed = day2_completion_page::ReceivedData::capture_data(descriptor);
        observed.validate_data(actual_frame, binding)?;
        let mut state = PendingArchiveTransferState::capture_data(image);
        state.sending = Some(page);
        state.capture_posts_complete = true;
        state.capture_sending_attempted = true;
        state.page_sending_attempted = true;
        state.signing_attempted = true;
        state.pending = Some(serde_json::from_value(
            serde_json::json!({"data":{"issuer":day2_capabilities::Digest::new(b"synthetic issuer comparison"),"policy":day2_capabilities::Digest::new(b"synthetic policy comparison"),"controller_key":"not an admitted key","envelope":base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(frame)},"signature":"not an admitted signature"}),
        )?);
        Ok((state, observed))
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64", target_has_atomic = "8"))]
    #[test]
    fn real_prepared_page_stays_pending_without_known_and_spends_once() -> Result<()> {
        let (mut state, observed) = real_mechanical_preparation_fixture()?;
        state.prepare_publication_fixed()?;
        assert!(
            state.publication_preparation_attempted
                && state.sending.is_none()
                && matches!(state.prepared, Some(Ok(_)))
        );
        assert_eq!(
            observed.state_data()?,
            day2_completion_page::StateData::Pending
        );
        assert!(state.prepare_publication_fixed().is_err());
        assert!(state.refused && matches!(state.prepared, Some(Ok(_))));
        assert_eq!(
            observed.state_data()?,
            day2_completion_page::StateData::Pending
        );
        drop(state);
        assert_eq!(
            observed.state_data()?,
            day2_completion_page::StateData::Refused
        );
        Ok(())
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64", target_has_atomic = "8"))]
    #[test]
    fn real_failed_or_panicked_preparation_keeps_both_outcomes_and_original_failure() -> Result<()>
    {
        for panic in [false, true] {
            let (mut state, observed) = real_mechanical_preparation_fixture()?;
            state.sending.as_mut().unwrap().prepare()?;
            if panic {
                state.publication_preparation_attempted = true;
                let requested = catch_unwind(AssertUnwindSafe(|| -> Result<()> {
                    std::panic::panic_any(73_u8)
                }));
                let actual = catch_unwind(AssertUnwindSafe(|| {
                    state.retain_publication_preparation(requested)
                }));
                assert_eq!(*actual.unwrap_err().downcast::<u8>().unwrap(), 73);
                assert!(matches!(state.prepared, Some(Ok(_))));
            } else {
                // Actual duplicate prepare fails in the ABI, before result
                // conversion. That same backing survives as FailedPublication.
                let error = state.prepare_publication_fixed().unwrap_err();
                let Some(Err(failed)) = &state.prepared else {
                    anyhow::bail!("lost failed mechanical owner")
                };
                assert_eq!(
                    error.downcast_ref::<day2_completion_page::Error>(),
                    Some(&failed.error_data())
                );
            }
            assert!(state.refused && state.sending.is_none() && state.prepared.is_some());
            state.refuse_data();
            assert!(state.prepared.is_some());
            drop(state);
            assert_eq!(
                observed.state_data()?,
                day2_completion_page::StateData::Refused
            );
        }
        Ok(())
    }

    fn native_capture_send_guard(source: &str) -> bool {
        let pending = owned_method(
            source,
            "AdmittedScheduledBackupRequest",
            "send_capture_fixed",
        );
        let tail: syn::Block = syn::parse_quote!({
            let result = finish_checked(requested, posts);
            if result.is_ok() {
                self.capture_completed = true;
            }
            result
        });
        if pending.block.stmts.len() < 3
            || pending
                .block
                .to_token_stream()
                .to_string()
                .matches("self . capture_completed =")
                .count()
                != 1
            || pending.block.stmts[pending.block.stmts.len() - 3..]
                .iter()
                .map(|s| s.to_token_stream().to_string())
                .collect::<Vec<_>>()
                != tail
                    .stmts
                    .iter()
                    .map(|s| s.to_token_stream().to_string())
                    .collect::<Vec<_>>()
        {
            return false;
        }
        let method = owned_method(
            source,
            "AdmittedScheduledBackupRequest",
            "send_capture_fixed",
        );
        let code = method.block.to_token_stream().to_string();
        let requester: syn::Stmt = syn::parse_quote!(
            let requester_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check(stage, original)));
        );
        let native: syn::Stmt = syn::parse_quote!(
            let native_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { stage.check_serving_acquisition(original) }));
        );
        let send: syn::Expr = syn::parse_quote!(exclusion.send_capture_once_data(
            std::os::fd::AsFd::as_fd(&*self.observation.submit.connection.socket,),
            pending,
            image
        ));
        let send = normalized_call_tokens(&send);
        method.sig.inputs.len() == 7
            && method
                .block
                .stmts
                .iter()
                .filter(|s| {
                    s.to_token_stream().to_string() == requester.to_token_stream().to_string()
                })
                .count()
                == 1
            && method
                .block
                .stmts
                .iter()
                .filter(|s| s.to_token_stream().to_string() == native.to_token_stream().to_string())
                .count()
                == 1
            && pending_send_call_count(source, &send) == 1
            && ordered(
                &code,
                &[
                    "std :: mem :: replace (& mut self . capture_attempted , true)",
                    "! self . capture_completed && ! self . page_attempted",
                    "self . check (stage , original)",
                    "stage . require_scheduled_backup_pending_data (pending , envelope)",
                    "image . require_envelope_data (envelope)",
                    "self . check (stage , original)",
                    "original . remaining ()",
                    "exclusion . send_capture_once_data",
                    "let requester_post",
                    "let native_post",
                    "settle_scheduled_backup_posts",
                    "self . refuse ()",
                    "stage . refuse_serving ()",
                    "original . refuse ()",
                    "finish_checked (requested , posts)",
                ],
            )
            && code.matches("self . check (stage , original)").count() == 3
            && ![
                "wait (",
                "loop ",
                "retry",
                "Channel ::",
                "begin_",
                "start (",
                "publish (",
            ]
            .iter()
            .any(|forbidden| code.contains(forbidden))
    }

    fn capture_rights_guard(image_source: &str, exclusion_source: &str) -> bool {
        let image = owned_method(image_source, "ImageDescriptorAttempt", "send_once_data");
        let code = image.block.to_token_stream().to_string();
        let exclusion = owned_method(
            exclusion_source,
            "PendingBackupOperationLock",
            "send_capture_once_data",
        );
        let root = exclusion.block.to_token_stream().to_string();
        image.sig.inputs.len() == 4
            && exclusion.sig.inputs.len() == 4
            && ordered(
                &code,
                &[
                    "std :: mem :: replace (& mut self . send_attempted , true)",
                    "std :: mem :: replace (& mut self . refused , true)",
                    "let requested =",
                    "! sent && ! refused && self . attempted",
                    "self . check_descriptor_data () ?",
                    "let descriptor = self . readonly . as_ref ()",
                    "let frame = self . frame . as_ref ()",
                    "self . capture_packet = Some",
                    "encode_scheduled_backup_capture_data (pending , frame",
                    "let packet = self . capture_packet . as_ref ()",
                    "let descriptors = [descriptor . as_fd () , exclusion . as_fd ()]",
                    "cmsg_space ! (ScmRights (2))",
                    "ScmRights (& descriptors)",
                    "let bytes = rustix :: net :: sendmsg",
                    "socket , & [IoSlice :: new (packet)]",
                    "SendFlags :: DONTWAIT | SendFlags :: NOSIGNAL",
                    "bytes == packet . len ()",
                    "let checked =",
                    "self . check_descriptor_data ()",
                    "match requested",
                    "match checked",
                    "self . refused = false",
                ],
            )
            && code.matches("rustix :: net :: sendmsg").count() == 1
            && code.matches("self . check_descriptor_data ()").count() == 2
            && ordered(
                &root,
                &[
                    "std :: mem :: replace (& mut self . send_attempted , true)",
                    "let requested =",
                    "! spent",
                    "self . require_locked_data () ?",
                    "self . post_data () ?",
                    "image . send_once_data (socket , pending , self . file . as_ref ()",
                    "let posted =",
                    "self . post_data ()",
                    "self . refuse ()",
                    "image . refuse_data ()",
                    "settle_scheduled_backup_posts",
                ],
            )
            && fixed_function_call_count(
                &image.block,
                "crate::security_epoch::native_enrollment::encode_scheduled_backup_capture_data(pending,frame)",
            ) == 1
            && fixed_function_call_count(
                &exclusion.block,
                "crate::security_epoch::bootstrap::settle_scheduled_backup_posts([requested,posted])",
            ) == 1
            && root.matches("image . send_once_data").count() == 1
            && ![
                "open (",
                "openat2 (",
                "try_lock (",
                "try_clone (",
                "unlock (",
                "loop ",
                "wait (",
                "NativeAcquisition :: begin",
            ]
            .iter()
            .any(|forbidden| root.contains(forbidden) || code.contains(forbidden))
    }

    fn entered_descriptor_posts_guard(source: &str, image_source: &str) -> bool {
        let method = owned_method(source, "CapturedNativeBackupArchive", "handoff_fixed");
        let code = method.block.to_token_stream().to_string();
        let source_post: syn::Stmt =
            syn::parse_quote!(let source = catch_unwind(AssertUnwindSafe(|| self.check_source())););
        let descriptor_post: syn::Stmt = syn::parse_quote!(let descriptor = catch_unwind(AssertUnwindSafe(|| self.transfer.image.post_descriptor_data(&self.transfer.image_attempt))););
        let raw = owned_method(
            image_source,
            "SealedContainerData",
            "post_readonly_attempt_data",
        );
        let raw_code = raw.block.to_token_stream().to_string();
        method.block.stmts.len() == 6
            && [source_post, descriptor_post].iter().all(|expected| {
                method
                    .block
                    .stmts
                    .iter()
                    .filter(|actual| {
                        normalized_statement_tokens(actual) == normalized_statement_tokens(expected)
                    })
                    .count()
                    == 1
            })
            && ordered(
                &code,
                &[
                    "let requested = catch_unwind",
                    "self . prepare_completion_fixed () ?",
                    "source . loan . sign_pending (transfer) ?",
                    "source . loan . send_capture_fixed (transfer) ?",
                    "source . loan . send_page_fixed",
                    "let source = catch_unwind",
                    "let descriptor = catch_unwind",
                    "let posts =",
                    "self . source . loan . refuse ()",
                    "self . transfer . refuse_data ()",
                    "settle (requested , posts)",
                ],
            )
            && fixed_function_call_count(
                &method.block,
                "settle_scheduled_backup_posts([source,descriptor])",
            ) == 1
            && ordered(
                &raw_code,
                &[
                    "let readonly =",
                    "if let Some (file) = & attempt . readonly",
                    "require_readonly_image (file , self . identity , self . bytes) ?",
                    "if let Some (identity) = attempt . identity",
                    "if let Some (observed) = & attempt . commitment",
                    "if let Some (frame) = & attempt . frame",
                    "let sealed =",
                    "self . check ()",
                ],
            )
            && fixed_function_call_count(
                &raw.block,
                "crate::security_epoch::bootstrap::settle_scheduled_backup_posts([readonly,sealed])",
            ) == 1
            && ![
                "attempt . refused",
                "attempt . attempted",
                "remaining",
                "clock",
                "begin",
                "open (",
                "clone (",
            ]
            .iter()
            .any(|gate| raw_code.contains(gate))
    }

    #[test]
    fn actual_signer_precheck_and_partial_setup_cannot_skip_entered_descriptor_posts() {
        let source = include_str!("source.rs");
        let image = include_str!("archive/immutable.rs");
        assert!(entered_descriptor_posts_guard(source, image));
        let source = syn::parse_file(source)
            .unwrap()
            .to_token_stream()
            .to_string();
        let image = syn::parse_file(image)
            .unwrap()
            .to_token_stream()
            .to_string();
        for (is_image, from, to) in [
            (
                false,
                "let requested = catch_unwind",
                "let requested = unrelated",
            ),
            (
                false,
                "let descriptor = catch_unwind",
                "let descriptor = if requested.is_ok() { catch_unwind",
            ),
            (
                false,
                "self . transfer . image . post_descriptor_data (& self . transfer . image_attempt)",
                "unrelated ()",
            ),
            (
                false,
                "self . transfer . image . post_descriptor_data (& self . transfer . image_attempt)",
                "{ unrelated(); self.transfer.image.post_descriptor_data(&self.transfer.image_attempt) }",
            ),
            (false, "[source , descriptor]", "[source , source]"),
            (
                false,
                "settle (requested , posts)",
                "settle (posts , requested)",
            ),
            (
                true,
                "if let Some (file) = & attempt . readonly",
                "if let Some (file) = & other . readonly",
            ),
            (
                true,
                "require_readonly_image (file , self . identity , self . bytes)",
                "require_readonly_image (file , observed , self . bytes)",
            ),
            (true, "[readonly , sealed]", "[readonly , readonly]"),
        ] {
            let original = if is_image { &image } else { &source };
            let method = owned_method(
                original,
                if is_image {
                    "SealedContainerData"
                } else {
                    "CapturedNativeBackupArchive"
                },
                if is_image {
                    "post_readonly_attempt_data"
                } else {
                    "handoff_fixed"
                },
            );
            let actual = method.to_token_stream().to_string();
            assert_eq!(
                actual.matches(from).count(),
                1,
                "actual unique mutation: {from}"
            );
            // Replace a complete valid statement when testing a conditional post.
            let changed = if to.starts_with("let descriptor = if") {
                let from: syn::Stmt = syn::parse_quote!(let descriptor = catch_unwind(AssertUnwindSafe(|| self.transfer.image.post_descriptor_data(&self.transfer.image_attempt))););
                let to: syn::Stmt = syn::parse_quote!(let descriptor = if requested.is_ok(){catch_unwind(AssertUnwindSafe(|| self.transfer.image.post_descriptor_data(&self.transfer.image_attempt)))}else{Ok(Ok(()))};);
                let from = method
                    .block
                    .stmts
                    .iter()
                    .find(|statement| {
                        normalized_statement_tokens(statement) == normalized_statement_tokens(&from)
                    })
                    .expect("actual independent descriptor statement")
                    .to_token_stream()
                    .to_string();
                assert_eq!(actual.matches(&from).count(), 1);
                actual.replacen(&from, &to.to_token_stream().to_string(), 1)
            } else {
                actual.replacen(from, to, 1)
            };
            let changed = original.replacen(&actual, &changed, 1);
            assert!(
                !if is_image {
                    entered_descriptor_posts_guard(&source, &changed)
                } else {
                    entered_descriptor_posts_guard(&changed, &image)
                },
                "mutant {from}"
            );
        }
    }

    #[test]
    fn actual_capture_writer_sends_only_same_readonly_image_and_locked_ofd_once_before_all_posts() {
        let image = include_str!("archive/immutable.rs");
        let exclusion = include_str!("../storage_authority/native_volume/scheduled_backup.rs");
        assert!(capture_rights_guard(image, exclusion));
        let image = syn::parse_file(image)
            .unwrap()
            .to_token_stream()
            .to_string();
        let exclusion = syn::parse_file(exclusion)
            .unwrap()
            .to_token_stream()
            .to_string();
        for (is_image, from, to) in [
            (true, "! sent && ! refused && self . attempted", "true"),
            (
                true,
                "encode_scheduled_backup_capture_data (pending , frame",
                "encode_scheduled_backup_capture_data (pending , other_frame",
            ),
            (
                true,
                "[descriptor . as_fd () , exclusion . as_fd ()]",
                "[exclusion . as_fd () , descriptor . as_fd ()]",
            ),
            (true, "self . capture_packet = Some", "let unrelated = Some"),
            (
                true,
                "self . capture_packet . as_ref ()",
                "other_packet . as_ref ()",
            ),
            (true, "IoSlice :: new (packet)", "IoSlice :: new (frame)"),
            (true, "ScmRights (2)", "ScmRights (1)"),
            (true, "bytes == packet . len ()", "bytes > 0"),
            (true, "let checked =", "let unrelated ="),
            (
                false,
                "std :: mem :: replace (& mut self . send_attempted , true)",
                "false",
            ),
            (false, "! spent", "true"),
            (false, "self . file . as_ref ()", "other_file . as_ref ()"),
            (false, "self . require_locked_data () ?", "unrelated () ?"),
            (false, "image . refuse_data ()", "unrelated ()"),
            (false, "[requested , posted]", "[requested , requested]"),
        ] {
            let source = if is_image { &image } else { &exclusion };
            let method = owned_method(
                source,
                if is_image {
                    "ImageDescriptorAttempt"
                } else {
                    "PendingBackupOperationLock"
                },
                if is_image {
                    "send_once_data"
                } else {
                    "send_capture_once_data"
                },
            );
            let actual = method.to_token_stream().to_string();
            assert_eq!(
                actual.matches(from).count(),
                1,
                "unique actual mutation: {from}"
            );
            let changed = source.replacen(&actual, &actual.replacen(from, to, 1), 1);
            assert!(
                !if is_image {
                    capture_rights_guard(&changed, &exclusion)
                } else {
                    capture_rights_guard(&image, &changed)
                },
                "mutant {from}"
            );
        }
    }

    #[test]
    fn actual_capture_send_spends_once_and_keeps_the_same_submit_original_and_independent_posts() {
        let source = include_str!("../native_enrollment/channel/scheduled_backup.rs");
        assert!(native_capture_send_guard(source));
        let source = syn::parse_file(source)
            .unwrap()
            .to_token_stream()
            .to_string();
        let mut pending = owned_method(
            &source,
            "AdmittedScheduledBackupRequest",
            "send_capture_fixed",
        );
        let actual_pending = pending.to_token_stream().to_string();
        assert_eq!(source.matches(&actual_pending).count(), 1);
        pending
            .block
            .stmts
            .insert(0, syn::parse_quote!(self.capture_completed = true;));
        assert!(!native_capture_send_guard(&source.replacen(
            &actual_pending,
            &pending.to_token_stream().to_string(),
            1
        )));
        let image = owned_method(
            &source,
            "AdmittedScheduledBackupRequest",
            "send_capture_fixed",
        );
        let actual_image = image.to_token_stream().to_string();
        let native: syn::Stmt = syn::parse_quote!(
            let native_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { stage.check_serving_acquisition(original) }));
        );
        let native = native.to_token_stream().to_string();
        assert_eq!(actual_image.matches(&native).count(), 1);
        for changed in [
            "let native_post = Ok(Ok(()));",
            "let native_post = if requested.is_ok() { std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { stage.check_serving_acquisition(original) })) } else { Ok(Ok(())) };",
        ] {
            let changed: syn::Stmt = syn::parse_str(changed).unwrap();
            assert!(!native_capture_send_guard(&source.replacen(
                &actual_image,
                &actual_image.replacen(&native, &changed.to_token_stream().to_string(), 1),
                1
            )));
        }
        for (name, old, new) in [
            ("send_capture_fixed", "if result . is_ok ()", "if true"),
            (
                "send_capture_fixed",
                "finish_checked (requested , posts)",
                "Ok (())",
            ),
            (
                "send_capture_fixed",
                "! self . capture_completed && ! self . page_attempted",
                "true",
            ),
            (
                "send_capture_fixed",
                "std :: mem :: replace (& mut self . capture_attempted , true)",
                "false",
            ),
            (
                "send_capture_fixed",
                "require_scheduled_backup_pending_data (pending , envelope)",
                "require_scheduled_backup_pending_data (other , envelope)",
            ),
            (
                "send_capture_fixed",
                "image . require_envelope_data (envelope)",
                "Ok::<(),anyhow::Error> (())",
            ),
            (
                "send_capture_fixed",
                "original . remaining ()",
                "Ok::<(),anyhow::Error> (())",
            ),
            (
                "send_capture_fixed",
                "& * self . observation . submit . connection . socket",
                "& * self . observation . channel . socket",
            ),
            (
                "send_capture_fixed",
                "let requester_post =",
                "let requester_post = if requested.is_ok()",
            ),
            (
                "send_capture_fixed",
                "finish_checked (requested , posts)",
                "Ok (())",
            ),
        ] {
            let actual = owned_method(&source, "AdmittedScheduledBackupRequest", name)
                .to_token_stream()
                .to_string();
            assert_eq!(source.matches(&actual).count(), 1);
            assert_eq!(actual.matches(old).count(), 1);
            if new == "let requester_post = if requested.is_ok()" {
                let old: syn::Stmt = syn::parse_quote!(let requester_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check(stage, original))););
                let new: syn::Stmt = syn::parse_quote!(let requester_post = if requested.is_ok() { std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check(stage, original))) } else { Ok(Ok(())) };);
                assert!(!native_capture_send_guard(&source.replacen(
                    &actual,
                    &actual.replacen(
                        &old.to_token_stream().to_string(),
                        &new.to_token_stream().to_string(),
                        1
                    ),
                    1
                )));
            } else {
                assert!(!native_capture_send_guard(&source.replacen(
                    &actual,
                    &actual.replacen(old, new, 1),
                    1
                )));
            }
        }
    }

    fn outer_resource_owner_guard(source: &str, action: &str, bootstrap: &str) -> bool {
        if !inert_transfer_capture_guard(source, include_str!("archive/immutable.rs")) {
            return false;
        }
        let own = |text: &str, name: &str, field: &str, expected: &str| {
            syn::parse_file(text)
                .unwrap()
                .items
                .iter()
                .find_map(|i| match i {
                    syn::Item::Struct(s) if s.ident == name => s
                        .fields
                        .iter()
                        .find(|f| f.ident.as_ref().is_some_and(|i| i == field))
                        .map(|f| f.ty.to_token_stream().to_string() == expected),
                    _ => None,
                })
                .unwrap_or(false)
        };
        if !own(
            source,
            "CapturedNativeBackupArchive",
            "transfer",
            "& 'archive mut PendingArchiveTransferState",
        ) || !own(
            action,
            "PendingScheduledBackupAction",
            "transfer_resources",
            "crate :: security_epoch :: native_backup :: PendingTransferResources",
        ) || !own(
            action,
            "RetainedScheduledBackupAction",
            "parent",
            "PendingScheduledBackupAction < 'controller >",
        ) || !own(
            action,
            "RetiredScheduledBackupAction",
            "_action",
            "RetainedScheduledBackupAction < 'controller >",
        ) {
            return false;
        }
        let root_refusal = owned_method(source, "PendingTransferResources", "refuse_data")
            .block
            .to_token_stream()
            .to_string();
        let expected: syn::Block = syn::parse_str(
            "{ self.refused=true; if let Some(state)=&mut self.state {state.refuse_data();} }",
        )
        .unwrap();
        if root_refusal != expected.to_token_stream().to_string() {
            return false;
        }
        let seal = owned_method(action, "RootAttemptActionPermit", "require_entry")
            .block
            .to_token_stream()
            .to_string();
        if !seal.contains("std :: ptr :: addr_eq (self . transfer_resources , std :: ptr :: from_ref (transfer_resources) ,)") {return false;}
        let entry = owned_method(
            bootstrap,
            "ActiveControllerStorageContinuity",
            "begin_pending_scheduled_capture",
        )
        .block
        .to_token_stream()
        .to_string();
        if !ordered(
            &entry,
            &[
                "let mut capture = PendingScheduledBackupCapture",
                "action_seal : action_permit",
                "transfer_resources",
                "capture . prepare_capture (stage , & data)",
                "capture . reserve_capture (data)",
                "Ok (capture)",
            ],
        ) {
            return false;
        }
        let prepared = owned_method(
            bootstrap,
            "PendingScheduledBackupCapture",
            "prepare_capture",
        )
        .block
        .to_token_stream()
        .to_string();
        if entry
            .matches("capture . prepare_capture (stage , & data)")
            .count()
            != 1
            || !ordered(
                &prepared,
                &[
                    "self . action_seal . require_entry",
                    "outside . as_ref ()",
                    "self . requester",
                    "data . intent",
                    "data . action",
                    "self . transfer_resources",
                    "self . transfer_resources . begin_data ()",
                    "outside . take ()",
                ],
            )
            || prepared
                .matches("self . action_seal . require_entry")
                .count()
                != 1
            || prepared.matches("outside . take ()").count() != 1
        {
            return false;
        }
        let archive_method = owned_method(source, "CapturedNativeBackupSource", "archive_fixed");
        let expected_return: syn::Expr = syn::parse_quote!(Ok(CapturedNativeBackupArchive {
            source: self,
            transfer,
        }));
        if archive_method
            .block
            .stmts
            .last()
            .and_then(|statement| match statement {
                syn::Stmt::Expr(expression, None) => Some(expression.to_token_stream().to_string()),
                _ => None,
            })
            != Some(expected_return.to_token_stream().to_string())
        {
            return false;
        }
        let archive = archive_method.block.to_token_stream().to_string();
        if !ordered(
            &archive,
            &[
                "transfer_resources . require_capture_data ()",
                "transfer_resources . state = Some (PendingArchiveTransferState :: capture_data (copy . finish () ?))",
                "let transfer = transfer_resources . state . as_mut ()",
                "verify_image (self , & transfer . image)",
                "CapturedNativeBackupArchive { source : self , transfer , }",
            ],
        ) {
            return false;
        }
        let capture_method = owned_method(action, "ScheduledBackupCaptureAttempt", "capture_fixed");
        let Some(linux) =
            crate::security_epoch::native_enrollment::linux_source_body(&capture_method)
        else {
            return false;
        };
        let expected_post: syn::Stmt = syn::parse_quote!(
            let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.action.check()));
        );
        if linux
            .stmts
            .iter()
            .filter(|statement| {
                statement.to_token_stream().to_string()
                    == expected_post.to_token_stream().to_string()
            })
            .count()
            != 1
        {
            return false;
        }
        let capture = capture_method.block.to_token_stream().to_string();
        ordered(
            &capture,
            &[
                "transfer_resources : std :: ptr :: from_ref (& self . action . parent . transfer_resources)",
                "& mut self . action . parent . transfer_resources",
                "pending . capture_and_handoff (self . metadata)",
                "let checked",
                "self . action . check ()",
                "settle (requested , checked)",
            ],
        ) && !capture.contains("self . action . parent . transfer_resources =")
            && !archive.contains(". state . take (")
    }

    #[test]
    fn actual_finished_image_capture_is_only_inert_moves_before_root_installation() {
        let source = include_str!("source.rs");
        let immutable = include_str!("archive/immutable.rs");
        assert!(inert_transfer_capture_guard(source, immutable));
        for (text, owner, other, is_source) in [
            (source, "PendingArchiveTransferState", immutable, true),
            (immutable, "ImageDescriptorAttempt", source, false),
        ] {
            let text = syn::parse_file(text).unwrap().to_token_stream().to_string();
            let method = owned_method(&text, owner, "capture_data");
            let actual = method.to_token_stream().to_string();
            assert_eq!(text.matches(&actual).count(), 1);
            for operation in [
                "let _allocation = Box::new(1_u8);",
                "panic!(\"before_root\");",
            ] {
                let mut changed = method.clone();
                changed
                    .block
                    .stmts
                    .insert(0, syn::parse_str(operation).unwrap());
                let mutated = text.replacen(&actual, &changed.to_token_stream().to_string(), 1);
                assert!(!if is_source {
                    inert_transfer_capture_guard(&mutated, other)
                } else {
                    inert_transfer_capture_guard(other, &mutated)
                });
            }
        }
        let parsed = syn::parse_file(immutable)
            .unwrap()
            .to_token_stream()
            .to_string();
        let constructor = owned_method(&parsed, "ImageDescriptorAttempt", "capture_data");
        let actual = constructor.to_token_stream().to_string();
        assert_eq!(actual.matches("capture_packet : None").count(), 1);
        let occupied = actual.replacen(
            "capture_packet : None",
            "capture_packet : Some (foreign_packet ())",
            1,
        );
        assert!(!inert_transfer_capture_guard(
            source,
            &parsed.replacen(&actual, &occupied, 1)
        ));
    }

    #[test]
    fn actual_outer_action_keeps_the_same_sealed_slot_before_and_after_its_real_post() {
        let source = include_str!("source.rs");
        let action = include_str!("../native_enrollment/scheduled_backup_action.rs");
        let bootstrap = include_str!("../bootstrap/scheduled_backup.rs");
        assert!(outer_resource_owner_guard(source, action, bootstrap));
        let source = syn::parse_file(source)
            .unwrap()
            .to_token_stream()
            .to_string();
        let action = syn::parse_file(action)
            .unwrap()
            .to_token_stream()
            .to_string();
        let bootstrap = syn::parse_file(bootstrap)
            .unwrap()
            .to_token_stream()
            .to_string();
        let parsed = syn::parse_file(&source).unwrap();
        let structure = parsed
            .items
            .iter()
            .find_map(|i| match i {
                syn::Item::Struct(s) if s.ident == "CapturedNativeBackupArchive" => Some(s),
                _ => None,
            })
            .unwrap()
            .to_token_stream()
            .to_string();
        assert_eq!(source.matches(&structure).count(), 1);
        let old = "& 'archive mut PendingArchiveTransferState";
        assert_eq!(structure.matches(old).count(), 1);
        assert!(!outer_resource_owner_guard(
            &source.replacen(
                &structure,
                &structure.replacen(old, "PendingArchiveTransferState", 1),
                1
            ),
            &action,
            &bootstrap
        ));
        let archive = owned_method(&source, "CapturedNativeBackupSource", "archive_fixed")
            .to_token_stream()
            .to_string();
        assert_eq!(source.matches(&archive).count(), 1);
        for (old, new) in [
            ("transfer_resources . state = Some", "let detached = Some"),
            (
                "CapturedNativeBackupArchive { source : self , transfer",
                "CapturedNativeBackupArchive { source : self , transfer : other",
            ),
        ] {
            assert_eq!(archive.matches(old).count(), 1);
            assert!(!outer_resource_owner_guard(
                &source.replacen(&archive, &archive.replacen(old, new, 1), 1),
                &action,
                &bootstrap
            ));
        }
        let actual = owned_method(&action, "ScheduledBackupCaptureAttempt", "capture_fixed")
            .to_token_stream()
            .to_string();
        assert_eq!(action.matches(&actual).count(), 1);
        let before = "let checked";
        assert_eq!(actual.matches(before).count(), 1);
        let changed=actual.replacen(before,"self.action.parent.transfer_resources=crate::security_epoch::native_backup::PendingTransferResources::capture_data(); let checked",1);
        assert!(!outer_resource_owner_guard(
            &source,
            &action.replacen(&actual, &changed, 1),
            &bootstrap
        ));
        let post: syn::Stmt = syn::parse_quote!(
            let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.action.check()));
        );
        let post = post.to_token_stream().to_string();
        assert_eq!(actual.matches(&post).count(), 1);
        for mutated in [
            "let checked = Ok(Ok(()));",
            "let checked = if requested.is_ok() { std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.action.check())) } else { Ok(Ok(())) };",
        ] {
            let mutated: syn::Stmt = syn::parse_str(mutated).unwrap();
            assert!(!outer_resource_owner_guard(
                &source,
                &action.replacen(
                    &actual,
                    &actual.replacen(&post, &mutated.to_token_stream().to_string(), 1),
                    1
                ),
                &bootstrap
            ));
        }
        // Follow the actual moved boundary instead of accepting a remaining
        // dead seal call in the old entry wrapper. Keep all older transfer,
        // post and pointer-substitution controls above.
        for (owner, name, from, to) in [
            (
                "ActiveControllerStorageContinuity",
                "begin_pending_scheduled_capture",
                "capture . prepare_capture (stage , & data)",
                "capture.unrelated(stage,&data)",
            ),
            (
                "PendingScheduledBackupCapture",
                "prepare_capture",
                "self . action_seal . require_entry",
                "unrelated_seal",
            ),
            (
                "PendingScheduledBackupCapture",
                "prepare_capture",
                "self . transfer_resources . begin_data ()",
                "Ok(())",
            ),
        ] {
            let actual = owned_method(&bootstrap, owner, name)
                .to_token_stream()
                .to_string();
            assert_eq!(bootstrap.matches(&actual).count(), 1);
            assert_eq!(actual.matches(from).count(), 1);
            let changed = actual.replacen(from, to, 1);
            assert!(!outer_resource_owner_guard(
                &source,
                &action,
                &bootstrap.replacen(&actual, &changed, 1)
            ));
        }
        let preparation = owned_method(
            &bootstrap,
            "PendingScheduledBackupCapture",
            "prepare_capture",
        );
        let actual = preparation.to_token_stream().to_string();
        let mut reordered = preparation.clone();
        let syn::Stmt::Local(l) = &mut reordered.block.stmts[0] else {
            panic!()
        };
        let syn::Expr::Call(c) = &mut *l.init.as_mut().unwrap().expr else {
            panic!()
        };
        let syn::Expr::Call(w) = &mut c.args[0] else {
            panic!()
        };
        let syn::Expr::Closure(c) = &mut w.args[0] else {
            panic!()
        };
        let syn::Expr::Block(b) = &mut *c.body else {
            panic!()
        };
        let take = b.block.stmts.remove(5);
        assert!(
            take.to_token_stream()
                .to_string()
                .contains("outside . take ()")
        );
        b.block.stmts.insert(0, take);
        assert!(!outer_resource_owner_guard(
            &source,
            &action,
            &bootstrap.replacen(&actual, &reordered.to_token_stream().to_string(), 1)
        ));
        let seal = owned_method(&action, "RootAttemptActionPermit", "require_entry")
            .to_token_stream()
            .to_string();
        let comparison = "std :: ptr :: addr_eq (self . transfer_resources , std :: ptr :: from_ref (transfer_resources) ,)";
        assert_eq!(seal.matches(comparison).count(), 1);
        assert_eq!(action.matches(&seal).count(), 1);
        assert!(!outer_resource_owner_guard(
            &source,
            &action.replacen(&seal, &seal.replacen(comparison, "true", 1), 1),
            &bootstrap
        ));
    }

    fn isolated_resource_probe_child(marker: &str, case: &str) -> Result<bool> {
        if std::env::var_os(marker).as_deref() == Some(std::ffi::OsStr::new("1")) {
            return Ok(true);
        }
        // Other parallel harness cases may spawn processes. CLOEXEC alone
        // cannot exclude their pre-exec inheritance interval. Create the probe
        // only in this singleton child, after its inherited descriptors closed.
        let output = std::process::Command::new(std::env::current_exe()?)
            .env(marker, "1")
            .args(["--exact", case, "--test-threads=1", "--nocapture"])
            .output()?;
        let stdout = std::str::from_utf8(&output.stdout)?;
        assert!(output.status.success());
        assert_eq!(
            stdout
                .lines()
                .filter(|line| *line == format!("test {case} ... ok"))
                .count(),
            1
        );
        assert!(stdout.contains("1 passed; 0 failed; 0 ignored"));
        Ok(false)
    }

    #[test]
    fn actual_resource_root_keeps_real_handles_through_outer_error_panic_and_later_post()
    -> Result<()> {
        const CASE: &str = "security_epoch::native_backup::source::tests::actual_resource_root_keeps_real_handles_through_outer_error_panic_and_later_post";
        if !isolated_resource_probe_child("DAY2_BACKUP_ROOT_LIFETIME_CHILD", CASE)? {
            return Ok(());
        }
        for _ in 0..2 {
            for cut in 0..6 {
                // An intentionally invalid historical DATA image contains the
                // real endpoint probe. No genuine native owner is constructed.
                let (image, peer) = super::super::archive::resource_lifetime_fixture_data()?;
                let mut root = PendingTransferResources::capture_data();
                root.begin_data()?;
                let primary =
                    anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
                let primary_at =
                    primary.downcast_ref::<std::io::Error>().unwrap() as *const _ as usize;
                let later = anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::TimedOut));
                let later_at = later.downcast_ref::<std::io::Error>().unwrap() as *const _ as usize;
                let requested = catch_unwind(AssertUnwindSafe(|| -> Result<()> {
                    root.state = Some(PendingArchiveTransferState::capture_data(image));
                    match cut {
                        0 | 3 => Err(primary),
                        1 | 5 => std::panic::panic_any(73_u8),
                        _ => Ok(()),
                    }
                }));
                let checked = catch_unwind(AssertUnwindSafe(|| -> Result<()> {
                    assert!(root.state.is_some());
                    let mut byte = [0];
                    assert_eq!(
                        rustix::net::recv(&peer, &mut byte, rustix::net::RecvFlags::DONTWAIT)
                            .unwrap_err(),
                        rustix::io::Errno::AGAIN
                    );
                    root.refuse_data();
                    assert!(root.state.is_some());
                    assert_eq!(
                        rustix::net::recv(&peer, &mut byte, rustix::net::RecvFlags::DONTWAIT)
                            .unwrap_err(),
                        rustix::io::Errno::AGAIN
                    );
                    if cut >= 3 {
                        std::panic::panic_any(81_u8);
                    }
                    Err(later)
                }));
                let result = catch_unwind(AssertUnwindSafe(|| settle(requested, checked)));
                if matches!(cut, 1 | 4 | 5) {
                    assert_eq!(
                        *result.unwrap_err().downcast::<u8>().unwrap(),
                        if cut == 4 { 81 } else { 73 }
                    );
                } else {
                    let error = result.unwrap().unwrap_err();
                    assert_eq!(
                        error.downcast_ref::<std::io::Error>().unwrap() as *const _ as usize,
                        if matches!(cut, 0 | 3) {
                            primary_at
                        } else {
                            later_at
                        }
                    );
                }
                assert!(root.refused && root.state.is_some());
                let mut byte = [0];
                assert_eq!(
                    rustix::net::recv(&peer, &mut byte, rustix::net::RecvFlags::DONTWAIT)
                        .unwrap_err(),
                    rustix::io::Errno::AGAIN
                );
                drop(root);
                assert_eq!(
                    rustix::net::recv(&peer, &mut byte, rustix::net::RecvFlags::DONTWAIT)?,
                    (0, 0)
                );
            }
        }
        Ok(())
    }

    #[test]
    fn spent_resource_root_never_clears_or_replaces_its_owned_transfer() -> Result<()> {
        const CASE: &str = "security_epoch::native_backup::source::tests::spent_resource_root_never_clears_or_replaces_its_owned_transfer";
        if !isolated_resource_probe_child("DAY2_BACKUP_ROOT_SPENT_CHILD", CASE)? {
            return Ok(());
        }
        let (image, peer) = super::super::archive::resource_lifetime_fixture_data()?;
        let mut root = PendingTransferResources::capture_data();
        root.begin_data()?;
        root.state = Some(PendingArchiveTransferState::capture_data(image));
        for _ in 0..2 {
            assert!(root.begin_data().is_err());
            assert!(root.refused && root.state.is_some());
            assert!(root.require_capture_data().is_err());
            let mut byte = [0];
            assert_eq!(
                rustix::net::recv(&peer, &mut byte, rustix::net::RecvFlags::DONTWAIT).unwrap_err(),
                rustix::io::Errno::AGAIN
            );
        }
        Ok(())
    }

    #[test]
    fn actual_readonly_open_preserves_the_keeper_wal_and_cannot_create_or_follow_a_link()
    -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("source.sqlite");
        assert!(open_readonly_at(&path).is_err());
        assert!(!path.exists());
        let writer = super::super::tests::writer(&path)?;
        writer.execute_batch("INSERT INTO private_versions VALUES(1,37)")?;
        let mut reader = open_readonly_at(&path)?;
        assert!(reader.is_readonly(rusqlite::MAIN_DB)?);
        crate::store::configure_connection_no_wait(&mut reader)?;
        assert_eq!(
            reader.pragma_query_value(None, "busy_timeout", |row| row.get::<_, i64>(0))?,
            0
        );
        assert_eq!(
            reader.query_row("SELECT value FROM private_versions WHERE id=1", [], |row| {
                row.get::<_, i64>(0)
            })?,
            37
        );
        assert!(
            reader
                .execute("INSERT INTO private_versions VALUES(2,99)", [])
                .is_err()
        );
        let link = dir.path().join("link.sqlite");
        std::os::unix::fs::symlink(&path, &link)?;
        assert!(open_readonly_at(&link).is_err());
        // query_only is intentionally not a genuine readonly open.
        writer.pragma_update(None, "query_only", true)?;
        assert!(!writer.is_readonly(rusqlite::MAIN_DB)?);
        reader.close().map_err(|(_, error)| error)?;
        Ok(())
    }

    #[test]
    fn controlled_real_source_closes_its_transaction_before_standalone_io() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("source.sqlite");
        let writer = super::super::tests::writer(&path)?;
        writer.execute_batch(
            "INSERT INTO budget_debt VALUES(1,51); INSERT INTO uncertain_effects VALUES(1,73)",
        )?;
        let mut reader = open_readonly_at(&path)?;
        crate::store::configure_connection_no_wait(&mut reader)?;
        let mut tx = reader.transaction()?;
        let mut memory = MemorySnapshot::new()?;
        super::super::tests::complete(&mut memory, &mut tx)?;
        tx.rollback()?;
        assert!(reader.is_autocommit());
        let content = memory.finish()?;
        reader.close().map_err(|(_, error)| error)?;
        let image = super::super::tests::standalone(content)?;
        let mut check = Connection::open_in_memory()?;
        check.deserialize_read_exact(
            rusqlite::MAIN_DB,
            &image.bytes[..],
            image.bytes.len(),
            false,
        )?;
        assert_eq!(
            check.query_row("SELECT value FROM budget_debt WHERE id=1", [], |row| row
                .get::<_, i64>(0))?,
            51
        );
        assert_eq!(
            check.query_row(
                "SELECT value FROM uncertain_effects WHERE id=1",
                [],
                |row| row.get::<_, i64>(0)
            )?,
            73
        );
        Ok(())
    }

    #[test]
    fn actual_close_slot_emits_a_witness_only_for_the_same_successfully_closed_reader() -> Result<()>
    {
        let mut slot = Some(Connection::open_in_memory()?);
        let reader = std::ptr::from_ref(slot.as_ref().unwrap());
        close_source_slot(&mut slot)?.require_reader(reader)?;
        assert!(slot.is_none());
        assert!(close_source_slot(&mut slot).is_err());
        let mut first = Some(Connection::open_in_memory()?);
        let second = Connection::open_in_memory()?;
        let foreign = std::ptr::from_ref(&second);
        assert!(
            close_source_slot(&mut first)?
                .require_reader(foreign)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn actual_close_error_retains_the_real_connection_through_post_checks() -> Result<()> {
        const CASE: &str = "security_epoch::native_backup::source::tests::actual_close_error_retains_the_real_connection_through_post_checks";
        const CHILD: &str = "DAY2_SQLITE_CLOSE_REFUSAL_CHILD";
        if std::env::var_os(CHILD).as_deref() == Some(std::ffi::OsStr::new("1")) {
            let mut slot = Some(Connection::open_in_memory()?);
            let statement = slot.as_ref().unwrap().prepare("SELECT 1")?;
            // A genuinely outstanding SQLite statement makes sqlite3_close
            // return BUSY. The isolated test process owns this sole intentional
            // leaked statement; process exit performs final kernel cleanup.
            std::mem::forget(statement);
            assert!(close_source_slot(&mut slot).is_err());
            assert!(slot.is_some());
            // Each separately caught post touches the SAME real returned
            // Connection, through both Err and panic cuts before any teardown.
            for cut in 0..3 {
                let calls = std::cell::Cell::new(0);
                let run = |index| -> Result<()> {
                    assert_eq!(
                        slot.as_ref()
                            .unwrap()
                            .query_row("SELECT 42", [], |r| r.get::<_, i64>(0))?,
                        42
                    );
                    calls.set(calls.get() + 1);
                    if index == cut {
                        return Err(anyhow::Error::new(std::io::Error::from(
                            std::io::ErrorKind::ConnectionAborted,
                        )));
                    }
                    if index == (cut + 1) % 3 {
                        std::panic::panic_any(300u32 + index);
                    }
                    Ok(())
                };
                let posts = [
                    catch_unwind(AssertUnwindSafe(|| run(0))),
                    catch_unwind(AssertUnwindSafe(|| run(1))),
                    catch_unwind(AssertUnwindSafe(|| run(2))),
                ];
                assert_eq!(calls.get(), 3);
                assert!(slot.is_some());
                let posts = settle_scheduled_backup_posts(posts);
                if cut == 1 {
                    let payload = Box::new(901u32);
                    let pointer = std::ptr::from_ref(&*payload);
                    let selected =
                        catch_unwind(AssertUnwindSafe(|| settle::<()>(Err(payload), posts)))
                            .unwrap_err();
                    assert_eq!(
                        pointer,
                        std::ptr::from_ref(&*selected.downcast::<u32>().unwrap())
                    );
                } else {
                    let error =
                        anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
                    let pointer =
                        std::ptr::from_ref(error.downcast_ref::<std::io::Error>().unwrap());
                    let selected = settle::<()>(Ok(Err(error)), posts).unwrap_err();
                    assert_eq!(
                        pointer,
                        std::ptr::from_ref(selected.downcast_ref::<std::io::Error>().unwrap())
                    );
                }
                assert_eq!(
                    slot.as_ref()
                        .unwrap()
                        .query_row("SELECT 43", [], |r| r.get::<_, i64>(0))?,
                    43
                );
            }
            assert!(slot.is_some());
            // No close retry. The isolated process owns final uncertain cleanup.
            return Ok(());
        }
        let output = std::process::Command::new(std::env::current_exe()?)
            .env(CHILD, "1")
            .args(["--exact", CASE, "--test-threads=1", "--nocapture"])
            .output()?;
        let stdout = std::str::from_utf8(&output.stdout)?;
        assert!(output.status.success());
        assert!(stdout.contains(&format!("test {CASE} ... ok")));
        assert!(stdout.contains("1 passed; 0 failed; 0 ignored"));
        Ok(())
    }

    #[test]
    fn source_failure_selection_keeps_the_actual_primary_after_all_posts() {
        let calls = std::cell::Cell::new(0);
        let error = anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
        let original = std::ptr::from_ref(error.downcast_ref::<std::io::Error>().unwrap());
        let posts = [
            catch_unwind(AssertUnwindSafe(|| {
                calls.set(calls.get() + 1);
                Err(anyhow::anyhow!("closed_refused"))
            })),
            catch_unwind(AssertUnwindSafe(|| -> Result<()> {
                calls.set(calls.get() + 1);
                std::panic::panic_any(71u32)
            })),
            catch_unwind(AssertUnwindSafe(|| {
                calls.set(calls.get() + 1);
                Ok(())
            })),
        ];
        assert_eq!(calls.get(), 3);
        let result =
            settle::<()>(Ok(Err(error)), settle_scheduled_backup_posts(posts)).unwrap_err();
        assert_eq!(
            original,
            std::ptr::from_ref(result.downcast_ref::<std::io::Error>().unwrap())
        );
        let actual = Box::new(89u32);
        let original = std::ptr::from_ref(&*actual);
        let panic = catch_unwind(AssertUnwindSafe(|| {
            settle::<()>(Err(actual), Ok(Err(anyhow::anyhow!("post_refused"))))
        }))
        .unwrap_err();
        assert_eq!(
            original,
            std::ptr::from_ref(&*panic.downcast::<u32>().unwrap())
        );
    }

    fn body(source: &str, name: &str) -> String {
        let file = syn::parse_file(source).unwrap();
        let found = file
            .items
            .into_iter()
            .filter_map(|item| match item {
                syn::Item::Fn(f) if f.sig.ident == name => {
                    Some(f.block.to_token_stream().to_string())
                }
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(found.len(), 1);
        found[0].clone()
    }

    fn ordered(mut value: &str, parts: &[&str]) -> bool {
        for part in parts {
            let Some((_, tail)) = value.split_once(part) else {
                return false;
            };
            value = tail;
        }
        true
    }

    fn owned_method(source: &str, owner: &str, name: &str) -> syn::ImplItemFn {
        let methods=syn::parse_file(source).unwrap().items.into_iter().filter_map(|item|match item {
            syn::Item::Impl(item) if matches!(&*item.self_ty,syn::Type::Path(p) if p.path.segments.last().is_some_and(|s|s.ident==owner))=>Some(item),_=>None,
        }).flat_map(|item|item.items).filter_map(|item|match item {syn::ImplItem::Fn(item) if item.sig.ident==name=>Some(item),_=>None}).collect::<Vec<_>>();
        assert_eq!(methods.len(), 1);
        methods.into_iter().next().unwrap()
    }

    fn archive_method(source: &str) -> syn::ImplItemFn {
        owned_method(source, "CapturedNativeBackupSource", "archive_fixed")
    }

    fn normalized_call_tokens(expression: &syn::Expr) -> String {
        fn normalize(expression: &mut syn::Expr) {
            fn arguments(values: &mut syn::punctuated::Punctuated<syn::Expr, syn::Token![,]>) {
                *values = std::mem::take(values).into_iter().collect();
                for value in values {
                    normalize(value);
                }
            }
            match expression {
                syn::Expr::Block(block)
                    if block.attrs.is_empty()
                        && block.label.is_none()
                        && block.block.stmts.len() == 1
                        && matches!(&block.block.stmts[0], syn::Stmt::Expr(_, None)) =>
                {
                    let syn::Stmt::Expr(inner, None) = &block.block.stmts[0] else {
                        unreachable!()
                    };
                    let mut inner = inner.clone();
                    normalize(&mut inner);
                    *expression = inner;
                }
                syn::Expr::Call(call) => {
                    normalize(&mut call.func);
                    arguments(&mut call.args);
                }
                syn::Expr::MethodCall(call) => {
                    normalize(&mut call.receiver);
                    arguments(&mut call.args);
                }
                syn::Expr::Array(array) => arguments(&mut array.elems),
                syn::Expr::Reference(reference) => normalize(&mut reference.expr),
                syn::Expr::Try(value) => normalize(&mut value.expr),
                syn::Expr::Closure(value) => normalize(&mut value.body),
                syn::Expr::Paren(value) => normalize(&mut value.expr),
                syn::Expr::Group(value) => normalize(&mut value.expr),
                _ => (),
            }
        }
        let mut expression = expression.clone();
        normalize(&mut expression);
        expression.to_token_stream().to_string()
    }

    fn normalized_statement_tokens(statement: &syn::Stmt) -> String {
        let mut statement = statement.clone();
        if let syn::Stmt::Local(local) = &mut statement
            && let Some(initializer) = &mut local.init
        {
            initializer.expr = syn::parse_str(&normalized_call_tokens(&initializer.expr)).unwrap();
        }
        statement.to_token_stream().to_string()
    }

    fn fixed_function_call_count(block: &syn::Block, expected: &str) -> usize {
        use syn::visit::Visit as _;
        struct Calls {
            expected: String,
            count: usize,
        }
        impl<'ast> syn::visit::Visit<'ast> for Calls {
            fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
                if normalized_call_tokens(&syn::Expr::Call(call.clone())) == self.expected {
                    self.count += 1;
                }
                syn::visit::visit_expr_call(self, call);
            }
        }
        let mut calls = Calls {
            expected: normalized_call_tokens(&syn::parse_str(expected).unwrap()),
            count: 0,
        };
        calls.visit_block(block);
        calls.count
    }

    fn pending_send_call_tokens() -> String {
        let mut expected: syn::ExprMethodCall = syn::parse_quote!(
            requester.send_page_fixed(
                stage,
                self.pending.as_ref().expect("checked fixed Pending"),
                &mut page,
                self.envelope
                    .ok_or_else(|| anyhow::anyhow!("backup_pending_envelope_missing"))?,
            )
        );
        expected.args = expected.args.into_iter().collect();
        normalized_call_tokens(&syn::Expr::MethodCall(expected))
    }

    fn pending_send_call_count(source: &str, expected: &str) -> usize {
        use syn::visit::Visit as _;
        struct Calls<'a> {
            expected: &'a str,
            count: usize,
        }
        impl<'ast> syn::visit::Visit<'ast> for Calls<'_> {
            fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
                if normalized_call_tokens(&syn::Expr::MethodCall(call.clone())) == self.expected {
                    self.count += 1;
                }
                syn::visit::visit_expr_method_call(self, call);
            }
        }
        let mut calls = Calls { expected, count: 0 };
        calls.visit_file(&syn::parse_file(source).unwrap());
        calls.count
    }

    fn same_state_page_borrow(source: &str) -> bool {
        use syn::visit::Visit;
        #[derive(Default)]
        struct Borrows(Vec<syn::ExprStruct>);
        impl<'ast> Visit<'ast> for Borrows {
            fn visit_expr_struct(&mut self, item: &'ast syn::ExprStruct) {
                if item.path.is_ident("PendingPageBorrow") {
                    self.0.push(item.clone());
                }
                syn::visit::visit_expr_struct(self, item);
            }
        }
        let production = syn::parse_file(source.split("#[cfg(test)]").next().unwrap()).unwrap();
        let mut borrows = Borrows::default();
        borrows.visit_file(&production);
        let [actual] = borrows.0.as_slice() else {
            return false;
        };
        let expected: syn::Expr = syn::parse_quote!(
            self.sending
                .as_mut()
                .ok_or_else(|| anyhow::anyhow!("backup_pending_page_missing"))?
        );
        actual.rest.is_none()
            && actual.fields.len() == 2
            && matches!(&actual.fields[0].member,syn::Member::Named(name) if name=="page")
            && actual.fields[0].expr.to_token_stream().to_string()
                == expected.to_token_stream().to_string()
            && matches!(&actual.fields[1].member,syn::Member::Named(name) if name=="local")
            && actual.fields[1].expr.to_token_stream().to_string() == "std :: marker :: PhantomData"
    }

    fn pending_send_state_guard(source: &str) -> bool {
        let method = owned_method(source, "PendingArchiveTransferState", "send_page_fixed");
        let code = method.block.to_token_stream().to_string();
        let fixed = pending_send_call_tokens();
        let production = syn::parse_file(source.split("#[cfg(test)]").next().unwrap())
            .unwrap()
            .to_token_stream()
            .to_string();
        method.sig.inputs.len() == 3
            && same_state_page_borrow(source)
            && pending_send_call_count(&production, &fixed) == 1
            && ordered(
                &code,
                &[
                    "std :: mem :: replace (& mut self . page_sending_attempted , true)",
                    "self . signing_attempted",
                    "self . pending . is_some ()",
                    "self . capture_sending_attempted && self . capture_posts_complete",
                    "self . sending . as_mut ()",
                    "requester . send_page_fixed",
                    "if ! matches !",
                    "self . refuse_data ()",
                    "requester . refuse ()",
                    "stage . refuse_serving ()",
                    "match requested",
                    "resume_unwind (panic)",
                ],
            )
            && ![
                "drop (",
                "dispose (",
                "publish (",
                "prepare (",
                "begin_",
                "start (",
                "capture (",
                "take (",
                "into_ready (",
            ]
            .iter()
            .any(|word| code.contains(word))
    }

    fn page_send_socket_call(method: &syn::ImplItemFn) -> Option<syn::ExprCall> {
        use syn::visit::Visit;
        #[derive(Default)]
        struct Sends(Vec<syn::ExprMethodCall>);
        impl<'ast> Visit<'ast> for Sends {
            fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
                if call.method == "send_pending" {
                    self.0.push(call.clone());
                }
                syn::visit::visit_expr_method_call(self, call);
            }
        }
        let mut sends = Sends::default();
        sends.visit_block(&method.block);
        let [send] = sends.0.as_slice() else {
            return None;
        };
        if !matches!(&*send.receiver, syn::Expr::Path(p) if p.path.is_ident("page"))
            || send.args.len() != 1
        {
            return None;
        }
        let syn::Expr::Call(as_fd) = &send.args[0] else {
            return None;
        };
        Some(as_fd.clone())
    }

    fn actual_page_send_uses_the_submit_socket(method: &syn::ImplItemFn) -> bool {
        let Some(as_fd) = page_send_socket_call(method) else {
            return false;
        };
        matches!(&*as_fd.func, syn::Expr::Path(p) if p.path.leading_colon.is_none()
            && p.path.segments.iter().map(|s|s.ident.to_string()).eq(["std","os","fd","AsFd","as_fd"]))
            && as_fd.args.len() == 1
            && as_fd.args[0].to_token_stream().to_string()
                == "& * self . observation . submit . connection . socket"
    }

    #[test]
    fn actual_page_borrow_is_unique_nonescaping_and_only_delegates_the_mechanical_send() {
        let source = include_str!("source.rs");
        assert!(same_state_page_borrow(source));
        let method = owned_method(source, "PendingPageBorrow", "send_pending");
        assert!(method.attrs.iter().all(|a| a.path().is_ident("doc")));
        assert_eq!(method.sig.inputs.len(), 2);
        assert!(method.sig.generics.params.is_empty());
        let code = method.block.to_token_stream().to_string();
        assert_eq!(
            code.matches("self . page . send_pending (socket)").count(),
            1
        );
        assert!(code.contains("backup_completion_platform_unsupported"));
        for forbidden in [
            "publish",
            "prepare",
            "dispose",
            "wait",
            "capture",
            "clock",
            "retire",
            "check",
            "sign",
            "clone",
            "into_ready",
        ] {
            assert!(
                !code.contains(forbidden),
                "mechanical adapter gained {forbidden}"
            );
        }
        let normal = syn::parse_file(source.split("#[cfg(test)]").next().unwrap())
            .unwrap()
            .to_token_stream()
            .to_string();
        let extra = format!(
            "{normal} fn injected() {{ let page = PendingPageBorrow {{ page: other, local: std::marker::PhantomData }}; }}"
        );
        assert!(!same_state_page_borrow(&extra));
        let actual = owned_method(source, "PendingArchiveTransferState", "send_page_fixed")
            .to_token_stream()
            .to_string();
        assert_eq!(normal.matches(&actual).count(), 1);
        for (old, new) in [
            ("self . sending . as_mut ()", "other . sending . as_mut ()"),
            ("local : std :: marker :: PhantomData", "local : other"),
        ] {
            assert_eq!(actual.matches(old).count(), 1);
            assert!(!same_state_page_borrow(&normal.replacen(
                &actual,
                &actual.replacen(old, new, 1),
                1
            )));
        }
    }

    fn native_pending_send_guard(source: &str) -> bool {
        let method = owned_method(source, "AdmittedScheduledBackupRequest", "send_page_fixed");
        let code = method.block.to_token_stream().to_string();
        method.sig.inputs.len() == 6
            && actual_page_send_uses_the_submit_socket(&method)
            && !code.contains("net :: send (")
            && code.matches("page . send_pending (").count() == 1
            && code.matches("self . check (stage , original)").count() == 3
            && ordered(
                &code,
                &[
                    "std :: mem :: replace (& mut self . page_attempted , true)",
                    "self . capture_attempted && self . capture_completed",
                    "self . check (stage , original)",
                    "stage . require_scheduled_backup_pending_data (pending , envelope)",
                    "self . check (stage , original)",
                    "original . remaining ()",
                    "page . send_pending (",
                    "AsFd :: as_fd",
                    "let requester_post =",
                    "self . check (stage , original)",
                    "let native_post =",
                    "stage . check_serving_acquisition (original)",
                    "settle_scheduled_backup_posts ([requester_post , native_post ,])",
                    "self . refuse ()",
                    "stage . refuse_serving ()",
                    "original . refuse ()",
                    "finish_checked (requested , posts)",
                ],
            )
            && ![
                "wait (",
                "loop ",
                "retry",
                "Channel ::",
                "capture (",
                "start (",
                "prepare (",
                "publish (",
            ]
            .iter()
            .any(|word| code.contains(word))
    }

    #[test]
    fn actual_pending_send_lends_only_same_state_fields_after_spending_and_installation() {
        let source = include_str!("source.rs");
        assert!(pending_send_state_guard(source));
        let method = owned_method(source, "PendingArchiveTransferState", "send_page_fixed");
        let actual = method.to_token_stream().to_string();
        let normal = syn::parse_file(source.split("#[cfg(test)]").next().unwrap())
            .unwrap()
            .to_token_stream()
            .to_string();
        assert_eq!(normal.matches(&actual).count(), 1);
        for (old, new) in [
            (
                "std :: mem :: replace (& mut self . page_sending_attempted , true)",
                "false",
            ),
            ("self . capture_posts_complete", "true"),
            ("self . envelope", "other_envelope"),
            ("self . pending . as_ref ()", "other . pending . as_ref ()"),
            ("self . sending . as_mut ()", "other . sending . as_mut ()"),
            ("requester . refuse ()", "unrelated ()"),
            ("stage . refuse_serving ()", "unrelated ()"),
            ("resume_unwind (panic)", "Ok (())"),
        ] {
            assert_eq!(actual.matches(old).count(), 1, "actual target {old}");
            let changed = normal.replacen(&actual, &actual.replacen(old, new, 1), 1);
            assert!(!pending_send_state_guard(&changed), "mutant {old}");
        }
        // A second/caller-selected send cannot hide outside the selected body.
        let call = pending_send_call_tokens();
        let extra = format!("{normal} fn injected() {{ {call}; }}");
        assert!(!pending_send_state_guard(&extra));
    }

    #[test]
    fn actual_page_send_requires_capture_posts_then_one_abi_boundary_and_all_error_posts() {
        let source = include_str!("../native_enrollment/channel/scheduled_backup.rs");
        assert!(native_pending_send_guard(source));
        let method = owned_method(source, "AdmittedScheduledBackupRequest", "send_page_fixed");
        let actual = method.to_token_stream().to_string();
        let normal = syn::parse_file(source)
            .unwrap()
            .to_token_stream()
            .to_string();
        assert_eq!(normal.matches(&actual).count(), 1);
        for (old, new) in [
            (
                "std :: mem :: replace (& mut self . page_attempted , true)",
                "false",
            ),
            (
                "stage . require_scheduled_backup_pending_data (pending , envelope)",
                "unrelated ()",
            ),
            (
                "self . capture_attempted && self . capture_completed",
                "true",
            ),
            ("page . send_pending (", "other . send_pending ("),
            ("let requester_post =", "let ignored_post ="),
            (
                "stage . check_serving_acquisition (original)",
                "unrelated ()",
            ),
            ("finish_checked (requested , posts)", "Ok (())"),
        ] {
            assert_eq!(actual.matches(old).count(), 1, "actual target {old}");
            let changed = normal.replacen(&actual, &actual.replacen(old, new, 1), 1);
            assert!(!native_pending_send_guard(&changed), "mutant {old}");
        }
        let nested = page_send_socket_call(&method).unwrap();
        let actual_nested = nested.to_token_stream().to_string();
        assert_eq!(actual.matches(&actual_nested).count(), 1);
        let mut wrong_nested = nested;
        wrong_nested.args[0] = syn::parse_quote!(&*other.socket);
        let changed = actual.replacen(
            &actual_nested,
            &wrong_nested.to_token_stream().to_string(),
            1,
        );
        let wrong_method = syn::parse_str::<syn::ImplItemFn>(&changed).unwrap();
        assert!(!actual_page_send_uses_the_submit_socket(&wrong_method));
        assert!(!native_pending_send_guard(
            &normal.replacen(&actual, &changed, 1)
        ));
        // Each of the three actual checks independently protects the success,
        // page-send and retained postcheck cuts.
        let check = "self . check (stage , original)";
        for ordinal in 0..3 {
            let position = actual.match_indices(check).nth(ordinal).unwrap().0;
            let mut body = actual.clone();
            body.replace_range(position..position + check.len(), "unrelated ()");
            assert!(!native_pending_send_guard(
                &normal.replacen(&actual, &body, 1)
            ));
        }
    }

    fn pending_stage_and_loan_guard(stage_source: &str, loan_source: &str) -> bool {
        let stage = owned_method(
            stage_source,
            "EnrolledRoleStage",
            "require_scheduled_backup_pending_data",
        );
        let code = stage.block.to_token_stream().to_string();
        let loan = owned_method(
            loan_source,
            "ScheduledBackupRequesterLoan",
            "send_page_fixed",
        );
        stage.sig.inputs.len() == 3
            && ordered(
                &code,
                &[
                    "self . require_current_role ()",
                    "self . storage () ? . scheduled_backup_root_selection () ? . scope",
                    "self . check_for (& scope , NativeRole :: EpochController)",
                    "pending . verify_data (& self . owner . policy , & self . owner . certificate , & self . owner . key . public () , & super :: protocol :: backup_handoff :: EnvelopeData :: from_bytes_data (envelope) ,)",
                ],
            )
            && loan.sig.inputs.len() == 5
            && loan.block.to_token_stream().to_string().matches("self . requester . send_page_fixed (stage , self . original , pending , page , envelope)").count()==1
            && ordered(&loan.block.to_token_stream().to_string(), &[
                "self . requester . send_page_fixed (stage , self . original , pending , page , envelope)",
                "self . refuse ()", "stage . refuse_serving ()", "native_scheduled_backup_platform_unsupported",
            ])
    }

    #[test]
    fn actual_pending_sender_uses_held_controller_key_certificate_policy_and_saved_original() {
        let stage_source = include_str!("../native_enrollment/owner.rs");
        let loan_source = include_str!("../native_enrollment/scheduled_backup_action.rs");
        assert!(pending_stage_and_loan_guard(stage_source, loan_source));
        let stage = owned_method(
            stage_source,
            "EnrolledRoleStage",
            "require_scheduled_backup_pending_data",
        )
        .to_token_stream()
        .to_string();
        let normal = syn::parse_file(stage_source)
            .unwrap()
            .to_token_stream()
            .to_string();
        assert_eq!(normal.matches(&stage).count(), 1);
        for (old, new) in [
            ("self . require_current_role ()", "unrelated ()"),
            ("NativeRole :: EpochController", "NativeRole :: App"),
            ("& self . owner . policy", "& other . policy"),
            ("& self . owner . certificate", "& other . certificate"),
            (
                "& self . owner . key . public ()",
                "& other . key . public ()",
            ),
            (
                "from_bytes_data (envelope)",
                "from_bytes_data (other_envelope)",
            ),
        ] {
            assert_eq!(stage.matches(old).count(), 1);
            assert!(!pending_stage_and_loan_guard(
                &normal.replacen(&stage, &stage.replacen(old, new, 1), 1),
                loan_source
            ));
        }
        let loan = owned_method(
            loan_source,
            "ScheduledBackupRequesterLoan",
            "send_page_fixed",
        )
        .to_token_stream()
        .to_string();
        let normal = syn::parse_file(loan_source)
            .unwrap()
            .to_token_stream()
            .to_string();
        assert_eq!(normal.matches(&loan).count(), 1);
        for (old, new) in [
            ("self . requester", "other . requester"),
            ("self . original", "other_original"),
            (
                "self . requester . send_page_fixed (stage , self . original , pending , page , envelope)",
                "self . requester . send_page_fixed (stage , self . original , other_pending , page , envelope)",
            ),
            (
                "self . requester . send_page_fixed (stage , self . original , pending , page , envelope)",
                "self . requester . send_page_fixed (stage , self . original , pending , other_page , envelope)",
            ),
        ] {
            assert_eq!(loan.matches(old).count(), 1);
            assert!(!pending_stage_and_loan_guard(
                stage_source,
                &normal.replacen(&loan, &loan.replacen(old, new, 1), 1)
            ));
        }
    }

    fn retained_pending_guard(source: &str) -> bool {
        let actual = owned_method(source, "PendingArchiveTransferState", "retain_pending_data");
        // An explicit parsed literal is stable under author formatting. Keep
        // the WHOLE actual setter body, including every negative precondition.
        let expected: syn::Block = syn::parse_str(
            r#"{
            let result = (|| {
                ensure!(
                    !self.refused && self.signing_attempted && self.pending.is_none(),
                    "backup_pending_statement_spent"
                );
                self.pending = Some(pending);
                Ok(())
            })();
            if result.is_err() { self.refuse_data(); }
            result
        }"#,
        )
        .unwrap();
        let refused = owned_method(source, "PendingArchiveTransferState", "refuse_data");
        let sticky: syn::Block = syn::parse_quote!({
            self.refused = true;
            self.image_attempt.refuse_data();
        });
        actual.sig.inputs.len() == 2
            && actual.block.to_token_stream().to_string() == expected.to_token_stream().to_string()
            && refused.block.to_token_stream().to_string() == sticky.to_token_stream().to_string()
    }

    #[test]
    fn actual_signed_statement_setter_retains_once_and_refusal_is_permanent() {
        let source = include_str!("source.rs");
        assert!(retained_pending_guard(source));
        let normal = syn::parse_file(source.split("#[cfg(test)]").next().unwrap())
            .unwrap()
            .to_token_stream()
            .to_string();
        for (name, old, new) in [
            (
                "retain_pending_data",
                "self . pending = Some (pending)",
                "drop (pending)",
            ),
            ("retain_pending_data", "! self . refused", "true"),
            ("retain_pending_data", "self . signing_attempted", "true"),
            ("retain_pending_data", "self . pending . is_none ()", "true"),
            (
                "retain_pending_data",
                "self . refuse_data ()",
                "unrelated ()",
            ),
            (
                "refuse_data",
                "self . refused = true",
                "self . refused = false",
            ),
            (
                "refuse_data",
                "self . image_attempt . refuse_data ()",
                "unrelated ()",
            ),
        ] {
            let actual = owned_method(source, "PendingArchiveTransferState", name)
                .to_token_stream()
                .to_string();
            assert_eq!(normal.matches(&actual).count(), 1);
            assert_eq!(actual.matches(old).count(), 1, "actual target {old}");
            assert!(
                !retained_pending_guard(&normal.replacen(
                    &actual,
                    &actual.replacen(old, new, 1),
                    1
                )),
                "mutant {name}/{old}"
            );
        }
    }

    fn signing_state_guard(source: &str) -> bool {
        let actual = owned_method(
            source,
            "PendingArchiveTransferState",
            "signing_envelope_data",
        );
        let code = actual.block.to_token_stream().to_string();
        actual.sig.inputs.len() == 2
            && ordered(
                &code,
                &[
                    "! self . refused",
                    "self . attempted",
                    "self . pending . is_none ()",
                    "! std :: mem :: replace (& mut self . signing_attempted , true)",
                    "let expected = crate :: security_epoch :: scheduled_backup :: requester :: completion_binding_data",
                    "frozen_intent",
                    "self . image . commitment_data ()",
                    "self . binding == Some (expected)",
                    "self . sending . is_some ()",
                    "self . envelope . ok_or_else",
                    "if result . is_err ()",
                    "self . refuse_data ()",
                    "result",
                ],
            )
            && code.matches("std :: mem :: replace").count() == 1
            && code.matches("completion_binding_data").count() == 1
            && code.matches("self . envelope").count() == 1
            && !code.contains("create (")
            && !code.contains("send_")
    }

    #[test]
    fn actual_signing_state_spends_once_and_matches_frozen_request_to_its_own_image_and_page() {
        let source = include_str!("source.rs");
        assert!(signing_state_guard(source));
        let actual = owned_method(
            source,
            "PendingArchiveTransferState",
            "signing_envelope_data",
        )
        .to_token_stream()
        .to_string();
        let normal = syn::parse_file(source.split("#[cfg(test)]").next().unwrap())
            .unwrap()
            .to_token_stream()
            .to_string();
        assert_eq!(normal.matches(&actual).count(), 1);
        for (old, new) in [
            ("! self . refused", "true"),
            ("self . attempted", "true"),
            ("self . pending . is_none ()", "true"),
            (
                "! std :: mem :: replace (& mut self . signing_attempted , true)",
                "true",
            ),
            (
                "frozen_intent , & self . image . commitment_data ()",
                "other_intent , & self . image . commitment_data ()",
            ),
            ("self . image . commitment_data ()", "other_image"),
            ("self . binding == Some (expected)", "true"),
            ("self . sending . is_some ()", "true"),
            (
                "self . envelope . ok_or_else",
                "other_envelope . ok_or_else",
            ),
            ("self . refuse_data ()", "unrelated ()"),
        ] {
            assert_eq!(actual.matches(old).count(), 1, "actual target {old}");
            assert!(
                !signing_state_guard(&normal.replacen(&actual, &actual.replacen(old, new, 1), 1)),
                "mutant {old}"
            );
        }
    }

    fn native_signer_guard(source: &str) -> bool {
        let actual = owned_method(source, "EnrolledRoleStage", "sign_scheduled_backup_pending");
        let code = actual.block.to_token_stream().to_string();
        let steps = [
            "let requested = std :: panic :: catch_unwind",
            "self . require_current_role () ?",
            "self . storage () ? . scheduled_backup_root_selection () ? . scope",
            "self . check_for (& scope , NativeRole :: EpochController) ?",
            "requester . check (self) ?",
            "requester . frozen_intent_data (self) ?",
            "let issuer = self . owner . certificate . digest () ?",
            "require_issuer_cohort_data",
            "transfer . signing_envelope_data (& intent) ?",
            "PendingData { issuer ,",
            "policy : self . owner . policy . digest () ?",
            "controller_key : self . owner . key . public ()",
            "EnvelopeData :: from_bytes_data (envelope)",
            "self . owner . key . sign",
            "super :: protocol :: backup_handoff :: PENDING_PURPOSE",
            "transfer . retain_pending_data",
            "let requester_post = std :: panic :: catch_unwind",
            "requester . check (self)",
            "let native_post = std :: panic :: catch_unwind",
            "self . check ()",
            "let posts = crate :: security_epoch :: bootstrap :: settle_scheduled_backup_posts",
            "[requester_post , native_post ,]",
            "requester . refuse ()",
            "self . refuse_serving ()",
            "transfer . refuse_data ()",
            "match requested",
            "Err (panic) => std :: panic :: resume_unwind (panic)",
            "Ok (Err (error)) => Err (error)",
            "Ok (Ok (())) => match posts",
        ];
        actual.sig.inputs.len() == 3
            && code.matches("let issuer =").count() == 1
            && code.matches(":: PendingData {").count() == 1
            && code.matches("self . owner . key . sign").count() == 1
            && code.matches("transfer . retain_pending_data").count() == 1
            && code.matches("requester . check (self)").count() == 2
            && code.matches("self . check ()").count() == 1
            && actual.block.stmts.len() == 6
            && ordered(&code, &steps)
            && !code.contains("begin_")
            && !code.contains("finish_")
            && !code.contains("narrow_")
            && !code.contains("generate")
    }

    #[test]
    fn actual_signer_uses_same_requester_controller_key_and_unconditional_posts_before_any_return()
    {
        let source = include_str!("../native_enrollment/owner.rs");
        assert!(native_signer_guard(source));
        let method = owned_method(source, "EnrolledRoleStage", "sign_scheduled_backup_pending");
        let actual = method.to_token_stream().to_string();
        let normal = syn::parse_file(source)
            .unwrap()
            .to_token_stream()
            .to_string();
        assert_eq!(normal.matches(&actual).count(), 1);
        for (old, new) in [
            (
                "self . require_current_role () ?",
                "Ok::<(),anyhow::Error>(())?",
            ),
            (
                "self . check_for (& scope , NativeRole :: EpochController) ?",
                "Ok::<(),anyhow::Error>(())?",
            ),
            ("requester . check (self) ?", "Ok::<(),anyhow::Error>(())?"),
            ("requester . frozen_intent_data (self) ?", "other_intent"),
            (
                "transfer . signing_envelope_data (& intent) ?",
                "other_page",
            ),
            ("self . owner . certificate . digest () ?", "other_issuer"),
            ("require_issuer_cohort_data", "bypassed_cohort_comparison"),
            ("issuer , policy :", "issuer : other_issuer , policy :"),
            ("self . owner . policy . digest () ?", "other_policy"),
            ("self . owner . key . public ()", "other_key"),
            ("self . owner . key . sign", "other_signer"),
            (
                "super :: protocol :: backup_handoff :: PENDING_PURPOSE",
                "other_purpose",
            ),
            ("transfer . retain_pending_data", "discard_pending_data"),
            (
                "let requester_post = std :: panic :: catch_unwind",
                "let requester_post = bypass",
            ),
            (
                "let native_post = std :: panic :: catch_unwind",
                "let native_post = bypass",
            ),
            (
                "[requester_post , native_post ,]",
                "[native_post , requester_post ,]",
            ),
            ("requester . refuse ()", "unrelated ()"),
            ("self . refuse_serving ()", "unrelated ()"),
            ("transfer . refuse_data ()", "unrelated ()"),
        ] {
            assert_eq!(actual.matches(old).count(), 1, "actual target {old}");
            assert!(
                !native_signer_guard(&normal.replacen(&actual, &actual.replacen(old, new, 1), 1)),
                "mutant {old}"
            );
        }
    }

    fn pending_preparation_guard(source: &str) -> bool {
        let actual = owned_method(
            source,
            "CapturedNativeBackupArchive",
            "prepare_completion_fixed",
        );
        let expected: syn::Block = syn::parse_quote!({
            self.check_source()?;
            let binding = self
                .source
                .loan
                .completion_binding_data(&self.transfer.image.commitment_data())?;
            let source = &mut *self.source;
            let transfer = &mut self.transfer;
            checked_closed(source, || {
                ensure!(
                    !std::mem::replace(&mut transfer.attempted, true),
                    "backup_completion_attempt_spent"
                );
                transfer
                    .image
                    .prepare_readonly_image_data(&mut transfer.image_attempt)
            })?;
            checked_closed(source, || {
                #[cfg(not(all(
                    target_os = "linux",
                    target_arch = "x86_64",
                    target_has_atomic = "8"
                )))]
                {
                    let _ = binding;
                    anyhow::bail!("backup_completion_platform_unsupported");
                }
                #[cfg(all(target_os = "linux", target_arch = "x86_64", target_has_atomic = "8"))]
                {
                    let fresh = day2_completion_page::FreshPage::create(binding)?;
                    transfer.envelope = Some(fresh.pending_envelope_data());
                    transfer.sending = Some(fresh.into_pending_attempt());
                    transfer.binding = Some(binding);
                    Ok(())
                }
            })
        });
        actual.sig.inputs.len() == 1
            && actual.block.to_token_stream().to_string() == expected.to_token_stream().to_string()
    }

    #[test]
    fn actual_pending_page_is_owned_before_posts_under_the_same_source_with_no_alternate_inputs() {
        let source = include_str!("source.rs");
        assert!(pending_preparation_guard(source));
        let production = source.split("#[cfg(test)]").next().unwrap();
        let normal = syn::parse_file(production)
            .unwrap()
            .to_token_stream()
            .to_string();
        let method = owned_method(
            production,
            "CapturedNativeBackupArchive",
            "prepare_completion_fixed",
        );
        let actual = method.to_token_stream().to_string();
        assert_eq!(normal.matches(&actual).count(), 1);
        for (old, new) in [
            ("self . check_source () ?", "Ok::<(),anyhow::Error>(())?"),
            (
                "self . source . loan . completion_binding_data",
                "other_binding",
            ),
            (
                "self . transfer . image . commitment_data ()",
                "other_image",
            ),
            (
                "let source = & mut * self . source",
                "let source = other_source",
            ),
            (
                "let transfer = & mut self . transfer",
                "let transfer = other_transfer",
            ),
            (
                "std :: mem :: replace (& mut transfer . attempted , true)",
                "false",
            ),
            ("transfer . sending = Some", "let page = Some"),
            (
                "transfer . image . prepare_readonly_image_data",
                "unrelated",
            ),
            (
                "fresh . pending_envelope_data ()",
                "other . pending_envelope_data ()",
            ),
            (
                "transfer . binding = Some (binding)",
                "transfer . binding = None",
            ),
        ] {
            assert_eq!(actual.matches(old).count(), 1, "actual target {old}");
            let mutant = actual.replacen(old, new, 1);
            assert!(
                !pending_preparation_guard(&normal.replacen(&actual, &mutant, 1)),
                "mutant {old}"
            );
        }
        let target = "checked_closed (source";
        assert_eq!(actual.matches(target).count(), 2);
        for ordinal in 0..2 {
            let position = actual.match_indices(target).nth(ordinal).unwrap().0;
            let mut changed = actual.clone();
            changed.replace_range(position..position + target.len(), "unchecked (source");
            assert!(!pending_preparation_guard(
                &normal.replacen(&actual, &changed, 1)
            ));
        }
        let owner = syn::parse_file(production)
            .unwrap()
            .items
            .into_iter()
            .find_map(|item| match item {
                syn::Item::Struct(item) if item.ident == "CapturedNativeBackupArchive" => {
                    Some(item)
                }
                _ => None,
            })
            .unwrap();
        let fields = owner
            .fields
            .iter()
            .map(|field| field.ident.as_ref().unwrap().to_string())
            .collect::<Vec<_>>();
        assert_eq!(fields, ["source", "transfer"]);
        assert!(
            owner
                .fields
                .iter()
                .all(|field| matches!(field.vis, syn::Visibility::Inherited))
        );
        assert!(
            !owner
                .fields
                .to_token_stream()
                .to_string()
                .contains("* const")
        );
        let drop = syn::parse_file(production)
            .unwrap()
            .items
            .into_iter()
            .find_map(|item| match item {
                syn::Item::Impl(item)
                    if item
                        .trait_
                        .as_ref()
                        .is_some_and(|(_, path, _)| path.is_ident("Drop"))
                        && item
                            .self_ty
                            .to_token_stream()
                            .to_string()
                            .starts_with("CapturedNativeBackupArchive") =>
                {
                    Some(item)
                }
                _ => None,
            })
            .unwrap();
        let expected: syn::ImplItem = syn::parse_quote!(
            fn drop(&mut self) {
                self.source.loan.refuse();
            }
        );
        assert_eq!(drop.items.len(), 1);
        assert_eq!(
            drop.items[0].to_token_stream().to_string(),
            expected.to_token_stream().to_string()
        );
    }

    fn archive_order(source: &str) -> bool {
        let method = archive_method(source);
        let code = method.block.to_token_stream().to_string();
        let guard = body(source, "checked_closed");
        ordered(
            &code,
            &[
                "self . check_source",
                "self . loan . archive_instance_data",
                "self . content . take",
                "StandaloneSnapshot :: new",
                "standalone . start (content)",
                "standalone . finish",
                "historical_projection",
                "Instance :: from_bytes",
                "ArchiveWriter :: new",
                "writer . step",
                "writer . finish",
                "ArchiveImageCopy :: new",
                "copy . finish",
                "verify_image",
                "Ok (CapturedNativeBackupArchive",
            ],
        ) && code.matches("StandaloneSnapshot :: new").count() == 1
            && code.matches("checked_closed (self").count() == 13
            && code.contains("source : self")
            && !code.contains("open_readonly")
            && !code.contains("sign_")
            && !code.contains("send_")
            && ordered(
                &guard,
                &[
                    "let requested",
                    "source . check_source",
                    "operation ()",
                    "let post",
                    "source . check_source",
                    "source . loan . refuse",
                    "settle (requested , post)",
                ],
            )
            && image_verifier_guard(source)
    }

    fn image_verifier_guard(source: &str) -> bool {
        fn bare(expr: &syn::Expr) -> &syn::Expr {
            match expr {
                syn::Expr::Paren(p) => bare(&p.expr),
                syn::Expr::Group(g) => bare(&g.expr),
                syn::Expr::Block(b)
                    if b.attrs.is_empty() && b.label.is_none() && b.block.stmts.len() == 1 =>
                {
                    match &b.block.stmts[0] {
                        syn::Stmt::Expr(e, None) => bare(e),
                        _ => expr,
                    }
                }
                _ => expr,
            }
        }
        fn name(expr: &syn::Expr, expected: &str) -> bool {
            matches!(bare(expr),syn::Expr::Path(p) if p.path.is_ident(expected))
        }
        fn method(expr: &syn::Expr, receiver: &str, expected: &str) -> bool {
            matches!(bare(expr),syn::Expr::MethodCall(call) if name(&call.receiver,receiver) && call.method==expected && call.args.is_empty() && call.turbofish.is_none())
        }
        fn checked(expr: &syn::Expr, target: &str) -> bool {
            let syn::Expr::Call(call) = bare(expr) else {
                return false;
            };
            if !name(&call.func, "checked_closed")
                || call.args.len() != 2
                || !name(&call.args[0], "source")
            {
                return false;
            }
            let syn::Expr::Closure(closure) = bare(&call.args[1]) else {
                return false;
            };
            if !closure.inputs.is_empty() || closure.asyncness.is_some() {
                return false;
            }
            if target == "begin_check" {
                let syn::Expr::Call(ok) = bare(&closure.body) else {
                    return false;
                };
                name(&ok.func, "Ok")
                    && ok.args.len() == 1
                    && method(&ok.args[0], "image", "begin_check")
            } else {
                method(&closure.body, "check", target)
            }
        }
        let block: syn::Block = syn::parse_str(&body(source, "verify_image")).unwrap();
        let [
            syn::Stmt::Local(local),
            syn::Stmt::Expr(syn::Expr::Loop(looped), _),
            syn::Stmt::Expr(finish, None),
        ] = block.stmts.as_slice()
        else {
            return false;
        };
        if !matches!(&local.pat,syn::Pat::Ident(p) if p.ident=="check" && p.mutability.is_some()) {
            return false;
        }
        let Some(init) = &local.init else {
            return false;
        };
        let syn::Expr::Try(begin) = bare(&init.expr) else {
            return false;
        };
        if !checked(&begin.expr, "begin_check")
            || !checked(finish, "finish")
            || looped.body.stmts.len() != 1
        {
            return false;
        }
        let syn::Stmt::Expr(syn::Expr::If(condition), _) = &looped.body.stmts[0] else {
            return false;
        };
        let syn::Expr::Try(step) = bare(&condition.cond) else {
            return false;
        };
        checked(&step.expr, "step")
            && condition.else_branch.is_none()
            && matches!(condition.then_branch.stmts.as_slice(),[syn::Stmt::Expr(syn::Expr::Break(b),_)] if b.expr.is_none() && b.label.is_none())
    }

    #[test]
    fn actual_archive_driver_stays_on_the_exact_closed_source_before_each_output_operation() {
        let source = include_str!("source.rs");
        assert!(archive_order(source));
        let production = source.split("#[cfg(test)]").next().unwrap();
        let normalized = syn::parse_file(production)
            .unwrap()
            .to_token_stream()
            .to_string();
        let actual = archive_method(production).to_token_stream().to_string();
        for (old, new) in [
            ("self . check_source", "self . unchecked"),
            (
                "self . loan . archive_instance_data",
                "self . loan . substituted",
            ),
            ("checked_closed (self", "unchecked (self"),
            ("Instance :: from_bytes", "Instance :: fabricated"),
            ("source : self", "source : unrelated"),
        ] {
            assert!(actual.contains(old));
            assert_eq!(normalized.matches(&actual).count(), 1);
            assert!(!archive_order(&normalized.replacen(
                &actual,
                &actual.replacen(old, new, 1),
                1
            )));
        }
        for (target, replacement) in [
            (
                "checked_closed(source,||Ok(image.begin_check()))",
                "Ok(image.begin_check())",
            ),
            ("checked_closed(source,||check.step())", "check.step()"),
            ("checked_closed(source,||check.finish())", "check.finish()"),
        ] {
            let old = syn::parse_str::<syn::Expr>(target)
                .unwrap()
                .to_token_stream()
                .to_string();
            let replacement = syn::parse_str::<syn::Expr>(replacement)
                .unwrap()
                .to_token_stream()
                .to_string();
            let actual = body(production, "verify_image");
            assert_eq!(actual.matches(&old).count(), 1);
            assert_eq!(normalized.matches(&actual).count(), 1);
            let changed = actual.replace(&old, &replacement);
            assert!(!archive_order(&normalized.replacen(&actual, &changed, 1)));
        }
        let actual = body(production, "verify_image");
        assert!(!archive_order(&normalized.replacen(
            &actual,
            "{ Ok (()) }",
            1
        )));
    }

    fn source_order(source: &str) -> bool {
        let capture = body(source, "capture");
        let open = body(source, "open_readonly");
        let flags = body(source, "open_readonly_at");
        let close = body(source, "close_source_slot");
        let checked: syn::Block = syn::parse_quote!({
            let requested = catch_unwind(AssertUnwindSafe(|| {
                loan.check_local()?;
                operation()
            }));
            let post = catch_unwind(AssertUnwindSafe(|| loan.check_local()));
            if !matches!(&requested, Ok(Ok(_))) || !matches!(&post, Ok(Ok(()))) {
                loan.refuse();
            }
            settle(requested, post)
        });
        body(source,"checked")==checked.to_token_stream().to_string()
            && open.contains("/state/day2-native/day2-initial.sqlite")
            && flags.contains("OpenFlags :: SQLITE_OPEN_READ_ONLY | OpenFlags :: SQLITE_OPEN_NO_MUTEX | OpenFlags :: SQLITE_OPEN_NOFOLLOW")
            && !flags.contains("SQLITE_OPEN_CREATE")
            && ordered(&capture,&[
                "loan . begin_source", "loan . read_before_source", "loan . check_metadata", "let mut connection = None", "connection = Some (open_readonly () ?)",
                "let opened_post = catch_unwind", "settle (opened , opened_post) ?", "loan . admit_opened",
                "configure_connection_no_wait", "SELECT count(*) FROM main.sqlite_schema", "loan . admit_activated",
                "db . transaction", "loan . begin_transaction", "MemorySnapshot :: new", "snapshot . start",
                "copy . step", "drop (copy)", "loan . check_transaction", "tx . rollback", "loan . end_transaction",
                "snapshot . finish", "close_source_slot (& mut connection)", "let close_post = catch_unwind", "loan . source_closed", "let native_post = catch_unwind", "let refresh_post = catch_unwind", "loan . read_after_close",
                "let metadata_post = catch_unwind", "settle_scheduled_backup_posts", "drop (connection)", "settle (requested , posts)", "loan . check_closed_source", "Ok (CapturedNativeBackupSource", "loan ,", "content : Some (content)",
            ])
            && ordered(&close,&["let retained = connection . as_ref", "connection . take", "db . close", "Ok (KnownClosedBackupSource", "Err ((db , _))", "* connection = Some (db)", "backup_source_sql_close_unknown"])
            && capture.matches("loan . read_before_source").count()==1
            && capture.matches("loan . read_after_close").count()==1
            && !capture.contains("refresh_outside_sql")
            && exact_capture_posts(&capture)
            && close.matches("KnownClosedBackupSource {").count()==1
            && !capture.contains("StandaloneSnapshot") && !capture.contains("sign_")
    }

    fn exact_capture_posts(body: &str) -> bool {
        use syn::visit::Visit;
        #[derive(Default)]
        struct Calls(Vec<syn::ExprCall>);
        impl<'ast> Visit<'ast> for Calls {
            fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
                if matches!(&*call.func,syn::Expr::Path(p) if p.path.is_ident("settle_scheduled_backup_posts"))
                {
                    self.0.push(call.clone());
                }
                syn::visit::visit_expr_call(self, call);
            }
        }
        let mut calls = Calls::default();
        calls.visit_block(&syn::parse_str::<syn::Block>(body).unwrap());
        let [call] = calls.0.as_slice() else {
            return false;
        };
        if call.args.len() != 1 {
            return false;
        }
        let Some(syn::Expr::Array(array)) = call.args.first() else {
            return false;
        };
        array
            .elems
            .iter()
            .map(|expr| expr.to_token_stream().to_string())
            .collect::<Vec<_>>()
            == ["close_post", "native_post", "refresh_post", "metadata_post"]
    }

    #[test]
    fn actual_fixed_consumer_pins_real_readonly_open_every_step_posts_and_known_close_before_output()
     {
        let source = include_str!("source.rs");
        assert!(source_order(source));
        let production = source.split("#[cfg(test)]").next().unwrap();
        let normalized = syn::parse_file(production)
            .unwrap()
            .to_token_stream()
            .to_string();
        for (selected, old, new) in [
            (
                "capture",
                "loan.begin_source()",
                "Ok::<(),anyhow::Error>(())",
            ),
            (
                "open_readonly_at",
                "OpenFlags::SQLITE_OPEN_READ_ONLY",
                "OpenFlags::SQLITE_OPEN_READ_WRITE",
            ),
            (
                "capture",
                "loan.admit_opened(db)",
                "Ok::<(),anyhow::Error>(())",
            ),
            (
                "capture",
                "crate::store::configure_connection_no_wait(db)",
                "crate::store::configure_connection(db)",
            ),
            (
                "capture",
                "loan.admit_activated(db)",
                "Ok::<(),anyhow::Error>(())",
            ),
            ("capture", "copy.step()", "unrelated()"),
            ("capture", "content: Some(content)", "content: None"),
            ("capture", "tx.rollback()", "unrelated()"),
            ("close_source_slot", "db.close()", "unrelated()"),
            ("capture", "loan.source_closed(witness)", "Ok(())"),
            (
                "capture",
                "let native_post=catch_unwind",
                "let native_post=unrelated",
            ),
            (
                "capture",
                "let refresh_post=catch_unwind",
                "let refresh_post=unrelated",
            ),
            (
                "capture",
                "let metadata_post=catch_unwind",
                "let metadata_post=unrelated",
            ),
        ] {
            let old = old.parse::<proc_macro2::TokenStream>().unwrap().to_string();
            let new = new.parse::<proc_macro2::TokenStream>().unwrap().to_string();
            let actual = body(production, selected);
            assert_eq!(normalized.matches(&actual).count(), 1);
            assert_eq!(
                actual.matches(&old).count(),
                1,
                "actual mutation {selected}/{old}"
            );
            assert!(
                !source_order(&normalized.replacen(&actual, &actual.replacen(&old, &new, 1), 1)),
                "mutant {old}"
            );
        }
    }
}

#[cfg(test)]
mod source_close_controls {
    use quote::ToTokens;

    fn method(source: &str, owner: &str, name: &str) -> syn::ImplItemFn {
        let file = syn::parse_file(source).unwrap();
        let found = file.items.into_iter().filter_map(|item| match item {
            syn::Item::Impl(item) if matches!(&*item.self_ty, syn::Type::Path(path) if path.path.segments.last().is_some_and(|part|part.ident==owner)) => Some(item), _ => None,
        }).flat_map(|item|item.items).filter_map(|item|match item {syn::ImplItem::Fn(item) if item.sig.ident==name => Some(item),_=>None}).collect::<Vec<_>>();
        assert_eq!(found.len(), 1, "actual method {owner}::{name}");
        found.into_iter().next().unwrap()
    }

    fn normalized<T: ToTokens>(value: &T) -> String {
        fn trim(stream: proc_macro2::TokenStream) -> proc_macro2::TokenStream {
            stream.into_iter().map(|token|match token {
                proc_macro2::TokenTree::Group(group) => {
                    let mut inner=trim(group.stream()).into_iter().collect::<Vec<_>>();
                    if group.delimiter()!=proc_macro2::Delimiter::Parenthesis && matches!(inner.last(), Some(proc_macro2::TokenTree::Punct(p)) if p.as_char()==','){inner.pop();}
                    proc_macro2::TokenTree::Group(proc_macro2::Group::new(group.delimiter(),inner.into_iter().collect()))
                }, other=>other,
            }).collect()
        }
        trim(value.to_token_stream()).to_string()
    }

    fn ordered(body: &str, parts: &[&str]) -> bool {
        let mut offset = 0;
        for part in parts {
            let Some(at) = body[offset..].find(part) else {
                return false;
            };
            offset += at + part.len();
        }
        true
    }

    fn replace_body(source: &str, owner: &str, name: &str, replacement: &str) -> String {
        let mut file = syn::parse_file(source).unwrap();
        let mut changed = 0;
        for item in &mut file.items {
            if let syn::Item::Impl(item) = item
                && matches!(&*item.self_ty,syn::Type::Path(path) if path.path.segments.last().is_some_and(|part|part.ident==owner))
            {
                for part in &mut item.items {
                    if let syn::ImplItem::Fn(part) = part
                        && part.sig.ident == name
                    {
                        part.block = syn::parse_str(replacement).unwrap();
                        changed += 1;
                    }
                }
            }
        }
        assert_eq!(changed, 1);
        file.to_token_stream().to_string()
    }

    fn captured_guard(source: &str) -> bool {
        let real = method(
            source,
            "CapturedNativeBackupSource",
            "announce_closed_fixed",
        );
        let expected: syn::Block = syn::parse_quote!({
            let mut closing = SourceCloseSigningLoan {
                state: &mut self.close_signing,
                content: &mut self.content,
            };
            let source = &mut self.loan;
            let requested = catch_unwind(AssertUnwindSafe(|| {
                closing.spend()?;
                source.check_closed_source()?;
                source.announce_source_closed(&mut closing)
            }));
            let post = catch_unwind(AssertUnwindSafe(|| source.check_closed_source()));
            if !matches!(&requested, Ok(Ok(()))) || !matches!(&post, Ok(Ok(()))) {
                source.refuse();
                closing.refuse();
            }
            settle(requested, post)
        });
        normalized(&real.block) == normalized(&expected)
    }

    #[test]
    fn actual_source_closed_short_loan_spends_persistent_state_before_validation_and_posts_on_every_result()
     {
        let source = include_str!("source.rs");
        assert!(captured_guard(source));
        let real = normalized(
            &method(
                source,
                "CapturedNativeBackupSource",
                "announce_closed_fixed",
            )
            .block,
        );
        for (old, new) in [
            ("closing . spend () ? ;", ""),
            (
                "state : & mut self . close_signing",
                "state : & mut replacement",
            ),
            (
                "content : & mut self . content",
                "content : & mut replacement",
            ),
            ("source . check_closed_source () ? ;", ""),
            ("source . announce_source_closed (& mut closing)", "Ok (())"),
            ("let post = catch_unwind", "let post = unrelated"),
            ("closing . refuse () ;", ""),
            ("settle (requested , post)", "Ok (())"),
        ] {
            assert_eq!(real.matches(old).count(), 1, "{old}");
            let replacement = real.replacen(old, new, 1);
            // Change the actual method AST, never its quoted expectation.
            assert!(!captured_guard(&replace_body(
                source,
                "CapturedNativeBackupSource",
                "announce_closed_fixed",
                &replacement
            )));
        }
    }

    #[test]
    fn actual_source_closed_state_birth_follows_all_close_posts_and_keeps_only_the_actual_capture()
    {
        let source = include_str!("source.rs");
        let file = syn::parse_file(source).unwrap();
        let capture = file
            .items
            .iter()
            .find_map(|item| match item {
                syn::Item::Fn(item) if item.sig.ident == "capture" => Some(item),
                _ => None,
            })
            .unwrap();
        let body = normalized(&capture.block);
        let required = [
            "let content = settle (requested , posts) ?",
            "loan . check_closed_source () ?",
            "let mut close_signing = SourceCloseSigningState",
            "loan . bind_source_close_signer (& mut close_signing) ?",
            "Ok (CapturedNativeBackupSource",
            "content : Some (content)",
            "close_signing",
        ];
        assert!(ordered(&body, &required));
        for target in [
            "let content = settle (requested , posts) ?",
            "loan . check_closed_source () ?",
            "loan . bind_source_close_signer (& mut close_signing) ?",
            "content : Some (content)",
        ] {
            assert_eq!(body.matches(target).count(), 1);
            assert!(!ordered(
                &body.replacen(target, "unrelated ()", 1),
                &required
            ));
        }
        let bridge = include_str!("../bootstrap/scheduled_backup/source.rs");
        let bridge = normalized(&syn::parse_file(bridge).unwrap());
        assert_eq!(
            bridge
                .matches("captured . announce_closed_fixed () ?")
                .count(),
            1
        );
        assert!(ordered(
            &bridge,
            &[
                "capture_source (& mut loan) ?",
                "captured . check_source () ?",
                "captured . announce_closed_fixed () ?",
                "captured . archive_fixed"
            ]
        ));
    }

    #[test]
    fn actual_source_closed_signer_checks_whole_owner_original_exchange_and_blocks_generic_signing()
    {
        let source = include_str!("source.rs");
        let check = normalized(&method(source, "SourceCloseSigningLoan", "check").block);
        for required in [
            "self . state . attempted",
            "! self . state . refused",
            "self . content . is_some ()",
            "self . state . statement . as_ref () == Some (statement)",
            "self . state . exchange . as_ref () == Some (exchange)",
            ". check (stage)",
        ] {
            assert_eq!(check.matches(required).count(), 1, "{required}");
        }
        let owner = include_str!("../native_enrollment/owner/storage.rs");
        let signer =
            normalized(&method(owner, "EnrolledStorageStage", "sign_backup_source_closed").block);
        assert!(ordered(
            &signer,
            &[
                "require_current_role",
                "NativeRole :: EpochController",
                "storage_statement_data",
                "closing . check (self . stage , & sender , exchange) ?",
                "Body :: BackupSourceClosed",
                "self . stage . check () ?",
                ". key . sign",
                "self . stage . check () ?",
                "let post = std :: panic :: catch_unwind",
                "closing . check (self . stage , & sender , exchange)"
            ]
        ));
        assert_eq!(signer.matches(". key . sign").count(), 1);
        let parsed = syn::parse_file(owner).unwrap();
        let guard = parsed
            .items
            .iter()
            .find_map(|item| match item {
                syn::Item::Fn(item) if item.sig.ident == "require_ordinary_storage_body" => {
                    Some(item)
                }
                _ => None,
            })
            .unwrap();
        let expected: syn::Block = syn::parse_quote!({
            ensure!(
                !matches!(
                    body,
                    Body::Restore { .. }
                        | Body::BackupSourceClosed { .. }
                        | Body::BackupSourceStopped { .. }
                        | Body::BackupAppDisposed { .. }
                ),
                "restore_peer_requires_owning_supplier"
            );
            Ok(())
        });
        assert_eq!(normalized(&guard.block), normalized(&expected));
        let native = include_str!("../native_enrollment/storage_peer/continuation.rs");
        let packet = normalized(
            &method(
                native,
                "CurrentStoragePeerPhase",
                "backup_source_close_packet",
            )
            .block,
        );
        assert!(ordered(
            &packet,
            &[
                "Completion :: Waiting",
                "StoragePeerPurpose :: ScheduledBackupSource",
                "self . completion = Completion :: Refused",
                "self . check (stage) ?",
                ". sign_backup_source_closed (closing , & exchange) ?",
                ". send_storage",
                ". receive_storage",
                ". accept_message",
                ". require_backup_source_closed (& self . exchange) ?",
                "self . check (stage) ?",
                "self . completion = if role"
            ]
        ));
        assert!(!packet.contains("sign_storage_message"));
        let ordinary =
            normalized(&method(native, "CurrentStoragePeerPhase", "completion_packet").block);
        assert!(ordinary.contains(
            "self . exchange . request . purpose () != StoragePeerPurpose :: ScheduledBackupSource"
        ));
        let physical = include_str!("../storage_authority/initial/backup_source.rs");
        for (owner, name) in [
            ("ControllerBackupPhysical", "announce_source_closed"),
            ("AppBackupPhysical", "await_source_closed"),
        ] {
            let body = normalized(&method(physical, owner, name).block);
            assert!(ordered(
                &body,
                &[
                    "let requested = std :: panic :: catch_unwind",
                    "self . check",
                    "self . peer",
                    "let post = std :: panic :: catch_unwind",
                    "self . check",
                    "self . refuse ()",
                    "settle_scheduled_backup_posts ([requested , post])"
                ]
            ));
        }
    }

    #[test]
    fn actual_source_closed_one_shot_has_no_rearm_and_only_the_successful_capture_can_birth_it() {
        use syn::visit::Visit;
        #[derive(Default)]
        struct Births {
            state: usize,
            loan: usize,
            resets: usize,
        }
        impl<'ast> Visit<'ast> for Births {
            // Test expectations/fixtures cannot supply production evidence.
            fn visit_item_mod(&mut self, _: &'ast syn::ItemMod) {}
            fn visit_expr_struct(&mut self, node: &'ast syn::ExprStruct) {
                let last = &node.path.segments.last().unwrap().ident;
                self.state += usize::from(last == "SourceCloseSigningState");
                self.loan += usize::from(last == "SourceCloseSigningLoan");
                syn::visit::visit_expr_struct(self, node);
            }
            fn visit_expr_assign(&mut self, node: &'ast syn::ExprAssign) {
                if matches!(&*node.left,syn::Expr::Field(field) if matches!(normalized(&field.member).as_str(),"attempted"|"key_attempted"))
                {
                    self.resets += 1;
                }
                syn::visit::visit_expr_assign(self, node);
            }
        }
        let source = include_str!("source.rs");
        let mut births = Births::default();
        births.visit_file(&syn::parse_file(source).unwrap());
        assert_eq!((births.state, births.loan, births.resets), (1, 1, 0));
        let expected: syn::Block = syn::parse_quote!({
            let spent = std::mem::replace(&mut self.state.attempted, true);
            if spent || self.state.refused {
                self.refuse();
                anyhow::bail!("backup_source_close_signing_spent");
            }
            Ok(())
        });
        let real = normalized(&method(source, "SourceCloseSigningLoan", "spend").block);
        assert_eq!(real, normalized(&expected));
        for (old, new) in [
            (
                "std :: mem :: replace (& mut self . state . attempted , true)",
                "false",
            ),
            ("spent || self . state . refused", "false"),
            ("self . refuse () ;", ""),
        ] {
            assert_eq!(real.matches(old).count(), 1);
            assert_ne!(real.replacen(old, new, 1), normalized(&expected));
        }
    }

    fn fixed_signer_guard(source: &str) -> bool {
        let real = method(source, "EnrolledStorageStage", "sign_backup_source_closed");
        let body = normalized(&real.block);
        let syn::Stmt::Local(local) = &real.block.stmts[0] else {
            return false;
        };
        let Some(init) = &local.init else {
            return false;
        };
        let syn::Expr::Call(catch) = &*init.expr else {
            return false;
        };
        let syn::Expr::Call(assert) = &catch.args[0] else {
            return false;
        };
        let syn::Expr::Closure(closure) = &assert.args[0] else {
            return false;
        };
        let syn::Expr::Block(block) = &*closure.body else {
            return false;
        };
        let expected: syn::Stmt = syn::parse_quote!(closing.begin_signing()?;);
        normalized(&block.block.stmts[0]) == normalized(&expected)
            && body.matches("closing . begin_signing ()").count() == 1
            && ordered(
                &body,
                &[
                    "closing . begin_signing () ?",
                    "require_current_role",
                    "NativeRole :: EpochController",
                    "storage_statement_data",
                    "closing . check (self . stage , & sender , exchange) ?",
                    "Body :: BackupSourceClosed",
                    "self . stage . check () ?",
                    ". key . sign",
                    "self . stage . check () ?",
                    "let post = std :: panic :: catch_unwind",
                    "closing . check (self . stage , & sender , exchange)",
                ],
            )
    }

    #[test]
    fn actual_source_closed_fixed_signer_mutations_cannot_bypass_source_or_move_validation_after_key()
     {
        let source = include_str!("../native_enrollment/owner/storage.rs");
        assert!(fixed_signer_guard(source));
        let body =
            normalized(&method(source, "EnrolledStorageStage", "sign_backup_source_closed").block);
        for (old, new) in [
            ("closing . begin_signing () ? ;", ""),
            (
                "closing . begin_signing () ? ;",
                "closing . begin_signing () ? ; closing . begin_signing () ? ;",
            ),
            (
                "closing . check (self . stage , & sender , exchange) ? ;",
                "",
            ),
            ("Body :: BackupSourceClosed", "Body :: CurrentResult"),
            ("self . stage . require_current_role () ? ;", ""),
        ] {
            assert_eq!(body.matches(old).count(), 1);
            assert!(!fixed_signer_guard(&replace_body(
                source,
                "EnrolledStorageStage",
                "sign_backup_source_closed",
                &body.replacen(old, new, 1)
            )));
        }
        let check = "closing . check (self . stage , & sender , exchange) ? ;";
        let moved =
            body.replacen(check, "", 1)
                .replacen("Ok (Message", &format!("{check} Ok (Message"), 1);
        assert!(!fixed_signer_guard(&replace_body(
            source,
            "EnrolledStorageStage",
            "sign_backup_source_closed",
            &moved
        )));
    }

    #[test]
    fn source_closed_key_reducer_refuses_same_borrow_duplicate_failure_panic_and_reborrow() {
        // Deliberately NO SameEnrolledOwner, statement, snapshot or native
        // signer exists here. Only the actual negative reducer is exercised;
        // these empty fixtures cannot pass the real source check.
        for cut in 0..3 {
            let mut state = super::SourceCloseSigningState {
                same: None,
                statement: None,
                exchange: None,
                attempted: false,
                key_attempted: false,
                refused: false,
            };
            let mut content = None;
            {
                let mut loan = super::SourceCloseSigningLoan {
                    state: &mut state,
                    content: &mut content,
                };
                loan.spend().unwrap();
                loan.begin_signing().unwrap();
                match cut {
                    1 => loan.refuse(),
                    2 => {
                        assert!(
                            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                std::panic::panic_any(7_u8)
                            }))
                            .is_err()
                        );
                        loan.refuse();
                    }
                    _ => {}
                }
                assert!(loan.begin_signing().is_err());
            }
            assert!(
                state.attempted && state.key_attempted && state.refused && state.same.is_none()
            );
            let mut loan = super::SourceCloseSigningLoan {
                state: &mut state,
                content: &mut content,
            };
            assert!(loan.spend().is_err());
            assert!(loan.begin_signing().is_err());
        }
        let mut state = super::SourceCloseSigningState {
            same: None,
            statement: None,
            exchange: None,
            attempted: false,
            key_attempted: false,
            refused: false,
        };
        let mut content = None;
        let mut loan = super::SourceCloseSigningLoan {
            state: &mut state,
            content: &mut content,
        };
        assert!(loan.begin_signing().is_err());
        assert!(loan.spend().is_err());
        assert!(loan.begin_signing().is_err());
        assert!(state.attempted && state.key_attempted && state.refused);
        let source = include_str!("source.rs");
        let expected: syn::Block = syn::parse_quote!({
            let spent = std::mem::replace(&mut self.state.key_attempted, true);
            if spent || !self.state.attempted || self.state.refused {
                self.refuse();
                anyhow::bail!("backup_source_close_key_spent");
            }
            Ok(())
        });
        let actual = normalized(&method(source, "SourceCloseSigningLoan", "begin_signing").block);
        assert_eq!(actual, normalized(&expected));
        for (old, new) in [
            (
                "std :: mem :: replace (& mut self . state . key_attempted , true)",
                "false",
            ),
            (
                "spent || ! self . state . attempted || self . state . refused",
                "false",
            ),
        ] {
            assert_eq!(actual.matches(old).count(), 1);
            assert_ne!(actual.replacen(old, new, 1), normalized(&expected));
        }
    }

    fn closed_owner_guard(source: &str) -> bool {
        let expected: syn::Block = syn::parse_quote!({
            let result = (|| {
                ensure!(
                    self.state.attempted
                        && self.state.key_attempted
                        && !self.state.refused
                        && self.content.is_some()
                        && self.state.statement.as_ref() == Some(statement)
                        && self.state.exchange.as_ref() == Some(exchange),
                    "backup_source_close_signer_changed"
                );
                self.state
                    .same
                    .as_mut()
                    .ok_or_else(|| anyhow::anyhow!("backup_source_close_owner_missing"))?
                    .check(stage)
            })();
            if result.is_err() {
                self.refuse();
                stage.refuse_serving();
            }
            result
        });
        normalized(&method(source, "SourceCloseSigningLoan", "check").block)
            == normalized(&expected)
    }

    #[test]
    fn source_closed_actual_owner_and_original_join_cannot_be_replaced_by_data_or_plain_stage_check()
     {
        let source = include_str!("source.rs");
        assert!(closed_owner_guard(source));
        let body = normalized(&method(source, "SourceCloseSigningLoan", "check").block);
        for (old, new) in [
            ("self . state . same . as_mut ()", "replacement . as_mut ()"),
            (
                "self . state . statement . as_ref () == Some (statement)",
                "true",
            ),
            (
                "self . state . exchange . as_ref () == Some (exchange)",
                "true",
            ),
            ("self . content . is_some ()", "true"),
            ("self . state . key_attempted", "true"),
        ] {
            assert_eq!(body.matches(old).count(), 1);
            assert!(!closed_owner_guard(&replace_body(
                source,
                "SourceCloseSigningLoan",
                "check",
                &body.replacen(old, new, 1)
            )));
        }
    }
    #[test]
    fn source_controls_keep_every_production_item_before_the_first_test_boundary() {
        let source = include_str!("source.rs");
        let prefix = syn::parse_file(source.split("#[cfg(test)]").next().unwrap()).unwrap();
        let mut whole = syn::parse_file(source).unwrap();
        whole.items.retain(|item| {
            !matches!(item, syn::Item::Mod(module) if module.attrs.iter().any(|attribute| {
                attribute.path().is_ident("cfg")
                    && attribute.parse_args::<syn::Path>().is_ok_and(|path| path.is_ident("test"))
            }))
        });
        assert_eq!(
            prefix.to_token_stream().to_string(),
            whole.to_token_stream().to_string()
        );
    }
}
