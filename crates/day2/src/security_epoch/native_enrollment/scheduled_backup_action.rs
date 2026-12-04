//! The actual Controller request spans Submit authentication and future source
//! and delivery subloans. No receipt, new stage clock or saved socket replaces
//! this whole native role/request interval. Completion publication stays closed.

use crate::security_epoch::native_clock::NativeAcquisition;
use crate::security_epoch::native_enrollment::{
    EnrolledCurrentRequest, EnrolledProcessRoleOwner, EnrolledRoleStage, EnrolledStorageStage,
    NativeRole,
};
use anyhow::{Result, ensure};
use day2_capabilities::security_epoch::AuthorityScope;

/// Fixed listener resource only. A non-Linux value cannot be constructed.
/// Actual admission still captures the saved Controller request before accept.
pub(in crate::security_epoch::native_enrollment) struct ScheduledBackupSocketListener {
    #[cfg(target_os = "linux")]
    native: super::channel::ScheduledBackupSocketResource,
    #[cfg(not(target_os = "linux"))]
    unavailable: std::convert::Infallible,
    local: std::marker::PhantomData<std::rc::Rc<()>>,
}

/// One nonescaping borrow of the actual pending Hello and SAME original.
/// Only PendingScheduledBackupAction::receive fills this literal, after retaining its
/// real Hello sender. No parsed DATA, parts constructor or native getter.
pub(in crate::security_epoch::native_enrollment) struct ScheduledBackupOfferLoan<'offer> {
    #[cfg(target_os = "linux")]
    pending: &'offer mut super::channel::PendingBackupSubmit,
    #[cfg(not(target_os = "linux"))]
    unavailable: std::convert::Infallible,
    original: &'offer mut crate::security_epoch::native_clock::NativeAcquisition,
    local: std::marker::PhantomData<&'offer mut std::rc::Rc<()>>,
}

impl ScheduledBackupOfferLoan<'_> {
    pub(in crate::security_epoch::native_enrollment) fn check_storage(
        &mut self,
        storage: &mut EnrolledStorageStage<'_, '_>,
    ) -> Result<()> {
        storage.check_storage_acquisition(self.original)
    }

    pub(in crate::security_epoch::native_enrollment) fn identity_data(
        &mut self,
        storage: &mut EnrolledStorageStage<'_, '_>,
    ) -> Result<super::protocol::BackupObserverIdentityData> {
        storage.backup_observer_identity_data(self.original)
    }

    pub(in crate::security_epoch::native_enrollment) fn prepare_data(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> anyhow::Result<super::protocol::backup_handoff::PreparedControllerOfferData> {
        #[cfg(target_os = "linux")]
        {
            self.pending
                .prepare_controller_offer_data(stage, self.original)
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.refuse();
            stage.refuse_serving();
            anyhow::bail!("native_backup_offer_platform_unsupported");
        }
    }

    pub(in crate::security_epoch::native_enrollment) fn retain_data(
        &mut self,
        signed: super::protocol::backup_handoff::SignedControllerOfferData,
        policy: &super::policy::EnrollmentPolicy,
    ) -> anyhow::Result<()> {
        #[cfg(target_os = "linux")]
        {
            self.pending.retain_controller_offer_data(signed, policy)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (signed, policy);
            self.refuse();
            anyhow::bail!("native_backup_offer_platform_unsupported");
        }
    }

    pub(in crate::security_epoch::native_enrollment) fn post_actor(
        &mut self,
    ) -> anyhow::Result<()> {
        #[cfg(target_os = "linux")]
        {
            self.pending.post_controller_offer_sender(self.original)
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.refuse();
            anyhow::bail!("native_backup_offer_platform_unsupported");
        }
    }

    pub(in crate::security_epoch::native_enrollment) fn refuse(&mut self) {
        self.original.refuse();
        #[cfg(target_os = "linux")]
        self.pending.refuse();
    }
}

/// Nonescaping borrow of the genuine admitted requester inside the SAME saved
/// action. Only that action initializes it. Comparisons never grant authority.
pub(in crate::security_epoch) struct ScheduledBackupRequesterLoan<'request> {
    #[cfg(target_os = "linux")]
    requester: &'request mut super::channel::AdmittedScheduledBackupRequest,
    #[cfg(not(target_os = "linux"))]
    unavailable: std::convert::Infallible,
    original: &'request mut NativeAcquisition,
    local: std::marker::PhantomData<&'request mut std::rc::Rc<()>>,
}

impl ScheduledBackupRequesterLoan<'_> {
    pub(in crate::security_epoch) fn send_controller_response_fixed(
        &mut self,
        stage: &mut super::EnrolledRoleStage<'_>,
    ) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            self.requester
                .send_controller_response_fixed(stage, self.original)
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.refuse();
            stage.refuse_serving();
            anyhow::bail!("native_scheduled_backup_platform_unsupported");
        }
    }

    pub(in crate::security_epoch::native_enrollment) fn post_issuer_challenge_actor(
        &mut self,
    ) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            self.requester.check_issuer_challenge_actor(self.original)
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.refuse();
            anyhow::bail!("native_scheduled_backup_platform_unsupported");
        }
    }

    pub(in crate::security_epoch) fn sign_controller_source_fixed(
        &mut self,
        stage: &mut super::EnrolledRoleStage<'_>,
        transfer: &mut crate::security_epoch::native_backup::PendingArchiveTransferState,
    ) -> Result<()> {
        super::owner::sign_scheduled_backup_controller_source(stage, self, transfer)
    }

    pub(in crate::security_epoch::native_enrollment) fn prepare_controller_source_data(
        &mut self,
        stage: &mut super::EnrolledRoleStage<'_>,
        pending: &super::ScheduledBackupPendingData,
        wire: &[u8],
        envelope: [u8; day2_completion_page::FRAME_BYTES],
    ) -> Result<super::protocol::backup_handoff::ControllerSourceDescriptorData> {
        #[cfg(target_os = "linux")]
        {
            self.requester.prepare_controller_source_data(
                stage,
                self.original,
                pending,
                wire,
                envelope,
            )
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (pending, wire, envelope);
            self.refuse();
            stage.refuse_serving();
            anyhow::bail!("native_scheduled_backup_platform_unsupported");
        }
    }

    pub(in crate::security_epoch::native_enrollment) fn retain_controller_source_data(
        &mut self,
        stage: &mut super::EnrolledRoleStage<'_>,
        signed: super::protocol::backup_handoff::SignedControllerSourceData,
        pending_wire: &[u8],
    ) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            self.requester
                .retain_controller_source_data(stage, self.original, signed, pending_wire)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (signed, pending_wire);
            self.refuse();
            stage.refuse_serving();
            anyhow::bail!("native_scheduled_backup_platform_unsupported");
        }
    }

    /// Fixed custody-only continuation on the SAME admitted request/original.
    /// Even a decoded authenticated actor packet is not recipient completion.
    pub(in crate::security_epoch) fn capture_ack_attempt_fixed(
        &mut self,
        stage: &mut super::EnrolledRoleStage<'_>,
    ) -> Result<std::convert::Infallible> {
        #[cfg(target_os = "linux")]
        {
            self.requester
                .capture_ack_attempt_fixed(stage, self.original)
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.refuse();
            stage.refuse_serving();
            anyhow::bail!("native_scheduled_backup_platform_unsupported");
        }
    }

    /// Fixed image continuation from this same source-owned transfer; no
    /// requester, stage, original or socket is returned or reacquired.
    pub(in crate::security_epoch) fn send_capture_fixed(
        &mut self,
        stage: &mut super::EnrolledRoleStage<'_>,
        pending: &super::ScheduledBackupPendingData,
        image: &mut crate::security_epoch::native_backup::PendingImageBorrow<'_>,
        envelope: [u8; day2_completion_page::FRAME_BYTES],
        exclusion: &mut crate::security_epoch::storage_authority::PendingBackupOperationLock,
    ) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            self.requester.send_capture_fixed(
                stage,
                self.original,
                pending,
                image,
                envelope,
                exclusion,
            )
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (pending, image, envelope, exclusion);
            self.refuse();
            stage.refuse_serving();
            anyhow::bail!("native_scheduled_backup_platform_unsupported");
        }
    }

    /// Fixed public Pending exchange only. The caller reborrows actual fields
    /// of its one source-owned transfer; no owner or socket is returned.
    pub(in crate::security_epoch) fn send_page_fixed(
        &mut self,
        stage: &mut super::EnrolledRoleStage<'_>,
        pending: &super::ScheduledBackupPendingData,
        page: &mut crate::security_epoch::native_backup::PendingPageBorrow<'_>,
        envelope: [u8; day2_completion_page::FRAME_BYTES],
    ) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            self.requester
                .send_page_fixed(stage, self.original, pending, page, envelope)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (pending, page, envelope);
            self.refuse();
            stage.refuse_serving();
            anyhow::bail!("native_scheduled_backup_platform_unsupported");
        }
    }

    pub(in crate::security_epoch) fn receive_issuer_challenge_fixed(
        &mut self,
        stage: &mut super::EnrolledRoleStage<'_>,
        pending: &super::ScheduledBackupPendingData,
        envelope: [u8; day2_completion_page::FRAME_BYTES],
    ) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            self.requester
                .receive_issuer_challenge_fixed(stage, self.original, pending, envelope)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (pending, envelope);
            self.refuse();
            stage.refuse_serving();
            anyhow::bail!("native_scheduled_backup_platform_unsupported");
        }
    }

    pub(in crate::security_epoch) fn sign_pending(
        &mut self,
        stage: &mut super::EnrolledRoleStage<'_>,
        transfer: &mut crate::security_epoch::native_backup::PendingArchiveTransferState,
    ) -> Result<()> {
        stage.sign_scheduled_backup_pending(self, transfer)
    }

    pub(in crate::security_epoch) fn check(
        &mut self,
        stage: &mut super::EnrolledRoleStage<'_>,
    ) -> Result<()> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = stage;
            self.refuse();
            anyhow::bail!("native_scheduled_backup_platform_unsupported");
        }
        #[cfg(target_os = "linux")]
        {
            self.requester.check(stage, self.original)
        }
    }

    pub(in crate::security_epoch) fn frozen_intent_data(
        &mut self,
        stage: &mut super::EnrolledRoleStage<'_>,
    ) -> Result<Vec<u8>> {
        self.check(stage)?;
        #[cfg(not(target_os = "linux"))]
        {
            anyhow::bail!("native_scheduled_backup_platform_unsupported");
        }
        #[cfg(target_os = "linux")]
        {
            self.requester.frozen_intent_data(stage, self.original)
        }
    }

    pub(in crate::security_epoch) fn refuse(&mut self) {
        self.original.refuse();
        #[cfg(target_os = "linux")]
        self.requester.refuse();
    }
}

impl ScheduledBackupSocketListener {
    pub(in crate::security_epoch::native_enrollment) fn bind(
        stage: &mut super::EnrolledRoleStage<'_>,
        original: &mut NativeAcquisition,
    ) -> Result<Self> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (stage, original);
            anyhow::bail!("native_scheduled_backup_platform_unsupported");
        }
        #[cfg(target_os = "linux")]
        {
            Ok(Self {
                native: super::channel::ScheduledBackupSocketResource::bind(stage, original)?,
                local: std::marker::PhantomData,
            })
        }
    }

    pub(in crate::security_epoch::native_enrollment) fn admit_action<'controller>(
        &mut self,
        controller: &'controller mut EnrolledProcessRoleOwner,
    ) -> Result<RetainedScheduledBackupAction<'controller>> {
        let pending = capture_scheduled_backup_action(controller)?;
        pending.receive(self)
    }
}

/// Captured once at actual ready Submit entry, before accept/authentication.
/// The role borrow and saved original cannot be independently reused or finished.
pub(in crate::security_epoch) struct PendingScheduledBackupAction<'controller> {
    controller: &'controller mut EnrolledProcessRoleOwner,
    request: EnrolledCurrentRequest,
    original: NativeAcquisition,
    scope: AuthorityScope,
    refused: bool,
    retired: bool,
    transfer_resources: crate::security_epoch::native_backup::PendingTransferResources,
}

/// Retains the actual submitted requester AND its same saved Controller frame.
/// This is not a source loan, archive, handoff completion or upload disposition.
/// Its genuine CREATE input is presently uninhabited; no positive factory exists.
pub(in crate::security_epoch) struct RetainedScheduledBackupAction<'controller> {
    parent: PendingScheduledBackupAction<'controller>,
    #[cfg(target_os = "linux")]
    requester: super::channel::AdmittedScheduledBackupRequest,
    #[cfg(not(target_os = "linux"))]
    unavailable: std::convert::Infallible,
}

/// Inert owning DATA after the actual saved request's final retirement. No
/// native check, socket/source getter, upload permission or revival API exists.
/// Its whole resources move through a later completion CAS without destruction.
pub(in crate::security_epoch) struct RetiredScheduledBackupAction<'controller> {
    _action: RetainedScheduledBackupAction<'controller>,
}

/// The listener's one fixed admission entry calls this BEFORE accept. No role
/// or request is reconstructed from a socket, DTO, observation or filename.
pub(super) fn capture_scheduled_backup_action(
    controller: &mut EnrolledProcessRoleOwner,
) -> Result<PendingScheduledBackupAction<'_>> {
    let mut request = controller.begin_current_request()?;
    let (scope, original) = {
        let mut stage = controller.borrow_current_request(&mut request)?;
        let scope = stage.storage()?.scheduled_backup_root_selection()?.scope;
        stage.check_for(&scope, NativeRole::EpochController)?;
        let original = stage.narrow_io_acquisition(5)?;
        (scope, original)
    };
    let mut pending = PendingScheduledBackupAction {
        controller,
        request,
        original,
        scope,
        refused: false,
        retired: false,
        transfer_resources:
            crate::security_epoch::native_backup::PendingTransferResources::capture_data(),
    };
    pending.check()?;
    Ok(pending)
}

impl<'controller> PendingScheduledBackupAction<'controller> {
    fn check(&mut self) -> Result<()> {
        let result = (|| {
            ensure!(
                !self.refused && !self.retired,
                "scheduled_backup_action_refused"
            );
            self.check_native()
        })();
        if result.is_err() {
            self.refuse();
        }
        result
    }

    // Independent actual native post attempt, even if local refusal was already
    // latched. It must not short-circuit on that local boolean. The genuine
    // saved role/request/original may themselves refuse, which remains terminal.
    fn check_native(&mut self) -> Result<()> {
        let mut stage = self.controller.borrow_current_request(&mut self.request)?;
        stage.check_for(&self.scope, NativeRole::EpochController)?;
        stage.check_serving_acquisition(&mut self.original)
    }

    /// Fixed actual socket/issuer/request admission, never an arbitrary callback
    /// or DATA factory. All steps borrow the SAME saved frame and narrowed view.
    /// Today the last CREATE prerequisite refuses before any source/slot effect.
    pub(super) fn receive(
        mut self,
        listener: &mut ScheduledBackupSocketListener,
    ) -> Result<RetainedScheduledBackupAction<'controller>> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = listener;
            self.refuse();
            anyhow::bail!("native_scheduled_backup_platform_unsupported");
        }
        #[cfg(target_os = "linux")]
        {
            let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.check()?;
                let mut stage = self.controller.borrow_current_request(&mut self.request)?;
                let connection = listener.native.accept(&mut stage, &mut self.original)?;
                let mut pending = connection.capture_submit();
                // Keep the complete partial owner OUTSIDE both catches. A
                // failed Hello/sign/send/Submit cannot drop it before posts.
                let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    pending.prepare_hello(&mut stage, &mut self.original)?;
                    {
                        let mut offer = ScheduledBackupOfferLoan {
                            pending: &mut pending,
                            original: &mut self.original,
                            local: std::marker::PhantomData,
                        };
                        stage.storage()?.sign_backup_controller_offer(&mut offer)?;
                    }
                    pending.prepare_submit(&mut stage, &mut self.original)
                }));
                let posts = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    pending.post_submit_all(&mut stage, &mut self.original)
                }));
                if !matches!(&requested, Ok(Ok(()))) || !matches!(&posts, Ok(Ok(()))) {
                    pending.refuse();
                    stage.refuse_serving();
                    self.original.refuse();
                }
                match crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
                    requested, posts,
                ]) {
                    Err(panic) => std::panic::resume_unwind(panic),
                    Ok(result) => result?,
                }
                let submitted = match pending.finish_checked() {
                    Ok(submitted) => submitted,
                    Err(error) => {
                        stage.refuse_serving();
                        self.original.refuse();
                        return Err(error);
                    }
                };
                let observed = submitted.observe_issuer(&mut stage, &mut self.original)?;
                observed.try_admit_request(&mut stage, &mut self.original)
            }));
            let checked =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check_native()));
            if !matches!(&requested, Ok(Ok(_))) || !matches!(&checked, Ok(Ok(()))) {
                self.refuse();
            }
            let requester = settle(requested, checked)?;
            let mut retained = RetainedScheduledBackupAction {
                parent: self,
                requester,
            };
            retained.check()?;
            Ok(retained)
        }
    }

    fn refuse(&mut self) {
        self.refused = true;
        self.original.refuse();
        self.request.refuse();
        self.transfer_resources.refuse_data();
    }
}

impl Drop for PendingScheduledBackupAction<'_> {
    fn drop(&mut self) {
        // No IO, sampling or fallible work in Drop. The only exception to
        // abandonment is the consuming transition owning this whole value.
        if !self.retired {
            self.refuse();
        }
    }
}

/// Lexical input seal from the SAME retained submitted action. Addresses are
/// compared only; no pointer is dereferenced, exposed or sufficient to create it.
/// Its constructor is private to this actual saved-frame entry.
pub(in crate::security_epoch) struct RootAttemptActionPermit<'parent> {
    parent_refused: &'parent mut bool,
    stage: *const crate::security_epoch::native_enrollment::EnrolledRoleStage<'parent>,
    requester: *const ScheduledBackupRequesterLoan<'parent>,
    original: *const NativeAcquisition,
    intent: day2_capabilities::Digest,
    action: day2_capabilities::Digest,
    transfer_resources: *const crate::security_epoch::native_backup::PendingTransferResources,
}

impl RootAttemptActionPermit<'_> {
    /// Negative continuity of this same borrowed action after the lexical
    /// stage has moved. Never compare the historical stage address again.
    pub(in crate::security_epoch) fn check_retained(&self) -> Result<()> {
        ensure!(
            !*self.parent_refused,
            "backup_attempt_actual_action_refused"
        );
        Ok(())
    }

    pub(in crate::security_epoch) fn require_entry(
        &mut self,
        stage: &crate::security_epoch::native_enrollment::EnrolledRoleStage<'_>,
        requester: &ScheduledBackupRequesterLoan<'_>,
        frozen_intent: &[u8],
        action: &day2_capabilities::Digest,
        transfer_resources: &crate::security_epoch::native_backup::PendingTransferResources,
    ) -> Result<()> {
        let valid = !*self.parent_refused
            && std::ptr::addr_eq(self.stage, std::ptr::from_ref(stage))
            && std::ptr::addr_eq(self.requester, std::ptr::from_ref(requester))
            && std::ptr::addr_eq(self.original, std::ptr::from_ref(&*requester.original))
            && self.intent == day2_capabilities::Digest::new(frozen_intent)
            && self.action == *action;
        let valid = valid
            && std::ptr::addr_eq(
                self.transfer_resources,
                std::ptr::from_ref(transfer_resources),
            );
        if !valid {
            *self.parent_refused = true;
        }
        ensure!(valid, "backup_attempt_actual_action_changed");
        Ok(())
    }
    pub(in crate::security_epoch) fn refuse(&mut self) {
        *self.parent_refused = true;
    }
}

impl RetainedScheduledBackupAction<'_> {
    /// Negative-only reservation. Returns no source/SQL owner or capture
    /// permission. The SAME submitted action, root and original must still be
    /// held through later source admission, capture, transfer and settlement.
    /// Fixed comparison projection under the SAME saved Controller frame and
    /// original. A later source loan must still borrow this whole action; this
    /// digest is not permission and cannot reconstruct or renew its parent.
    pub(in crate::security_epoch) fn source_action_data(
        &mut self,
    ) -> Result<day2_capabilities::Digest> {
        #[cfg(not(target_os = "linux"))]
        {
            self.refuse();
            anyhow::bail!("native_scheduled_backup_platform_unsupported");
        }
        #[cfg(target_os = "linux")]
        {
            let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.parent.check()?;
                let mut stage = self
                    .parent
                    .controller
                    .borrow_current_request(&mut self.parent.request)?;
                self.requester
                    .source_action_data(&mut stage, &mut self.parent.original)
            }));
            let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.parent.check_native()
            }));
            if !matches!(&requested, Ok(Ok(_))) || !matches!(&checked, Ok(Ok(()))) {
                self.refuse();
            }
            settle(requested, checked)
        }
    }

    pub(in crate::security_epoch) fn check(&mut self) -> Result<()> {
        #[cfg(not(target_os = "linux"))]
        {
            self.refuse();
            anyhow::bail!("native_scheduled_backup_platform_unsupported");
        }
        #[cfg(target_os = "linux")]
        {
            let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.parent.check()?;
                let mut stage = self
                    .parent
                    .controller
                    .borrow_current_request(&mut self.parent.request)?;
                self.requester.check(&mut stage, &mut self.parent.original)
            }));
            let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.parent.check_native()
            }));
            if !matches!(&requested, Ok(Ok(()))) || !matches!(&checked, Ok(Ok(()))) {
                self.refuse();
            }
            settle(requested, checked)
        }
    }

    fn refuse(&mut self) {
        #[cfg(target_os = "linux")]
        self.requester.refuse();
        self.parent.refuse();
    }
}

/// Whole actual outer attempt, installed before any capture work. Its negative
/// duty is independent of every child retirement field. No successful disarm,
/// detached marker, native getter or accepting completion exists in this slice.
struct ScheduledBackupCaptureAttempt<'controller, 'input> {
    action: RetainedScheduledBackupAction<'controller>,
    storage: &'input mut crate::security_epoch::bootstrap::ActiveControllerStorageContinuity,
    root: &'input mut crate::security_epoch::bootstrap::KnownScheduledBackupRoot,
    metadata: &'input crate::store::InitialStoreMetadata,
}

impl<'controller> RetainedScheduledBackupAction<'controller> {
    pub(in crate::security_epoch) fn capture_and_handoff(
        self,
        storage: &mut crate::security_epoch::bootstrap::ActiveControllerStorageContinuity,
        root: &mut crate::security_epoch::bootstrap::KnownScheduledBackupRoot,
        metadata: &crate::store::InitialStoreMetadata,
    ) -> Result<RetiredScheduledBackupAction<'controller>> {
        ScheduledBackupCaptureAttempt {
            action: self,
            storage,
            root,
            metadata,
        }
        .capture_fixed()
    }

    /// Final native-only retirement, not capture-ready or handoff completion.
    /// The future fixed source/transfer driver still owes its independent posts
    /// BEFORE this consuming transition and Known publication AFTER success.
    pub(in crate::security_epoch) fn retire(
        mut self,
    ) -> Result<RetiredScheduledBackupAction<'controller>> {
        self.check()?;
        self.parent
            .request
            .retire_scheduled_backup(self.parent.controller, &mut self.parent.original)?;
        // No check, allocation, cleanup or fallible operation follows the last
        // actual sample. The whole requester/socket/frame ownership moves.
        self.parent.retired = true;
        Ok(RetiredScheduledBackupAction { _action: self })
    }
}

impl<'controller> ScheduledBackupCaptureAttempt<'controller, '_> {
    fn capture_fixed(mut self) -> Result<RetiredScheduledBackupAction<'controller>> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (&self.storage, &self.root, self.metadata);
            self.action.refuse();
            anyhow::bail!("native_scheduled_backup_platform_unsupported");
        }
        #[cfg(target_os = "linux")]
        {
            let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.action.parent.check()?;
                // Keep the exact lexical stage in this unmoved local while the
                // callee verifies the input seal; only then may it consume it.
                let mut stage = Some(
                    self.action
                        .parent
                        .controller
                        .borrow_saved_backup_request(&mut self.action.parent.request)?,
                );
                let current = stage
                    .as_mut()
                    .ok_or_else(|| anyhow::anyhow!("backup_attempt_stage_missing"))?;
                let intent = self
                    .action
                    .requester
                    .frozen_intent_data(current, &mut self.action.parent.original)?;
                let action = self
                    .action
                    .requester
                    .source_action_data(current, &mut self.action.parent.original)?;
                // The requester checks above freshly sampled these actual
                // parents. This only joins the SAME saved frame/narrower view;
                // it cannot replace any later native/source/transport post.
                super::owner::check_saved_backup_original_binding(
                    current,
                    &mut self.action.parent.original,
                )?;
                let original = std::ptr::from_ref(&self.action.parent.original);
                let mut requester = ScheduledBackupRequesterLoan {
                    requester: &mut self.action.requester,
                    original: &mut self.action.parent.original,
                    local: std::marker::PhantomData,
                };
                let permit = RootAttemptActionPermit {
                    parent_refused: &mut self.action.parent.refused,
                    stage: std::ptr::from_ref(current),
                    requester: std::ptr::from_ref(&requester),
                    original,
                    intent: day2_capabilities::Digest::new(&intent),
                    action: action.clone(),
                    transfer_resources: std::ptr::from_ref(&self.action.parent.transfer_resources),
                };
                let pending = self.storage.begin_pending_scheduled_capture(
                    &mut stage,
                    &mut requester,
                    &mut *self.root,
                    crate::security_epoch::bootstrap::FrozenBackupAttemptData {
                        intent: &intent,
                        action: &action,
                    },
                    permit,
                    &mut self.action.parent.transfer_resources,
                )?;
                pending.capture_and_handoff(self.metadata)
            }));
            // Even successful intermediate native completion cannot replace this
            // actual saved request's independent requester + native post.
            let checked =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.action.check()));
            if !matches!(&requested, Ok(Ok(_))) || !matches!(&checked, Ok(Ok(()))) {
                self.action.refuse();
                self.storage.refuse();
                self.root.refuse();
            }
            settle(requested, checked).map(|unavailable| match unavailable {})
        }
    }
}

impl Drop for ScheduledBackupCaptureAttempt<'_, '_> {
    fn drop(&mut self) {
        // Memory-only refusal, even after partial child retirement. The whole
        // action/resources stay owned until all entered posts have settled.
        self.action.refuse();
        self.storage.refuse();
        self.root.refuse();
    }
}

impl Drop for RetainedScheduledBackupAction<'_> {
    fn drop(&mut self) {
        if !self.parent.retired {
            self.refuse();
        }
    }
}

// Both computations have ALREADY run, including the independent actual post.
// Preserve the first original error/panic; no foreign formatting or replacement.
fn settle<T>(
    requested: std::thread::Result<Result<T>>,
    checked: std::thread::Result<Result<()>>,
) -> Result<T> {
    match requested {
        Err(payload) => std::panic::resume_unwind(payload),
        Ok(Err(error)) => Err(error),
        Ok(Ok(value)) => match checked {
            Err(payload) => std::panic::resume_unwind(payload),
            Ok(result) => {
                result?;
                Ok(value)
            }
        },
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
    macro_rules! closed {
        ($owner:ty) => {
            assert_not_impl!($owner, Clone);
            assert_not_impl!($owner, Copy);
            assert_not_impl!($owner, Default);
            assert_not_impl!($owner, std::fmt::Debug);
            assert_not_impl!($owner, Send);
            assert_not_impl!($owner, Sync);
            assert_not_impl!($owner, serde::Serialize);
            assert_not_impl!($owner, serde::Deserialize<'static>);
            assert_not_impl!($owner, rustix::fd::AsFd);
            assert_not_impl!($owner, std::os::fd::AsRawFd);
            assert_not_impl!($owner, std::ops::Deref);
        };
    }
    closed!(PendingScheduledBackupAction<'static>);
    closed!(RetainedScheduledBackupAction<'static>);
    closed!(ScheduledBackupCaptureAttempt<'static, 'static>);
    closed!(RetiredScheduledBackupAction<'static>);
    closed!(RootAttemptActionPermit<'static>);
    closed!(ScheduledBackupRequesterLoan<'static>);
    closed!(ScheduledBackupOfferLoan<'static>);
    closed!(ScheduledBackupSocketListener);
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn actual_outer_settlement_preserves_first_owned_error_or_panic_after_independent_post() {
        let original = anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
        let address = original.downcast_ref::<std::io::Error>().unwrap() as *const _ as usize;
        let retained = settle::<()>(
            Ok(Err(original)),
            Ok(Err(anyhow::anyhow!("later post refusal"))),
        )
        .unwrap_err();
        assert_eq!(
            retained.downcast_ref::<std::io::Error>().unwrap() as *const _ as usize,
            address
        );
        assert!(settle(Ok(Ok(())), Ok(Err(anyhow::anyhow!("post refusal")))).is_err());
        let raised =
            std::panic::catch_unwind(|| settle::<()>(Err(Box::new(41_u8)), Err(Box::new(42_u8))));
        assert_eq!(*raised.unwrap_err().downcast::<u8>().unwrap(), 41);
    }
}

#[cfg(test)]
mod requester_loan_source_tests {
    use quote::ToTokens;
    use syn::visit::Visit;

    fn factories(source: &str) -> Vec<(Option<String>, Option<String>, syn::ExprStruct)> {
        #[derive(Default)]
        struct Found {
            owner: Option<String>,
            method: Option<String>,
            values: Vec<(Option<String>, Option<String>, syn::ExprStruct)>,
        }
        impl<'ast> Visit<'ast> for Found {
            fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
                if item.attrs.iter().any(|a| matches!(&a.meta,syn::Meta::List(m) if m.path.is_ident("cfg") && m.tokens.to_string()=="test")) { return; }
                syn::visit::visit_item_mod(self, item);
            }
            fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
                let old = self
                    .owner
                    .replace(item.self_ty.to_token_stream().to_string());
                syn::visit::visit_item_impl(self, item);
                self.owner = old;
            }
            fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
                let old = self.method.replace(item.sig.ident.to_string());
                syn::visit::visit_impl_item_fn(self, item);
                self.method = old;
            }
            fn visit_expr_struct(&mut self, item: &'ast syn::ExprStruct) {
                if item.path.is_ident("ScheduledBackupRequesterLoan") {
                    self.values
                        .push((self.owner.clone(), self.method.clone(), item.clone()));
                }
                syn::visit::visit_expr_struct(self, item);
            }
        }
        let mut found = Found::default();
        found.visit_file(&syn::parse_file(source).unwrap());
        found.values
    }

    fn actual_factory(source: &str) -> bool {
        let values = factories(source);
        if values.len() != 1 {
            return false;
        }
        let (owner, method, value) = &values[0];
        let expected: syn::ExprStruct = syn::parse_quote!(ScheduledBackupRequesterLoan {
            requester: &mut self.action.requester,
            original: &mut self.action.parent.original,
            local: std::marker::PhantomData,
        });
        owner.as_deref() == Some("ScheduledBackupCaptureAttempt < 'controller , '_ >")
            && method.as_deref() == Some("capture_fixed")
            && value.to_token_stream().to_string() == expected.to_token_stream().to_string()
    }

    #[test]
    fn real_requester_loan_borrows_the_saved_original_and_has_only_the_whole_action_factory() {
        let source = include_str!("scheduled_backup_action.rs");
        assert!(actual_factory(source));
        for (old, new) in [
            ("requester: &mut self.action.requester", "requester: other"),
            (
                "original: &mut self.action.parent.original",
                "original: &mut other",
            ),
        ] {
            assert_eq!(
                source
                    .split("#[cfg(test)]\nmod requester_loan_source_tests")
                    .next()
                    .unwrap()
                    .matches(old)
                    .count(),
                1
            );
            assert!(!actual_factory(&source.replacen(old, new, 1)));
        }
        let extra = format!(
            "{source} fn forged() {{ScheduledBackupRequesterLoan {{requester:other,original:other,local:std::marker::PhantomData}};}}"
        );
        assert!(!actual_factory(&extra));
    }

    // Normalize only optional outer call-argument trailing separators. Tuple
    // arguments, operands, order, attributes and every other token remain exact.
    fn forwarding_body_tokens(block: &syn::Block) -> String {
        fn calls(block: &mut syn::Block) {
            for statement in &mut block.stmts {
                let syn::Stmt::Expr(expression, _) = statement else {
                    continue;
                };
                match expression {
                    syn::Expr::Block(value) => calls(&mut value.block),
                    syn::Expr::Call(value) => {
                        value.args = std::mem::take(&mut value.args).into_iter().collect();
                    }
                    syn::Expr::MethodCall(value) => {
                        value.args = std::mem::take(&mut value.args).into_iter().collect();
                    }
                    _ => (),
                }
            }
        }
        let mut block = block.clone();
        calls(&mut block);
        block.to_token_stream().to_string()
    }

    #[test]
    fn forwarding_call_layout_never_erases_tuple_arguments_operands_or_order() {
        // Strings keep the intentionally different syntax intact under the
        // native source formatter. Both call AST branches must do real work.
        for (plain, trailing) in [
            ("{self.f((a,),b);}", "{self.f((a,),b,);}"),
            ("{f((a,),b);}", "{f((a,),b,);}"),
        ] {
            let plain: syn::Block = syn::parse_str(plain).unwrap();
            let trailing: syn::Block = syn::parse_str(trailing).unwrap();
            assert_ne!(
                plain.to_token_stream().to_string(),
                trailing.to_token_stream().to_string()
            );
            assert_eq!(
                forwarding_body_tokens(&plain),
                forwarding_body_tokens(&trailing)
            );
        }
        let expected: syn::Block = syn::parse_str("{self.f((a,),b);}").unwrap();
        for changed in [
            "{self.f((a),b);}",
            "{self.f(b,(a,));}",
            "{self.g((a,),b);}",
            "{self.f((a,),b,c);}",
            "{#[cfg(target_os=\"linux\")] {self.f((a,),b);}}",
        ] {
            let changed: syn::Block = syn::parse_str(changed).unwrap();
            assert_ne!(
                forwarding_body_tokens(&expected),
                forwarding_body_tokens(&changed)
            );
        }
    }

    fn forwarded_bodies(source: &str) -> bool {
        let file = syn::parse_file(source).unwrap();
        let methods = file
            .items
            .iter()
            .filter_map(|item| match item {
                syn::Item::Impl(i)
                    if i.self_ty.to_token_stream().to_string()
                        == "ScheduledBackupRequesterLoan < '_ >" =>
                {
                    Some(i)
                }
                _ => None,
            })
            .flat_map(|i| i.items.iter())
            .filter_map(|m| match m {
                syn::ImplItem::Fn(f) => Some(f),
                _ => None,
            })
            .collect::<Vec<_>>();
        if methods
            .iter()
            .map(|method| method.sig.ident.to_string())
            .collect::<Vec<_>>()
            != [
                "send_controller_response_fixed",
                "post_issuer_challenge_actor",
                "sign_controller_source_fixed",
                "prepare_controller_source_data",
                "retain_controller_source_data",
                "capture_ack_attempt_fixed",
                "send_capture_fixed",
                "send_page_fixed",
                "receive_issuer_challenge_fixed",
                "sign_pending",
                "check",
                "frozen_intent_data",
                "refuse",
            ]
        {
            return false;
        }
        let controller_response: syn::Block = syn::parse_quote!({
            #[cfg(target_os = "linux")]
            {
                self.requester
                    .send_controller_response_fixed(stage, self.original)
            }
            #[cfg(not(target_os = "linux"))]
            {
                self.refuse();
                stage.refuse_serving();
                anyhow::bail!("native_scheduled_backup_platform_unsupported");
            }
        });
        let issuer_actor: syn::Block = syn::parse_quote!({
            #[cfg(target_os = "linux")]
            {
                self.requester.check_issuer_challenge_actor(self.original)
            }
            #[cfg(not(target_os = "linux"))]
            {
                self.refuse();
                anyhow::bail!("native_scheduled_backup_platform_unsupported");
            }
        });
        let controller_signing: syn::Block = syn::parse_quote!({
            super::owner::sign_scheduled_backup_controller_source(stage, self, transfer)
        });
        let prepare_source: syn::Block = syn::parse_quote!({
            #[cfg(target_os = "linux")]
            {
                self.requester.prepare_controller_source_data(
                    stage,
                    self.original,
                    pending,
                    wire,
                    envelope,
                )
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (pending, wire, envelope);
                self.refuse();
                stage.refuse_serving();
                anyhow::bail!("native_scheduled_backup_platform_unsupported");
            }
        });
        let retain_source: syn::Block = syn::parse_quote!({
            #[cfg(target_os = "linux")]
            {
                self.requester.retain_controller_source_data(
                    stage,
                    self.original,
                    signed,
                    pending_wire,
                )
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (signed, pending_wire);
                self.refuse();
                stage.refuse_serving();
                anyhow::bail!("native_scheduled_backup_platform_unsupported");
            }
        });
        let mut ack_signature: syn::Signature = syn::parse_quote!(
            fn capture_ack_attempt_fixed(&mut self, stage: &mut super::EnrolledRoleStage<'_>)
                -> Result<std::convert::Infallible>
        );
        let Some(actual_ack) = methods
            .iter()
            .find(|method| method.sig.ident == "capture_ack_attempt_fixed")
        else {
            return false;
        };
        let mut actual_ack_signature = actual_ack.sig.clone();
        actual_ack_signature.inputs = actual_ack_signature.inputs.into_iter().collect();
        ack_signature.inputs = ack_signature.inputs.into_iter().collect();
        if actual_ack_signature.to_token_stream().to_string()
            != ack_signature.to_token_stream().to_string()
        {
            return false;
        }
        let ack: syn::Block = syn::parse_quote!({
            #[cfg(target_os = "linux")]
            {
                self.requester
                    .capture_ack_attempt_fixed(stage, self.original)
            }
            #[cfg(not(target_os = "linux"))]
            {
                self.refuse();
                stage.refuse_serving();
                anyhow::bail!("native_scheduled_backup_platform_unsupported");
            }
        });
        let image: syn::Block = syn::parse_quote!({
            #[cfg(target_os = "linux")]
            {
                self.requester.send_capture_fixed(
                    stage,
                    self.original,
                    pending,
                    image,
                    envelope,
                    exclusion,
                )
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (pending, image, envelope, exclusion);
                self.refuse();
                stage.refuse_serving();
                anyhow::bail!("native_scheduled_backup_platform_unsupported");
            }
        });
        let pending: syn::Block = syn::parse_quote!({
            #[cfg(target_os = "linux")]
            {
                self.requester
                    .send_page_fixed(stage, self.original, pending, page, envelope)
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (pending, page, envelope);
                self.refuse();
                stage.refuse_serving();
                anyhow::bail!("native_scheduled_backup_platform_unsupported");
            }
        });
        let issuer_challenge: syn::Block = syn::parse_quote!({
            #[cfg(target_os = "linux")]
            {
                self.requester.receive_issuer_challenge_fixed(
                    stage,
                    self.original,
                    pending,
                    envelope,
                )
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (pending, envelope);
                self.refuse();
                stage.refuse_serving();
                anyhow::bail!("native_scheduled_backup_platform_unsupported");
            }
        });
        let signing: syn::Block =
            syn::parse_quote!({ stage.sign_scheduled_backup_pending(self, transfer) });
        let check: syn::Block = syn::parse_quote!({
            #[cfg(not(target_os = "linux"))]
            {
                let _ = stage;
                self.refuse();
                anyhow::bail!("native_scheduled_backup_platform_unsupported");
            }
            #[cfg(target_os = "linux")]
            {
                self.requester.check(stage, self.original)
            }
        });
        let frozen: syn::Block = syn::parse_quote!({
            self.check(stage)?;
            #[cfg(not(target_os = "linux"))]
            {
                anyhow::bail!("native_scheduled_backup_platform_unsupported");
            }
            #[cfg(target_os = "linux")]
            {
                self.requester.frozen_intent_data(stage, self.original)
            }
        });
        let refuse: syn::Block = syn::parse_quote!({
            self.original.refuse();
            #[cfg(target_os = "linux")]
            self.requester.refuse();
        });
        [
            ("send_controller_response_fixed", controller_response),
            ("post_issuer_challenge_actor", issuer_actor),
            ("sign_controller_source_fixed", controller_signing),
            ("prepare_controller_source_data", prepare_source),
            ("retain_controller_source_data", retain_source),
            ("capture_ack_attempt_fixed", ack),
            ("send_capture_fixed", image),
            ("send_page_fixed", pending),
            ("receive_issuer_challenge_fixed", issuer_challenge),
            ("sign_pending", signing),
            ("check", check),
            ("frozen_intent_data", frozen),
            ("refuse", refuse),
        ]
        .into_iter()
        .all(|(name, expected)| {
            methods
                .iter()
                .find(|method| method.sig.ident == name)
                .is_some_and(|actual| {
                    forwarding_body_tokens(&actual.block) == forwarding_body_tokens(&expected)
                })
        })
    }

    #[test]
    fn actual_loan_forwards_the_same_original_and_refuses_both_native_owners_without_a_new_clock() {
        let source = include_str!("scheduled_backup_action.rs");
        assert!(forwarded_bodies(source));
        let parsed = syn::parse_file(source)
            .unwrap()
            .to_token_stream()
            .to_string();
        for (old, new) in [
            (
                "self.requester.send_controller_response_fixed(stage,self.original)",
                "Ok(())",
            ),
            (
                "self.requester.send_controller_response_fixed(stage,self.original)",
                "self.requester.send_controller_response_fixed(stage,other)",
            ),
            (
                "self.requester.check_issuer_challenge_actor(self.original)",
                "Ok(())",
            ),
            (
                "self.requester.check_issuer_challenge_actor(self.original)",
                "self.requester.check_issuer_challenge_actor(other)",
            ),
            (
                "super::owner::sign_scheduled_backup_controller_source(stage,self,transfer)",
                "Ok(())",
            ),
            (
                "super::owner::sign_scheduled_backup_controller_source(stage,self,transfer)",
                "super::owner::sign_scheduled_backup_controller_source(stage,other,transfer)",
            ),
            (
                "self.requester.prepare_controller_source_data(stage,self.original,pending,wire,envelope,)",
                "Ok(forged())",
            ),
            (
                "self.requester.prepare_controller_source_data(stage,self.original,pending,wire,envelope,)",
                "self.requester.prepare_controller_source_data(stage,other,pending,wire,envelope,)",
            ),
            (
                "self.requester.retain_controller_source_data(stage,self.original,signed,pending_wire)",
                "Ok(())",
            ),
            (
                "self.requester.retain_controller_source_data(stage,self.original,signed,pending_wire)",
                "self.requester.retain_controller_source_data(stage,other,signed,pending_wire)",
            ),
            (
                "self.requester.receive_issuer_challenge_fixed(stage,self.original,pending,envelope)",
                "Ok(())",
            ),
            (
                "self.requester.receive_issuer_challenge_fixed(stage,self.original,pending,envelope)",
                "self.requester.receive_issuer_challenge_fixed(stage,other,pending,envelope)",
            ),
            (
                "self.requester.capture_ack_attempt_fixed(stage,self.original)",
                "Ok(forged())",
            ),
            (
                "self.requester.capture_ack_attempt_fixed(stage,self.original)",
                "self.requester.capture_ack_attempt_fixed(stage,other)",
            ),
            ("self.requester.check(stage,self.original)", "Ok(())"),
            (
                "self.requester.frozen_intent_data(stage,self.original)",
                "Ok(Vec::new())",
            ),
            ("self.original.refuse();", "();"),
            ("self.requester.refuse();", "();"),
        ] {
            let tokens: proc_macro2::TokenStream = old.parse().unwrap();
            let old = tokens.to_string();
            // There are other real parent refusal methods in this source. The
            // mutation is applied to the selected loan impl alone.
            let mut file = syn::parse_file(&parsed).unwrap();
            let i = file
                .items
                .iter_mut()
                .find_map(|item| match item {
                    syn::Item::Impl(i)
                        if i.self_ty.to_token_stream().to_string()
                            == "ScheduledBackupRequesterLoan < '_ >" =>
                    {
                        Some(i)
                    }
                    _ => None,
                })
                .unwrap();
            let original = i.to_token_stream().to_string();
            assert_eq!(original.matches(&old).count(), 1);
            *i = syn::parse_str(&original.replacen(&old, new, 1)).unwrap();
            assert!(!forwarded_bodies(&file.to_token_stream().to_string()));
        }
    }

    #[test]
    fn ack_loan_cannot_gain_a_success_type_nonlinux_success_or_authority_getter() {
        let source = include_str!("scheduled_backup_action.rs");
        assert!(forwarded_bodies(source));
        for change in 0..3 {
            let mut file = syn::parse_file(source).unwrap();
            let implementation = file
                .items
                .iter_mut()
                .find_map(|item| match item {
                    syn::Item::Impl(i)
                        if i.self_ty.to_token_stream().to_string()
                            == "ScheduledBackupRequesterLoan < '_ >" =>
                    {
                        Some(i)
                    }
                    _ => None,
                })
                .unwrap();
            let ack = implementation
                .items
                .iter_mut()
                .find_map(|item| match item {
                    syn::ImplItem::Fn(f) if f.sig.ident == "capture_ack_attempt_fixed" => Some(f),
                    _ => None,
                })
                .unwrap();
            if change == 0 {
                ack.sig.output = syn::parse_quote!(-> Result<()>);
            } else if change == 1 {
                let before = "anyhow :: bail ! (\"native_scheduled_backup_platform_unsupported\")";
                let body = ack.block.to_token_stream().to_string();
                assert_eq!(body.matches(before).count(), 1);
                ack.block = syn::parse_str(&body.replacen(before, "Ok(forged())", 1)).unwrap();
            } else {
                implementation.items.push(syn::parse_quote!(
                    fn authority_getter(&mut self) -> &mut NativeAcquisition {
                        self.original
                    }
                ));
            }
            assert!(
                !forwarded_bodies(&file.to_token_stream().to_string()),
                "ACK boundary mutation {change} survived"
            );
        }
    }

    #[test]
    fn unconditional_requester_methods_have_no_authority_getter_or_successful_nonlinux_supplier() {
        let file = syn::parse_file(include_str!("scheduled_backup_action.rs")).unwrap();
        let definition = file
            .items
            .iter()
            .find_map(|item| match item {
                syn::Item::Struct(s) if s.ident == "ScheduledBackupRequesterLoan" => Some(s),
                _ => None,
            })
            .unwrap();
        assert!(definition.attrs.iter().all(|a| a.path().is_ident("doc")));
        assert!(
            definition
                .fields
                .iter()
                .all(|f| matches!(f.vis, syn::Visibility::Inherited))
        );
        let original = definition
            .fields
            .iter()
            .find(|f| f.ident.as_ref().is_some_and(|n| n == "original"))
            .unwrap();
        assert_eq!(
            original.ty.to_token_stream().to_string(),
            "& 'request mut NativeAcquisition"
        );
        let unavailable = definition
            .fields
            .iter()
            .find(|f| f.ident.as_ref().is_some_and(|n| n == "unavailable"))
            .unwrap();
        assert_eq!(
            unavailable.ty.to_token_stream().to_string(),
            "std :: convert :: Infallible"
        );
        let implementation = file
            .items
            .iter()
            .find_map(|item| match item {
                syn::Item::Impl(i)
                    if i.self_ty.to_token_stream().to_string()
                        == "ScheduledBackupRequesterLoan < '_ >" =>
                {
                    Some(i)
                }
                _ => None,
            })
            .unwrap();
        assert!(implementation.attrs.is_empty());
        let mut names = Vec::new();
        for item in &implementation.items {
            let syn::ImplItem::Fn(method) = item else {
                panic!("fixed methods only")
            };
            assert!(method.attrs.iter().all(|a| a.path().is_ident("doc")));
            names.push(method.sig.ident.to_string());
            assert!(method.sig.generics.params.is_empty());
        }
        assert_eq!(
            names,
            [
                "send_controller_response_fixed",
                "post_issuer_challenge_actor",
                "sign_controller_source_fixed",
                "prepare_controller_source_data",
                "retain_controller_source_data",
                "capture_ack_attempt_fixed",
                "send_capture_fixed",
                "send_page_fixed",
                "receive_issuer_challenge_fixed",
                "sign_pending",
                "check",
                "frozen_intent_data",
                "refuse"
            ]
        );
    }
}

/// Parser DATA for actual-source controls only. This recognizes the exact two
/// platform blocks and a closed unsupported branch, never a native permission.
#[cfg(test)]
pub(in crate::security_epoch) fn linux_source_body(
    method: &syn::ImplItemFn,
) -> Option<&syn::Block> {
    use quote::ToTokens;
    if method.block.stmts.len() != 2 {
        return None;
    }
    let [
        syn::Stmt::Expr(syn::Expr::Block(no), None),
        syn::Stmt::Expr(syn::Expr::Block(yes), None),
    ] = method.block.stmts.as_slice()
    else {
        return None;
    };
    let attribute = |block: &syn::ExprBlock, expected: &str| {
        block.label.is_none()
            && block.attrs.len() == 1
            && block.attrs[0].meta.to_token_stream().to_string() == expected
    };
    if !attribute(no, r#"cfg (not (target_os = "linux"))"#)
        || !attribute(yes, r#"cfg (target_os = "linux")"#)
    {
        return None;
    }
    let closed: [syn::Block; 3] = [
        syn::parse_quote!({
            self.refuse();
            anyhow::bail!("native_scheduled_backup_platform_unsupported");
        }),
        syn::parse_quote!({
            let _ = listener;
            self.refuse();
            anyhow::bail!("native_scheduled_backup_platform_unsupported");
        }),
        syn::parse_quote!({
            let _ = (&self.storage, &self.root, self.metadata);
            self.action.refuse();
            anyhow::bail!("native_scheduled_backup_platform_unsupported");
        }),
    ];
    if !closed
        .iter()
        .any(|b| b.to_token_stream().to_string() == no.block.to_token_stream().to_string())
    {
        return None;
    }
    Some(&yes.block)
}

#[cfg(test)]
pub(in crate::security_epoch) fn linux_source_body_mut(
    method: &mut syn::ImplItemFn,
) -> Option<&mut syn::Block> {
    linux_source_body(method)?;
    let syn::Stmt::Expr(syn::Expr::Block(yes), None) = &mut method.block.stmts[1] else {
        return None;
    };
    Some(&mut yes.block)
}

#[cfg(test)]
mod platform_topology_tests {
    use super::{linux_source_body, linux_source_body_mut};
    use quote::ToTokens;

    #[test]
    fn native_source_controls_require_the_exact_refusing_other_platform_lane() {
        let file = syn::parse_file(include_str!("scheduled_backup_action.rs")).unwrap();
        let method = file
            .items
            .iter()
            .find_map(|item| match item {
                syn::Item::Impl(i)
                    if i.self_ty.to_token_stream().to_string()
                        == "RetainedScheduledBackupAction < '_ >" =>
                {
                    i.items.iter().find_map(|item| match item {
                        syn::ImplItem::Fn(f) if f.sig.ident == "check" => Some(f.clone()),
                        _ => None,
                    })
                }
                _ => None,
            })
            .unwrap();
        assert!(linux_source_body(&method).is_some());
        let mut changed = method.clone();
        let syn::Stmt::Expr(syn::Expr::Block(no), None) = &mut changed.block.stmts[0] else {
            unreachable!()
        };
        no.block = syn::parse_quote!({ Ok(()) });
        assert!(linux_source_body(&changed).is_none());
        let mut changed = method.clone();
        let syn::Stmt::Expr(syn::Expr::Block(yes), None) = &mut changed.block.stmts[1] else {
            unreachable!()
        };
        yes.attrs.clear();
        assert!(linux_source_body(&changed).is_none());
        let mut changed = method.clone();
        changed
            .block
            .stmts
            .insert(0, syn::parse_quote!(unrelated()?;));
        assert!(linux_source_body(&changed).is_none());
        let mut changed = method.clone();
        changed.block.stmts.push(syn::parse_quote!(unrelated()?;));
        assert!(linux_source_body(&changed).is_none());
        let mut changed = method.clone();
        changed.block.stmts.swap(0, 1);
        assert!(linux_source_body(&changed).is_none());
        let mut edited = method.clone();
        let actual = linux_source_body_mut(&mut edited).unwrap();
        actual.stmts.clear();
        assert!(linux_source_body(&edited).unwrap().stmts.is_empty());
        // The parser lends only the chosen AST block. The old semantic guard
        // still rejects this deletion; no production callback/owner is lent.
        assert!(!linux_source_body(&method).unwrap().stmts.is_empty());
    }
}
