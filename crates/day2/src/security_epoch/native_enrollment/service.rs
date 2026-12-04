use super::issuer_costs::{Costs, Operation, Recorder, Subject};
use crate::security_epoch::native_clock::{NativeAcquisition, PendingNativeNarrow};
use crate::security_epoch::native_enrollment::{
    NativeRole,
    birth::{self, IssuerOwner},
    channel::Channel,
    policy::{EnrollmentPolicy, decode_key},
    process::{
        MessageProcess, SelfSnapshot,
        backup_anchor::{ForwardedJobAnchors, PendingJobSender},
        pidfs_data,
    },
    protocol::{self, Packet, ProcessData, SignedStage, StageData, backup_handoff},
    runtime::{self, RuntimeBinding},
};
use crate::security_epoch::scheduled_backup::requester;
use anyhow::{Context, Result, ensure};
use rustix::{event::PollFlags, net};
use std::{collections::BTreeMap, fs::File, io::IoSliceMut, os::fd::AsFd, rc::Rc};

/// SAME whole greeting custody moved beside the issuer native attempt.
/// No fields, DTO constructor, signer, socket getter or accepting result escape.
pub(super) struct CourierAttempt {
    socket: Option<Rc<File>>,
    greeting_attempted: bool,
    greeting_receive: net::PidfdReceiveAttempt,
    greeting_packet: Option<net::ReceivedPidfdTransferPacket>,
    greeting_wire: [u8; backup_handoff::MAX_DATA_BYTES],
    greeting: Option<backup_handoff::CourierRequestData>,
    greeting_pidfs: Option<protocol::PidfsComparisonData>,
    greeting_sender: Option<PendingJobSender>,
    preparation_attempted: bool,
    preparation_parent: Option<super::owner::BackupSubmitOriginal>,
    preparation_narrow: PendingNativeNarrow,
    preparation_child: Option<NativeAcquisition>,
    preparation_child_guard: Option<super::owner::BackupSubmitOriginal>,
    preparation_nonce: Option<day2_capabilities::Digest>,
    preparation_data: Option<backup_handoff::CourierReadyData>,
    ready_signing_attempted: bool,
    ready_statement: Option<backup_handoff::SignedCourierReadyData>,
    ready_signature: Option<String>,
    ready_wire: Option<Vec<u8>>,
    capture_attempted: bool,
    capture_receive: net::PidfdReceiveAttempt,
    capture_packet: Option<net::ReceivedPidfdTransferPacket>,
    // Reserved custody only. The unavailable ready producer cannot enter a
    // FourRights wait or inspect private image/page inputs in this component.
    _capture_wire: [u8; backup_handoff::MAX_CAPTURE_BYTES],
    capture_sender: Option<PendingJobSender>,
    copy_attempted: bool,
    copy_context_checked: bool,
    copy_anchors: Option<ForwardedJobAnchors>,
    copy_intent: Option<String>,
    copy_key: Option<String>,
    copy_controller: Option<ProcessData>,
    copy_runtime: Option<RuntimeBinding>,
    copy_endpoint: Option<File>,
    copy_endpoint_root: Option<File>,
    copy_endpoint_cookie: Option<u64>,
    copy_exclusion: Option<File>,
    copy_source_page: Option<File>,
    copy_source_envelope: Option<backup_handoff::EnvelopeData>,
    copy_packet_data: Option<backup_handoff::CapturePacketData>,
    copy_expected_image: Option<day2_capabilities::Digest>,
    copy_reader: Option<crate::security_epoch::native_backup::ReceivedContainerData>,
    copy_validated: Option<
        std::result::Result<
            crate::security_epoch::native_backup::ValidatedContainerData,
            crate::security_epoch::native_backup::ReceivedContainerData,
        >,
    >,
    copy_binding: Option<day2_completion_page::Binding>,
    copy_page_attempted: bool,
    #[cfg(all(target_arch = "x86_64", target_has_atomic = "8"))]
    copy_page: Option<day2_completion_page::FreshPage>,
    #[cfg(all(target_arch = "x86_64", target_has_atomic = "8"))]
    copy_source_received: Option<day2_completion_page::ReceivedData>,
    copy_page_envelope: Option<backup_handoff::EnvelopeData>,
    copy_signing_attempted: bool,
    copy_comparison: Option<backup_handoff::SignedRecipientData>,
    copy_comparison_signature: Option<String>,
    copy_introduction_nonce: Option<day2_capabilities::Digest>,
    copy_introduction: Option<backup_handoff::SignedIssuerControllerChallengeData>,
    copy_introduction_signature: Option<String>,
    copy_introduction_wire: Option<Vec<u8>>,
}

impl CourierAttempt {
    pub(super) fn empty() -> Self {
        Self {
            socket: None,
            greeting_attempted: false,
            greeting_receive: net::PidfdReceiveAttempt::new(),
            greeting_packet: None,
            greeting_wire: [0; backup_handoff::MAX_DATA_BYTES],
            greeting: None,
            greeting_pidfs: None,
            greeting_sender: None,
            preparation_attempted: false,
            preparation_parent: None,
            preparation_narrow: PendingNativeNarrow::empty(),
            preparation_child: None,
            preparation_child_guard: None,
            preparation_nonce: None,
            preparation_data: None,
            ready_signing_attempted: false,
            ready_statement: None,
            ready_signature: None,
            ready_wire: None,
            capture_attempted: false,
            capture_receive: net::PidfdReceiveAttempt::new(),
            capture_packet: None,
            _capture_wire: [0; backup_handoff::MAX_CAPTURE_BYTES],
            capture_sender: None,
            copy_attempted: false,
            copy_context_checked: false,
            copy_anchors: None,
            copy_intent: None,
            copy_key: None,
            copy_controller: None,
            copy_runtime: None,
            copy_endpoint: None,
            copy_endpoint_root: None,
            copy_endpoint_cookie: None,
            copy_exclusion: None,
            copy_source_page: None,
            copy_source_envelope: None,
            copy_packet_data: None,
            copy_expected_image: None,
            copy_reader: None,
            copy_validated: None,
            copy_binding: None,
            copy_page_attempted: false,
            #[cfg(all(target_arch = "x86_64", target_has_atomic = "8"))]
            copy_page: None,
            #[cfg(all(target_arch = "x86_64", target_has_atomic = "8"))]
            copy_source_received: None,
            copy_page_envelope: None,
            copy_signing_attempted: false,
            copy_comparison: None,
            copy_comparison_signature: None,
            copy_introduction_nonce: None,
            copy_introduction: None,
            copy_introduction_signature: None,
            copy_introduction_wire: None,
        }
    }

    /// Custody only, installed by the actual root after its successful accept.
    /// This neither accepts request DATA nor returns a socket/native witness.
    pub(super) fn capture_socket(&mut self, socket: Rc<File>) -> Result<()> {
        ensure!(
            self.socket.is_none()
                && self.greeting_sender.is_none()
                && self.capture_sender.is_none()
                && !self.greeting_attempted
                && !self.preparation_attempted
                && !self.ready_signing_attempted
                && !self.capture_attempted,
            "native_issuer_courier_socket_occupied"
        );
        self.socket = Some(socket);
        let socket = self
            .socket
            .as_ref()
            .expect("installed actual courier socket");
        self.greeting_sender = Some(PendingJobSender::capture(Rc::clone(socket)));
        self.capture_sender = Some(PendingJobSender::capture(Rc::clone(socket)));
        Ok(())
    }

    pub(super) fn serve_closed(
        &mut self,
        issuer: &mut IssuerOwner,
        state: &mut IssuerState,
        native: &mut IssuerConnectionAttempt,
        original: &mut Option<NativeAcquisition>,
        costs: &Costs,
    ) -> Result<std::convert::Infallible> {
        let original = original
            .as_mut()
            .context("native_issuer_request_not_entered")?;
        let socket = self
            .socket
            .as_ref()
            .context("native_issuer_socket_missing")?;
        let selected = issuer
            .policy
            .scheduled_backup
            .as_ref()
            .context("native_issuer_courier_disabled")?;
        ensure!(
            !std::mem::replace(&mut self.greeting_attempted, true),
            "native_issuer_courier_greeting_spent"
        );
        super::channel::wait(socket, PollFlags::IN, original)?;
        original.remaining()?;
        self.greeting_receive.receive_once(
            &**socket,
            &mut [IoSliceMut::new(&mut self.greeting_wire)],
            net::PidfdReceiveProfile::NoRights,
        )?;
        self.greeting_packet = self.greeting_receive.take_validated_data();
        let packet = match self.greeting_packet.as_ref() {
            Some(net::ReceivedPidfdTransferPacket::NoRights(packet)) => packet,
            _ => anyhow::bail!("native_issuer_courier_greeting_profile"),
        };
        self.greeting_pidfs = Some(pidfs_data(packet.process.as_fd(), original)?);
        ensure!(
            packet.bytes > 0 && packet.bytes <= self.greeting_wire.len(),
            "native_issuer_courier_greeting_bound"
        );
        self.greeting = Some(backup_handoff::decode_courier_request_data(
            &self.greeting_wire[..packet.bytes],
        )?);
        self.greeting_sender
            .as_mut()
            .context("native_issuer_courier_sender_missing")?
            .admit_courier_borrowed(packet, &selected.executable, original)?;
        self.greeting_sender
            .as_mut()
            .context("native_issuer_courier_sender_missing")?
            .compare_issuer_self_borrowed(native, packet, original)?;
        self.greeting_sender
            .as_mut()
            .context("native_issuer_courier_sender_missing")?
            .observe_before_source_borrowed(packet, &issuer.policy, original, costs)?;
        self.prepare_unsigned_fixed(issuer, native, original)?;
        self.sign_ready_fixed(issuer, native, original, costs)?;
        // The genuine caller forwards the SAME whole Root/State. The fixed
        // prerequisite refusal at producer entry precedes any capture wait:
        // retained Ready DATA is not transmission or transfer permission.
        self.prepare_received_page_fixed(issuer, state, native, original, costs)?;
        anyhow::bail!("native_backup_issuer_ready_unavailable")
    }

    /// One fixed signing operation over this SAME retained native request.
    /// Complete payload and signature custody precede all later fallible work.
    /// Nothing can extract the result, send it or use it as source authority.
    fn sign_ready_fixed(
        &mut self,
        issuer: &mut IssuerOwner,
        native: &mut IssuerConnectionAttempt,
        original: &mut NativeAcquisition,
        costs: &Costs,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ensure!(
                !std::mem::replace(&mut self.ready_signing_attempted, true)
                    && self.preparation_attempted
                    && self.ready_statement.is_none()
                    && self.ready_signature.is_none()
                    && self.ready_wire.is_none(),
                "native_issuer_courier_ready_signing_spent"
            );
            self.ready_statement = Some(backup_handoff::SignedCourierReadyData {
                certificate: issuer.certificate.clone(),
                data: self
                    .preparation_data
                    .as_ref()
                    .context("native_issuer_courier_preparation_missing")?
                    .clone(),
                signature: String::new(),
            });
            self.post_ready_boundary(issuer, native, original, costs)?;
            // The shared validator checks actual payload shape and canonical
            // signing-frame size BEFORE the existing key owner is invoked.
            let statement = self.ready_statement.as_ref().expect("installed payload");
            statement.validate_signing_data()?;
            self.ready_signature = Some(
                issuer
                    .key
                    .sign(backup_handoff::COURIER_READY_PURPOSE, &statement.data)?,
            );
            // Retain the actual returned signature separately BEFORE this
            // allocation or encoding. Failure cannot lose its whole custody.
            self.ready_statement
                .as_mut()
                .expect("retained actual payload")
                .signature = self
                .ready_signature
                .as_ref()
                .expect("retained actual signature")
                .clone();
            self.ready_wire = Some(
                self.ready_statement
                    .as_ref()
                    .expect("retained actual signed payload")
                    .encode_data()?,
            );
            Ok(())
        }));
        let posts = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.post_ready_boundary(issuer, native, original, costs)
        }));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&posts, Ok(Ok(()))) {
            self.refuse();
            native.refuse_exchange(None, original);
        }
        crate::security_epoch::bootstrap::settle_scheduled_backup_posts([requested, posts])
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    }

    /// Independent checks of actual issuer, both actual sender anchors, and
    /// BOTH originals. A failed parent/identity check never skips its siblings.
    fn post_ready_boundary(
        &mut self,
        issuer: &mut IssuerOwner,
        native: &mut IssuerConnectionAttempt,
        original: &mut NativeAcquisition,
        costs: &Costs,
    ) -> Result<()> {
        let policy = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let current_policy = birth::load_policy(original)?;
            issuer
                .policy
                .require_retained_revision_data(&current_policy)?;
            ensure!(
                current_policy == issuer.policy,
                "native_issuer_courier_ready_policy_changed"
            );
            Ok(())
        }));
        let parent = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            issuer
                .parent
                .check_identity(original, &costs.hashes(Subject::ParentBefore))
        }));
        let identity = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let statement = self
                .ready_statement
                .as_ref()
                .context("native_issuer_courier_ready_payload_missing")?;
            ensure!(
                statement.certificate == issuer.certificate
                    && Some(&statement.data) == self.preparation_data.as_ref()
                    && issuer.key.public() == issuer.certificate.data.public_key
                    && match &self.ready_signature {
                        Some(signature) => &statement.signature == signature,
                        None => statement.signature.is_empty() && self.ready_wire.is_none(),
                    },
                "native_issuer_courier_ready_payload_changed"
            );
            issuer.certificate.verify(&issuer.policy)?;
            statement.validate_signing_data()
        }));
        let process = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            native.post_process(original)
        }));
        let namespace = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            native.post_namespace(original)
        }));
        let self_root = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            native.post_courier_self_root(original)
        }));
        let message = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.post_greeting_actual(original)
        }));
        let sender = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.greeting_sender
                .as_mut()
                .context("native_issuer_courier_sender_missing")?
                .post_retained(original)
        }));
        let clocks = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.post_unsigned_original(original)
        }));
        let posts = crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
            policy, parent, identity, process, namespace, self_root, message, sender, clocks,
        ]);
        if !matches!(&posts, Ok(Ok(()))) {
            self.refuse();
            native.refuse_exchange(None, original);
        }
        posts.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    }

    /// Fixed public comparison preparation only. No DATA/resource/key/clock
    /// input or positive result can be supplied separately from this root.
    fn prepare_unsigned_fixed(
        &mut self,
        issuer: &mut IssuerOwner,
        native: &mut IssuerConnectionAttempt,
        original: &mut NativeAcquisition,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ensure!(
                !std::mem::replace(&mut self.preparation_attempted, true)
                    && self.preparation_parent.is_none()
                    && self.preparation_child.is_none()
                    && self.preparation_child_guard.is_none()
                    && self.preparation_nonce.is_none()
                    && self.preparation_data.is_none(),
                "native_issuer_courier_preparation_spent"
            );
            self.preparation_parent = Some(super::owner::BackupSubmitOriginal::capture(original)?);
            native.post_process(original)?;
            native.post_namespace(original)?;
            native.post_courier_self_root(original)?;
            self.post_greeting_actual(original)?;
            self.greeting_sender
                .as_mut()
                .context("native_issuer_courier_sender_missing")?
                .post_retained(original)?;
            let comparison = native
                .courier_comparison
                .as_ref()
                .context("native_issuer_courier_comparison_missing")?;
            // The preceding real retained process/namespace/sender checks bind
            // these immutable observations. Qualify boot/time/user BEFORE any
            // remote absolute sample comparison or narrowed deadline arithmetic.
            compare_courier_clock_data(&comparison.issuer, &comparison.courier)?;
            let greeting = self
                .greeting
                .as_ref()
                .context("native_issuer_courier_greeting_missing")?;
            let sample = original.sample()?;
            ensure!(
                std::time::Duration::from_nanos(greeting.original.sample_ns) <= sample.elapsed,
                "native_issuer_courier_remote_sample_future"
            );
            // This is a NEGATIVE ceiling from the claim, never a remote clock.
            // Failed-child custody stays in preparation_narrow; the successful
            // SAME child is installed before any further fallible operation.
            self.preparation_child = Some(original.narrow_retained(
                5,
                std::time::Duration::from_nanos(greeting.original.deadline_ns),
                &mut self.preparation_narrow,
            )?);
            let child = self
                .preparation_child
                .as_mut()
                .expect("installed actual negative child");
            self.preparation_child_guard =
                Some(super::owner::BackupSubmitOriginal::capture(child)?);
            self.preparation_parent
                .as_mut()
                .expect("retained actual parent guard")
                .check(original)?;
            self.preparation_nonce =
                Some(protocol::nonce("scheduled-backup-courier-ready-challenge")?);
            original.remaining()?;
            let child_sample = child.sample()?;
            // A sibling can advance the shared cached observation. Use THIS
            // returned child sample; the historical accessor supplies only its
            // unchanged local origin and negative ceiling.
            let (_, origin, deadline, _) = child.historical_interval_observation();
            let interval = backup_handoff::CourierOriginalData {
                origin_ns: u64::try_from(origin.as_nanos())
                    .map_err(|_| anyhow::anyhow!("native_issuer_courier_interval_width"))?,
                sample_ns: u64::try_from(child_sample.elapsed.as_nanos())
                    .map_err(|_| anyhow::anyhow!("native_issuer_courier_interval_width"))?,
                deadline_ns: u64::try_from(deadline.as_nanos())
                    .map_err(|_| anyhow::anyhow!("native_issuer_courier_interval_width"))?,
            };
            let packet = match self.greeting_packet.as_ref() {
                Some(net::ReceivedPidfdTransferPacket::NoRights(packet)) => packet,
                _ => anyhow::bail!("native_issuer_courier_greeting_profile"),
            };
            ensure!(
                packet.bytes > 0 && packet.bytes <= self.greeting_wire.len(),
                "native_issuer_courier_greeting_bound"
            );
            let actor = |data: &ProcessData| -> Result<backup_handoff::CourierActorData> {
                let namespace = |name: &str| -> Result<backup_handoff::CourierNamespaceData> {
                    let &(device, inode) = data
                        .namespaces
                        .get(name)
                        .context("native_issuer_courier_namespace_catalog")?;
                    Ok(backup_handoff::CourierNamespaceData { device, inode })
                };
                Ok(backup_handoff::CourierActorData {
                    code: data.code.clone(),
                    start_ticks: data.start_ticks,
                    boot: data.boot.clone(),
                    namespaces: backup_handoff::CourierNamespaceCatalogData {
                        cgroup: namespace("cgroup")?,
                        mnt: namespace("mnt")?,
                        pid: namespace("pid")?,
                        time: namespace("time")?,
                        time_for_children: namespace("time_for_children")?,
                        user: namespace("user")?,
                    },
                })
            };
            self.preparation_data = Some(backup_handoff::CourierReadyData {
                policy: issuer.policy.digest()?,
                issuer_generation: issuer.certificate.digest()?,
                courier_request: backup_handoff::courier_request_commitment_data(
                    &self.greeting_wire[..packet.bytes],
                )?,
                intent: greeting.intent.clone(),
                pending: greeting.pending.clone(),
                receiver_challenge: greeting.receiver_challenge.clone(),
                issuer_challenge: self
                    .preparation_nonce
                    .as_ref()
                    .expect("retained actual nonce")
                    .clone(),
                issuer_self: comparison.issuer_self_root.clone(),
                issuer: actor(&comparison.issuer)?,
                // BOTH actual roots were independently checked against this
                // received packet before comparison was stored. Copying equal
                // historical DATA does not replace either retained native root.
                job_message: comparison.courier_root.clone(),
                job_connection: comparison.courier_root.clone(),
                job: actor(&comparison.courier)?,
                job_original: greeting.original.clone(),
                issuer_original: interval,
            });
            self.preparation_data
                .as_ref()
                .expect("retained unsigned DATA")
                .validate_data()?;
            Ok(())
        }));
        let bound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.post_unsigned_original(original)
        }));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&bound, Ok(Ok(()))) {
            self.refuse();
            native.refuse_exchange(None, original);
        }
        crate::security_epoch::bootstrap::settle_scheduled_backup_posts([requested, bound])
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    }

    /// Real parent and negative child are independent. A successful narrow
    /// never tightened the parent in place, and no DTO is a replacement clock.
    pub(super) fn post_unsigned_original(
        &mut self,
        original: &mut NativeAcquisition,
    ) -> Result<()> {
        if !self.preparation_attempted {
            return Ok(());
        }
        let parent = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.preparation_parent
                .as_mut()
                .context("native_issuer_courier_parent_missing")?
                .check(original)
        }));
        let child_guard = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            match (
                &mut self.preparation_child,
                &mut self.preparation_child_guard,
            ) {
                (Some(child), Some(guard)) => guard.check(child),
                (Some(child), None) => {
                    // Capture may have failed after the actual child was
                    // installed. Sample it once, but never classify a missing
                    // bound guard as a positive/NotEntered disposition.
                    let clock = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        child.remaining().map(|_| ())
                    }));
                    crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
                        Ok(Err(anyhow::anyhow!(
                            "native_issuer_courier_child_guard_missing"
                        ))),
                        clock,
                    ])
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
                }
                (None, _) => {
                    // narrow_retained may have installed a child in this SAME
                    // pending attempt before its sample failed or unwound. No
                    // returned child is NOT proof that no child was created.
                    // Keep the opaque attempt; refuse its shared lineage and
                    // leave custody intact through every post and disposal.
                    self.preparation_narrow.refuse();
                    original.refuse();
                    anyhow::bail!("native_issuer_courier_child_partial_or_missing")
                }
            }
        }));
        let parent_clock = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            original.remaining().map(|_| ())
        }));
        if [&parent, &child_guard, &parent_clock]
            .iter()
            .any(|post| !matches!(post, Ok(Ok(()))))
        {
            self.refuse();
            original.refuse();
        }
        crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
            parent,
            child_guard,
            parent_clock,
        ])
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    }

    fn post_greeting_actual(&mut self, original: &mut NativeAcquisition) -> Result<()> {
        let packet = match self.greeting_packet.as_ref() {
            Some(net::ReceivedPidfdTransferPacket::NoRights(packet)) => packet,
            _ => anyhow::bail!("native_issuer_courier_packet_unvalidated"),
        };
        let actual = pidfs_data(packet.process.as_fd(), original)?;
        ensure!(
            Some(&actual) == self.greeting_pidfs.as_ref(),
            "native_issuer_courier_packet_changed"
        );
        Ok(())
    }

    pub(super) fn post_greeting(&mut self, original: &mut Option<NativeAcquisition>) -> Result<()> {
        if !self.greeting_attempted {
            return Ok(());
        }
        let original = original
            .as_mut()
            .context("native_issuer_request_not_entered")?;
        self.post_greeting_actual(original)
    }

    pub(super) fn post_capture(&mut self) -> Result<()> {
        if !self.capture_attempted && self.capture_packet.is_none() {
            return Ok(());
        }
        // There is no producer that can reach this capture in this component.
        // Retain and refuse, never reinterpret a packet or manufacture readiness.
        anyhow::bail!("native_issuer_courier_capture_unavailable")
    }

    pub(super) fn post_greeting_sender(
        &mut self,
        original: &mut Option<NativeAcquisition>,
    ) -> Result<()> {
        match &mut self.greeting_sender {
            Some(sender) => sender.post_retained(
                original
                    .as_mut()
                    .context("native_issuer_request_not_entered")?,
            ),
            None => Ok(()),
        }
    }

    pub(super) fn post_capture_sender(
        &mut self,
        original: &mut Option<NativeAcquisition>,
    ) -> Result<()> {
        match &mut self.capture_sender {
            Some(sender) => sender.post_retained(
                original
                    .as_mut()
                    .context("native_issuer_request_not_entered")?,
            ),
            None => Ok(()),
        }
    }

    /// SAME Root/State caller, closed at its explicit prerequisite boundary.
    /// Ready transmission, private forwarding and CREATE remain unavailable.
    /// No DATA/File/owner parameter or fixture can open that missing phase.
    fn prepare_received_page_fixed(
        &mut self,
        issuer: &mut IssuerOwner,
        state: &mut IssuerState,
        native: &mut IssuerConnectionAttempt,
        original: &mut NativeAcquisition,
        costs: &Costs,
    ) -> Result<()> {
        require_copy_prerequisites_closed()?;
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ensure!(
                !std::mem::replace(&mut self.copy_attempted, true)
                    && self.ready_wire.is_some()
                    && self.ready_signature.is_some()
                    && !self.capture_attempted
                    && self.copy_reader.is_none()
                    && self.copy_validated.is_none(),
                "backup_copy_attempt_spent"
            );
            self.post_ready_boundary(issuer, native, original, costs)?;
            self.receive_copy_capture_once(issuer, native, original, costs)?;
            let capture = self
                .capture_packet
                .as_ref()
                .context("backup_copy_capture_missing")?;
            let net::ReceivedPidfdTransferPacket::FourRights { packet, rights } = capture else {
                anyhow::bail!("backup_copy_capture_profile");
            };
            self.capture_sender
                .as_mut()
                .context("backup_copy_sender_missing")?
                .admit_courier_capture_borrowed(
                    capture,
                    &issuer
                        .policy
                        .scheduled_backup
                        .as_ref()
                        .context("backup_requester_disabled")?
                        .executable,
                    original,
                )?;
            self.greeting_sender
                .as_mut()
                .context("backup_copy_greeting_missing")?
                .check_same_courier_sender(
                    self.capture_sender.as_mut().expect("same capture sender"),
                    original,
                )?;
            ensure!(
                packet.bytes > 0 && packet.bytes <= self._capture_wire.len(),
                "backup_copy_capture_bound"
            );
            self.copy_packet_data = Some(backup_handoff::decode_capture_data(
                &self._capture_wire[..packet.bytes],
            )?);
            // Keep all original four rights and the message receipt in the
            // outer packet. Each successful duplicate is rooted immediately.
            self.copy_endpoint = Some(File::from(rustix::io::fcntl_dupfd_cloexec(&rights[0], 0)?));
            self.copy_reader = Some(
                crate::security_epoch::native_backup::ReceivedContainerData::capture_data(
                    File::from(rustix::io::fcntl_dupfd_cloexec(&rights[1], 0)?),
                ),
            );
            self.copy_exclusion = Some(File::from(rustix::io::fcntl_dupfd_cloexec(&rights[2], 0)?));
            self.copy_source_page =
                Some(File::from(rustix::io::fcntl_dupfd_cloexec(&rights[3], 0)?));
            self.copy_endpoint_root = Some(File::from(nix::sys::socket::getsockopt(
                self.copy_endpoint.as_ref().expect("held actual endpoint"),
                nix::sys::socket::sockopt::PeerPidfd,
            )?));
            self.copy_endpoint_cookie = Some(net::sockopt::socket_cookie(
                self.copy_endpoint.as_ref().expect("held endpoint"),
            )?);
            state.move_copy_creator_into(issuer, self)?;
            self.copy_anchors
                .as_mut()
                .expect("retained actual observer actors")
                .admit_copy_controller(
                    (
                        self.copy_controller.as_ref().expect("same controller"),
                        self.copy_runtime.as_ref().expect("same runtime"),
                    ),
                    &issuer.policy,
                    original,
                    costs,
                )?;
            self.copy_anchors
                .as_mut()
                .expect("same native actors")
                .check_copy_actors(
                    self.capture_sender.as_mut().expect("same capture actor"),
                    (
                        self.copy_endpoint.as_ref().expect("same endpoint"),
                        self.copy_endpoint_root
                            .as_ref()
                            .expect("same endpoint root"),
                    ),
                    original,
                    costs,
                )?;
            self.copy_anchors
                .as_mut()
                .expect("same native actors")
                .prepare_copy_exclusion(
                    self.copy_exclusion.as_ref().expect("same exclusion"),
                    &issuer.policy.bootstrap.scope,
                    original,
                )?;
            self.check_copy_pending_creator_data(issuer)?;
            // This is ONLY the actual public page header/identity. No Binding
            // or validated received-page/native owner is constructed yet.
            self.copy_source_envelope = Some(observe_copy_source_envelope_data(
                self.copy_source_page.as_ref().expect("same source page"),
                original,
            )?);
            self.check_copy_comparisons(issuer, original)?;
            Ok(())
        }));
        let posts = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.post_copy_boundary(issuer, state, native, original, costs)
        }));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&posts, Ok(Ok(()))) {
            self.refuse();
            native.refuse_exchange(None, original);
        }
        crate::security_epoch::bootstrap::settle_scheduled_backup_posts([requested, posts])
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))?;
        self.copy_context_checked = true;
        // Only this settled native creator/resource context can precede the
        // FIRST private image read. Every bounded step has the SAME guard.
        let copied = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.post_copy_boundary(issuer, state, native, original, costs)?;
            ensure!(self.copy_context_checked, "backup_copy_context_not_checked");
            self.copy_reader
                .as_mut()
                .expect("same retained image reader")
                .begin_data(
                    self.copy_expected_image
                        .as_ref()
                        .context("backup_copy_expected_image_missing")?
                        .clone(),
                )?;
            self.post_copy_boundary(issuer, state, native, original, costs)?;
            loop {
                self.post_copy_boundary(issuer, state, native, original, costs)?;
                let read = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    self.copy_reader
                        .as_mut()
                        .expect("same image reader")
                        .step_data()
                }));
                let post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    self.post_copy_boundary(issuer, state, native, original, costs)
                }));
                if !matches!(&read, Ok(Ok(_))) || !matches!(&post, Ok(Ok(()))) {
                    self.refuse();
                    native.refuse_exchange(None, original);
                }
                if settle_copy_value(read, post)? {
                    break;
                }
            }
            self.post_copy_boundary(issuer, state, native, original, costs)?;
            self.copy_reader
                .as_mut()
                .expect("same image reader")
                .validate_complete_data()?;
            // Retain the WHOLE success/failure owner before the next native
            // post; a failed result still owns the exact File and parser.
            self.copy_validated = Some(
                self.copy_reader
                    .take()
                    .expect("same whole reader")
                    .into_validated_data(),
            );
            self.post_copy_boundary(issuer, state, native, original, costs)?;
            let verified = self
                .copy_validated
                .as_mut()
                .expect("whole validation result")
                .as_mut()
                .map_err(|_| anyhow::anyhow!("backup_copy_validation_failed"))?;
            self.copy_binding = Some(
                verified.binding_for_intent_data(
                    self.copy_intent
                        .as_ref()
                        .expect("same authenticated Intent")
                        .as_bytes(),
                )?,
            );
            self.post_copy_boundary(issuer, state, native, original, costs)?;
            self.prepare_private_page_fixed(issuer, state, native, original, costs)?;
            self.sign_received_introduction_fixed(issuer, state, native, original, costs)
        }));
        let posts = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.post_copy_boundary(issuer, state, native, original, costs)
        }));
        if !matches!(&copied, Ok(Ok(()))) || !matches!(&posts, Ok(Ok(()))) {
            self.refuse();
            native.refuse_exchange(None, original);
        }
        crate::security_epoch::bootstrap::settle_scheduled_backup_posts([copied, posts])
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    }

    /// Real strict FourRights input, retained before any creator, page or
    /// image inspection. The live service still never calls this continuation
    /// before its unavailable Ready/send gate; no accepting route is added.
    fn receive_copy_capture_once(
        &mut self,
        issuer: &mut IssuerOwner,
        native: &mut IssuerConnectionAttempt,
        original: &mut NativeAcquisition,
        costs: &Costs,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ensure!(
                !std::mem::replace(&mut self.capture_attempted, true)
                    && self.copy_attempted
                    && self.capture_packet.is_none(),
                "backup_copy_capture_spent"
            );
            self.post_ready_boundary(issuer, native, original, costs)?;
            let socket = self.socket.as_ref().context("backup_copy_socket_missing")?;
            super::channel::wait(socket, PollFlags::IN, original)?;
            original.remaining()?;
            self.capture_receive.receive_once(
                &**socket,
                &mut [IoSliceMut::new(&mut self._capture_wire)],
                net::PidfdReceiveProfile::FourRights,
            )?;
            self.capture_packet = self.capture_receive.take_validated_data();
            ensure!(
                matches!(
                    &self.capture_packet,
                    Some(net::ReceivedPidfdTransferPacket::FourRights { .. })
                ),
                "backup_copy_capture_profile"
            );
            Ok(())
        }));
        let posts = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.post_ready_boundary(issuer, native, original, costs)
        }));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&posts, Ok(Ok(()))) {
            self.refuse();
            native.refuse_exchange(None, original);
        }
        crate::security_epoch::bootstrap::settle_scheduled_backup_posts([requested, posts])
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    }

    /// Sole private signer: inputs come only from the SAME real creator,
    /// fully validated container and freshly created issuer page above.
    /// Returned signatures and complete payloads survive every failure/post.
    fn sign_received_introduction_fixed(
        &mut self,
        issuer: &mut IssuerOwner,
        state: &mut IssuerState,
        native: &mut IssuerConnectionAttempt,
        original: &mut NativeAcquisition,
        costs: &Costs,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ensure!(
                !std::mem::replace(&mut self.copy_signing_attempted, true)
                    && self.copy_page_attempted
                    && self.copy_context_checked
                    && self.copy_comparison.is_none()
                    && self.copy_comparison_signature.is_none()
                    && self.copy_introduction.is_none()
                    && self.copy_introduction_signature.is_none()
                    && self.copy_introduction_wire.is_none(),
                "backup_copy_introduction_signing_spent"
            );
            self.post_copy_boundary(issuer, state, native, original, costs)?;
            self.copy_comparison = Some(backup_handoff::SignedRecipientData {
                data: backup_handoff::RecipientData {
                    issuer: issuer.certificate.digest()?,
                    policy: issuer.policy.digest()?,
                    pending: self
                        .copy_packet_data
                        .as_ref()
                        .expect("same capture")
                        .pending
                        .digest_data()?,
                    courier_request: backup_handoff::courier_request_commitment_data(
                        &self.greeting_wire[..match self.greeting_packet.as_ref() {
                            Some(net::ReceivedPidfdTransferPacket::NoRights(packet)) => {
                                packet.bytes
                            }
                            _ => anyhow::bail!("backup_copy_greeting_profile"),
                        }],
                    )?,
                    receiver_challenge: self
                        .greeting
                        .as_ref()
                        .expect("same greeting")
                        .receiver_challenge
                        .clone(),
                    issuer_page: self
                        .copy_page_envelope
                        .as_ref()
                        .context("backup_copy_private_page_missing")?
                        .issuer_reply_digest_data()?,
                },
                signature: String::new(),
            });
            let comparison = self
                .copy_comparison
                .as_ref()
                .expect("installed complete comparison");
            comparison.validate_signing_data()?;
            self.copy_comparison_signature = Some(
                issuer
                    .key
                    .sign(backup_handoff::COMPARISON_PURPOSE, &comparison.data)?,
            );
            self.copy_comparison
                .as_mut()
                .expect("same comparison")
                .signature = self
                .copy_comparison_signature
                .as_ref()
                .expect("retained actual signature")
                .clone();
            self.post_copy_boundary(issuer, state, native, original, costs)?;
            self.copy_introduction_nonce =
                Some(protocol::nonce("scheduled-backup-controller-source")?);
            original.remaining()?;
            let comparison = self
                .copy_comparison
                .as_ref()
                .expect("retained signed comparison");
            self.copy_introduction = Some(backup_handoff::SignedIssuerControllerChallengeData {
                data: backup_handoff::IssuerControllerChallengeData {
                    issuer: issuer.certificate.digest()?,
                    policy: issuer.policy.digest()?,
                    controller_process: backup_handoff::controller_process_commitment_data(
                        self.copy_key.as_ref().expect("same enrolled key"),
                        self.copy_controller
                            .as_ref()
                            .expect("same actual controller"),
                    )?,
                    courier_request: comparison.data.courier_request.clone(),
                    intent: day2_capabilities::Digest::new(
                        self.copy_intent
                            .as_ref()
                            .expect("same authenticated Intent")
                            .as_bytes(),
                    ),
                    pending: comparison.data.pending.clone(),
                    receiver_challenge: comparison.data.receiver_challenge.clone(),
                    issuer_challenge: self
                        .copy_introduction_nonce
                        .as_ref()
                        .expect("retained actual fresh nonce")
                        .clone(),
                    comparison: comparison.clone(),
                    issuer_page: self
                        .copy_page_envelope
                        .as_ref()
                        .expect("same actual private issuer page")
                        .clone(),
                },
                signature: String::new(),
            });
            self.post_copy_boundary(issuer, state, native, original, costs)?;
            let introduction = self
                .copy_introduction
                .as_ref()
                .expect("installed whole introduction");
            ensure!(
                introduction.data.receiver_challenge != introduction.data.issuer_challenge,
                "backup_copy_introduction_nonce_reflected"
            );
            introduction.validate_signing_data()?;
            self.copy_introduction_signature = Some(issuer.key.sign(
                backup_handoff::ISSUER_CONTROLLER_CHALLENGE_PURPOSE,
                &introduction.data,
            )?);
            self.copy_introduction
                .as_mut()
                .expect("retained whole introduction")
                .signature = self
                .copy_introduction_signature
                .as_ref()
                .expect("retained actual introduction signature")
                .clone();
            self.copy_introduction_wire = Some(
                self.copy_introduction
                    .as_ref()
                    .expect("same signed introduction")
                    .encode_data()?,
            );
            Ok(())
        }));
        let posts = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.post_copy_boundary(issuer, state, native, original, costs)
        }));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&posts, Ok(Ok(()))) {
            self.refuse();
            native.refuse_exchange(None, original);
        }
        crate::security_epoch::bootstrap::settle_scheduled_backup_posts([requested, posts])
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    }

    fn check_copy_comparisons(
        &mut self,
        issuer: &IssuerOwner,
        original: &mut NativeAcquisition,
    ) -> Result<()> {
        self.check_copy_pending_creator_data(issuer)?;
        let packet = self
            .copy_packet_data
            .as_ref()
            .context("backup_copy_pending_missing")?;
        let envelope = self
            .copy_source_envelope
            .as_ref()
            .context("backup_copy_envelope_missing")?;
        packet.pending.verify_data(
            &issuer.policy,
            &issuer.certificate,
            self.copy_key
                .as_ref()
                .context("backup_copy_saved_key_missing")?,
            envelope,
        )?;
        let intent = self
            .copy_intent
            .as_ref()
            .context("backup_copy_intent_missing")?;
        let greeting = self
            .greeting
            .as_ref()
            .context("backup_copy_greeting_missing")?;
        ensure!(
            greeting.intent == day2_capabilities::Digest::new(intent.as_bytes())
                && greeting.pending == packet.pending.digest_data()?,
            "backup_copy_frozen_request_changed"
        );
        let raw = envelope.bytes_data()?;
        let expected = requester::completion_expected_image_data(intent.as_bytes(), &raw)?;
        let expected_bytes = day2_assets::hash_part(expected.as_str())?;
        let actual = packet.image[32..64]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        ensure!(
            actual == expected_bytes,
            "backup_copy_image_declaration_changed"
        );
        if let Some(before) = &self.copy_expected_image {
            ensure!(before == &expected, "backup_copy_expected_image_changed");
        } else {
            self.copy_expected_image = Some(expected);
        }
        original.remaining().map(|_| ())
    }

    // Authenticate only comparison DATA before reading the public header.
    // Expected envelope/Binding is NOT selected from this Pending. The later
    // comparison uses bytes+identity read from the actual retained page File.
    fn check_copy_pending_creator_data(&self, issuer: &IssuerOwner) -> Result<()> {
        let pending = &self
            .copy_packet_data
            .as_ref()
            .context("backup_copy_pending_missing")?
            .pending;
        let key = self
            .copy_key
            .as_ref()
            .context("backup_copy_saved_key_missing")?;
        let greeting = self
            .greeting
            .as_ref()
            .context("backup_copy_greeting_missing")?;
        let intent = self
            .copy_intent
            .as_ref()
            .context("backup_copy_intent_missing")?;
        ensure!(
            pending.data.controller_key == *key
                && pending.data.issuer == issuer.certificate.digest()?
                && pending.data.policy == issuer.policy.digest()?
                && greeting.intent == day2_capabilities::Digest::new(intent.as_bytes())
                && greeting.pending == pending.digest_data()?,
            "backup_copy_creator_pending_changed"
        );
        protocol::verify(
            key,
            backup_handoff::PENDING_PURPOSE,
            &pending.data,
            &pending.signature,
        )
    }

    /// Every native sibling is evaluated even after another fails/unwinds.
    /// A held lock/page/signed statement is never permission by itself.
    fn post_copy_boundary(
        &mut self,
        issuer: &mut IssuerOwner,
        state: &mut IssuerState,
        native: &mut IssuerConnectionAttempt,
        original: &mut NativeAcquisition,
        costs: &Costs,
    ) -> Result<()> {
        let issuer_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.post_ready_boundary(issuer, native, original, costs)
        }));
        let generation = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            state.require_issuer(issuer)?;
            state.issuance.require_open()
        }));
        let creator = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.copy_anchors
                .as_mut()
                .context("backup_copy_creator_missing")?
                .check_copy_actors(
                    self.capture_sender
                        .as_mut()
                        .context("backup_copy_sender_missing")?,
                    (
                        self.copy_endpoint
                            .as_ref()
                            .context("backup_copy_endpoint_missing")?,
                        self.copy_endpoint_root
                            .as_ref()
                            .context("backup_copy_endpoint_root_missing")?,
                    ),
                    original,
                    costs,
                )
        }));
        let exclusion = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.copy_anchors
                .as_mut()
                .context("backup_copy_creator_missing")?
                .check_copy_exclusion(
                    self.copy_exclusion
                        .as_ref()
                        .context("backup_copy_exclusion_missing")?,
                    &issuer.policy.bootstrap.scope,
                    original,
                )
        }));
        let resources = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.post_copy_resources(original)
        }));
        let comparisons = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check_copy_comparisons(issuer, original)
        }));
        let result = crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
            issuer_post,
            generation,
            creator,
            exclusion,
            resources,
            comparisons,
        ]);
        if !matches!(&result, Ok(Ok(()))) {
            self.refuse();
            native.refuse_exchange(None, original);
        }
        result.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    }

    fn post_copy_resources(&mut self, original: &mut NativeAcquisition) -> Result<()> {
        let net::ReceivedPidfdTransferPacket::FourRights { packet, rights } = self
            .capture_packet
            .as_ref()
            .context("backup_copy_capture_missing")?
        else {
            anyhow::bail!("backup_copy_capture_profile");
        };
        pidfs_data(packet.process.as_fd(), original)?;
        ensure!(
            packet.bytes > 0
                && packet.bytes <= self._capture_wire.len()
                && self.copy_packet_data.as_ref().is_some_and(|saved| {
                    backup_handoff::decode_capture_data(&self._capture_wire[..packet.bytes])
                        .is_ok_and(|actual| {
                            actual.pending == saved.pending && actual.image == saved.image
                        })
                }),
            "backup_copy_capture_changed"
        );
        let endpoint = self
            .copy_endpoint
            .as_ref()
            .context("backup_copy_endpoint_missing")?;
        ensure!(
            self.copy_endpoint_cookie.is_some_and(|cookie| cookie != 0
                && net::sockopt::socket_cookie(endpoint).is_ok_and(|now| now == cookie))
                && same_copy_file_data(endpoint, &rights[0])?
                && same_copy_file_data(
                    self.copy_exclusion
                        .as_ref()
                        .context("backup_copy_exclusion_missing")?,
                    &rights[2]
                )?
                && same_copy_file_data(
                    self.copy_source_page
                        .as_ref()
                        .context("backup_copy_page_missing")?,
                    &rights[3]
                )?,
            "backup_copy_resource_changed"
        );
        let image = self.copy_packet_data.as_ref().expect("retained capture");
        require_copy_image_profile_data(&rights[1], &image.image)?;
        if let Some(expected) = &self.copy_source_envelope {
            ensure!(
                observe_copy_source_envelope_data(
                    self.copy_source_page.as_ref().expect("same source page"),
                    original
                )? == *expected,
                "backup_copy_source_page_changed"
            );
        }
        Ok(())
    }

    fn prepare_private_page_fixed(
        &mut self,
        issuer: &mut IssuerOwner,
        state: &mut IssuerState,
        native: &mut IssuerConnectionAttempt,
        original: &mut NativeAcquisition,
        costs: &Costs,
    ) -> Result<()> {
        ensure!(
            !std::mem::replace(&mut self.copy_page_attempted, true)
                && self.copy_context_checked
                && self.copy_validated.as_ref().is_some_and(Result::is_ok)
                && self.copy_page_envelope.is_none(),
            "backup_copy_page_spent"
        );
        self.post_copy_boundary(issuer, state, native, original, costs)?;
        let binding = self
            .copy_binding
            .context("backup_copy_verified_binding_missing")?;
        #[cfg(not(all(target_arch = "x86_64", target_has_atomic = "8")))]
        {
            let _ = binding;
            anyhow::bail!("backup_completion_platform_unsupported");
        }
        #[cfg(all(target_arch = "x86_64", target_has_atomic = "8"))]
        {
            ensure!(self.copy_page.is_none(), "backup_copy_page_occupied");
            // Completed independent byte validation precedes Binding, source
            // page validation and this fresh issuer-private writer, in order.
            ensure!(
                self.copy_source_received.is_none(),
                "backup_copy_source_validation_spent"
            );
            self.copy_source_received = Some(day2_completion_page::ReceivedData::capture_data(
                rustix::io::fcntl_dupfd_cloexec(
                    self.copy_source_page.as_ref().expect("same source page"),
                    0,
                )?,
            ));
            self.copy_source_received
                .as_mut()
                .expect("retained actual received page")
                .validate_data(
                    self.copy_source_envelope
                        .as_ref()
                        .expect("same actual source envelope")
                        .bytes_data()?,
                    binding,
                )?;
            ensure!(
                self.copy_source_received
                    .as_ref()
                    .expect("same received page")
                    .state_data()?
                    == day2_completion_page::StateData::Pending,
                "backup_copy_source_not_pending"
            );
            self.post_copy_boundary(issuer, state, native, original, costs)?;
            self.copy_page = Some(day2_completion_page::FreshPage::create(binding)?);
            self.copy_page_envelope = Some(backup_handoff::EnvelopeData::from_bytes_data(
                self.copy_page
                    .as_ref()
                    .expect("retained actual fresh page")
                    .pending_envelope_data(),
            ));
            ensure!(
                self.copy_page_envelope != self.copy_source_envelope,
                "backup_copy_page_alias"
            );
            self.post_copy_boundary(issuer, state, native, original, costs)
        }
    }

    pub(super) fn refuse(&mut self) {
        self.copy_context_checked = false;
        if let Some(anchors) = &mut self.copy_anchors {
            anchors.refuse_copy();
        }
        if let Some(reader) = &mut self.copy_reader {
            reader.refuse_data();
        }
        if let Some(whole) = &mut self.copy_validated {
            match whole {
                Ok(reader) => reader.refuse_data(),
                Err(reader) => reader.refuse_data(),
            }
        }
        self.greeting_receive.refuse();
        self.capture_receive.refuse();
        self.preparation_narrow.refuse();
        if let Some(parent) = &self.preparation_parent {
            parent.refuse();
        }
        if let Some(child) = &mut self.preparation_child {
            child.refuse();
        }
        if let Some(guard) = &self.preparation_child_guard {
            guard.refuse();
        }
        if let Some(sender) = &mut self.greeting_sender {
            sender.refuse();
        }
        if let Some(sender) = &mut self.capture_sender {
            sender.refuse();
        }
    }
}

/// No positive supplier exists for this prerequisite. Keeping this fixed
/// refusal independent of DATA/state prevents a fixture, signature or flag
/// from opening Ready transmission or a FourRights wait.
fn require_copy_prerequisites_closed() -> Result<()> {
    anyhow::bail!("native_backup_issuer_ready_unavailable")
}

// The concrete operation's returned owned value/error survives the mandatory
// independent native post. Never replace an earlier primary or unwind.
fn settle_copy_value<T>(
    requested: std::thread::Result<Result<T>>,
    post: std::thread::Result<Result<()>>,
) -> Result<T> {
    match requested {
        Err(panic) => std::panic::resume_unwind(panic),
        Ok(Err(error)) => Err(error),
        Ok(Ok(value)) => match post {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => {
                result?;
                Ok(value)
            }
        },
    }
}

fn same_copy_file_data(a: &File, b: &impl AsFd) -> Result<bool> {
    let a_stat = rustix::fs::fstat(a)?;
    let b_stat = rustix::fs::fstat(b)?;
    Ok(a_stat.st_dev == b_stat.st_dev
        && a_stat.st_ino == b_stat.st_ino
        && a_stat.st_mode == b_stat.st_mode
        && a_stat.st_uid == b_stat.st_uid
        && a_stat.st_gid == b_stat.st_gid
        && a_stat.st_size == b_stat.st_size
        && rustix::io::fcntl_getfd(a)?.contains(rustix::io::FdFlags::CLOEXEC)
        && rustix::io::fcntl_getfd(b)?.contains(rustix::io::FdFlags::CLOEXEC))
}

fn require_copy_image_profile_data(file: &impl AsFd, frame: &[u8; 96]) -> Result<()> {
    use rustix::fs::{FileType, OFlags, SealFlags};
    let stat = rustix::fs::fstat(file)?;
    let seals = SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL;
    ensure!(
        FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile
            && stat.st_uid == 10001
            && stat.st_gid == 10001
            && u64::try_from(stat.st_size)? == u64::from_le_bytes(frame[64..72].try_into()?)
            && stat.st_dev == u64::from_le_bytes(frame[72..80].try_into()?)
            && stat.st_ino == u64::from_le_bytes(frame[80..88].try_into()?)
            && rustix::fs::fcntl_getfl(file)? & OFlags::ACCMODE == OFlags::RDONLY
            && rustix::io::fcntl_getfd(file)?.contains(rustix::io::FdFlags::CLOEXEC)
            && rustix::fs::fcntl_get_seals(file)?.contains(seals),
        "backup_copy_image_profile"
    );
    Ok(())
}

/// Public fixed page DATA only: actual kernel identity, exact header and
/// pending byte. No Binding, native creator or validated-page owner is made.
fn observe_copy_source_envelope_data(
    file: &File,
    original: &mut NativeAcquisition,
) -> Result<backup_handoff::EnvelopeData> {
    use rustix::fs::{FileType, OFlags, SealFlags};
    use std::os::unix::fs::FileExt;
    let profile = || -> Result<rustix::fs::Stat> {
        let stat = rustix::fs::fstat(file)?;
        let seals = SealFlags::SHRINK | SealFlags::GROW | SealFlags::FUTURE_WRITE | SealFlags::SEAL;
        ensure!(
            FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile
                && stat.st_uid == 10001
                && stat.st_gid == 10001
                && stat.st_size == day2_completion_page::PAGE_BYTES as i64
                && rustix::fs::fcntl_getfl(file)? & OFlags::ACCMODE == OFlags::RDONLY
                && rustix::io::fcntl_getfd(file)?.contains(rustix::io::FdFlags::CLOEXEC)
                && rustix::fs::fcntl_get_seals(file)? == seals,
            "backup_copy_source_page_profile"
        );
        Ok(stat)
    };
    let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        original.remaining()?;
        let before = profile()?;
        let mut frame = [0; day2_completion_page::FRAME_BYTES];
        ensure!(
            file.read_at(&mut frame[..352], 0)? == 352,
            "backup_copy_source_header_short"
        );
        ensure!(
            &frame[..16] == b"DAY2COMPLETEPAGE"
                && frame[16] == 1
                && frame[17..32].iter().all(|b| *b == 0),
            "backup_copy_source_header"
        );
        let mut state = [255];
        ensure!(
            file.read_at(&mut state, (day2_completion_page::PAGE_BYTES - 1) as u64)? == 1
                && state == [0],
            "backup_copy_source_not_pending"
        );
        frame[352..360].copy_from_slice(&before.st_dev.to_le_bytes());
        frame[360..].copy_from_slice(&before.st_ino.to_le_bytes());
        let after = profile()?;
        ensure!(
            before.st_dev == after.st_dev && before.st_ino == after.st_ino,
            "backup_copy_source_page_changed"
        );
        original.remaining()?;
        Ok(backup_handoff::EnvelopeData::from_bytes_data(frame))
    }));
    let post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| profile().map(|_| ())));
    settle_copy_value(requested, post)
}

struct Enrollment {
    public_key: String,
    process: ProcessData,
    runtime: RuntimeBinding,
    // One exact historical observer context with its REAL received native
    // actors. Only the whole request's post/health/final-original success can
    // install these; DATA alone cannot reconstruct or replenish this slot.
    backup_intent: Option<String>,
    backup_anchors: Option<ForwardedJobAnchors>,
    backup_spent: bool,
}

/// One generation's existing service state. It is captured once from the real
/// born issuer; request borrowers cannot reconstruct or replace its native
/// cohorts, renew issuance, or substitute an equal-looking issuer object.
pub(super) struct IssuerState {
    issuer: *const IssuerOwner,
    policy: EnrollmentPolicy,
    certificate: protocol::IssuerCertificate,
    enrolled: BTreeMap<(u32, u64, NativeRole), Enrollment>,
    issuance: Issuance,
    refused: bool,
}

impl IssuerState {
    fn capture(issuer: &IssuerOwner) -> Self {
        Self {
            issuer: std::ptr::from_ref(issuer),
            policy: issuer.policy.clone(),
            certificate: issuer.certificate.clone(),
            enrolled: BTreeMap::new(),
            issuance: Issuance::Open,
            refused: false,
        }
    }

    pub(super) fn require_issuer(&mut self, issuer: &IssuerOwner) -> Result<()> {
        let checked = (|| {
            ensure!(
                !self.refused
                    && std::ptr::eq(self.issuer, std::ptr::from_ref(issuer))
                    && self.policy == issuer.policy
                    && self.certificate == issuer.certificate,
                "native_issuer_service_owner_changed"
            );
            Ok(())
        })();
        if checked.is_err() {
            self.refused = true;
        }
        checked
    }

    /// Called only by the SAME whole request after all its independent posts
    /// and parent health succeeded. Preserve the actual Bind SCM_PIDFD and
    /// both Job roots, rather than interpreting old ProcessData as a grant.
    pub(super) fn retain_backup_observer_after_posts(
        &mut self,
        issuer: &IssuerOwner,
        attempt: &mut IssuerConnectionAttempt,
        original: &mut NativeAcquisition,
    ) -> Result<()> {
        if attempt.observer_entry.is_none() && attempt.observer_intent.is_none() {
            return Ok(());
        }
        self.require_issuer(issuer)?;
        let identity = attempt
            .observer_entry
            .context("native_backup_observer_entry_missing")?;
        let entry = self
            .enrolled
            .get_mut(&identity)
            .context("native_backup_observer_entry_missing")?;
        let peer = attempt
            .peer
            .as_ref()
            .context("native_backup_observer_controller_missing")?;
        ensure!(
            identity.2 == NativeRole::EpochController
                && entry.process == *peer.data()
                && attempt.observer_intent.is_some()
                && attempt.anchors.is_some()
                && entry.backup_intent.is_none()
                && entry.backup_anchors.is_none()
                && !entry.backup_spent,
            "native_backup_observer_context_occupied_or_changed"
        );
        // This is the SAME old request, sampled after its separate health
        // acquisition. No fresh original can publish an expired observation.
        original.remaining()?;
        // Prevalidated inert whole moves only after the last fallible check.
        entry.backup_intent = attempt.observer_intent.take();
        entry.backup_anchors = attempt.anchors.take();
        attempt.observer_entry = None;
        Ok(())
    }

    /// One fixed whole move selected by the ACTUAL forwarded endpoint's
    /// kernel peer, never a key or PID declared in Pending. The destination
    /// stays in the same courier root through every later independent post.
    fn move_copy_creator_into(
        &mut self,
        issuer: &IssuerOwner,
        courier: &mut CourierAttempt,
    ) -> Result<()> {
        self.require_issuer(issuer)?;
        self.issuance.require_open()?;
        let endpoint = courier
            .copy_endpoint
            .as_ref()
            .context("backup_copy_endpoint_missing")?;
        let credentials =
            nix::sys::socket::getsockopt(endpoint, nix::sys::socket::sockopt::PeerCredentials)?;
        let pid = u32::try_from(credentials.pid())?;
        ensure!(
            pid > 0 && credentials.uid() == 10001 && credentials.gid() == 10001,
            "backup_copy_controller_endpoint_changed"
        );
        let mut identities = self
            .enrolled
            .keys()
            .filter(|(process, _, role)| *process == pid && *role == NativeRole::EpochController);
        let identity = *identities
            .next()
            .context("backup_copy_controller_not_enrolled")?;
        ensure!(
            identities.next().is_none(),
            "backup_copy_controller_ambiguous"
        );
        let entry = self
            .enrolled
            .get_mut(&identity)
            .expect("selected actual enrolled entry");
        ensure!(
            !entry.backup_spent
                && entry.backup_anchors.is_some()
                && entry.backup_intent.is_some()
                && courier.copy_anchors.is_none()
                && courier.copy_intent.is_none()
                && courier.copy_key.is_none()
                && courier.copy_controller.is_none()
                && courier.copy_runtime.is_none(),
            "backup_copy_creator_spent_or_occupied"
        );
        // Spend the selected entry before allocation or any move. An unwind
        // retains the old anchors here, but can never rearm this context.
        entry.backup_spent = true;
        // All allocating copies still precede the first inert whole take.
        let key = entry.public_key.clone();
        let controller = entry.process.clone();
        let runtime = entry.runtime.clone();
        courier.copy_key = Some(key);
        courier.copy_controller = Some(controller);
        courier.copy_runtime = Some(runtime);
        courier.copy_intent = entry.backup_intent.take();
        courier.copy_anchors = entry.backup_anchors.take();
        Ok(())
    }
}

// Closing is irreversible even when the reply is lost. The retained cohort
// owns the actual received Controller anchors and original; a later restore
// request cannot reconstruct this generation from the signed DATA alone.
enum Issuance {
    Open,
    Frozen(Box<FrozenCohort>),
    Refused,
}

struct FrozenCohort {
    statement: protocol::FrozenIssuance,
    signature: String,
    certificate: protocol::IssuerCertificate,
    controller: MessageProcess,
    bound: MessageProcess,
    original: NativeAcquisition,
    restore_attempted: bool,
    restore: Option<AuthorizedRestore>,
    finish_attempted: bool,
    completion: Option<protocol::SignedRestoreIssuerCompletion>,
    role_decision: RestoreRoleDecision,
}

// A retained signed decision is NOT permission for later cold admission.
// The issuer remains Frozen; uncertainty cannot turn this into Open or retry.
enum RestoreRoleDecision {
    Fresh,
    Spent,
    Retained(Box<protocol::SignedRestoreRoleActivation>),
}

struct AuthorizedRestore {
    authorization: protocol::SignedRestoreAuthorization,
    app: RestoreAppAdmission,
}

// One-way attempt state; prepared/retained is deliberately not "delivered".
// No bool/optional-owner combination can reopen a spent admission.
enum RestoreAppAdmission {
    Available,
    Started,
    Retained(Box<AuthorizedRestoreApp>),
}

impl RestoreAppAdmission {
    fn begin(&mut self) -> Result<()> {
        ensure!(
            matches!(self, Self::Available),
            "native_restore_app_attempt_spent"
        );
        *self = Self::Started;
        Ok(())
    }

    fn retain(&mut self, app: AuthorizedRestoreApp) -> Result<()> {
        ensure!(
            matches!(self, Self::Started),
            "native_restore_app_cohort_repeated"
        );
        *self = Self::Retained(Box::new(app));
        Ok(())
    }
}

/// Actual prepared App admission plus the ORIGINAL received hello/bind kernel
/// anchors. Retained before the grant send; this proves neither delivery nor
/// keeper completion, ordinary enrollment, issuer reopening or serving.
struct AuthorizedRestoreApp {
    policy: EnrollmentPolicy,
    certificate: protocol::IssuerCertificate,
    authorization: protocol::SignedRestoreAuthorization,
    admission: protocol::SignedRestoreAdmission,
    hello: MessageProcess,
    bound: MessageProcess,
    original: NativeAcquisition,
    // One-way negative attempt gate, never delivery or ordinary permission.
    confirmation_attempted: bool,
    confirmation: Option<protocol::SignedRestorePreparedConfirmation>,
}

impl AuthorizedRestoreApp {
    // Comparison DATA from this retained, verified grant. The App's actual
    // original was narrowed to this exact signed effective ceiling at receipt.
    // This does not reconstruct that original or adopt its opaque domain.
    fn statement_data(
        &mut self,
        costs: &Costs,
    ) -> Result<super::restore_peer_wire::RestoreAppStatement> {
        self.check(costs)?;
        let requested: Result<_> = {
            let admitted = &self.admission.statement;
            Ok(super::restore_peer_wire::RestoreAppStatement {
                certificate: self.certificate.clone(),
                authorization: self.authorization.clone(),
                admission: self.admission.clone(),
                original: super::restore_peer_wire::RestoreOriginal {
                    domain: admitted.receiver_clock.clone(),
                    origin_ns: admitted.receiver_origin_ns,
                    deadline_ns: admitted.effective_deadline_ns,
                },
            })
        };
        let checked = self.check(costs);
        if requested.is_err() || checked.is_err() {
            self.original.refuse();
        }
        let statement = requested?;
        checked?;
        Ok(statement)
    }

    fn capture(
        issuer: &IssuerOwner,
        authorization: &protocol::SignedRestoreAuthorization,
        admission: protocol::SignedRestoreAdmission,
        originals: (&mut NativeAcquisition, &mut NativeAcquisition),
        peers: (&mut MessageProcess, &mut MessageProcess),
        costs: &Costs,
    ) -> Result<Self> {
        let (frozen, acquisition) = originals;
        let (peer, bound) = peers;
        let requested: Result<Self> = (|| {
            frozen.remaining()?;
            acquisition.remaining()?;
            // Acquisition IDs intentionally differ across requests/processes.
            // Actual admitted node/boot/time-namespace anchors, not equality of
            // opaque IDs, establish the physical clock domain before bounds.
            runtime::require_common(peer.data(), &issuer.certificate.data.process)?;
            admission.verify_data(
                &issuer.policy,
                &issuer.certificate,
                authorization,
                frozen.sample()?.elapsed,
            )?;
            ensure!(
                admission.statement.process == *peer.data() && peer.data() == bound.data(),
                "native_restore_app_retained_actor_changed"
            );
            let (_, frozen_ceiling) = frozen.interval_data()?;
            let (_, request_ceiling) = acquisition.interval_data()?;
            let ceiling =
                std::time::Duration::from_nanos(admission.statement.effective_deadline_ns)
                    .min(frozen_ceiling)
                    .min(request_ceiling);
            // This is a child of the retained FREEZE original, never a fresh
            // request clock or an origin rebased to App admission.
            let mut original = frozen.narrow(5, ceiling)?;
            let mut hello =
                peer.retain_message_anchor(&mut original, &costs.hashes(Subject::Requester))?;
            let mut answer =
                bound.retain_message_anchor(&mut original, &costs.hashes(Subject::Requester))?;
            MessageProcess::check_same_actor(
                &mut [peer, bound, &mut hello, &mut answer],
                &mut original,
                &costs.hashes(Subject::Requester),
            )?;
            admission.verify_data(
                &issuer.policy,
                &issuer.certificate,
                authorization,
                original.sample()?.elapsed,
            )?;
            original.remaining()?;
            acquisition.remaining()?;
            // All admission checks ran on the existing actual owners before
            // this positive resource value is constructed or retained.
            Ok(Self {
                policy: issuer.policy.clone(),
                certificate: issuer.certificate.clone(),
                authorization: authorization.clone(),
                admission,
                hello,
                bound: answer,
                original,
                confirmation_attempted: false,
                confirmation: None,
            })
        })();
        let checked = frozen.remaining();
        if requested.is_err() || checked.is_err() {
            frozen.refuse();
            acquisition.refuse();
        }
        let app = requested?;
        checked?;
        Ok(app)
    }

    fn check(&mut self, costs: &Costs) -> Result<()> {
        let requested: Result<()> = (|| {
            self.admission.verify_data(
                &self.policy,
                &self.certificate,
                &self.authorization,
                self.original.sample()?.elapsed,
            )?;
            ensure!(
                self.admission.statement.process == *self.hello.data()
                    && self.hello.data() == self.bound.data(),
                "native_restore_app_retained_actor_changed"
            );
            MessageProcess::check_same_actor(
                &mut [&mut self.hello, &mut self.bound],
                &mut self.original,
                &costs.hashes(Subject::Requester),
            )?;
            self.original.remaining().map(|_| ())
        })();
        let checked = self.original.remaining();
        if requested.is_err() || checked.is_err() {
            self.original.refuse();
        }
        requested?;
        checked.map(|_| ())
    }
}

struct ClosingFreeze<'issuer> {
    issuance: &'issuer mut Issuance,
}

impl Issuance {
    fn require_open(&self) -> Result<()> {
        ensure!(
            matches!(self, Self::Open),
            "native_enrollment_issuance_closed"
        );
        Ok(())
    }

    fn close(&mut self) -> Result<ClosingFreeze<'_>> {
        self.require_open()?;
        *self = Self::Refused;
        Ok(ClosingFreeze { issuance: self })
    }
}

impl ClosingFreeze<'_> {
    fn retain_frozen(self, cohort: FrozenCohort) -> Result<()> {
        // Only the already-closed successful freeze tail can install this.
        // Open, a prior retained generation and every repeated freeze refuse.
        ensure!(
            matches!(self.issuance, Issuance::Refused),
            "native_restore_freeze_already_retained"
        );
        *self.issuance = Issuance::Frozen(Box::new(cohort));
        Ok(())
    }
}

impl FrozenCohort {
    fn check_prepared_confirmation(&mut self, costs: &Costs) -> Result<()> {
        let Some(RestoreAppAdmission::Retained(app)) =
            self.restore.as_mut().map(|entry| &mut entry.app)
        else {
            return Ok(());
        };
        let Some(confirmation) = app.confirmation.clone() else {
            return Ok(());
        };
        ensure!(
            app.confirmation_attempted,
            "native_restore_prepared_record_without_attempt"
        );
        let completion = self
            .completion
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("native_restore_completion_missing"))?;
        let RestoreRoleDecision::Retained(decision) = &self.role_decision else {
            anyhow::bail!("native_restore_role_decision_missing")
        };
        let statement = app.statement_data(costs)?;
        confirmation.verify_data(
            &app.policy,
            &self.certificate,
            (decision, completion),
            &statement,
            (
                &confirmation.statement.request,
                &confirmation.statement.challenge,
            ),
            self.original.sample()?.elapsed,
        )
    }

    fn capture(
        statement: protocol::FrozenIssuance,
        signature: String,
        certificate: &protocol::IssuerCertificate,
        peer: &mut MessageProcess,
        bound: &mut MessageProcess,
        acquisition: &mut NativeAcquisition,
        costs: &Costs,
    ) -> Result<Self> {
        // Cold issuer grants identify the already enrolled actors. Their old
        // expiry is not the lifetime of this authenticated freeze request.
        // Meet BOTH signed Current request ceilings with THIS actual original;
        // narrow preserves its origin, spent time and shared refusal state.
        let ceiling = statement
            .selection
            .current_deadline_data(acquisition.sample()?.elapsed)?;
        let mut original = acquisition.narrow(5, ceiling)?;
        let controller =
            peer.retain_message_anchor(&mut original, &costs.hashes(Subject::Requester))?;
        let bound =
            bound.retain_message_anchor(&mut original, &costs.hashes(Subject::Requester))?;
        let mut cohort = Self {
            statement,
            signature,
            certificate: certificate.clone(),
            controller,
            bound,
            original,
            restore_attempted: false,
            restore: None,
            finish_attempted: false,
            completion: None,
            role_decision: RestoreRoleDecision::Fresh,
        };
        cohort.check(costs)?;
        acquisition.remaining()?;
        Ok(cohort)
    }

    fn check(&mut self, costs: &Costs) -> Result<()> {
        let requested: Result<()> = (|| {
            self.original.remaining()?;
            ensure!(
                self.statement.issuer == self.certificate.digest()?,
                "native_restore_frozen_issuer_changed"
            );
            protocol::verify(
                &self.certificate.data.public_key,
                "restore-issuer-frozen",
                &self.statement,
                &self.signature,
            )?;
            ensure!(
                self.controller.data() == &self.statement.selection.controller.stage.data.process
                    && self.bound.data() == self.controller.data(),
                "native_restore_frozen_controller_changed"
            );
            MessageProcess::check_same_actor(
                &mut [&mut self.controller, &mut self.bound],
                &mut self.original,
                &costs.hashes(Subject::Requester),
            )?;
            self.original.remaining().map(|_| ())
        })();
        // App and Controller native observations remain independent even when
        // the first actor failed. A retained grant is never a delivery receipt.
        let app = match self.restore.as_mut().map(|restore| &mut restore.app) {
            Some(RestoreAppAdmission::Retained(app)) => app.check(costs),
            _ => Ok(()),
        };
        let confirmation = self.check_prepared_confirmation(costs);
        let checked = self.original.remaining();
        if requested.is_err() || app.is_err() || confirmation.is_err() || checked.is_err() {
            self.original.refuse();
        }
        requested?;
        app?;
        confirmation?;
        checked.map(|_| ())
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
    assert_not_impl!(IssuerState, Clone);
    assert_not_impl!(IssuerState, Copy);
    assert_not_impl!(IssuerState, Default);
    assert_not_impl!(IssuerState, Send);
    assert_not_impl!(IssuerState, Sync);
    assert_not_impl!(IssuerState, std::fmt::Debug);
    assert_not_impl!(IssuerState, serde::Serialize);
    assert_not_impl!(IssuerState, serde::Deserialize<'static>);
    assert_not_impl!(IssuerState, std::ops::Deref);
    assert_not_impl!(super::channel::IssuerRequestRoot<'static>, Clone);
    assert_not_impl!(super::channel::IssuerRequestRoot<'static>, Copy);
    assert_not_impl!(super::channel::IssuerRequestRoot<'static>, Default);
    assert_not_impl!(super::channel::IssuerRequestRoot<'static>, Send);
    assert_not_impl!(super::channel::IssuerRequestRoot<'static>, Sync);
    assert_not_impl!(super::channel::IssuerRequestRoot<'static>, std::fmt::Debug);
    assert_not_impl!(super::channel::IssuerRequestRoot<'static>, serde::Serialize);
    assert_not_impl!(
        super::channel::IssuerRequestRoot<'static>,
        serde::Deserialize<'static>
    );
    assert_not_impl!(super::channel::IssuerRequestRoot<'static>, std::ops::Deref);
    assert_not_impl!(super::channel::IssuerRequestRoot<'static>, rustix::fd::AsFd);
    assert_not_impl!(
        super::channel::IssuerRequestRoot<'static>,
        std::os::fd::AsRawFd
    );
    assert_not_impl!(AppConfirmationAttempt<'static, 'static>, Clone);
    assert_not_impl!(AppConfirmationAttempt<'static, 'static>, Copy);
    assert_not_impl!(AppConfirmationAttempt<'static, 'static>, Default);
    assert_not_impl!(AppConfirmationAttempt<'static, 'static>, Send);
    assert_not_impl!(AppConfirmationAttempt<'static, 'static>, Sync);
    assert_not_impl!(AppConfirmationAttempt<'static, 'static>, std::fmt::Debug);
    assert_not_impl!(AppConfirmationAttempt<'static, 'static>, serde::Serialize);
    assert_not_impl!(
        AppConfirmationAttempt<'static, 'static>,
        serde::Deserialize<'static>
    );
    assert_not_impl!(FrozenCohort, Clone);
    assert_not_impl!(FrozenCohort, Copy);
    assert_not_impl!(FrozenCohort, Default);
    assert_not_impl!(FrozenCohort, Send);
    assert_not_impl!(FrozenCohort, Sync);
    assert_not_impl!(FrozenCohort, std::fmt::Debug);
    assert_not_impl!(FrozenCohort, serde::Serialize);
    assert_not_impl!(FrozenCohort, serde::Deserialize<'static>);
    assert_not_impl!(FrozenCohort, std::ops::Deref);
    assert_not_impl!(FrozenCohort, AsRef<std::fs::File>);
    assert_not_impl!(FrozenCohort, std::borrow::Borrow<std::fs::File>);
    assert_not_impl!(AuthorizedRestoreApp, Clone);
    assert_not_impl!(AuthorizedRestoreApp, Copy);
    assert_not_impl!(AuthorizedRestoreApp, Default);
    assert_not_impl!(AuthorizedRestoreApp, Send);
    assert_not_impl!(AuthorizedRestoreApp, Sync);
    assert_not_impl!(AuthorizedRestoreApp, std::fmt::Debug);
    assert_not_impl!(AuthorizedRestoreApp, serde::Serialize);
    assert_not_impl!(AuthorizedRestoreApp, serde::Deserialize<'static>);
    assert_not_impl!(AuthorizedRestoreApp, std::ops::Deref);
    assert_not_impl!(AuthorizedRestoreApp, AsRef<std::fs::File>);
    assert_not_impl!(AuthorizedRestoreApp, std::borrow::Borrow<std::fs::File>);
    assert_not_impl!(ClosingFreeze<'static>, Clone);
    assert_not_impl!(ClosingFreeze<'static>, Copy);
    assert_not_impl!(ClosingFreeze<'static>, Default);
    assert_not_impl!(ClosingFreeze<'static>, Send);
    assert_not_impl!(ClosingFreeze<'static>, Sync);
    assert_not_impl!(ClosingFreeze<'static>, std::fmt::Debug);
    assert_not_impl!(ClosingFreeze<'static>, serde::Serialize);
    assert_not_impl!(ClosingFreeze<'static>, serde::Deserialize<'static>);
    assert_not_impl!(ClosingFreeze<'static>, std::ops::Deref);
    assert_not_impl!(ClosingFreeze<'static>, AsRef<std::fs::File>);
    assert_not_impl!(ClosingFreeze<'static>, std::borrow::Borrow<std::fs::File>);
    assert_not_impl!(IssuerConnectionAttempt, Clone);
    assert_not_impl!(IssuerConnectionAttempt, Copy);
    assert_not_impl!(IssuerConnectionAttempt, Default);
    assert_not_impl!(IssuerConnectionAttempt, Send);
    assert_not_impl!(IssuerConnectionAttempt, Sync);
    assert_not_impl!(IssuerConnectionAttempt, std::fmt::Debug);
    assert_not_impl!(IssuerConnectionAttempt, serde::Serialize);
    assert_not_impl!(IssuerConnectionAttempt, serde::Deserialize<'static>);
    assert_not_impl!(IssuerConnectionAttempt, rustix::fd::AsFd);
    assert_not_impl!(IssuerConnectionAttempt, std::os::fd::AsRawFd);
    assert_not_impl!(IssuerConnectionAttempt, std::ops::Deref);
    assert_not_impl!(IssuerConnectionAttempt, AsRef<std::fs::File>);
    assert_not_impl!(IssuerConnectionAttempt, std::borrow::Borrow<std::fs::File>);
};

/// The one accepted issuer exchange. Actual admitted sub-observations, raw
/// receipts and successful actors stay here through request and parent health.
/// No role/owner/descriptor getter, callback, fresh request or authority exists.
pub(super) struct IssuerConnectionAttempt {
    process: Option<crate::security_epoch::NativeProcessObservation>,
    namespace: Option<crate::security_epoch::NativeNamespaceObservation>,
    current: Option<SelfSnapshot>,
    courier_self_attempted: bool,
    courier_self_root: Option<std::fs::File>,
    courier_self_original: Option<super::owner::BackupSubmitOriginal>,
    courier_self_data: Option<protocol::PidfsComparisonData>,
    courier_comparison_attempted: bool,
    courier_comparison: Option<CourierSelfComparisonData>,
    peer: Option<MessageProcess>,
    hello_raw: Option<rustix::net::ReceivedPidfdPacket>,
    hello_packet: Option<Packet>,
    backup_raw: Option<rustix::net::ReceivedPidfdRightsPacket>,
    backup_packet: Option<Packet>,
    anchors: Option<ForwardedJobAnchors>,
    observer_entry: Option<(u32, u64, NativeRole)>,
    observer_intent: Option<String>,
    socket: Option<std::rc::Rc<std::fs::File>>,
    original: Option<super::owner::BackupSubmitOriginal>,
    hello_attempted: bool,
    backup_attempted: bool,
    refused: bool,
}

/// Historical scalar projections rooted in THIS request's live native owners.
/// No serialization, getter, native resource, clock or authority is supplied.
struct CourierSelfComparisonData {
    issuer_self_root: protocol::PidfsComparisonData,
    issuer: protocol::ProcessData,
    courier_root: protocol::PidfsComparisonData,
    courier: protocol::ProcessData,
}

/// Pure comparison of bounded historical projections only. The sole native
/// caller checks the actual owners first; success grants no clock or role.
fn compare_courier_clock_data(
    issuer: &protocol::ProcessData,
    job: &protocol::ProcessData,
) -> Result<()> {
    const NAMES: [&str; 6] = ["cgroup", "mnt", "pid", "time", "time_for_children", "user"];
    ensure!(
        issuer.namespaces.keys().map(String::as_str).eq(NAMES)
            && job.namespaces.keys().map(String::as_str).eq(NAMES),
        "native_issuer_courier_namespace_catalog"
    );
    ensure!(
        issuer.boot == job.boot,
        "native_issuer_courier_boot_changed"
    );
    for name in ["time", "time_for_children", "user"] {
        ensure!(
            issuer.namespaces[name] == job.namespaces[name],
            "native_issuer_courier_time_namespace_changed"
        );
    }
    Ok(())
}

impl IssuerConnectionAttempt {
    pub(super) fn empty() -> Self {
        Self {
            process: None,
            namespace: None,
            current: None,
            courier_self_attempted: false,
            courier_self_root: None,
            courier_self_original: None,
            courier_self_data: None,
            courier_comparison_attempted: false,
            courier_comparison: None,
            peer: None,
            hello_raw: None,
            hello_packet: None,
            backup_raw: None,
            backup_packet: None,
            anchors: None,
            observer_entry: None,
            observer_intent: None,
            socket: None,
            original: None,
            hello_attempted: false,
            backup_attempted: false,
            refused: false,
        }
    }

    /// The one fixed issuer admission prefix; fields stay in this attempt.
    /// No snapshot, role, signing loan or authority witness is returned.
    pub(super) fn admit_issuer_prefix(
        &mut self,
        issuer: &IssuerOwner,
        acquisition: &mut NativeAcquisition,
        costs: &Costs,
    ) -> Result<()> {
        let current_policy = super::birth::load_policy(acquisition)?;
        issuer
            .policy
            .require_retained_revision_data(&current_policy)?;
        ensure!(
            current_policy == issuer.policy,
            "native_enrollment_operator_selection_changed"
        );
        costs.measure(Operation::IssuerSnapshot, || {
            SelfSnapshot::acquire_into(
                &issuer.policy.issuer_code,
                acquisition,
                &costs.hashes(Subject::Issuer),
                &mut self.process,
                &mut self.namespace,
                &mut self.current,
            )
        })?;
        let current = self
            .current
            .as_mut()
            .context("native_issuer_snapshot_missing")?;
        current.require_node_init(acquisition)?;
        ensure!(
            current.data == issuer.certificate.data.process,
            "native_enrollment_issuer_identity_changed"
        );
        Ok(())
    }

    /// Fixed current-self resource only. This borrows the actual snapshot
    /// from this request's prefix, not certificate/birth or caller DATA.
    /// Neither a native clock-domain proof nor any ready/role is returned.
    pub(super) fn capture_courier_self_root(
        &mut self,
        original: &mut NativeAcquisition,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ensure!(
                !std::mem::replace(&mut self.courier_self_attempted, true)
                    && !self.refused
                    && self.courier_self_root.is_none()
                    && self.courier_self_data.is_none()
                    && self.courier_self_original.is_none()
                    && !self.courier_comparison_attempted
                    && self.courier_comparison.is_none(),
                "native_issuer_courier_self_spent"
            );
            self.courier_self_original =
                Some(super::owner::BackupSubmitOriginal::capture(original)?);
            self.current
                .as_mut()
                .context("native_issuer_snapshot_missing")?
                .check(original)?;
            self.courier_self_root = Some(std::fs::File::from(rustix::process::pidfd_open(
                rustix::process::getpid(),
                rustix::process::PidfdFlags::empty(),
            )?));
            self.courier_self_data = Some(pidfs_data(
                self.courier_self_root
                    .as_ref()
                    .expect("installed actual issuer self root")
                    .as_fd(),
                original,
            )?);
            self.current
                .as_mut()
                .expect("same actual request snapshot")
                .check(original)?;
            original.remaining().map(|_| ())
        }));
        let resource = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.post_courier_self_root(original)
        }));
        let original_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            original.remaining().map(|_| ())
        }));
        if !matches!(&requested, Ok(Ok(())))
            || !matches!(&resource, Ok(Ok(())))
            || !matches!(&original_post, Ok(Ok(())))
        {
            self.refused = true;
            original.refuse();
        }
        match crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
            requested,
            resource,
            original_post,
        ]) {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }

    pub(super) fn post_courier_self_root(
        &mut self,
        original: &mut NativeAcquisition,
    ) -> Result<()> {
        if !self.courier_self_attempted
            && self.courier_self_root.is_none()
            && self.courier_self_data.is_none()
            && self.courier_self_original.is_none()
            && !self.courier_comparison_attempted
            && self.courier_comparison.is_none()
        {
            return original.remaining().map(|_| ());
        }
        let binding = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ensure!(
                self.courier_self_attempted,
                "native_issuer_courier_self_unentered"
            );
            self.courier_self_original
                .as_mut()
                .context("native_issuer_courier_self_original_missing")?
                .check(original)
        }));
        let resource = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let root = self
                .courier_self_root
                .as_ref()
                .context("native_issuer_courier_self_root_missing")?;
            let actual = pidfs_data(root.as_fd(), original)?;
            let expected = self
                .courier_self_data
                .as_ref()
                .context("native_issuer_courier_self_baseline_missing")?;
            ensure!(&actual == expected, "native_issuer_courier_self_changed");
            if let Some(data) = &self.courier_comparison {
                ensure!(
                    data.issuer_self_root == actual
                        && data.issuer.boot == actual.boot
                        && self
                            .current
                            .as_ref()
                            .context("native_issuer_snapshot_missing")?
                            .data
                            == data.issuer
                        && data.courier_root.boot == actual.boot
                        && data.courier.boot == actual.boot,
                    "native_issuer_courier_comparison_changed"
                );
            }
            original.remaining().map(|_| ())
        }));
        if !matches!(&binding, Ok(Ok(()))) || !matches!(&resource, Ok(Ok(()))) {
            self.refused = true;
            original.refuse();
        }
        match crate::security_epoch::bootstrap::settle_scheduled_backup_posts([binding, resource]) {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }

    /// Sole fixed caller is the checked PendingJobSender comparison. Borrow
    /// actual actors, never claimed projections or an independently lent self.
    pub(super) fn compare_courier_self_fixed(
        &mut self,
        message: &mut MessageProcess,
        connector: &mut MessageProcess,
        received: &rustix::net::ReceivedPidfdPacket,
        original: &mut NativeAcquisition,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ensure!(
                !std::mem::replace(&mut self.courier_comparison_attempted, true)
                    && self.courier_comparison.is_none()
                    && !self.refused,
                "native_issuer_courier_comparison_spent"
            );
            self.post_courier_self_root(original)?;
            self.current
                .as_mut()
                .context("native_issuer_snapshot_missing")?
                .check(original)?;
            MessageProcess::check_same_actor(
                &mut [&mut *message, &mut *connector],
                original,
                &super::issuer_costs::HashCosts::disabled(),
            )?;
            message.require_courier_packet_root(received, original)?;
            connector.require_courier_packet_root(received, original)?;
            let current = self.current.as_ref().expect("same actual request snapshot");
            let peer = message.data();
            compare_courier_clock_data(&current.data, peer)?;
            // No sample/start-tick arithmetic, remote clock adoption, or nonce
            // domain comparison. PID/mount/cgroup need not equal across actors.
            self.courier_comparison = Some(CourierSelfComparisonData {
                issuer_self_root: self
                    .courier_self_data
                    .as_ref()
                    .context("native_issuer_courier_self_baseline_missing")?
                    .clone(),
                issuer: current.data.clone(),
                courier_root: pidfs_data(received.process.as_fd(), original)?,
                courier: peer.clone(),
            });
            Ok(())
        }));
        let self_root = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.post_courier_self_root(original)
        }));
        let process =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.post_process(original)));
        let namespace = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.post_namespace(original)
        }));
        let message_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            message.check_identity(original, &super::issuer_costs::HashCosts::disabled())
        }));
        let connector_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            connector.check_identity(original, &super::issuer_costs::HashCosts::disabled())
        }));
        let packet = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            pidfs_data(received.process.as_fd(), original).map(|_| ())
        }));
        let original_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            original.remaining().map(|_| ())
        }));
        if [
            &requested,
            &self_root,
            &process,
            &namespace,
            &message_post,
            &connector_post,
            &packet,
            &original_post,
        ]
        .iter()
        .any(|x| !matches!(x, Ok(Ok(()))))
        {
            self.refused = true;
            original.refuse();
        }
        match crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
            requested,
            self_root,
            process,
            namespace,
            message_post,
            connector_post,
            packet,
            original_post,
        ]) {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }

    pub(super) fn begin_hello(
        &mut self,
        socket: &std::rc::Rc<std::fs::File>,
        original: &mut NativeAcquisition,
    ) -> Result<()> {
        ensure!(
            !self.hello_attempted
                && !self.refused
                && self.socket.is_none()
                && self.original.is_none()
                && self.hello_raw.is_none()
                && self.hello_packet.is_none()
                && self.peer.is_none(),
            "native_issuer_hello_attempt_spent"
        );
        self.hello_attempted = true;
        self.socket = Some(std::rc::Rc::clone(socket));
        self.original = Some(super::owner::BackupSubmitOriginal::capture(original)?);
        Ok(())
    }

    // The fixed Channel receiver prevalidates the empty slot BEFORE waiting.
    // No check/callback/drop of another owner intervenes in this inert install.
    pub(super) fn retain_hello(&mut self, received: rustix::net::ReceivedPidfdPacket) {
        self.hello_raw = Some(received);
    }

    pub(super) fn admit_received_hello(
        &mut self,
        bytes: &[u8],
        policy: &EnrollmentPolicy,
        socket: &std::rc::Rc<std::fs::File>,
        original: &mut NativeAcquisition,
        costs: &super::issuer_costs::HashCosts,
    ) -> Result<Option<super::handshake::Frame>> {
        self.require_binding(socket, original)?;
        let packet = protocol::decode(bytes)?;
        let role = match &packet {
            Packet::StageHello { role, .. } => *role,
            Packet::FreezeHello { .. }
            | Packet::BackupObserveHello { .. }
            | Packet::RestorePrepareHello { .. }
            | Packet::RestoreFinishHello { .. }
            | Packet::RestoreRoleHello { .. } => NativeRole::EpochController,
            Packet::RestoreAppHello { .. } | Packet::RestoreAppConfirmHello { .. } => {
                NativeRole::AppHost
            }
            _ => anyhow::bail!("native_enrollment_role_order"),
        };
        let received = self
            .hello_raw
            .take()
            .context("native_issuer_hello_receipt_missing")?;
        self.peer = Some(MessageProcess::receive(
            received,
            policy.code(role),
            original,
            costs,
        )?);
        let frame = packet.frame();
        self.hello_packet = Some(packet);
        Ok(frame)
    }

    pub(super) fn begin_backup(
        &mut self,
        socket: &std::rc::Rc<std::fs::File>,
        original: &mut NativeAcquisition,
    ) -> Result<()> {
        self.require_binding(socket, original)?;
        ensure!(
            !self.backup_attempted
                && !self.refused
                && self.backup_raw.is_none()
                && self.backup_packet.is_none()
                && self.anchors.is_none()
                && self.peer.is_some(),
            "native_issuer_backup_attempt_spent"
        );
        self.backup_attempted = true;
        Ok(())
    }

    pub(super) fn retain_backup(&mut self, received: rustix::net::ReceivedPidfdRightsPacket) {
        self.backup_raw = Some(received);
    }

    pub(super) fn admit_received_backup(
        &mut self,
        bytes: &[u8],
        code: &day2_capabilities::Digest,
        socket: &std::rc::Rc<std::fs::File>,
        original: &mut NativeAcquisition,
        costs: &super::issuer_costs::HashCosts,
    ) -> Result<Option<super::handshake::Frame>> {
        self.require_binding(socket, original)?;
        let packet = protocol::decode(bytes)?;
        ensure!(
            matches!(packet, Packet::BackupObserveBind { .. }),
            "native_backup_observation_order"
        );
        let received = self
            .backup_raw
            .take()
            .context("native_issuer_backup_receipt_missing")?;
        self.anchors = Some(ForwardedJobAnchors::receive(
            received,
            self.peer
                .as_mut()
                .context("native_issuer_controller_missing")?,
            code,
            original,
            costs,
        )?);
        let frame = packet.frame();
        self.backup_packet = Some(packet);
        Ok(frame)
    }

    fn require_binding(
        &mut self,
        socket: &std::rc::Rc<std::fs::File>,
        original: &mut NativeAcquisition,
    ) -> Result<()> {
        ensure!(
            !self.refused
                && self
                    .socket
                    .as_ref()
                    .is_some_and(|saved| std::rc::Rc::ptr_eq(saved, socket)),
            "native_issuer_attempt_channel_changed"
        );
        self.original
            .as_mut()
            .context("native_issuer_attempt_original_missing")?
            .check(original)
    }

    pub(super) fn post_process(&mut self, original: &mut NativeAcquisition) -> Result<()> {
        if let Some(current) = &mut self.current {
            current.process.check(original)?;
        } else if let Some(process) = &mut self.process {
            process.check(original)?;
        }
        Ok(())
    }

    pub(super) fn post_namespace(&mut self, original: &mut NativeAcquisition) -> Result<()> {
        if let Some(current) = &mut self.current {
            current.namespace.check(original)?;
        } else if let Some(namespace) = &mut self.namespace {
            namespace.check(original)?;
        }
        Ok(())
    }

    pub(super) fn post_peer(
        &mut self,
        original: &mut NativeAcquisition,
        costs: &Costs,
    ) -> Result<()> {
        if let Some(peer) = &mut self.peer {
            peer.check_identity(original, &costs.hashes(Subject::Requester))?;
        }
        Ok(())
    }

    pub(super) fn post_anchors(
        &mut self,
        original: &mut NativeAcquisition,
        costs: &Costs,
    ) -> Result<()> {
        if let Some(anchors) = &mut self.anchors {
            anchors.check(original, &costs.hashes(Subject::Requester))?;
        }
        Ok(())
    }

    pub(super) fn post_original(&mut self, original: &mut NativeAcquisition) -> Result<()> {
        if let Some(saved) = &mut self.original {
            saved.check(original)?;
        } else {
            original.remaining()?;
        }
        Ok(())
    }

    pub(super) fn refuse_exchange(
        &mut self,
        channel: Option<&mut Channel>,
        original: &mut NativeAcquisition,
    ) {
        self.refused = true;
        if let Some(channel) = channel {
            channel.refuse();
        }
        original.refuse();
    }
}

impl Drop for IssuerConnectionAttempt {
    fn drop(&mut self) {
        // Negative local retirement only. A successful FREEZE/restore may have
        // transferred genuine child originals; do NOT poison those on success.
        self.refused = true;
    }
}

pub(super) fn run() -> Result<()> {
    let mut issuer = IssuerOwner::born()?;
    let mut state = IssuerState::capture(&issuer);
    let mut recorder = Recorder::new(std::io::stderr());
    loop {
        super::channel::IssuerRequestRoot::capture(&mut issuer)
            .run_once(&mut state, &mut recorder)?;
    }
}

pub(super) fn serve(
    issuer: &mut IssuerOwner,
    state: &mut IssuerState,
    channel: &mut Channel,
    acquisition: &mut NativeAcquisition,
    costs: &Costs,
    attempt: &mut IssuerConnectionAttempt,
) -> Result<()> {
    state.require_issuer(issuer)?;
    let IssuerState {
        enrolled, issuance, ..
    } = state;
    // The closed selector installs the actual packet/sender before later
    // remaining/transcript checks. No success-only tuple may escape first.
    costs.measure(Operation::Hello, || {
        channel.receive_role_into(
            &issuer.policy,
            attempt,
            acquisition,
            &costs.hashes(Subject::Requester),
        )
    })?;
    let packet = attempt
        .hello_packet
        .take()
        .context("native_issuer_hello_packet_missing")?;
    if let Packet::BackupObserveHello {
        policy,
        public_key,
        request,
        intent,
    } = packet
    {
        return backup_observe(
            issuer,
            enrolled,
            issuance,
            (channel, acquisition),
            costs,
            attempt,
            BackupObservationHello {
                policy,
                public_key,
                request,
                intent,
            },
        );
    }
    let current = attempt
        .current
        .as_mut()
        .context("native_issuer_snapshot_missing")?;
    let peer = attempt
        .peer
        .as_mut()
        .context("native_issuer_peer_missing")?;
    if let Packet::FreezeHello { selection, request } = packet {
        return freeze(
            issuer,
            enrolled,
            issuance,
            (channel, acquisition),
            (costs, current, peer),
            *selection,
            request,
        );
    }
    match packet {
        Packet::RestorePrepareHello {
            authorization,
            request,
        } => {
            let Issuance::Frozen(cohort) = issuance else {
                anyhow::bail!("native_restore_frozen_generation_required");
            };
            return restore_prepare(
                issuer,
                cohort,
                (channel, acquisition),
                (costs, current, peer),
                *authorization,
                request,
            );
        }
        Packet::RestoreAppHello { request } => {
            let Issuance::Frozen(cohort) = issuance else {
                anyhow::bail!("native_restore_frozen_generation_required");
            };
            return restore_app(
                issuer,
                cohort,
                (channel, acquisition),
                (costs, current, peer),
                *request,
            );
        }
        Packet::RestoreFinishHello {
            completion,
            request,
        } => {
            let Issuance::Frozen(cohort) = issuance else {
                anyhow::bail!("native_restore_frozen_generation_required");
            };
            return restore_finish(
                issuer,
                cohort,
                (channel, acquisition),
                (costs, current, peer),
                *completion,
                request,
            );
        }
        Packet::RestoreAppConfirmHello { decision, request } => {
            let Issuance::Frozen(cohort) = issuance else {
                anyhow::bail!("native_restore_frozen_generation_required")
            };
            return restore_app_confirmation(
                issuer,
                cohort,
                (channel, acquisition),
                (costs, current, peer),
                *decision,
                request,
            );
        }
        Packet::RestoreRoleHello {
            completion,
            request,
        } => {
            let Issuance::Frozen(cohort) = issuance else {
                anyhow::bail!("native_restore_frozen_generation_required");
            };
            return restore_role_decision(
                issuer,
                cohort,
                (channel, acquisition),
                (costs, current, peer),
                *completion,
                request,
            );
        }
        _ => {}
    }
    issuance.require_open()?;
    let Packet::StageHello {
        policy,
        role,
        purpose,
        public_key,
        request,
    } = packet
    else {
        anyhow::bail!("native_enrollment_role_order")
    };
    purpose.require_role(role)?;
    ensure!(
        policy == issuer.policy.digest()?,
        "native_enrollment_policy_mismatch"
    );
    decode_key(&public_key)?;
    let identity = (peer.data().process, peer.data().start_ticks, role);
    if let Some(existing) = enrolled.get(&identity) {
        ensure!(
            existing.public_key == public_key && existing.process == *peer.data(),
            "native_enrollment_process_rekey_refused"
        );
    } else {
        ensure!(enrolled.len() < 1024, "native_enrollment_table_full");
    }
    runtime::require_common(peer.data(), &issuer.certificate.data.process)?;
    let challenge = protocol::nonce("role-bind")?;
    channel.send(
        &Packet::StageNonce {
            request: request.clone(),
            challenge: challenge.clone(),
        },
        acquisition,
    )?;
    let (packet, mut bound) = costs.measure(Operation::Bind, || {
        channel.receive(
            issuer.policy.code(role),
            acquisition,
            &costs.hashes(Subject::Requester),
        )
    })?;
    let Packet::StageBind {
        policy: selected,
        role: selected_role,
        purpose: selected_purpose,
        public_key: selected_key,
        request: echoed,
        challenge: answered,
        signature,
    } = packet
    else {
        anyhow::bail!("native_enrollment_role_order")
    };
    ensure!(
        selected == policy
            && selected_role == role
            && selected_purpose == purpose
            && selected_key == public_key
            && echoed == request
            && answered == challenge
            && peer.data() == bound.data(),
        "native_enrollment_role_binding"
    );
    protocol::verify(
        &public_key,
        "role-bind",
        &(&policy, role, purpose, &public_key, &request, &challenge),
        &signature,
    )?;
    let runtime = costs.measure(Operation::Runtime, || {
        runtime::current(&issuer.policy, role, peer, acquisition, costs)
    })?;
    if let Some(existing) = enrolled.get(&identity) {
        ensure!(
            existing.runtime == runtime,
            "native_enrollment_runtime_incarnation_changed"
        );
    }
    costs.measure(Operation::ParentBeforeGrant, || {
        issuer
            .parent
            .check_identity(acquisition, &costs.hashes(Subject::ParentBefore))
    })?;
    issuer.certificate.verify(&issuer.policy)?;
    MessageProcess::check_same_actor(
        &mut [peer, &mut bound],
        acquisition,
        &costs.hashes(Subject::Requester),
    )?;
    let (origin, _) = acquisition.interval_data()?;
    // Serving this request still has the original five-second issuer budget.
    // A signed closed purpose may carry its separate subsequent interval;
    // it never widens this authentication budget or another purpose.
    let deadline = origin
        .checked_add(purpose.limit())
        .ok_or_else(|| anyhow::anyhow!("native_enrollment_stage_interval_overflow"))?;
    let data = StageData {
        issuer: issuer.certificate.digest()?,
        policy,
        role,
        purpose,
        public_key: public_key.clone(),
        challenge,
        request,
        process: peer.data().clone(),
        runtime: runtime.clone(),
        origin_ns: origin.as_nanos().try_into()?,
        deadline_ns: deadline.as_nanos().try_into()?,
    };
    let stage = SignedStage {
        signature: issuer.key.sign("role-stage", &data)?,
        data,
    };
    // Bind before the ambiguous send. Losing a reply never enables a new key
    // or reconstructs the lost native owner from a stored row.
    enrolled.entry(identity).or_insert_with(|| Enrollment {
        public_key,
        process: peer.data().clone(),
        runtime,
        backup_intent: None,
        backup_anchors: None,
        backup_spent: false,
    });
    costs.measure(Operation::ParentBeforePublish, || {
        issuer
            .parent
            .check_identity(acquisition, &costs.hashes(Subject::ParentBefore))
    })?;
    current.check(acquisition)?;
    channel.send(
        &Packet::StageGrant {
            certificate: issuer.certificate.clone(),
            stage: Box::new(stage),
        },
        acquisition,
    )?;
    Ok(())
}

// No replacement enrollment table, expiry pruning or issuer restart adoption.
// Only the actual serial grant loop can close itself. This proves only new
// role/cold-peer exclusion, not termination of any business/remote right.
fn freeze(
    issuer: &mut IssuerOwner,
    enrolled: &BTreeMap<(u32, u64, super::NativeRole), Enrollment>,
    issuance: &mut Issuance,
    transport: (&mut Channel, &mut NativeAcquisition),
    observations: (&Costs, &mut SelfSnapshot, &mut MessageProcess),
    selection: protocol::FreezeSelection,
    request: day2_capabilities::Digest,
) -> Result<()> {
    use super::NativeRole;
    let (channel, acquisition) = transport;
    let (costs, current, peer) = observations;
    issuance.require_open()?;
    let controller = &selection.controller;
    let app = &selection.app;
    let now = acquisition.sample()?.elapsed;
    for (statement, role) in [
        (app, NativeRole::AppHost),
        (controller, NativeRole::EpochController),
    ] {
        ensure!(
            statement.certificate == issuer.certificate
                && statement.stage.data.issuer == issuer.certificate.digest()?
                && statement.stage.data.policy == issuer.policy.digest()?
                && statement.stage.data.role == role,
            "native_restore_issuer_selection_changed"
        );
        statement.validate_issued_request_data(&issuer.policy, &issuer.certificate, role, now)?;
        let key = (
            statement.stage.data.process.process,
            statement.stage.data.process.start_ticks,
            role,
        );
        let actual = enrolled
            .get(&key)
            .ok_or_else(|| anyhow::anyhow!("native_restore_actor_not_enrolled"))?;
        ensure!(
            actual.process == statement.stage.data.process
                && actual.runtime == statement.stage.data.runtime
                && actual.public_key == statement.stage.data.public_key,
            "native_restore_actor_changed"
        );
    }
    ensure!(
        peer.data() == &controller.stage.data.process
            && app.stage.data.process != controller.stage.data.process,
        "native_restore_controller_sender_changed"
    );
    let challenge = protocol::nonce("restore-issuer-freeze")?;
    channel.send(
        &Packet::FreezeNonce {
            request: request.clone(),
            challenge: challenge.clone(),
        },
        acquisition,
    )?;
    let (packet, mut bound) = channel.receive(
        issuer.policy.code(NativeRole::EpochController),
        acquisition,
        &costs.hashes(Subject::Requester),
    )?;
    let Packet::FreezeBind {
        selection: selected,
        request: echoed,
        challenge: answered,
        signature,
    } = packet
    else {
        anyhow::bail!("native_restore_freeze_order");
    };
    ensure!(
        *selected == selection && echoed == request && answered == challenge,
        "native_restore_freeze_binding_changed"
    );
    protocol::verify(
        &controller.stage.data.public_key,
        "restore-issuer-freeze",
        &(&selection, &request, &challenge),
        &signature,
    )?;
    MessageProcess::check_same_actor(
        &mut [peer, &mut bound],
        acquisition,
        &costs.hashes(Subject::Requester),
    )?;
    issuer
        .parent
        .check_identity(acquisition, &costs.hashes(Subject::ParentBefore))?;
    // Arm before inspecting/publishing. Unsupported historical actors and a
    // failed/lost reply leave this issuer closed forever, never retryable.
    let closing = issuance.close()?;
    ensure!(enrolled.len() == 2, "native_restore_unclosed_role_cohort");
    let statement = protocol::FrozenIssuance {
        policy: issuer.policy.digest()?,
        issuer: issuer.certificate.digest()?,
        cohort: selection.history_digest()?,
        selection,
        request,
        challenge,
    };
    let signature = issuer.key.sign("restore-issuer-frozen", &statement)?;
    // Recheck this Current request after nonce/bind IO on the same clock.
    // The historical cold grant is identity, never a renewed request deadline.
    // This is DATA validation, not App liveness or complete business Stop.
    let now = acquisition.sample()?.elapsed;
    for (statement, role) in [
        (&statement.selection.app, NativeRole::AppHost),
        (&statement.selection.controller, NativeRole::EpochController),
    ] {
        statement.validate_issued_request_data(&issuer.policy, &issuer.certificate, role, now)?;
    }
    // Same publication guards as enrollment, on the actual entry snapshot and
    // original request acquisition; freezing is not an issuer-check exemption.
    issuer.certificate.verify(&issuer.policy)?;
    issuer
        .parent
        .check_identity(acquisition, &costs.hashes(Subject::ParentBefore))?;
    current.check(acquisition)?;
    acquisition.remaining()?;
    let sent = channel.send(
        &Packet::FreezeGrant {
            statement: Box::new(statement.clone()),
            signature: signature.clone(),
        },
        acquisition,
    );
    // Retained native postchecks are mandatory even on a primary send error.
    // The primary error wins and the closed generation cannot become available.
    let retained = FrozenCohort::capture(
        statement,
        signature,
        &issuer.certificate,
        peer,
        &mut bound,
        acquisition,
        costs,
    );
    sent?;
    let cohort = retained?;
    closing.retain_frozen(cohort)
}

/// The original retained generation and actual kernel sender anchors survive
/// every restore request. New request clocks may only TIGHTEN its ceiling.
fn restore_publish_check(
    issuer: &mut IssuerOwner,
    cohort: &mut FrozenCohort,
    acquisition: &mut NativeAcquisition,
    current: &mut SelfSnapshot,
    costs: &Costs,
) -> Result<()> {
    cohort.check(costs)?;
    issuer.certificate.verify(&issuer.policy)?;
    ensure!(
        issuer.certificate == cohort.certificate,
        "native_restore_issuer_generation_changed"
    );
    issuer
        .parent
        .check_identity(acquisition, &costs.hashes(Subject::ParentBefore))?;
    current.check(acquisition)?;
    acquisition.remaining()?;
    cohort.original.remaining()?;
    Ok(())
}

/// One authenticated Controller authorization, armed before the nonce/send.
/// Lost replies or failed posts permanently refuse this retained generation.
fn restore_prepare(
    issuer: &mut IssuerOwner,
    cohort: &mut FrozenCohort,
    transport: (&mut Channel, &mut NativeAcquisition),
    observations: (&Costs, &mut SelfSnapshot, &mut MessageProcess),
    authorization: protocol::RestoreAuthorizationData,
    request: day2_capabilities::Digest,
) -> Result<()> {
    let (channel, acquisition) = transport;
    let (costs, current, peer) = observations;
    let requested = (|| {
        ensure!(
            !cohort.restore_attempted && cohort.restore.is_none(),
            "native_restore_authorization_attempt_spent"
        );
        // Permanent one-shot BEFORE any possible restore nonce or grant send.
        cohort.restore_attempted = true;
        restore_publish_check(issuer, cohort, acquisition, current, costs)?;
        let now = acquisition.sample()?.elapsed;
        authorization.validate_data(&issuer.policy, &issuer.certificate, now)?;
        ensure!(
            authorization.frozen
                == day2_capabilities::Digest::of(&(
                    "day2-native-frozen-issuer-v1",
                    &cohort.statement,
                    &cohort.signature
                ))?
                && authorization.controller == cohort.statement.selection.controller.digest()?
                && peer.data() == cohort.controller.data(),
            "native_restore_authorizing_controller_changed"
        );
        runtime::require_common(peer.data(), &issuer.certificate.data.process)?;
        MessageProcess::check_same_actor(
            &mut [&mut cohort.controller, &mut cohort.bound, peer],
            acquisition,
            &costs.hashes(Subject::Requester),
        )?;
        let challenge = protocol::nonce("restore-controller-authorize")?;
        channel.send(
            &Packet::RestorePrepareNonce {
                authorization: authorization.digest_data()?,
                request: request.clone(),
                challenge: challenge.clone(),
            },
            acquisition,
        )?;
        let (packet, mut bound) = channel.receive(
            issuer.policy.code(super::NativeRole::EpochController),
            acquisition,
            &costs.hashes(Subject::Requester),
        )?;
        let Packet::RestorePrepareBind {
            authorization: selected,
            request: echoed,
            challenge: answered,
            signature,
        } = packet
        else {
            anyhow::bail!("native_restore_authorization_order");
        };
        ensure!(
            *selected == authorization && echoed == request && answered == challenge,
            "native_restore_authorization_binding_changed"
        );
        protocol::verify(
            &cohort.statement.selection.controller.stage.data.public_key,
            "restore-controller-authorize",
            &(&authorization, &request, &challenge),
            &signature,
        )?;
        MessageProcess::check_same_actor(
            &mut [&mut cohort.controller, &mut cohort.bound, peer, &mut bound],
            acquisition,
            &costs.hashes(Subject::Requester),
        )?;
        restore_publish_check(issuer, cohort, acquisition, current, costs)?;
        let (_, frozen_ceiling) = cohort.original.interval_data()?;
        let (_, request_ceiling) = acquisition.interval_data()?;
        let effective = std::time::Duration::from_nanos(authorization.parent_deadline_ns)
            .min(frozen_ceiling)
            .min(request_ceiling);
        let statement = protocol::RestoreAuthorizationStatement {
            data: authorization,
            request,
            challenge,
            effective_deadline_ns: effective.as_nanos().try_into()?,
        };
        let signed = protocol::SignedRestoreAuthorization {
            signature: issuer
                .key
                .sign("restore-controller-authorized-v1", &statement)?,
            statement,
        };
        signed.verify_data(
            &issuer.policy,
            &issuer.certificate,
            acquisition.sample()?.elapsed,
        )?;
        let sent = channel.send(
            &Packet::RestorePrepareGrant {
                authorization: Box::new(signed.clone()),
            },
            acquisition,
        );
        // The actual post runs even if sending failed. No DATA is adopted on
        // either failure and the primary send error keeps its identity.
        let post = restore_publish_check(issuer, cohort, acquisition, current, costs);
        let peer_post = MessageProcess::check_same_actor(
            &mut [&mut cohort.controller, &mut cohort.bound, peer, &mut bound],
            acquisition,
            &costs.hashes(Subject::Requester),
        );
        sent?;
        post?;
        peer_post?;
        cohort.restore = Some(AuthorizedRestore {
            authorization: signed,
            app: RestoreAppAdmission::Available,
        });
        Ok(())
    })();
    let checked = restore_publish_check(issuer, cohort, acquisition, current, costs);
    if requested.is_err() || checked.is_err() {
        cohort.original.refuse();
    }
    requested?;
    checked
}

/// Distinct new-App admission; this never constructs an ordinary role stage.
/// The candidate is still non-serving until the fixed writer CAS, its separate
/// full readback/postchecks and the actual keeper promotion all complete.
fn restore_app(
    issuer: &mut IssuerOwner,
    cohort: &mut FrozenCohort,
    transport: (&mut Channel, &mut NativeAcquisition),
    observations: (&Costs, &mut SelfSnapshot, &mut MessageProcess),
    request: protocol::RestoreAppRequest,
) -> Result<()> {
    let (channel, acquisition) = transport;
    let (costs, current, peer) = observations;
    let requested =
        (|| {
            let authorized = cohort.restore.as_mut().ok_or_else(|| {
                anyhow::anyhow!("native_restore_controller_authorization_missing")
            })?;
            authorized.app.begin()?;
            let authorization = authorized.authorization.clone();
            restore_publish_check(issuer, cohort, acquisition, current, costs)?;
            authorization.verify_data(
                &issuer.policy,
                &issuer.certificate,
                acquisition.sample()?.elapsed,
            )?;
            decode_key(&request.public_key)?;
            // Process AND key must be new independently; domain separation alone
            // must not reauthorize the old App or its retained signing key.
            ensure!(
                (peer.data().process, peer.data().start_ticks)
                    != (
                        cohort.statement.selection.app.stage.data.process.process,
                        cohort
                            .statement
                            .selection
                            .app
                            .stage
                            .data
                            .process
                            .start_ticks
                    )
                    && request.public_key != cohort.statement.selection.app.stage.data.public_key,
                "native_restore_app_not_distinct"
            );
            runtime::require_common(peer.data(), &issuer.certificate.data.process)?;
            let now = acquisition.sample()?.elapsed.as_nanos();
            ensure!(
                request.receiver_origin_ns < request.receiver_deadline_ns
                    && request.receiver_deadline_ns - request.receiver_origin_ns <= 5_000_000_000
                    && u128::from(request.receiver_origin_ns) <= now
                    && now < u128::from(request.receiver_deadline_ns),
                "native_restore_receiver_interval"
            );
            let challenge = protocol::nonce("restore-app-bind")?;
            channel.send(
                &Packet::RestoreAppNonce {
                    certificate: issuer.certificate.clone(),
                    authorization: Box::new(authorization.clone()),
                    request: request.request.clone(),
                    challenge: challenge.clone(),
                },
                acquisition,
            )?;
            let (packet, mut bound) = channel.receive(
                issuer.policy.code(super::NativeRole::AppHost),
                acquisition,
                &costs.hashes(Subject::Requester),
            )?;
            let Packet::RestoreAppBind {
                authorization: selected_authorization,
                request: selected,
                challenge: answered,
                signature,
            } = packet
            else {
                anyhow::bail!("native_restore_app_order");
            };
            ensure!(
                *selected == request
                    && selected_authorization == authorization.digest_data()?
                    && answered == challenge,
                "native_restore_app_binding_changed"
            );
            protocol::verify(
                &request.public_key,
                "restore-app-bind",
                &(&request, &selected_authorization, &challenge),
                &signature,
            )?;
            MessageProcess::check_same_actor(
                &mut [peer, &mut bound],
                acquisition,
                &costs.hashes(Subject::Requester),
            )?;
            let runtime = costs.measure(Operation::Runtime, || {
                runtime::current(
                    &issuer.policy,
                    super::NativeRole::AppHost,
                    peer,
                    acquisition,
                    costs,
                )
            })?;
            restore_publish_check(issuer, cohort, acquisition, current, costs)?;
            MessageProcess::check_same_actor(
                &mut [peer, &mut bound],
                acquisition,
                &costs.hashes(Subject::Requester),
            )?;
            let (_, frozen_ceiling) = cohort.original.interval_data()?;
            let (_, request_ceiling) = acquisition.interval_data()?;
            let effective = std::time::Duration::from_nanos(request.receiver_deadline_ns)
                .min(std::time::Duration::from_nanos(
                    authorization.statement.effective_deadline_ns,
                ))
                .min(frozen_ceiling)
                .min(request_ceiling);
            let statement = protocol::RestoreAdmissionStatement {
                issuer: issuer.certificate.digest()?,
                policy: issuer.policy.digest()?,
                authorization: authorization.digest_data()?,
                process: peer.data().clone(),
                runtime,
                public_key: request.public_key,
                request: request.request,
                challenge,
                receiver_clock: request.receiver_clock,
                receiver_origin_ns: request.receiver_origin_ns,
                receiver_deadline_ns: request.receiver_deadline_ns,
                effective_deadline_ns: effective.as_nanos().try_into()?,
            };
            let signed = protocol::SignedRestoreAdmission {
                signature: issuer.key.sign("restore-app-admission-v1", &statement)?,
                statement,
            };
            signed.verify_data(
                &issuer.policy,
                &issuer.certificate,
                &authorization,
                acquisition.sample()?.elapsed,
            )?;
            let app = AuthorizedRestoreApp::capture(
                issuer,
                &authorization,
                signed.clone(),
                (&mut cohort.original, &mut *acquisition),
                (&mut *peer, &mut bound),
                costs,
            )?;
            let authorized = cohort.restore.as_mut().ok_or_else(|| {
                anyhow::anyhow!("native_restore_controller_authorization_missing")
            })?;
            // Retain actual handles BEFORE the possibly ambiguous send. An error
            // refuses the same frozen original; it cannot erase/regrant this App.
            authorized.app.retain(app)?;
            let sent = channel.send(
                &Packet::RestoreAppGrant {
                    certificate: issuer.certificate.clone(),
                    admission: Box::new(signed),
                },
                acquisition,
            );
            let post = restore_publish_check(issuer, cohort, acquisition, current, costs);
            // Same actual App anchors are checked after the send as well.
            let peer_post = MessageProcess::check_same_actor(
                &mut [peer, &mut bound],
                acquisition,
                &costs.hashes(Subject::Requester),
            );
            sent?;
            post?;
            peer_post?;
            Ok(())
        })();
    let checked = restore_publish_check(issuer, cohort, acquisition, current, costs);
    if requested.is_err() || checked.is_err() {
        cohort.original.refuse();
    }
    requested?;
    checked
}

// All three actual native actors are observed even after an earlier failure.
// Only comparison DATA crosses this helper; the retained handles stay here.
fn finish_publish_check(
    issuer: &mut IssuerOwner,
    cohort: &mut FrozenCohort,
    acquisition: &mut NativeAcquisition,
    current: &mut SelfSnapshot,
    peer: &mut MessageProcess,
    costs: &Costs,
) -> Result<()> {
    let requested = restore_publish_check(issuer, cohort, acquisition, current, costs);
    let checked = MessageProcess::check_same_actor(
        &mut [&mut cohort.controller, &mut cohort.bound, peer],
        acquisition,
        &costs.hashes(Subject::Requester),
    );
    let original_post = cohort.original.remaining();
    if requested.is_err() || checked.is_err() || original_post.is_err() {
        cohort.original.refuse();
        acquisition.refuse();
    }
    requested?;
    checked?;
    original_post.map(|_| ())
}

/// Fixed one-shot Controller completion statement. The frozen generation and
/// actual App handles remain retained even on success: this does NOT reopen
/// admission or manufacture an ordinary App role/Current. A later real owner
/// transition must separately consume/check the completed resources.
fn restore_finish(
    issuer: &mut IssuerOwner,
    cohort: &mut FrozenCohort,
    transport: (&mut Channel, &mut NativeAcquisition),
    observations: (&Costs, &mut SelfSnapshot, &mut MessageProcess),
    completion: protocol::RestoreIssuerCompletionData,
    request: day2_capabilities::Digest,
) -> Result<()> {
    let (channel, acquisition) = transport;
    let (costs, current, peer) = observations;
    let requested: Result<()> = (|| {
        ensure!(
            !cohort.finish_attempted && cohort.completion.is_none(),
            "native_restore_finish_attempt_spent"
        );
        cohort.finish_attempted = true;
        finish_publish_check(issuer, cohort, acquisition, current, peer, costs)?;
        ensure!(
            peer.data() == cohort.controller.data(),
            "native_restore_finish_controller_changed"
        );
        runtime::require_common(peer.data(), &issuer.certificate.data.process)?;
        let authorized = cohort
            .restore
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("native_restore_authorization_missing"))?;
        let RestoreAppAdmission::Retained(app) = &mut authorized.app else {
            anyhow::bail!("native_restore_finish_actual_app_required");
        };
        let app = app.statement_data(costs)?;
        completion.validate_data(
            &issuer.policy,
            &issuer.certificate,
            &app,
            cohort.original.sample()?.elapsed,
        )?;
        ensure!(
            completion.frozen
                == day2_capabilities::Digest::of(&(
                    "day2-native-frozen-issuer-v1",
                    &cohort.statement,
                    &cohort.signature
                ))?,
            "native_restore_finish_frozen_generation_changed"
        );
        let challenge = protocol::nonce("restore-issuer-finish-request")?;
        let sent = channel.send(
            &Packet::RestoreFinishNonce {
                completion: completion.digest_data()?,
                request: request.clone(),
                challenge: challenge.clone(),
            },
            acquisition,
        );
        let checked = finish_publish_check(issuer, cohort, acquisition, current, peer, costs);
        sent?;
        checked?;
        let received = channel.receive(
            issuer.policy.code(super::NativeRole::EpochController),
            acquisition,
            &costs.hashes(Subject::Requester),
        );
        let checked = finish_publish_check(issuer, cohort, acquisition, current, peer, costs);
        let (packet, mut bound) = received?;
        checked?;
        let Packet::RestoreFinishBind {
            completion: selected,
            request: echoed,
            challenge: answered,
            signature,
        } = packet
        else {
            anyhow::bail!("native_restore_finish_bind_expected");
        };
        ensure!(
            *selected == completion && echoed == request && answered == challenge,
            "native_restore_finish_bind_changed"
        );
        protocol::verify(
            &cohort.statement.selection.controller.stage.data.public_key,
            "restore-issuer-finish-bind-v1",
            &(&completion, &request, &challenge),
            &signature,
        )?;
        MessageProcess::check_same_actor(
            &mut [&mut cohort.controller, &mut cohort.bound, peer, &mut bound],
            acquisition,
            &costs.hashes(Subject::Requester),
        )?;
        finish_publish_check(issuer, cohort, acquisition, current, peer, costs)?;
        let (_, frozen_ceiling) = cohort.original.interval_data()?;
        let (_, request_ceiling) = acquisition.interval_data()?;
        let effective = std::time::Duration::from_nanos(app.original.deadline_ns)
            .min(frozen_ceiling)
            .min(request_ceiling);
        let statement = protocol::RestoreIssuerCompletionStatement {
            data: completion,
            request,
            challenge,
            effective_deadline_ns: effective.as_nanos().try_into()?,
        };
        let signed = issuer.key.sign("restore-issuer-completed-v1", &statement);
        let checked = finish_publish_check(issuer, cohort, acquisition, current, peer, costs);
        let signature = signed?;
        checked?;
        let signed = protocol::SignedRestoreIssuerCompletion {
            statement,
            signature,
        };
        signed.verify_data(
            &issuer.policy,
            &issuer.certificate,
            &signed.statement.data,
            &app,
            cohort.original.sample()?.elapsed,
        )?;
        // Retention precedes even an ambiguous send. It is not a delivery flag.
        cohort.completion = Some(signed.clone());
        let sent = channel.send(
            &Packet::RestoreFinishGrant {
                completion: Box::new(signed),
            },
            acquisition,
        );
        let checked = finish_publish_check(issuer, cohort, acquisition, current, peer, costs);
        let peer_post = MessageProcess::check_same_actor(
            &mut [&mut cohort.controller, &mut cohort.bound, peer, &mut bound],
            acquisition,
            &costs.hashes(Subject::Requester),
        );
        sent?;
        checked?;
        peer_post?;
        Ok(())
    })();
    let checked = finish_publish_check(issuer, cohort, acquisition, current, peer, costs);
    if requested.is_err() || checked.is_err() {
        cohort.original.refuse();
        acquisition.refuse();
    }
    requested?;
    checked
}

/// Retain one exact signed role decision on the ACTUAL frozen cohort. This
/// does not reopen enrollment or prove delivery, Controller outer-post success,
/// App acceptance, ordinary admission or successful original retirement.
fn restore_role_decision(
    issuer: &mut IssuerOwner,
    cohort: &mut FrozenCohort,
    transport: (&mut Channel, &mut NativeAcquisition),
    observations: (&Costs, &mut SelfSnapshot, &mut MessageProcess),
    completion: protocol::SignedRestoreIssuerCompletion,
    request: day2_capabilities::Digest,
) -> Result<()> {
    let (channel, acquisition) = transport;
    let (costs, current, peer) = observations;
    let requested: Result<()> = (|| {
        let fresh = match &cohort.role_decision {
            RestoreRoleDecision::Fresh => true,
            RestoreRoleDecision::Spent => false,
            RestoreRoleDecision::Retained(decision) => {
                ensure!(
                    decision.statement.completion == completion.digest_data()?,
                    "native_restore_role_decision_replay_changed"
                );
                false
            }
        };
        ensure!(fresh, "native_restore_role_decision_attempt_spent");
        cohort.role_decision = RestoreRoleDecision::Spent;
        finish_publish_check(issuer, cohort, acquisition, current, peer, costs)?;
        ensure!(
            cohort.finish_attempted
                && cohort.completion.as_ref() == Some(&completion)
                && peer.data() == cohort.controller.data(),
            "native_restore_role_decision_completion_changed"
        );
        runtime::require_common(peer.data(), &issuer.certificate.data.process)?;
        let authorized = cohort
            .restore
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("native_restore_authorization_missing"))?;
        let RestoreAppAdmission::Retained(app) = &mut authorized.app else {
            anyhow::bail!("native_restore_role_actual_app_required");
        };
        let app = app.statement_data(costs)?;
        completion.verify_data(
            &issuer.policy,
            &issuer.certificate,
            &completion.statement.data,
            &app,
            cohort.original.sample()?.elapsed,
        )?;
        let challenge = protocol::nonce("restore-app-role-challenge")?;
        let sent = channel.send(
            &Packet::RestoreRoleNonce {
                completion: completion.digest_data()?,
                request: request.clone(),
                challenge: challenge.clone(),
            },
            acquisition,
        );
        let checked = finish_publish_check(issuer, cohort, acquisition, current, peer, costs);
        sent?;
        checked?;
        let received = channel.receive(
            issuer.policy.code(super::NativeRole::EpochController),
            acquisition,
            &costs.hashes(Subject::Requester),
        );
        let checked = finish_publish_check(issuer, cohort, acquisition, current, peer, costs);
        let (packet, mut bound) = received?;
        checked?;
        let Packet::RestoreRoleBind {
            completion: selected,
            request: echoed,
            challenge: answered,
            signature,
        } = packet
        else {
            anyhow::bail!("native_restore_role_bind_expected");
        };
        ensure!(
            *selected == completion && echoed == request && answered == challenge,
            "native_restore_role_bind_changed"
        );
        protocol::verify(
            &cohort.statement.selection.controller.stage.data.public_key,
            "restore-app-role-bind-v1",
            &(&completion, &request, &challenge),
            &signature,
        )?;
        MessageProcess::check_same_actor(
            &mut [&mut cohort.controller, &mut cohort.bound, peer, &mut bound],
            acquisition,
            &costs.hashes(Subject::Requester),
        )?;
        finish_publish_check(issuer, cohort, acquisition, current, peer, costs)?;
        let (_, frozen_ceiling) = cohort.original.interval_data()?;
        let (_, request_ceiling) = acquisition.interval_data()?;
        let effective = std::time::Duration::from_nanos(completion.statement.effective_deadline_ns)
            .min(std::time::Duration::from_nanos(app.original.deadline_ns))
            .min(frozen_ceiling)
            .min(request_ceiling);
        let data = protocol::StageData {
            issuer: issuer.certificate.digest()?,
            policy: issuer.policy.digest()?,
            role: super::NativeRole::AppHost,
            purpose: protocol::StagePurpose::CurrentRole,
            public_key: app.admission.statement.public_key.clone(),
            request: request.clone(),
            challenge: challenge.clone(),
            process: app.admission.statement.process.clone(),
            runtime: app.admission.statement.runtime.clone(),
            origin_ns: app.original.origin_ns,
            deadline_ns: effective.as_nanos().try_into()?,
        };
        let signed = issuer.key.sign("role-stage", &data);
        let checked = finish_publish_check(issuer, cohort, acquisition, current, peer, costs);
        let signature = signed?;
        checked?;
        let stage = protocol::SignedStage { data, signature };
        let statement = protocol::RestoreRoleActivationStatement {
            completion: completion.digest_data()?,
            stage,
            request,
            challenge,
            effective_deadline_ns: effective.as_nanos().try_into()?,
        };
        let signed = issuer.key.sign("restore-app-role-activated-v1", &statement);
        let checked = finish_publish_check(issuer, cohort, acquisition, current, peer, costs);
        let signature = signed?;
        checked?;
        let signed = protocol::SignedRestoreRoleActivation {
            statement,
            signature,
        };
        signed.verify_data(
            &issuer.policy,
            &issuer.certificate,
            &completion,
            &app,
            (&signed.statement.request, &signed.statement.challenge),
            cohort.original.sample()?.elapsed,
        )?;
        // Retain BEFORE the possibly ambiguous send. This state deliberately
        // remains frozen and is neither delivery nor future cold eligibility.
        cohort.role_decision = RestoreRoleDecision::Retained(Box::new(signed.clone()));
        let sent = channel.send(
            &Packet::RestoreRoleGrant {
                activation: Box::new(signed),
            },
            acquisition,
        );
        let checked = finish_publish_check(issuer, cohort, acquisition, current, peer, costs);
        let peer_post = MessageProcess::check_same_actor(
            &mut [&mut cohort.controller, &mut cohort.bound, peer, &mut bound],
            acquisition,
            &costs.hashes(Subject::Requester),
        );
        sent?;
        checked?;
        peer_post?;
        Ok(())
    })();
    let checked = finish_publish_check(issuer, cohort, acquisition, current, peer, costs);
    if requested.is_err() || checked.is_err() {
        cohort.original.refuse();
        acquisition.refuse();
    }
    requested?;
    checked
}

struct AppConfirmationAttempt<'cohort, 'request> {
    cohort: &'cohort mut FrozenCohort,
    acquisition: &'request mut NativeAcquisition,
    done: bool,
}

impl Drop for AppConfirmationAttempt<'_, '_> {
    fn drop(&mut self) {
        if !self.done {
            self.cohort.original.refuse();
            self.acquisition.refuse();
        }
    }
}

fn prepared_actor_check(
    cohort: &mut FrozenCohort,
    acquisition: &mut NativeAcquisition,
    peer: &mut MessageProcess,
    bound: Option<&mut MessageProcess>,
    costs: &Costs,
) -> Result<()> {
    let Some(RestoreAppAdmission::Retained(app)) =
        cohort.restore.as_mut().map(|entry| &mut entry.app)
    else {
        anyhow::bail!("native_restore_prepared_actual_app_required")
    };
    match bound {
        Some(bound) => MessageProcess::check_same_actor(
            &mut [&mut app.hello, &mut app.bound, peer, bound],
            acquisition,
            &costs.hashes(Subject::Requester),
        ),
        None => MessageProcess::check_same_actor(
            &mut [&mut app.hello, &mut app.bound, peer],
            acquisition,
            &costs.hashes(Subject::Requester),
        ),
    }
}

fn prepared_publish_check(
    issuer: &mut IssuerOwner,
    cohort: &mut FrozenCohort,
    acquisition: &mut NativeAcquisition,
    current: &mut SelfSnapshot,
    peer: &mut MessageProcess,
    costs: &Costs,
) -> Result<()> {
    let requested = restore_publish_check(issuer, cohort, acquisition, current, costs);
    let checked = prepared_actor_check(cohort, acquisition, peer, None, costs);
    let tail = cohort.original.remaining();
    if requested.is_err() || checked.is_err() || tail.is_err() {
        cohort.original.refuse();
        acquisition.refuse();
    }
    requested?;
    checked?;
    tail.map(|_| ())
}

/// One direct App proof under the retained frozen generation. Prepared is not
/// Controller acceptance, ordinary role installation, readiness or completion.
fn restore_app_confirmation(
    issuer: &mut IssuerOwner,
    cohort: &mut FrozenCohort,
    transport: (&mut Channel, &mut NativeAcquisition),
    observations: (&Costs, &mut SelfSnapshot, &mut MessageProcess),
    decision: protocol::SignedRestoreRoleActivation,
    request: day2_capabilities::Digest,
) -> Result<()> {
    let (channel, acquisition) = transport;
    let (costs, current, peer) = observations;
    let mut attempt = AppConfirmationAttempt {
        cohort,
        acquisition,
        done: false,
    };
    let requested: Result<()> = (|| {
        let Some(RestoreAppAdmission::Retained(app)) =
            attempt.cohort.restore.as_mut().map(|entry| &mut entry.app)
        else {
            anyhow::bail!("native_restore_prepared_actual_app_required")
        };
        ensure!(
            !app.confirmation_attempted && app.confirmation.is_none(),
            "native_restore_prepared_attempt_spent"
        );
        // One-way before native checks, entropy, signing, transport or waits.
        app.confirmation_attempted = true;
        let RestoreRoleDecision::Retained(retained) = &attempt.cohort.role_decision else {
            anyhow::bail!("native_restore_role_decision_missing")
        };
        ensure!(
            retained.as_ref() == &decision,
            "native_restore_prepared_decision_changed"
        );
        let completion = attempt
            .cohort
            .completion
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("native_restore_completion_missing"))?
            .clone();
        prepared_publish_check(
            issuer,
            attempt.cohort,
            attempt.acquisition,
            current,
            peer,
            costs,
        )?;
        runtime::require_common(peer.data(), &issuer.certificate.data.process)?;
        let Some(RestoreAppAdmission::Retained(app)) =
            attempt.cohort.restore.as_mut().map(|entry| &mut entry.app)
        else {
            anyhow::bail!("native_restore_prepared_actual_app_required")
        };
        let app = app.statement_data(costs)?;
        decision.verify_data(
            &issuer.policy,
            &issuer.certificate,
            &completion,
            &app,
            (&decision.statement.request, &decision.statement.challenge),
            attempt.acquisition.sample()?.elapsed,
        )?;
        // The newly accepted issuer connection has its own work bound, but
        // every subsequent send/wait is also clipped to ALL earlier known
        // retained originals and the signed decision. narrow preserves THIS
        // acquisition's origin/domain/refusal rather than capturing a new one.
        let (_, frozen_ceiling) = attempt.cohort.original.interval_data()?;
        let Some(RestoreAppAdmission::Retained(actual_app)) =
            attempt.cohort.restore.as_mut().map(|entry| &mut entry.app)
        else {
            anyhow::bail!("native_restore_prepared_actual_app_required")
        };
        let (_, app_ceiling) = actual_app.original.interval_data()?;
        let ceiling = std::time::Duration::from_nanos(decision.statement.effective_deadline_ns)
            .min(frozen_ceiling)
            .min(app_ceiling);
        channel.narrow_restore_app_confirmation(attempt.acquisition, ceiling)?;
        let challenge = protocol::nonce("restore-app-prepared-challenge")?;
        prepared_publish_check(
            issuer,
            attempt.cohort,
            attempt.acquisition,
            current,
            peer,
            costs,
        )?;
        let sent = channel.send(
            &Packet::RestoreAppConfirmNonce {
                decision: decision.digest_data()?,
                request: request.clone(),
                challenge: challenge.clone(),
            },
            attempt.acquisition,
        );
        let checked = prepared_publish_check(
            issuer,
            attempt.cohort,
            attempt.acquisition,
            current,
            peer,
            costs,
        );
        sent?;
        checked?;
        let received = channel.receive(
            issuer.policy.code(super::NativeRole::AppHost),
            attempt.acquisition,
            &costs.hashes(Subject::Requester),
        );
        let checked = prepared_publish_check(
            issuer,
            attempt.cohort,
            attempt.acquisition,
            current,
            peer,
            costs,
        );
        let (packet, mut bound) = received?;
        let sender = prepared_actor_check(
            attempt.cohort,
            attempt.acquisition,
            peer,
            Some(&mut bound),
            costs,
        );
        checked?;
        sender?;
        let Packet::RestoreAppConfirmBind {
            decision: selected,
            request: echoed,
            challenge: answered,
            signature,
        } = packet
        else {
            anyhow::bail!("native_restore_prepared_bind_expected")
        };
        ensure!(
            *selected == decision && echoed == request && answered == challenge,
            "native_restore_prepared_bind_changed"
        );
        protocol::verify(
            &app.admission.statement.public_key,
            "restore-app-prepared-bind-v1",
            &(&decision, &request, &challenge),
            &signature,
        )?;
        prepared_publish_check(
            issuer,
            attempt.cohort,
            attempt.acquisition,
            current,
            peer,
            costs,
        )?;
        let (_, frozen_ceiling) = attempt.cohort.original.interval_data()?;
        let (_, request_ceiling) = attempt.acquisition.interval_data()?;
        let effective = std::time::Duration::from_nanos(decision.statement.effective_deadline_ns)
            .min(frozen_ceiling)
            .min(request_ceiling);
        let statement = protocol::RestorePreparedConfirmationStatement {
            issuer: issuer.certificate.digest()?,
            decision: decision.digest_data()?,
            completion: completion.digest_data()?,
            app: app.digest()?,
            request,
            challenge,
            effective_deadline_ns: effective.as_nanos().try_into()?,
        };
        let signed = issuer
            .key
            .sign("restore-app-prepared-confirmed-v1", &statement);
        let checked = prepared_publish_check(
            issuer,
            attempt.cohort,
            attempt.acquisition,
            current,
            peer,
            costs,
        );
        let signature = signed?;
        checked?;
        let signed = protocol::SignedRestorePreparedConfirmation {
            statement,
            signature,
        };
        signed.verify_data(
            &issuer.policy,
            &issuer.certificate,
            (&decision, &completion),
            &app,
            (&signed.statement.request, &signed.statement.challenge),
            attempt.acquisition.sample()?.elapsed,
        )?;
        let Some(RestoreAppAdmission::Retained(retained_app)) =
            attempt.cohort.restore.as_mut().map(|entry| &mut entry.app)
        else {
            anyhow::bail!("native_restore_prepared_actual_app_required")
        };
        // Retain exact DATA on the actual App/kernel/original owner before a
        // possibly ambiguous send. Never reset its spent gate or reopen issuer.
        retained_app.confirmation = Some(signed.clone());
        let sent = channel.send(
            &Packet::RestoreAppConfirmGrant {
                confirmation: Box::new(signed),
            },
            attempt.acquisition,
        );
        let checked = prepared_publish_check(
            issuer,
            attempt.cohort,
            attempt.acquisition,
            current,
            peer,
            costs,
        );
        let sender = prepared_actor_check(
            attempt.cohort,
            attempt.acquisition,
            peer,
            Some(&mut bound),
            costs,
        );
        sent?;
        checked?;
        sender?;
        Ok(())
    })();
    let checked = prepared_publish_check(
        issuer,
        attempt.cohort,
        attempt.acquisition,
        current,
        peer,
        costs,
    );
    if requested.is_err() || checked.is_err() {
        attempt.cohort.original.refuse();
        attempt.acquisition.refuse();
    }
    requested?;
    checked?;
    attempt.done = true;
    Ok(())
}

// Fixed comparison-only purpose; no Job role, CREATE proof or source owner.
struct BackupObservationHello {
    policy: day2_capabilities::Digest,
    public_key: String,
    request: day2_capabilities::Digest,
    intent: String,
}

fn backup_observe(
    issuer: &mut IssuerOwner,
    enrolled: &BTreeMap<(u32, u64, NativeRole), Enrollment>,
    issuance: &Issuance,
    wire: (&mut Channel, &mut NativeAcquisition),
    costs: &Costs,
    attempt: &mut IssuerConnectionAttempt,
    hello: BackupObservationHello,
) -> Result<()> {
    let (channel, original) = wire;
    let requested = (|| {
        issuance.require_open()?;
        ensure!(
            hello.policy == issuer.policy.digest()?,
            "native_backup_policy_changed"
        );
        let selected = issuer
            .policy
            .scheduled_backup
            .as_ref()
            .context("native_backup_requester_disabled")?;
        let job_code = selected.executable.clone();
        decode_key(&hello.public_key)?;
        let controller = attempt
            .peer
            .as_mut()
            .context("native_issuer_controller_missing")?;
        let key = (
            controller.data().process,
            controller.data().start_ticks,
            NativeRole::EpochController,
        );
        let existing = enrolled
            .get(&key)
            .context("native_backup_enrolled_controller_required")?;
        ensure!(
            existing.public_key == hello.public_key
                && existing.process == *controller.data()
                && existing.backup_intent.is_none()
                && existing.backup_anchors.is_none()
                && !existing.backup_spent
                && attempt.observer_entry.is_none()
                && attempt.observer_intent.is_none(),
            "native_backup_controller_changed"
        );
        runtime::require_common(controller.data(), &issuer.certificate.data.process)?;
        let actual = costs.measure(Operation::Runtime, || {
            runtime::current(
                &issuer.policy,
                NativeRole::EpochController,
                controller,
                original,
                costs,
            )
        })?;
        ensure!(
            actual == existing.runtime,
            "native_backup_controller_runtime_changed"
        );
        let intent = requester::intent_digest_data(hello.intent.as_bytes())?;
        let challenge = protocol::nonce("scheduled-backup-observe")?;
        channel.send(
            &Packet::BackupObserveNonce {
                request: hello.request.clone(),
                challenge: challenge.clone(),
            },
            original,
        )?;
        // Exactly THIS Bind packet carries the Controller's kernel PIDFD and
        // the two Job anchors. The normal enrollment receiver remains strict.
        channel.receive_backup_anchors_into(
            attempt,
            &job_code,
            original,
            &costs.hashes(Subject::Requester),
        )?;
        let packet = attempt
            .backup_packet
            .take()
            .context("native_issuer_backup_packet_missing")?;
        let controller = attempt
            .peer
            .as_mut()
            .context("native_issuer_controller_missing")?;
        let current = attempt
            .current
            .as_mut()
            .context("native_issuer_snapshot_missing")?;
        let anchors = attempt
            .anchors
            .as_mut()
            .context("native_issuer_anchors_missing")?;
        let Packet::BackupObserveBind {
            request,
            challenge: answered,
            signature,
        } = packet
        else {
            anyhow::bail!("native_backup_observation_order")
        };
        ensure!(
            request == hello.request && answered == challenge,
            "native_backup_observation_binding"
        );
        protocol::verify(
            &hello.public_key,
            "scheduled-backup-observe-bind",
            &(
                &hello.policy,
                &hello.public_key,
                &hello.request,
                &challenge,
                &intent,
            ),
            &signature,
        )?;
        let job = day2_capabilities::Digest::of(&(
            "day2-scheduled-backup-process-v1",
            anchors.process_data(),
        ))?;
        let controller_commitment = day2_capabilities::Digest::of(&(
            "day2-scheduled-backup-controller-v1",
            &hello.public_key,
            controller.data(),
        ))?;
        ensure!(
            requester::validate_process_commitments_data(
                hello.intent.as_bytes(),
                &job,
                &controller_commitment
            )? == intent,
            "native_backup_intent_changed"
        );
        let observed =
            anchors.observe_runtime(&issuer.policy, hello.intent.as_bytes(), original, costs)?;
        let current_policy = birth::load_policy(original)?;
        issuer
            .policy
            .require_retained_revision_data(&current_policy)?;
        ensure!(
            current_policy == issuer.policy,
            "native_backup_policy_changed"
        );
        issuer.certificate.verify(&issuer.policy)?;
        issuer
            .parent
            .check_identity(original, &costs.hashes(Subject::ParentBefore))?;
        current.check(original)?;
        controller.check_identity(original, &costs.hashes(Subject::Requester))?;
        anchors.check(original, &costs.hashes(Subject::Requester))?;
        let (origin, deadline) = original.interval_data()?;
        let data = protocol::BackupObservationData {
            issuer: issuer.certificate.digest()?,
            policy: hello.policy,
            controller: controller.data().clone(),
            controller_key: hello.public_key,
            job: anchors.process_data().clone(),
            runtime: observed.runtime,
            workload: observed.workload,
            intent,
            request: hello.request,
            challenge,
            issuer_original: original.identity_domain()?,
            origin_ns: origin.as_nanos().try_into()?,
            deadline_ns: deadline.as_nanos().try_into()?,
        };
        let observation = protocol::SignedBackupObservation {
            signature: issuer.key.sign("scheduled-backup-observation", &data)?,
            data,
        };
        // The signature attests this historical observation only. It cannot
        // attest the later sender post or complete a source/transfer owner.
        issuer
            .parent
            .check_identity(original, &costs.hashes(Subject::ParentBefore))?;
        current.check(original)?;
        controller.check_identity(original, &costs.hashes(Subject::Requester))?;
        anchors.check(original, &costs.hashes(Subject::Requester))?;
        channel.send(
            &Packet::BackupObserveGrant {
                observation: Box::new(observation),
            },
            original,
        )?;
        anchors.check(original, &costs.hashes(Subject::Requester))?;
        controller.check_identity(original, &costs.hashes(Subject::Requester))?;
        current.check(original)?;
        issuer
            .parent
            .check_identity(original, &costs.hashes(Subject::ParentBefore))?;
        original.remaining()?;
        // Still provisional: outer Root posts/health and its final SAME old
        // original check must succeed before any state entry owns this pair.
        attempt.observer_entry = Some(key);
        attempt.observer_intent = Some(hello.intent);
        Ok(())
    })();
    if requested.is_err() {
        channel.refuse();
        original.refuse();
    }
    requested
}

#[cfg(test)]
mod retained_restore_app_tests {
    use super::RestoreAppAdmission;

    #[test]
    fn actual_app_admission_is_one_attempt_and_a_clock_repair_cannot_reopen_it() {
        // State only, no synthetic native Role/Current or MessageProcess.
        for attempts in 1..=32 {
            let mut actual = RestoreAppAdmission::Available;
            let mut expected_fresh = true;
            for _ in 0..attempts {
                let accepted = actual.begin().is_ok();
                assert_eq!(accepted, expected_fresh);
                expected_fresh = false;
                // No observation or later request resets the actual state.
                assert!(matches!(&actual, RestoreAppAdmission::Started));
            }
        }
    }
}

#[cfg(test)]
mod courier_clock_data_tests {
    use super::*;

    #[test]
    fn closed_copy_prerequisite_always_refuses_without_native_owner_construction() {
        for _ in 0..32 {
            let error = require_copy_prerequisites_closed().unwrap_err();
            assert_eq!(error.to_string(), "native_backup_issuer_ready_unavailable");
        }
    }

    fn data() -> protocol::ProcessData {
        protocol::ProcessData {
            process: 7,
            start_ticks: 11,
            code: day2_capabilities::Digest::new(b"DATA-only clock test"),
            boot: "same boot DATA".into(),
            namespaces: ["cgroup", "mnt", "pid", "time", "time_for_children", "user"]
                .into_iter()
                .enumerate()
                .map(|(i, n)| (n.to_owned(), (1, 10 + i as u64)))
                .collect(),
        }
    }
    #[test]
    fn data_clock_relation_checks_only_boot_and_clock_user_anchors_with_an_independent_oracle() {
        for replay in 0..2 {
            for cuts in 0..128u32 {
                let issuer = data();
                let mut job = data();
                // Actor-local PID/code/birth differ legitimately; real native
                // checks bind each projection before this DATA-only relation.
                job.process = 23;
                job.start_ticks = 97;
                job.code = day2_capabilities::Digest::new(b"different checked Job DATA");
                let names = ["time", "time_for_children", "user", "pid", "mnt", "cgroup"];
                for (i, name) in names.into_iter().enumerate() {
                    if cuts & (1 << i) != 0 {
                        job.namespaces.get_mut(name).unwrap().1 += 100;
                    }
                }
                if cuts & 64 != 0 {
                    job.boot = "other boot DATA".into();
                }
                let expected = cuts & 0b1000111 == 0;
                assert_eq!(
                    compare_courier_clock_data(&issuer, &job).is_ok(),
                    expected,
                    "DATA replay {replay}, cuts {cuts}"
                );
            }
        }
    }
    #[test]
    fn missing_or_extra_anchor_refuses_in_both_data_projections_without_constructing_an_owner() {
        for name in ["time", "time_for_children", "user", "pid", "mnt", "cgroup"] {
            let issuer = data();
            let mut job = data();
            job.namespaces.remove(name);
            assert!(compare_courier_clock_data(&issuer, &job).is_err());
            assert!(compare_courier_clock_data(&job, &issuer).is_err());
        }
        let issuer = data();
        let mut job = data();
        job.namespaces.insert("unknown".into(), (1, 2));
        assert!(compare_courier_clock_data(&issuer, &job).is_err());
        assert!(compare_courier_clock_data(&job, &issuer).is_err());
    }
}

#[cfg(test)]
mod courier_preparation_clock_tests {
    use super::*;
    use crate::security_epoch::native_clock::fixture_observe_at;
    use std::time::Duration;

    fn entered_clock_only() -> (NativeAcquisition, CourierAttempt) {
        // Empty raw custody plus the EXISTING clock-model primitive only.
        // No native process/namespace/role, IssuerOwner, key, socket, page,
        // authenticated Ready or protected CREATE is fabricated here.
        let mut original = NativeAcquisition::fixture(
            day2_capabilities::Digest::new(b"courier-partial-clock-model"),
            std::process::id(),
            Duration::from_secs(100),
            Duration::from_secs(5),
        );
        let mut attempt = CourierAttempt::empty();
        attempt.preparation_attempted = true;
        attempt.preparation_parent =
            Some(super::super::owner::BackupSubmitOriginal::capture(&mut original).unwrap());
        (original, attempt)
    }

    #[test]
    fn actual_partial_courier_post_never_treats_no_returned_child_as_not_entered() {
        let (mut original, mut attempt) = entered_clock_only();
        let failure = attempt
            .preparation_narrow
            .enter(&mut original, None)
            .unwrap();
        assert!(attempt.preparation_child.is_none());
        let error = attempt.post_unsigned_original(&mut original).unwrap_err();
        assert_eq!(
            error.to_string(),
            "native_issuer_courier_child_partial_or_missing"
        );
        assert!(original.remaining().is_err());
        assert!(
            attempt
                .preparation_narrow
                .enter(&mut original, None)
                .is_err()
        );
        fixture_observe_at(&mut original, Duration::from_secs(101));
        assert!(attempt.post_unsigned_original(&mut original).is_err());
        assert!(original.remaining().is_err());
        assert!(attempt.preparation_data.is_none() && attempt.preparation_nonce.is_none());
        drop(failure);
    }

    #[test]
    fn actual_partial_courier_post_refuses_a_retained_child_without_its_captured_guard() {
        let (mut original, mut attempt) = entered_clock_only();
        attempt.preparation_child = Some(
            original
                .narrow_retained(5, Duration::from_secs(103), &mut attempt.preparation_narrow)
                .unwrap(),
        );
        assert!(attempt.preparation_child_guard.is_none());
        let error = attempt.post_unsigned_original(&mut original).unwrap_err();
        assert_eq!(
            error.to_string(),
            "native_issuer_courier_child_guard_missing"
        );
        assert_eq!(
            original.historical_interval_observation().2,
            Duration::from_secs(105)
        );
        let child = attempt.preparation_child.as_mut().unwrap();
        assert_eq!(
            child.historical_interval_observation().2,
            Duration::from_secs(103)
        );
        assert!(child.remaining().is_err());
        assert!(original.remaining().is_err());
        assert!(attempt.preparation_data.is_none());
    }

    #[test]
    fn actual_partial_courier_post_samples_child_after_parent_failure_and_keeps_first_error() {
        let (mut original, mut attempt) = entered_clock_only();
        attempt.preparation_child = Some(
            original
                .narrow_retained(5, Duration::from_secs(103), &mut attempt.preparation_narrow)
                .unwrap(),
        );
        attempt.preparation_parent = None;
        fixture_observe_at(
            attempt.preparation_child.as_mut().unwrap(),
            Duration::from_secs(101),
        );
        let error = attempt.post_unsigned_original(&mut original).unwrap_err();
        assert_eq!(error.to_string(), "native_issuer_courier_parent_missing");
        // Refusal alone cannot advance this observation. It proves the actual
        // child sample ran even after the independent parent post failed.
        assert_eq!(
            original.historical_interval_observation().3,
            Duration::from_secs(101)
        );
        assert!(original.remaining().is_err());
        assert!(
            attempt
                .preparation_child
                .as_mut()
                .unwrap()
                .remaining()
                .is_err()
        );
    }
}
