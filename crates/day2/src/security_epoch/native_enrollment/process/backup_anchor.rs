//! Actual forwarded socket/process anchors, not backup permission or a role.
//! The issuer must separately authenticate the Controller, current workload,
//! protected scheduled creation, intent/nonces and original before admission.
use crate::security_epoch::{
    namespace_protocol,
    native_clock::NativeAcquisition,
    native_enrollment::{
        issuer_costs::{Costs, HashCosts, Subject},
        policy::EnrollmentPolicy,
        process::{MessageProcess, live, pidfs_data},
        protocol::ProcessData,
        scheduled_runtime::{self, ScheduledRuntimeData},
    },
    native_namespace as ns,
};
use anyhow::{Context, Result, ensure};
use day2_capabilities::Digest;
use rustix::{
    fd::{AsFd, AsRawFd},
    fs::{Mode, OFlags},
    net::{
        AddressFamily, KernelPidVisibility, ReceivedPidfdRights, ReceivedPidfdRightsPacket,
        SocketType,
    },
};
use std::{fs::File, num::NonZeroU32, rc::Rc};

/// The ORIGINAL message sender and actual accepted connection, not a peer
/// reconstructed from SO_PEERCRED, a PID or a signed observation. No handle
/// getter, process role or request/source permission is exposed.
pub(in crate::security_epoch::native_enrollment) struct ScheduledJobSender {
    process: MessageProcess,
    connector: MessageProcess,
    socket: Rc<File>,
    proc: File,
    cookie: u64,
    refused: bool,
}

impl ScheduledJobSender {
    /// Comparison DATA from the two ALREADY retained roots. This does not
    /// reopen/replace either descriptor or weaken full-role visible-PID checks.
    pub(in crate::security_epoch::native_enrollment) fn pidfs_comparison_data(
        &mut self,
        original: &mut NativeAcquisition,
    ) -> Result<[super::super::protocol::PidfsComparisonData; 2]> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
            || -> Result<[super::super::protocol::PidfsComparisonData; 2]> {
                self.check(original)?;
                let message = pidfs_data(self.process.pidfd.as_fd(), original)?;
                let connection = pidfs_data(self.connector.pidfd.as_fd(), original)?;
                ensure!(message == connection, "backup_hello_pidfs_roots_differ");
                Ok([message, connection])
            },
        ));
        // Neither a failed projection/native check nor the first root failure
        // can suppress the other actual retained root post.
        let message_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            pidfs_data(self.process.pidfd.as_fd(), original).map(|_| ())
        }));
        let connection_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            pidfs_data(self.connector.pidfd.as_fd(), original).map(|_| ())
        }));
        let native_post =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check(original)));
        let posts = crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
            message_post,
            connection_post,
            native_post,
        ]);
        if !matches!(&requested, Ok(Ok(_))) || !matches!(&posts, Ok(Ok(()))) {
            self.refused = true;
            original.refuse();
        }
        match requested {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(Err(error)) => Err(error),
            Ok(Ok(data)) => match posts {
                Err(panic) => std::panic::resume_unwind(panic),
                Ok(result) => {
                    result?;
                    Ok(data)
                }
            },
        }
    }

    /// Fixed observer Bind only. Forward the ORIGINAL message PIDFD and SAME
    /// accepted socket as exactly two rights; never expose either descriptor.
    /// The issuer validates this pair and does not read the Submit stream.
    pub(in crate::security_epoch::native_enrollment) fn send_observation_bind(
        &mut self,
        issuer: &File,
        packet: &crate::security_epoch::native_enrollment::protocol::Packet,
        original: &mut NativeAcquisition,
    ) -> Result<()> {
        use crate::security_epoch::native_enrollment::protocol::{MAX_PACKET, Packet};
        use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags};
        let requested = (|| {
            self.check(original)?;
            ensure!(
                matches!(packet, Packet::BackupObserveBind { .. }),
                "backup_observer_bind_purpose"
            );
            let bytes = serde_json::to_vec(packet)?;
            ensure!(
                !bytes.is_empty() && bytes.len() <= MAX_PACKET,
                "backup_observer_bind_bound"
            );
            let rights = [self.process.pidfd.as_fd(), self.socket.as_fd()];
            loop {
                original.remaining()?;
                // Rebuild unsent ancillary storage on AGAIN/INTR; a successful
                // or partial send is never repeated or treated as unapplied.
                let mut space =
                    [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(2))];
                let mut ancillary = SendAncillaryBuffer::new(&mut space);
                ensure!(
                    ancillary.push(SendAncillaryMessage::ScmRights(&rights)),
                    "backup_observer_rights_bound"
                );
                match rustix::net::sendmsg(
                    issuer,
                    &[std::io::IoSlice::new(&bytes)],
                    &mut ancillary,
                    SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
                ) {
                    Ok(count) => {
                        ensure!(count == bytes.len(), "backup_observer_partial_bind");
                        break;
                    }
                    Err(rustix::io::Errno::AGAIN | rustix::io::Errno::INTR) => {
                        crate::security_epoch::native_enrollment::channel::wait(
                            issuer,
                            rustix::event::PollFlags::OUT,
                            original,
                        )?
                    }
                    Err(error) => return Err(error.into()),
                }
            }
            Ok(())
        })();
        let checked = self.check(original);
        if requested.is_err() || checked.is_err() {
            self.refused = true;
            original.refuse();
        }
        requested?;
        checked
    }

    /// Public commitment of this actual retained packet sender only, not a
    /// process/descriptor getter or permission. Both native checks are real.
    pub(in crate::security_epoch::native_enrollment) fn commitment_data(
        &mut self,
        original: &mut NativeAcquisition,
    ) -> Result<Digest> {
        let requested = (|| {
            self.check(original)?;
            Digest::of(&("day2-scheduled-backup-process-v1", &self.process.data))
        })();
        let checked = self.check(original);
        if requested.is_err() || checked.is_err() {
            self.refuse();
            original.refuse();
        }
        let commitment = requested?;
        checked?;
        Ok(commitment)
    }

    /// The Hello and final Submit must be actual messages from the SAME actor
    /// on the SAME accepted connection. Neither numeric PID nor equal DATA can
    /// replace these retained kernel anchors. Both independent posts always run.
    pub(in crate::security_epoch::native_enrollment) fn check_same_submit_actor(
        &mut self,
        other: &mut Self,
        original: &mut NativeAcquisition,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<()> {
            self.check(original)?;
            other.check(original)?;
            ensure!(
                Rc::ptr_eq(&self.socket, &other.socket) && self.cookie == other.cookie,
                "backup_submit_connection_changed"
            );
            MessageProcess::check_same_actor(
                &mut [
                    &mut self.process,
                    &mut self.connector,
                    &mut other.process,
                    &mut other.connector,
                ],
                original,
                &HashCosts::disabled(),
            )
        }));
        let first = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check(original)));
        let second =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| other.check(original)));
        if !matches!(&requested, Ok(Ok(())))
            || !matches!(&first, Ok(Ok(())))
            || !matches!(&second, Ok(Ok(())))
        {
            self.refuse();
            other.refuse();
            original.refuse();
        }
        // All checks above are evaluated before the first primary is returned.
        match requested {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result?,
        }
        match first {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result?,
        }
        match second {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }

    /// Compare supplied historical DATA with the real retained message actor.
    /// This returns no actor/descriptor or native authority to the caller.
    pub(in crate::security_epoch::native_enrollment) fn require_process_data(
        &mut self,
        expected: &ProcessData,
        original: &mut NativeAcquisition,
    ) -> Result<()> {
        let requested = (|| {
            self.check(original)?;
            ensure!(
                *expected == self.process.data,
                "backup_observer_job_changed"
            );
            Ok(())
        })();
        let checked = self.check(original);
        if requested.is_err() || checked.is_err() {
            self.refused = true;
            original.refuse();
        }
        requested?;
        checked
    }

    pub(in crate::security_epoch::native_enrollment) fn receive(
        received: rustix::net::ReceivedPidfdPacket,
        expected_code: &Digest,
        original: &mut NativeAcquisition,
        pending: &mut PendingJobSender,
    ) -> Result<Self> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            pending.prepare(received, expected_code, original)
        }));
        let posts = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            pending.post_retained(original)
        }));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&posts, Ok(Ok(()))) {
            pending.refuse();
            original.refuse();
        }
        match crate::security_epoch::bootstrap::settle_scheduled_backup_posts([requested, posts]) {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result?,
        }
        let ready = pending.require_checked();
        if ready.is_err() {
            pending.refuse();
            original.refuse();
        }
        ready?;
        Ok(pending.move_checked())
    }

    pub(in crate::security_epoch::native_enrollment) fn check(
        &mut self,
        original: &mut NativeAcquisition,
    ) -> Result<()> {
        let requested = (|| {
            ensure!(!self.refused, "backup_submit_sender_refused");
            socket_profile(&self.socket, original)?;
            require_process_views(&self.proc, &self.process, &self.connector, original)?;
            let credentials = nix::sys::socket::getsockopt(
                &self.socket,
                nix::sys::socket::sockopt::PeerCredentials,
            )?;
            let pid = NonZeroU32::new(u32::try_from(credentials.pid())?)
                .context("backup_submit_connector_not_visible")?;
            ensure!(
                pid.get() == self.process.data.process
                    && credentials.uid() == 10001
                    && credentials.gid() == 10001
                    && rustix::net::sockopt::socket_cookie(&self.socket)? == self.cookie,
                "backup_submit_connector_changed"
            );
            require_pidfd(&self.proc, &self.process.pidfd, pid, original)?;
            require_pidfd(&self.proc, &self.connector.pidfd, pid, original)?;
            MessageProcess::check_same_actor(
                &mut [&mut self.process, &mut self.connector],
                original,
                &HashCosts::disabled(),
            )?;
            require_process_views(&self.proc, &self.process, &self.connector, original)?;
            original.remaining()?;
            Ok(())
        })();
        if requested.is_err() {
            self.refused = true;
            original.refuse();
        }
        requested
    }

    pub(in crate::security_epoch::native_enrollment) fn refuse(&mut self) {
        self.refused = true;
    }
}

/// Custody of actual successful admissions while the remaining sender is built.
/// Empty/raw slots are not an admitted actor. No parts, FD, role or callback
/// getter exists; only the existing fixed receive factory can move a whole out.
pub(in crate::security_epoch::native_enrollment) struct PendingJobSender {
    socket: Rc<File>,
    packet: Option<rustix::net::ReceivedPidfdPacket>,
    // Only an actual duplicate of the outer courier's retained packet PIDFD.
    courier_message_input: Option<File>,
    courier_message_visibility: Option<KernelPidVisibility>,
    proc: Option<File>,
    process: Option<MessageProcess>,
    connector: Option<MessageProcess>,
    connector_input: Option<File>,
    sender: Option<ScheduledJobSender>,
    // Historical comparison DATA only. It cannot become an actor, CREATE,
    // common-clock proof, recipient or permission for a later capture.
    observation_attempted: bool,
    issuer_comparison_attempted: bool,
    observation: Option<ScheduledRuntimeData>,
    progress: SenderProgress,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SenderProgress {
    Captured,
    Preparing,
    Checked,
    Transferred,
    Refused,
}

// Resource/actor post bookkeeping only. NotEntered is NOT a successful actor
// post. InActor means its concrete post is independently attempted by the
// fixed caller, not that it has passed or minted authority.
enum SenderPostData {
    NotEntered,
    ResourceChecked,
    ActorChecked,
    InActor,
}

impl PendingJobSender {
    /// Resource custody only. The actual caller retains this whole attempt
    /// through its enclosing posts, including a partial admission failure.
    pub(in crate::security_epoch::native_enrollment) fn capture(socket: Rc<File>) -> Self {
        Self {
            socket,
            packet: None,
            courier_message_input: None,
            courier_message_visibility: None,
            proc: None,
            process: None,
            connector: None,
            connector_input: None,
            sender: None,
            observation_attempted: false,
            issuer_comparison_attempted: false,
            observation: None,
            progress: SenderProgress::Captured,
        }
    }

    fn prepare(
        &mut self,
        received: rustix::net::ReceivedPidfdPacket,
        expected_code: &Digest,
        original: &mut NativeAcquisition,
    ) -> Result<()> {
        ensure!(
            self.progress == SenderProgress::Captured
                && self.packet.is_none()
                && self.courier_message_input.is_none()
                && self.courier_message_visibility.is_none(),
            "backup_sender_admission_spent"
        );
        self.progress = SenderProgress::Preparing;
        self.packet = Some(received);
        let received = self
            .packet
            .as_ref()
            .expect("installed actual sender packet");
        ensure!(
            received.credentials.user == 10001 && received.credentials.group == 10001,
            "backup_submit_sender_user"
        );
        self.prepare_actor(expected_code, original)
    }

    /// Fixed native admission from the outer courier's actual retained packet.
    /// No owner/descriptor is returned; every successful actor remains here.
    /// The caller must retain that whole packet through enclosing posts.
    pub(in crate::security_epoch::native_enrollment) fn admit_courier_borrowed(
        &mut self,
        received: &rustix::net::ReceivedPidfdPacket,
        expected_code: &Digest,
        original: &mut NativeAcquisition,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.prepare_courier_borrowed(received, expected_code, original)?;
            self.require_checked()
        }));
        let retained_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.post_retained(original)
        }));
        let original_packet_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            pidfs_data(received.process.as_fd(), original).map(|_| ())
        }));
        if !matches!(&requested, Ok(Ok(())))
            || !matches!(&retained_post, Ok(Ok(())))
            || !matches!(&original_packet_post, Ok(Ok(())))
        {
            self.refuse();
            original.refuse();
        }
        match crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
            requested,
            retained_post,
            original_packet_post,
        ]) {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }

    /// Actual issuer-side comparison only; no readiness/common-clock witness.
    pub(in crate::security_epoch::native_enrollment) fn compare_issuer_self_borrowed(
        &mut self,
        issuer_attempt:&mut crate::security_epoch::native_enrollment::service::IssuerConnectionAttempt,
        received: &rustix::net::ReceivedPidfdPacket,
        original: &mut NativeAcquisition,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ensure!(
                !std::mem::replace(&mut self.issuer_comparison_attempted, true),
                "backup_courier_issuer_comparison_spent"
            );
            self.require_checked()?;
            let sender = self
                .sender
                .as_mut()
                .context("backup_courier_checked_sender_missing")?;
            sender.check(original)?;
            issuer_attempt.compare_courier_self_fixed(
                &mut sender.process,
                &mut sender.connector,
                received,
                original,
            )
        }));
        let retained = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.post_retained(original)
        }));
        let issuer = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            issuer_attempt.post_courier_self_root(original)
        }));
        let packet = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            pidfs_data(received.process.as_fd(), original).map(|_| ())
        }));
        let original_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            original.remaining().map(|_| ())
        }));
        if [&requested, &retained, &issuer, &packet, &original_post]
            .iter()
            .any(|x| !matches!(x, Ok(Ok(()))))
        {
            self.refuse();
            original.refuse();
        }
        match crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
            requested,
            retained,
            issuer,
            packet,
            original_post,
        ]) {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }

    /// One fixed real runtime observation of this retained native sender.
    /// Output stays here as historical DATA: no getter, ready message, CREATE,
    /// issuer/Job self or common-clock claim, role or authority is produced.
    /// Outer custody still owes its whole packet/original posts independently.
    pub(in crate::security_epoch::native_enrollment) fn observe_before_source_borrowed(
        &mut self,
        received: &rustix::net::ReceivedPidfdPacket,
        policy: &EnrollmentPolicy,
        original: &mut NativeAcquisition,
        costs: &Costs,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ensure!(
                !std::mem::replace(&mut self.observation_attempted, true)
                    && self.observation.is_none(),
                "backup_courier_observation_spent"
            );
            self.require_checked()?;
            let sender = self
                .sender
                .as_mut()
                .context("backup_courier_checked_sender_missing")?;
            sender.check(original)?;
            ensure!(
                pidfs_data(received.process.as_fd(), original)?
                    == pidfs_data(sender.process.pidfd.as_fd(), original)?,
                "backup_courier_observation_packet_changed"
            );
            self.observation = Some(scheduled_runtime::current(
                policy,
                &mut sender.process,
                scheduled_runtime::WorkloadPurpose::BeforeSource,
                original,
                costs,
            )?);
            Ok(())
        }));
        let retained_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.post_retained(original)
        }));
        let packet_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            pidfs_data(received.process.as_fd(), original).map(|_| ())
        }));
        let original_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            original.remaining().map(|_| ())
        }));
        if !matches!(&requested, Ok(Ok(())))
            || !matches!(&retained_post, Ok(Ok(())))
            || !matches!(&packet_post, Ok(Ok(())))
            || !matches!(&original_post, Ok(Ok(())))
        {
            self.refuse();
            original.refuse();
        }
        match crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
            requested,
            retained_post,
            packet_post,
            original_post,
        ]) {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }

    /// Exact retained FourRights input only. Its complete original packet and
    /// all four rights stay with the outer courier through every outer post.
    /// The nested packet is borrowed directly; no synthetic packet or second
    /// native admission algorithm exists.
    pub(in crate::security_epoch::native_enrollment) fn admit_courier_capture_borrowed(
        &mut self,
        received: &rustix::net::ReceivedPidfdTransferPacket,
        expected_code: &Digest,
        original: &mut NativeAcquisition,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let rustix::net::ReceivedPidfdTransferPacket::FourRights { packet, .. } = received
            else {
                anyhow::bail!("backup_courier_capture_profile_changed");
            };
            self.admit_courier_borrowed(packet, expected_code, original)
        }));
        let retained_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.post_retained(original)
        }));
        let original_packet_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let packet = match received {
                rustix::net::ReceivedPidfdTransferPacket::NoRights(packet)
                | rustix::net::ReceivedPidfdTransferPacket::FourRights { packet, .. } => packet,
                rustix::net::ReceivedPidfdTransferPacket::Rights(received) => &received.packet,
            };
            pidfs_data(packet.process.as_fd(), original).map(|_| ())
        }));
        if !matches!(&requested, Ok(Ok(())))
            || !matches!(&retained_post, Ok(Ok(())))
            || !matches!(&original_packet_post, Ok(Ok(())))
        {
            self.refuse();
            original.refuse();
        }
        match crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
            requested,
            retained_post,
            original_packet_post,
        ]) {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }

    /// Join two retained actual courier senders without transferring either.
    /// The outer attempt still owes BOTH whole-packet posts and ParentAfter.
    pub(in crate::security_epoch::native_enrollment) fn check_same_courier_sender(
        &mut self,
        other: &mut Self,
        original: &mut NativeAcquisition,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.require_checked()?;
            other.require_checked()?;
            self.sender
                .as_mut()
                .expect("checked first courier sender")
                .check_same_submit_actor(
                    other
                        .sender
                        .as_mut()
                        .expect("checked second courier sender"),
                    original,
                )
        }));
        let first_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.post_retained(original)
        }));
        let second_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            other.post_retained(original)
        }));
        if !matches!(&requested, Ok(Ok(())))
            || !matches!(&first_post, Ok(Ok(())))
            || !matches!(&second_post, Ok(Ok(())))
        {
            self.refuse();
            other.refuse();
            original.refuse();
        }
        match crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
            requested,
            first_post,
            second_post,
        ]) {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }

    fn prepare_courier_borrowed(
        &mut self,
        received: &rustix::net::ReceivedPidfdPacket,
        expected_code: &Digest,
        original: &mut NativeAcquisition,
    ) -> Result<()> {
        ensure!(
            self.progress == SenderProgress::Captured
                && self.packet.is_none()
                && self.courier_message_input.is_none()
                && self.courier_message_visibility.is_none(),
            "backup_sender_admission_spent"
        );
        self.progress = SenderProgress::Preparing;
        // Spend first, then install the actual duplicate before any metadata,
        // proc lookup, native admission or independent post can fail/unwind.
        self.courier_message_input = Some(File::from(rustix::io::fcntl_dupfd_cloexec(
            received.process.as_fd(),
            0,
        )?));
        self.courier_message_visibility = Some(received.credentials.process);
        ensure!(
            received.credentials.user == 10001 && received.credentials.group == 10001,
            "backup_submit_sender_user"
        );
        let actual = pidfs_data(received.process.as_fd(), original)?;
        let duplicate = pidfs_data(
            self.courier_message_input
                .as_ref()
                .expect("installed actual courier duplicate")
                .as_fd(),
            original,
        )?;
        ensure!(actual == duplicate, "backup_courier_message_root_changed");
        self.prepare_actor(expected_code, original)
    }

    // One shared native policy/admission body for owned and borrowed inputs.
    // No role, CREATE witness, current grant or source authority is produced.
    fn prepare_actor(
        &mut self,
        expected_code: &Digest,
        original: &mut NativeAcquisition,
    ) -> Result<()> {
        socket_profile(&self.socket, original)?;
        self.proc = Some(require_proc_view(original)?);
        let costs = HashCosts::disabled();
        // Failed initial raw admission creates no actor; mechanical cleanup
        // is permitted. EVERY successful owner is installed before later work.
        ensure!(
            (self.packet.is_some()
                && self.courier_message_input.is_none()
                && self.courier_message_visibility.is_none())
                || (self.packet.is_none()
                    && self.courier_message_input.is_some()
                    && self.courier_message_visibility.is_some()),
            "backup_sender_message_input_changed"
        );
        self.process = Some(if let Some(packet) = self.packet.take() {
            MessageProcess::receive(packet, expected_code, original, &costs)?
        } else {
            // The same private admission as receive; no synthetic packet.
            MessageProcess::observe(
                self.courier_message_input
                    .take()
                    .expect("installed actual courier duplicate")
                    .into(),
                self.courier_message_visibility
                    .take()
                    .expect("same received kernel visibility"),
                expected_code,
                original,
                &costs,
            )?
        });
        let credentials =
            nix::sys::socket::getsockopt(&self.socket, nix::sys::socket::sockopt::PeerCredentials)?;
        let pid = NonZeroU32::new(u32::try_from(credentials.pid())?)
            .context("backup_submit_connector_not_visible")?;
        ensure!(
            pid.get()
                == self
                    .process
                    .as_ref()
                    .expect("installed actual sender")
                    .data
                    .process
                && credentials.uid() == 10001
                && credentials.gid() == 10001,
            "backup_submit_connector_changed"
        );
        self.connector_input = Some(File::from(nix::sys::socket::getsockopt(
            &self.socket,
            nix::sys::socket::sockopt::PeerPidfd,
        )?));
        require_pidfd(
            self.proc.as_ref().expect("installed actual proc"),
            &self
                .process
                .as_ref()
                .expect("installed actual sender")
                .pidfd,
            pid,
            original,
        )?;
        require_pidfd(
            self.proc.as_ref().expect("installed actual proc"),
            self.connector_input
                .as_ref()
                .expect("installed actual connector input"),
            pid,
            original,
        )?;
        self.connector = Some(
            self.process
                .as_mut()
                .expect("installed actual sender")
                .retain_message_anchor(original, &costs)?,
        );
        self.connector
            .as_mut()
            .expect("installed actual connector")
            .pidfd = self
            .connector_input
            .take()
            .expect("checked actual connector input");
        MessageProcess::check_same_actor(
            &mut [
                self.process.as_mut().expect("installed actual sender"),
                self.connector.as_mut().expect("installed actual connector"),
            ],
            original,
            &costs,
        )?;
        let cookie = rustix::net::sockopt::socket_cookie(&self.socket)?;
        ensure!(cookie != 0, "backup_submit_socket_cookie");
        ensure!(
            self.proc.is_some()
                && self.process.is_some()
                && self.connector.is_some()
                && self.connector_input.is_none()
                && self.sender.is_none(),
            "backup_sender_whole_destination_changed"
        );
        // Pure prevalidation above, then only inert whole moves/installation.
        let proc = self.proc.take().expect("prevalidated actual proc");
        let process = self.process.take().expect("prevalidated actual sender");
        let connector = self
            .connector
            .take()
            .expect("prevalidated actual connector");
        self.sender = Some(ScheduledJobSender {
            process,
            connector,
            socket: Rc::clone(&self.socket),
            proc,
            cookie,
            refused: false,
        });
        self.sender
            .as_mut()
            .expect("installed whole actual sender")
            .check(original)?;
        self.progress = SenderProgress::Checked;
        Ok(())
    }

    /// All actual entered resource/actor posts, even after a failed receive.
    /// A transferred holder contains no remaining actor: the caller owns the
    /// whole checked sender and owes its existing independent sender post.
    pub(in crate::security_epoch::native_enrollment) fn post_retained(
        &mut self,
        original: &mut NativeAcquisition,
    ) -> Result<()> {
        if self.progress == SenderProgress::Transferred {
            let empty = self.packet.is_none()
                && self.courier_message_input.is_none()
                && self.courier_message_visibility.is_none()
                && self.proc.is_none()
                && self.process.is_none()
                && self.connector.is_none()
                && self.connector_input.is_none()
                && self.sender.is_none()
                && !self.observation_attempted
                && !self.issuer_comparison_attempted
                && self.observation.is_none();
            if !empty {
                self.refuse();
                original.refuse();
                anyhow::bail!("backup_sender_transferred_resources_remain");
            }
            return Ok(());
        }
        let socket_post =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.post_socket(original)));
        let proc_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.post_proc(original).map(|_| ())
        }));
        let process_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.post_process(original).map(|_| ())
        }));
        let connector_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.post_connector(original).map(|_| ())
        }));
        let raw_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.post_connector_input(original).map(|_| ())
        }));
        let packet_post =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match &self.packet {
                Some(packet) => super::live_borrowed(packet.process.as_fd(), original),
                None => Ok(()),
            }));
        let courier_input_post =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                match self.courier_message_input.as_ref() {
                    Some(input) => pidfs_data(input.as_fd(), original).map(|_| ()),
                    None => Ok(()),
                }
            }));
        let posts = crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
            socket_post,
            proc_post,
            process_post,
            connector_post,
            raw_post,
            packet_post,
            courier_input_post,
        ]);
        if !matches!(&posts, Ok(Ok(()))) {
            self.refuse();
            original.refuse();
        }
        match posts {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }

    fn post_socket(&mut self, original: &mut NativeAcquisition) -> Result<()> {
        socket_profile(&self.socket, original)
    }

    fn post_proc(&mut self, original: &mut NativeAcquisition) -> Result<SenderPostData> {
        let proc = self
            .sender
            .as_ref()
            .map(|sender| &sender.proc)
            .or(self.proc.as_ref());
        let Some(proc) = proc else {
            return Ok(SenderPostData::NotEntered);
        };
        require_proc_root_view(proc, original)?;
        Ok(SenderPostData::ResourceChecked)
    }

    fn post_process(&mut self, original: &mut NativeAcquisition) -> Result<SenderPostData> {
        let actor = match &mut self.sender {
            Some(sender) => Some(&mut sender.process),
            None => self.process.as_mut(),
        };
        let Some(actor) = actor else {
            return Ok(SenderPostData::NotEntered);
        };
        actor.check_identity(original, &HashCosts::disabled())?;
        Ok(SenderPostData::ActorChecked)
    }

    fn post_connector(&mut self, original: &mut NativeAcquisition) -> Result<SenderPostData> {
        let actor = match &mut self.sender {
            Some(sender) => Some(&mut sender.connector),
            None => self.connector.as_mut(),
        };
        let Some(actor) = actor else {
            return Ok(SenderPostData::NotEntered);
        };
        actor.check_identity(original, &HashCosts::disabled())?;
        Ok(SenderPostData::ActorChecked)
    }

    fn post_connector_input(&mut self, original: &mut NativeAcquisition) -> Result<SenderPostData> {
        let Some(input) = &self.connector_input else {
            return Ok(if self.connector.is_some() || self.sender.is_some() {
                SenderPostData::InActor
            } else {
                SenderPostData::NotEntered
            });
        };
        let proc = self
            .proc
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("backup_sender_input_proc_missing"))?;
        let process = self
            .process
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("backup_sender_input_actor_missing"))?;
        let pid =
            NonZeroU32::new(process.data.process).context("backup_sender_input_pid_missing")?;
        require_pidfd(proc, input, pid, original)?;
        Ok(SenderPostData::ResourceChecked)
    }

    fn require_checked(&self) -> Result<()> {
        ensure!(
            self.progress == SenderProgress::Checked
                && self.sender.is_some()
                && self.process.is_none()
                && self.connector.is_none()
                && self.connector_input.is_none()
                && self.proc.is_none()
                && self.packet.is_none()
                && self.courier_message_input.is_none()
                && self.courier_message_visibility.is_none(),
            "backup_sender_whole_not_checked"
        );
        Ok(())
    }

    fn move_checked(&mut self) -> ScheduledJobSender {
        assert!(
            !self.observation_attempted
                && !self.issuer_comparison_attempted
                && self.observation.is_none(),
            "observed courier cannot transfer a normal sender"
        );
        self.progress = SenderProgress::Transferred;
        self.sender
            .take()
            .expect("prevalidated actual sender whole")
    }

    pub(in crate::security_epoch::native_enrollment) fn refuse(&mut self) {
        self.progress = SenderProgress::Refused;
        if let Some(sender) = &mut self.sender {
            sender.refuse();
            sender.process.refused = true;
            sender.connector.refused = true;
        }
        if let Some(process) = &mut self.process {
            process.refused = true;
        }
        if let Some(connector) = &mut self.connector {
            connector.refused = true;
        }
    }
}

impl Drop for PendingJobSender {
    fn drop(&mut self) {
        if self.progress != SenderProgress::Transferred {
            self.refuse();
        }
    }
}

/// Both handles are actual received/connected resources. No DATA constructor,
/// descriptor getter, role, source grant or signing capability is exposed.
pub(in crate::security_epoch::native_enrollment) struct ForwardedJobAnchors {
    forwarder: MessageProcess,
    process: MessageProcess,
    connector: MessageProcess,
    socket: File,
    proc: File,
    cookie: u64,
    user: u32,
    group: u32,
    copy_root: Option<File>,
    copy_volume: Option<File>,
    copy_directory: Option<File>,
    copy_directory_identity: Option<[u64; 7]>,
    copy_name: Option<String>,
    copy_exclusion_identity: Option<[u64; 13]>,
    copy_exclusion_attempted: bool,
    refused: bool,
}

const _: () = {
    macro_rules! assert_not_impl {
        ($bound:path) => {{
            trait Ambiguous<T> {
                fn check() {}
            }
            impl<T: ?Sized> Ambiguous<()> for T {}
            impl<T: ?Sized + $bound> Ambiguous<u8> for T {}
            let _ = <ForwardedJobAnchors as Ambiguous<_>>::check;
            let _ = <ScheduledJobSender as Ambiguous<_>>::check;
            let _ = <PendingJobSender as Ambiguous<_>>::check;
            let _ = <PendingForwardedAnchors as Ambiguous<_>>::check;
        }};
    }
    assert_not_impl!(Clone);
    assert_not_impl!(Copy);
    assert_not_impl!(Default);
    assert_not_impl!(std::fmt::Debug);
    assert_not_impl!(Send);
    assert_not_impl!(Sync);
    assert_not_impl!(serde::Serialize);
    assert_not_impl!(serde::Deserialize<'static>);
    assert_not_impl!(AsRawFd);
    assert_not_impl!(std::convert::AsRef<File>);
    assert_not_impl!(rustix::fd::AsFd);
    assert_not_impl!(std::os::fd::IntoRawFd);
    assert_not_impl!(std::borrow::Borrow<File>);
    assert_not_impl!(std::ops::Deref);
};

impl ForwardedJobAnchors {
    /// Fixed received-copy creator comparison. The controller key/runtime
    /// expected here comes from the SAME preexisting enrolled entry selected
    /// by the actual forwarded endpoint, never from its Pending statement.
    pub(in crate::security_epoch::native_enrollment) fn admit_copy_controller(
        &mut self,
        expected: (&ProcessData, &super::super::runtime::RuntimeBinding),
        policy: &EnrollmentPolicy,
        original: &mut NativeAcquisition,
        costs: &Costs,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check(original, &costs.hashes(Subject::Requester))?;
            ensure!(
                self.forwarder.data() == expected.0,
                "backup_copy_controller_changed"
            );
            let actual = super::super::runtime::current(
                policy,
                super::super::NativeRole::EpochController,
                &mut self.forwarder,
                original,
                costs,
            )?;
            ensure!(
                &actual == expected.1,
                "backup_copy_controller_runtime_changed"
            );
            Ok(())
        }));
        let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check(original, &costs.hashes(Subject::Requester))
        }));
        let result =
            crate::security_epoch::bootstrap::settle_scheduled_backup_posts([requested, checked]);
        if !matches!(&result, Ok(Ok(()))) {
            self.refuse_copy();
            original.refuse();
        }
        result.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    }

    /// Recheck actual actors and endpoint resources on every copy boundary.
    /// The old Bind SCM anchor is real; a later response must STILL contribute
    /// and join its own new actual SCM_PIDFD rather than borrowing this one.
    pub(in crate::security_epoch::native_enrollment) fn check_copy_actors(
        &mut self,
        sender: &mut PendingJobSender,
        endpoint: (&File, &File),
        original: &mut NativeAcquisition,
        costs: &Costs,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check(original, &costs.hashes(Subject::Requester))?;
            sender.require_checked()?;
            let job = sender.sender.as_mut().context("backup_copy_job_missing")?;
            MessageProcess::check_same_actor(
                &mut [
                    &mut self.process,
                    &mut self.connector,
                    &mut job.process,
                    &mut job.connector,
                ],
                original,
                &costs.hashes(Subject::Requester),
            )?;
            socket_profile(endpoint.0, original)?;
            let credentials = nix::sys::socket::getsockopt(
                endpoint.0,
                nix::sys::socket::sockopt::PeerCredentials,
            )?;
            ensure!(
                u32::try_from(credentials.pid())? == self.forwarder.data.process
                    && credentials.uid() == 10001
                    && credentials.gid() == 10001,
                "backup_copy_controller_endpoint_changed"
            );
            require_proc_root_view(&self.proc, original)?;
            ensure!(
                ns::proc_identity(&self.proc)? == ns::proc_identity(&self.forwarder.proc)?,
                "backup_copy_controller_proc_view_changed"
            );
            ensure!(
                pidfs_data(endpoint.1.as_fd(), original)?
                    == pidfs_data(self.forwarder.pidfd.as_fd(), original)?,
                "backup_copy_controller_root_changed"
            );
            require_pidfd(
                &self.proc,
                endpoint.1,
                NonZeroU32::new(self.forwarder.data.process)
                    .context("backup_copy_controller_pid")?,
                original,
            )
        }));
        let old = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check(original, &costs.hashes(Subject::Requester))
        }));
        let job = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            sender.post_retained(original)
        }));
        let endpoint_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            pidfs_data(endpoint.1.as_fd(), original).map(|_| ())
        }));
        let result = crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
            requested,
            old,
            job,
            endpoint_post,
        ]);
        if !matches!(&result, Ok(Ok(()))) {
            self.refuse_copy();
            sender.refuse();
            original.refuse();
        }
        result.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    }

    /// Pin only the actual creator's canonical source directory. Following
    /// its fixed proc `root` is metadata inspection, never setns or a caller
    /// path. Each acquired File is installed before the next fallible step.
    pub(in crate::security_epoch::native_enrollment) fn prepare_copy_exclusion(
        &mut self,
        exclusion: &File,
        scope: &day2_capabilities::security_epoch::AuthorityScope,
        original: &mut NativeAcquisition,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ensure!(
                !std::mem::replace(&mut self.copy_exclusion_attempted, true)
                    && self.copy_root.is_none()
                    && self.copy_volume.is_none()
                    && self.copy_directory.is_none()
                    && self.copy_exclusion_identity.is_none(),
                "backup_copy_exclusion_spent"
            );
            self.check(original, &HashCosts::disabled())?;
            self.copy_name = Some(crate::deployment::operation_file_name_data(
                scope.app.as_str(),
            )?);
            original.remaining()?;
            self.copy_root = Some(File::from(rustix::fs::openat(
                &self.forwarder.process,
                "root",
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NONBLOCK,
                Mode::empty(),
            )?));
            self.copy_volume = Some(File::from(rustix::fs::openat2(
                self.copy_root.as_ref().expect("held actual creator root"),
                "state",
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NONBLOCK,
                Mode::empty(),
                rustix::fs::ResolveFlags::BENEATH
                    | rustix::fs::ResolveFlags::NO_SYMLINKS
                    | rustix::fs::ResolveFlags::NO_MAGICLINKS,
            )?));
            self.copy_directory = Some(File::from(rustix::fs::openat2(
                self.copy_volume
                    .as_ref()
                    .expect("held actual creator volume"),
                "day2-native",
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NONBLOCK,
                Mode::empty(),
                rustix::fs::ResolveFlags::BENEATH
                    | rustix::fs::ResolveFlags::NO_XDEV
                    | rustix::fs::ResolveFlags::NO_SYMLINKS
                    | rustix::fs::ResolveFlags::NO_MAGICLINKS,
            )?));
            self.copy_directory_identity = Some(
                copy_file_identity_data(
                    self.copy_directory
                        .as_ref()
                        .expect("held actual creator directory"),
                    true,
                )?[..7]
                    .try_into()?,
            );
            self.copy_exclusion_identity = Some(copy_file_identity_data(exclusion, false)?);
            self.check_copy_exclusion(exclusion, scope, original)
        }));
        let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check(original, &HashCosts::disabled())
        }));
        let result =
            crate::security_epoch::bootstrap::settle_scheduled_backup_posts([requested, checked]);
        if !matches!(&result, Ok(Ok(()))) {
            self.refuse_copy();
            original.refuse();
        }
        result.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    }

    /// Observe the received OFD's OWN lock record. No flock/F_SETLK, new lock,
    /// conversion, unlock or repair is permitted. Association is a snapshot,
    /// not a source-loan owner or proof of uninterrupted past exclusion.
    pub(in crate::security_epoch::native_enrollment) fn check_copy_exclusion(
        &mut self,
        exclusion: &File,
        scope: &day2_capabilities::security_epoch::AuthorityScope,
        original: &mut NativeAcquisition,
    ) -> Result<()> {
        use rustix::fs::{AtFlags, StatxFlags};
        let checked = (|| {
            ensure!(
                !self.refused && self.copy_exclusion_attempted,
                "backup_copy_exclusion_refused"
            );
            self.forwarder
                .check_identity(original, &HashCosts::disabled())?;
            let root = self
                .copy_root
                .as_ref()
                .context("backup_copy_root_missing")?;
            let volume = self
                .copy_volume
                .as_ref()
                .context("backup_copy_volume_missing")?;
            let directory = self
                .copy_directory
                .as_ref()
                .context("backup_copy_directory_missing")?;
            let name = self
                .copy_name
                .as_ref()
                .context("backup_copy_name_missing")?;
            ensure!(
                *name == crate::deployment::operation_file_name_data(scope.app.as_str())?,
                "backup_copy_name_changed"
            );
            let stat = |parent: &File, name: &str, flags| {
                rustix::fs::statx(
                    parent,
                    name,
                    flags,
                    StatxFlags::BASIC_STATS | StatxFlags::MNT_ID,
                )
            };
            let root_now = stat(&self.forwarder.process, "root", AtFlags::empty())?;
            let root_held = stat(root, "", AtFlags::EMPTY_PATH)?;
            let volume_now = stat(root, "state", AtFlags::SYMLINK_NOFOLLOW)?;
            let volume_held = stat(volume, "", AtFlags::EMPTY_PATH)?;
            ensure!(
                copy_stat_identity_data(&root_now)?[..7]
                    == copy_stat_identity_data(&root_held)?[..7]
                    && copy_stat_identity_data(&volume_now)?[..7]
                        == copy_stat_identity_data(&volume_held)?[..7],
                "backup_copy_creator_root_replaced"
            );
            let held_directory = copy_file_identity_data(directory, true)?;
            let named_directory = stat(volume, "day2-native", AtFlags::SYMLINK_NOFOLLOW)?;
            ensure!(
                self.copy_directory_identity
                    .as_ref()
                    .is_some_and(|old| old == &held_directory[..7])
                    && copy_stat_identity_data(&named_directory)?[..7] == held_directory[..7],
                "backup_copy_directory_replaced"
            );
            let held = copy_file_identity_data(exclusion, false)?;
            let named = stat(directory, name, AtFlags::SYMLINK_NOFOLLOW)?;
            ensure!(
                self.copy_exclusion_identity == Some(held)
                    && copy_stat_identity_data(&named)? == held
                    && held[..3] == held_directory[..3],
                "backup_copy_exclusion_replaced"
            );
            require_proc_root_view(&self.proc, original)?;
            // SELF task chooses the issuer's actual descriptor table. The
            // Controller proc root above NEVER selects this numeric fdinfo.
            let task = ns::open_task(&self.proc, original)?;
            let directory = File::from(rustix::fs::openat(
                &task,
                "fdinfo",
                OFlags::RDONLY
                    | OFlags::DIRECTORY
                    | OFlags::NOFOLLOW
                    | OFlags::CLOEXEC
                    | OFlags::NONBLOCK,
                Mode::empty(),
            )?);
            ns::require_proc(&directory)?;
            let mut info = File::from(rustix::fs::openat(
                &directory,
                exclusion.as_raw_fd().to_string(),
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
                Mode::empty(),
            )?);
            ns::require_proc(&info)?;
            let bytes = ns::read_proc(&mut info, 4096, original)?;
            let flags = u64::from((rustix::fs::fcntl_getfl(exclusion)? | OFlags::CLOEXEC).bits());
            namespace_protocol::require_backup_exclusion_fdinfo_data(
                &bytes,
                self.forwarder.data.process,
                (
                    u32::try_from(held[0])?,
                    u32::try_from(held[1])?,
                    held[3],
                    held[2],
                    flags,
                ),
            )?;
            ensure!(
                copy_file_identity_data(exclusion, false)? == held,
                "backup_copy_exclusion_changed"
            );
            self.forwarder
                .check_identity(original, &HashCosts::disabled())
        })();
        if checked.is_err() {
            self.refuse_copy();
            original.refuse();
        }
        checked
    }

    pub(in crate::security_epoch::native_enrollment) fn refuse_copy(&mut self) {
        self.refused = true;
        self.forwarder.refused = true;
        self.process.refused = true;
        self.connector.refused = true;
    }
    pub(in crate::security_epoch::native_enrollment) fn receive(
        received: ReceivedPidfdRightsPacket,
        admitted_forwarder: &mut MessageProcess,
        expected_job_code: &Digest,
        original: &mut NativeAcquisition,
        costs: &HashCosts,
    ) -> Result<Self> {
        let mut pending = PendingForwardedAnchors::capture(received);
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            pending.prepare(admitted_forwarder, expected_job_code, original, costs)
        }));
        let parent_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            admitted_forwarder.check_identity(original, costs)
        }));
        let forwarder_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            pending.post_forwarder(original, costs).map(|_| ())
        }));
        let socket_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            pending.post_socket(original).map(|_| ())
        }));
        let proc_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            pending.post_proc(original).map(|_| ())
        }));
        let process_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            pending.post_process(original, costs).map(|_| ())
        }));
        let connector_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            pending.post_connector(original, costs).map(|_| ())
        }));
        let process_input_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            pending.post_process_input(original).map(|_| ())
        }));
        let connector_input_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            pending.post_connector_input(original).map(|_| ())
        }));
        let posts = crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
            parent_post,
            forwarder_post,
            socket_post,
            proc_post,
            process_post,
            connector_post,
            process_input_post,
            connector_input_post,
        ]);
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&posts, Ok(Ok(()))) {
            pending.refuse();
            admitted_forwarder.refused = true;
            original.refuse();
        }
        match crate::security_epoch::bootstrap::settle_scheduled_backup_posts([requested, posts]) {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result?,
        }
        let ready = pending.require_checked();
        if ready.is_err() {
            pending.refuse();
            admitted_forwarder.refused = true;
            original.refuse();
        }
        ready?;
        Ok(pending.move_checked())
    }

    pub(in crate::security_epoch::native_enrollment) fn check(
        &mut self,
        original: &mut NativeAcquisition,
        costs: &HashCosts,
    ) -> Result<()> {
        let result = (|| {
            ensure!(!self.refused, "backup_forwarded_peer_refused");
            self.forwarder.check_identity(original, costs)?;
            socket_profile(&self.socket, original)?;
            require_process_views(&self.proc, &self.process, &self.connector, original)?;
            let credentials = nix::sys::socket::getsockopt(
                &self.socket,
                nix::sys::socket::sockopt::PeerCredentials,
            )?;
            let pid = NonZeroU32::new(self.process.data.process)
                .context("backup_forwarded_pid_not_visible")?;
            ensure!(
                u32::try_from(credentials.pid())? == pid.get()
                    && credentials.uid() == self.user
                    && credentials.gid() == self.group
                    && rustix::net::sockopt::socket_cookie(&self.socket)? == self.cookie,
                "backup_forwarded_socket_changed"
            );
            require_pidfd(&self.proc, &self.process.pidfd, pid, original)?;
            require_pidfd(&self.proc, &self.connector.pidfd, pid, original)?;
            MessageProcess::check_same_actor(
                &mut [&mut self.process, &mut self.connector],
                original,
                costs,
            )?;
            require_process_views(&self.proc, &self.process, &self.connector, original)?;
            self.forwarder.check_identity(original, costs)?;
            original.remaining()?;
            Ok(())
        })();
        if result.is_err() {
            self.refused = true;
            original.refuse();
        }
        result
    }

    /// Comparison DATA only. The actual resources above remain private and
    /// must be rechecked by the fixed observer under its existing original.
    pub(in crate::security_epoch::native_enrollment) fn process_data(&self) -> &ProcessData {
        self.process.data()
    }

    /// The observer gets a short borrow of the SAME resource, never a new
    /// process owner from signed/decoded DATA or a public descriptor getter.
    pub(in crate::security_epoch::native_enrollment) fn observe_runtime(
        &mut self,
        policy: &EnrollmentPolicy,
        intent: &[u8],
        original: &mut NativeAcquisition,
        costs: &Costs,
    ) -> Result<ScheduledRuntimeData> {
        let requested = (|| {
            self.check(original, &costs.hashes(Subject::Requester))?;
            scheduled_runtime::current(
                policy,
                &mut self.process,
                scheduled_runtime::WorkloadPurpose::FinalIntent(intent),
                original,
                costs,
            )
        })();
        let checked = self.check(original, &costs.hashes(Subject::Requester));
        if requested.is_err() || checked.is_err() {
            self.refused = true;
            original.refuse();
        }
        let value = requested?;
        checked?;
        Ok(value)
    }

    /// The same real retained anchors and original, before any Source intent
    /// exists. This returns comparison DATA only; CREATE provenance and the
    /// future final-intent join remain mandatory and cannot be minted here.
    pub(in crate::security_epoch::native_enrollment) fn observe_before_source(
        &mut self,
        policy: &EnrollmentPolicy,
        original: &mut NativeAcquisition,
        costs: &Costs,
    ) -> Result<ScheduledRuntimeData> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check(original, &costs.hashes(Subject::Requester))?;
            scheduled_runtime::current(
                policy,
                &mut self.process,
                scheduled_runtime::WorkloadPurpose::BeforeSource,
                original,
                costs,
            )
        }));
        let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check(original, &costs.hashes(Subject::Requester))
        }));
        if !matches!(&requested, Ok(Ok(_))) || !matches!(&checked, Ok(Ok(()))) {
            self.refused = true;
            original.refuse();
        }
        match requested {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => {
                let value = result?;
                match checked {
                    Err(panic) => std::panic::resume_unwind(panic),
                    Ok(result) => {
                        result?;
                        Ok(value)
                    }
                }
            }
        }
    }
}

// All successful native actors are held here BEFORE later fallible work.
// Unadmitted packet/rights remain only raw input, never an actor or permission.
// No callback, descriptor, process, stage or child-owner getter exists.
struct PendingForwardedAnchors {
    packet: Option<rustix::net::ReceivedPidfdPacket>,
    rights: Option<ReceivedPidfdRights>,
    forwarder: Option<MessageProcess>,
    process_input: Option<File>,
    connector_input: Option<File>,
    socket: Option<File>,
    proc: Option<File>,
    process: Option<MessageProcess>,
    connector: Option<MessageProcess>,
    anchors: Option<ForwardedJobAnchors>,
    peer_pid: Option<NonZeroU32>,
    checked: bool,
    transferred: bool,
    refused: bool,
}

impl PendingForwardedAnchors {
    fn capture(received: ReceivedPidfdRightsPacket) -> Self {
        Self {
            packet: Some(received.packet),
            rights: Some(received.rights),
            forwarder: None,
            process_input: None,
            connector_input: None,
            socket: None,
            proc: None,
            process: None,
            connector: None,
            anchors: None,
            peer_pid: None,
            checked: false,
            transferred: false,
            refused: false,
        }
    }

    fn prepare(
        &mut self,
        admitted: &mut MessageProcess,
        expected_code: &Digest,
        original: &mut NativeAcquisition,
        costs: &HashCosts,
    ) -> Result<()> {
        ensure!(
            !self.refused && self.forwarder.is_none() && self.anchors.is_none(),
            "backup_forwarded_admission_spent"
        );
        let packet = self
            .packet
            .take()
            .context("backup_forwarded_packet_missing")?;
        // Initial failed raw admission exposes no actor. Successful admission
        // goes straight into the root before rights validation can fail.
        self.forwarder = Some(MessageProcess::receive_admitted(
            packet, admitted, original, costs,
        )?);
        ensure!(
            matches!(&self.rights, Some(ReceivedPidfdRights::Two(_))),
            "backup_forwarded_rights_count"
        );
        let ReceivedPidfdRights::Two([process, socket]) =
            self.rights.take().expect("prevalidated actual rights")
        else {
            unreachable!("prevalidated actual rights");
        };
        // Both inert moves precede the first profile/socket operation.
        self.process_input = Some(File::from(process));
        self.socket = Some(File::from(socket));
        socket_profile(
            self.socket.as_ref().expect("installed actual socket"),
            original,
        )?;
        let credentials = nix::sys::socket::getsockopt(
            self.socket.as_ref().expect("installed actual socket"),
            nix::sys::socket::sockopt::PeerCredentials,
        )?;
        let pid = NonZeroU32::new(u32::try_from(credentials.pid())?)
            .context("backup_forwarded_pid_not_visible")?;
        self.peer_pid = Some(pid);
        self.connector_input = Some(File::from(nix::sys::socket::getsockopt(
            self.socket.as_ref().expect("installed actual socket"),
            nix::sys::socket::sockopt::PeerPidfd,
        )?));
        self.proc = Some(require_proc_view(original)?);
        require_pidfd(
            self.proc.as_ref().expect("installed actual proc"),
            self.process_input
                .as_ref()
                .expect("installed actual process input"),
            pid,
            original,
        )?;
        require_pidfd(
            self.proc.as_ref().expect("installed actual proc"),
            self.connector_input
                .as_ref()
                .expect("installed actual connector input"),
            pid,
            original,
        )?;
        self.process = Some(MessageProcess::observe(
            self.process_input
                .take()
                .expect("checked actual process input")
                .into(),
            KernelPidVisibility::Visible(pid),
            expected_code,
            original,
            costs,
        )?);
        self.connector = Some(
            self.process
                .as_mut()
                .expect("installed actual process")
                .retain_message_anchor(original, costs)?,
        );
        self.connector
            .as_mut()
            .expect("installed actual connector")
            .pidfd = self
            .connector_input
            .take()
            .expect("checked actual connector input");
        MessageProcess::check_same_actor(
            &mut [
                self.process.as_mut().expect("installed actual process"),
                self.connector.as_mut().expect("installed actual connector"),
            ],
            original,
            costs,
        )?;
        require_process_views(
            self.proc.as_ref().expect("installed actual proc"),
            self.process.as_ref().expect("installed actual process"),
            self.connector.as_ref().expect("installed actual connector"),
            original,
        )?;
        let cookie = rustix::net::sockopt::socket_cookie(
            self.socket.as_ref().expect("installed actual socket"),
        )?;
        ensure!(cookie != 0, "backup_forwarded_socket_cookie");
        ensure!(
            self.forwarder.is_some()
                && self.process.is_some()
                && self.connector.is_some()
                && self.socket.is_some()
                && self.proc.is_some()
                && self.packet.is_none()
                && self.rights.is_none()
                && self.process_input.is_none()
                && self.connector_input.is_none()
                && self.anchors.is_none(),
            "backup_forwarded_whole_destination_changed"
        );
        let forwarder = self
            .forwarder
            .take()
            .expect("prevalidated actual forwarder");
        let process = self.process.take().expect("prevalidated actual process");
        let connector = self
            .connector
            .take()
            .expect("prevalidated actual connector");
        let socket = self.socket.take().expect("prevalidated actual socket");
        let proc = self.proc.take().expect("prevalidated actual proc");
        self.peer_pid = None;
        self.anchors = Some(ForwardedJobAnchors {
            forwarder,
            process,
            connector,
            socket,
            proc,
            cookie,
            user: credentials.uid(),
            group: credentials.gid(),
            copy_root: None,
            copy_volume: None,
            copy_directory: None,
            copy_directory_identity: None,
            copy_name: None,
            copy_exclusion_identity: None,
            copy_exclusion_attempted: false,
            refused: false,
        });
        self.anchors
            .as_mut()
            .expect("installed actual whole anchors")
            .check(original, costs)?;
        self.checked = true;
        Ok(())
    }

    fn post_forwarder(
        &mut self,
        original: &mut NativeAcquisition,
        costs: &HashCosts,
    ) -> Result<SenderPostData> {
        let actor = match &mut self.anchors {
            Some(anchors) => Some(&mut anchors.forwarder),
            None => self.forwarder.as_mut(),
        };
        let Some(actor) = actor else {
            return Ok(SenderPostData::NotEntered);
        };
        actor.check_identity(original, costs)?;
        Ok(SenderPostData::ActorChecked)
    }

    fn post_socket(&mut self, original: &mut NativeAcquisition) -> Result<SenderPostData> {
        let socket = self
            .anchors
            .as_ref()
            .map(|anchors| &anchors.socket)
            .or(self.socket.as_ref());
        let Some(socket) = socket else {
            return Ok(SenderPostData::NotEntered);
        };
        socket_profile(socket, original)?;
        Ok(SenderPostData::ResourceChecked)
    }

    fn post_proc(&mut self, original: &mut NativeAcquisition) -> Result<SenderPostData> {
        let proc = self
            .anchors
            .as_ref()
            .map(|anchors| &anchors.proc)
            .or(self.proc.as_ref());
        let Some(proc) = proc else {
            return Ok(SenderPostData::NotEntered);
        };
        require_proc_root_view(proc, original)?;
        Ok(SenderPostData::ResourceChecked)
    }

    fn post_process(
        &mut self,
        original: &mut NativeAcquisition,
        costs: &HashCosts,
    ) -> Result<SenderPostData> {
        let actor = match &mut self.anchors {
            Some(anchors) => Some(&mut anchors.process),
            None => self.process.as_mut(),
        };
        let Some(actor) = actor else {
            return Ok(SenderPostData::NotEntered);
        };
        actor.check_identity(original, costs)?;
        Ok(SenderPostData::ActorChecked)
    }

    fn post_connector(
        &mut self,
        original: &mut NativeAcquisition,
        costs: &HashCosts,
    ) -> Result<SenderPostData> {
        let actor = match &mut self.anchors {
            Some(anchors) => Some(&mut anchors.connector),
            None => self.connector.as_mut(),
        };
        let Some(actor) = actor else {
            return Ok(SenderPostData::NotEntered);
        };
        actor.check_identity(original, costs)?;
        Ok(SenderPostData::ActorChecked)
    }

    fn post_process_input(&mut self, original: &mut NativeAcquisition) -> Result<SenderPostData> {
        let Some(input) = &self.process_input else {
            return Ok(if self.process.is_some() || self.anchors.is_some() {
                SenderPostData::InActor
            } else {
                SenderPostData::NotEntered
            });
        };
        // A raw FD before its real proc/PID context is not an admitted actor.
        // It remains sealed in this root through every actual parent post.
        let (Some(proc), Some(pid)) = (&self.proc, self.peer_pid) else {
            return Ok(SenderPostData::NotEntered);
        };
        require_pidfd(proc, input, pid, original)?;
        Ok(SenderPostData::ResourceChecked)
    }

    fn post_connector_input(&mut self, original: &mut NativeAcquisition) -> Result<SenderPostData> {
        let Some(input) = &self.connector_input else {
            return Ok(if self.connector.is_some() || self.anchors.is_some() {
                SenderPostData::InActor
            } else {
                SenderPostData::NotEntered
            });
        };
        let (Some(proc), Some(pid)) = (&self.proc, self.peer_pid) else {
            return Ok(SenderPostData::NotEntered);
        };
        require_pidfd(proc, input, pid, original)?;
        Ok(SenderPostData::ResourceChecked)
    }

    fn require_checked(&self) -> Result<()> {
        ensure!(
            self.checked
                && !self.refused
                && !self.transferred
                && self.peer_pid.is_none()
                && self.anchors.is_some()
                && self.forwarder.is_none()
                && self.process.is_none()
                && self.connector.is_none()
                && self.socket.is_none()
                && self.proc.is_none()
                && self.packet.is_none()
                && self.rights.is_none()
                && self.process_input.is_none()
                && self.connector_input.is_none(),
            "backup_forwarded_whole_not_checked"
        );
        Ok(())
    }

    fn move_checked(&mut self) -> ForwardedJobAnchors {
        self.transferred = true;
        self.anchors
            .take()
            .expect("prevalidated actual whole anchors")
    }

    fn refuse(&mut self) {
        self.refused = true;
        if let Some(anchors) = &mut self.anchors {
            anchors.refused = true;
            anchors.forwarder.refused = true;
            anchors.process.refused = true;
            anchors.connector.refused = true;
        }
        if let Some(actor) = &mut self.forwarder {
            actor.refused = true;
        }
        if let Some(actor) = &mut self.process {
            actor.refused = true;
        }
        if let Some(actor) = &mut self.connector {
            actor.refused = true;
        }
    }
}

// Kernel metadata only, not a creator or a read permission. The actual native
// guard retains the input File and compares current name/profile separately.
fn copy_stat_identity_data(stat: &rustix::fs::Statx) -> Result<[u64; 13]> {
    let mask = rustix::fs::StatxFlags::BASIC_STATS | rustix::fs::StatxFlags::MNT_ID;
    ensure!(
        stat.stx_mask & mask.bits() == mask.bits() && stat.stx_ino != 0,
        "backup_copy_statx_profile"
    );
    Ok([
        u64::from(stat.stx_dev_major),
        u64::from(stat.stx_dev_minor),
        stat.stx_mnt_id,
        stat.stx_ino,
        u64::from(stat.stx_uid),
        u64::from(stat.stx_gid),
        u64::from(stat.stx_mode),
        u64::from(stat.stx_nlink),
        stat.stx_size,
        u64::try_from(stat.stx_ctime.tv_sec)?,
        u64::from(stat.stx_ctime.tv_nsec),
        u64::try_from(stat.stx_mtime.tv_sec)?,
        u64::from(stat.stx_mtime.tv_nsec),
    ])
}

fn copy_file_identity_data(file: &File, directory: bool) -> Result<[u64; 13]> {
    let stat = rustix::fs::statx(
        file,
        "",
        rustix::fs::AtFlags::EMPTY_PATH,
        rustix::fs::StatxFlags::BASIC_STATS | rustix::fs::StatxFlags::MNT_ID,
    )?;
    let mode = u32::from(stat.stx_mode);
    ensure!(
        stat.stx_uid == 10001
            && stat.stx_gid == 10001
            && mode & 0o7777 == if directory { 0o700 } else { 0o600 }
            && rustix::io::fcntl_getfd(file)?.contains(rustix::io::FdFlags::CLOEXEC)
            && if directory {
                rustix::fs::FileType::from_raw_mode(mode) == rustix::fs::FileType::Directory
            } else {
                rustix::fs::FileType::from_raw_mode(mode) == rustix::fs::FileType::RegularFile
                    && stat.stx_nlink == 1
                    && stat.stx_size == 0
                    && rustix::fs::fcntl_getfl(file)? & OFlags::ACCMODE == OFlags::RDWR
            },
        "backup_copy_exclusion_profile"
    );
    for name in [
        "system.posix_acl_access",
        "system.posix_acl_default",
        "security.capability",
    ] {
        let mut bytes = [0; 256];
        match rustix::fs::fgetxattr(file, name, &mut bytes[..]) {
            Err(rustix::io::Errno::NODATA) => (),
            Ok(_) => anyhow::bail!("backup_copy_extended_grants"),
            Err(error) => return Err(error.into()),
        }
    }
    copy_stat_identity_data(&stat)
}

impl Drop for PendingForwardedAnchors {
    fn drop(&mut self) {
        if !self.transferred {
            self.refuse();
        }
    }
}

// SO_PEERCRED PID values are translated into the receiver's PID namespace;
// fdinfo and numeric process paths use the proc mount's PID namespace. Prove
// those views match before either join. Never compensate by translating or
// guessing an ancestor PID. All paths below are fixed kernel proc entries.
fn require_proc_view(original: &mut NativeAcquisition) -> Result<File> {
    let root = ns::open_root(original)?;
    require_proc_root_view(&root, original)?;
    Ok(root)
}

fn require_proc_root_view(root: &File, original: &mut NativeAcquisition) -> Result<()> {
    let own = File::from(rustix::fs::openat(
        root,
        "self",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )?);
    ns::require_proc(&own)?;
    // The real process leader in that view must also be the receiver's PID.
    let mut stat = ns::open_proc(&own, "stat", original)?;
    let mut status = ns::open_proc(&own, "status", original)?;
    namespace_protocol::require_same_proc_pid_view_data(
        &ns::read_proc(&mut stat, 16_384, original)?,
        &ns::read_proc(&mut status, 65_536, original)?,
        std::process::id(),
    )?;
    original.remaining()?;
    Ok(())
}

fn socket_profile(socket: &File, original: &mut NativeAcquisition) -> Result<()> {
    original.remaining()?;
    ensure!(
        rustix::net::sockopt::socket_type(socket)? == SocketType::SEQPACKET
            && rustix::net::sockopt::socket_domain(socket)? == AddressFamily::UNIX
            && rustix::io::fcntl_getfd(socket)?.contains(rustix::io::FdFlags::CLOEXEC)
            && rustix::fs::fcntl_getfl(socket)?.contains(OFlags::NONBLOCK),
        "backup_forwarded_socket_profile"
    );
    let mut poll = [rustix::event::PollFd::new(
        socket,
        rustix::event::PollFlags::RDHUP,
    )];
    let zero = rustix::event::Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    rustix::event::poll(&mut poll, Some(&zero))?;
    ensure!(
        !poll[0].revents().intersects(
            rustix::event::PollFlags::RDHUP
                | rustix::event::PollFlags::HUP
                | rustix::event::PollFlags::ERR
                | rustix::event::PollFlags::NVAL
        ),
        "backup_forwarded_socket_closed"
    );
    original.remaining()?;
    Ok(())
}

fn require_process_views(
    root: &File,
    a: &MessageProcess,
    b: &MessageProcess,
    original: &mut NativeAcquisition,
) -> Result<()> {
    let fresh = ns::open_root(original)?;
    let identity = ns::proc_identity(root)?;
    ensure!(
        identity == ns::proc_identity(&fresh)?
            && identity == ns::proc_identity(&a.proc)?
            && identity == ns::proc_identity(&b.proc)?,
        "backup_forwarded_proc_view_changed"
    );
    require_proc_root_view(root, original)?;
    original.remaining()?;
    Ok(())
}

fn require_pidfd(
    root: &File,
    file: &File,
    expected: NonZeroU32,
    original: &mut NativeAcquisition,
) -> Result<()> {
    live(file, original)?;
    ensure!(
        rustix::io::fcntl_getfd(file)?.contains(rustix::io::FdFlags::CLOEXEC),
        "backup_forwarded_pidfd_cloexec"
    );
    require_proc_root_view(root, original)?;
    // The fixed kernel thread-self link selects OUR actual descriptor table,
    // even if a proc mount has a different numeric PID view. A numeric local
    // PID lookup could instead inspect another process's same-numbered FDs.
    let process = ns::open_task(root, original)?;
    let directory = File::from(rustix::fs::openat(
        &process,
        "fdinfo",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )?);
    ns::require_proc(&directory)?;
    // The sole filename is derived from this actual retained descriptor, not
    // an incoming PID/path. Descriptor0 is intentionally valid.
    let mut info = File::from(rustix::fs::openat(
        &directory,
        file.as_raw_fd().to_string(),
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )?);
    ns::require_proc(&info)?;
    ensure!(info.metadata()?.is_file(), "backup_forwarded_fdinfo_file");
    let bytes = ns::read_proc(&mut info, 4096, original)?;
    ensure!(
        pidfd_pid_data(&bytes)? == expected,
        "backup_forwarded_pidfd_actor_changed"
    );
    live(file, original)
}

// Only a join of actual kernel resources may use this number. Parsed DATA
// alone neither opens a process nor constructs a MessageProcess or role.
fn pidfd_pid_data(bytes: &[u8]) -> Result<NonZeroU32> {
    ensure!(bytes.len() <= 4096, "backup_forwarded_fdinfo_bound");
    let text = std::str::from_utf8(bytes)
        .map_err(|_| anyhow::anyhow!("backup_forwarded_fdinfo_encoding"))?;
    let mut value = None;
    for line in text.lines() {
        if let Some(pid) = line.strip_prefix("Pid:") {
            ensure!(value.is_none(), "backup_forwarded_fdinfo_duplicate");
            let pid = pid.trim();
            ensure!(
                !pid.is_empty()
                    && pid.len() <= 10
                    && pid.bytes().all(|b| b.is_ascii_digit())
                    && (pid == "0" || !pid.starts_with('0')),
                "backup_forwarded_fdinfo_pid"
            );
            let parsed = pid
                .parse::<u32>()
                .map_err(|_| anyhow::anyhow!("backup_forwarded_fdinfo_pid"))?;
            ensure!(parsed <= i32::MAX as u32, "backup_forwarded_fdinfo_pid");
            value = NonZeroU32::new(parsed);
            ensure!(value.is_some(), "backup_forwarded_fdinfo_pid_not_visible");
        }
    }
    value.context("backup_forwarded_fdinfo_missing")
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::fd::{AsFd, OwnedFd};
    use rustix::net::{self, SendFlags, SocketFlags};
    use std::{
        io::{IoSlice, IoSliceMut},
        mem::MaybeUninit,
    };

    fn pair() -> Result<(OwnedFd, OwnedFd)> {
        Ok(net::socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )?)
    }

    fn receiver(socket: &OwnedFd) -> Result<()> {
        net::sockopt::set_socket_passcred(socket, true)?;
        net::sockopt::set_socket_passpidfd(socket, true)?;
        Ok(())
    }

    fn self_packet() -> Result<net::ReceivedPidfdPacket> {
        let (recv, send) = pair()?;
        receiver(&recv)?;
        net::send(
            &send,
            b"mechanical fixture DATA",
            SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
        )?;
        let mut bytes = [0; 64];
        Ok(net::recv_pidfd_packet(
            &recv,
            &mut [IoSliceMut::new(&mut bytes)],
        )?)
    }

    #[test]
    fn borrowed_courier_refusal_keeps_original_packet_and_installed_duplicate_without_an_actor()
    -> Result<()> {
        // Actual kernel packet and sockets only. Deliberately wrong selected
        // executable: this cannot create an admitted sender, Job or role.
        let packet = self_packet()?;
        let before = rustix::fs::fstat(&packet.process)?;
        let (socket, _other) = pair()?;
        let mut pending = PendingJobSender::capture(Rc::new(File::from(socket)));
        let mut original = NativeAcquisition::begin(5)?;
        let error = pending
            .admit_courier_borrowed(
                &packet,
                &Digest::new(b"deliberately unselected courier executable"),
                &mut original,
            )
            .unwrap_err();
        assert!(matches!(pending.progress, SenderProgress::Refused));
        assert!(
            pending.sender.is_none() && pending.process.is_none() && pending.connector.is_none()
        );
        if packet.credentials.user != 10001 || packet.credentials.group != 10001 {
            // This fixed primary is before native admission. Even an original
            // post refusal (e.g. an unsupported PIDFS) cannot replace it.
            assert_eq!(error.to_string(), "backup_submit_sender_user");
            let duplicate = pending
                .courier_message_input
                .as_ref()
                .expect("retained actual duplicate");
            let held = rustix::fs::fstat(duplicate)?;
            assert_eq!((held.st_dev, held.st_ino), (before.st_dev, before.st_ino));
            assert!(rustix::io::fcntl_getfd(duplicate)?.contains(rustix::io::FdFlags::CLOEXEC));
            assert!(pending.courier_message_visibility == Some(packet.credentials.process));
        }
        let mut later = NativeAcquisition::begin(5)?;
        assert!(
            pending
                .admit_courier_borrowed(
                    &packet,
                    &Digest::new(b"later code cannot repair a spent attempt"),
                    &mut later,
                )
                .is_err()
        );
        drop(pending);
        let after = rustix::fs::fstat(&packet.process)?;
        assert_eq!((after.st_dev, after.st_ino), (before.st_dev, before.st_ino));
        assert!(rustix::io::fcntl_getfd(&packet.process)?.contains(rustix::io::FdFlags::CLOEXEC));
        // No stale numeric-FD probe after drop: another thread could reuse it.
        Ok(())
    }

    #[test]
    fn actual_courier_duplicate_exhaustion_is_isolated_and_keeps_the_original_packet() -> Result<()>
    {
        const CASE: &str = "security_epoch::native_enrollment::process::backup_anchor::tests::courier_duplicate_exhaustion_child";
        let output = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", CASE, "--ignored", "--nocapture"])
            .env("DAY2_BACKUP_COURIER_DUP_CHILD", "1")
            .output()?;
        ensure!(output.status.success(), "courier_duplicate_child_refused");
        let stdout = std::str::from_utf8(&output.stdout)?;
        ensure!(
            stdout.contains(&format!("test {CASE} ... ok"))
                && stdout.contains("test result: ok. 1 passed; 0 failed; 0 ignored;"),
            "courier_duplicate_child_case_not_executed"
        );
        Ok(())
    }

    #[test]
    #[ignore = "actual resource-exhaustion child; mandatory parent runs this exact case"]
    fn courier_duplicate_exhaustion_child() -> Result<()> {
        ensure!(std::env::var_os("DAY2_BACKUP_COURIER_DUP_CHILD").is_some());
        let packet = self_packet()?;
        let before = rustix::fs::fstat(&packet.process)?;
        let (socket, _other) = pair()?;
        let mut pending = PendingJobSender::capture(Rc::new(File::from(socket)));
        let mut original = NativeAcquisition::begin(5)?;
        // Only this fresh child changes its soft descriptor limit. No shared
        // harness limit, process table, native permission or clock is changed.
        let previous = rustix::process::getrlimit(rustix::process::Resource::Nofile);
        let limit = previous.current.unwrap_or(64).min(64);
        ensure!(limit >= 16, "courier_duplicate_fixture_descriptor_limit");
        rustix::process::setrlimit(
            rustix::process::Resource::Nofile,
            rustix::process::Rlimit {
                current: Some(limit),
                maximum: previous.maximum,
            },
        )?;
        let mut held = Vec::new();
        loop {
            match rustix::fs::open("/dev/null", OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty()) {
                Ok(fd) => held.push(fd),
                Err(rustix::io::Errno::MFILE) => break,
                Err(error) => return Err(error.into()),
            }
        }
        let error = pending
            .admit_courier_borrowed(
                &packet,
                &Digest::new(b"no actor may be admitted"),
                &mut original,
            )
            .unwrap_err();
        // Release only the fixture's filler descriptors after all real posts.
        drop(held);
        assert_eq!(
            error.downcast_ref::<rustix::io::Errno>(),
            Some(&rustix::io::Errno::MFILE)
        );
        assert!(matches!(pending.progress, SenderProgress::Refused));
        assert!(
            pending.courier_message_input.is_none() && pending.courier_message_visibility.is_none()
        );
        assert!(
            pending.process.is_none() && pending.connector.is_none() && pending.sender.is_none()
        );
        let after = rustix::fs::fstat(&packet.process)?;
        assert_eq!((before.st_dev, before.st_ino), (after.st_dev, after.st_ino));
        let mut later = NativeAcquisition::begin(5)?;
        assert!(
            pending
                .admit_courier_borrowed(
                    &packet,
                    &Digest::new(b"recovery cannot restore the spent attempt"),
                    &mut later,
                )
                .is_err()
        );
        drop(pending);
        assert!(rustix::io::fcntl_getfd(&packet.process)?.contains(rustix::io::FdFlags::CLOEXEC));
        Ok(())
    }

    fn self_four_packet() -> Result<net::ReceivedPidfdTransferPacket> {
        let (recv, send) = pair()?;
        receiver(&recv)?;
        let files: Vec<_> = (0..4)
            .map(|_| rustix::fs::open("/dev/null", OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty()))
            .collect::<std::result::Result<_, _>>()?;
        let rights = files.iter().map(AsFd::as_fd).collect::<Vec<_>>();
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(4))];
        let mut ancillary = net::SendAncillaryBuffer::new(&mut space);
        ensure!(ancillary.push(net::SendAncillaryMessage::ScmRights(&rights)));
        let sent = net::sendmsg(
            &send,
            &[IoSlice::new(b"four actual fixture rights")],
            &mut ancillary,
            SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
        )?;
        ensure!(sent == b"four actual fixture rights".len());
        let mut attempt = net::PidfdReceiveAttempt::new();
        let mut bytes = [0; 64];
        attempt.receive_once(
            &recv,
            &mut [IoSliceMut::new(&mut bytes)],
            net::PidfdReceiveProfile::FourRights,
        )?;
        attempt
            .take_validated_data()
            .context("courier_fixture_four_packet_missing")
    }

    #[test]
    fn actual_courier_capture_refusal_retains_the_complete_four_packet() -> Result<()> {
        let packet = self_four_packet()?;
        let net::ReceivedPidfdTransferPacket::FourRights {
            packet: message,
            rights,
        } = &packet
        else {
            anyhow::bail!("courier_fixture_wrong_profile");
        };
        let before = rustix::fs::fstat(&message.process)?;
        let (socket, _other) = pair()?;
        let mut pending = PendingJobSender::capture(Rc::new(File::from(socket)));
        let mut original = NativeAcquisition::begin(5)?;
        assert!(
            pending
                .admit_courier_capture_borrowed(
                    &packet,
                    &Digest::new(b"unselected courier executable"),
                    &mut original
                )
                .is_err()
        );
        assert!(matches!(pending.progress, SenderProgress::Refused));
        assert!(
            pending.sender.is_none() && pending.process.is_none() && pending.connector.is_none()
        );
        drop(pending);
        let after = rustix::fs::fstat(&message.process)?;
        assert_eq!((before.st_dev, before.st_ino), (after.st_dev, after.st_ino));
        for right in rights {
            rustix::fs::fstat(right)?;
            assert!(rustix::io::fcntl_getfd(right)?.contains(rustix::io::FdFlags::CLOEXEC));
        }
        Ok(())
    }

    #[test]
    fn actual_wrong_courier_profile_permanently_refuses_before_another_real_capture() -> Result<()>
    {
        let wrong = net::ReceivedPidfdTransferPacket::NoRights(self_packet()?);
        let (socket, _other) = pair()?;
        let mut pending = PendingJobSender::capture(Rc::new(File::from(socket)));
        let mut original = NativeAcquisition::begin(5)?;
        let error = pending
            .admit_courier_capture_borrowed(
                &wrong,
                &Digest::new(b"no native admission on wrong profile"),
                &mut original,
            )
            .unwrap_err();
        assert_eq!(error.to_string(), "backup_courier_capture_profile_changed");
        assert!(matches!(pending.progress, SenderProgress::Refused));
        assert!(pending.sender.is_none() && pending.courier_message_input.is_none());
        let correct = self_four_packet()?;
        let mut later = NativeAcquisition::begin(5)?;
        assert!(
            pending
                .admit_courier_capture_borrowed(
                    &correct,
                    &Digest::new(b"new packet cannot repair spent root"),
                    &mut later
                )
                .is_err()
        );
        assert!(pending.sender.is_none());
        Ok(())
    }

    #[test]
    fn actual_unadmitted_courier_pair_cannot_join_or_leave_either_root_reusable() -> Result<()> {
        let (socket, _other) = pair()?;
        let socket = Rc::new(File::from(socket));
        let mut first = PendingJobSender::capture(Rc::clone(&socket));
        let mut second = PendingJobSender::capture(socket);
        let mut original = NativeAcquisition::begin(5)?;
        assert!(
            first
                .check_same_courier_sender(&mut second, &mut original)
                .is_err()
        );
        assert!(matches!(first.progress, SenderProgress::Refused));
        assert!(matches!(second.progress, SenderProgress::Refused));
        assert!(first.sender.is_none() && second.sender.is_none());
        Ok(())
    }

    fn received(process: &File, socket: &File) -> Result<net::ReceivedPidfdRightsPacket> {
        let (recv, send) = pair()?;
        receiver(&recv)?;
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(2))];
        let mut ancillary = net::SendAncillaryBuffer::new(&mut space);
        let rights = [process.as_fd(), socket.as_fd()];
        ensure!(
            ancillary.push(net::SendAncillaryMessage::ScmRights(&rights)),
            "fixture_ancillary_capacity"
        );
        net::sendmsg(
            &send,
            &[IoSlice::new(b"mechanical fixture DATA")],
            &mut ancillary,
            SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
        )?;
        let mut bytes = [0; 64];
        Ok(net::recv_pidfd_rights_packet(
            &recv,
            &mut [IoSliceMut::new(&mut bytes)],
            net::PidfdRightsCount::Two,
        )?)
    }

    fn admitted(original: &mut NativeAcquisition) -> Result<(Digest, MessageProcess)> {
        let code = Digest::new(&std::fs::read("/proc/self/exe")?);
        let peer =
            MessageProcess::receive(self_packet()?, &code, original, &HashCosts::disabled())?;
        Ok((code, peer))
    }

    fn anchors(original: &mut NativeAcquisition) -> Result<(ForwardedJobAnchors, OwnedFd)> {
        let (code, mut controller) = admitted(original)?;
        let process = File::from(self_packet()?.process);
        let (socket, peer) = pair()?;
        let socket = File::from(socket);
        Ok((
            ForwardedJobAnchors::receive(
                received(&process, &socket)?,
                &mut controller,
                &code,
                original,
                &HashCosts::disabled(),
            )?,
            peer,
        ))
    }

    struct ChildOwner(std::process::Child);

    impl Drop for ChildOwner {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    #[ignore = "actual foreign process for kernel-only backup-anchor controls"]
    fn foreign_sender_child() -> Result<()> {
        ensure!(
            std::env::var_os("DAY2_BACKUP_ANCHOR_CHILD").is_some(),
            "fixture_child_only"
        );
        net::send(
            rustix::stdio::stdin(),
            b"foreign actual kernel process",
            SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
        )?;
        loop {
            std::thread::park();
        }
    }

    fn foreign_packet() -> Result<(ChildOwner, net::ReceivedPidfdPacket)> {
        let (recv, send) = pair()?;
        receiver(&recv)?;
        let child=ChildOwner(std::process::Command::new(std::env::current_exe()?)
            .args(["--exact","security_epoch::native_enrollment::process::backup_anchor::tests::foreign_sender_child","--ignored","--nocapture"])
            .env("DAY2_BACKUP_ANCHOR_CHILD","1")
            .stdin(std::process::Stdio::from(send)).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::inherit()).spawn()?);
        let mut poll = [rustix::event::PollFd::new(
            &recv,
            rustix::event::PollFlags::IN,
        )];
        let bound = rustix::event::Timespec {
            tv_sec: 5,
            tv_nsec: 0,
        };
        ensure!(
            rustix::event::poll(&mut poll, Some(&bound))? == 1
                && poll[0].revents().contains(rustix::event::PollFlags::IN),
            "fixture_foreign_sender_not_received"
        );
        let mut bytes = [0; 64];
        Ok((
            child,
            net::recv_pidfd_packet(&recv, &mut [IoSliceMut::new(&mut bytes)])?,
        ))
    }

    #[test]
    fn unrelated_live_pidfd_or_actual_foreign_forwarder_cannot_borrow_the_same_socket() -> Result<()>
    {
        for replace_forwarder in [false, true] {
            let mut original = NativeAcquisition::begin(5)?;
            let (code, mut controller) = admitted(&mut original)?;
            let (_child, foreign) = foreign_packet()?;
            let process = File::from(foreign.process.try_clone()?);
            let (socket, _peer) = pair()?;
            let socket = File::from(socket);
            let mut message = received(&process, &socket)?;
            if replace_forwarder {
                message.packet = foreign;
            }
            let error = ForwardedJobAnchors::receive(
                message,
                &mut controller,
                &code,
                &mut original,
                &HashCosts::disabled(),
            )
            .err()
            .context("fixture_foreign_pair_accepted")?;
            assert_eq!(
                error.to_string(),
                if replace_forwarder {
                    "native_enrollment_packet_actor_changed"
                } else {
                    "backup_forwarded_pidfd_actor_changed"
                }
            );
            assert!(original.remaining().is_err());
        }
        Ok(())
    }

    #[test]
    fn actual_received_process_and_socket_are_retained_and_substitution_is_permanent() -> Result<()>
    {
        let mut original = NativeAcquisition::begin(5)?;
        let (mut owner, _peer) = anchors(&mut original)?;
        owner.check(&mut original, &HashCosts::disabled())?;
        assert_eq!(owner.process_data().process, std::process::id());
        let old = owner.socket.try_clone()?;
        let (replacement, _replacement_peer) = pair()?;
        owner.socket = File::from(replacement);
        assert_eq!(
            owner
                .check(&mut original, &HashCosts::disabled())
                .unwrap_err()
                .to_string(),
            "backup_forwarded_socket_changed"
        );
        owner.socket = old;
        let mut fresh = NativeAcquisition::begin(5)?;
        assert_eq!(
            owner
                .check(&mut fresh, &HashCosts::disabled())
                .unwrap_err()
                .to_string(),
            "backup_forwarded_peer_refused"
        );
        assert!(original.remaining().is_err());
        assert!(fresh.remaining().is_err());
        Ok(())
    }

    #[test]
    fn non_pidfd_and_wrong_socket_profiles_refuse_the_actual_original() -> Result<()> {
        for wrong_process in [false, true] {
            let mut original = NativeAcquisition::begin(5)?;
            let (code, mut controller) = admitted(&mut original)?;
            let temporary = tempfile::tempfile()?;
            let process = if wrong_process {
                temporary
            } else {
                File::from(self_packet()?.process)
            };
            let (socket, _peer) = if wrong_process {
                pair()?
            } else {
                net::socketpair(
                    AddressFamily::UNIX,
                    SocketType::STREAM,
                    SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
                    None,
                )?
            };
            assert!(
                ForwardedJobAnchors::receive(
                    received(&process, &File::from(socket))?,
                    &mut controller,
                    &code,
                    &mut original,
                    &HashCosts::disabled()
                )
                .is_err()
            );
            assert!(original.remaining().is_err());
        }
        Ok(())
    }

    #[test]
    fn substituted_proc_view_and_closed_peer_never_recover_with_restored_fields() -> Result<()> {
        for replace_proc in [false, true] {
            let mut original = NativeAcquisition::begin(5)?;
            let (mut owner, peer) = anchors(&mut original)?;
            let old = owner.proc.try_clone()?;
            if replace_proc {
                owner.proc = File::open(tempfile::tempdir()?.path())?;
            } else {
                drop(peer);
            }
            assert!(owner.check(&mut original, &HashCosts::disabled()).is_err());
            owner.proc = old;
            let mut fresh = NativeAcquisition::begin(5)?;
            assert_eq!(
                owner
                    .check(&mut fresh, &HashCosts::disabled())
                    .unwrap_err()
                    .to_string(),
                "backup_forwarded_peer_refused"
            );
            assert!(original.remaining().is_err());
        }
        Ok(())
    }

    #[test]
    fn pidfd_number_is_only_bounded_kernel_join_data_with_no_alias_or_owner_factory() {
        assert_eq!(
            pidfd_pid_data(b"pos:\t0\nflags:\t02000002\nPid:\t17\nNSpid:\t17\n")
                .unwrap()
                .get(),
            17
        );
        for bytes in [
            b"Pid:\t0\n".as_slice(),
            b"Pid:\t-1\n",
            b"Pid:\t+17\n",
            b"Pid:\t017\n",
            b"Pid:\t2147483648\n",
            b"Pid:\t17\nPid:\t17\n",
            b"pos:\t17\n",
            b"Pid:\t\xff\n",
        ] {
            assert!(pidfd_pid_data(bytes).is_err());
        }
        assert!(pidfd_pid_data(&vec![b' '; 4097]).is_err());
    }
}
