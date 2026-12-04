//! Dedicated scheduled-backup socket resources, never requester admission.
//! The Job mounts only this fixed child, not storage or enrollment sockets.
//! A connected socket or matching pathname grants no source permission.

use super::{Channel, Direction, configure, idle_open, require_idle_socket_profile, wait};
use crate::security_epoch::{
    native_clock::NativeAcquisition,
    native_enrollment::{
        EnrolledRoleStage, SameEnrolledOwner,
        issuer_peer::IssuerReceipt,
        owner::BackupSubmitOriginal,
        process::{
            backup_anchor::{PendingJobSender, ScheduledJobSender},
            pidfs_data,
        },
        protocol::{
            BackupObserverIdentityData, SignedBackupObservation,
            backup_handoff::{ControllerRootData, PreparedControllerOfferData},
        },
        storage_socket_directory::ScheduledBackupSocketDirectory,
    },
    scheduled_backup::requester,
};
use anyhow::{Result, ensure};
use rustix::{
    event::PollFlags,
    fs::{Mode, OFlags},
    net::{self, AddressFamily, SendFlags, SocketFlags, SocketType},
};
use std::{
    cell::Cell,
    fs::File,
    io::IoSliceMut,
    os::{fd::AsFd, unix::fs::MetadataExt},
    rc::Rc,
};

const PATH: &str = "/run/day2-native-enrollment/scheduled-backup/request.sock";
const MAX_SUBMIT: usize = crate::security_epoch::scheduled_backup::requester::MAX_SUBMIT_BYTES;

mod client;

/// Owns the actual fixed dentry and directory across listener and connections.
/// Sharing these resource checks cannot construct a role, original or grant.
struct ScheduledBackupSocketName {
    name: File,
    root: File,
    directory: ScheduledBackupSocketDirectory,
    identity: (u64, u64),
    process: u32,
    thread: std::thread::ThreadId,
    refused: Cell<bool>,
    local: std::marker::PhantomData<Rc<()>>,
}

pub(in crate::security_epoch::native_enrollment) struct ScheduledBackupSocketResource {
    socket: File,
    name: Rc<ScheduledBackupSocketName>,
}

/// An accepted resource only. No packet authentication, process or request
/// permission is inferred from accept, SO_PEERCRED, path or file ownership.
pub(in crate::security_epoch::native_enrollment) struct ScheduledBackupConnection {
    socket: Rc<File>,
    name: Rc<ScheduledBackupSocketName>,
    refused: Cell<bool>,
    original: Option<BackupSubmitOriginal>,
}

/// One actual Submit, still NOT an admitted request. Its immutable comparison
/// bytes and original identity remain joined to the actual retained sender and
/// connection; there is no DATA/native-owner or renewed-original constructor.
pub(in crate::security_epoch::native_enrollment) struct CapturedScheduledBackupSubmit {
    connection: ScheduledBackupConnection,
    sender: ScheduledJobSender,
    hello_sender: ScheduledJobSender,
    offer: crate::security_epoch::scheduled_backup::requester::SubmitOfferData,
    offer_proof: super::super::protocol::backup_handoff::SignedControllerOfferData,
    offer_proof_wire: Vec<u8>,
    intent: Vec<u8>,
    original: BackupSubmitOriginal,
    controller_self: File,
    controller_self_data: super::super::protocol::PidfsComparisonData,
    prepared_roots: ControllerRootData,
    refused: bool,
}

/// Consumed, completed one-shot issuer exchange. The peer may close normally;
/// no method can send, receive, reconnect or infer the issuer's later posts.
pub(in crate::security_epoch::native_enrollment) struct CompletedBackupObservationChannel {
    channel: Channel,
    original: BackupSubmitOriginal,
}

/// Real completed comparison, never CREATE/request/source admission. No DATA
/// can construct this actual Submit/issuer-process/Controller continuity owner.
pub(in crate::security_epoch::native_enrollment) struct ObservedScheduledBackupSubmit {
    submit: CapturedScheduledBackupSubmit,
    channel: CompletedBackupObservationChannel,
    nonce_peer: IssuerReceipt,
    grant_peer: IssuerReceipt,
    same: SameEnrolledOwner,
    identity: BackupObserverIdentityData,
    observation: SignedBackupObservation,
    request: day2_capabilities::Digest,
    challenge: day2_capabilities::Digest,
    refused: bool,
}

/// Deliberately uninhabited until an independently qualified, authenticated
/// persisted-CREATE supplier exists. No file, annotation, observer DATA,
/// configuration switch or fixture can construct this prerequisite.
struct ProtectedScheduledCreate {
    _unavailable: std::convert::Infallible,
    _local: std::marker::PhantomData<Rc<()>>,
}

/// Closed future request input, NOT a presently accepting source supplier.
/// Its whole observation retains the full PRE-ACCEPT BackupSubmitOriginal and
/// both real message/issuer anchors; neither an identity-only stamp nor a fresh
/// same-connection original can substitute. There are no authority getters.
pub(in crate::security_epoch) struct AdmittedScheduledBackupRequest {
    observation: ObservedScheduledBackupSubmit,
    create: ProtectedScheduledCreate,
    refused: bool,
    page_attempted: bool,
    capture_completed: bool,
    capture_attempted: bool,
    // Installed in the SAME admitted request before a future receive or wait.
    // A refused/partial attempt and the whole extracted packet both survive
    // every source/requester/native post and error/unwind.
    issuer_receive: net::PidfdReceiveAttempt,
    issuer_packet: Option<net::ReceivedPidfdTransferPacket>,
    issuer_wire: [u8; super::super::protocol::backup_handoff::MAX_DATA_BYTES],
    issuer_challenge:
        Option<super::super::protocol::backup_handoff::SignedIssuerControllerChallengeData>,
    issuer_receive_attempted: bool,
    issuer_challenge_checked: bool,
    response_signing_attempted: bool,
    response_expected:
        Option<super::super::protocol::backup_handoff::ControllerSourceDescriptorData>,
    response_signed: Option<super::super::protocol::backup_handoff::SignedControllerSourceData>,
    response_wire: Option<Vec<u8>>,
    response_sending_attempted: bool,
    ack_attempted: bool,
    ack: Option<PendingScheduledBackupAck>,
}

/// Untrusted ACK custody only. This can never settle Source, qualify an image
/// or return a successful handoff. The actual request retains it through every
/// enclosing post, including a consumed/truncated receive or partial sender.
struct PendingScheduledBackupAck {
    socket: Rc<File>,
    receive: net::PidfdReceiveAttempt,
    packet: Option<net::ReceivedPidfdTransferPacket>,
    sender_attempt: PendingJobSender,
    sender: Option<ScheduledJobSender>,
    bytes: [u8; super::super::protocol::backup_handoff::MAX_DATA_BYTES],
    data: Option<super::super::protocol::backup_handoff::PacketData>,
    original: crate::security_epoch::native_clock::NativeOriginalRefusal,
}

impl PendingScheduledBackupAck {
    fn capture(socket: Rc<File>, original: &NativeAcquisition) -> Self {
        Self {
            sender_attempt: PendingJobSender::capture(Rc::clone(&socket)),
            socket,
            receive: net::PidfdReceiveAttempt::new(),
            packet: None,
            sender: None,
            bytes: [0; super::super::protocol::backup_handoff::MAX_DATA_BYTES],
            data: None,
            original: original.retained_refusal(),
        }
    }

    fn receive_untrusted_data(
        &mut self,
        submit: &mut CapturedScheduledBackupSubmit,
        expected_code: &day2_capabilities::Digest,
        original: &mut NativeAcquisition,
    ) -> Result<()> {
        ensure!(
            Rc::ptr_eq(&self.socket, &submit.connection.socket),
            "backup_ack_connection_changed"
        );
        wait(&self.socket, PollFlags::IN, original)?;
        original.remaining()?;
        // One strict nonblocking receive. Even malformed ancillary data and
        // truncated payloads retain installed resources in this SAME attempt.
        self.receive.receive_once(
            &*self.socket,
            &mut [IoSliceMut::new(&mut self.bytes)],
            net::PidfdReceiveProfile::NoRights,
        )?;
        self.packet = self.receive.take_validated_data();
        let count = match self.packet.as_ref() {
            Some(net::ReceivedPidfdTransferPacket::NoRights(packet)) => packet.bytes,
            _ => anyhow::bail!("backup_ack_packet_profile"),
        };
        ensure!(
            count > 0 && count <= self.bytes.len(),
            "backup_ack_packet_bound"
        );
        let packet = match self.packet.take() {
            Some(net::ReceivedPidfdTransferPacket::NoRights(packet)) => packet,
            other => {
                self.packet = other;
                anyhow::bail!("backup_ack_packet_profile");
            }
        };
        self.sender = Some(ScheduledJobSender::receive(
            packet,
            expected_code,
            original,
            &mut self.sender_attempt,
        )?);
        let sender = self.sender.as_mut().expect("installed actual ACK sender");
        sender.check_same_submit_actor(&mut submit.sender, original)?;
        sender.check_same_submit_actor(&mut submit.hello_sender, original)?;
        self.data = Some(super::super::protocol::backup_handoff::decode_data(
            &self.bytes[..count],
        )?);
        // Only untrusted DATA was decoded. No recipient/image-completion or
        // expected-tuple witness is produced, even on this private Ok path.
        Ok(())
    }

    fn post_all(
        &mut self,
        submit: &mut CapturedScheduledBackupSubmit,
        original: &mut NativeAcquisition,
    ) -> Result<()> {
        let partial = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.sender_attempt.post_retained(original)
        }));
        let sender =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match &mut self.sender {
                Some(sender) => sender.check(original),
                None => Ok(()),
            }));
        let submitted =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match &mut self.sender {
                Some(sender) => sender.check_same_submit_actor(&mut submit.sender, original),
                None => Ok(()),
            }));
        let hello =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match &mut self.sender {
                Some(sender) => sender.check_same_submit_actor(&mut submit.hello_sender, original),
                None => Ok(()),
            }));
        let socket = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            submit.connection.check_resources()
        }));
        let clock = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            original.remaining().map(|_| ())
        }));
        let posts = crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
            partial, sender, submitted, hello, socket, clock,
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

    fn refuse(&mut self) {
        self.original.refuse();
        self.receive.refuse();
        self.sender_attempt.refuse();
        if let Some(sender) = &mut self.sender {
            sender.refuse();
        }
    }
}

impl Drop for PendingScheduledBackupAck {
    fn drop(&mut self) {
        self.refuse();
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
    macro_rules! opaque {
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
    opaque!(ScheduledBackupSocketName);
    opaque!(ScheduledBackupSocketResource);
    opaque!(ScheduledBackupConnection);
    opaque!(PendingBackupSubmit);
    opaque!(CapturedScheduledBackupSubmit);
    opaque!(CompletedBackupObservationChannel);
    opaque!(ObservedScheduledBackupSubmit);
    opaque!(ProtectedScheduledCreate);
    opaque!(AdmittedScheduledBackupRequest);
    opaque!(PendingScheduledBackupAck);
};

impl ScheduledBackupSocketName {
    fn check(&self) -> Result<()> {
        let requested = (|| {
            ensure!(
                !self.refused.get()
                    && self.process == std::process::id()
                    && self.thread == std::thread::current().id(),
                "scheduled_backup_socket_owner_changed"
            );
            self.directory.check(&self.root)?;
            let held = self.name.metadata()?;
            require_socket_name(&held)?;
            ensure!(
                rustix::io::fcntl_getfd(&self.name)?.contains(rustix::io::FdFlags::CLOEXEC)
                    && (held.dev(), held.ino()) == self.identity,
                "scheduled_backup_socket_held_changed"
            );
            let named = std::fs::symlink_metadata(PATH)?;
            require_socket_name(&named)?;
            ensure!(
                (named.dev(), named.ino()) == self.identity,
                "scheduled_backup_socket_name_changed"
            );
            Ok(())
        })();
        if requested.is_err() {
            self.refused.set(true);
        }
        requested
    }
}

impl ScheduledBackupSocketResource {
    pub(in crate::security_epoch::native_enrollment) fn bind(
        stage: &mut EnrolledRoleStage<'_>,
        original: &mut NativeAcquisition,
    ) -> Result<Self> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            // The actual checked Controller and enabled policy select this
            // fixed resource. The policy DATA is not an admitted requester.
            stage.storage()?.scheduled_backup_root_selection()?;
            stage.check_serving_acquisition(original)?;
            ensure!(
                rustix::process::geteuid().as_raw() == 10001,
                "scheduled_backup_socket_uid"
            );
            let root = File::from(rustix::fs::open(
                "/run/day2-native-enrollment",
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                Mode::empty(),
            )?);
            let directory = ScheduledBackupSocketDirectory::observe(&root)?;
            stage.check_serving_acquisition(original)?;
            let socket = net::socket_with(
                AddressFamily::UNIX,
                SocketType::SEQPACKET,
                SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
                None,
            )?;
            configure(&socket)?;
            // There is deliberately no unlink, adoption or retry on EEXIST.
            net::bind(&socket, &net::SocketAddrUnix::new(PATH)?)?;
            stage.check_serving_acquisition(original)?;
            let name = File::from(rustix::fs::open(
                PATH,
                OFlags::PATH | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                Mode::empty(),
            )?);
            // Static retained-dentry chmod helper only; no restore packet,
            // membership, listener or authentication factory is reused.
            super::protected_restore::set_private_socket_mode(&name, original)?;
            net::listen(&socket, 16)?;
            let held = name.metadata()?;
            let resource = Rc::new(ScheduledBackupSocketName {
                name,
                root,
                directory,
                identity: (held.dev(), held.ino()),
                process: std::process::id(),
                thread: std::thread::current().id(),
                refused: Cell::new(false),
                local: std::marker::PhantomData,
            });
            let listener = Self {
                socket: File::from(socket),
                name: resource,
            };
            listener.check()?;
            Ok(listener)
        }));
        let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            stage.check_serving_acquisition(original)
        }));
        if !matches!(&requested, Ok(Ok(_))) || !matches!(&checked, Ok(Ok(()))) {
            stage.refuse_serving();
            original.refuse();
        }
        finish_checked(requested, checked)
    }

    fn check(&self) -> Result<()> {
        let requested = (|| {
            self.name.check()?;
            require_idle_socket_profile(&self.socket)?;
            ensure!(
                net::sockopt::socket_acceptconn(&self.socket)?
                    && net::sockopt::socket_passcred(&self.socket)?
                    && net::sockopt::socket_passpidfd(&self.socket)?
                    && rustix::fs::fcntl_getfl(&self.socket)?.contains(OFlags::NONBLOCK),
                "scheduled_backup_listener_profile"
            );
            Ok(())
        })();
        if requested.is_err() {
            self.name.refused.set(true);
        }
        requested
    }

    /// Idle readiness is outside this action. The real Submit driver captures
    /// its original BEFORE calling accept; retain its negative guard before any
    /// native stage/peer work, never recapture or renew after acceptance.
    pub(in crate::security_epoch::native_enrollment) fn accept(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        original: &mut NativeAcquisition,
    ) -> Result<ScheduledBackupConnection> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let captured = BackupSubmitOriginal::capture(original)?;
            stage.storage()?.scheduled_backup_root_selection()?;
            stage.check_serving_acquisition(original)?;
            self.check()?;
            let socket =
                net::accept_with(&self.socket, SocketFlags::CLOEXEC | SocketFlags::NONBLOCK)?;
            configure(&socket)?;
            let connection = ScheduledBackupConnection {
                socket: Rc::new(File::from(socket)),
                name: Rc::clone(&self.name),
                refused: Cell::new(false),
                original: Some(captured),
            };
            connection.check_resources()?;
            self.check()?;
            Ok(connection)
        }));
        let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            stage.check_serving_acquisition(original)
        }));
        if !matches!(&requested, Ok(Ok(_))) || !matches!(&checked, Ok(Ok(()))) {
            self.name.refused.set(true);
            stage.refuse_serving();
            original.refuse();
        }
        finish_checked(requested, checked)
    }
}

impl ScheduledBackupConnection {
    /// Capture the actual accepted connection before any Hello work. The
    /// saved outer action retains this whole partial owner through every post.
    pub(in crate::security_epoch::native_enrollment) fn capture_submit(
        self,
    ) -> PendingBackupSubmit {
        PendingBackupSubmit::capture(self)
    }

    fn check_resources(&self) -> Result<()> {
        let requested = (|| {
            ensure!(!self.refused.get(), "scheduled_backup_connection_refused");
            self.name.check()?;
            require_idle_socket_profile(&self.socket)?;
            ensure!(
                net::sockopt::socket_passcred(&self.socket)?
                    && net::sockopt::socket_passpidfd(&self.socket)?
                    && rustix::fs::fcntl_getfl(&self.socket)?.contains(OFlags::NONBLOCK),
                "scheduled_backup_connection_profile"
            );
            idle_open(&self.socket)
        })();
        if requested.is_err() {
            self.refused.set(true);
        }
        requested
    }
}

/// One actual accepted exchange, including every partial packet and successful
/// sender. No stage/FD/getter, new original, admission or source permission.
pub(in crate::security_epoch::native_enrollment) struct PendingBackupSubmit {
    connection: Option<ScheduledBackupConnection>,
    original: Option<BackupSubmitOriginal>,
    hello_packet: Option<rustix::net::ReceivedPidfdPacket>,
    hello_receive: Option<PendingJobSender>,
    hello_sender: Option<ScheduledJobSender>,
    submit_packet: Option<rustix::net::ReceivedPidfdPacket>,
    submit_receive: Option<PendingJobSender>,
    sender: Option<ScheduledJobSender>,
    offer: Option<crate::security_epoch::scheduled_backup::requester::SubmitOfferData>,
    selected: Option<crate::security_epoch::scheduled_backup::requester::RequesterPolicy>,
    controller_self: Option<File>,
    controller_self_data: Option<super::super::protocol::PidfsComparisonData>,
    prepared_roots: Option<ControllerRootData>,
    offer_signing_attempted: bool,
    submit_attempted: bool,
    posts_attempted: bool,
    posts_checked: bool,
    offer_proof: Option<super::super::protocol::backup_handoff::SignedControllerOfferData>,
    offer_proof_wire: Option<Vec<u8>>,
    intent: Option<Vec<u8>>,
    submit: Option<CapturedScheduledBackupSubmit>,
    attempted: bool,
    checked: bool,
    transferred: bool,
    refused: bool,
}

enum SubmitPostData {
    NotEntered,
    ActorChecked,
    WholeChecked,
}

impl PendingBackupSubmit {
    fn capture(mut connection: ScheduledBackupConnection) -> Self {
        let original = connection.original.take();
        Self {
            connection: Some(connection),
            original,
            hello_packet: None,
            hello_receive: None,
            hello_sender: None,
            submit_packet: None,
            submit_receive: None,
            sender: None,
            offer: None,
            selected: None,
            controller_self: None,
            controller_self_data: None,
            prepared_roots: None,
            offer_signing_attempted: false,
            submit_attempted: false,
            posts_attempted: false,
            posts_checked: false,
            offer_proof: None,
            offer_proof_wire: None,
            intent: None,
            submit: None,
            attempted: false,
            checked: false,
            transferred: false,
            refused: false,
        }
    }

    pub(in crate::security_epoch::native_enrollment) fn prepare_hello(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        original: &mut NativeAcquisition,
    ) -> Result<()> {
        if self.attempted || self.refused || self.checked || self.transferred {
            self.refuse();
            stage.refuse_serving();
            original.refuse();
            anyhow::bail!("backup_submit_exchange_spent");
        }
        self.attempted = true;
        self.original
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("backup_submit_original_missing"))?
            .check(original)?;
        let selected = stage.storage()?.scheduled_backup_root_selection()?;
        stage.check_serving_acquisition(original)?;
        self.post_resources()?;
        self.controller_self = Some(File::from(rustix::process::pidfd_open(
            rustix::process::getpid(),
            rustix::process::PidfdFlags::empty(),
        )?));
        self.controller_self_data = Some(pidfs_data(
            self.controller_self
                .as_ref()
                .expect("installed actual Controller self root")
                .as_fd(),
            original,
        )?);
        let mut hello_bytes = [0_u8; requester::MAX_HELLO_BYTES];
        self.hello_receive = Some(PendingJobSender::capture(Rc::clone(
            &self
                .connection
                .as_ref()
                .expect("captured actual connection")
                .socket,
        )));
        // The receiver may return Io AFTER consumption. Wait first, then one
        // receive: AGAIN/INTR and every other error are terminal, never retried.
        wait(
            &self
                .connection
                .as_ref()
                .expect("captured actual connection")
                .socket,
            PollFlags::IN,
            original,
        )?;
        original.remaining()?;
        self.hello_packet = Some(net::recv_pidfd_packet(
            &self
                .connection
                .as_ref()
                .expect("captured actual connection")
                .socket,
            &mut [IoSliceMut::new(&mut hello_bytes)],
        )?);
        let hello_count = self
            .hello_packet
            .as_ref()
            .expect("installed actual Hello packet")
            .bytes;
        self.hello_sender = Some(ScheduledJobSender::receive(
            self.hello_packet
                .take()
                .expect("installed actual Hello packet"),
            &selected.executable,
            original,
            self.hello_receive
                .as_mut()
                .expect("installed actual Hello receive"),
        )?);
        let requester_nonce = requester::decode_hello_data(&hello_bytes[..hello_count])?;
        let identity = stage.storage()?.backup_observer_identity_data(original)?;
        let controller = day2_capabilities::Digest::of(&(
            "day2-scheduled-backup-controller-v1",
            &identity.public_key,
            &identity.controller,
        ))?;
        let job = self
            .hello_sender
            .as_mut()
            .expect("installed actual Hello sender")
            .commitment_data(original)?;
        let controller_nonce = crate::security_epoch::native_enrollment::protocol::nonce(
            "scheduled-backup-submit-offer",
        )?;
        self.post_original(original)?;
        let domain = original.historical_interval_observation().0;
        self.offer = Some(requester::SubmitOfferData::new_data(
            controller,
            identity.certificate.digest()?,
            job,
            net::sockopt::socket_cookie(
                &self
                    .connection
                    .as_ref()
                    .expect("captured actual connection")
                    .socket,
            )?,
            (requester_nonce, controller_nonce),
            domain,
        )?);
        self.selected = Some(selected);
        Ok(())
    }

    pub(in crate::security_epoch::native_enrollment) fn prepare_submit(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        original: &mut NativeAcquisition,
    ) -> Result<()> {
        let available = !std::mem::replace(&mut self.submit_attempted, true)
            && self.attempted
            && !self.refused
            && !self.checked
            && !self.transferred
            && self.offer_signing_attempted
            && self.offer_proof.is_some()
            && self.offer_proof_wire.is_some()
            && self.selected.is_some();
        if !available {
            self.refuse();
            stage.refuse_serving();
            original.refuse();
            anyhow::bail!("backup_submit_phase_spent");
        }
        let selected = self.selected.take().expect("retained same Hello policy");
        let sent = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<()> {
            self.post_original(original)?;
            self.post_resources()?;
            self.post_hello(original)?;
            stage.check_serving_acquisition(original)?;
            loop {
                original.remaining()?;
                let offer_bytes = self
                    .offer_proof_wire
                    .as_ref()
                    .expect("retained fixed Controller offer proof");
                match net::send(
                    &self
                        .connection
                        .as_ref()
                        .expect("captured actual connection")
                        .socket,
                    offer_bytes,
                    SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
                ) {
                    Ok(count) => {
                        ensure!(count == offer_bytes.len(), "backup_offer_partial_send");
                        break;
                    }
                    Err(rustix::io::Errno::AGAIN | rustix::io::Errno::INTR) => wait(
                        &self
                            .connection
                            .as_ref()
                            .expect("captured actual connection")
                            .socket,
                        PollFlags::OUT,
                        original,
                    )?,
                    Err(error) => return Err(error.into()),
                }
            }
            Ok(())
        }));
        let send_hello_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.post_hello(original).map(|_| ())
        }));
        let send_stage_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            stage.check_serving_acquisition(original)
        }));
        let posts = crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
            send_hello_post,
            send_stage_post,
        ]);
        if !matches!(&sent, Ok(Ok(()))) || !matches!(&posts, Ok(Ok(()))) {
            self.refuse();
            stage.refuse_serving();
            original.refuse();
        }
        match crate::security_epoch::bootstrap::settle_scheduled_backup_posts([sent, posts]) {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result?,
        }
        let mut bytes = [0_u8; MAX_SUBMIT];
        self.submit_receive = Some(PendingJobSender::capture(Rc::clone(
            &self
                .connection
                .as_ref()
                .expect("captured actual connection")
                .socket,
        )));
        wait(
            &self
                .connection
                .as_ref()
                .expect("captured actual connection")
                .socket,
            PollFlags::IN,
            original,
        )?;
        original.remaining()?;
        self.submit_packet = Some(net::recv_pidfd_packet(
            &self
                .connection
                .as_ref()
                .expect("captured actual connection")
                .socket,
            &mut [IoSliceMut::new(&mut bytes)],
        )?);
        let count = self
            .submit_packet
            .as_ref()
            .expect("installed actual Submit packet")
            .bytes;
        self.sender = Some(ScheduledJobSender::receive(
            self.submit_packet
                .take()
                .expect("installed actual Submit packet"),
            &selected.executable,
            original,
            self.submit_receive
                .as_mut()
                .expect("installed actual Submit receive"),
        )?);
        self.hello_sender
            .as_mut()
            .expect("installed actual Hello sender")
            .check_same_submit_actor(
                self.sender
                    .as_mut()
                    .expect("installed actual Submit sender"),
                original,
            )?;
        self.intent = Some(requester::decode_submit_data(&bytes[..count])?);
        requester::require_submit_offer_data(
            self.intent.as_ref().expect("installed actual intent"),
            self.offer.as_ref().expect("installed actual offer"),
        )?;
        ensure!(
            self.connection.is_some()
                && self.original.is_some()
                && self.controller_self.is_some()
                && self.controller_self_data.is_some()
                && self.prepared_roots.is_some()
                && self.hello_sender.is_some()
                && self.sender.is_some()
                && self.offer.is_some()
                && self.offer_signing_attempted
                && self.offer_proof.is_some()
                && self.offer_proof_wire.is_some()
                && self.intent.is_some()
                && self.hello_packet.is_none()
                && self.submit_packet.is_none()
                && self.submit.is_none(),
            "backup_submit_whole_destination_changed"
        );
        let connection = self
            .connection
            .take()
            .expect("prevalidated actual connection");
        let original_guard = self.original.take().expect("prevalidated actual original");
        let controller_self = self
            .controller_self
            .take()
            .expect("prevalidated actual Controller self root");
        let controller_self_data = self
            .controller_self_data
            .take()
            .expect("prevalidated actual Controller self data");
        let prepared_roots = self
            .prepared_roots
            .take()
            .expect("prevalidated actual root comparisons");
        let hello_sender = self
            .hello_sender
            .take()
            .expect("prevalidated actual Hello sender");
        let sender = self
            .sender
            .take()
            .expect("prevalidated actual Submit sender");
        let offer = self.offer.take().expect("prevalidated actual offer");
        let offer_proof = self
            .offer_proof
            .take()
            .expect("prevalidated actual offer proof");
        let offer_proof_wire = self
            .offer_proof_wire
            .take()
            .expect("prevalidated exact offer proof wire");
        let intent = self.intent.take().expect("prevalidated actual intent");
        self.submit = Some(CapturedScheduledBackupSubmit {
            connection,
            sender,
            hello_sender,
            offer,
            offer_proof,
            offer_proof_wire,
            intent,
            original: original_guard,
            controller_self,
            controller_self_data,
            prepared_roots,
            refused: false,
        });
        self.submit
            .as_mut()
            .expect("installed actual whole Submit")
            .check(original)?;
        self.checked = true;
        Ok(())
    }

    /// Run every original independent post before recording positive local
    /// completion. No caller-supplied outcome or boolean can mark this posted.
    pub(in crate::security_epoch::native_enrollment) fn post_submit_all(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        original: &mut NativeAcquisition,
    ) -> Result<()> {
        if std::mem::replace(&mut self.posts_attempted, true) {
            self.refuse();
            stage.refuse_serving();
            original.refuse();
            anyhow::bail!("backup_submit_posts_spent");
        }
        let eligible = self.require_checked().is_ok();
        let original_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.post_original(original)
        }));
        let resource_post =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.post_resources()));
        let hello_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.post_hello(original).map(|_| ())
        }));
        let sender_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.post_sender(original).map(|_| ())
        }));
        let whole_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.post_whole(original).map(|_| ())
        }));
        let stage_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            stage.check_serving_acquisition(original)
        }));
        let controller_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.post_controller_self(original).map(|_| ())
        }));
        // Failed sender construction keeps every successful partial owner in
        // these actual fields until BOTH enclosing catches have completed.
        // Each partial receive is independently posted even after refusal.
        let hello_receive_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            match &mut self.hello_receive {
                Some(pending) => pending.post_retained(original),
                None => Ok(()),
            }
        }));
        let submit_receive_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            match &mut self.submit_receive {
                Some(pending) => pending.post_retained(original),
                None => Ok(()),
            }
        }));
        let posts = crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
            original_post,
            resource_post,
            hello_post,
            sender_post,
            whole_post,
            stage_post,
            controller_post,
            hello_receive_post,
            submit_receive_post,
        ]);
        if !eligible || !matches!(&posts, Ok(Ok(()))) {
            self.refuse();
            stage.refuse_serving();
            original.refuse();
        }
        match posts {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result?,
        }
        ensure!(eligible, "backup_submit_not_prepared");
        self.posts_checked = true;
        Ok(())
    }

    pub(in crate::security_epoch::native_enrollment) fn finish_checked(
        mut self,
    ) -> Result<CapturedScheduledBackupSubmit> {
        let ready = (|| {
            ensure!(
                self.posts_attempted && self.posts_checked,
                "backup_submit_posts_missing"
            );
            self.require_checked()
        })();
        if ready.is_err() {
            self.refuse();
        }
        ready?;
        Ok(self.move_checked())
    }

    fn post_controller_self(&mut self, original: &mut NativeAcquisition) -> Result<SubmitPostData> {
        let (root, expected) = match &self.submit {
            Some(submit) => (
                Some(&submit.controller_self),
                Some(&submit.controller_self_data),
            ),
            None => (
                self.controller_self.as_ref(),
                self.controller_self_data.as_ref(),
            ),
        };
        let Some(root) = root else {
            return Ok(SubmitPostData::NotEntered);
        };
        let actual = pidfs_data(root.as_fd(), original)?;
        ensure!(
            expected == Some(&actual),
            "backup_controller_self_root_changed"
        );
        Ok(SubmitPostData::ActorChecked)
    }

    fn post_original(&mut self, original: &mut NativeAcquisition) -> Result<()> {
        let saved = match &mut self.submit {
            Some(submit) => Some(&mut submit.original),
            None => self.original.as_mut(),
        };
        saved
            .ok_or_else(|| anyhow::anyhow!("backup_submit_original_missing"))?
            .check(original)
    }

    /// Only the fixed key-owning facade can consume this real accepted
    /// Hello/original. No caller-selected statement, callback or socket escapes.
    pub(in crate::security_epoch::native_enrollment) fn prepare_controller_offer_data(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        original: &mut NativeAcquisition,
    ) -> Result<PreparedControllerOfferData> {
        ensure!(
            !std::mem::replace(&mut self.offer_signing_attempted, true)
                && self.attempted
                && !self.refused
                && !self.checked
                && !self.transferred
                && self.offer_proof.is_none()
                && self.offer_proof_wire.is_none()
                && self.prepared_roots.is_none()
                && self.hello_sender.is_some()
                && self.submit.is_none(),
            "backup_offer_signing_spent"
        );
        self.post_original(original)?;
        self.post_resources()?;
        self.post_hello(original)?;
        stage.check_serving_acquisition(original)?;
        let controller_self = pidfs_data(
            self.controller_self
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("backup_controller_self_root_missing"))?
                .as_fd(),
            original,
        )?;
        ensure!(
            self.controller_self_data.as_ref() == Some(&controller_self),
            "backup_controller_self_root_changed"
        );
        let [hello_message, hello_connection] = self
            .hello_sender
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("backup_hello_sender_missing"))?
            .pidfs_comparison_data(original)?;
        let roots = ControllerRootData {
            controller_self,
            hello_message,
            hello_connection,
        };
        roots.validate_data()?;
        self.prepared_roots = Some(roots);
        Ok(PreparedControllerOfferData {
            offer: self
                .offer
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("backup_offer_missing"))?
                .clone(),
            roots: self
                .prepared_roots
                .as_ref()
                .expect("retained actual root comparisons")
                .clone(),
        })
    }

    /// The signer prevalidates this empty one-shot slot before crypto. The
    /// whole returned value is installed BEFORE encoding or any later check.
    pub(in crate::security_epoch::native_enrollment) fn retain_controller_offer_data(
        &mut self,
        signed: super::super::protocol::backup_handoff::SignedControllerOfferData,
        policy: &super::super::policy::EnrollmentPolicy,
    ) -> Result<()> {
        self.offer_proof = Some(signed);
        let proof = self
            .offer_proof
            .as_ref()
            .expect("installed whole Controller offer proof");
        ensure!(
            self.offer.as_ref() == Some(&proof.data.offer)
                && self.prepared_roots.as_ref() == Some(&proof.data.roots),
            "backup_offer_proof_changed"
        );
        proof.verify_key_lineage_data(
            policy,
            &self
                .offer
                .as_ref()
                .expect("same actual offer")
                .requester_nonce,
        )?;
        self.offer_proof_wire = Some(proof.encode_data()?);
        Ok(())
    }

    pub(in crate::security_epoch::native_enrollment) fn post_controller_offer_sender(
        &mut self,
        original: &mut NativeAcquisition,
    ) -> Result<()> {
        let hello = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.post_hello(original).map(|_| ())
        }));
        let controller = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.post_controller_self(original).map(|_| ())
        }));
        let posts =
            crate::security_epoch::bootstrap::settle_scheduled_backup_posts([hello, controller]);
        if !matches!(&posts, Ok(Ok(()))) {
            self.refuse();
            original.refuse();
        }
        match posts {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }

    fn post_resources(&mut self) -> Result<()> {
        let connection = self
            .submit
            .as_ref()
            .map(|submit| &submit.connection)
            .or(self.connection.as_ref());
        connection
            .ok_or_else(|| anyhow::anyhow!("backup_submit_connection_missing"))?
            .check_resources()
    }

    fn post_hello(&mut self, original: &mut NativeAcquisition) -> Result<SubmitPostData> {
        let sender = match &mut self.submit {
            Some(submit) => Some(&mut submit.hello_sender),
            None => self.hello_sender.as_mut(),
        };
        let Some(sender) = sender else {
            return Ok(SubmitPostData::NotEntered);
        };
        let pair = sender.pidfs_comparison_data(original)?;
        let expected = match &self.submit {
            Some(submit) => Some(&submit.prepared_roots),
            None => self.prepared_roots.as_ref(),
        };
        if let Some(expected) = expected {
            ensure!(
                pair == [
                    expected.hello_message.clone(),
                    expected.hello_connection.clone()
                ],
                "backup_hello_roots_changed"
            );
        }
        Ok(SubmitPostData::ActorChecked)
    }

    fn post_sender(&mut self, original: &mut NativeAcquisition) -> Result<SubmitPostData> {
        let sender = match &mut self.submit {
            Some(submit) => Some(&mut submit.sender),
            None => self.sender.as_mut(),
        };
        let Some(sender) = sender else {
            return Ok(SubmitPostData::NotEntered);
        };
        sender.check(original)?;
        Ok(SubmitPostData::ActorChecked)
    }

    fn post_whole(&mut self, original: &mut NativeAcquisition) -> Result<SubmitPostData> {
        let Some(submit) = &mut self.submit else {
            return Ok(SubmitPostData::NotEntered);
        };
        submit.check(original)?;
        Ok(SubmitPostData::WholeChecked)
    }

    fn require_checked(&self) -> Result<()> {
        ensure!(
            self.attempted
                && self.submit_attempted
                && self.selected.is_none()
                && self.checked
                && !self.refused
                && !self.transferred
                && self.submit.is_some()
                && self.connection.is_none()
                && self.original.is_none()
                && self.controller_self.is_none()
                && self.controller_self_data.is_none()
                && self.prepared_roots.is_none()
                && self.hello_sender.is_none()
                && self.sender.is_none()
                && self.offer.is_none()
                && self.offer_proof.is_none()
                && self.offer_proof_wire.is_none()
                && self.offer_signing_attempted
                && self.intent.is_none()
                && self.hello_packet.is_none()
                && self.submit_packet.is_none(),
            "backup_submit_whole_not_checked"
        );
        Ok(())
    }

    fn move_checked(&mut self) -> CapturedScheduledBackupSubmit {
        self.transferred = true;
        self.submit
            .take()
            .expect("prevalidated actual whole Submit")
    }

    pub(in crate::security_epoch::native_enrollment) fn refuse(&mut self) {
        self.refused = true;
        if let Some(connection) = &self.connection {
            connection.refused.set(true);
        }
        if let Some(original) = &mut self.original {
            original.refuse();
        }
        if let Some(pending) = &mut self.hello_receive {
            pending.refuse();
        }
        if let Some(pending) = &mut self.submit_receive {
            pending.refuse();
        }
        if let Some(sender) = &mut self.hello_sender {
            sender.refuse();
        }
        if let Some(sender) = &mut self.sender {
            sender.refuse();
        }
        if let Some(submit) = &mut self.submit {
            submit.refused = true;
            submit.original.refuse();
            submit.sender.refuse();
            submit.hello_sender.refuse();
            submit.connection.refused.set(true);
        }
    }
}

impl Drop for PendingBackupSubmit {
    fn drop(&mut self) {
        if !self.transferred {
            self.refuse();
        }
    }
}

impl CapturedScheduledBackupSubmit {
    /// Consumes the actual Submit through the one fixed issuer exchange. The
    /// actual same Controller stage/original and both kernel receipts survive.
    pub(in crate::security_epoch::native_enrollment) fn observe_issuer(
        mut self,
        stage: &mut EnrolledRoleStage<'_>,
        original: &mut NativeAcquisition,
    ) -> Result<ObservedScheduledBackupSubmit> {
        use crate::security_epoch::native_enrollment::protocol::{self, Packet};
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
            || -> Result<ObservedScheduledBackupSubmit> {
                self.check(original)?;
                let mut same = stage.capture_same_owner()?;
                same.meet_current_read_view(stage, original)?;
                let identity = stage.storage()?.backup_observer_identity_data(original)?;
                let intent = self.intent_data(original)?;
                let policy = identity.policy.digest()?;
                let request = protocol::nonce("scheduled-backup-observe-request")?;
                let mut channel = Channel::connect(original)?;
                channel.send(
                    &Packet::BackupObserveHello {
                        policy,
                        public_key: identity.public_key.clone(),
                        request: request.clone(),
                        intent: String::from_utf8(intent.clone())?,
                    },
                    original,
                )?;
                let (packet, mut nonce_peer) = channel.receive_issuer(original)?;
                let Packet::BackupObserveNonce {
                    request: echoed,
                    challenge,
                } = packet
                else {
                    anyhow::bail!("native_backup_observation_order")
                };
                ensure!(echoed == request, "native_backup_observation_request");
                nonce_peer.bind(&identity.certificate, &identity.policy, original)?;
                same.meet_current_read_view(stage, original)?;
                self.check(original)?;
                let signature = stage.storage()?.sign_backup_observer_bind(
                    &identity,
                    &intent,
                    (&request, &challenge),
                    original,
                )?;
                channel.send_backup_observe_bind(
                    &mut self,
                    &Packet::BackupObserveBind {
                        request: request.clone(),
                        challenge: challenge.clone(),
                        signature,
                    },
                    original,
                )?;
                let (packet, mut grant_peer) = channel.receive_issuer(original)?;
                let Packet::BackupObserveGrant { observation } = packet else {
                    anyhow::bail!("native_backup_observation_order")
                };
                grant_peer.bind(&identity.certificate, &identity.policy, original)?;
                ensure!(
                    observation.data.request == request && observation.data.challenge == challenge,
                    "native_backup_observation_nonce_changed"
                );
                let channel = channel.complete_backup_observation(original)?;
                let mut observed = ObservedScheduledBackupSubmit {
                    submit: self,
                    channel,
                    nonce_peer,
                    grant_peer,
                    same,
                    identity,
                    observation: *observation,
                    request,
                    challenge,
                    refused: false,
                };
                observed.check(stage, original)?;
                Ok(observed)
            },
        ));
        let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            stage.check_serving_acquisition(original)
        }));
        if !matches!(&requested, Ok(Ok(_))) || !matches!(&checked, Ok(Ok(()))) {
            stage.refuse_serving();
            original.refuse();
        }
        match requested {
            Err(payload) => std::panic::resume_unwind(payload),
            Ok(Err(error)) => Err(error),
            Ok(Ok(observed)) => match checked {
                Err(payload) => std::panic::resume_unwind(payload),
                Ok(result) => {
                    result?;
                    Ok(observed)
                }
            },
        }
    }

    pub(in crate::security_epoch::native_enrollment) fn check(
        &mut self,
        original: &mut NativeAcquisition,
    ) -> Result<()> {
        let requested = (|| {
            ensure!(!self.refused, "backup_submit_refused");
            self.original.check(original)?;
            let root = pidfs_data(self.controller_self.as_fd(), original)?;
            ensure!(
                root == self.controller_self_data
                    && root == self.prepared_roots.controller_self
                    && self.offer_proof.data.roots == self.prepared_roots,
                "backup_controller_self_root_changed"
            );
            self.connection.check_resources()?;
            self.sender.check(original)?;
            self.hello_sender
                .check_same_submit_actor(&mut self.sender, original)?;
            self.offer
                .require_connection_data(net::sockopt::socket_cookie(&self.connection.socket)?)?;
            ensure!(
                self.offer_proof.data.offer == self.offer
                    && super::super::protocol::backup_handoff::decode_controller_offer_data(
                        &self.offer_proof_wire
                    )? == self.offer_proof,
                "backup_offer_proof_changed"
            );
            crate::security_epoch::scheduled_backup::requester::require_submit_offer_data(
                &self.intent,
                &self.offer,
            )?;
            self.original.check_intent(original, &self.intent)?;
            original.remaining()?;
            Ok(())
        })();
        if requested.is_err() {
            self.refused = true;
            self.original.refuse();
            self.sender.refuse();
            self.hello_sender.refuse();
            self.connection.refused.set(true);
            original.refuse();
        }
        requested
    }

    /// These are the already-submitted public comparison bytes, not private
    /// snapshot DATA, a role, source owner or descriptor. Copy only after the
    /// same actual Submit checks; it cannot reconstruct this resource.
    pub(in crate::security_epoch::native_enrollment) fn intent_data(
        &mut self,
        original: &mut NativeAcquisition,
    ) -> Result<Vec<u8>> {
        self.check(original)?;
        Ok(self.intent.clone())
    }

    pub(in crate::security_epoch::native_enrollment) fn require_job_data(
        &mut self,
        expected: &crate::security_epoch::native_enrollment::protocol::ProcessData,
        original: &mut NativeAcquisition,
    ) -> Result<()> {
        let requested = (|| {
            self.check(original)?;
            self.sender.require_process_data(expected, original)
        })();
        let checked = self.check(original);
        if requested.is_err() || checked.is_err() {
            self.refuse();
            original.refuse();
        }
        requested?;
        checked
    }

    pub(in crate::security_epoch::native_enrollment) fn refuse(&mut self) {
        self.refused = true;
        self.original.refuse();
        self.sender.refuse();
        self.hello_sender.refuse();
        self.connection.refused.set(true);
    }
}

impl Channel {
    pub(in crate::security_epoch::native_enrollment) fn complete_backup_observation(
        mut self,
        original: &mut NativeAcquisition,
    ) -> Result<CompletedBackupObservationChannel> {
        let mut guard = BackupSubmitOriginal::capture(original)?;
        let requested = (|| {
            ensure!(!self.refused.get(), "backup_observer_channel_refused");
            self.transcript
                .as_mut()
                .ok_or_else(|| anyhow::anyhow!("backup_observer_cursor_missing"))?
                .require_completed_backup_observation_data(Self::observation(original))?;
            guard.check(original)?;
            Ok(())
        })();
        if requested.is_err() {
            self.refuse();
            guard.refuse();
            original.refuse();
        }
        requested?;
        let mut completed = CompletedBackupObservationChannel {
            channel: self,
            original: guard,
        };
        completed.check(original)?;
        Ok(completed)
    }

    /// The sole two-rights sender is purpose-closed to this actual Submit and
    /// issuer Bind cursor. No arbitrary descriptor/ancillary API is exposed.
    pub(in crate::security_epoch::native_enrollment) fn send_backup_observe_bind(
        &mut self,
        submit: &mut CapturedScheduledBackupSubmit,
        packet: &crate::security_epoch::native_enrollment::protocol::Packet,
        original: &mut NativeAcquisition,
    ) -> Result<()> {
        use crate::security_epoch::native_enrollment::protocol::Packet;
        let requested = (|| {
            ensure!(
                !self.refused.get() && matches!(packet, Packet::BackupObserveBind { .. }),
                "backup_observer_bind_purpose"
            );
            submit.check(original)?;
            self.begin_packet(Direction::Send, packet.frame(), original)?;
            submit
                .sender
                .send_observation_bind(&self.socket, packet, original)?;
            self.packet_delivered(packet.frame(), original)?;
            Ok(())
        })();
        let checked = submit.check(original);
        if requested.is_err() || checked.is_err() {
            self.refuse();
            submit.refuse();
            original.refuse();
        }
        requested?;
        checked
    }
}

impl CompletedBackupObservationChannel {
    pub(in crate::security_epoch::native_enrollment) fn check(
        &mut self,
        original: &mut NativeAcquisition,
    ) -> Result<()> {
        let requested = (|| {
            self.original.check(original)?;
            ensure!(
                !self.channel.refused.get(),
                "backup_observer_channel_refused"
            );
            require_idle_socket_profile(&self.channel.socket)?;
            ensure!(
                net::sockopt::socket_passcred(&self.channel.socket)?
                    && net::sockopt::socket_passpidfd(&self.channel.socket)?
                    && rustix::fs::fcntl_getfl(&self.channel.socket)?.contains(OFlags::NONBLOCK),
                "backup_observer_channel_profile"
            );
            self.channel
                .transcript
                .as_mut()
                .ok_or_else(|| anyhow::anyhow!("backup_observer_cursor_missing"))?
                .require_completed_backup_observation_data(Channel::observation(original))?;
            original.remaining()?;
            Ok(())
        })();
        if requested.is_err() {
            self.refuse();
            original.refuse();
        }
        requested
    }

    pub(in crate::security_epoch::native_enrollment) fn refuse(&mut self) {
        self.original.refuse();
        self.channel.refuse();
    }

    fn refuse_on_abandonment(&mut self) {
        self.original.refuse_on_abandonment();
        self.channel.refuse();
    }
}

impl Drop for CompletedBackupObservationChannel {
    fn drop(&mut self) {
        self.refuse_on_abandonment();
    }
}

impl ObservedScheduledBackupSubmit {
    /// This currently ALWAYS refuses before any intent append, provider write
    /// or private source read. Changing that requires a separately reviewed
    /// genuine CREATE supplier, not an enable bit or a successful DATA decode.
    pub(in crate::security_epoch::native_enrollment) fn try_admit_request(
        mut self,
        stage: &mut EnrolledRoleStage<'_>,
        original: &mut NativeAcquisition,
    ) -> Result<AdmittedScheduledBackupRequest> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check(stage, original)?;
            ProtectedScheduledCreate::acquire()
        }));
        let checked =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check(stage, original)));
        let stage_checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            stage.check_serving_acquisition(original)
        }));
        if !matches!(&requested, Ok(Ok(_)))
            || !matches!(&checked, Ok(Ok(())))
            || !matches!(&stage_checked, Ok(Ok(())))
        {
            self.refuse();
            stage.refuse_serving();
            original.refuse();
        }
        // All actual posts above ran even on the unavailable source or panic;
        // preserve its first primary. This move is unreachable with the closed
        // supplier and conveys no authority from a comparison or a boolean.
        let create = finish_checked(requested, checked);
        let create = finish_checked(Ok(create), stage_checked)?;
        Ok(AdmittedScheduledBackupRequest {
            observation: self,
            create,
            refused: false,
            page_attempted: false,
            capture_completed: false,
            capture_attempted: false,
            issuer_receive: net::PidfdReceiveAttempt::new(),
            issuer_packet: None,
            issuer_wire: [0; super::super::protocol::backup_handoff::MAX_DATA_BYTES],
            issuer_challenge: None,
            issuer_receive_attempted: false,
            issuer_challenge_checked: false,
            response_signing_attempted: false,
            response_expected: None,
            response_signed: None,
            response_wire: None,
            response_sending_attempted: false,
            ack_attempted: false,
            ack: None,
        })
    }

    pub(in crate::security_epoch::native_enrollment) fn check(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        original: &mut NativeAcquisition,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<()> {
            ensure!(!self.refused, "backup_observation_refused");
            self.same.meet_current_read_view(stage, original)?;
            self.submit.check(original)?;
            let identity = stage.storage()?.backup_observer_identity_data(original)?;
            ensure!(
                identity == self.identity,
                "backup_observer_controller_changed"
            );
            self.nonce_peer
                .bind(&identity.certificate, &identity.policy, original)?;
            self.grant_peer
                .bind(&identity.certificate, &identity.policy, original)?;
            self.nonce_peer.check_live(original)?;
            self.grant_peer.check_live(original)?;
            let intent = self.submit.intent_data(original)?;
            self.observation.verify_data(
                &identity.policy,
                &identity.certificate,
                (&identity.controller, &identity.public_key),
                &intent,
                (&self.request, &self.challenge),
                original.sample()?.elapsed,
            )?;
            self.submit
                .require_job_data(&self.observation.data.job, original)?;
            self.channel.check(original)?;
            Ok(())
        }));
        let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            stage.check_serving_acquisition(original)
        }));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&checked, Ok(Ok(()))) {
            self.refuse();
            stage.refuse_serving();
            original.refuse();
        }
        match requested {
            Err(payload) => std::panic::resume_unwind(payload),
            Ok(Err(error)) => Err(error),
            Ok(Ok(())) => match checked {
                Err(payload) => std::panic::resume_unwind(payload),
                Ok(result) => result,
            },
        }
    }

    fn refuse(&mut self) {
        self.refused = true;
        self.submit.refuse();
        self.channel.refuse();
    }

    fn refuse_on_abandonment(&mut self) {
        self.refused = true;
        self.submit.refused = true;
        self.submit.original.refuse_on_abandonment();
        if let Some(original) = &self.submit.connection.original {
            original.refuse_on_abandonment();
        }
        self.submit.sender.refuse();
        self.submit.hello_sender.refuse();
        self.submit.connection.refused.set(true);
        self.channel.refuse_on_abandonment();
    }
}

impl Drop for ObservedScheduledBackupSubmit {
    fn drop(&mut self) {
        self.refuse_on_abandonment();
    }
}

impl ProtectedScheduledCreate {
    fn acquire() -> Result<Self> {
        Err(anyhow::anyhow!(
            "scheduled_backup_create_source_unqualified"
        ))
    }

    fn check(&self) -> Result<()> {
        Err(anyhow::anyhow!(
            "scheduled_backup_create_source_unqualified"
        ))
    }
}

impl AdmittedScheduledBackupRequest {
    pub(in crate::security_epoch::native_enrollment) fn send_controller_response_fixed(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        original: &mut NativeAcquisition,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ensure!(
                !std::mem::replace(&mut self.response_sending_attempted, true)
                    && self.response_signing_attempted
                    && self.issuer_challenge_checked
                    && self.response_signed.is_some()
                    && self.response_wire.is_some(),
                "backup_controller_response_send_spent"
            );
            self.check(stage, original)?;
            self.check_issuer_challenge_actor(original)?;
            original.remaining()?;
            let bytes = self
                .response_wire
                .as_ref()
                .expect("whole response retained");
            ensure!(
                !bytes.is_empty()
                    && bytes.len()
                        <= super::super::protocol::backup_handoff::MAX_CONTROLLER_RESPONSE_BYTES,
                "backup_controller_response_send_bound"
            );
            let sent = net::send(
                &*self.observation.submit.connection.socket,
                bytes,
                SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
            )?;
            ensure!(
                sent == bytes.len(),
                "backup_controller_response_partial_send"
            );
            Ok(())
        }));
        let actor_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check_issuer_challenge_actor(original)
        }));
        let requester_post =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check(stage, original)));
        let native_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            stage.check_serving_acquisition(original)
        }));
        let posts = crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
            actor_post,
            requester_post,
            native_post,
        ]);
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&posts, Ok(Ok(()))) {
            self.refuse();
            stage.refuse_serving();
            original.refuse();
        }
        finish_checked(requested, posts)
    }

    pub(in crate::security_epoch::native_enrollment) fn prepare_controller_source_data(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        original: &mut NativeAcquisition,
        pending: &super::super::ScheduledBackupPendingData,
        pending_wire: &[u8],
        envelope: [u8; day2_completion_page::FRAME_BYTES],
    ) -> Result<super::super::protocol::backup_handoff::ControllerSourceDescriptorData> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ensure!(
                !std::mem::replace(&mut self.response_signing_attempted, true)
                    && self.issuer_challenge_checked
                    && self.response_expected.is_none()
                    && self.response_signed.is_none()
                    && self.response_wire.is_none(),
                "backup_controller_response_spent"
            );
            self.check(stage, original)?;
            self.check_issuer_challenge_actor(original)?;
            stage.require_scheduled_backup_pending_data(pending, envelope)?;
            let value: serde_json::Value = crate::json::decode(pending_wire)?;
            let decoded: super::super::ScheduledBackupPendingData = serde_json::from_value(value)?;
            ensure!(
                &decoded == pending,
                "backup_controller_pending_wire_changed"
            );
            let identity = &self.observation.identity;
            let intent = &self.observation.submit.intent;
            let challenge = self
                .issuer_challenge
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("backup_issuer_challenge_missing"))?;
            challenge.verify_for_controller_data(
                &identity.policy,
                &identity.certificate,
                &super::super::protocol::backup_handoff::ControllerChallengeLocalData {
                    controller_process:
                        super::super::protocol::backup_handoff::controller_process_commitment_data(
                            &identity.public_key,
                            &identity.controller,
                        )?,
                    intent: day2_capabilities::Digest::new(&self.observation.submit.intent),
                    pending: pending.digest_data()?,
                },
            )?;
            challenge.require_source_page_data(
                &super::super::protocol::backup_handoff::EnvelopeData::from_bytes_data(envelope),
            )?;
            let introduction_bytes = match self.issuer_packet.as_ref() {
                Some(net::ReceivedPidfdTransferPacket::NoRights(packet)) => packet.bytes,
                _ => anyhow::bail!("backup_issuer_challenge_packet_profile"),
            };
            ensure!(
                introduction_bytes <= self.issuer_wire.len(),
                "backup_issuer_challenge_bound"
            );
            let introduction = &self.issuer_wire[..introduction_bytes];
            ensure!(
                super::super::protocol::backup_handoff::decode_issuer_controller_challenge_data(
                    introduction
                )? == *challenge,
                "backup_issuer_introduction_retained_changed"
            );
            let data = super::super::protocol::backup_handoff::ControllerSourceDescriptorData {
                issuer: identity.certificate.digest()?,
                policy: identity.policy.digest()?,
                action: crate::security_epoch::scheduled_backup::requester::source_action_data(
                    intent,
                    &self.observation.submit.offer,
                )?,
                original: self.observation.submit.offer.original.clone(),
                courier_request: challenge.data.courier_request.clone(),
                receiver_challenge: challenge.data.receiver_challenge.clone(),
                issuer_challenge: challenge.data.issuer_challenge.clone(),
                intent_wire: day2_capabilities::Digest::new(intent),
                pending_wire: day2_capabilities::Digest::new(pending_wire),
                issuer_introduction:
                    super::super::protocol::backup_handoff::issuer_introduction_commitment_data(
                        introduction,
                    )?,
            };
            self.response_expected = Some(data.clone());
            Ok(data)
        }));
        let actor_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check_issuer_challenge_actor(original)
        }));
        let requester_post =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check(stage, original)));
        let native_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            stage.check_serving_acquisition(original)
        }));
        let posts = crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
            actor_post,
            requester_post,
            native_post,
        ]);
        if !matches!(&requested, Ok(Ok(_))) || !matches!(&posts, Ok(Ok(()))) {
            self.refuse();
            stage.refuse_serving();
            original.refuse();
        }
        finish_checked(requested, posts)
    }

    pub(in crate::security_epoch::native_enrollment) fn retain_controller_source_data(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        original: &mut NativeAcquisition,
        signed: super::super::protocol::backup_handoff::SignedControllerSourceData,
        pending_wire: &[u8],
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ensure!(
                self.response_signed.is_none(),
                "backup_controller_signature_already_retained"
            );
            self.response_signed = Some(signed);
            ensure!(
                self.response_signing_attempted
                    && self.issuer_challenge_checked
                    && self.response_wire.is_none()
                    && self.response_expected.as_ref()
                        == self.response_signed.as_ref().map(|signed| &signed.data),
                "backup_controller_response_changed"
            );
            self.check(stage, original)?;
            self.check_issuer_challenge_actor(original)?;
            let signed = self
                .response_signed
                .as_ref()
                .expect("whole signature retained before posts");
            super::super::protocol::verify(
                &self.observation.identity.public_key,
                super::super::protocol::backup_handoff::CONTROLLER_RESPONSE_PURPOSE,
                &signed.data,
                &signed.signature,
            )?;
            self.response_wire = Some(
                super::super::protocol::backup_handoff::encode_controller_response_data(
                    &self.observation.submit.intent,
                    pending_wire,
                    signed,
                )?,
            );
            Ok(())
        }));
        let actor_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check_issuer_challenge_actor(original)
        }));
        let requester_post =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check(stage, original)));
        let native_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            stage.check_serving_acquisition(original)
        }));
        let posts = crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
            actor_post,
            requester_post,
            native_post,
        ]);
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&posts, Ok(Ok(()))) {
            self.refuse();
            stage.refuse_serving();
            original.refuse();
        }
        finish_checked(requested, posts)
    }

    pub(in crate::security_epoch::native_enrollment) fn receive_issuer_challenge_fixed(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        original: &mut NativeAcquisition,
        pending: &super::super::ScheduledBackupPendingData,
        envelope: [u8; day2_completion_page::FRAME_BYTES],
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<()> {
            ensure!(
                !std::mem::replace(&mut self.issuer_receive_attempted, true)
                    && !self.issuer_challenge_checked
                    && self.issuer_packet.is_none()
                    && self.issuer_challenge.is_none()
                    && self.capture_completed
                    && self.page_attempted,
                "backup_issuer_challenge_receive_spent"
            );
            self.check(stage, original)?;
            stage.require_scheduled_backup_pending_data(pending, envelope)?;
            wait(
                &self.observation.submit.connection.socket,
                PollFlags::IN,
                original,
            )?;
            self.check(stage, original)?;
            original.remaining()?;
            // No retry, generic Channel receiver or temporary packet owner.
            // Even a consumed malformed packet remains inside issuer_receive.
            self.issuer_receive.receive_once(
                &*self.observation.submit.connection.socket,
                &mut [IoSliceMut::new(&mut self.issuer_wire)],
                net::PidfdReceiveProfile::NoRights,
            )?;
            self.issuer_packet = self.issuer_receive.take_validated_data();
            // The whole extracted value is rooted BEFORE ANY actor, size,
            // decode, signature, current-selection or later source check.
            self.check_issuer_challenge_actor(original)?;
            let bytes = match self.issuer_packet.as_ref() {
                Some(net::ReceivedPidfdTransferPacket::NoRights(packet)) => packet.bytes,
                _ => anyhow::bail!("backup_issuer_challenge_packet_profile"),
            };
            ensure!(
                bytes > 0 && bytes <= self.issuer_wire.len(),
                "backup_issuer_challenge_bound"
            );
            self.issuer_challenge = Some(
                super::super::protocol::backup_handoff::decode_issuer_controller_challenge_data(
                    &self.issuer_wire[..bytes],
                )?,
            );
            let identity = &self.observation.identity;
            let local = super::super::protocol::backup_handoff::ControllerChallengeLocalData {
                controller_process:
                    super::super::protocol::backup_handoff::controller_process_commitment_data(
                        &identity.public_key,
                        &identity.controller,
                    )?,
                intent: day2_capabilities::Digest::new(&self.observation.submit.intent),
                pending: pending.digest_data()?,
            };
            self.issuer_challenge
                .as_ref()
                .expect("retained complete introduced issuer challenge")
                .verify_for_controller_data(&identity.policy, &identity.certificate, &local)?;
            self.issuer_challenge
                .as_ref()
                .expect("retained complete introduction")
                .require_source_page_data(
                    &super::super::protocol::backup_handoff::EnvelopeData::from_bytes_data(
                        envelope,
                    ),
                )?;
            // Current storage selection, original Submit, BOTH old nonce/grant
            // anchors and same saved native request remain mandatory here.
            self.check(stage, original)
        }));
        let actor_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check_issuer_challenge_actor(original)
        }));
        let requester_post =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check(stage, original)));
        let native_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            stage.check_serving_acquisition(original)
        }));
        let posts = crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
            actor_post,
            requester_post,
            native_post,
        ]);
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&posts, Ok(Ok(()))) {
            self.issuer_receive.refuse();
            self.refuse();
            stage.refuse_serving();
            original.refuse();
        }
        let result = finish_checked(requested, posts);
        if result.is_ok() {
            self.issuer_challenge_checked = true;
        }
        result
    }

    pub(in crate::security_epoch::native_enrollment) fn check_issuer_challenge_actor(
        &mut self,
        original: &mut NativeAcquisition,
    ) -> Result<()> {
        let Some(whole) = self.issuer_packet.as_ref() else {
            // Not-entered/failed receive is not a positive actor witness. Its
            // original requested error is retained; partial controls stay held.
            return Ok(());
        };
        let packet = match whole {
            net::ReceivedPidfdTransferPacket::NoRights(packet) => packet,
            _ => anyhow::bail!("backup_issuer_challenge_packet_profile"),
        };
        let identity = &self.observation.identity;
        let nonce = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.observation.nonce_peer.check_retained_packet(
                packet,
                &identity.certificate,
                &identity.policy,
                original,
            )
        }));
        let grant = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.observation.grant_peer.check_retained_packet(
                packet,
                &identity.certificate,
                &identity.policy,
                original,
            )
        }));
        crate::security_epoch::bootstrap::settle_scheduled_backup_posts([nonce, grant])
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    }

    /// One custody-only ACK attempt on THIS request. The persistent opportunity
    /// is spent before any check/wait/receive. It ALWAYS refuses: actor binding
    /// and decoded DATA cannot supply the missing genuine recipient proof.
    pub(in crate::security_epoch::native_enrollment) fn capture_ack_attempt_fixed(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        original: &mut NativeAcquisition,
    ) -> Result<std::convert::Infallible> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let spent = std::mem::replace(&mut self.ack_attempted, true);
            ensure!(
                !spent && self.ack.is_none() && self.capture_completed && self.page_attempted,
                "backup_ack_attempt_spent"
            );
            self.ack = Some(PendingScheduledBackupAck::capture(
                Rc::clone(&self.observation.submit.connection.socket),
                original,
            ));
            self.check(stage, original)?;
            let selected = stage.storage()?.scheduled_backup_root_selection()?;
            self.ack
                .as_mut()
                .expect("installed actual ACK custody")
                .receive_untrusted_data(
                    &mut self.observation.submit,
                    &selected.executable,
                    original,
                )?;
            anyhow::bail!("native_backup_recipient_supplier_unavailable")
        }));
        let requester =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check(stage, original)));
        let native = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            stage.check_serving_acquisition(original)
        }));
        let ack = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match &mut self.ack {
            Some(ack) => ack.post_all(&mut self.observation.submit, original),
            None => Ok(()),
        }));
        let posts = crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
            requester, native, ack,
        ]);
        // Custody is never a positive recipient, Source or completion result.
        self.refuse();
        stage.refuse_serving();
        original.refuse();
        finish_checked(requested, posts)
    }

    /// Packet one on this actual accepted Submit: the signed Pending statement,
    /// actual readonly image and SAME held exclusion OFD. Page publication is
    /// packet two only after all source/requester/native/exclusion posts.
    pub(in crate::security_epoch::native_enrollment) fn send_capture_fixed(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        original: &mut NativeAcquisition,
        pending: &super::super::ScheduledBackupPendingData,
        image: &mut crate::security_epoch::native_backup::PendingImageBorrow<'_>,
        envelope: [u8; day2_completion_page::FRAME_BYTES],
        exclusion: &mut crate::security_epoch::storage_authority::PendingBackupOperationLock,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ensure!(
                !std::mem::replace(&mut self.capture_attempted, true)
                    && !self.capture_completed
                    && !self.page_attempted,
                "backup_image_pending_not_complete"
            );
            self.check(stage, original)?;
            stage.require_scheduled_backup_pending_data(pending, envelope)?;
            image.require_envelope_data(envelope)?;
            self.check(stage, original)?;
            original.remaining()?;
            exclusion.send_capture_once_data(
                std::os::fd::AsFd::as_fd(&*self.observation.submit.connection.socket),
                pending,
                image,
            )
        }));
        let requester_post =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check(stage, original)));
        let native_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            stage.check_serving_acquisition(original)
        }));
        let posts = crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
            requester_post,
            native_post,
        ]);
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&posts, Ok(Ok(()))) {
            self.refuse();
            stage.refuse_serving();
            original.refuse();
        }
        let result = finish_checked(requested, posts);
        if result.is_ok() {
            self.capture_completed = true;
        }
        result
    }

    /// The actual accepted submit socket stays lexical here. Neither a raw
    /// socket-taking alternative nor a getter/callback is exported. These are
    /// the actual mechanical fields lent by the one guarded source callsite.
    pub(in crate::security_epoch::native_enrollment) fn send_page_fixed(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        original: &mut NativeAcquisition,
        pending: &super::super::ScheduledBackupPendingData,
        page: &mut crate::security_epoch::native_backup::PendingPageBorrow<'_>,
        envelope: [u8; day2_completion_page::FRAME_BYTES],
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ensure!(
                !std::mem::replace(&mut self.page_attempted, true)
                    && self.capture_attempted
                    && self.capture_completed,
                "backup_pending_send_spent"
            );
            self.check(stage, original)?;
            stage.require_scheduled_backup_pending_data(pending, envelope)?;
            self.check(stage, original)?;
            original.remaining()?;
            // Single descriptor send. AGAIN/INTR/partial outcomes refuse;
            // no generic Channel send, retry or second original is used.
            page.send_pending(std::os::fd::AsFd::as_fd(
                &*self.observation.submit.connection.socket,
            ))?;
            Ok(())
        }));
        let requester_post =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check(stage, original)));
        let native_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            stage.check_serving_acquisition(original)
        }));
        let posts = crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
            requester_post,
            native_post,
        ]);
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&posts, Ok(Ok(()))) {
            self.refuse();
            stage.refuse_serving();
            original.refuse();
        }
        finish_checked(requested, posts)
    }

    /// Source-action comparison DATA from THIS retained, checked Submit and
    /// full offer. This exposes no stage, original, process or source owner.
    pub(in crate::security_epoch::native_enrollment) fn source_action_data(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        original: &mut NativeAcquisition,
    ) -> Result<day2_capabilities::Digest> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check(stage, original)?;
            crate::security_epoch::scheduled_backup::requester::source_action_data(
                &self.observation.submit.intent,
                &self.observation.submit.offer,
            )
        }));
        let checked =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check(stage, original)));
        if !matches!(&requested, Ok(Ok(_))) || !matches!(&checked, Ok(Ok(()))) {
            self.refuse();
            stage.refuse_serving();
            original.refuse();
        }
        finish_checked(requested, checked)
    }

    /// Frozen public intent DATA, checked on this actual admitted Submit. No
    /// callback, role, original, native source or dispatch authority is returned.
    pub(in crate::security_epoch::native_enrollment) fn frozen_intent_data(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        original: &mut NativeAcquisition,
    ) -> Result<Vec<u8>> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check(stage, original)?;
            Ok(self.observation.submit.intent.clone())
        }));
        let checked =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check(stage, original)));
        if !matches!(&requested, Ok(Ok(_))) || !matches!(&checked, Ok(Ok(()))) {
            self.refuse();
            stage.refuse_serving();
            original.refuse();
        }
        finish_checked(requested, checked)
    }

    pub(in crate::security_epoch) fn check(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        original: &mut NativeAcquisition,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ensure!(!self.refused, "scheduled_backup_request_refused");
            self.observation.check(stage, original)?;
            self.create.check()?;
            self.observation.check(stage, original)
        }));
        let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            stage.check_serving_acquisition(original)
        }));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&checked, Ok(Ok(()))) {
            self.refuse();
            stage.refuse_serving();
            original.refuse();
        }
        finish_checked(requested, checked)
    }

    pub(in crate::security_epoch::native_enrollment) fn refuse(&mut self) {
        self.refused = true;
        self.issuer_receive.refuse();
        self.observation.refuse();
        if let Some(ack) = &mut self.ack {
            ack.refuse();
        }
    }
}

impl Drop for AdmittedScheduledBackupRequest {
    fn drop(&mut self) {
        self.refused = true;
        self.issuer_receive.refuse();
        self.observation.refuse_on_abandonment();
        if let Some(ack) = &mut self.ack {
            ack.refuse();
        }
    }
}

fn require_socket_name(metadata: &std::fs::Metadata) -> Result<()> {
    ensure!(
        metadata.mode() & 0o170000 == 0o140000
            && metadata.uid() == 10001
            && metadata.gid() == 10001
            && metadata.mode() & 0o7777 == 0o600,
        "scheduled_backup_socket_shape"
    );
    Ok(())
}

// Both independent results have already been evaluated. Preserve the first
// real error/panic; a post failure never turns setup into a usable resource.
fn finish_checked<T>(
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

#[cfg(test)]
mod tests {
    #[test]
    fn canonical_looking_manual_job_data_cannot_supply_protected_scheduled_create() {
        // Includes a manual --from=cronjob Job whose caller deliberately chose
        // the canonical minute suffix. Standard labels/name confer no origin.
        let parsed = crate::security_epoch::scheduled_backup::requester::slot_from_job_name_data(
            "calendar-backup",
            "calendar-backup-29922780",
        )
        .unwrap();
        assert_eq!(String::from(parsed), "2026-11-22T17:00:00Z");
        assert!(super::ProtectedScheduledCreate::acquire().is_err());
    }
    use super::finish_checked;
    use std::sync::Arc;

    #[derive(Debug)]
    struct Cause(Arc<()>);

    impl std::fmt::Display for Cause {
        fn fmt(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            panic!("foreign display must not run")
        }
    }

    impl std::error::Error for Cause {}

    #[test]
    fn actual_resource_completion_preserves_first_error_and_post_refusal() {
        for first_fails in [false, true] {
            for post_fails in [false, true] {
                let first = Arc::new(());
                let post = Arc::new(());
                let requested = if first_fails {
                    Err(anyhow::Error::new(Cause(Arc::clone(&first))))
                } else {
                    Ok(7)
                };
                let checked = if post_fails {
                    Err(anyhow::Error::new(Cause(Arc::clone(&post))))
                } else {
                    Ok(())
                };
                let result = finish_checked(Ok(requested), Ok(checked));
                if first_fails || post_fails {
                    let error = result.err().unwrap();
                    let actual = error.downcast_ref::<Cause>().unwrap();
                    assert!(Arc::ptr_eq(
                        &actual.0,
                        if first_fails { &first } else { &post }
                    ));
                } else {
                    assert_eq!(result.unwrap(), 7);
                }
            }
        }
    }

    #[test]
    fn actual_resource_completion_keeps_first_panic_and_never_returns_on_post_panic() {
        let first = std::panic::catch_unwind(|| panic!("first"));
        let post = std::panic::catch_unwind(|| panic!("post"));
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            finish_checked::<()>(first, post)
        }));
        assert_eq!(result.unwrap_err().downcast_ref::<&str>(), Some(&"first"));
        let post = std::panic::catch_unwind(|| panic!("post"));
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            finish_checked(Ok(Ok(7)), post)
        }));
        assert_eq!(result.unwrap_err().downcast_ref::<&str>(), Some(&"post"));
    }
}
