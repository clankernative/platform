//! One bounded sequence-packet exchange. No FD adoption or raw ancillary API is
//! exposed to a caller. The private birth owner is the only socketpair creator.

use super::handshake::{
    Actor, Direction, Frame, Observation, Protocol, Transcript, Transport, TransportDecision,
};
use super::issuer_costs::HashCosts;
use super::peer_idle::{IdleRequest, PeerChannel};
use super::{RestoredCurrentPeerPort, RestoredPeerSource, RestoredPeerTail};
use crate::security_epoch::native_clock::NativeAcquisition;
use crate::security_epoch::native_enrollment::{
    process::MessageProcess,
    protocol::{self, MAX_PACKET, Packet},
};
use anyhow::{Result, ensure};
use day2_capabilities::Digest;
use rustix::{
    event::{PollFd, PollFlags},
    fd::OwnedFd,
    io::Errno,
    net::{self, AddressFamily, RecvPidfdError, SendFlags, SocketFlags, SocketType},
};
use std::{fs::File, io::IoSliceMut, marker::PhantomData, rc::Rc};

mod protected_restore;
mod scheduled_backup;
pub(super) use scheduled_backup::{
    AdmittedScheduledBackupRequest, PendingBackupSubmit, ScheduledBackupSocketResource,
};
mod serving;
mod storage;
pub(super) use protected_restore::{
    ProtectedRestoreSocketListener, ProtectedRestoreSocketObserver,
};
pub(super) use serving::{ControllerReceipt, ServingListener, ServingSender};
pub(super) use storage::{StorageListener, StorageSender, require_connected};

pub(super) struct Channel {
    socket: Rc<File>,
    refused: Rc<std::cell::Cell<bool>>,
    // None only for the private issuer birth socket and kernel DATA fixtures.
    // Every production enrollment/storage/serving channel installs a transcript.
    transcript: Option<Transcript>,
    // Actual selected-code sender anchors, not role or request permission.
    // Only storage/serving packets install this; enrollment keeps its own path.
    unprivileged_sender: Option<Box<MessageProcess>>,
    local: PhantomData<Rc<()>>,
}

/// Opaque same-socket terminal DATA, prepared entirely while the original is
/// live. No raw byte/FD getter, caller constructor or send operation exists.
pub(in crate::security_epoch::native_enrollment) struct FrozenBackupAppDisposedPacket {
    socket: Rc<File>,
    refused: Rc<std::cell::Cell<bool>>,
    bytes: Vec<u8>,
    delivered: Transcript,
    failure: Option<anyhow::Error>,
}

/// Prepared before terminal removal. Updating the exact actual send cause is
/// allocation-free; the fixed diagnostic never formats foreign error text.
#[derive(Debug)]
struct BackupAppDisposedSendFailure {
    errno: Option<Errno>,
    short: Option<usize>,
}
impl std::fmt::Display for BackupAppDisposedSendFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.errno.is_some() {
            "native_backup_app_disposal_send_io"
        } else if self.short.is_some() {
            "native_backup_app_disposal_send_short"
        } else {
            "native_backup_app_disposal_send_not_completed"
        })
    }
}
impl std::error::Error for BackupAppDisposedSendFailure {}

impl Channel {
    /// Only queued-DATA observation on this retained socket. No packet is
    /// consumed, transcript advanced, role issued or clock acquired while idle.
    pub(in crate::security_epoch::native_enrollment) fn idle_pending(&mut self) -> Result<bool> {
        let result = (|| {
            ensure!(!self.refused.get(), "native_enrollment_channel_refused");
            require_idle_socket_profile(&self.socket)?;
            let mut fds = [PollFd::new(&self.socket, PollFlags::IN | PollFlags::RDHUP)];
            rustix::event::poll(
                &mut fds,
                Some(&rustix::event::Timespec {
                    tv_sec: 0,
                    tv_nsec: 0,
                }),
            )?;
            let flags = fds[0].revents();
            ensure!(
                !flags.intersects(
                    PollFlags::HUP | PollFlags::RDHUP | PollFlags::ERR | PollFlags::NVAL
                ),
                "native_peer_idle_channel_closed"
            );
            Ok(flags.contains(PollFlags::IN))
        })();
        if result.is_err() {
            self.refuse();
        }
        result
    }

    /// The sole fixed restore input owns the real descriptor/cursor. No caller
    /// can supply a descriptor, transcript DATA or a replacement refusal gate.
    /// The outer native transfer loan stays live until the complete core exists.
    pub(super) fn take_restored(
        input: &mut RestoredCurrentPeerPort<'_>,
        stage: &mut super::EnrolledRoleStage<'_>,
        acquisition: &mut NativeAcquisition,
    ) -> Result<Self> {
        let requested: Result<Self> = (|| {
            use anyhow::Context;
            ensure!(
                !input.completed,
                "restore_current_transfer_already_consumed"
            );
            stage.require_current_role()?;
            let same = input
                .same
                .as_mut()
                .context("restore_current_owner_missing")?;
            let original = input
                .original
                .as_mut()
                .context("restore_current_original_missing")?;
            same.meet_current_read_view(stage, original)?;
            original.exchange_current_views(acquisition)?;
            same.meet_current_read_view(stage, acquisition)?;
            let local = stage.storage()?.storage_statement()?;
            ensure!(
                input.local.same_enrollment(&local),
                "restore_current_local_owner_changed"
            );
            let actor = match local.stage.data.role {
                super::NativeRole::AppHost => Actor::App,
                super::NativeRole::EpochController => Actor::Controller,
                super::NativeRole::SecurityShell => anyhow::bail!("restore_current_shell_refused"),
            };
            input
                .transcript
                .as_ref()
                .context("restore_current_cursor_missing")?
                .require_installed_current_data(actor)?;
            let mut channel = Self {
                socket: input
                    .socket
                    .take()
                    .context("restore_current_socket_already_spent")?,
                refused: Rc::clone(&input.channel_refusal),
                transcript: Some(
                    input
                        .transcript
                        .take()
                        .context("restore_current_cursor_already_spent")?,
                ),
                unprivileged_sender: None,
                local: PhantomData,
            };
            channel.check_storage_open(stage, acquisition)?;
            Ok(channel)
        })();
        let checked = stage
            .storage()
            .and_then(|mut storage| storage.check_storage_acquisition(acquisition));
        if requested.is_err() || checked.is_err() {
            input.channel_refusal.set(true);
            if let Some(original) = &input.native_refusal {
                original.refuse();
            }
            if let Some(tail) = &mut input.tail {
                tail.refuse();
            }
            acquisition.refuse();
            stage.refuse_serving();
        }
        let channel = requested?;
        checked?;
        Ok(channel)
    }

    fn receive_unprivileged_sender(
        &mut self,
        packet: net::ReceivedPidfdPacket,
        expected_code: &Digest,
        acquisition: &mut NativeAcquisition,
    ) -> Result<MessageProcess> {
        let costs = HashCosts::disabled();
        let result = (|| {
            ensure!(!self.refused.get(), "native_enrollment_channel_refused");
            if let Some(admitted) = &mut self.unprivileged_sender {
                ensure!(
                    admitted.data().code == *expected_code,
                    "native_enrollment_channel_code_changed"
                );
                MessageProcess::receive_admitted(packet, admitted, acquisition, &costs)
            } else {
                let mut received =
                    MessageProcess::receive(packet, expected_code, acquisition, &costs)?;
                self.unprivileged_sender = Some(Box::new(
                    received.retain_message_anchor(acquisition, &costs)?,
                ));
                Ok(received)
            }
        })();
        if result.is_err() {
            self.refuse();
            acquisition.refuse();
        }
        result
    }

    fn observation(acquisition: &NativeAcquisition) -> Observation {
        let (domain, origin, deadline, now) = acquisition.historical_interval_observation();
        Observation {
            domain,
            origin,
            deadline,
            now,
        }
    }

    /// Closed post-Hello meet for the genuine App-confirmation server path.
    /// This clips an existing request; it cannot capture a new clock, change
    /// origin/domain, rebuild a transcript or bypass the exact cursor checks.
    pub(super) fn narrow_restore_app_confirmation(
        &mut self,
        acquisition: &mut NativeAcquisition,
        ceiling: std::time::Duration,
    ) -> Result<()> {
        let requested = (|| {
            ensure!(!self.refused.get(), "native_enrollment_channel_refused");
            acquisition.remaining()?;
            *acquisition = acquisition.narrow(5, ceiling)?;
            self.transcript
                .as_mut()
                .ok_or_else(|| anyhow::anyhow!("native_handshake_transcript_required"))?
                .narrow_restore_app_confirmation(Self::observation(acquisition))?;
            acquisition.remaining().map(|_| ())
        })();
        if requested.is_err() {
            self.refuse();
            acquisition.refuse();
        }
        requested
    }

    fn begin_packet(
        &mut self,
        direction: Direction,
        frame: Option<Frame>,
        acquisition: &NativeAcquisition,
    ) -> Result<()> {
        if let Some(transcript) = &mut self.transcript {
            if direction == Direction::Send {
                transcript.select_frame(
                    frame.ok_or_else(|| anyhow::anyhow!("native_handshake_packet_kind"))?,
                )?;
            }
            if direction == Direction::Send && transcript.next().map(|(_, next)| next) != frame {
                transcript.refuse();
                anyhow::bail!("native_handshake_send_order");
            }
            transcript.begin(direction, Self::observation(acquisition))?;
        }
        Ok(())
    }

    fn packet_delivered(
        &mut self,
        frame: Option<Frame>,
        acquisition: &NativeAcquisition,
    ) -> Result<()> {
        if let Some(transcript) = &mut self.transcript {
            let frame = frame.ok_or_else(|| anyhow::anyhow!("native_handshake_packet_kind"))?;
            transcript.delivered(frame, Self::observation(acquisition))?;
        }
        Ok(())
    }

    fn transport(
        &mut self,
        transport: Transport,
        events: PollFlags,
        acquisition: &mut NativeAcquisition,
    ) -> Result<()> {
        let decision = match &mut self.transcript {
            Some(transcript) => transcript.transport(transport, Self::observation(acquisition))?,
            None => match transport {
                Transport::WouldBlock => TransportDecision::Wait,
                Transport::Interrupted | Transport::Ready => TransportDecision::Retry,
                Transport::Failed => anyhow::bail!("native_handshake_transport"),
            },
        };
        if decision == TransportDecision::Wait {
            wait(&self.socket, events, acquisition)?;
            if let Some(transcript) = &mut self.transcript {
                transcript.transport(Transport::Ready, Self::observation(acquisition))?;
            }
        }
        Ok(())
    }

    pub(super) fn refuse(&mut self) {
        self.refused.set(true);
        if let Some(transcript) = &mut self.transcript {
            transcript.refuse();
        }
    }

    /// Observe the purpose already checked against the caller's actual signed
    /// stage and acquisition. This selects only a DATA transcript class; no
    /// NativeAcquisition is created, widened or reconstructed here.
    pub(in crate::security_epoch::native_enrollment) fn begin_current_handshake(
        &mut self,
        sequence: u64,
        purpose: super::protocol::StagePurpose,
        acquisition: &mut NativeAcquisition,
    ) -> Result<()> {
        let result = (|| {
            ensure!(!self.refused.get(), "native_handshake_channel_refused");
            self.transcript
                .as_mut()
                .ok_or_else(|| anyhow::anyhow!("native_handshake_transcript_required"))?
                .begin_current(sequence, purpose)
        })();
        if result.is_err() {
            self.refuse();
            acquisition.refuse();
        }
        result
    }

    /// A single nonblocking wakeup on this retained socket. It carries only
    /// untrusted sequence DATA, never an old stage or an action permission.
    /// Any uncertain/partial send is terminal; no retry or replacement occurs.
    pub(super) fn notify_idle(
        &mut self,
        channel: PeerChannel,
        initial: &Digest,
        sequence: u64,
    ) -> Result<()> {
        let result = (|| {
            ensure!(!self.refused.get(), "native_enrollment_channel_refused");
            let bytes = IdleRequest::encode(channel, initial, sequence)?;
            idle_open(&self.socket)?;
            ensure!(
                net::send(
                    &self.socket,
                    &bytes,
                    SendFlags::DONTWAIT | SendFlags::NOSIGNAL
                )? == bytes.len(),
                "native_peer_idle_partial_packet"
            );
            idle_open(&self.socket)
        })();
        if result.is_err() {
            self.refuse();
        }
        result
    }

    /// Receive untrusted wakeup DATA under the caller's real original bounded
    /// acquisition. Kernel ancillary validation still runs. Its descriptor is
    /// deliberately dropped, never attributed to a signer or used as authority;
    /// the subsequent signed Hello retains its own actual sender separately.
    pub(super) fn receive_idle(
        &mut self,
        channel: PeerChannel,
        initial: &Digest,
        sequence: u64,
        acquisition: &mut NativeAcquisition,
    ) -> Result<()> {
        let result = (|| {
            ensure!(!self.refused.get(), "native_enrollment_channel_refused");
            let mut bytes = [0; super::peer_idle::MAX_BYTES];
            loop {
                acquisition.remaining()?;
                idle_open(&self.socket)?;
                match net::recv_pidfd_packet(&self.socket, &mut [IoSliceMut::new(&mut bytes)]) {
                    Ok(packet) => {
                        IdleRequest::require(&bytes[..packet.bytes], channel, initial, sequence)?;
                        drop(packet);
                        break;
                    }
                    Err(RecvPidfdError::Io(Errno::AGAIN)) => {
                        wait(&self.socket, PollFlags::IN, acquisition)?
                    }
                    Err(RecvPidfdError::Io(Errno::INTR)) => continue,
                    Err(error) => return Err(error.into()),
                }
            }
            idle_open(&self.socket)?;
            acquisition.remaining()?;
            Ok(())
        })();
        if result.is_err() {
            self.refuse();
            acquisition.refuse();
        }
        result
    }

    /// Join the actual retained channel/gate to the historical owner. Neither
    /// descriptor numbers nor equal statement DATA substitute for Rc identity.
    pub(super) fn check_restored_source(
        &mut self,
        tail: &mut RestoredPeerTail<'_>,
        local: &super::storage_peer_wire::StageStatement,
        remote: &super::storage_peer_wire::StageStatement,
        binding: &Digest,
        stage: &mut super::EnrolledRoleStage<'_>,
        acquisition: &mut NativeAcquisition,
    ) -> Result<()> {
        let source = RestoredPeerSource {
            socket: &self.socket,
            refusal: &self.refused,
            local,
            remote,
            binding,
        };
        let requested = tail.check_source(&source);
        let checked = self.check_storage_open(stage, acquisition);
        if requested.is_err() || checked.is_err() {
            self.refuse();
            tail.refuse();
            acquisition.refuse();
            stage.refuse_serving();
        }
        requested?;
        checked
    }

    /// Wait only for readiness bytes under the actual saved request. This
    /// neither consumes a packet nor authenticates a grant; receive_storage
    /// performs its own sender/signature checks after the wait.
    pub(super) fn wait_storage_pending(
        &mut self,
        stage: &mut super::EnrolledRoleStage<'_>,
        acquisition: &mut NativeAcquisition,
    ) -> Result<()> {
        let requested = (|| {
            self.check_storage_open(stage, acquisition)?;
            wait(&self.socket, PollFlags::IN, acquisition)
        })();
        let checked = self.check_storage_open(stage, acquisition);
        if requested.is_err() || checked.is_err() {
            self.refuse();
            acquisition.refuse();
            stage.refuse_serving();
        }
        requested?;
        checked
    }

    pub(super) fn connect(acquisition: &mut NativeAcquisition) -> Result<Self> {
        acquisition.remaining()?;
        let socket = net::socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )?;
        configure(&socket)?;
        net::connect(
            &socket,
            &net::SocketAddrUnix::new("/run/day2-native-enrollment/issuer.sock")?,
        )?;
        acquisition.remaining()?;
        Ok(Self {
            socket: Rc::new(File::from(socket)),
            refused: Rc::new(std::cell::Cell::new(false)),
            unprivileged_sender: None,
            transcript: Some(Transcript::new(Protocol::Enrollment, Actor::Client)),
            local: PhantomData,
        })
    }

    pub(super) fn pair(acquisition: &mut NativeAcquisition) -> Result<(Self, OwnedFd)> {
        acquisition.remaining()?;
        let (parent, child) = net::socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )?;
        for fd in [&parent, &child] {
            configure(fd)?;
        }
        acquisition.remaining()?;
        Ok((
            Self {
                socket: Rc::new(File::from(parent)),
                refused: Rc::new(std::cell::Cell::new(false)),
                unprivileged_sender: None,
                transcript: None,
                local: PhantomData,
            },
            child,
        ))
    }

    /// Called only by the fixed issuer entrypoint on its inherited startup
    /// socket. Shape/options are checked again; this alone is no enrollment.
    pub(super) fn startup(acquisition: &mut NativeAcquisition) -> Result<Self> {
        acquisition.remaining()?;
        let fd = rustix::io::fcntl_dupfd_cloexec(rustix::stdio::stdin(), 0)?;
        ensure!(
            net::sockopt::socket_type(&fd)? == SocketType::SEQPACKET
                && net::sockopt::socket_domain(&fd)? == AddressFamily::UNIX,
            "native_enrollment_startup_socket"
        );
        configure(&fd)?;
        acquisition.remaining()?;
        Ok(Self {
            socket: Rc::new(File::from(fd)),
            refused: Rc::new(std::cell::Cell::new(false)),
            unprivileged_sender: None,
            transcript: None,
            local: PhantomData,
        })
    }

    pub(super) fn send(
        &mut self,
        packet: &Packet,
        acquisition: &mut NativeAcquisition,
    ) -> Result<()> {
        let result = (|| {
            ensure!(!self.refused.get(), "native_enrollment_channel_refused");
            let bytes = serde_json::to_vec(packet)?;
            ensure!(
                !bytes.is_empty() && bytes.len() <= MAX_PACKET,
                "native_enrollment_packet_bound"
            );
            self.begin_packet(Direction::Send, packet.frame(), acquisition)?;
            loop {
                acquisition.remaining()?;
                match net::send(
                    &self.socket,
                    &bytes,
                    SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
                ) {
                    Ok(count) => {
                        ensure!(count == bytes.len(), "native_enrollment_partial_packet");
                        break;
                    }
                    Err(Errno::AGAIN) => {
                        self.transport(Transport::WouldBlock, PollFlags::OUT, acquisition)?;
                    }
                    Err(Errno::INTR) => {
                        self.transport(Transport::Interrupted, PollFlags::OUT, acquisition)?
                    }
                    Err(error) => return Err(error.into()),
                }
            }
            acquisition.remaining()?;
            self.packet_delivered(packet.frame(), acquisition)?;
            Ok(())
        })();
        if result.is_err() {
            self.refuse();
            acquisition.refuse();
        }
        result
    }

    pub(super) fn receive(
        &mut self,
        expected_code: &Digest,
        acquisition: &mut NativeAcquisition,
        costs: &HashCosts,
    ) -> Result<(Packet, MessageProcess)> {
        // Ordinary exact-code behavior is unchanged; role selection belongs
        // only to the fixed issuer attempt below.
        let result = (|| {
            let (packet, received) = self.receive_kernel(acquisition)?;
            let process = MessageProcess::receive(received, expected_code, acquisition, costs)?;
            acquisition.remaining()?;
            self.packet_delivered(packet.frame(), acquisition)?;
            Ok((packet, process))
        })();
        if result.is_err() {
            self.refuse();
            acquisition.refuse();
        }
        result
    }

    pub(super) fn receive_role_into(
        &mut self,
        policy: &super::policy::EnrollmentPolicy,
        attempt: &mut super::service::IssuerConnectionAttempt,
        acquisition: &mut NativeAcquisition,
        costs: &HashCosts,
    ) -> Result<()> {
        let requested = (|| {
            attempt.begin_hello(&self.socket, acquisition)?;
            ensure!(!self.refused.get(), "native_enrollment_channel_refused");
            let mut bytes = [0_u8; MAX_PACKET];
            acquisition.remaining()?;
            self.begin_packet(Direction::Receive, None, acquisition)?;
            // The pinned receiver may return Io after consumption. One wait,
            // one receive: every error is terminal, including AGAIN/INTR.
            wait(&self.socket, PollFlags::IN, acquisition)?;
            acquisition.remaining()?;
            let received =
                net::recv_pidfd_packet(&self.socket, &mut [IoSliceMut::new(&mut bytes)])?;
            let count = received.bytes;
            attempt.retain_hello(received);
            let frame = attempt.admit_received_hello(
                &bytes[..count],
                policy,
                &self.socket,
                acquisition,
                costs,
            )?;
            acquisition.remaining()?;
            self.packet_delivered(frame, acquisition)?;
            Ok(())
        })();
        if requested.is_err() {
            self.refuse();
            acquisition.refuse();
        }
        requested
    }

    pub(super) fn post_issuer_resource(&self) -> Result<()> {
        ensure!(!self.refused.get(), "native_enrollment_channel_refused");
        // Terminal publication already completed the transcript. Keep the
        // retained descriptor/profile; do not add a post-grant peer-HUP wait.
        require_idle_socket_profile(&self.socket)
    }

    pub(super) fn receive_issuer(
        &mut self,
        acquisition: &mut NativeAcquisition,
    ) -> Result<(Packet, super::issuer_peer::IssuerReceipt)> {
        let result = (|| {
            let (packet, received) = {
                let _profile = crate::security_epoch::self_check_profile::enter(
                    crate::security_epoch::self_check_profile::Category::IssuerTransport,
                );
                self.receive_kernel(acquisition)?
            };
            let receipt = super::issuer_peer::IssuerReceipt::receive(received, acquisition)?;
            self.packet_delivered(packet.frame(), acquisition)?;
            Ok((packet, receipt))
        })();
        if result.is_err() {
            self.refuse();
            acquisition.refuse();
        }
        result
    }

    /// The only rights-bearing enrollment step. The old strict receive path
    /// is unchanged and still rejects all SCM_RIGHTS. Arity is selected here,
    /// never by an untrusted payload or a general caller option.
    pub(super) fn receive_backup_anchors_into(
        &mut self,
        attempt: &mut super::service::IssuerConnectionAttempt,
        code: &Digest,
        acquisition: &mut NativeAcquisition,
        costs: &HashCosts,
    ) -> Result<()> {
        let requested = (|| {
            attempt.begin_backup(&self.socket, acquisition)?;
            ensure!(!self.refused.get(), "native_enrollment_channel_refused");
            let mut bytes = [0_u8; MAX_PACKET];
            acquisition.remaining()?;
            self.begin_packet(Direction::Receive, None, acquisition)?;
            wait(&self.socket, PollFlags::IN, acquisition)?;
            acquisition.remaining()?;
            let received = net::recv_pidfd_rights_packet(
                &self.socket,
                &mut [IoSliceMut::new(&mut bytes)],
                net::PidfdRightsCount::Two,
            )?;
            let count = received.packet.bytes;
            attempt.retain_backup(received);
            let frame = attempt.admit_received_backup(
                &bytes[..count],
                code,
                &self.socket,
                acquisition,
                costs,
            )?;
            self.packet_delivered(frame, acquisition)?;
            Ok(())
        })();
        if requested.is_err() {
            self.refuse();
            acquisition.refuse();
        }
        requested
    }

    fn receive_kernel(
        &mut self,
        acquisition: &mut NativeAcquisition,
    ) -> Result<(Packet, net::ReceivedPidfdPacket)> {
        let result = (|| {
            ensure!(!self.refused.get(), "native_enrollment_channel_refused");
            let mut bytes = [0_u8; MAX_PACKET];
            acquisition.remaining()?;
            self.begin_packet(Direction::Receive, None, acquisition)?;
            let received = loop {
                acquisition.remaining()?;
                match net::recv_pidfd_packet(&self.socket, &mut [IoSliceMut::new(&mut bytes)]) {
                    Ok(packet) => break packet,
                    Err(RecvPidfdError::Io(Errno::AGAIN)) => {
                        self.transport(Transport::WouldBlock, PollFlags::IN, acquisition)?;
                    }
                    Err(RecvPidfdError::Io(Errno::INTR)) => {
                        self.transport(Transport::Interrupted, PollFlags::IN, acquisition)?
                    }
                    Err(error) => return Err(error.into()),
                }
            };
            let packet = protocol::decode(&bytes[..received.bytes])?;
            acquisition.remaining()?;
            Ok((packet, received))
        })();
        if result.is_err() {
            self.refuse();
            acquisition.refuse();
        }
        result
    }
}

fn require_idle_socket_profile(socket: &File) -> Result<()> {
    ensure!(
        rustix::io::fcntl_getfd(socket)?.contains(rustix::io::FdFlags::CLOEXEC)
            && net::sockopt::socket_type(socket)? == SocketType::SEQPACKET
            && net::sockopt::socket_domain(socket)? == AddressFamily::UNIX,
        "native_peer_idle_socket_profile"
    );
    Ok(())
}

fn idle_open(socket: &File) -> Result<()> {
    require_idle_socket_profile(socket)?;
    let mut fds = [PollFd::new(socket, PollFlags::RDHUP)];
    let zero = rustix::event::Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    rustix::event::poll(&mut fds, Some(&zero))?;
    ensure!(
        !fds[0]
            .revents()
            .intersects(PollFlags::HUP | PollFlags::RDHUP | PollFlags::ERR | PollFlags::NVAL),
        "native_peer_idle_channel_closed"
    );
    Ok(())
}

pub(super) struct Listener {
    socket: File,
}

impl Listener {
    pub(super) fn create(acquisition: &mut NativeAcquisition) -> Result<(Self, OwnedFd)> {
        acquisition.remaining()?;
        let socket = net::socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )?;
        configure(&socket)?;
        net::bind(
            &socket,
            &net::SocketAddrUnix::new("/run/day2-native-enrollment/issuer.sock")?,
        )?;
        std::fs::set_permissions(
            "/run/day2-native-enrollment/issuer.sock",
            std::os::unix::fs::PermissionsExt::from_mode(0o666),
        )?;
        net::listen(&socket, 128)?;
        acquisition.remaining()?;
        let child = socket.try_clone()?;
        Ok((
            Self {
                socket: File::from(socket),
            },
            child,
        ))
    }

    pub(super) fn startup(acquisition: &mut NativeAcquisition) -> Result<Self> {
        acquisition.remaining()?;
        let socket = rustix::io::fcntl_dupfd_cloexec(rustix::stdio::stdout(), 0)?;
        ensure!(
            net::sockopt::socket_type(&socket)? == SocketType::SEQPACKET
                && net::sockopt::socket_domain(&socket)? == AddressFamily::UNIX
                && net::sockopt::socket_acceptconn(&socket)?,
            "native_enrollment_listener_profile"
        );
        configure(&socket)?;
        acquisition.remaining()?;
        Ok(Self {
            socket: File::from(socket),
        })
    }

    /// Waiting for a new request grants no authority. Its original acquisition
    /// starts before accept, nonce creation and all request observations.
    pub(super) fn next(&self) -> Result<(Channel, NativeAcquisition)> {
        loop {
            let mut fds = [PollFd::new(&self.socket, PollFlags::IN)];
            match rustix::event::poll(&mut fds, None) {
                Ok(_) => ensure!(
                    fds[0].revents() == PollFlags::IN,
                    "native_enrollment_listener_closed"
                ),
                Err(Errno::INTR) => continue,
                Err(error) => return Err(error.into()),
            }
            let mut acquisition = NativeAcquisition::begin(5)?;
            let socket =
                net::accept_with(&self.socket, SocketFlags::CLOEXEC | SocketFlags::NONBLOCK)?;
            configure(&socket)?;
            acquisition.remaining()?;
            return Ok((
                Channel {
                    socket: Rc::new(File::from(socket)),
                    refused: Rc::new(std::cell::Cell::new(false)),
                    unprivileged_sender: None,
                    transcript: Some(Transcript::new(Protocol::Enrollment, Actor::Issuer)),
                    local: PhantomData,
                },
                acquisition,
            ));
        }
    }
}

use std::os::fd::AsFd;

pub(super) fn configure(fd: &impl AsFd) -> Result<()> {
    net::sockopt::set_socket_passcred(fd, true)?;
    // Probe the real kernel. No kernel-version assumption or weaker fallback.
    net::sockopt::set_socket_passpidfd(fd, true)?;
    Ok(())
}

pub(super) fn wait(
    fd: &File,
    events: PollFlags,
    acquisition: &mut NativeAcquisition,
) -> Result<()> {
    use super::handshake::{PollObservation, poll_decision};
    loop {
        let timeout = rustix::event::Timespec::try_from(acquisition.remaining()?)?;
        let mut fds = [PollFd::new(fd, events)];
        let observed = {
            let _profile = crate::security_epoch::self_check_profile::packet_wait();
            rustix::event::poll(&mut fds, Some(&timeout))
        };
        let observation = match observed {
            Ok(0) => PollObservation::Timeout,
            Ok(1) if fds[0].revents() == events => PollObservation::Ready,
            Ok(_) => PollObservation::UnexpectedEvents,
            Err(Errno::INTR) => PollObservation::Interrupted,
            Err(error) => return Err(error.into()),
        };
        match poll_decision(observation)? {
            TransportDecision::Wait => continue,
            TransportDecision::Retry => break,
        }
    }
    acquisition.remaining()?;
    Ok(())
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
    assert_not_impl!(FrozenBackupAppDisposedPacket, Clone);
    assert_not_impl!(FrozenBackupAppDisposedPacket, Copy);
    assert_not_impl!(FrozenBackupAppDisposedPacket, Default);
    assert_not_impl!(FrozenBackupAppDisposedPacket, std::fmt::Debug);
    assert_not_impl!(FrozenBackupAppDisposedPacket, Send);
    assert_not_impl!(FrozenBackupAppDisposedPacket, Sync);
    assert_not_impl!(FrozenBackupAppDisposedPacket, std::ops::Deref);
    assert_not_impl!(FrozenBackupAppDisposedPacket, std::os::fd::AsFd);
    assert_not_impl!(FrozenBackupAppDisposedPacket, std::os::fd::AsRawFd);
    assert_not_impl!(FrozenBackupAppDisposedPacket, std::os::fd::IntoRawFd);
    assert_not_impl!(FrozenBackupAppDisposedPacket, AsRef<std::fs::File>);
    assert_not_impl!(FrozenBackupAppDisposedPacket, serde::Serialize);
    assert_not_impl!(FrozenBackupAppDisposedPacket, serde::Deserialize<'static>);
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    fn data_channel(kind: SocketType) -> Result<(Channel, OwnedFd)> {
        // Raw socket DATA only. No acquisition, enrolled role, sender anchor,
        // admitted peer, original or protocol transcript is fabricated.
        let (left, right) = net::socketpair(
            AddressFamily::UNIX,
            kind,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )?;
        Ok((
            Channel {
                socket: Rc::new(File::from(left)),
                refused: Rc::new(std::cell::Cell::new(false)),
                transcript: None,
                unprivileged_sender: None,
                local: PhantomData,
            },
            right,
        ))
    }

    fn terminal_data_packet(channel: &Channel, bytes: &[u8]) -> FrozenBackupAppDisposedPacket {
        // Transport DATA fixture only: NOT an authenticated Source, native
        // original, role, first holder, retirement or disposal permission.
        FrozenBackupAppDisposedPacket {
            socket: Rc::clone(&channel.socket),
            refused: Rc::clone(&channel.refused),
            bytes: bytes.to_vec(),
            delivered: Transcript::new(Protocol::InitialStorage, Actor::App),
            failure: Some(anyhow::Error::new(BackupAppDisposedSendFailure {
                errno: None,
                short: None,
            })),
        }
    }

    #[test]
    fn actual_terminal_single_send_publishes_cursor_only_after_the_whole_kernel_packet()
    -> Result<()> {
        let (mut channel, peer) = data_channel(SocketType::SEQPACKET)?;
        let payload = b"terminal packet component DATA";
        let packet = terminal_data_packet(&channel, payload);
        channel.send_frozen_backup_app_disposed(packet)?;
        assert!(!channel.refused.get());
        assert!(
            channel
                .transcript
                .as_ref()
                .and_then(Transcript::next)
                .is_some_and(|(_, frame)| frame.protocol == Protocol::InitialStorage)
        );
        let mut peer = File::from(peer);
        let mut bytes = [0_u8; 128];
        let count = std::io::Read::read(&mut peer, &mut bytes)?;
        assert_eq!(&bytes[..count], payload);
        assert_eq!(
            std::io::Read::read(&mut peer, &mut bytes)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::WouldBlock
        );
        Ok(())
    }

    #[test]
    fn actual_terminal_closed_peer_preserves_the_actual_errno_and_never_publishes_cursor()
    -> Result<()> {
        let (mut channel, peer) = data_channel(SocketType::SEQPACKET)?;
        let packet = terminal_data_packet(&channel, b"closed peer component DATA");
        drop(peer);
        let error = channel.send_frozen_backup_app_disposed(packet).unwrap_err();
        let actual = error
            .downcast_ref::<BackupAppDisposedSendFailure>()
            .unwrap();
        assert!(actual.errno.is_some() && actual.short.is_none());
        assert!(channel.refused.get() && channel.transcript.is_none());
        Ok(())
    }

    #[test]
    fn actual_terminal_full_queue_does_not_wait_retry_or_publish_a_cursor() -> Result<()> {
        let (mut channel, _peer) = data_channel(SocketType::SEQPACKET)?;
        let payload = [0x5a_u8; MAX_PACKET];
        let mut full = false;
        // Bounded setup fills this real local socket only. The actual method
        // below receives the same whole packet size and gets ONE attempt.
        for _ in 0..4096 {
            match net::send(
                &channel.socket,
                &payload,
                SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
            ) {
                Ok(count) => assert_eq!(count, payload.len()),
                Err(Errno::WOULDBLOCK) => {
                    full = true;
                    break;
                }
                Err(error) => return Err(error.into()),
            }
        }
        ensure!(full, "terminal fixture queue did not fill");
        let packet = terminal_data_packet(&channel, &payload);
        let error = channel.send_frozen_backup_app_disposed(packet).unwrap_err();
        let actual = error
            .downcast_ref::<BackupAppDisposedSendFailure>()
            .unwrap();
        assert!(actual.errno == Some(Errno::WOULDBLOCK) && actual.short.is_none());
        assert!(channel.refused.get() && channel.transcript.is_none());
        Ok(())
    }

    #[test]
    fn idle_data_probe_never_consumes_a_packet_and_buffered_death_is_terminal() -> Result<()> {
        let (mut channel, sender) = data_channel(SocketType::SEQPACKET)?;
        assert!(!channel.idle_pending()?);
        assert_eq!(
            net::send(
                &sender,
                b"readiness DATA",
                SendFlags::DONTWAIT | SendFlags::NOSIGNAL
            )?,
            14
        );
        assert!(channel.idle_pending()?);
        assert!(channel.idle_pending()?);
        drop(sender);
        // Queued bytes must not mask peer death, and a later probe cannot
        // clear the actual channel's negative state.
        assert!(channel.idle_pending().is_err());
        assert!(channel.refused.get());
        assert!(channel.idle_pending().is_err());
        Ok(())
    }

    #[test]
    fn idle_data_probe_refuses_wrong_socket_and_cannot_repair_lost_cloexec() -> Result<()> {
        let (mut wrong, _sender) = data_channel(SocketType::DGRAM)?;
        assert!(wrong.idle_pending().is_err());
        assert!(wrong.refused.get());
        let (mut channel, _sender) = data_channel(SocketType::SEQPACKET)?;
        assert!(!channel.idle_pending()?);
        rustix::io::fcntl_setfd(channel.socket.as_ref(), rustix::io::FdFlags::empty())?;
        assert!(channel.idle_pending().is_err());
        rustix::io::fcntl_setfd(channel.socket.as_ref(), rustix::io::FdFlags::CLOEXEC)?;
        assert!(channel.idle_pending().is_err());
        assert!(channel.refused.get());
        Ok(())
    }

    fn idle_channels(acquisition: &mut NativeAcquisition) -> (Channel, Channel) {
        // Socket DATA controls only: no enrolled role, file or serving owner.
        let (left, right) = Channel::pair(acquisition).unwrap();
        (
            left,
            Channel {
                socket: Rc::new(File::from(right)),
                refused: Rc::new(std::cell::Cell::new(false)),
                unprivileged_sender: None,
                transcript: None,
                local: PhantomData,
            },
        )
    }

    #[test]
    fn retained_socket_is_the_same_descriptor_and_refusal_survives_all_references() -> Result<()> {
        use std::os::fd::AsRawFd;
        let mut acquisition = NativeAcquisition::begin(5)?;
        let (mut left, right) = idle_channels(&mut acquisition);
        let socket = Rc::clone(&left.socket);
        let refusal = Rc::clone(&left.refused);
        let descriptor = left.socket.as_raw_fd();
        assert_eq!(socket.as_raw_fd(), descriptor);
        assert!(Rc::ptr_eq(&socket, &left.socket));
        left.refuse();
        assert!(refusal.get());
        // Kernel socket DATA only, already refused. This is no native role,
        // admitted peer, storage owner or production continuation factory.
        let mut refused_alias = Channel {
            socket: Rc::clone(&socket),
            refused: Rc::clone(&refusal),
            transcript: None,
            unprivileged_sender: None,
            local: PhantomData,
        };
        assert!(refused_alias.idle_pending().is_err());
        drop(left);
        assert_eq!(refused_alias.socket.as_raw_fd(), descriptor);
        assert!(refused_alias.idle_pending().is_err());
        drop(refused_alias);
        assert!(refusal.get());
        let mut poll = [PollFd::new(
            right.socket.as_ref(),
            PollFlags::IN | PollFlags::RDHUP,
        )];
        rustix::event::poll(
            &mut poll,
            Some(&rustix::time::Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            }),
        )?;
        assert!(
            !poll[0]
                .revents()
                .intersects(PollFlags::HUP | PollFlags::RDHUP)
        );
        drop(socket);
        let mut poll = [PollFd::new(
            right.socket.as_ref(),
            PollFlags::IN | PollFlags::RDHUP,
        )];
        rustix::event::poll(
            &mut poll,
            Some(&rustix::time::Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            }),
        )?;
        assert!(
            poll[0]
                .revents()
                .intersects(PollFlags::HUP | PollFlags::RDHUP)
        );
        assert!(refusal.get());
        Ok(())
    }

    fn sender_packet(
        channel: &Channel,
        acquisition: &mut NativeAcquisition,
    ) -> Result<net::ReceivedPidfdPacket> {
        // Actual packet/FD adapter only, never an enrolled role or peer owner.
        wait(&channel.socket, PollFlags::IN, acquisition)?;
        let mut bytes = [0_u8; MAX_PACKET];
        Ok(net::recv_pidfd_packet(
            &channel.socket,
            &mut [IoSliceMut::new(&mut bytes)],
        )?)
    }

    #[test]
    fn admitted_channel_checks_two_later_packet_senders_without_another_scan() -> Result<()> {
        use crate::security_epoch::self_check_profile;
        let code = Digest::new(&std::fs::read("/proc/self/exe")?);
        let mut setup = NativeAcquisition::begin(5)?;
        let (mut channel, sender) = Channel::pair(&mut setup)?;
        for index in 0..3 {
            let mut request = NativeAcquisition::begin(5)?;
            net::send(&sender, b"public sender fixture", SendFlags::NOSIGNAL)?;
            let packet = sender_packet(&channel, &mut request)?;
            let (received, profile) = self_check_profile::sample_current(|| {
                channel.receive_unprivileged_sender(packet, &code, &mut request)
            });
            let mut received = received?;
            assert_eq!(received.data().process, std::process::id());
            assert_eq!(
                profile.unwrap().profile.rows[1].0,
                Some(u32::from(index == 0))
            );
            received.check_identity(&mut request, &HashCosts::disabled())?;
        }
        assert!(channel.unprivileged_sender.is_some());
        Ok(())
    }

    #[test]
    fn transferred_channel_cannot_borrow_its_original_senders_admission() -> Result<()> {
        let code = Digest::new(&std::fs::read("/proc/self/exe")?);
        let mut setup = NativeAcquisition::begin(5)?;
        let (mut channel, sender) = Channel::pair(&mut setup)?;
        net::send(&sender, b"first actual sender", SendFlags::NOSIGNAL)?;
        let packet = sender_packet(&channel, &mut setup)?;
        channel.receive_unprivileged_sender(packet, &code, &mut setup)?;
        let _child = ChildOwner(
            Command::new(std::env::current_exe()?)
                .args([
                    "--exact",
                    "security_epoch::native_enrollment::channel::tests::packet_child",
                    "--ignored",
                    "--nocapture",
                ])
                .env("DAY2_NATIVE_ENROLLMENT_TEST_CHILD", "1")
                .stdin(Stdio::from(sender))
                .stdout(Stdio::null())
                .stderr(Stdio::inherit())
                .spawn()?,
        );
        let mut request = NativeAcquisition::begin(5)?;
        let packet = sender_packet(&channel, &mut request)?;
        let received = channel.receive_unprivileged_sender(packet, &code, &mut request);
        assert!(
            matches!(received, Err(ref error) if error.to_string() == "native_enrollment_packet_actor_changed")
        );
        assert!(channel.refused.get());
        assert!(request.remaining().is_err());
        // A valid packet from the original process and a fresh interval cannot
        // revive this SAME refused channel after the caught transfer failure.
        let mut later = NativeAcquisition::begin(5)?;
        let (other, original_sender) = Channel::pair(&mut later)?;
        net::send(
            &original_sender,
            b"original process again",
            SendFlags::NOSIGNAL,
        )?;
        let packet = sender_packet(&other, &mut later)?;
        assert!(
            channel
                .receive_unprivileged_sender(packet, &code, &mut later)
                .is_err()
        );
        assert!(later.remaining().is_err());
        Ok(())
    }

    #[test]
    fn actual_idle_notification_round_trips_without_becoming_an_authenticated_message() {
        let mut acquisition = NativeAcquisition::begin(5).unwrap();
        let (mut left, mut right) = idle_channels(&mut acquisition);
        let initial = Digest::new(b"retained peer data");
        left.notify_idle(PeerChannel::Storage, &initial, 1).unwrap();
        right
            .receive_idle(PeerChannel::Storage, &initial, 1, &mut acquisition)
            .unwrap();
        let bytes = IdleRequest::encode(PeerChannel::Storage, &initial, 1).unwrap();
        assert!(super::super::storage_peer_wire::decode(&bytes).is_err());
        assert!(super::super::serving_peer_wire::decode(&bytes).is_err());
    }

    #[test]
    fn consumed_foreign_idle_sequence_permanently_refuses_the_actual_channel() {
        let mut acquisition = NativeAcquisition::begin(5).unwrap();
        let (mut left, mut right) = idle_channels(&mut acquisition);
        let initial = Digest::new(b"retained peer data");
        left.notify_idle(PeerChannel::Serving, &initial, 1).unwrap();
        assert!(
            right
                .receive_idle(PeerChannel::Serving, &initial, 2, &mut acquisition)
                .is_err()
        );
        let mut later = NativeAcquisition::begin(5).unwrap();
        assert!(
            right
                .receive_idle(PeerChannel::Serving, &initial, 1, &mut later)
                .is_err()
        );
        assert!(later.remaining().is_err());
    }

    #[test]
    fn buffered_idle_notification_cannot_survive_peer_close_or_a_fresh_clock() {
        let mut acquisition = NativeAcquisition::begin(5).unwrap();
        let (mut left, mut right) = idle_channels(&mut acquisition);
        let initial = Digest::new(b"retained peer data");
        left.notify_idle(PeerChannel::Storage, &initial, 1).unwrap();
        drop(left);
        assert!(
            right
                .receive_idle(PeerChannel::Storage, &initial, 1, &mut acquisition)
                .is_err()
        );
        let mut later = NativeAcquisition::begin(5).unwrap();
        assert!(
            right
                .receive_idle(PeerChannel::Storage, &initial, 1, &mut later)
                .is_err()
        );
        assert!(later.remaining().is_err());
    }

    #[test]
    fn a_failed_idle_send_cannot_notify_again() {
        let mut acquisition = NativeAcquisition::begin(5).unwrap();
        let (mut left, right) = idle_channels(&mut acquisition);
        drop(right);
        let initial = Digest::new(b"retained peer data");
        assert!(left.notify_idle(PeerChannel::Storage, &initial, 1).is_err());
        assert!(left.notify_idle(PeerChannel::Storage, &initial, 2).is_err());
        assert!(left.refused.get());
    }

    struct ChildOwner(std::process::Child);

    impl Drop for ChildOwner {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    #[ignore = "subprocess helper invoked by retained_process_handle_follows_actual_sender_not_connection_creator"]
    fn packet_child() {
        assert!(std::env::var_os("DAY2_NATIVE_ENROLLMENT_TEST_CHILD").is_some());
        let mut acquisition = NativeAcquisition::begin(5).unwrap();
        let mut channel = Channel::startup(&mut acquisition).unwrap();
        channel
            .send(
                &Packet::BirthChallenge {
                    policy: Digest::new(b"test-only"),
                    nonce: Digest::new(b"native-packet"),
                },
                &mut acquisition,
            )
            .unwrap();
        loop {
            std::thread::park();
        }
    }

    #[test]
    fn retained_process_handle_follows_actual_sender_not_connection_creator() {
        let code = Digest::new(&std::fs::read("/proc/self/exe").unwrap());
        let mut acquisition = NativeAcquisition::begin(5).unwrap();
        let (mut channel, child_socket) = Channel::pair(&mut acquisition).unwrap();
        let connection_creator = nix::sys::socket::getsockopt(
            &channel.socket,
            nix::sys::socket::sockopt::PeerCredentials,
        )
        .unwrap()
        .pid();
        assert_eq!(connection_creator as u32, std::process::id());
        let mut child = ChildOwner(
            Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "security_epoch::native_enrollment::channel::tests::packet_child",
                    "--ignored",
                    "--nocapture",
                ])
                .env("DAY2_NATIVE_ENROLLMENT_TEST_CHILD", "1")
                .stdin(Stdio::from(child_socket))
                .stdout(Stdio::null())
                .stderr(Stdio::inherit())
                .spawn()
                .unwrap(),
        );
        let (packet, mut process) = channel
            .receive(&code, &mut acquisition, &HashCosts::disabled())
            .unwrap();
        assert!(matches!(packet, Packet::BirthChallenge { .. }));
        assert_eq!(process.data().process, child.0.id());
        assert_ne!(process.data().process, connection_creator as u32);
        process
            .check_identity(&mut acquisition, &HashCosts::disabled())
            .unwrap();
        child.0.kill().unwrap();
        child.0.wait().unwrap();
        assert!(
            process
                .check_identity(&mut acquisition, &HashCosts::disabled())
                .is_err()
        );
        let mut later = NativeAcquisition::begin(5).unwrap();
        assert!(
            process
                .check_identity(&mut later, &HashCosts::disabled())
                .is_err()
        );
    }

    #[test]
    fn queued_startup_packet_with_closed_peer_refuses_wait_while_sender_is_live() {
        let mut acquisition = NativeAcquisition::begin(5).unwrap();
        let (channel, sender) = Channel::pair(&mut acquisition).unwrap();
        let packet = Packet::BirthChallenge {
            policy: Digest::new(b"test-only"),
            nonce: Digest::new(b"native-startup"),
        };
        net::send(
            &sender,
            &serde_json::to_vec(&packet).unwrap(),
            SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
        )
        .unwrap();
        // Closing the socket is distinct from the sender process exiting.
        // The startup owner must retain its endpoint after publishing a grant.
        drop(sender);
        let error = wait(&channel.socket, PollFlags::IN, &mut acquisition).unwrap_err();
        assert_eq!(
            error.to_string(),
            "native_enrollment_socket_unexpected_events"
        );
        let self_pidfd = rustix::process::pidfd_open(
            rustix::process::getpid(),
            rustix::process::PidfdFlags::empty(),
        )
        .unwrap();
        crate::security_epoch::native_enrollment::process::live(
            &File::from(self_pidfd),
            &mut acquisition,
        )
        .unwrap();
    }

    #[test]
    fn no_packet_reports_poll_timeout_and_a_later_clock_cannot_revive_the_channel() {
        let mut acquisition = NativeAcquisition::begin(5).unwrap();
        let (mut channel, _sender) = Channel::pair(&mut acquisition).unwrap();
        let code = Digest::new(b"no packet must reach executable admission");
        let Err(error) = channel.receive(&code, &mut acquisition, &HashCosts::disabled()) else {
            panic!("a quiet socket must not supply a packet")
        };
        assert_eq!(error.to_string(), "native_enrollment_socket_poll_timeout");
        let mut later = NativeAcquisition::begin(5).unwrap();
        let Err(error) = channel.receive(&code, &mut later, &HashCosts::disabled()) else {
            panic!("a later clock must not revive the refused channel")
        };
        assert_eq!(error.to_string(), "native_enrollment_channel_refused");
    }

    #[test]
    fn truncation_consumes_the_packet_and_permanently_refuses_the_channel() {
        let mut acquisition = NativeAcquisition::begin(5).unwrap();
        let (mut channel, sender) = Channel::pair(&mut acquisition).unwrap();
        net::send(
            &sender,
            &vec![b'x'; MAX_PACKET + 1],
            SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
        )
        .unwrap();
        assert!(
            channel
                .receive(
                    &Digest::new(b"not-a-code-proof"),
                    &mut acquisition,
                    &HashCosts::disabled()
                )
                .is_err()
        );
        let mut later = NativeAcquisition::begin(5).unwrap();
        let error = channel
            .receive(
                &Digest::new(b"anything"),
                &mut later,
                &HashCosts::disabled(),
            )
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("channel_refused"));
        assert!(later.remaining().is_err());
    }
}
