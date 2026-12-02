//! Whole issuer request custody and the fixed courier endpoint. The ordinary
//! role protocol remains shared; the courier stops before any ready/CREATE/
//! recipient/forwarding result. No descriptor or authority getter is exposed.

use super::super::issuer_ingress::{LoopControl, Purpose, finish_request};
use super::super::{
    birth::IssuerOwner,
    issuer_costs::{Costs, Operation, Outcome, Recorder, Subject},
    protocol::{PidfsComparisonData, backup_handoff},
    service::{self, IssuerConnectionAttempt, IssuerState},
};
use super::{Channel, configure, wait};
use crate::security_epoch::{
    native_clock::NativeAcquisition,
    native_enrollment::process::{backup_anchor::PendingJobSender, pidfs_data},
};
use anyhow::{Context, Result, ensure};
use rustix::event::{PollFd, PollFlags};
use rustix::fs::{self, AtFlags, Mode, OFlags, ResolveFlags, StatxFlags};
use rustix::net::{self, AddressFamily, SocketFlags, SocketType};
use std::{fs::File, marker::PhantomData, path::Path, rc::Rc};
use std::{io::IoSliceMut, os::fd::AsFd};

/// NotEntered is a negative observation, never a successful actor post.
enum CourierPost {
    NotEntered,
    Checked,
}

/// The one request borrows the actual whole issuer. No caller can substitute
/// its key, parent, policy, physical ingress or saved clock between operations.
pub(in crate::security_epoch::native_enrollment) struct IssuerRequestRoot<'issuer> {
    issuer: &'issuer mut IssuerOwner,
    purpose: Option<Purpose>,
    original: Option<NativeAcquisition>,
    accepted_file: Option<File>,
    accepted: Option<Rc<File>>,
    channel: Option<Channel>,
    native: IssuerConnectionAttempt,
    courier: CourierAttempt,
}

struct CourierAttempt {
    greeting_attempted: bool,
    greeting_receive: net::PidfdReceiveAttempt,
    greeting_packet: Option<net::ReceivedPidfdTransferPacket>,
    greeting_wire: [u8; backup_handoff::MAX_DATA_BYTES],
    greeting: Option<backup_handoff::CourierRequestData>,
    greeting_pidfs: Option<PidfsComparisonData>,
    greeting_sender: Option<PendingJobSender>,
    capture_attempted: bool,
    capture_receive: net::PidfdReceiveAttempt,
    capture_packet: Option<net::ReceivedPidfdTransferPacket>,
    // Reserved custody only. The unavailable ready producer cannot enter a
    // FourRights wait or inspect private image/page inputs in this component.
    _capture_wire: [u8; backup_handoff::MAX_DATA_BYTES],
    capture_sender: Option<PendingJobSender>,
}

impl CourierAttempt {
    fn empty() -> Self {
        Self {
            greeting_attempted: false,
            greeting_receive: net::PidfdReceiveAttempt::new(),
            greeting_packet: None,
            greeting_wire: [0; backup_handoff::MAX_DATA_BYTES],
            greeting: None,
            greeting_pidfs: None,
            greeting_sender: None,
            capture_attempted: false,
            capture_receive: net::PidfdReceiveAttempt::new(),
            capture_packet: None,
            _capture_wire: [0; backup_handoff::MAX_DATA_BYTES],
            capture_sender: None,
        }
    }

    fn refuse(&mut self) {
        self.greeting_receive.refuse();
        self.capture_receive.refuse();
        if let Some(sender) = &mut self.greeting_sender {
            sender.refuse();
        }
        if let Some(sender) = &mut self.capture_sender {
            sender.refuse();
        }
    }
}

impl<'issuer> IssuerRequestRoot<'issuer> {
    pub(in crate::security_epoch::native_enrollment) fn capture(
        issuer: &'issuer mut IssuerOwner,
    ) -> Self {
        Self {
            issuer,
            purpose: None,
            original: None,
            accepted_file: None,
            accepted: None,
            channel: None,
            native: IssuerConnectionAttempt::empty(),
            courier: CourierAttempt::empty(),
        }
    }

    fn wait_select(&mut self) -> Result<Purpose> {
        loop {
            let (enrollment, courier) = if let Some(courier) = &self.issuer.courier {
                ensure!(
                    courier.state == Setup::Ready,
                    "native_issuer_courier_listener_unready"
                );
                let courier = courier
                    .socket
                    .as_ref()
                    .context("backup_issuer_socket_missing")?;
                let mut fds = [
                    PollFd::new(&self.issuer.listener.socket, PollFlags::IN),
                    PollFd::new(courier, PollFlags::IN),
                ];
                match rustix::event::poll(&mut fds, None) {
                    Err(rustix::io::Errno::INTR) => continue,
                    Err(error) => return Err(error.into()),
                    Ok(_) => {}
                }
                let flags = [fds[0].revents(), fds[1].revents()];
                ensure!(
                    flags
                        .iter()
                        .all(|flags| *flags == PollFlags::empty() || *flags == PollFlags::IN),
                    "native_issuer_listener_closed"
                );
                (flags[0] == PollFlags::IN, flags[1] == PollFlags::IN)
            } else {
                let mut fds = [PollFd::new(&self.issuer.listener.socket, PollFlags::IN)];
                match rustix::event::poll(&mut fds, None) {
                    Err(rustix::io::Errno::INTR) => continue,
                    Err(error) => return Err(error.into()),
                    Ok(_) => {}
                }
                ensure!(
                    fds[0].revents() == PollFlags::IN,
                    "native_issuer_listener_closed"
                );
                (true, false)
            };
            let preferred = self
                .issuer
                .courier
                .as_ref()
                .map_or(Purpose::Enrollment, |value| value.preferred);
            let (selected, next) =
                super::super::issuer_ingress::select_ready(enrollment, courier, preferred)?;
            if let Some(courier) = &mut self.issuer.courier {
                courier.preferred = next;
            }
            return Ok(selected);
        }
    }

    fn accept_next(&mut self) -> Result<()> {
        ensure!(
            self.purpose.is_none()
                && self.original.is_none()
                && self.accepted_file.is_none()
                && self.accepted.is_none(),
            "native_issuer_accept_spent"
        );
        self.purpose = Some(self.wait_select()?);
        // The original is installed BEFORE accept. A successful descriptor is
        // installed BEFORE configure/metadata/native/parent checks, even on Err.
        self.original = Some(NativeAcquisition::begin(5)?);
        let original = self.original.as_mut().expect("installed request original");
        let listener = match self.purpose.expect("actual selected listener") {
            Purpose::Enrollment => &self.issuer.listener.socket,
            Purpose::Courier => {
                let listener = self
                    .issuer
                    .courier
                    .as_mut()
                    .context("native_issuer_courier_disabled")?;
                listener.check(original)?;
                listener
                    .socket
                    .as_ref()
                    .context("backup_issuer_socket_missing")?
            }
        };
        self.accepted_file = Some(File::from(net::accept_with(
            listener,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        )?));
        ensure!(
            self.accepted_file.is_some() && self.accepted.is_none(),
            "native_issuer_accepted_destination_changed"
        );
        // Rc allocates before calling this fixed initializer. Until then the
        // actual File stays in the raw root. The initializer ignores Weak and
        // performs only the prevalidated inert move, with no fallible work.
        let raw = &mut self.accepted_file;
        self.accepted = Some(Rc::new_cyclic(|_| {
            raw.take().expect("prevalidated accepted file")
        }));
        let socket = self.accepted.as_ref().expect("installed accepted resource");
        configure(&**socket)?;
        original.remaining()?;
        match self.purpose.expect("actual selected listener") {
            Purpose::Enrollment => {
                self.channel = Some(Channel {
                    socket: Rc::clone(socket),
                    refused: Rc::new(std::cell::Cell::new(false)),
                    transcript: Some(super::Transcript::new(
                        super::Protocol::Enrollment,
                        super::Actor::Issuer,
                    )),
                    unprivileged_sender: None,
                    local: PhantomData,
                })
            }
            Purpose::Courier => {
                self.courier.greeting_sender = Some(PendingJobSender::capture(Rc::clone(socket)));
                self.courier.capture_sender = Some(PendingJobSender::capture(Rc::clone(socket)));
            }
        }
        Ok(())
    }

    fn parent_before(&mut self, costs: &Costs) -> Result<()> {
        let original = self
            .original
            .as_mut()
            .context("native_issuer_request_not_entered")?;
        costs.measure(Operation::ParentBefore, || {
            self.issuer
                .parent
                .check_identity(original, &costs.hashes(Subject::ParentBefore))
        })
    }

    fn serve_selected(&mut self, state: &mut IssuerState, costs: &Costs) -> Result<()> {
        state.require_issuer(self.issuer)?;
        {
            let original = self
                .original
                .as_mut()
                .context("native_issuer_request_not_entered")?;
            self.native
                .admit_issuer_prefix(self.issuer, original, costs)?;
        }
        match self.purpose.context("native_issuer_purpose_missing")? {
            Purpose::Enrollment => service::serve(
                self.issuer,
                state,
                self.channel
                    .as_mut()
                    .context("native_issuer_channel_missing")?,
                self.original.as_mut().expect("same request original"),
                costs,
                &mut self.native,
            ),
            Purpose::Courier => {
                self.native.capture_courier_self_root(
                    self.original.as_mut().expect("same request original"),
                )?;
                self.serve_courier_closed(costs).map(|never| match never {})
            }
        }
    }

    fn serve_courier_closed(&mut self, costs: &Costs) -> Result<std::convert::Infallible> {
        let original = self
            .original
            .as_mut()
            .context("native_issuer_request_not_entered")?;
        let socket = self
            .accepted
            .as_ref()
            .context("native_issuer_socket_missing")?;
        let selected = self
            .issuer
            .policy
            .scheduled_backup
            .as_ref()
            .context("native_issuer_courier_disabled")?;
        ensure!(
            !std::mem::replace(&mut self.courier.greeting_attempted, true),
            "native_issuer_courier_greeting_spent"
        );
        wait(socket, PollFlags::IN, original)?;
        original.remaining()?;
        self.courier.greeting_receive.receive_once(
            &**socket,
            &mut [IoSliceMut::new(&mut self.courier.greeting_wire)],
            net::PidfdReceiveProfile::NoRights,
        )?;
        self.courier.greeting_packet = self.courier.greeting_receive.take_validated_data();
        let packet = match self.courier.greeting_packet.as_ref() {
            Some(net::ReceivedPidfdTransferPacket::NoRights(packet)) => packet,
            _ => anyhow::bail!("native_issuer_courier_greeting_profile"),
        };
        self.courier.greeting_pidfs = Some(pidfs_data(packet.process.as_fd(), original)?);
        ensure!(
            packet.bytes > 0 && packet.bytes <= self.courier.greeting_wire.len(),
            "native_issuer_courier_greeting_bound"
        );
        self.courier.greeting = Some(backup_handoff::decode_courier_request_data(
            &self.courier.greeting_wire[..packet.bytes],
        )?);
        self.courier
            .greeting_sender
            .as_mut()
            .context("native_issuer_courier_sender_missing")?
            .admit_courier_borrowed(packet, &selected.executable, original)?;
        self.courier
            .greeting_sender
            .as_mut()
            .context("native_issuer_courier_sender_missing")?
            .compare_issuer_self_borrowed(&mut self.native, packet, original)?;
        self.courier
            .greeting_sender
            .as_mut()
            .context("native_issuer_courier_sender_missing")?
            .observe_before_source_borrowed(packet, &self.issuer.policy, original, costs)?;
        // This local process/code/runtime DATA is NOT the missing protected Job,
        // common-clock projection, CREATE or authenticated ready producer.
        // Do not enter FourRights receive or sign/forward anything after it.
        anyhow::bail!("native_backup_issuer_ready_unavailable")
    }

    fn post_greeting(&mut self) -> Result<CourierPost> {
        if !self.courier.greeting_attempted {
            return Ok(CourierPost::NotEntered);
        }
        let original = self
            .original
            .as_mut()
            .context("native_issuer_request_not_entered")?;
        let packet = match self.courier.greeting_packet.as_ref() {
            Some(net::ReceivedPidfdTransferPacket::NoRights(packet)) => packet,
            // The whole opaque attempt is retained through all posts/health;
            // unknown partial descriptors are never extracted or called live.
            _ => anyhow::bail!("native_issuer_courier_packet_unvalidated"),
        };
        let actual = pidfs_data(packet.process.as_fd(), original)?;
        ensure!(
            Some(&actual) == self.courier.greeting_pidfs.as_ref(),
            "native_issuer_courier_packet_changed"
        );
        Ok(CourierPost::Checked)
    }

    fn post_capture(&mut self) -> Result<CourierPost> {
        if !self.courier.capture_attempted && self.courier.capture_packet.is_none() {
            return Ok(CourierPost::NotEntered);
        }
        // There is no producer that can reach this capture in this component.
        // Retain and refuse, never reinterpret a packet or manufacture readiness.
        anyhow::bail!("native_issuer_courier_capture_unavailable")
    }

    fn post_resource(&mut self) -> Result<()> {
        if let Some(channel) = &mut self.channel {
            return channel.post_issuer_resource();
        }
        match (&self.accepted_file, &self.accepted) {
            (Some(socket), None) => super::idle_open(socket),
            (None, Some(socket)) => super::idle_open(socket),
            _ => anyhow::bail!("native_issuer_resource_destination_changed"),
        }
    }

    fn posts(&mut self, costs: &Costs) -> std::thread::Result<Result<()>> {
        let process = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.native.post_process(
                self.original
                    .as_mut()
                    .context("native_issuer_request_not_entered")?,
            )
        }));
        let namespace = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.native.post_namespace(
                self.original
                    .as_mut()
                    .context("native_issuer_request_not_entered")?,
            )
        }));
        let peer = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.native.post_peer(
                self.original
                    .as_mut()
                    .context("native_issuer_request_not_entered")?,
                costs,
            )
        }));
        let anchors = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.native.post_anchors(
                self.original
                    .as_mut()
                    .context("native_issuer_request_not_entered")?,
                costs,
            )
        }));
        let saved = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.native.post_original(
                self.original
                    .as_mut()
                    .context("native_issuer_request_not_entered")?,
            )
        }));
        let self_root = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.native.post_courier_self_root(
                self.original
                    .as_mut()
                    .context("native_issuer_request_not_entered")?,
            )
        }));
        let original = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.original
                .as_mut()
                .context("native_issuer_request_not_entered")?
                .remaining()
                .map(|_| ())
        }));
        let resource =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.post_resource()));
        let greeting = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.post_greeting().map(|_| ())
        }));
        let capture = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.post_capture().map(|_| ())
        }));
        let greeting_sender = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            match &mut self.courier.greeting_sender {
                Some(sender) => sender.post_retained(
                    self.original
                        .as_mut()
                        .context("native_issuer_request_not_entered")?,
                ),
                None => Ok(()),
            }
        }));
        let capture_sender = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            match &mut self.courier.capture_sender {
                Some(sender) => sender.post_retained(
                    self.original
                        .as_mut()
                        .context("native_issuer_request_not_entered")?,
                ),
                None => Ok(()),
            }
        }));
        // Fence the SAME request after all actual resource/actor I/O, before
        // entering the distinct existing health-only ParentAfter acquisition.
        let final_original = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.original
                .as_mut()
                .context("native_issuer_request_not_entered")?
                .remaining()
                .map(|_| ())
        }));
        crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
            process,
            namespace,
            peer,
            anchors,
            saved,
            self_root,
            original,
            resource,
            greeting,
            capture,
            greeting_sender,
            capture_sender,
            final_original,
        ])
    }

    fn refuse(&mut self) {
        if let Some(original) = &mut self.original {
            self.native.refuse_exchange(self.channel.as_mut(), original);
        }
        self.courier.refuse();
    }

    pub(in crate::security_epoch::native_enrollment) fn run_once(
        mut self,
        state: &mut IssuerState,
        recorder: &mut Recorder<std::io::Stderr>,
    ) -> Result<()> {
        let setup = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.accept_next()));
        let costs = recorder.connection();
        if !matches!(&setup, Ok(Ok(()))) {
            let posts = self.posts(&costs);
            self.refuse();
            let settled =
                crate::security_epoch::bootstrap::settle_scheduled_backup_posts([setup, posts]);
            drop(self);
            let primary = match settled {
                Err(panic) => std::panic::resume_unwind(panic),
                Ok(result) => result,
            };
            return finish_request(LoopControl::Stop, primary, Ok(()));
        }
        let mut work = crate::security_epoch::admission_work::begin(
            crate::security_epoch::admission_work::Work::IssuerServiceAdmission,
        );
        let before =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.parent_before(&costs)));
        if !matches!(&before, Ok(Ok(()))) {
            let posts = self.posts(&costs);
            self.refuse();
            work.finish(false);
            let settled =
                crate::security_epoch::bootstrap::settle_scheduled_backup_posts([before, posts]);
            drop(self);
            let exported = recorder.emit(&costs, Outcome::ParentBeforeError);
            let primary = match settled {
                Err(panic) => std::panic::resume_unwind(panic),
                Ok(result) => result,
            };
            return finish_request(LoopControl::Stop, primary, exported);
        }
        let served = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            costs.measure(Operation::Serve, || self.serve_selected(state, &costs))
        }));
        let posts = self.posts(&costs);
        // The sole separate health acquisition remains five seconds. It does
        // not rearm a request, and no request transport/signing follows it.
        let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut health = NativeAcquisition::begin(5)?;
            costs.measure(Operation::ParentAfter, || {
                self.issuer
                    .parent
                    .check_identity(&mut health, &costs.hashes(Subject::ParentAfter))
            })
        }));
        let health_failed = !matches!(&checked, Ok(Ok(())));
        let request_failed = !matches!(&served, Ok(Ok(()))) || !matches!(&posts, Ok(Ok(())));
        if health_failed || request_failed {
            self.refuse();
        }
        work.finish(!request_failed && !health_failed);
        let outcome = if health_failed {
            Outcome::ParentAfterError
        } else if request_failed {
            Outcome::RequestError
        } else {
            Outcome::Completed
        };
        let settled = crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
            served, posts, checked,
        ]);
        drop(self);
        let exported = recorder.emit(&costs, outcome);
        let primary = match settled {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        };
        // As before, request failure alone neither reopens issuance nor starts
        // another generation. Parent/setup/export failure never reaches here.
        finish_request(
            if health_failed {
                LoopControl::Stop
            } else {
                LoopControl::Continue
            },
            primary,
            exported,
        )
    }
}

const ROOT: &str = "/run/day2-native-enrollment";
const CHILD: &str = "backup-issuer.sock";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Setup {
    Fresh,
    Started,
    Ready,
    Refused,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct NodeIdentity {
    major: u32,
    minor: u32,
    inode: u64,
    mount: u64,
}

/// All successful raw resources are installed before later fallible work. The
/// same value survives birth failure and is retained by the fully born issuer.
/// No descriptor, path, constructor argument or readiness getter is exposed.
pub(in crate::security_epoch::native_enrollment) struct IssuerCourierListener {
    root: Option<File>,
    socket: Option<File>,
    root_identity: Option<NodeIdentity>,
    node: Option<NodeIdentity>,
    cookie: Option<u64>,
    path: std::path::PathBuf,
    state: Setup,
    preferred: Purpose,
    local: PhantomData<Rc<()>>,
}

impl IssuerCourierListener {
    pub(in crate::security_epoch::native_enrollment) fn empty() -> Self {
        Self {
            root: None,
            socket: None,
            root_identity: None,
            node: None,
            cookie: None,
            path: Path::new(ROOT).join(CHILD),
            state: Setup::Fresh,
            preferred: Purpose::Enrollment,
            local: PhantomData,
        }
    }

    pub(in crate::security_epoch::native_enrollment) fn prepare(
        &mut self,
        original: &mut NativeAcquisition,
    ) -> Result<()> {
        self.prepare_at(Path::new(ROOT), original)
    }

    // The sole production caller selects ROOT above. Real filesystem tests use
    // an isolated root-owned parent with this SAME fixed child and adapter.
    // Neither path selection nor successful preparation grants native authority.
    fn prepare_at(&mut self, parent: &Path, original: &mut NativeAcquisition) -> Result<()> {
        let requested: Result<()> = (|| {
            ensure!(self.state == Setup::Fresh, "backup_issuer_listener_spent");
            self.state = Setup::Started;
            self.path = parent.join(CHILD);
            original.remaining()?;
            self.root = Some(File::from(fs::openat2(
                fs::CWD,
                parent,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
                ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
            )?));
            let root = self.root.as_ref().context("backup_issuer_root_missing")?;
            let stamp = held_node(root)?;
            require_root(&stamp)?;
            ensure!(
                !fs::fstatvfs(root)?
                    .f_flag
                    .contains(fs::StatVfsMountFlags::RDONLY),
                "backup_issuer_root_readonly"
            );
            self.root_identity = Some(identity(&stamp)?);
            original.remaining()?;
            self.socket = Some(File::from(net::socket_with(
                AddressFamily::UNIX,
                SocketType::SEQPACKET,
                SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
                None,
            )?));
            let socket = self
                .socket
                .as_ref()
                .context("backup_issuer_socket_missing")?;
            super::super::channel::configure(socket)?;
            // bind refuses an existing pathname. No unlink/replacement precedes it.
            net::bind(socket, &net::SocketAddrUnix::new(&self.path)?)?;
            let node = named_node(root)?;
            ensure!(
                node.stx_mode & 0o170000 == 0o140000 && node.stx_uid == 0,
                "backup_issuer_socket_node"
            );
            self.node = Some(identity(&node)?);
            fs::chownat(
                root,
                CHILD,
                Some(rustix::process::Uid::ROOT),
                Some(rustix::process::Gid::from_raw_unchecked(10001)),
                AtFlags::SYMLINK_NOFOLLOW,
            )?;
            fs::chmodat(
                root,
                CHILD,
                Mode::RUSR | Mode::WUSR | Mode::RGRP | Mode::WGRP,
                AtFlags::SYMLINK_NOFOLLOW,
            )?;
            net::listen(socket, 128)?;
            self.cookie = Some(net::sockopt::socket_cookie(socket)?);
            self.check_retained(original)?;
            self.state = Setup::Ready;
            Ok(())
        })();
        if requested.is_err() {
            self.state = Setup::Refused;
            original.refuse();
        }
        requested
    }

    pub(in crate::security_epoch::native_enrollment) fn check(
        &mut self,
        original: &mut NativeAcquisition,
    ) -> Result<()> {
        let checked = (|| {
            ensure!(self.state == Setup::Ready, "backup_issuer_listener_unready");
            self.check_retained(original)
        })();
        if checked.is_err() {
            self.state = Setup::Refused;
            original.refuse();
        }
        checked
    }

    fn check_retained(&self, original: &mut NativeAcquisition) -> Result<()> {
        original.remaining()?;
        let root = self.root.as_ref().context("backup_issuer_root_missing")?;
        let root_stamp = held_node(root)?;
        require_root(&root_stamp)?;
        ensure!(
            Some(identity(&root_stamp)?) == self.root_identity
                && !fs::fstatvfs(root)?
                    .f_flag
                    .contains(fs::StatVfsMountFlags::RDONLY),
            "backup_issuer_root_changed"
        );
        let parent = self.path.parent().context("backup_issuer_parent_missing")?;
        let selected = fs::statx(fs::CWD, parent, AtFlags::SYMLINK_NOFOLLOW, mask())?;
        require_root(&selected)?;
        ensure!(
            Some(identity(&selected)?) == self.root_identity,
            "backup_issuer_root_path_changed"
        );
        let named = named_node(root)?;
        ensure!(
            Some(identity(&named)?) == self.node
                && named.stx_mode == 0o140660
                && named.stx_uid == 0
                && named.stx_gid == 10001,
            "backup_issuer_socket_path_changed"
        );
        let socket = self
            .socket
            .as_ref()
            .context("backup_issuer_socket_missing")?;
        ensure!(
            net::sockopt::socket_domain(socket)? == AddressFamily::UNIX
                && net::sockopt::socket_type(socket)? == SocketType::SEQPACKET
                && net::sockopt::socket_acceptconn(socket)?
                && net::sockopt::socket_passcred(socket)?
                && net::sockopt::socket_passpidfd(socket)?
                && self.cookie.is_some_and(|cookie| cookie != 0)
                && Some(net::sockopt::socket_cookie(socket)?) == self.cookie
                && net::SocketAddrUnix::try_from(net::getsockname(socket)?)?
                    == net::SocketAddrUnix::new(&self.path)?
                && rustix::io::fcntl_getfd(socket)?.contains(rustix::io::FdFlags::CLOEXEC)
                && fs::fcntl_getfl(socket)?.contains(OFlags::NONBLOCK),
            "backup_issuer_socket_changed"
        );
        original.remaining().map(|_| ())
    }
}

// DATA cleanup under the existing trusted-UID0 directory-mutator serialization
// contract. Check the parent profile and saved created node; never repair an
// unknown node. stat then unlink is not atomic against concurrent UID0 mutation.
// No native check, new acquisition, accepting work or retry follows.
impl Drop for IssuerCourierListener {
    fn drop(&mut self) {
        if let (Some(root), Some(node)) = (&self.root, self.node)
            && let Ok(parent) = held_node(root)
            && require_root(&parent).is_ok()
            && let Ok(actual) = named_node(root)
            && identity(&actual).ok() == Some(node)
        {
            let _ = fs::unlinkat(root, CHILD, AtFlags::empty());
        }
    }
}

fn mask() -> StatxFlags {
    StatxFlags::BASIC_STATS | StatxFlags::MNT_ID
}

fn held_node(file: &File) -> Result<fs::Statx> {
    Ok(fs::statx(file, "", AtFlags::EMPTY_PATH, mask())?)
}

fn named_node(root: &File) -> Result<fs::Statx> {
    Ok(fs::statx(root, CHILD, AtFlags::SYMLINK_NOFOLLOW, mask())?)
}

fn identity(stamp: &fs::Statx) -> Result<NodeIdentity> {
    ensure!(
        stamp.stx_mask & mask().bits() == mask().bits()
            && stamp.stx_ino != 0
            && stamp.stx_mnt_id != 0,
        "backup_issuer_node_identity"
    );
    Ok(NodeIdentity {
        major: stamp.stx_dev_major,
        minor: stamp.stx_dev_minor,
        inode: stamp.stx_ino,
        mount: stamp.stx_mnt_id,
    })
}

fn require_root(stamp: &fs::Statx) -> Result<()> {
    identity(stamp)?;
    ensure!(
        stamp.stx_mode == 0o040755 && stamp.stx_uid == 0 && stamp.stx_gid == 0,
        "backup_issuer_root_profile"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    fn root() -> Result<(tempfile::TempDir, std::path::PathBuf)> {
        ensure!(
            rustix::process::getuid().is_root()
                && rustix::process::getgid().is_root()
                && rustix::process::geteuid().is_root()
                && rustix::process::getegid().is_root(),
            "backup_issuer_fixture_requires_linux_uid_gid_zero"
        );
        let outer = tempfile::tempdir()?;
        let parent = outer.path().join("root");
        std::fs::create_dir(&parent)?;
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o755))?;
        Ok((outer, parent))
    }

    #[test]
    #[ignore = "isolated Linux UID/GID0 with CHOWN and SO_PASSPIDFD; mandatory F resource qualification"]
    fn actual_fixed_socket_keeps_filesystem_and_descriptor_facts_separate_and_cleans_its_node()
    -> Result<()> {
        let (_outer, parent) = root()?;
        let mut original = NativeAcquisition::begin(5)?;
        let mut listener = IssuerCourierListener::empty();
        listener.prepare_at(&parent, &mut original)?;
        listener.check(&mut original)?;
        let named = std::fs::symlink_metadata(parent.join(CHILD))?;
        ensure!(
            named.mode() == 0o140660 && named.uid() == 0 && named.gid() == 10001,
            "backup_issuer_fixture_filesystem_node"
        );
        let socket = listener.socket.as_ref().context("fixture_socket_missing")?;
        ensure!(
            net::sockopt::socket_passcred(socket)?
                && net::sockopt::socket_passpidfd(socket)?
                && net::sockopt::socket_acceptconn(socket)?
                && Some(net::sockopt::socket_cookie(socket)?) == listener.cookie,
            "backup_issuer_fixture_descriptor_profile"
        );
        // No sockfs inode == filesystem inode assertion or authority inference.
        ensure!(
            listener.root.is_some() && listener.node.is_some(),
            "fixture_custody"
        );
        drop(listener);
        ensure!(
            !parent.join(CHILD).exists(),
            "backup_issuer_fixture_cleanup"
        );
        Ok(())
    }

    #[test]
    #[ignore = "isolated Linux UID/GID0 with CHOWN and SO_PASSPIDFD; mandatory F resource qualification"]
    fn actual_existing_file_symlink_and_socket_refuse_without_replacement_or_early_resource_loss()
    -> Result<()> {
        for kind in ["file", "symlink", "socket"] {
            let (_outer, parent) = root()?;
            let path = parent.join(CHILD);
            let target = parent.join("target");
            std::fs::write(&target, b"unchanged")?;
            let held = if kind == "socket" {
                let file = File::from(net::socket_with(
                    AddressFamily::UNIX,
                    SocketType::SEQPACKET,
                    SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
                    None,
                )?);
                net::bind(&file, &net::SocketAddrUnix::new(&path)?)?;
                Some(file)
            } else {
                if kind == "file" {
                    std::fs::write(&path, b"existing")?;
                } else {
                    std::os::unix::fs::symlink(&target, &path)?;
                }
                None
            };
            let before = std::fs::symlink_metadata(&path)?;
            let mut listener = IssuerCourierListener::empty();
            let mut original = NativeAcquisition::begin(5)?;
            ensure!(
                listener.prepare_at(&parent, &mut original).is_err(),
                "fixture_existing_path_accepted"
            );
            ensure!(
                listener.root.is_some()
                    && listener.socket.is_some()
                    && listener.node.is_none()
                    && listener.state == Setup::Refused,
                "fixture_partial_custody_lost"
            );
            drop(listener);
            let after = std::fs::symlink_metadata(&path)?;
            ensure!(
                (before.dev(), before.ino(), before.mode())
                    == (after.dev(), after.ino(), after.mode()),
                "fixture_existing_replaced"
            );
            ensure!(
                std::fs::read(&target)? == b"unchanged",
                "fixture_symlink_followed"
            );
            drop(held);
        }
        Ok(())
    }

    #[test]
    #[ignore = "isolated Linux UID/GID0 with CHOWN and SO_PASSPIDFD; mandatory F resource qualification"]
    fn actual_root_and_socket_mutations_permanently_refuse_even_after_restoration() -> Result<()> {
        for kind in [
            "root_mode",
            "socket_mode",
            "socket_gid",
            "passcred",
            "passpidfd",
            "cloexec",
            "nonblock",
        ] {
            let (_outer, parent) = root()?;
            let mut listener = IssuerCourierListener::empty();
            let mut original = NativeAcquisition::begin(5)?;
            listener.prepare_at(&parent, &mut original)?;
            let socket = listener.socket.as_ref().context("fixture_socket_missing")?;
            match kind {
                "root_mode" => {
                    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o775))?
                }
                "socket_mode" => fs::chmodat(
                    listener.root.as_ref().unwrap(),
                    CHILD,
                    Mode::RWXU,
                    AtFlags::SYMLINK_NOFOLLOW,
                )?,
                "socket_gid" => fs::chownat(
                    listener.root.as_ref().unwrap(),
                    CHILD,
                    None,
                    Some(rustix::process::Gid::ROOT),
                    AtFlags::SYMLINK_NOFOLLOW,
                )?,
                "passcred" => net::sockopt::set_socket_passcred(socket, false)?,
                "passpidfd" => net::sockopt::set_socket_passpidfd(socket, false)?,
                "cloexec" => rustix::io::fcntl_setfd(socket, rustix::io::FdFlags::empty())?,
                "nonblock" => fs::fcntl_setfl(socket, OFlags::empty())?,
                _ => unreachable!(),
            }
            ensure!(
                listener.check(&mut original).is_err(),
                "fixture_mutation_accepted"
            );
            std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o755))?;
            let root = listener.root.as_ref().unwrap();
            fs::chmodat(
                root,
                CHILD,
                Mode::RUSR | Mode::WUSR | Mode::RGRP | Mode::WGRP,
                AtFlags::SYMLINK_NOFOLLOW,
            )?;
            fs::chownat(
                root,
                CHILD,
                None,
                Some(rustix::process::Gid::from_raw_unchecked(10001)),
                AtFlags::SYMLINK_NOFOLLOW,
            )?;
            let socket = listener.socket.as_ref().unwrap();
            net::sockopt::set_socket_passcred(socket, true)?;
            net::sockopt::set_socket_passpidfd(socket, true)?;
            rustix::io::fcntl_setfd(socket, rustix::io::FdFlags::CLOEXEC)?;
            fs::fcntl_setfl(socket, OFlags::NONBLOCK)?;
            let mut fresh = NativeAcquisition::begin(5)?;
            ensure!(
                listener.check(&mut fresh).is_err(),
                "fixture_refusal_reopened"
            );
        }
        Ok(())
    }

    #[test]
    #[ignore = "isolated Linux UID/GID0 with CHOWN and SO_PASSPIDFD; mandatory F resource qualification"]
    fn actual_replaced_socket_and_parent_refuse_and_preserve_the_preexisting_replacement()
    -> Result<()> {
        for change_parent in [false, true] {
            let (outer, parent) = root()?;
            let mut original = NativeAcquisition::begin(5)?;
            let mut listener = IssuerCourierListener::empty();
            listener.prepare_at(&parent, &mut original)?;
            let replacement = if change_parent {
                std::fs::rename(&parent, outer.path().join("old"))?;
                std::fs::create_dir(&parent)?;
                std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o755))?;
                parent.join(CHILD)
            } else {
                std::fs::rename(parent.join(CHILD), parent.join("old.sock"))?;
                parent.join(CHILD)
            };
            std::fs::write(&replacement, b"replacement")?;
            ensure!(
                listener.check(&mut original).is_err(),
                "fixture_replacement_accepted"
            );
            drop(listener);
            ensure!(
                std::fs::read(&replacement)? == b"replacement",
                "fixture_replacement_removed"
            );
        }
        Ok(())
    }

    #[test]
    #[ignore = "isolated Linux UID/GID0 with CHOWN and SO_PASSPIDFD; mandatory F resource qualification"]
    fn actual_bad_parent_and_original_refuse_without_a_reset_or_an_existing_node_cleanup()
    -> Result<()> {
        let (_outer, parent) = root()?;
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o777))?;
        let mut original = NativeAcquisition::begin(5)?;
        let mut listener = IssuerCourierListener::empty();
        ensure!(
            listener.prepare_at(&parent, &mut original).is_err(),
            "fixture_bad_root_accepted"
        );
        ensure!(
            listener.root.is_some() && listener.socket.is_none(),
            "fixture_root_not_retained"
        );
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o755))?;
        let mut fresh = NativeAcquisition::begin(5)?;
        ensure!(
            listener.prepare_at(&parent, &mut fresh).is_err(),
            "fixture_setup_retried"
        );
        let mut listener = IssuerCourierListener::empty();
        let mut refused = NativeAcquisition::begin(5)?;
        refused.refuse();
        ensure!(
            listener.prepare_at(&parent, &mut refused).is_err(),
            "fixture_original_renewed"
        );
        ensure!(
            listener.root.is_none() && listener.socket.is_none(),
            "fixture_work_after_refusal"
        );
        let mut listener = IssuerCourierListener::empty();
        let mut original = NativeAcquisition::begin(5)?;
        listener.prepare_at(&parent, &mut original)?;
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o777))?;
        ensure!(
            listener.check(&mut original).is_err(),
            "fixture_mutable_parent_accepted"
        );
        drop(listener);
        ensure!(
            parent.join(CHILD).exists(),
            "fixture_cleanup_under_untrusted_parent"
        );
        Ok(())
    }
}
