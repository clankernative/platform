//! Unadmitted Job-side socket custody only. Connecting and sending Hello is
//! neither protected scheduler provenance nor a native role/source permission.
//! The one public Offer is comparison DATA only. No private image/right,
//! descriptor getter, native peer authentication, ACK or upload path exists here.

use super::{PATH, configure, idle_open, require_idle_socket_profile, wait};
use crate::security_epoch::{
    native_clock::NativeAcquisition,
    native_enrollment::{
        protocol::{self, backup_handoff},
        scheduled_backup_client_result::{settle, settle_offer},
    },
    scheduled_backup::requester,
};
use anyhow::{Result, ensure};
use day2_capabilities::Digest;
use rustix::{
    event::PollFlags,
    fs::OFlags,
    net::{self, AddressFamily, SendFlags, SocketFlags, SocketType},
};
use std::{fs::File, io::IoSliceMut, marker::PhantomData, rc::Rc, thread::ThreadId};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Progress {
    Captured,
    SocketHeld,
    Connected,
    HelloAttempted,
    HelloSent,
    OfferAttempted,
    OfferReceived,
    Refused,
}

/// This is a resource client, not an admitted Job. The real Controller must
/// still authenticate the actual sender, protected CREATE and final request.
/// Its clock is solely this client's wait bound, never the Controller's saved
/// BackupSubmitOriginal, Offer.original or a native connection/role clock.
pub(super) struct UnadmittedScheduledBackupClient {
    socket: Option<File>,
    original: NativeAcquisition,
    // Actual kernel resources, not receiving or requester authority.
    self_root: Option<File>,
    self_root_data: Option<(u64, u64, String)>,
    connection_root: Option<File>,
    connection_root_data: Option<(u64, u64, String)>,
    requester_nonce: Option<Digest>,
    offer_packet: Option<net::ReceivedPidfdPacket>,
    offer: Option<backup_handoff::SignedControllerOfferData>,
    progress: Progress,
    process: u32,
    thread: ThreadId,
    local: PhantomData<Rc<()>>,
}

impl UnadmittedScheduledBackupClient {
    /// One fixed resource attempt. No configuration, path, descriptor, payload,
    /// caller clock or purported native-owner input can supply this client.
    pub(super) fn connect_hello() -> Result<Self> {
        // begin samples the actual clock before its own entropy. No later
        // connection, wait, nonce or packet recaptures or renews this interval.
        let original = NativeAcquisition::begin(5)?;
        let mut client = Self {
            socket: None,
            original,
            self_root: None,
            self_root_data: None,
            connection_root: None,
            connection_root_data: None,
            requester_nonce: None,
            offer_packet: None,
            offer: None,
            progress: Progress::Captured,
            process: std::process::id(),
            thread: std::thread::current().id(),
            local: PhantomData,
        };
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            client.connect_and_send_hello()
        }));
        // Retain the actual socket while BOTH independent posts are attempted,
        // including on an error or unwind. Returning an Err drops it only after
        // these real checks; no remembered PID, path or receipt substitutes.
        let socket_post =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| client.check_socket()));
        let self_post =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| client.check_self_root()));
        let connection_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            client.check_connection_root()
        }));
        let clock_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            client.original.remaining().map(|_| ())
        }));
        if !matches!(&requested, Ok(Ok(())))
            || !matches!(&socket_post, Ok(Ok(())))
            || !matches!(&self_post, Ok(Ok(())))
            || !matches!(&connection_post, Ok(Ok(())))
            || !matches!(&clock_post, Ok(Ok(())))
        {
            client.refuse();
        }
        settle(
            requested,
            socket_post,
            self_post,
            connection_post,
            clock_post,
        )?;
        Ok(client)
    }

    /// Receive one bounded public comparison on the actual Hello socket.
    /// Retaining credentials/PIDFD does not authenticate a Controller, syscall
    /// writer or creator. No source or later receiving grant follows from Ok.
    pub(super) fn receive_offer_data(&mut self) -> Result<()> {
        let requested =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.receive_offer_once()));
        let socket_post =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check_socket()));
        let packet_post =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check_offer_packet()));
        let self_post =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check_self_root()));
        let connection_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check_connection_root()
        }));
        let clock_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.original.remaining().map(|_| ())
        }));
        if !matches!(&requested, Ok(Ok(())))
            || !matches!(&socket_post, Ok(Ok(())))
            || !matches!(&packet_post, Ok(Ok(())))
            || !matches!(&self_post, Ok(Ok(())))
            || !matches!(&connection_post, Ok(Ok(())))
            || !matches!(&clock_post, Ok(Ok(())))
        {
            self.refuse();
        }
        settle_offer(
            requested,
            socket_post,
            packet_post,
            self_post,
            connection_post,
            clock_post,
        )
    }

    fn receive_offer_once(&mut self) -> Result<()> {
        self.check_window()?;
        self.check_self_root()?;
        self.check_connection_root()?;
        ensure!(
            self.progress == Progress::HelloSent
                && self.offer_packet.is_none()
                && self.offer.is_none(),
            "backup_client_offer_spent"
        );
        // Spend before receive, wait, parsing or any subsequent post. Neither
        // a failed attempt nor a valid-looking packet permits another receive.
        self.progress = Progress::OfferAttempted;
        let mut bytes = [0_u8; backup_handoff::MAX_CONTROLLER_OFFER_BYTES];
        let socket = self
            .socket
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("backup_client_socket_missing"))?;
        // The receiver can report Io after consuming a packet (for example a
        // descriptor metadata failure). Readiness waits spend the SAME original;
        // once receive is entered EVERY error is terminal, including AGAIN/INTR.
        wait(socket, PollFlags::IN, &mut self.original)?;
        self.original.remaining()?;
        let packet = net::recv_pidfd_packet(socket, &mut [IoSliceMut::new(&mut bytes)])?;
        // Retain a successful packet before any metadata, parsing or post.
        self.offer_packet = Some(packet);
        self.check_offer_packet()?;
        let count = self
            .offer_packet
            .as_ref()
            .expect("retained Offer packet")
            .bytes;
        self.offer = Some(backup_handoff::decode_controller_offer_data(
            &bytes[..count],
        )?);
        let offer = self.offer.as_ref().expect("retained whole offer proof");
        ensure!(
            self.requester_nonce.as_ref() == Some(&offer.data.offer.requester_nonce),
            "backup_client_offer_nonce_changed"
        );
        // Do not compare endpoint-local socket cookies across the pair. The
        // returned lineage remains untrusted public comparison DATA here.
        // This client supplies neither independent trust nor peer admission.
        self.progress = Progress::OfferReceived;
        Ok(())
    }

    fn check_offer_packet(&self) -> Result<()> {
        ensure!(
            self.process == std::process::id() && self.thread == std::thread::current().id(),
            "backup_client_packet_owner_changed"
        );
        let packet = self
            .offer_packet
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("backup_client_offer_packet_missing"))?;
        ensure!(
            packet.bytes > 0 && packet.bytes <= backup_handoff::MAX_CONTROLLER_OFFER_BYTES,
            "backup_client_offer_packet_bound"
        );
        ensure!(
            rustix::io::fcntl_getfd(&packet.process)?.contains(rustix::io::FdFlags::CLOEXEC),
            "backup_client_offer_pidfd_not_cloexec"
        );
        let mut polls = [rustix::event::PollFd::new(&packet.process, PollFlags::IN)];
        ensure!(
            rustix::event::poll(
                &mut polls,
                Some(&rustix::event::Timespec {
                    tv_sec: 0,
                    tv_nsec: 0
                })
            )? == 0
                && polls[0].revents().is_empty(),
            "backup_client_offer_process_signalled"
        );
        // No numeric-PID, credential, executable, role or CREATE inference.
        // Explicit credentials can affect which process this PIDFD denotes.
        Ok(())
    }

    fn connect_and_send_hello(&mut self) -> Result<()> {
        self.check_window()?;
        ensure!(
            self.progress == Progress::Captured && self.socket.is_none(),
            "backup_client_connect_spent"
        );
        let socket = net::socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )?;
        // Infallible ownership moves before configure/connect/any postcheck.
        // Nothing replaces or takes a populated socket slot on a failure.
        self.socket = Some(File::from(socket));
        self.progress = Progress::SocketHeld;
        let socket = self
            .socket
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("backup_client_socket_missing"))?;
        configure(socket)?;
        require_idle_socket_profile(socket)?;
        // A failed or interrupted connect is not repaired with a reconnect.
        net::connect(socket, &net::SocketAddrUnix::new(PATH)?)?;
        self.progress = Progress::Connected;
        self.check_socket()?;
        self.check_window()?;
        // Current process only, never a foreign numeric-PID reconstruction.
        // Install each returned owner BEFORE its first fallible inspection.
        self.self_root = Some(File::from(rustix::process::pidfd_open(
            rustix::process::getpid(),
            rustix::process::PidfdFlags::empty(),
        )?));
        self.self_root_data = Some(root_data(
            self.self_root.as_ref().expect("installed actual self root"),
            &mut self.original,
        )?);
        self.connection_root = Some(File::from(nix::sys::socket::getsockopt(
            self.socket.as_ref().expect("installed actual socket"),
            nix::sys::socket::sockopt::PeerPidfd,
        )?));
        self.connection_root_data = Some(root_data(
            self.connection_root
                .as_ref()
                .expect("installed actual connection root"),
            &mut self.original,
        )?);
        ensure!(
            self.self_root_data.as_ref().map(|data| &data.2)
                == self.connection_root_data.as_ref().map(|data| &data.2),
            "backup_client_root_boot_changed"
        );
        self.check_self_root()?;
        self.check_connection_root()?;
        // Spend this one Hello before entropy, encoding or the first send.
        // Unsent AGAIN/INTR may wait under the SAME bound; a successful/partial
        // send or any other error can never start a second Hello attempt.
        self.progress = Progress::HelloAttempted;
        self.requester_nonce = Some(protocol::nonce("scheduled-backup-client-hello")?);
        let bytes = requester::encode_hello_data(
            self.requester_nonce
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("backup_client_nonce_missing"))?
                .clone(),
        )?;
        ensure!(
            bytes.len() <= requester::MAX_HELLO_BYTES,
            "backup_client_hello_bound"
        );
        loop {
            self.check_window()?;
            let socket = self
                .socket
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("backup_client_socket_missing"))?;
            match net::send(socket, &bytes, SendFlags::DONTWAIT | SendFlags::NOSIGNAL) {
                Ok(count) => {
                    ensure!(count == bytes.len(), "backup_client_partial_hello");
                    break;
                }
                Err(rustix::io::Errno::AGAIN | rustix::io::Errno::INTR) => {
                    wait(socket, PollFlags::OUT, &mut self.original)?;
                }
                Err(error) => return Err(error.into()),
            }
        }
        self.progress = Progress::HelloSent;
        self.check_window()?;
        self.check_socket()
    }

    // Inspect installed partial roots BEFORE requiring saved comparison DATA.
    // A failed second acquisition never suppresses the first owner's post.
    fn check_self_root(&mut self) -> Result<()> {
        if let Some(root) = &self.self_root {
            let actual = root_data(root, &mut self.original)?;
            ensure!(
                self.self_root_data.as_ref() == Some(&actual),
                "backup_client_self_root_changed"
            );
        } else {
            ensure!(
                self.self_root_data.is_none()
                    && matches!(
                        self.progress,
                        Progress::Captured
                            | Progress::SocketHeld
                            | Progress::Connected
                            | Progress::Refused
                    ),
                "backup_client_self_root_missing"
            );
        }
        Ok(())
    }

    fn check_connection_root(&mut self) -> Result<()> {
        if let Some(root) = &self.connection_root {
            let actual = root_data(root, &mut self.original)?;
            ensure!(
                self.connection_root_data.as_ref() == Some(&actual),
                "backup_client_connection_root_changed"
            );
        } else {
            ensure!(
                self.connection_root_data.is_none()
                    && matches!(
                        self.progress,
                        Progress::Captured
                            | Progress::SocketHeld
                            | Progress::Connected
                            | Progress::Refused
                    ),
                "backup_client_connection_root_missing"
            );
        }
        Ok(())
    }

    fn check_window(&mut self) -> Result<()> {
        ensure!(
            self.progress != Progress::Refused
                && self.process == std::process::id()
                && self.thread == std::thread::current().id(),
            "backup_client_owner_changed_or_refused"
        );
        self.original.remaining().map(|_| ())
    }

    fn check_socket(&self) -> Result<()> {
        ensure!(
            self.process == std::process::id() && self.thread == std::thread::current().id(),
            "backup_client_socket_owner_changed"
        );
        let Some(socket) = &self.socket else {
            ensure!(
                self.progress == Progress::Captured,
                "backup_client_socket_missing"
            );
            return Ok(());
        };
        require_idle_socket_profile(socket)?;
        ensure!(
            rustix::fs::fcntl_getfl(socket)?.contains(OFlags::NONBLOCK),
            "backup_client_socket_blocking"
        );
        if matches!(
            self.progress,
            Progress::Connected
                | Progress::HelloAttempted
                | Progress::HelloSent
                | Progress::OfferAttempted
                | Progress::OfferReceived
        ) {
            idle_open(socket)?;
        }
        Ok(())
    }

    fn refuse(&mut self) {
        self.progress = Progress::Refused;
        self.original.refuse();
    }
}

// Comparison facts only; no native owner, getter or authorization is returned.
fn root_data(file: &File, original: &mut NativeAcquisition) -> Result<(u64, u64, String)> {
    use std::os::unix::fs::MetadataExt;
    original.remaining()?;
    ensure!(usize::BITS == 64, "backup_client_root_width_unsupported");
    // Linux v6.12 include/uapi/linux/magic.h: PID_FS_MAGIC ("PIDF").
    ensure!(
        rustix::fs::fstatfs(file)?.f_type == 0x50494446,
        "backup_client_root_filesystem"
    );
    ensure!(
        rustix::io::fcntl_getfd(file)?.contains(rustix::io::FdFlags::CLOEXEC),
        "backup_client_root_cloexec"
    );
    let metadata = file.metadata()?;
    // pidfs masks S_IFMT: no regular-file or anon-inode-path surrogate.
    ensure!(metadata.ino() != 0, "backup_client_root_inode");
    let mut polls = [rustix::event::PollFd::new(file, PollFlags::IN)];
    ensure!(
        rustix::event::poll(
            &mut polls,
            Some(&rustix::event::Timespec {
                tv_sec: 0,
                tv_nsec: 0
            })
        )? == 0
            && polls[0].revents().is_empty(),
        "backup_client_root_signalled"
    );
    let boot = crate::security_epoch::native_enrollment::process::boot(original)?;
    original.remaining()?;
    Ok((metadata.dev(), metadata.ino(), boot))
}

impl Drop for UnadmittedScheduledBackupClient {
    fn drop(&mut self) {
        // Negative and I/O-free. There is no completion/role conversion.
        self.refuse();
    }
}

const _: () = {
    macro_rules! assert_not_impl {
        ($bound:path) => {{
            trait Ambiguous<T> {
                fn check() {}
            }
            impl<T: ?Sized> Ambiguous<()> for T {}
            impl<T: ?Sized + $bound> Ambiguous<u8> for T {}
            let _ = <UnadmittedScheduledBackupClient as Ambiguous<_>>::check;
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
    assert_not_impl!(rustix::fd::AsFd);
    assert_not_impl!(std::os::fd::AsRawFd);
    assert_not_impl!(std::ops::Deref);
};
