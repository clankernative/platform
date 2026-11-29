//! Unadmitted Job-side socket custody only. Connecting and sending Hello is
//! neither protected scheduler provenance nor a native role/source permission.
//! No receiving, descriptor getter, ACK, completion or upload path exists here.

use super::{PATH, configure, idle_open, require_idle_socket_profile, wait};
use crate::security_epoch::{
    native_clock::NativeAcquisition,
    native_enrollment::{protocol, scheduled_backup_client_result::settle},
    scheduled_backup::requester,
};
use anyhow::{Result, ensure};
use day2_capabilities::Digest;
use rustix::{
    event::PollFlags,
    fs::OFlags,
    net::{self, AddressFamily, SendFlags, SocketFlags, SocketType},
};
use std::{fs::File, marker::PhantomData, rc::Rc, thread::ThreadId};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Progress {
    Captured,
    SocketHeld,
    Connected,
    HelloAttempted,
    HelloSent,
    Refused,
}

/// This is a resource client, not an admitted Job. The real Controller must
/// still authenticate the actual sender, protected CREATE and final request.
/// Its clock is solely this client's wait bound, never the Controller's saved
/// BackupSubmitOriginal, Offer.original or a native connection/role clock.
pub(super) struct UnadmittedScheduledBackupClient {
    socket: Option<File>,
    original: NativeAcquisition,
    requester_nonce: Option<Digest>,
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
            requester_nonce: None,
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
        let clock_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            client.original.remaining().map(|_| ())
        }));
        if !matches!(&requested, Ok(Ok(())))
            || !matches!(&socket_post, Ok(Ok(())))
            || !matches!(&clock_post, Ok(Ok(())))
        {
            client.refuse();
        }
        settle(requested, socket_post, clock_post)?;
        Ok(client)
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
            Progress::Connected | Progress::HelloAttempted | Progress::HelloSent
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
