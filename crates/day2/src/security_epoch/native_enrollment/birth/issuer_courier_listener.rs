//! Fixed issuer-owned courier endpoint. This is resource custody only: the
//! listener supplies no scheduled requester, CREATE proof or recipient owner.

use crate::security_epoch::native_clock::NativeAcquisition;
use anyhow::{Context, Result, ensure};
use rustix::fs::{self, AtFlags, Mode, OFlags, ResolveFlags, StatxFlags};
use rustix::net::{self, AddressFamily, SocketFlags, SocketType};
use std::{fs::File, marker::PhantomData, path::Path, rc::Rc};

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
pub(super) struct IssuerCourierListener {
    root: Option<File>,
    socket: Option<File>,
    root_identity: Option<NodeIdentity>,
    node: Option<NodeIdentity>,
    cookie: Option<u64>,
    path: std::path::PathBuf,
    state: Setup,
    local: PhantomData<Rc<()>>,
}

impl IssuerCourierListener {
    pub(super) fn empty() -> Self {
        Self {
            root: None,
            socket: None,
            root_identity: None,
            node: None,
            cookie: None,
            path: Path::new(ROOT).join(CHILD),
            state: Setup::Fresh,
            local: PhantomData,
        }
    }

    pub(super) fn prepare(&mut self, original: &mut NativeAcquisition) -> Result<()> {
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

    pub(super) fn check(&mut self, original: &mut NativeAcquisition) -> Result<()> {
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

const _: () = {
    macro_rules! assert_not_impl {
        ($bound:path) => {{
            trait Ambiguous<T> {
                fn check() {}
            }
            impl<T: ?Sized> Ambiguous<()> for T {}
            impl<T: ?Sized + $bound> Ambiguous<u8> for T {}
            let _ = <IssuerCourierListener as Ambiguous<_>>::check;
        }};
    }
    assert_not_impl!(Clone);
    assert_not_impl!(Copy);
    assert_not_impl!(Default);
    assert_not_impl!(Send);
    assert_not_impl!(Sync);
    assert_not_impl!(std::fmt::Debug);
    assert_not_impl!(serde::Serialize);
    assert_not_impl!(serde::Deserialize<'static>);
    assert_not_impl!(std::ops::Deref);
    assert_not_impl!(rustix::fd::AsFd);
    assert_not_impl!(std::os::fd::AsRawFd);
};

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
