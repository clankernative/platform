//! Actual admitted-volume fixed purpose. No bootstrap/full-durability alias.
use super::{
    CurrentVolumeOwnerBinding, CurrentVolumePhase, DirectoryIdentity, NativeRole,
    ProviderAuthentication, VolumeAdmission,
};
use crate::security_epoch::{
    native_enrollment::SameEnrolledOwner,
    scheduled_backup::journal::{PendingRootFiles, birth::BirthTurn},
};
use anyhow::{Result, ensure};
use day2_capabilities::{Digest, security_epoch::EpochStore};
use std::fs::File;

impl CurrentVolumePhase<'_, '_> {
    /// Constructor provenance of this actual warm source, never a permission
    /// witness or a substitute for the separate counter/Source-purpose gates.
    /// Cold initial phases also use CurrentRole, so the purpose is insufficient.
    pub(in crate::security_epoch::storage_authority) fn require_scheduled_backup_warm_source(
        &mut self,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ensure!(
                matches!(
                    self.reader.authentication,
                    ProviderAuthentication::ConnectionRequest
                ),
                "backup_source_warm_connection_request_required"
            );
            let CurrentVolumeOwnerBinding::Retained(owner) = &mut self.owner.binding else {
                anyhow::bail!("backup_source_actual_retained_volume_required");
            };
            owner.check(&mut self.reader.stage)?;
            self.reader.stage.check_current_selection(
                &self.reader.policy,
                &self.reader.store,
                NativeRole::EpochController,
            )
        }));
        // The actual retained owner and native stage post independently even
        // if provenance/selection checking failed or unwound before either.
        let owner =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.post_retained_owner()));
        let native =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.reader.stage.check()));
        if !matches!(&requested, Ok(Ok(())))
            || !matches!(&owner, Ok(Ok(())))
            || !matches!(&native, Ok(Ok(())))
        {
            self.refuse();
        }
        match crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
            requested, owner, native,
        ]) {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }
}

/// Pending actual resources only. No positive settlement, recovery, source grant
/// or descriptor/stage getter exists. The outer counter/physical parent is held.
pub(in crate::security_epoch) struct PendingBackupRoot {
    files: PendingRootFiles,
    owner: SameEnrolledOwner,
    birth: Option<BirthTurn>,
    attempt: Option<crate::security_epoch::scheduled_backup::reservation::CreateTurn>,
    attempt_action: Option<Digest>,
    attempt_intent: Option<Digest>,
    refused: bool,
}

/// Mechanical birth resources, retained INSIDE the actual Initial volume root.
/// They attest neither Source, a current writer, an active lock nor a transfer.
/// Only the genuine directory-birth caller creates this slot in production.
pub(super) struct PendingBackupOperationBirth {
    directory: Option<File>,
    directory_identity: Option<DirectoryIdentity>,
    file: Option<File>,
    identity: Option<OperationFileIdentity>,
    scope: day2_capabilities::security_epoch::AuthorityScope,
    name: String,
    attempted: bool,
    file_attempted: bool,
    ready: bool,
    refused: bool,
    local: std::marker::PhantomData<std::rc::Rc<()>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct OperationFileIdentity {
    device_major: u32,
    device_minor: u32,
    mount: u64,
    inode: u64,
    uid: u32,
    gid: u32,
    mode: u16,
    links: u32,
    bytes: u64,
    changed: (i64, u32),
}

impl PendingBackupOperationBirth {
    pub(super) fn capture(
        scope: day2_capabilities::security_epoch::AuthorityScope,
        name: String,
    ) -> Self {
        Self {
            directory: None,
            directory_identity: None,
            file: None,
            identity: None,
            scope,
            name,
            attempted: false,
            file_attempted: false,
            ready: false,
            refused: false,
            local: std::marker::PhantomData,
        }
    }

    pub(super) fn prepare_directory(
        &mut self,
        directory: &File,
        original: &mut crate::security_epoch::native_clock::NativeAcquisition,
    ) -> Result<()> {
        ensure!(
            !std::mem::replace(&mut self.attempted, true) && !self.refused && !self.ready,
            "backup_operation_birth_spent"
        );
        ensure!(
            self.name == crate::deployment::operation_file_name_data(self.scope.app.as_str())?,
            "backup_operation_birth_name_changed"
        );
        original.remaining()?;
        #[cfg(target_os = "linux")]
        {
            use rustix::fs::Mode;
            self.directory = Some(directory.try_clone()?);
            // Even chmod runs with the actual directory rooted, before sealing.
            rustix::fs::fchmod(
                self.directory
                    .as_ref()
                    .expect("held actual birth directory"),
                Mode::from_raw_mode(0o700),
            )?;
            self.directory_identity = Some(super::directory_identity(
                self.directory
                    .as_ref()
                    .expect("held actual birth directory"),
            )?);
            self.post_directory_data(directory)?;
            original.remaining().map(|_| ())
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (directory, original);
            anyhow::bail!("backup_operation_native_platform_unsupported")
        }
    }

    pub(super) fn create_file(
        &mut self,
        directory: &File,
        original: &mut crate::security_epoch::native_clock::NativeAcquisition,
    ) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            use rustix::fs::{Mode, OFlags, ResolveFlags};
            ensure!(
                !std::mem::replace(&mut self.file_attempted, true)
                    && self.attempted
                    && !self.ready
                    && !self.refused
                    && self.directory.is_some()
                    && self.directory_identity.is_some()
                    && self.file.is_none(),
                "backup_operation_file_birth_spent"
            );
            self.post_directory_data(directory)?;
            original.remaining()?;
            self.file = Some(File::from(rustix::fs::openat2(
                self.directory
                    .as_ref()
                    .expect("held actual birth directory"),
                self.name.as_str(),
                OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                Mode::from_raw_mode(0o600),
                ResolveFlags::BENEATH
                    | ResolveFlags::NO_SYMLINKS
                    | ResolveFlags::NO_MAGICLINKS
                    | ResolveFlags::NO_XDEV,
            )?));
            // Root the actual opened File before chmod/stat/sync or any post.
            let file = self
                .file
                .as_ref()
                .expect("held actual operation birth file");
            rustix::fs::fchmod(file, Mode::from_raw_mode(0o600))?;
            self.identity = Some(operation_file_identity(file)?);
            original.remaining()?;
            file.sync_all()?;
            original.remaining()?;
            self.directory
                .as_ref()
                .expect("held actual birth directory")
                .sync_all()?;
            self.post_directory_data(directory)?;
            self.post_file_data()?;
            original.remaining()?;
            self.ready = true;
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (directory, original);
            anyhow::bail!("backup_operation_native_platform_unsupported")
        }
    }

    pub(super) fn post_directory_data(&self, original_directory: &File) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::MetadataExt;
            // The borrowed actual directory stays live even if try_clone failed.
            operation_no_extended_grants(original_directory)?;
            let actual = super::directory_identity(original_directory)?;
            let metadata = original_directory.metadata()?;
            ensure!(
                metadata.uid() == rustix::process::geteuid().as_raw()
                    && metadata.mode() & 0o7777 == 0o700,
                "backup_operation_birth_parent_profile"
            );
            if let Some(directory) = &self.directory {
                operation_no_extended_grants(directory)?;
                let observed = super::directory_identity(directory)?;
                ensure!(
                    observed == actual,
                    "backup_operation_birth_borrowed_parent_changed"
                );
                if let Some(expected) = &self.directory_identity {
                    ensure!(
                        observed == *expected,
                        "backup_operation_birth_parent_changed"
                    );
                }
            }
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = original_directory;
            anyhow::bail!("backup_operation_native_platform_unsupported")
        }
    }

    pub(super) fn post_file_data(&self) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            use rustix::fs::{AtFlags, StatxFlags};
            if let Some(file) = &self.file {
                let held = operation_file_identity(file)?;
                if let Some(expected) = &self.identity {
                    ensure!(held == *expected, "backup_operation_birth_file_changed");
                }
                let directory = self
                    .directory
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("backup_operation_birth_parent_missing"))?;
                let named = rustix::fs::statx(
                    directory,
                    self.name.as_str(),
                    AtFlags::SYMLINK_NOFOLLOW,
                    StatxFlags::BASIC_STATS | StatxFlags::MNT_ID,
                )?;
                ensure!(
                    operation_stat_identity(&named)? == held,
                    "backup_operation_birth_name_replaced"
                );
                if let Some(parent) = &self.directory_identity {
                    ensure!(
                        held.device_major == parent.device_major
                            && held.device_minor == parent.device_minor
                            && held.mount == parent.mount,
                        "backup_operation_birth_mount_changed"
                    );
                }
            }
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = self;
            anyhow::bail!("backup_operation_native_platform_unsupported")
        }
    }

    pub(super) fn require_ready(&self, directory: &File) -> Result<()> {
        ensure!(
            self.attempted
                && self.file_attempted
                && self.ready
                && !self.refused
                && self.directory.is_some()
                && self.file.is_some()
                && self.identity.is_some()
                && self.directory_identity.is_some(),
            "backup_operation_birth_incomplete"
        );
        self.post_directory_data(directory)?;
        self.post_file_data()
    }

    fn require_same_opened(&self, directory: &File, file: &File) -> Result<()> {
        self.require_ready(directory)?;
        #[cfg(target_os = "linux")]
        {
            let observed = operation_file_identity(file)?;
            ensure!(
                self.identity.as_ref() == Some(&observed),
                "backup_operation_not_the_born_file"
            );
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = file;
            anyhow::bail!("backup_operation_native_platform_unsupported")
        }
    }

    pub(super) fn refuse(&mut self) {
        self.refused = true;
    }
}

impl Drop for PendingBackupOperationBirth {
    fn drop(&mut self) {
        // No unlock, unlink, adoption, filesystem operation or authority here.
        self.refused = true;
    }
}

#[cfg(target_os = "linux")]
fn operation_stat_identity(stat: &rustix::fs::Statx) -> Result<OperationFileIdentity> {
    use rustix::fs::{FileType, StatxFlags};
    let flags = StatxFlags::BASIC_STATS | StatxFlags::MNT_ID;
    ensure!(
        stat.stx_mask & flags.bits() == flags.bits()
            && FileType::from_raw_mode(u32::from(stat.stx_mode)) == FileType::RegularFile
            && stat.stx_ino != 0
            && stat.stx_nlink == 1
            && stat.stx_size == 0
            && stat.stx_uid == rustix::process::geteuid().as_raw()
            && stat.stx_gid == rustix::process::getegid().as_raw()
            && stat.stx_mode & 0o7777 == 0o600,
        "backup_operation_file_profile"
    );
    Ok(OperationFileIdentity {
        device_major: stat.stx_dev_major,
        device_minor: stat.stx_dev_minor,
        mount: stat.stx_mnt_id,
        inode: stat.stx_ino,
        uid: stat.stx_uid,
        gid: stat.stx_gid,
        mode: stat.stx_mode,
        links: stat.stx_nlink,
        bytes: stat.stx_size,
        changed: (stat.stx_ctime.tv_sec, stat.stx_ctime.tv_nsec),
    })
}

#[cfg(target_os = "linux")]
fn operation_file_identity(file: &File) -> Result<OperationFileIdentity> {
    use rustix::fs::{AtFlags, OFlags, StatxFlags};
    ensure!(
        rustix::io::fcntl_getfd(file)?.contains(rustix::io::FdFlags::CLOEXEC)
            && rustix::fs::fcntl_getfl(file)? & OFlags::ACCMODE == OFlags::RDWR,
        "backup_operation_file_flags"
    );
    operation_no_extended_grants(file)?;
    let stat = rustix::fs::statx(
        file,
        "",
        AtFlags::EMPTY_PATH,
        StatxFlags::BASIC_STATS | StatxFlags::MNT_ID,
    )?;
    operation_stat_identity(&stat)
}

#[cfg(target_os = "linux")]
fn operation_no_extended_grants(file: &File) -> Result<()> {
    for name in [
        "system.posix_acl_access",
        "system.posix_acl_default",
        "security.capability",
    ] {
        let mut bytes = [0_u8; 256];
        match rustix::fs::fgetxattr(file, name, &mut bytes[..]) {
            Err(rustix::io::Errno::NODATA) => (),
            Ok(_) => anyhow::bail!("backup_operation_extended_grants"),
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

/// Existing-file mechanical exclusion held by the genuine source root. Empty
/// capture is not admission; only the concrete CurrentVolumePhase can prepare
/// it. No file/path getter, ordinary-helper adoption or create repair exists.
pub(in crate::security_epoch) struct PendingBackupOperationLock {
    directory: Option<File>,
    directory_identity: Option<DirectoryIdentity>,
    file: Option<File>,
    identity: Option<OperationFileIdentity>,
    scope: Option<day2_capabilities::security_epoch::AuthorityScope>,
    name: Option<String>,
    original: Option<crate::security_epoch::native_clock::NativeOriginalRefusal>,
    attempted: bool,
    locked: bool,
    send_attempted: bool,
    refused: bool,
    local: std::marker::PhantomData<std::rc::Rc<()>>,
}

impl PendingBackupOperationLock {
    pub(in crate::security_epoch::storage_authority) fn capture_data() -> Self {
        Self {
            directory: None,
            directory_identity: None,
            file: None,
            identity: None,
            scope: None,
            name: None,
            original: None,
            attempted: false,
            locked: false,
            send_attempted: false,
            refused: false,
            local: std::marker::PhantomData,
        }
    }

    // Only this declaring source's actual CurrentVolumePhase supplies the
    // selected scope and same original. No external parsed input can enter it.
    fn prepare(
        &mut self,
        directory: &File,
        birth: &PendingBackupOperationBirth,
        scope: day2_capabilities::security_epoch::AuthorityScope,
        name: String,
        original: &mut crate::security_epoch::native_clock::NativeAcquisition,
    ) -> Result<()> {
        ensure!(
            !std::mem::replace(&mut self.attempted, true)
                && !self.refused
                && !self.locked
                && self.original.is_none(),
            "backup_operation_lock_spent"
        );
        self.original = Some(original.retained_refusal());
        ensure!(
            name == crate::deployment::operation_file_name_data(scope.app.as_str())?,
            "backup_operation_lock_name_changed"
        );
        self.scope = Some(scope);
        self.name = Some(name);
        original.remaining()?;
        birth.require_ready(directory)?;
        #[cfg(target_os = "linux")]
        {
            use anyhow::Context as _;
            use rustix::fs::{Mode, OFlags, ResolveFlags};
            self.directory = Some(directory.try_clone()?);
            self.directory_identity = Some(super::directory_identity(
                self.directory
                    .as_ref()
                    .expect("retained actual source directory"),
            )?);
            self.post_directory_data()?;
            original.remaining()?;
            self.file = Some(File::from(rustix::fs::openat2(
                self.directory
                    .as_ref()
                    .expect("retained actual source directory"),
                self.name
                    .as_ref()
                    .expect("selected canonical operation name")
                    .as_str(),
                OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                Mode::empty(),
                ResolveFlags::BENEATH
                    | ResolveFlags::NO_SYMLINKS
                    | ResolveFlags::NO_MAGICLINKS
                    | ResolveFlags::NO_XDEV,
            )?));
            // Actual open is rooted before metadata, lock or subsequent work.
            let file = self.file.as_ref().expect("retained actual exclusion file");
            self.identity = Some(operation_file_identity(file)?);
            birth.require_same_opened(directory, file)?;
            original.remaining()?;
            file.try_lock()
                .context("another_backup_or_release_owns_this_app")?;
            self.locked = true;
            self.post_data()?;
            self.require_selection(
                self.scope.as_ref().expect("selected actual source scope"),
                original,
            )
        }
        #[cfg(not(target_os = "linux"))]
        {
            anyhow::bail!("backup_operation_native_platform_unsupported")
        }
    }

    fn require_selection(
        &self,
        scope: &day2_capabilities::security_epoch::AuthorityScope,
        original: &crate::security_epoch::native_clock::NativeAcquisition,
    ) -> Result<()> {
        ensure!(
            self.attempted
                && self.locked
                && !self.refused
                && self.scope.as_ref() == Some(scope)
                && self.name.as_ref().is_some_and(|name| {
                    crate::deployment::operation_file_name_data(scope.app.as_str())
                        .is_ok_and(|expected| *name == expected)
                }),
            "backup_operation_lock_selection_changed"
        );
        self.original
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("backup_operation_lock_original_missing"))?
            .require_same(&original.retained_refusal())
    }

    pub(in crate::security_epoch::storage_authority) fn require_locked_data(&self) -> Result<()> {
        ensure!(
            self.attempted
                && self.locked
                && !self.refused
                && self.directory.is_some()
                && self.directory_identity.is_some()
                && self.file.is_some()
                && self.identity.is_some(),
            "backup_operation_exclusion_not_held"
        );
        Ok(())
    }

    /// Fixed packet-one mechanical continuation. Only the genuine source can
    /// prepare this root. Its SAME held File is lent directly to the fixed image
    /// writer; no getter, arbitrary FD list, reopen or lock attempt is exposed.
    pub(in crate::security_epoch) fn send_capture_once_data(
        &mut self,
        socket: std::os::fd::BorrowedFd<'_>,
        pending: &crate::security_epoch::native_enrollment::ScheduledBackupPendingData,
        image: &mut crate::security_epoch::native_backup::PendingImageBorrow<'_>,
    ) -> Result<()> {
        let spent = std::mem::replace(&mut self.send_attempted, true);
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ensure!(!spent, "backup_capture_send_spent");
            self.require_locked_data()?;
            self.post_data()?;
            image.send_once_data(
                socket,
                pending,
                self.file.as_ref().expect("checked same held lock"),
            )
        }));
        let posted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.post_data()));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&posted, Ok(Ok(()))) {
            self.refuse();
            image.refuse_data();
        }
        match crate::security_epoch::bootstrap::settle_scheduled_backup_posts([requested, posted]) {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }

    fn post_directory_data(&self) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::MetadataExt as _;
            if let Some(directory) = &self.directory {
                operation_no_extended_grants(directory)?;
                let metadata = directory.metadata()?;
                ensure!(
                    metadata.uid() == rustix::process::geteuid().as_raw()
                        && metadata.mode() & 0o7777 == 0o700,
                    "backup_operation_lock_parent_profile"
                );
                if let Some(expected) = &self.directory_identity {
                    ensure!(
                        super::directory_identity(directory)? == *expected,
                        "backup_operation_lock_parent_changed"
                    );
                }
            }
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            ensure!(
                !self.attempted,
                "backup_operation_native_platform_unsupported"
            );
            Ok(())
        }
    }

    fn post_file_data(&self) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            use rustix::fs::{AtFlags, StatxFlags};
            if let Some(file) = &self.file {
                let held = operation_file_identity(file)?;
                if let Some(expected) = &self.identity {
                    ensure!(held == *expected, "backup_operation_lock_file_changed");
                }
                let directory = self
                    .directory
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("backup_operation_lock_parent_missing"))?;
                let name = self
                    .name
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("backup_operation_lock_name_missing"))?;
                let named = rustix::fs::statx(
                    directory,
                    name.as_str(),
                    AtFlags::SYMLINK_NOFOLLOW,
                    StatxFlags::BASIC_STATS | StatxFlags::MNT_ID,
                )?;
                ensure!(
                    operation_stat_identity(&named)? == held,
                    "backup_operation_lock_name_replaced"
                );
                if let Some(parent) = &self.directory_identity {
                    ensure!(
                        held.device_major == parent.device_major
                            && held.device_minor == parent.device_minor
                            && held.mount == parent.mount,
                        "backup_operation_lock_mount_changed"
                    );
                }
            }
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            ensure!(
                !self.attempted,
                "backup_operation_native_platform_unsupported"
            );
            Ok(())
        }
    }

    /// Static posts remain independent even when the original is refused.
    /// A missing not-entered field is not a positive locked witness.
    pub(in crate::security_epoch::storage_authority) fn post_data(&self) -> Result<()> {
        let directory =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.post_directory_data()));
        let file = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.post_file_data()));
        match crate::security_epoch::bootstrap::settle_scheduled_backup_posts([directory, file]) {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }

    pub(in crate::security_epoch::storage_authority) fn refuse(&mut self) {
        self.refused = true;
    }
}

impl Drop for PendingBackupOperationLock {
    fn drop(&mut self) {
        // Never unlock/unlink/reacquire or release a different owner's FD.
        // The actual retained File lives until whole source/consumer disposal.
        self.refused = true;
    }
}

impl PendingBackupRoot {
    /// Fixed comparison payload only. The real writer and parent must remain
    /// current; this function grants neither dispatch nor native completion.
    pub(in crate::security_epoch) fn submit_birth_data(
        &mut self,
        selection: &EpochStore,
    ) -> Result<serde_json::Value> {
        ensure!(
            !std::mem::replace(&mut self.refused, true) && self.birth.is_none(),
            "backup_root_birth_spent"
        );
        self.files.check_pending()?;
        let mut birth = self.files.birth_turn_data(selection)?;
        let body = birth.submit_data()?;
        self.birth = Some(birth);
        self.refused = false;
        Ok(body)
    }

    pub(in crate::security_epoch) fn observe_birth_data(&mut self, bytes: &[u8]) -> Result<()> {
        ensure!(
            !std::mem::replace(&mut self.refused, true),
            "backup_root_birth_refused"
        );
        self.birth
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("backup_root_birth_missing"))?
            .observe_data(200, bytes)?;
        self.files.check_pending()?;
        self.refused = false;
        Ok(())
    }

    /// DATA preparation only under the actual creator's retained native parent.
    pub(in crate::security_epoch) fn begin_confirmation_data(
        &mut self,
        selected: &EpochStore,
    ) -> Result<serde_json::Value> {
        ensure!(
            !std::mem::replace(&mut self.refused, true),
            "backup_root_birth_refused"
        );
        self.files.check_pending()?;
        let body = self
            .birth
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("backup_root_birth_missing"))?
            .begin_confirmation_data(selected)?;
        self.files.check_pending()?;
        self.refused = false;
        Ok(body)
    }

    pub(in crate::security_epoch) fn observe_confirmation_data(
        &mut self,
        selected: &EpochStore,
        bytes: &[u8],
    ) -> Result<()> {
        ensure!(
            !std::mem::replace(&mut self.refused, true),
            "backup_root_birth_refused"
        );
        self.birth
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("backup_root_birth_missing"))?
            .observe_confirmation_data(selected, 200, bytes)?;
        self.files.check_pending()?;
        self.refused = false;
        Ok(())
    }

    pub(in crate::security_epoch) fn require_confirmed_data(&self) -> Result<()> {
        ensure!(!self.refused, "backup_root_birth_refused");
        self.birth
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("backup_root_birth_missing"))?
            .require_confirmed_data()
    }

    /// Fixed local durability + codec only, under the native writer's seal.
    /// This cannot attest a provider send, ACK or native reservation completion.
    pub(in crate::security_epoch) fn submit_attempt_data(
        &mut self,
        selected: &EpochStore,
        frozen_intent: &[u8],
        action: &Digest,
    ) -> Result<serde_json::Value> {
        self.require_confirmed_data()?;
        ensure!(
            !std::mem::replace(&mut self.refused, true) && self.attempt.is_none(),
            "backup_root_attempt_spent"
        );
        let mut turn = self.files.prepare_attempt_data(selected, frozen_intent)?;
        turn.require_intent_data(frozen_intent)?;
        let body = turn.submit_data()?;
        self.attempt = Some(turn);
        self.attempt_action = Some(action.clone());
        self.attempt_intent = Some(Digest::new(frozen_intent));
        self.refused = false;
        Ok(body)
    }

    pub(in crate::security_epoch) fn observe_attempt_data(
        &mut self,
        frozen_intent: &[u8],
        action: &Digest,
        bytes: &[u8],
    ) -> Result<()> {
        ensure!(
            !std::mem::replace(&mut self.refused, true),
            "backup_root_attempt_refused"
        );
        ensure!(
            self.attempt_action.as_ref() == Some(action)
                && self.attempt_intent.as_ref() == Some(&Digest::new(frozen_intent)),
            "backup_root_attempt_binding_changed"
        );
        let turn = self
            .attempt
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("backup_root_attempt_missing"))?;
        turn.require_intent_data(frozen_intent)?;
        turn.observe_commit_data(200, bytes)?;
        self.files.check_pending()?;
        self.refused = false;
        Ok(())
    }

    /// Comparison within the SAME live native parent only, never a source grant.
    pub(in crate::security_epoch) fn require_attempt_created_data(
        &mut self,
        frozen_intent: &[u8],
        action: &Digest,
    ) -> Result<()> {
        let checked = (|| {
            self.require_confirmed_data()?;
            ensure!(
                self.attempt_action.as_ref() == Some(action)
                    && self.attempt_intent.as_ref() == Some(&Digest::new(frozen_intent)),
                "backup_root_attempt_binding_changed"
            );
            let turn = self
                .attempt
                .as_mut()
                .ok_or_else(|| anyhow::anyhow!("backup_root_attempt_missing"))?;
            turn.require_intent_data(frozen_intent)?;
            turn.require_created_data()?;
            self.files.check_pending()
        })();
        if checked.is_err() {
            self.refuse();
        }
        checked
    }

    pub(in crate::security_epoch) fn refuse(&mut self) {
        self.refused = true;
        self.files.refuse();
        if let Some(attempt) = &mut self.attempt {
            attempt.lose_result_data();
        }
        if let Some(birth) = &mut self.birth {
            birth.lose_data();
        }
    }
}

impl CurrentVolumePhase<'_, '_> {
    pub(in crate::security_epoch::storage_authority) fn check_backup_archive_graph(
        &mut self,
        directory: &File,
        anchor: &DirectoryIdentity,
        journal: &mut PendingBackupRoot,
        exclusion: &mut PendingBackupOperationLock,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check_directory(directory, anchor)?;
            self.check_backup_operation_lock(directory, anchor, exclusion)?;
            let (scope, name) = self
                .reader
                .stage
                .storage()?
                .scheduled_backup_operation_selection_data()?
                .ok_or_else(|| anyhow::anyhow!("scheduled_backup_not_configured"))?;
            ensure!(
                !journal.refused
                    && scope == self.reader.store.scope
                    && scope == self.reader.policy.scope,
                "backup_source_journal_scope_changed"
            );
            journal.owner.check(&mut self.reader.stage)?;
            journal
                .files
                .check_source_inventory(directory, &scope, &name)
        }));
        let journal_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            journal.files.check_pending()
        }));
        let exclusion_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.post_backup_operation_lock(directory, anchor, exclusion)
        }));
        let private_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check_directory(directory, anchor)
        }));
        let native_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.resources.check_current(&mut self.reader)
        }));
        let posts = crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
            journal_post,
            exclusion_post,
            private_post,
            native_post,
        ]);
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&posts, Ok(Ok(()))) {
            journal.refuse();
            exclusion.refuse();
            self.resources.admission = VolumeAdmission::Refused;
            self.reader.acquisition.refuse();
        }
        match crate::security_epoch::bootstrap::settle_scheduled_backup_posts([requested, posts]) {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }

    pub(in crate::security_epoch::storage_authority) fn prepare_backup_operation_lock(
        &mut self,
        directory: &File,
        anchor: &DirectoryIdentity,
        pending: &mut PendingBackupOperationLock,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check_directory(directory, anchor)?;
            let (scope, name) = self
                .reader
                .stage
                .storage()?
                .scheduled_backup_operation_selection_data()?
                .ok_or_else(|| anyhow::anyhow!("scheduled_backup_not_configured"))?;
            ensure!(
                scope == self.reader.store.scope && scope == self.reader.policy.scope,
                "backup_operation_native_scope_changed"
            );
            let birth = self
                .resources
                .backup_operation_birth
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("backup_operation_genuine_birth_missing"))?;
            pending.prepare(directory, birth, scope, name, &mut self.reader.acquisition)?;
            pending.require_locked_data()
        }));
        let posts = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.post_backup_operation_lock(directory, anchor, pending)
        }));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&posts, Ok(Ok(()))) {
            pending.refuse();
            self.resources.admission = VolumeAdmission::Refused;
            self.reader.acquisition.refuse();
        }
        match crate::security_epoch::bootstrap::settle_scheduled_backup_posts([requested, posts]) {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }

    pub(in crate::security_epoch::storage_authority) fn check_backup_operation_lock(
        &mut self,
        directory: &File,
        anchor: &DirectoryIdentity,
        pending: &mut PendingBackupOperationLock,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check_directory(directory, anchor)?;
            let (scope, _) = self
                .reader
                .stage
                .storage()?
                .scheduled_backup_operation_selection_data()?
                .ok_or_else(|| anyhow::anyhow!("scheduled_backup_not_configured"))?;
            ensure!(
                scope == self.reader.store.scope && scope == self.reader.policy.scope,
                "backup_operation_native_scope_changed"
            );
            pending.require_selection(&scope, &self.reader.acquisition)?;
            pending.require_locked_data()
        }));
        let posts = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.post_backup_operation_lock(directory, anchor, pending)
        }));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&posts, Ok(Ok(()))) {
            pending.refuse();
            self.resources.admission = VolumeAdmission::Refused;
            self.reader.acquisition.refuse();
        }
        match crate::security_epoch::bootstrap::settle_scheduled_backup_posts([requested, posts]) {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }

    /// Every entered resource posts independently of clock or sibling errors.
    /// This never reacquires the lock, creates a file or returns a descriptor.
    pub(in crate::security_epoch::storage_authority) fn post_backup_operation_lock(
        &mut self,
        directory: &File,
        anchor: &DirectoryIdentity,
        pending: &mut PendingBackupOperationLock,
    ) -> Result<()> {
        let raw = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| pending.post_data()));
        let birth_directory = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.resources
                .backup_operation_birth
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("backup_operation_genuine_birth_missing"))?
                .post_directory_data(directory)
        }));
        let birth_file = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.resources
                .backup_operation_birth
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("backup_operation_genuine_birth_missing"))?
                .post_file_data()
        }));
        let birth = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let birth = self
                .resources
                .backup_operation_birth
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("backup_operation_genuine_birth_missing"))?;
            birth.require_ready(directory)?;
            if let Some(file) = &pending.file {
                birth.require_same_opened(directory, file)?;
            }
            Ok(())
        }));
        let private = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check_directory(directory, anchor)
        }));
        let native = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.resources.check_current(&mut self.reader)
        }));
        let result = crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
            raw,
            birth_directory,
            birth_file,
            birth,
            private,
            native,
        ]);
        if !matches!(&result, Ok(Ok(()))) {
            pending.refuse();
            self.resources.admission = VolumeAdmission::Refused;
            self.reader.acquisition.refuse();
        }
        match result {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }

    pub(in crate::security_epoch::storage_authority) fn prepare_scheduled_backup_root(
        &mut self,
        directory: &File,
        anchor: &DirectoryIdentity,
    ) -> Result<PendingBackupRoot> {
        let requested = (|| {
            ensure!(
                self.resources.admission == VolumeAdmission::Admitted
                    && matches!(
                        self.reader.authentication,
                        ProviderAuthentication::ConnectionRequest
                    ),
                "backup_root_requires_admitted_current_volume"
            );
            self.check_directory(directory, anchor)?;
            let selected = self
                .reader
                .stage
                .storage()?
                .scheduled_backup_root_selection()?;
            ensure!(
                selected.scope == self.reader.store.scope,
                "backup_root_native_scope_changed"
            );
            let owner = self.reader.stage.capture_same_owner()?;
            let disk = self.reader.profile.digest()?;
            let mut nonce = [0u8; 32];
            getrandom::fill(&mut nonce).map_err(|_| anyhow::anyhow!("backup_root_entropy"))?;
            self.check_directory(directory, anchor)?;
            let files =
                PendingRootFiles::create_pending(directory, &selected, disk, Digest::new(&nonce))?;
            self.check_directory(directory, anchor)?;
            Ok(PendingBackupRoot {
                files,
                owner,
                birth: None,
                attempt: None,
                attempt_action: None,
                attempt_intent: None,
                refused: false,
            })
        })();
        let checked = self.resources.check_current(&mut self.reader);
        if requested.is_err() || checked.is_err() {
            self.resources.admission = VolumeAdmission::Refused;
            self.reader.acquisition.refuse();
        }
        let pending = requested?;
        checked?;
        Ok(pending)
    }

    pub(in crate::security_epoch::storage_authority) fn check_scheduled_backup_root(
        &mut self,
        directory: &File,
        anchor: &DirectoryIdentity,
        pending: &mut PendingBackupRoot,
    ) -> Result<()> {
        let requested = (|| {
            ensure!(!pending.refused, "backup_root_birth_refused");
            self.check_directory(directory, anchor)?;
            pending.owner.check(&mut self.reader.stage)?;
            pending.files.check_pending()?;
            self.check_directory(directory, anchor)
        })();
        let checked = self.resources.check_current(&mut self.reader);
        if requested.is_err() || checked.is_err() {
            self.resources.admission = VolumeAdmission::Refused;
            self.reader.acquisition.refuse();
        }
        requested?;
        checked
    }
}

// Genuine concrete owner compiler controls: no serialization/getter/transfer.
const _: () = {
    macro_rules! assert_not_impl {
        ($type:ty, $bound:path) => {{
            trait Ambiguous<T> {
                fn check() {}
            }
            impl<T: ?Sized> Ambiguous<()> for T {}
            impl<T: ?Sized + $bound> Ambiguous<u8> for T {}
            let _ = <$type as Ambiguous<_>>::check;
        }};
    }
    assert_not_impl!(PendingBackupRoot, Clone);
    assert_not_impl!(PendingBackupRoot, Copy);
    assert_not_impl!(PendingBackupRoot, Default);
    assert_not_impl!(PendingBackupRoot, std::fmt::Debug);
    assert_not_impl!(PendingBackupRoot, Send);
    assert_not_impl!(PendingBackupRoot, Sync);
    assert_not_impl!(PendingBackupRoot, serde::Serialize);
    assert_not_impl!(PendingBackupRoot, serde::Deserialize<'static>);
    assert_not_impl!(PendingBackupRoot, std::os::fd::AsFd);
    assert_not_impl!(PendingBackupRoot, std::os::fd::AsRawFd);
    assert_not_impl!(PendingBackupRoot, std::os::fd::IntoRawFd);
    assert_not_impl!(PendingBackupRoot, std::ops::Deref);
    assert_not_impl!(PendingBackupRoot, AsRef<std::fs::File>);
    assert_not_impl!(PendingBackupRoot, std::borrow::Borrow<std::fs::File>);
    assert_not_impl!(PendingBackupOperationLock, Clone);
    assert_not_impl!(PendingBackupOperationLock, Copy);
    assert_not_impl!(PendingBackupOperationLock, Default);
    assert_not_impl!(PendingBackupOperationLock, std::fmt::Debug);
    assert_not_impl!(PendingBackupOperationLock, Send);
    assert_not_impl!(PendingBackupOperationLock, Sync);
    assert_not_impl!(PendingBackupOperationLock, serde::Serialize);
    assert_not_impl!(PendingBackupOperationLock, serde::Deserialize<'static>);
    assert_not_impl!(PendingBackupOperationLock, std::os::fd::AsFd);
    assert_not_impl!(PendingBackupOperationLock, std::os::fd::AsRawFd);
    assert_not_impl!(PendingBackupOperationLock, std::os::fd::IntoRawFd);
    assert_not_impl!(PendingBackupOperationLock, std::ops::Deref);
    assert_not_impl!(PendingBackupOperationLock, AsRef<std::fs::File>);
    assert_not_impl!(
        PendingBackupOperationLock,
        std::borrow::Borrow<std::fs::File>
    );
    assert_not_impl!(PendingBackupOperationBirth, Clone);
    assert_not_impl!(PendingBackupOperationBirth, Copy);
    assert_not_impl!(PendingBackupOperationBirth, Default);
    assert_not_impl!(PendingBackupOperationBirth, std::fmt::Debug);
    assert_not_impl!(PendingBackupOperationBirth, Send);
    assert_not_impl!(PendingBackupOperationBirth, Sync);
    assert_not_impl!(PendingBackupOperationBirth, serde::Serialize);
    assert_not_impl!(PendingBackupOperationBirth, serde::Deserialize<'static>);
    assert_not_impl!(PendingBackupOperationBirth, std::os::fd::AsFd);
    assert_not_impl!(PendingBackupOperationBirth, std::os::fd::AsRawFd);
    assert_not_impl!(PendingBackupOperationBirth, std::os::fd::IntoRawFd);
    assert_not_impl!(PendingBackupOperationBirth, std::ops::Deref);
    assert_not_impl!(PendingBackupOperationBirth, AsRef<std::fs::File>);
    assert_not_impl!(
        PendingBackupOperationBirth,
        std::borrow::Borrow<std::fs::File>
    );
};

#[cfg(test)]
mod operation_birth_source_tests {
    use quote::ToTokens as _;

    pub(super) fn normalized(source: &str) -> String {
        fn emit(tokens: proc_macro2::TokenStream, out: &mut Vec<String>) {
            let mut joint = None;
            for token in tokens {
                if let proc_macro2::TokenTree::Group(group) = token {
                    joint = None;
                    let (open, close) = match group.delimiter() {
                        proc_macro2::Delimiter::Parenthesis => ("(", ")"),
                        proc_macro2::Delimiter::Brace => ("{", "}"),
                        proc_macro2::Delimiter::Bracket => ("[", "]"),
                        proc_macro2::Delimiter::None => ("", ""),
                    };
                    out.push(open.into());
                    emit(group.stream(), out);
                    out.push(close.into());
                } else {
                    let punctuation = match &token {
                        proc_macro2::TokenTree::Punct(p) => Some((p.as_char(), p.spacing())),
                        _ => None,
                    };
                    let join = match joint {
                        Some(('|', _)) if punctuation.is_some_and(|(c, _)| c == '|') => true,
                        Some(('\'', _)) => true,
                        Some((character, proc_macro2::Spacing::Joint)) => {
                            punctuation.is_some()
                                && matches!(
                                    character,
                                    ':' | '=' | '!' | '<' | '>' | '-' | '+' | '&' | '|'
                                )
                        }
                        _ => false,
                    };
                    if join {
                        out.last_mut().unwrap().push_str(&token.to_string());
                    } else {
                        out.push(token.to_string());
                    }
                    joint = punctuation;
                }
            }
        }
        let mut out = Vec::new();
        emit(source.parse().unwrap(), &mut out);
        out.join(" ")
    }

    pub(super) fn method(source: &str, owner: &str, name: &str) -> String {
        let file = syn::parse_file(source).unwrap();
        let mut bodies = Vec::new();
        for item in file.items {
            let syn::Item::Impl(item) = item else {
                continue;
            };
            let syn::Type::Path(ty) = &*item.self_ty else {
                continue;
            };
            if !ty.path.segments.last().is_some_and(|s| s.ident == owner) {
                continue;
            }
            for item in item.items {
                if let syn::ImplItem::Fn(f) = item
                    && f.sig.ident == name
                {
                    bodies.push(normalized(&f.block.to_token_stream().to_string()));
                }
            }
        }
        assert_eq!(bodies.len(), 1, "actual unique method");
        bodies.pop().unwrap()
    }

    pub(super) fn ordered(body: &str, fragments: &[&str]) -> bool {
        let mut cursor = 0;
        for fragment in fragments {
            let expected = normalized(fragment);
            let Some(offset) = body[cursor..].find(&expected) else {
                return false;
            };
            cursor += offset + expected.len();
        }
        true
    }

    fn wrapper_contract(volume: &str) -> bool {
        let body = method(
            volume,
            "NativeVolumeObservation",
            "create_initial_backup_operation",
        );
        ordered(
            &body,
            &[
                "self.resources.backup_operation_birth = Some(PendingBackupOperationBirth::capture(scope, name));",
                "let requested = std::panic::catch_unwind",
                ".prepare_directory(directory, &mut self.reader.acquisition)?;",
                "self.check_directory(directory, &directory_identity(directory)?)?;",
                "birth.create_file(directory, &mut self.reader.acquisition)?;",
                "birth.require_ready(directory)",
                "let directory_post = std::panic::catch_unwind",
                ".post_directory_data(directory)",
                "let file_post = std::panic::catch_unwind",
                ".post_file_data()",
                "let private_directory_post = std::panic::catch_unwind",
                "self.check_directory(directory, &directory_identity(directory)?)",
                "let native_post = std::panic::catch_unwind",
                "self.check_current()",
                "settle_scheduled_backup_posts([directory_post, file_post, private_directory_post, native_post,])",
                ".refuse();",
                "self.resources.admission = VolumeAdmission::Refused;",
                "self.reader.acquisition.refuse();",
                "settle_scheduled_backup_posts([requested, posts])",
                "std::panic::resume_unwind(panic)",
            ],
        ) && body.matches(&normalized("self.check_directory")).count() == 2
            && body.matches(&normalized("catch_unwind")).count() == 5
    }

    fn profile_bodies(source: &str) -> [String; 3] {
        let syntax = syn::parse_file(source).unwrap();
        [
            "operation_stat_identity",
            "operation_file_identity",
            "operation_no_extended_grants",
        ]
        .map(|name| {
            let functions: Vec<_> = syntax
                .items
                .iter()
                .filter_map(|item| match item {
                    syn::Item::Fn(f) if f.sig.ident == name => Some(f),
                    _ => None,
                })
                .collect();
            assert_eq!(functions.len(), 1);
            normalized(&functions[0].block.to_token_stream().to_string())
        })
    }

    fn complete_profile(bodies: &[String; 3]) -> bool {
        [
            "stat.stx_mask & flags.bits() == flags.bits()",
            "FileType::from_raw_mode(u32::from(stat.stx_mode)) == FileType::RegularFile",
            "stat.stx_ino != 0",
            "stat.stx_nlink == 1",
            "stat.stx_size == 0",
            "stat.stx_uid == rustix::process::geteuid().as_raw()",
            "stat.stx_gid == rustix::process::getegid().as_raw()",
            "stat.stx_mode & 0o7777 == 0o600",
        ]
        .iter()
        .all(|s| bodies[0].contains(&normalized(s)))
            && ordered(
                &bodies[1],
                &[
                    "rustix::io::fcntl_getfd(file)?.contains(rustix::io::FdFlags::CLOEXEC)",
                    "rustix::fs::fcntl_getfl(file)? & OFlags::ACCMODE == OFlags::RDWR",
                    "operation_no_extended_grants(file)?;",
                    "rustix::fs::statx",
                    "AtFlags::EMPTY_PATH",
                    "operation_stat_identity(&stat)",
                ],
            )
            && ordered(
                &bodies[2],
                &[
                    "[\"system.posix_acl_access\", \"system.posix_acl_default\", \"security.capability\",]",
                    "rustix::fs::fgetxattr(file, name, &mut bytes[..])",
                    "Err(rustix::io::Errno::NODATA) => ()",
                    "Ok(_) => anyhow::bail!(\"backup_operation_extended_grants\")",
                    "Err(error) => return Err(error.into())",
                ],
            )
    }

    #[test]
    fn actual_profile_keeps_every_identity_and_acl_descriptor_check_even_outside_effect_vocabulary()
    {
        let bodies = profile_bodies(include_str!("scheduled_backup.rs"));
        assert!(complete_profile(&bodies));
        for (slot, from, to) in [
            (0, "stat.stx_mask & flags.bits() == flags.bits()", "true"),
            (0, "FileType::RegularFile", "FileType::Directory"),
            (0, "stat.stx_ino != 0", "true"),
            (0, "stat.stx_nlink == 1", "true"),
            (0, "stat.stx_size == 0", "true"),
            (
                0,
                "stat.stx_uid == rustix::process::geteuid().as_raw()",
                "true",
            ),
            (
                0,
                "stat.stx_gid == rustix::process::getegid().as_raw()",
                "true",
            ),
            (0, "stat.stx_mode & 0o7777 == 0o600", "true"),
            (
                1,
                "rustix::io::fcntl_getfd(file)?.contains(rustix::io::FdFlags::CLOEXEC)",
                "true",
            ),
            (1, "operation_no_extended_grants(file)?;", "unrelated();"),
            (
                2,
                "rustix::fs::fgetxattr(file, name, &mut bytes[..])",
                "Ok(0)",
            ),
            (2, "Err(rustix::io::Errno::NODATA) => ()", "Err(_) => ()"),
            (2, "\"security.capability\"", "\"security.other\""),
        ] {
            let from = normalized(from);
            assert_eq!(
                bodies[slot].matches(&from).count(),
                1,
                "actual unique profile mutant"
            );
            let mut changed = bodies.clone();
            changed[slot] = changed[slot].replacen(&from, &normalized(to), 1);
            assert!(!complete_profile(&changed));
        }
    }

    #[test]
    fn actual_birth_retains_all_entered_resources_and_posts_the_named_private_directory_on_every_exit()
     {
        let source = include_str!("../native_volume.rs");
        assert!(wrapper_contract(source));
        for (from, to) in [
            (
                ".prepare_directory(directory, &mut self.reader.acquisition)?;",
                ".refuse();",
            ),
            (
                "self.check_directory(directory, &directory_identity(directory)?)?;",
                "Ok::<(), anyhow::Error>(())?;",
            ),
            (
                ".post_directory_data(directory)",
                ".require_ready(directory)",
            ),
            (".post_file_data()", ".require_ready(directory)"),
            (
                "let private_directory_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { self.check_directory(directory, &directory_identity(directory)?) }));",
                "let private_directory_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { Ok::<(), anyhow::Error>(()) }));",
            ),
            ("self.check_current()", "Ok::<(), anyhow::Error>(())"),
            (
                "[directory_post, file_post, private_directory_post, native_post,]",
                "[directory_post, file_post, directory_post, native_post,]",
            ),
            ("[requested, posts]", "[posts, requested]"),
            ("self.reader.acquisition.refuse();", "unrelated();"),
        ] {
            let actual = method(
                source,
                "NativeVolumeObservation",
                "create_initial_backup_operation",
            );
            let from = normalized(from);
            assert_eq!(
                actual.matches(&from).count(),
                1,
                "unique mutation target: {from}"
            );
            let mutant = actual.replacen(&from, &normalized(to), 1);
            assert!(!wrapper_contract(&format!(
                "impl NativeVolumeObservation<'_> {{ fn create_initial_backup_operation() {mutant} }}"
            )));
        }
    }

    fn file_contract(source: &str) -> bool {
        let body = method(source, "PendingBackupOperationBirth", "create_file");
        ordered(
            &body,
            &[
                "std::mem::replace(&mut self.file_attempted, true)",
                "self.post_directory_data(directory)?;",
                "original.remaining()?;",
                "self.file = Some",
                "rustix::fs::openat2",
                "OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW",
                "ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS | ResolveFlags::NO_XDEV",
                "let file = self.file.as_ref()",
                "rustix::fs::fchmod(file, Mode::from_raw_mode(0o600))?;",
                "self.identity = Some(operation_file_identity(file)?);",
                "file.sync_all()?;",
                ".sync_all()?;",
                "self.post_directory_data(directory)?;",
                "self.post_file_data()?;",
                "original.remaining()?;",
                "self.ready = true;",
            ],
        ) && body.matches("openat2").count() == 1
    }

    #[test]
    fn actual_birth_is_create_only_and_roots_the_file_before_metadata_and_durability() {
        let source = include_str!("scheduled_backup.rs");
        assert!(file_contract(source));
        let actual = method(source, "PendingBackupOperationBirth", "create_file");
        for (from, to) in [
            ("OFlags::EXCL", "OFlags::TRUNC"),
            ("ResolveFlags::NO_XDEV", "ResolveFlags::BENEATH"),
            ("self.file = Some", "let unrelated = Some"),
            (
                "self.identity = Some(operation_file_identity(file)?);",
                "unrelated();",
            ),
            ("file.sync_all()?;", "unrelated();"),
            ("self.ready = true;", "self.ready = false;"),
        ] {
            let from = normalized(from);
            assert_eq!(
                actual.matches(&from).count(),
                1,
                "unique mutation target: {from}"
            );
            let mutant = actual.replacen(&from, &normalized(to), 1);
            assert!(!file_contract(&format!(
                "impl PendingBackupOperationBirth {{ fn create_file() {mutant} }}"
            )));
        }
        let directory = method(source, "PendingBackupOperationBirth", "prepare_directory");
        assert!(ordered(
            &directory,
            &[
                "self.directory = Some(directory.try_clone()?);",
                "rustix::fs::fchmod",
                "self.directory_identity = Some",
                "self.post_directory_data(directory)?;",
            ]
        ));
        let volume = include_str!("../native_volume.rs");
        let birth = method(
            volume,
            "NativeVolumeObservation",
            "create_initial_directory",
        );
        assert!(ordered(
            &birth,
            &[
                "scheduled_backup_operation_selection_data()?",
                "self.create_private_initial_directory()?",
                "self.create_initial_backup_operation(&directory, scope, name)?;",
                "let identity = directory_identity(&directory)?;",
                "self.check_directory(&directory, &identity)?;",
            ]
        ));
        let create = method(
            volume,
            "NativeVolumeObservation",
            "create_private_initial_directory",
        );
        assert!(ordered(
            &create,
            &[
                "rustix::fs::mkdirat",
                "self.check_current()?;",
                "rustix::fs::openat2"
            ]
        ));
    }
}

#[cfg(test)]
#[cfg(target_os = "linux")]
mod operation_birth_kernel_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    pub(super) fn scope() -> day2_capabilities::security_epoch::AuthorityScope {
        serde_json::from_str(r#"{"installation":"test","environment":"canary","app":"calendar"}"#)
            .unwrap()
    }

    pub(super) fn prepared(directory: &File) -> Result<PendingBackupOperationBirth> {
        // Real kernel Files and clock only; no native owner, issuer, writer,
        // Source, exclusion lease or transfer permission is constructed.
        let selected = scope();
        let name = crate::deployment::operation_file_name_data(selected.app.as_str())?;
        let mut root = PendingBackupOperationBirth::capture(selected, name);
        let mut original = crate::security_epoch::native_clock::NativeAcquisition::begin(5)?;
        root.prepare_directory(directory, &mut original)?;
        root.create_file(directory, &mut original)?;
        root.require_ready(directory)?;
        Ok(root)
    }

    #[test]
    fn real_mechanical_birth_refuses_existing_or_substituted_files_without_repair() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let directory = File::open(temp.path())?;
        let root = prepared(&directory)?;
        let path = temp.path().join("calendar.operation.lock");
        assert_eq!(
            std::fs::metadata(&path)?.permissions().mode() & 0o7777,
            0o600
        );
        assert!(prepared(&directory).is_err());
        root.require_ready(&directory)?;
        std::fs::rename(&path, temp.path().join("retained.old"))?;
        File::create_new(&path)?.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        assert!(root.require_ready(&directory).is_err());
        assert!(temp.path().join("retained.old").exists());
        assert!(prepared(&directory).is_err());
        Ok(())
    }

    #[test]
    fn real_mechanical_birth_detects_hardlinks_content_mode_and_refusal() -> Result<()> {
        for cut in 0..5 {
            let temp = tempfile::tempdir()?;
            let directory = File::open(temp.path())?;
            let mut root = prepared(&directory)?;
            let path = temp.path().join("calendar.operation.lock");
            match cut {
                0 => std::fs::hard_link(&path, temp.path().join("alias"))?,
                1 => root.file.as_ref().unwrap().set_len(1)?,
                2 => std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640))?,
                3 => rustix::io::fcntl_setfd(
                    root.file.as_ref().unwrap(),
                    rustix::io::FdFlags::empty(),
                )?,
                _ => root.refuse(),
            }
            assert!(root.require_ready(&directory).is_err());
            drop(root);
            assert!(path.exists());
        }
        Ok(())
    }
}

#[cfg(test)]
mod operation_exclusion_source_tests {
    use super::operation_birth_source_tests::{method, normalized, ordered};
    use quote::ToTokens as _;
    use syn::visit::{self, Visit};

    fn settled_array(body: &str, expected: &[&str]) -> bool {
        struct Arrays(Vec<Vec<String>>);
        impl<'ast> Visit<'ast> for Arrays {
            fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
                if let syn::Expr::Path(p) = &*call.func
                    && p.path
                        .segments
                        .last()
                        .is_some_and(|s| s.ident == "settle_scheduled_backup_posts")
                    && call.args.len() == 1
                    && let syn::Expr::Array(a) = &call.args[0]
                {
                    self.0.push(
                        a.elems
                            .iter()
                            .map(|e| normalized(&e.to_token_stream().to_string()))
                            .collect(),
                    );
                }
                visit::visit_expr_call(self, call);
            }
        }
        let mut arrays = Arrays(Vec::new());
        arrays.visit_block(&syn::parse_str(body).unwrap());
        let expected: Vec<_> = expected.iter().map(|s| normalized(s)).collect();
        arrays.0.iter().filter(|a| **a == expected).count() == 1
    }

    fn lock_contract(source: &str) -> bool {
        let prepare = method(source, "PendingBackupOperationLock", "prepare");
        let check = method(source, "PendingBackupOperationLock", "require_selection");
        let posts = method(source, "PendingBackupOperationLock", "post_data");
        let profile = method(source, "PendingBackupOperationBirth", "require_same_opened");
        ordered(
            &prepare,
            &[
                "std::mem::replace(&mut self.attempted, true)",
                "self.original = Some(original.retained_refusal());",
                "birth.require_ready(directory)?;",
                "self.directory = Some(directory.try_clone()?);",
                "self.file = Some",
                "rustix::fs::openat2",
            ],
        ) && ordered(
            &prepare,
            &[
                "OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW",
                "self.identity = Some(operation_file_identity(file)?);",
                "birth.require_same_opened(directory, file)?;",
                "file.try_lock()",
                "self.locked = true;",
            ],
        ) && prepare.matches("try_lock").count() == 1
            && ![
                "OFlags::CREATE",
                "OFlags::TRUNC",
                "OFlags::EXCL",
                "std::env",
            ]
            .iter()
            .any(|s| prepare.contains(&normalized(s)))
            && check.contains(&normalized(".require_same(&original.retained_refusal())"))
            && profile.contains(&normalized("self.identity.as_ref() == Some(&observed)"))
            && !posts.contains("try_lock")
            && settled_array(&posts, &["directory", "file"])
    }

    #[test]
    fn actual_existing_lock_is_the_born_file_and_never_created_adopted_or_reacquired() {
        let source = include_str!("scheduled_backup.rs");
        assert!(lock_contract(source));
        let actual = method(source, "PendingBackupOperationLock", "prepare");
        for (from, to) in [
            ("birth.require_ready(directory)?;", "unrelated();"),
            ("self.file = Some", "let unrelated = Some"),
            (
                "birth.require_same_opened(directory, file)?;",
                "unrelated();",
            ),
            (
                "OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW",
                "OFlags::RDWR | OFlags::CREATE | OFlags::CLOEXEC | OFlags::NOFOLLOW",
            ),
            ("file.try_lock()", "unrelated()"),
        ] {
            let from = normalized(from);
            assert_eq!(actual.matches(&from).count(), 1);
            // Mutate the actual single method, preserving the rest of the source.
            let parsed = syn::parse_file(source).unwrap();
            let mut syntax = parsed;
            for item in &mut syntax.items {
                if let syn::Item::Impl(item) = item
                    && matches!(&*item.self_ty,syn::Type::Path(p)if p.path.is_ident("PendingBackupOperationLock"))
                {
                    for i in &mut item.items {
                        if let syn::ImplItem::Fn(f) = i
                            && f.sig.ident == "prepare"
                        {
                            f.block = syn::parse_str(&actual.replacen(&from, &normalized(to), 1))
                                .unwrap();
                        }
                    }
                }
            }
            assert!(!lock_contract(&syntax.to_token_stream().to_string()));
        }
    }

    #[test]
    fn actual_volume_and_source_keep_all_independent_posts_before_any_disposal() {
        let source = include_str!("scheduled_backup.rs");
        let posted = method(source, "CurrentVolumePhase", "post_backup_operation_lock");
        assert!(ordered(
            &posted,
            &[
                "let raw = std::panic::catch_unwind",
                "let birth_directory = std::panic::catch_unwind",
                ".post_directory_data(directory)",
                "let birth_file = std::panic::catch_unwind",
                ".post_file_data()",
                "let birth = std::panic::catch_unwind",
                "birth.require_same_opened(directory, file)?;",
                "let private = std::panic::catch_unwind",
                "self.check_directory(directory, anchor)",
                "let native = std::panic::catch_unwind",
                "self.resources.check_current(&mut self.reader)"
            ]
        ));
        assert!(settled_array(
            &posted,
            &[
                "raw",
                "birth_directory",
                "birth_file",
                "birth",
                "private",
                "native"
            ]
        ));
        assert_eq!(posted.matches("catch_unwind").count(), 6);
        let file = include_str!("../initial/backup_source.rs");
        let start = method(
            file,
            "CurrentControllerStoragePhase",
            "begin_scheduled_backup_source",
        );
        assert!(ordered(
            &start,
            &[
                "PendingBackupOperationLock::capture_data()",
                "source.prepare_exclusion(guards)?;",
                "source.check(guards)?;",
                "Ok(source)"
            ]
        ));
        let check = method(file, "ControllerBackupPhysical", "check");
        assert!(check.contains(&normalized(
            "self.file.check_backup_operation_lock(&mut self.exclusion)?;"
        )));
        assert!(settled_array(
            &check,
            &["parents", "peer", "file", "exclusion"]
        ));
        let graph = method(file, "ControllerBackupPhysical", "check_archive_graph");
        assert!(graph.contains(&normalized(
            "guards.check_archive_graph(self.file, &mut self.exclusion)"
        )));
    }

    #[test]
    fn actual_journal_exclusion_runs_only_through_held_native_root_and_strict_inventory() {
        let source = include_str!("scheduled_backup.rs");
        let graph = method(source, "CurrentVolumePhase", "check_backup_archive_graph");
        assert!(ordered(
            &graph,
            &[
                "self.check_directory(directory, anchor)?;",
                "self.check_backup_operation_lock(directory, anchor, exclusion)?;",
                "journal.owner.check(&mut self.reader.stage)?;",
                "journal.files.check_source_inventory(directory, &scope, &name)"
            ]
        ));
        assert!(settled_array(
            &graph,
            &[
                "journal_post",
                "exclusion_post",
                "private_post",
                "native_post"
            ]
        ));
        let root = include_str!("../../scheduled_backup/journal/root_files.rs");
        let method = method(root, "PendingRootFiles", "check_source_inventory");
        assert!(ordered(
            &method,
            &[
                "self.check_pending()?;",
                "CreatorData::of(&source_parent.metadata()?) == self.parent_identity",
                "operation_name == crate::deployment::operation_file_name_data(scope.app.as_str())?",
                "source_journal_profile(source_parent, &self.parent, &self.directory, &self.file)?;",
                "only_source_archive_members(source_parent, operation_name, &self.name)?;",
                "only_attempt_journal_member(&self.directory)"
            ]
        ));
        assert!(settled_array(&method, &["requested", "checked"]));
    }

    fn volume_posts_contract(body: &str) -> bool {
        ordered(
            body,
            &[
                "let raw = std::panic::catch_unwind",
                "pending.post_data()",
                "let birth_directory = std::panic::catch_unwind",
                ".post_directory_data(directory)",
                "let birth_file = std::panic::catch_unwind",
                ".post_file_data()",
                "let birth = std::panic::catch_unwind",
                "birth.require_ready(directory)?;",
                "birth.require_same_opened(directory, file)?;",
                "let private = std::panic::catch_unwind",
                "self.check_directory(directory, anchor)",
                "let native = std::panic::catch_unwind",
                "self.resources.check_current(&mut self.reader)",
            ],
        ) && settled_array(
            body,
            &[
                "raw",
                "birth_directory",
                "birth_file",
                "birth",
                "private",
                "native",
            ],
        ) && body.matches("catch_unwind").count() == 6
            && ordered(
                body,
                &[
                    "pending.refuse();",
                    "self.resources.admission = VolumeAdmission::Refused;",
                    "self.reader.acquisition.refuse();",
                ],
            )
    }

    #[test]
    fn every_actual_raw_birth_private_and_native_post_is_required_after_a_primary_failure() {
        let actual = method(
            include_str!("scheduled_backup.rs"),
            "CurrentVolumePhase",
            "post_backup_operation_lock",
        );
        assert!(volume_posts_contract(&actual));
        for (from, to) in [
            ("pending.post_data()", "unrelated()"),
            (".post_directory_data(directory)", ".unrelated(directory)"),
            (".post_file_data()", ".unrelated()"),
            (
                "birth.require_same_opened(directory, file)?;",
                "unrelated();",
            ),
            ("self.check_directory(directory, anchor)", "unrelated()"),
            (
                "self.resources.check_current(&mut self.reader)",
                "unrelated()",
            ),
            (
                "raw, birth_directory, birth_file, birth, private, native",
                "raw, birth_directory, raw, birth, private, native",
            ),
            ("self.reader.acquisition.refuse();", "unrelated();"),
        ] {
            let from = normalized(from);
            assert_eq!(
                actual.matches(&from).count(),
                1,
                "unique mutation target: {from}"
            );
            assert!(!volume_posts_contract(&actual.replacen(
                &from,
                &normalized(to),
                1
            )));
        }
    }

    fn journal_contract(body: &str) -> bool {
        ordered(
            body,
            &[
                "self.check_pending()?;",
                "self.image.binding.scope == *scope",
                "CreatorData::of(&source_parent.metadata()?) == self.parent_identity",
                "operation_name == crate::deployment::operation_file_name_data(scope.app.as_str())?",
                "source_journal_profile(source_parent, &self.parent, &self.directory, &self.file)?;",
                "only_source_archive_members(source_parent, operation_name, &self.name)?;",
                "only_attempt_journal_member(&self.directory)",
                "let checked = std::panic::catch_unwind",
                "self.check_pending()",
            ],
        ) && settled_array(body, &["requested", "checked"])
    }

    #[test]
    fn a_parsed_name_or_another_journal_cannot_replace_the_actual_owned_journal_exclusion() {
        let actual = method(
            include_str!("../../scheduled_backup/journal/root_files.rs"),
            "PendingRootFiles",
            "check_source_inventory",
        );
        assert!(journal_contract(&actual));
        for (from, to) in [
            ("self.image.binding.scope == *scope", "true"),
            (
                "CreatorData::of(&source_parent.metadata()?) == self.parent_identity",
                "true",
            ),
            (
                "source_journal_profile(source_parent, &self.parent, &self.directory, &self.file)?;",
                "unrelated();",
            ),
            (
                "only_source_archive_members(source_parent, operation_name, &self.name)?;",
                "unrelated();",
            ),
            (
                "only_attempt_journal_member(&self.directory)",
                "unrelated()",
            ),
            ("requested, checked", "requested, requested"),
        ] {
            let from = normalized(from);
            assert_eq!(
                actual.matches(&from).count(),
                1,
                "unique mutation target: {from}"
            );
            assert!(!journal_contract(&actual.replacen(
                &from,
                &normalized(to),
                1
            )));
        }
    }
}

#[cfg(test)]
#[cfg(target_os = "linux")]
mod operation_exclusion_kernel_tests {
    use super::operation_birth_kernel_tests::{prepared, scope};
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    // Only mechanical actual Files and a local original are constructed here.
    // These tests do not manufacture an enrolled role, Current, Source or grant.
    #[test]
    fn real_existing_exclusion_interlocks_once_and_a_same_ofd_duplicate_survives_owner_drop()
    -> Result<()> {
        let temp = tempfile::tempdir()?;
        let directory = File::open(temp.path())?;
        let birth = prepared(&directory)?;
        let mut original = crate::security_epoch::native_clock::NativeAcquisition::begin(5)?;
        let mut held = PendingBackupOperationLock::capture_data();
        held.prepare(
            &directory,
            &birth,
            scope(),
            "calendar.operation.lock".into(),
            &mut original,
        )?;
        held.require_locked_data()?;
        held.require_selection(&scope(), &original)?;
        held.post_data()?;
        let competitor = File::options()
            .read(true)
            .write(true)
            .open(temp.path().join("calendar.operation.lock"))?;
        assert!(competitor.try_lock().is_err());
        let same_ofd = held.file.as_ref().unwrap().try_clone()?;
        assert!(
            held.prepare(
                &directory,
                &birth,
                scope(),
                "calendar.operation.lock".into(),
                &mut original
            )
            .is_err()
        );
        drop(held);
        assert!(competitor.try_lock().is_err());
        drop(same_ofd);
        competitor.try_lock()?;
        Ok(())
    }

    #[test]
    fn real_exclusion_refuses_a_replaced_name_changed_profile_or_different_original_without_repair()
    -> Result<()> {
        for cut in 0..3 {
            let temp = tempfile::tempdir()?;
            let directory = File::open(temp.path())?;
            let birth = prepared(&directory)?;
            let mut original = crate::security_epoch::native_clock::NativeAcquisition::begin(5)?;
            let mut held = PendingBackupOperationLock::capture_data();
            held.prepare(
                &directory,
                &birth,
                scope(),
                "calendar.operation.lock".into(),
                &mut original,
            )?;
            let path = temp.path().join("calendar.operation.lock");
            match cut {
                0 => {
                    std::fs::rename(&path, temp.path().join("retained.old"))?;
                    File::create_new(&path)?
                        .set_permissions(std::fs::Permissions::from_mode(0o600))?;
                    assert!(held.post_data().is_err());
                    let competitor = File::options()
                        .read(true)
                        .write(true)
                        .open(temp.path().join("retained.old"))?;
                    assert!(competitor.try_lock().is_err());
                }
                1 => {
                    held.file.as_ref().unwrap().set_len(1)?;
                    assert!(held.post_data().is_err());
                    assert_eq!(std::fs::metadata(&path)?.len(), 1);
                }
                _ => {
                    let mut other =
                        crate::security_epoch::native_clock::NativeAcquisition::begin(5)?;
                    assert!(held.require_selection(&scope(), &other).is_err());
                    // A mismatched original permanently refuses both actual
                    // roots; restoring the earlier input must not repair it.
                    assert!(held.require_selection(&scope(), &original).is_err());
                    assert!(original.remaining().is_err());
                    assert!(other.remaining().is_err());
                    // Negative authority disposition must not release the
                    // mechanical exclusion before its retained owner drops.
                    let competitor = File::options().read(true).write(true).open(&path)?;
                    assert!(competitor.try_lock().is_err());
                }
            }
            held.refuse();
            assert!(held.require_locked_data().is_err());
            drop(held);
            assert!(path.exists());
        }
        Ok(())
    }
}
