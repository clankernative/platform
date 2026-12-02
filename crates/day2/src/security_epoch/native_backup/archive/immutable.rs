//! Mechanical immutable archive DATA. This neither supplies a completed native
//! handoff nor exposes upload, source, signing, exclusion or authority APIs.
//! The actual native caller must independently guard every bounded step with
//! its same retained parent and original; no clock is created here.

use super::{CHUNK, ENTRY_LIMIT, FILE_LIMIT, HistoricalArchive, Identity, hash_text};
use crate::backup_archive::{Manifest, NativeArchiveMember, native_archive_commitment};
use anyhow::{Context, Result, ensure};
use day2_capabilities::Digest;
#[cfg(target_os = "linux")]
use rustix::fs::{Mode, OFlags};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs::File,
    io::Write,
    os::unix::fs::{FileExt, MetadataExt},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

// Same supported native archive profile; no new file/aggregate allowance.
const TOTAL_BYTES: u64 = super::container::PAYLOAD_BYTES;
const MAX_STEPS: usize = 3 * (TOTAL_BYTES as usize).div_ceil(CHUNK)
    + 2 * super::container::FRAMING_BYTES.div_ceil(CHUNK)
    + 7 * ENTRY_LIMIT
    + 8;

struct SealedMember {
    file: File,
    identity: Identity,
    bytes: u64,
    digest: Digest,
    mode: u32,
}

struct Copying {
    path: PathBuf,
    output: File,
    position: u64,
    hash: ring::digest::Context,
}

struct Readback {
    name: String,
    position: u64,
    hash: ring::digest::Context,
}

/// One fixed packed image, never an authorization or native owner. All writes
/// and reads are positional, so an SCM-shared OFD cursor cannot affect bytes.
struct ContainerCopy {
    file: File,
    index: super::container::IndexData,
    index_written: usize,
    written: u64,
    writing_hash: Option<ring::digest::Context>,
    expected_hash: Option<Digest>,
    reading_hash: Option<ring::digest::Context>,
    read: u64,
    identity: Option<Identity>,
}

struct SealedContainerData {
    file: File,
    identity: Identity,
    bytes: u64,
}

const IMAGE_FRAME_BYTES: usize = 96;
const IMAGE_MAGIC: &[u8; 16] = b"DAY2BACKUPIMAGE\0";

/// Mechanical resource custody only. The genuine Source must install this
/// whole state before calling prepare; neither this owner nor its frame grants
/// creator, recipient, ACK, completion or upload permission.
pub(in crate::security_epoch::native_backup) struct ImageDescriptorAttempt {
    readonly: Option<File>,
    identity: Option<Identity>,
    commitment: Option<Digest>,
    frame: Option<[u8; IMAGE_FRAME_BYTES]>,
    capture_packet: Option<Vec<u8>>,
    attempted: bool,
    send_attempted: bool,
    refused: bool,
    local: std::marker::PhantomData<std::rc::Rc<()>>,
}

impl ImageDescriptorAttempt {
    /// Inert construction, before pathname formatting, opening or validation.
    pub(in crate::security_epoch::native_backup) fn capture_data() -> Self {
        Self {
            readonly: None,
            identity: None,
            commitment: None,
            frame: None,
            capture_packet: None,
            attempted: false,
            send_attempted: false,
            refused: false,
            local: std::marker::PhantomData,
        }
    }

    pub(in crate::security_epoch::native_backup) fn refuse_data(&mut self) {
        self.refused = true;
    }

    pub(in crate::security_epoch::native_backup) fn require_binding_data(
        &mut self,
        binding: &day2_completion_page::Binding,
    ) -> Result<()> {
        let checked = (|| {
            ensure!(!self.refused, "backup_image_transfer_refused");
            self.check_descriptor_data()?;
            ensure!(
                self.frame.as_ref().expect("checked image frame")[32..64] == binding.image,
                "backup_image_pending_binding_changed"
            );
            Ok(())
        })();
        if checked.is_err() {
            self.refuse_data();
        }
        checked
    }

    fn check_descriptor_data(&self) -> Result<()> {
        let file = self
            .readonly
            .as_ref()
            .context("backup_image_descriptor_missing")?;
        let identity = self
            .identity
            .context("backup_image_descriptor_identity_missing")?;
        let commitment = self
            .commitment
            .as_ref()
            .context("backup_image_descriptor_commitment_missing")?;
        let frame = self
            .frame
            .as_ref()
            .context("backup_image_descriptor_frame_missing")?;
        let metadata = file.metadata()?;
        require_readonly_image(file, identity, metadata.len())?;
        require_image_frame_data(frame, commitment, &metadata)
    }

    /// Historical public bytes from the EXACT packet passed to sendmsg.
    /// This neither exposes a descriptor nor proves the outer Source posts.
    pub(in crate::security_epoch::native_backup) fn captured_pending_wire_data(
        &self,
    ) -> Result<&[u8]> {
        ensure!(
            self.send_attempted && !self.refused,
            "backup_capture_not_sent"
        );
        #[cfg(target_os = "linux")]
        {
            crate::security_epoch::native_enrollment::capture_pending_wire_data(
                self.capture_packet
                    .as_deref()
                    .context("backup_capture_packet_missing")?,
            )
        }
        #[cfg(not(target_os = "linux"))]
        anyhow::bail!("backup_image_transfer_linux_required")
    }

    /// Mechanical fixed transfer only. The native adapter must retain its
    /// actual Source/requester/original, select its real Submit socket and run
    /// every independent native post. This returns no ACK or completion grant.
    pub(in crate::security_epoch::native_backup) fn send_once_data(
        &mut self,
        socket: std::os::fd::BorrowedFd<'_>,
        pending: &crate::security_epoch::native_enrollment::ScheduledBackupPendingData,
        exclusion: &File,
    ) -> Result<()> {
        let sent = std::mem::replace(&mut self.send_attempted, true);
        let refused = std::mem::replace(&mut self.refused, true);
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<()> {
            ensure!(
                !sent && !refused && self.attempted,
                "backup_image_send_spent"
            );
            self.check_descriptor_data()?;
            #[cfg(target_os = "linux")]
            {
                use rustix::net::{
                    AddressFamily, SendAncillaryBuffer, SendAncillaryMessage, SendFlags,
                    SocketType, sockopt,
                };
                use std::{io::IoSlice, mem::MaybeUninit, os::fd::AsFd};
                ensure!(
                    sockopt::socket_type(socket)? == SocketType::SEQPACKET
                        && sockopt::socket_domain(socket)? == AddressFamily::UNIX,
                    "backup_image_socket_profile"
                );
                let descriptor = self.readonly.as_ref().expect("checked retained descriptor");
                let frame = self.frame.as_ref().expect("checked retained image frame");
                self.capture_packet = Some(
                    crate::security_epoch::native_enrollment::encode_scheduled_backup_capture_data(
                        pending, frame,
                    )?,
                );
                let packet = self
                    .capture_packet
                    .as_ref()
                    .expect("retained exact capture packet");
                // Fixed order and exact count: actual readonly image, then the
                // SAME already-locked open-file description. Never reopen it.
                let descriptors = [descriptor.as_fd(), exclusion.as_fd()];
                let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(2))];
                let mut ancillary = SendAncillaryBuffer::new(&mut space);
                ensure!(
                    ancillary.push(SendAncillaryMessage::ScmRights(&descriptors)),
                    "backup_image_rights_space"
                );
                let bytes = rustix::net::sendmsg(
                    socket,
                    &[IoSlice::new(packet)],
                    &mut ancillary,
                    SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
                )?;
                ensure!(bytes == packet.len(), "backup_capture_partial_send");
                Ok(())
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (socket, pending, exclusion);
                anyhow::bail!("backup_image_transfer_linux_required")
            }
        }));
        // Run even on spent entry, syscall error or unwind. Never move/drop the
        // retained descriptor while these local or outer native posts are owed.
        let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check_descriptor_data()
        }));
        match requested {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(Err(error)) => Err(error),
            Ok(Ok(())) => match checked {
                Err(panic) => std::panic::resume_unwind(panic),
                Ok(result) => {
                    result?;
                    self.refused = false;
                    Ok(())
                }
            },
        }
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
            let _ = <ImageDescriptorAttempt as Ambiguous<_>>::check;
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
    assert_not_impl!(std::os::fd::AsFd);
    assert_not_impl!(std::os::fd::AsRawFd);
    assert_not_impl!(std::ops::Deref);
    assert_not_impl!(AsRef<File>);
    assert_not_impl!(std::borrow::Borrow<File>);
};

// Fixed disjoint comparison frame, never the completion page's ABI. Every
// encoded value is derived from the actual retained container and commitment.
fn image_frame_data(
    commitment: &Digest,
    metadata: &std::fs::Metadata,
) -> Result<[u8; IMAGE_FRAME_BYTES]> {
    ensure!(
        metadata.len() >= super::container::HEADER_BYTES as u64
            && metadata.len() <= super::container::CONTAINER_BYTES,
        "backup_image_transfer_size"
    );
    let hash = day2_assets::hash_part(commitment.as_str())?;
    let mut frame = [0; IMAGE_FRAME_BYTES];
    frame[..16].copy_from_slice(IMAGE_MAGIC);
    frame[16] = 1;
    frame[17] = 1;
    for (slot, pair) in frame[32..64]
        .iter_mut()
        .zip(hash.as_bytes().as_chunks::<2>().0)
    {
        *slot = u8::from_str_radix(std::str::from_utf8(pair)?, 16)?;
    }
    frame[64..72].copy_from_slice(&metadata.len().to_le_bytes());
    frame[72..80].copy_from_slice(&metadata.dev().to_le_bytes());
    frame[80..88].copy_from_slice(&metadata.ino().to_le_bytes());
    Ok(frame)
}

fn require_image_frame_data(
    frame: &[u8],
    commitment: &Digest,
    metadata: &std::fs::Metadata,
) -> Result<()> {
    ensure!(
        frame == image_frame_data(commitment, metadata)?,
        "backup_image_transfer_frame"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
fn require_readonly_image(file: &File, identity: Identity, bytes: u64) -> Result<()> {
    ensure!(
        rustix::fs::fcntl_getfl(file)? & OFlags::ACCMODE == OFlags::RDONLY
            && rustix::io::fcntl_getfd(file)?.contains(rustix::io::FdFlags::CLOEXEC),
        "backup_image_transfer_readonly"
    );
    check_target(file, bytes)?;
    ensure!(
        Identity::of(&file.metadata()?) == identity,
        "backup_image_transfer_identity"
    );
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn require_readonly_image(_file: &File, _identity: Identity, _bytes: u64) -> Result<()> {
    anyhow::bail!("backup_image_transfer_linux_required")
}

/// Only a borrow of the actual historical encoder output. Abandonment drops
/// private partial DATA; a native caller must refuse its own actual parent.
pub(in crate::security_epoch::native_backup) struct ImageCopy<'archive> {
    archive: &'archive HistoricalArchive,
    pending: VecDeque<PathBuf>,
    directories: VecDeque<PathBuf>,
    final_files: VecDeque<PathBuf>,
    copying: Option<Copying>,
    readback: Option<Readback>,
    container: Option<ContainerCopy>,
    files: BTreeMap<String, SealedMember>,
    total: u64,
    steps: usize,
    refused: bool,
    finishing: bool,
    ready: bool,
}

/// Retains the exact sealed byte image, not a pathname or Manifest-only digest.
/// There is intentionally no completed-handoff or uploader constructor/getter.
pub(in crate::security_epoch::native_backup) struct ImmutableArchiveImage {
    manifest: Manifest,
    files: BTreeMap<String, SealedMember>,
    inventory: BTreeMap<String, NativeArchiveMember>,
    commitment: Digest,
    container: SealedContainerData,
}

/// Mechanical cursor only. Each step checks at most one sealed member (or
/// one container); the caller supplies its genuine source pre/post boundary.
pub(in crate::security_epoch::native_backup) struct ImageCheck<'image> {
    image: &'image ImmutableArchiveImage,
    members: std::collections::btree_map::Keys<'image, String, SealedMember>,
    phase: u8,
    refused: bool,
    done: bool,
}

impl ImageCheck<'_> {
    pub(in crate::security_epoch::native_backup) fn step(&mut self) -> Result<bool> {
        let refused = std::mem::replace(&mut self.refused, true);
        ensure!(!refused && !self.done, "backup_image_check_spent");
        match self.phase {
            0 => {
                self.image.check_inventory()?;
                self.phase = 1;
            }
            1 => {
                self.image.container.check()?;
                self.phase = 2;
            }
            2 => match self.members.next() {
                Some(name) => self.image.check_member(name)?,
                None => self.done = true,
            },
            _ => anyhow::bail!("backup_image_check_phase"),
        }
        self.refused = false;
        Ok(self.done)
    }

    pub(in crate::security_epoch::native_backup) fn finish(self) -> Result<()> {
        ensure!(self.done && !self.refused, "backup_image_check_incomplete");
        Ok(())
    }
}

// Index encoding uses String byte order. PathBuf component order is different
// for valid names such as a.b and a/c; never derive wire payload order from it.
fn payload_order(files: &BTreeMap<String, SealedMember>) -> VecDeque<PathBuf> {
    files.keys().map(PathBuf::from).collect()
}

fn image_inventory(
    directories: &BTreeMap<PathBuf, (File, Identity)>,
    files: &BTreeMap<String, SealedMember>,
) -> Result<BTreeMap<String, NativeArchiveMember>> {
    let mut inventory = BTreeMap::new();
    for path in directories.keys() {
        inventory.insert(
            path.to_str().context("backup_image_utf8")?.to_owned(),
            NativeArchiveMember::Directory { mode: 0o700 },
        );
    }
    for (path, member) in files {
        ensure!(
            inventory
                .insert(
                    path.clone(),
                    NativeArchiveMember::File {
                        bytes: member.bytes,
                        sha256: member.digest.clone(),
                        mode: member.mode,
                    }
                )
                .is_none(),
            "backup_image_duplicate"
        );
    }
    Ok(inventory)
}

impl ContainerCopy {
    fn append(&mut self, bytes: &[u8]) -> Result<()> {
        ensure!(
            bytes.len() <= CHUNK && self.identity.is_none(),
            "backup_container_write_state"
        );
        let next = self
            .written
            .checked_add(u64::try_from(bytes.len())?)
            .context("backup_container_size")?;
        ensure!(next <= self.index.container_bytes, "backup_container_size");
        let wrote = self.file.write_at(bytes, self.written)?;
        ensure!(wrote == bytes.len(), "backup_container_short_write");
        self.writing_hash
            .as_mut()
            .context("backup_container_hash")?
            .update(bytes);
        self.written = next;
        Ok(())
    }

    fn index_step(&mut self) -> Result<()> {
        let end = self
            .index_written
            .checked_add(CHUNK)
            .context("backup_container_index")?
            .min(self.index.frame.len());
        ensure!(end > self.index_written, "backup_container_index");
        let count = end - self.index_written;
        let mut buffer = Zeroizing::new([0_u8; CHUNK]);
        buffer[..count].copy_from_slice(&self.index.frame[self.index_written..end]);
        self.append(&buffer[..count])?;
        self.index_written = end;
        Ok(())
    }

    /// Seal, then independently reread one bounded chunk. This does not sample
    /// or renew a native original; the fixed caller still owes every real guard.
    fn finish_step(&mut self) -> Result<bool> {
        ensure!(
            self.written == self.index.container_bytes,
            "backup_container_incomplete"
        );
        if self.identity.is_none() {
            ensure!(
                self.file.metadata()?.len() == self.written,
                "backup_container_size"
            );
            seal_target(&self.file, self.written)?;
            self.identity = Some(Identity::of(&self.file.metadata()?));
            self.expected_hash = Some(Digest::try_from(hash_text(
                self.writing_hash
                    .take()
                    .context("backup_container_hash")?
                    .finish(),
            ))?);
            return Ok(false);
        }
        check_target(&self.file, self.written)?;
        ensure!(
            Some(Identity::of(&self.file.metadata()?)) == self.identity,
            "backup_container_identity"
        );
        if self.read < self.written {
            let count = usize::try_from((self.written - self.read).min(CHUNK as u64))?;
            let mut buffer = Zeroizing::new([0_u8; CHUNK]);
            ensure!(
                self.file.read_at(&mut buffer[..count], self.read)? == count,
                "backup_container_short_read"
            );
            self.reading_hash
                .as_mut()
                .context("backup_container_hash")?
                .update(&buffer[..count]);
            self.read += u64::try_from(count)?;
            return Ok(false);
        }
        let observed = Digest::try_from(hash_text(
            self.reading_hash
                .take()
                .context("backup_container_hash")?
                .finish(),
        ))?;
        ensure!(
            Some(&observed) == self.expected_hash.as_ref(),
            "backup_container_readback"
        );
        Ok(true)
    }

    fn finish(self) -> Result<SealedContainerData> {
        ensure!(
            self.read == self.written
                && self.written == self.index.container_bytes
                && self.reading_hash.is_none()
                && self.expected_hash.is_some(),
            "backup_container_incomplete"
        );
        let data = SealedContainerData {
            file: self.file,
            identity: self.identity.context("backup_container_unsealed")?,
            bytes: self.written,
        };
        data.check()?;
        Ok(data)
    }
}

impl SealedContainerData {
    /// Static all-exit comparison against THIS actual sealed container, never
    /// against a fresh observed substitute. Positive/refused flags and absent
    /// partial setup DATA cannot suppress observation of an entered File.
    fn post_readonly_attempt_data(
        &self,
        commitment: &Digest,
        attempt: &ImageDescriptorAttempt,
    ) -> Result<()> {
        let readonly = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if let Some(file) = &attempt.readonly {
                require_readonly_image(file, self.identity, self.bytes)?;
                if let Some(identity) = attempt.identity {
                    ensure!(
                        identity == self.identity,
                        "backup_image_partial_identity_changed"
                    );
                }
                if let Some(observed) = &attempt.commitment {
                    ensure!(
                        observed == commitment,
                        "backup_image_partial_commitment_changed"
                    );
                }
                if let Some(frame) = &attempt.frame {
                    require_image_frame_data(frame, commitment, &file.metadata()?)?;
                }
            }
            Ok(())
        }));
        let sealed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check()));
        match crate::security_epoch::bootstrap::settle_scheduled_backup_posts([readonly, sealed]) {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }

    /// Fixed nonescaping reopen of this SAME sealed container. A duplicate
    /// descriptor cannot downgrade RW access, so reopen only its retained
    /// creator FD through /proc/self/fd, then prove the exact identity/profile.
    /// Every returned descriptor is installed before any fallible observation.
    /// The caller owes its real Source/original precheck and independent posts.
    fn prepare_readonly_image_data(
        &self,
        commitment: &Digest,
        attempt: &mut ImageDescriptorAttempt,
    ) -> Result<()> {
        let spent = std::mem::replace(&mut attempt.attempted, true);
        let refused = std::mem::replace(&mut attempt.refused, true);
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ensure!(!spent && !refused, "backup_image_transfer_spent");
            self.check()?;
            #[cfg(target_os = "linux")]
            {
                use std::os::fd::AsRawFd;
                // Never a caller path, a duplicate of the RW descriptor or a
                // directory loan. Keep the creator File owned by self.
                attempt.readonly = Some(File::from(rustix::fs::open(
                    format!("/proc/self/fd/{}", self.file.as_raw_fd()),
                    OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
                    Mode::empty(),
                )?));
                let file = attempt
                    .readonly
                    .as_ref()
                    .expect("installed image descriptor");
                require_readonly_image(file, self.identity, self.bytes)?;
                let metadata = file.metadata()?;
                attempt.identity = Some(Identity::of(&metadata));
                attempt.commitment = Some(commitment.clone());
                attempt.frame = Some(image_frame_data(commitment, &metadata)?);
                // Local descriptor/profile post; the whole attempt stays in
                // its parent even when this fails or unwinds.
                require_readonly_image(file, self.identity, self.bytes)
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = commitment;
                anyhow::bail!("backup_image_transfer_linux_required")
            }
        }));
        let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check()));
        match requested {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(Err(error)) => Err(error),
            Ok(Ok(())) => match checked {
                Err(panic) => std::panic::resume_unwind(panic),
                Ok(result) => {
                    result?;
                    attempt.refused = false;
                    Ok(())
                }
            },
        }
    }

    fn check(&self) -> Result<()> {
        check_target(&self.file, self.bytes)?;
        ensure!(
            Identity::of(&self.file.metadata()?) == self.identity,
            "backup_container_identity"
        );
        Ok(())
    }
}

impl<'archive> ImageCopy<'archive> {
    pub(in crate::security_epoch::native_backup) fn new(
        archive: &'archive HistoricalArchive,
    ) -> Result<Self> {
        ensure!(!archive.refused.get(), "backup_image_source_refused");
        archive.tree.check()?;
        ensure!(
            !archive.files.is_empty()
                && archive.files.len() + archive.directories.len() <= ENTRY_LIMIT,
            "backup_image_entry_bound"
        );
        Ok(Self {
            archive,
            pending: archive.files.keys().cloned().collect(),
            directories: archive.directories.keys().cloned().collect(),
            final_files: VecDeque::new(),
            copying: None,
            readback: None,
            container: None,
            files: BTreeMap::new(),
            total: 0,
            steps: 0,
            refused: false,
            finishing: false,
            ready: false,
        })
    }

    /// One create, at most64KiB copy, seal/file check, or bounded4096-name
    /// directory check. Final inventory hashing is separately memory-bounded.
    /// No blocking retry,
    /// callback, source Connection, upload or native observation is hidden here.
    pub(in crate::security_epoch::native_backup) fn step(&mut self) -> Result<bool> {
        ensure!(!self.refused, "backup_image_refused");
        self.refused = true;
        ensure!(!self.archive.refused.get(), "backup_image_source_refused");
        ensure!(!self.ready, "backup_image_spent");
        ensure!(self.steps < MAX_STEPS, "backup_image_step_bound");
        self.steps += 1;
        let done = if let Some(path) = self.directories.pop_front() {
            self.check_directory(&path)?;
            false
        } else if self
            .container
            .as_ref()
            .is_some_and(|container| container.index_written < container.index.frame.len())
        {
            self.container
                .as_mut()
                .context("backup_container_missing")?
                .index_step()?;
            false
        } else if self.finishing {
            if self.readback.is_some() {
                self.readback_step()?;
                false
            } else if let Some(path) = self.final_files.pop_front() {
                self.check_file(&path)?;
                self.readback = Some(Readback {
                    name: path.to_str().context("backup_image_utf8")?.to_owned(),
                    position: 0,
                    hash: ring::digest::Context::new(&ring::digest::SHA256),
                });
                false
            } else {
                let ready = self
                    .container
                    .as_mut()
                    .context("backup_container_missing")?
                    .finish_step()?;
                self.ready = ready;
                ready
            }
        } else if self.copying.is_none() && self.pending.is_empty() {
            let inventory = image_inventory(&self.archive.directories, &self.files)?;
            let index = super::container::encode_index_data(&self.archive.manifest, &inventory)?;
            ensure!(
                index.commitment == self.archive.commitment,
                "backup_container_commitment"
            );
            super::container::decode_index_data(
                &index.frame,
                index.container_bytes,
                &index.commitment,
            )?;
            self.container = Some(ContainerCopy {
                file: create_sealed_target()?,
                index,
                index_written: 0,
                written: 0,
                writing_hash: Some(ring::digest::Context::new(&ring::digest::SHA256)),
                expected_hash: None,
                reading_hash: Some(ring::digest::Context::new(&ring::digest::SHA256)),
                read: 0,
                identity: None,
            });
            self.final_files = payload_order(&self.files);
            self.finishing = true;
            self.directories = self.archive.directories.keys().cloned().collect();
            false
        } else {
            self.copy_step()?;
            false
        };
        self.refused = false;
        Ok(done)
    }

    fn readback_step(&mut self) -> Result<()> {
        let reading = self.readback.as_mut().context("backup_image_readback")?;
        let member = self
            .files
            .get(&reading.name)
            .context("backup_image_member")?;
        ensure!(
            reading.position <= member.bytes,
            "backup_image_readback_bound"
        );
        if reading.position < member.bytes {
            let mut buffer = Zeroizing::new([0_u8; CHUNK]);
            let limit = usize::try_from((member.bytes - reading.position).min(CHUNK as u64))?;
            let read = member
                .file
                .read_at(&mut buffer[..limit], reading.position)?;
            ensure!(read == limit, "backup_image_readback_truncated");
            reading.hash.update(&buffer[..read]);
            self.container
                .as_mut()
                .context("backup_container_missing")?
                .append(&buffer[..read])?;
            reading.position += u64::try_from(read)?;
            return Ok(());
        }
        let reading = self.readback.take().context("backup_image_readback")?;
        ensure!(
            hash_text(reading.hash.finish()) == member.digest.as_str(),
            "backup_image_readback_digest"
        );
        check_target(&member.file, member.bytes)?;
        ensure!(
            Identity::of(&member.file.metadata()?) == member.identity,
            "backup_image_identity"
        );
        Ok(())
    }

    fn check_directory(&self, relative: &Path) -> Result<()> {
        self.archive.tree.check()?;
        let (directory, expected) = self
            .archive
            .directories
            .get(relative)
            .context("backup_image_directory")?;
        let before = directory.metadata()?;
        ensure!(
            Identity::of(&before) == *expected && before.mode() & 0o7777 == 0o700,
            "backup_image_directory_changed"
        );
        let wanted = self
            .archive
            .files
            .keys()
            .chain(self.archive.directories.keys())
            .filter(|path| path.parent() == Some(relative))
            .map(|path| {
                path.file_name()
                    .context("backup_image_member")
                    .and_then(|name| name.to_str().context("backup_image_utf8"))
                    .map(str::to_owned)
            })
            .collect::<Result<BTreeSet<_>>>()?;
        let mut observed = BTreeSet::new();
        for entry in rustix::fs::Dir::read_from(directory)? {
            let entry = entry?;
            let name = entry.file_name().to_bytes();
            if matches!(name, b"." | b"..") {
                continue;
            }
            ensure!(
                name.len() <= 255 && observed.len() < ENTRY_LIMIT,
                "backup_image_directory_bound"
            );
            ensure!(
                observed.insert(std::str::from_utf8(name)?.to_owned()),
                "backup_image_duplicate"
            );
        }
        ensure!(
            observed == wanted && Identity::of(&directory.metadata()?) == *expected,
            "backup_image_inventory"
        );
        Ok(())
    }

    fn check_file(&self, path: &Path) -> Result<()> {
        let source = self
            .archive
            .files
            .get(path)
            .context("backup_image_member")?;
        self.archive
            .tree
            .check_file(path, &source.file, source.identity)?;
        ensure!(
            Identity::of(&source.file.metadata()?) == source.identity,
            "backup_image_source_changed"
        );
        let member = self
            .files
            .get(path.to_str().context("backup_image_utf8")?)
            .context("backup_image_member")?;
        check_target(&member.file, member.bytes)?;
        ensure!(
            Identity::of(&member.file.metadata()?) == member.identity,
            "backup_image_identity"
        );
        Ok(())
    }

    fn copy_step(&mut self) -> Result<()> {
        if self.copying.is_none() {
            let path = self.pending.pop_front().context("backup_image_member")?;
            let held = self
                .archive
                .files
                .get(&path)
                .context("backup_image_member")?;
            self.archive
                .tree
                .check_file(&path, &held.file, held.identity)?;
            let metadata = held.file.metadata()?;
            ensure!(
                Identity::of(&metadata) == held.identity && metadata.len() <= FILE_LIMIT,
                "backup_image_source_changed"
            );
            self.total = self
                .total
                .checked_add(metadata.len())
                .context("backup_image_total")?;
            ensure!(self.total <= TOTAL_BYTES, "backup_image_total");
            self.copying = Some(Copying {
                path,
                output: create_sealed_target()?,
                position: 0,
                hash: ring::digest::Context::new(&ring::digest::SHA256),
            });
            return Ok(());
        }
        let copying = self.copying.as_mut().context("backup_image_copy")?;
        let held = self
            .archive
            .files
            .get(&copying.path)
            .context("backup_image_member")?;
        self.archive
            .tree
            .check_file(&copying.path, &held.file, held.identity)?;
        let before = held.file.metadata()?;
        ensure!(
            Identity::of(&before) == held.identity && copying.position <= before.len(),
            "backup_image_source_changed"
        );
        if copying.position < before.len() {
            let mut buffer = Zeroizing::new([0_u8; CHUNK]);
            let limit = usize::try_from((before.len() - copying.position).min(CHUNK as u64))?;
            let read = held.file.read_at(&mut buffer[..limit], copying.position)?;
            ensure!(read != 0, "backup_image_source_truncated");
            copying.output.write_all(&buffer[..read])?;
            copying.hash.update(&buffer[..read]);
            copying.position += u64::try_from(read)?;
            ensure!(
                Identity::of(&held.file.metadata()?) == held.identity,
                "backup_image_source_changed"
            );
            self.archive
                .tree
                .check_file(&copying.path, &held.file, held.identity)?;
            return Ok(());
        }
        let copying = self.copying.take().context("backup_image_copy")?;
        ensure!(
            hash_text(copying.hash.finish()) == held.digest,
            "backup_image_digest"
        );
        seal_target(&copying.output, copying.position)?;
        let name = copying
            .path
            .to_str()
            .context("backup_image_utf8")?
            .to_owned();
        ensure!(
            self.files
                .insert(
                    name,
                    SealedMember {
                        identity: Identity::of(&copying.output.metadata()?),
                        file: copying.output,
                        bytes: copying.position,
                        digest: Digest::try_from(held.digest.clone())?,
                        mode: before.mode() & 0o7777,
                    }
                )
                .is_none(),
            "backup_image_duplicate"
        );
        Ok(())
    }

    pub(in crate::security_epoch::native_backup) fn finish(self) -> Result<ImmutableArchiveImage> {
        ensure!(!self.archive.refused.get(), "backup_image_source_refused");
        ensure!(
            !self.refused
                && self.ready
                && self.copying.is_none()
                && self.readback.is_none()
                && self.pending.is_empty()
                && self.files.len() == self.archive.files.len(),
            "backup_image_incomplete"
        );
        let inventory = image_inventory(&self.archive.directories, &self.files)?;
        let manifest = crate::json::decode_evidence(&serde_json::to_vec(&self.archive.manifest)?)?;
        let commitment = native_archive_commitment(&manifest, &inventory)?;
        ensure!(
            commitment == self.archive.commitment,
            "backup_image_commitment"
        );
        let image = ImmutableArchiveImage {
            manifest,
            files: self.files,
            inventory,
            commitment,
            container: self
                .container
                .context("backup_container_missing")?
                .finish()?,
        };
        image.check_inventory()?;
        image.container.check()?;
        Ok(image)
    }
}

impl ImmutableArchiveImage {
    pub(in crate::security_epoch::native_backup) fn post_descriptor_data(
        &self,
        attempt: &ImageDescriptorAttempt,
    ) -> Result<()> {
        self.container
            .post_readonly_attempt_data(&self.commitment, attempt)
    }

    /// The only native-facing preparation lends this exact container and its
    /// actual whole-image commitment; there is no caller-selected file/path.
    pub(in crate::security_epoch::native_backup) fn prepare_readonly_image_data(
        &self,
        attempt: &mut ImageDescriptorAttempt,
    ) -> Result<()> {
        self.container
            .prepare_readonly_image_data(&self.commitment, attempt)
    }

    /// Complete historical-image commitment DATA, never a descriptor, native
    /// source, creator proof or permission to sign, transfer or upload.
    pub(in crate::security_epoch::native_backup) fn commitment_data(&self) -> Digest {
        self.commitment.clone()
    }

    pub(in crate::security_epoch::native_backup) fn begin_check(&self) -> ImageCheck<'_> {
        ImageCheck {
            image: self,
            members: self.files.keys(),
            phase: 0,
            refused: false,
            done: false,
        }
    }
    /// Pure bounded inventory DATA check. Each sealed handle is separately
    /// checked by its explicit per-member transition, not hidden in this loop.
    fn check_inventory(&self) -> Result<()> {
        ensure!(
            !self.files.is_empty()
                && self.inventory.len() <= ENTRY_LIMIT
                && self
                    .inventory
                    .values()
                    .filter(|member| matches!(member, NativeArchiveMember::File { .. }))
                    .count()
                    == self.files.len(),
            "backup_image_entry_bound"
        );
        let mut total = 0_u64;
        for (name, member) in &self.files {
            ensure!(
                matches!(self.inventory.get(name), Some(NativeArchiveMember::File { bytes, sha256, mode })
                if *bytes == member.bytes && *sha256 == member.digest && *mode == member.mode),
                "backup_image_inventory"
            );
            total = total
                .checked_add(member.bytes)
                .context("backup_image_total")?;
            ensure!(
                member.bytes <= FILE_LIMIT && total <= TOTAL_BYTES,
                "backup_image_total"
            );
        }
        ensure!(
            native_archive_commitment(&self.manifest, &self.inventory)? == self.commitment,
            "backup_image_commitment"
        );
        Ok(())
    }

    fn check_member(&self, name: &str) -> Result<()> {
        let member = self.files.get(name).context("backup_image_member")?;
        check_target(&member.file, member.bytes)?;
        ensure!(
            Identity::of(&member.file.metadata()?) == member.identity,
            "backup_image_identity"
        );
        Ok(())
    }

    #[cfg(test)]
    fn check(&self) -> Result<()> {
        self.check_inventory()?;
        self.container.check()?;
        for name in self.files.keys() {
            self.check_member(name)?;
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn create_sealed_target() -> Result<File> {
    Ok(File::from(rustix::fs::memfd_create(
        "day2-backup-immutable-member",
        rustix::fs::MemfdFlags::CLOEXEC | rustix::fs::MemfdFlags::ALLOW_SEALING,
    )?))
}

#[cfg(target_os = "linux")]
pub(super) fn check_target(file: &File, bytes: u64) -> Result<()> {
    use rustix::fs::SealFlags;
    let required = SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL;
    ensure!(
        rustix::fs::fcntl_get_seals(file)?.contains(required)
            && file.metadata()?.is_file()
            && file.metadata()?.len() == bytes,
        "backup_image_not_sealed"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
fn seal_target(file: &File, bytes: u64) -> Result<()> {
    use rustix::fs::SealFlags;
    rustix::fs::fcntl_add_seals(
        file,
        SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL,
    )?;
    check_target(file, bytes)
}

#[cfg(not(target_os = "linux"))]
fn create_sealed_target() -> Result<File> {
    anyhow::bail!("backup_image_linux_sealing_required")
}
#[cfg(not(target_os = "linux"))]
pub(super) fn check_target(_file: &File, _bytes: u64) -> Result<()> {
    anyhow::bail!("backup_image_linux_sealing_required")
}
#[cfg(not(target_os = "linux"))]
fn seal_target(_file: &File, _bytes: u64) -> Result<()> {
    anyhow::bail!("backup_image_linux_sealing_required")
}

#[cfg(test)]
#[cfg(not(target_os = "linux"))]
mod unsupported_tests {
    use super::*;

    #[test]
    fn unavailable_kernel_sealing_refuses_instead_of_returning_a_path_or_mutable_image()
    -> Result<()> {
        let file = tempfile::tempfile()?;
        for error in [
            create_sealed_target()
                .err()
                .context("unsupported image target admitted")?,
            check_target(&file, 0).unwrap_err(),
            seal_target(&file, 0).unwrap_err(),
        ] {
            assert_eq!(error.to_string(), "backup_image_linux_sealing_required");
        }
        Ok(())
    }
}

#[cfg(test)]
mod lifetime_fixture {
    use super::*;
    pub(in crate::security_epoch::native_backup) fn resource_lifetime_fixture_data()
    -> Result<(ImmutableArchiveImage, rustix::fd::OwnedFd)> {
        // Deliberately NOT a valid sealed archive or native owner. A real socket
        // endpoint is only a close/retention probe in the actual owning DATA field.
        let (owned, peer) = std::os::unix::net::UnixStream::pair()?;
        let file = File::from(rustix::fd::OwnedFd::from(owned));
        let metadata = file.metadata()?;
        let artifact = Digest::new(b"unqualified lifetime fixture artifact");
        let artifact_root = format!("artifacts/{}", day2_assets::hash_part(artifact.as_str())?);
        let manifest: Manifest = serde_json::from_value(serde_json::json!({
            "format":3,"scope":"installation/environment/app","artifact":artifact,
            "database":Digest::new(b"unqualified lifetime probe"),"rollout_artifacts":null,
            "companion_state":{},"app":"app","authority":{"epoch":"historical-only","revision":1},
            "instance":{"installation":"installation","environment":"environment","apps":{
                "app":{"artifact":artifact_root,"readers":[],"writers":[]}
            }}
        }))?;
        let image = ImmutableArchiveImage {
            manifest,
            files: BTreeMap::new(),
            inventory: BTreeMap::new(),
            commitment: Digest::new(b"not admitted"),
            container: SealedContainerData {
                file,
                identity: Identity::of(&metadata),
                bytes: 0,
            },
        };
        ensure!(
            image.check_inventory().is_err(),
            "unqualified probe unexpectedly valid"
        );
        Ok((image, rustix::fd::OwnedFd::from(peer)))
    }
}
#[cfg(test)]
pub(in crate::security_epoch::native_backup) use lifetime_fixture::resource_lifetime_fixture_data;

#[cfg(test)]
mod container_copy_tests {
    use super::*;
    use std::io::{Seek, SeekFrom};

    fn copying(frame: Vec<u8>, payload: usize) -> Result<ContainerCopy> {
        let container_bytes =
            u64::try_from(frame.len().checked_add(payload).context("test bound")?)?;
        Ok(ContainerCopy {
            file: tempfile::tempfile()?,
            index: super::super::container::IndexData {
                frame: Zeroizing::new(frame),
                container_bytes,
                commitment: Digest::new(b"controlled comparison DATA, no creator"),
            },
            index_written: 0,
            written: 0,
            writing_hash: Some(ring::digest::Context::new(&ring::digest::SHA256)),
            expected_hash: None,
            reading_hash: Some(ring::digest::Context::new(&ring::digest::SHA256)),
            read: 0,
            identity: None,
        })
    }

    #[test]
    fn actual_packed_writer_is_chunked_and_shared_ofd_position_never_selects_bytes() -> Result<()> {
        // Only the production byte writer is exercised: ordinary private files
        // here are NOT sealed image, native or handoff constructors.
        let header = vec![17; CHUNK + 3];
        let payload = vec![29; 31];
        for _ in 0..2 {
            let mut copy = copying(header.clone(), payload.len())?;
            let mut alias = copy.file.try_clone()?;
            while copy.index_written < copy.index.frame.len() {
                alias.seek(SeekFrom::Start(123_456))?;
                let before = copy.written;
                copy.index_step()?;
                assert!(copy.written > before && copy.written - before <= CHUNK as u64);
            }
            alias.seek(SeekFrom::Start(654_321))?;
            copy.append(&payload)?;
            let mut actual = Zeroizing::new(vec![0; header.len() + payload.len()]);
            assert_eq!(copy.file.read_at(&mut actual, 0)?, actual.len());
            assert_eq!(&actual[..header.len()], &header);
            assert_eq!(&actual[header.len()..], &payload);
            assert_eq!(copy.file.metadata()?.len(), copy.index.container_bytes);
            // Complete bytes alone cannot bypass sealing/readback completion.
            assert!(copy.finish().is_err());
        }
        Ok(())
    }

    #[test]
    fn actual_writer_refuses_overbound_chunks_and_detects_truncated_target_before_sealing()
    -> Result<()> {
        let mut copy = copying(vec![1; 7], 0)?;
        assert!(copy.append(&vec![0; CHUNK + 1]).is_err());
        assert_eq!(copy.file.metadata()?.len(), 0);
        copy.index_step()?;
        copy.file.set_len(copy.written - 1)?;
        assert_eq!(
            copy.finish_step().unwrap_err().to_string(),
            "backup_container_size"
        );
        Ok(())
    }

    #[test]
    fn canonical_string_payload_order_is_used_by_the_actual_image_transition() -> Result<()> {
        use quote::ToTokens;
        use syn::visit::Visit;
        let mut files = BTreeMap::new();
        for (name, bytes) in [("a/c", &b"other-data"[..]), ("a.b", &b"first-data"[..])] {
            let file = tempfile::tempfile()?;
            file.write_all_at(bytes, 0)?;
            files.insert(
                name.to_owned(),
                SealedMember {
                    identity: Identity::of(&file.metadata()?),
                    file,
                    bytes: bytes.len() as u64,
                    digest: Digest::new(bytes),
                    mode: 0o600,
                },
            );
        }
        let old_component_order = [PathBuf::from("a.b"), PathBuf::from("a/c")]
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        assert_eq!(
            old_component_order,
            [PathBuf::from("a/c"), PathBuf::from("a.b")]
        );
        let order = payload_order(&files);
        assert_eq!(
            order.iter().cloned().collect::<Vec<_>>(),
            [PathBuf::from("a.b"), PathBuf::from("a/c")]
        );
        let mut packed = copying(vec![7; 3], 20)?;
        packed.index_step()?;
        for path in order {
            let member = &files[path.to_str().context("test path")?];
            let mut bytes = Zeroizing::new([0; 10]);
            assert_eq!(member.file.read_at(&mut *bytes, 0)?, 10);
            packed.append(&*bytes)?;
        }
        let mut actual = Zeroizing::new([0; 20]);
        assert_eq!(packed.file.read_at(&mut *actual, 3)?, 20);
        assert_eq!(&actual[..], b"first-dataother-data");

        // Bind the actual transition to that production helper: a correct
        // duplicate fixture cannot hide restoring the old PathBuf traversal.
        struct Assignments(Vec<String>);
        impl<'ast> Visit<'ast> for Assignments {
            fn visit_expr_assign(&mut self, expr: &'ast syn::ExprAssign) {
                if expr.left.to_token_stream().to_string() == "self . final_files" {
                    self.0.push(expr.right.to_token_stream().to_string());
                }
                syn::visit::visit_expr_assign(self, expr);
            }
        }
        let guarded = |source: &str| -> Result<bool> {
            let file = syn::parse_file(source)?;
            let mut assignments = Assignments(Vec::new());
            assignments.visit_file(&file);
            Ok(assignments.0 == ["payload_order (& self . files)"])
        };
        let source = include_str!("immutable.rs");
        assert!(guarded(source)?);
        let from = concat!("self.final_files = ", "payload_order(&self.files);");
        assert_eq!(source.matches(from).count(), 1);
        let old = source.replacen(
            from,
            "self.final_files = self.archive.files.keys().cloned().collect();",
            1,
        );
        assert!(!guarded(&old)?);
        let bypass = source.replacen(from, "self.final_files = VecDeque::new();", 1);
        assert!(!guarded(&bypass)?);
        Ok(())
    }
}

#[cfg(test)]
mod image_descriptor_tests {
    use super::*;

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn unsupported_platform_cannot_open_or_retry_an_image_descriptor() -> Result<()> {
        let file = tempfile::tempfile()?;
        let image = SealedContainerData {
            identity: Identity::of(&file.metadata()?),
            file,
            bytes: 0,
        };
        let mut attempt = ImageDescriptorAttempt::capture_data();
        for _ in 0..2 {
            assert!(
                image
                    .prepare_readonly_image_data(&Digest::new(b"fixture only"), &mut attempt)
                    .is_err()
            );
            assert!(attempt.attempted && attempt.refused);
            assert!(
                attempt.readonly.is_none()
                    && attempt.identity.is_none()
                    && attempt.commitment.is_none()
                    && attempt.frame.is_none()
            );
        }
        Ok(())
    }

    #[test]
    fn disjoint_image_frame_binds_every_byte_to_exact_commitment_and_actual_file() -> Result<()> {
        let file = tempfile::tempfile()?;
        file.set_len(super::super::container::HEADER_BYTES as u64)?;
        let metadata = file.metadata()?;
        let commitment = Digest::new(b"synthetic image commitment, not a creator");
        let frame = image_frame_data(&commitment, &metadata)?;
        assert_eq!(&frame[..16], b"DAY2BACKUPIMAGE\0");
        assert_eq!(&frame[16..18], &[1, 1]);
        assert_eq!(&frame[18..32], &[0; 14]);
        assert_eq!(&frame[88..], &[0; 8]);
        assert_eq!(&frame[64..72], &metadata.len().to_le_bytes());
        assert_eq!(&frame[72..80], &metadata.dev().to_le_bytes());
        assert_eq!(&frame[80..88], &metadata.ino().to_le_bytes());
        require_image_frame_data(&frame, &commitment, &metadata)?;
        for index in 0..IMAGE_FRAME_BYTES {
            let mut changed = frame;
            changed[index] ^= 1;
            assert!(require_image_frame_data(&changed, &commitment, &metadata).is_err());
        }
        for count in 0..IMAGE_FRAME_BYTES {
            assert!(require_image_frame_data(&frame[..count], &commitment, &metadata).is_err());
        }
        let mut longer = frame.to_vec();
        longer.push(0);
        assert!(require_image_frame_data(&longer, &commitment, &metadata).is_err());
        assert!(require_image_frame_data(&frame, &Digest::new(b"other image"), &metadata).is_err());
        let other = tempfile::tempfile()?;
        other.set_len(metadata.len())?;
        assert!(require_image_frame_data(&frame, &commitment, &other.metadata()?).is_err());
        file.set_len(metadata.len() + 1)?;
        assert!(require_image_frame_data(&frame, &commitment, &file.metadata()?).is_err());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn actual_reopen_is_readonly_same_sealed_file_and_spent_owner_retains_it() -> Result<()> {
        use std::os::fd::AsRawFd;
        let file = create_sealed_target()?;
        let bytes = super::super::container::HEADER_BYTES as u64;
        file.set_len(bytes)?;
        seal_target(&file, bytes)?;
        let metadata = file.metadata()?;
        let image = SealedContainerData {
            file,
            identity: Identity::of(&metadata),
            bytes,
        };
        let commitment = Digest::new(b"mechanical image fixture, no genuine Source");
        let mut attempt = ImageDescriptorAttempt::capture_data();
        image.prepare_readonly_image_data(&commitment, &mut attempt)?;
        assert!(!attempt.refused && attempt.attempted);
        let held = attempt
            .readonly
            .as_ref()
            .context("fixture retained descriptor")?;
        let fd = held.as_raw_fd();
        assert_ne!(fd, image.file.as_raw_fd());
        require_readonly_image(held, image.identity, bytes)?;
        assert!(require_readonly_image(&image.file, image.identity, bytes).is_err());
        assert!(attempt.identity == Some(image.identity));
        require_image_frame_data(
            attempt.frame.as_ref().unwrap(),
            &commitment,
            &held.metadata()?,
        )?;
        assert!(
            image
                .prepare_readonly_image_data(&commitment, &mut attempt)
                .is_err()
        );
        assert!(attempt.refused);
        assert_eq!(attempt.readonly.as_ref().unwrap().as_raw_fd(), fd);
        let panic = std::panic::catch_unwind(|| panic!("independent parent post cut"));
        assert!(panic.is_err());
        require_readonly_image(attempt.readonly.as_ref().unwrap(), image.identity, bytes)?;
        attempt.refuse_data();
        assert!(
            image
                .prepare_readonly_image_data(&commitment, &mut attempt)
                .is_err()
        );
        assert_eq!(attempt.readonly.as_ref().unwrap().as_raw_fd(), fd);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn prepared_image() -> Result<(SealedContainerData, Digest, ImageDescriptorAttempt)> {
        let file = create_sealed_target()?;
        let bytes = super::super::container::HEADER_BYTES as u64;
        file.set_len(bytes)?;
        seal_target(&file, bytes)?;
        let image = SealedContainerData {
            identity: Identity::of(&file.metadata()?),
            file,
            bytes,
        };
        let commitment = Digest::new(b"mechanical descriptor packet, not native authority");
        let mut attempt = ImageDescriptorAttempt::capture_data();
        image.prepare_readonly_image_data(&commitment, &mut attempt)?;
        Ok((image, commitment, attempt))
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn real_partial_readonly_post_ignores_refusal_and_uses_the_retained_container_expectation()
    -> Result<()> {
        // Real sealed kernel Files only, with no native role/Source/recipient.
        // MODEL a signer/precheck refusal after the readonly open, including a
        // cut before the attempt's metadata/frame bookkeeping was installed.
        let (image, commitment, mut attempt) = prepared_image()?;
        attempt.refused = true;
        attempt.identity = None;
        attempt.commitment = None;
        attempt.frame = None;
        image.post_readonly_attempt_data(&commitment, &attempt)?;
        let original = attempt.readonly.take().unwrap();
        let (other, _, mut foreign) = prepared_image()?;
        assert!(other.identity != image.identity && other.bytes == image.bytes);
        attempt.readonly = foreign.readonly.take();
        assert!(
            image
                .post_readonly_attempt_data(&commitment, &attempt)
                .is_err()
        );
        // The first real file remains retained across the failed comparison;
        // neither observed replacement metadata nor a refused flag repairs it.
        require_readonly_image(&original, image.identity, image.bytes)?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn actual_capture_packet_transfers_exact_image_and_same_lock_ofd_and_never_retries()
    -> Result<()> {
        use rustix::net::{
            AddressFamily, PidfdRightsCount, ReceivedPidfdRights, SocketFlags, SocketType, sockopt,
        };
        use std::{
            io::IoSliceMut,
            os::fd::{AsFd, AsRawFd},
        };
        let (_image, commitment, mut attempt) = prepared_image()?;
        let pending =
            crate::security_epoch::native_enrollment::scheduled_backup_pending_fixture_data()?;
        let lock_root = tempfile::tempdir()?;
        let lock_path = lock_root.path().join("mechanical.lock");
        let lock = File::options()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&lock_path)?;
        lock.try_lock()?;
        let competitor = File::options().read(true).write(true).open(&lock_path)?;
        let held = attempt.readonly.as_ref().unwrap().as_raw_fd();
        let (sender, receiver) = rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )?;
        sockopt::set_socket_passcred(&receiver, true)?;
        sockopt::set_socket_passpidfd(&receiver, true)?;
        attempt.send_once_data(sender.as_fd(), &pending, &lock)?;
        assert!(attempt.send_attempted && !attempt.refused);
        let mut bytes = [0; 1140];
        // Mechanical same-process kernel receipt only, not a native creator
        // join. Keep the packet's credentials/pidfd alive through all checks.
        let packet = rustix::net::recv_pidfd_rights_packet(
            receiver.as_fd(),
            &mut [IoSliceMut::new(&mut bytes)],
            PidfdRightsCount::Two,
        )?;
        let decoded =
            crate::security_epoch::native_enrollment::decode_scheduled_backup_capture_data(
                &bytes[..packet.packet.bytes],
            )?;
        assert!(decoded.pending == pending);
        let ReceivedPidfdRights::Two([right, received_lock]) = packet.rights else {
            anyhow::bail!("fixture rights arity")
        };
        let file = File::from(right);
        let metadata = file.metadata()?;
        require_readonly_image(&file, attempt.identity.unwrap(), metadata.len())?;
        require_image_frame_data(&decoded.image, &commitment, &metadata)?;
        let received_lock = File::from(received_lock);
        assert_eq!(received_lock.metadata()?.ino(), lock.metadata()?.ino());
        assert!(competitor.try_lock().is_err());
        assert!(
            attempt
                .send_once_data(sender.as_fd(), &pending, &lock)
                .is_err()
        );
        assert!(attempt.refused);
        assert_eq!(attempt.readonly.as_ref().unwrap().as_raw_fd(), held);
        let mut extra = [0];
        assert_eq!(
            rustix::net::recv(&receiver, &mut extra, rustix::net::RecvFlags::DONTWAIT).unwrap_err(),
            rustix::io::Errno::AGAIN
        );
        attempt.check_descriptor_data()?;
        drop(lock);
        assert!(competitor.try_lock().is_err());
        drop(received_lock);
        competitor.try_lock()?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn actual_wrong_socket_keeps_image_and_permanently_refuses_a_later_valid_socket() -> Result<()>
    {
        use rustix::net::{AddressFamily, SocketFlags, SocketType};
        use std::os::fd::{AsFd, AsRawFd};
        let (_image, _commitment, mut attempt) = prepared_image()?;
        let pending =
            crate::security_epoch::native_enrollment::scheduled_backup_pending_fixture_data()?;
        let exclusion = tempfile::tempfile()?;
        exclusion.try_lock()?;
        let held = attempt.readonly.as_ref().unwrap().as_raw_fd();
        let (wrong, _peer) = rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC,
            None,
        )?;
        assert_eq!(
            attempt
                .send_once_data(wrong.as_fd(), &pending, &exclusion)
                .unwrap_err()
                .to_string(),
            "backup_image_socket_profile"
        );
        let (valid, receiving) = rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )?;
        assert!(
            attempt
                .send_once_data(valid.as_fd(), &pending, &exclusion)
                .is_err()
        );
        assert!(attempt.refused && attempt.send_attempted);
        assert_eq!(attempt.readonly.as_ref().unwrap().as_raw_fd(), held);
        let mut extra = [0];
        assert_eq!(
            rustix::net::recv(&receiving, &mut extra, rustix::net::RecvFlags::DONTWAIT)
                .unwrap_err(),
            rustix::io::Errno::AGAIN
        );
        attempt.check_descriptor_data()?;
        Ok(())
    }

    #[test]
    fn actual_image_preparation_installs_the_only_descriptor_before_observing_it() {
        use quote::ToTokens;
        fn actual(source: &str) -> bool {
            let file = syn::parse_file(source).unwrap();
            let methods=file.items.iter().filter_map(|i|match i {syn::Item::Impl(i) if matches!(&*i.self_ty,syn::Type::Path(p) if p.path.is_ident("SealedContainerData"))=>Some(i),_=>None}).flat_map(|i|i.items.iter()).filter_map(|i|match i {syn::ImplItem::Fn(f) if f.sig.ident=="prepare_readonly_image_data"=>Some(f),_=>None}).collect::<Vec<_>>();
            let [method] = methods.as_slice() else {
                return false;
            };
            let expected_post: syn::Stmt = syn::parse_str("let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check()));").unwrap();
            let posts=method.block.stmts.iter().filter(|stmt|matches!(stmt,syn::Stmt::Local(local) if matches!(&local.pat,syn::Pat::Ident(p) if p.ident=="checked"))).collect::<Vec<_>>();
            if posts.len() != 1
                || posts[0].to_token_stream().to_string()
                    != expected_post.to_token_stream().to_string()
            {
                return false;
            }
            let body = method.block.to_token_stream().to_string();
            let mut remaining = body.as_str();
            for step in [
                "replace (& mut attempt . attempted , true)",
                "replace (& mut attempt . refused , true)",
                "catch_unwind",
                "ensure ! (! spent && ! refused",
                "self . check ()",
                "attempt . readonly = Some (File :: from (rustix :: fs :: open",
                "self . file . as_raw_fd ()",
                "let file = attempt . readonly . as_ref ()",
                "require_readonly_image",
                "attempt . identity = Some",
                "attempt . frame = Some",
                "let checked",
                "self . check ()",
                "match requested",
                "attempt . refused = false",
            ] {
                let Some((_, tail)) = remaining.split_once(step) else {
                    return false;
                };
                remaining = tail;
            }
            body.matches("rustix :: fs :: open").count() == 1
                && body.contains("\"/proc/self/fd/{}\"")
                && !body.contains("try_clone")
                && !body.contains(". take (")
        }
        let source = include_str!("immutable.rs")
            .split("\n#[cfg(test)]\nmod")
            .next()
            .unwrap();
        assert!(actual(source));
        let parsed = syn::parse_file(source).unwrap();
        let method=parsed.items.iter().filter_map(|i|match i{syn::Item::Impl(i) if matches!(&*i.self_ty,syn::Type::Path(p) if p.path.is_ident("SealedContainerData"))=>Some(i),_=>None}).flat_map(|i|i.items.iter()).find_map(|i|match i{syn::ImplItem::Fn(f) if f.sig.ident=="prepare_readonly_image_data"=>Some(f),_=>None}).unwrap();
        let method = method.to_token_stream().to_string();
        let normal = parsed.to_token_stream().to_string();
        assert_eq!(normal.matches(&method).count(), 1);
        for (old, new) in [
            ("rustix :: fs :: open", "rustix :: fs :: other"),
            ("self . file . as_raw_fd ()", "foreign . as_raw_fd ()"),
            ("attempt . identity = Some", "attempt . other = Some"),
            ("let checked =", "let omitted ="),
            ("! spent && ! refused", "true"),
        ] {
            assert_eq!(method.matches(old).count(), 1);
            assert!(!actual(&normal.replacen(
                &method,
                &method.replacen(old, new, 1),
                1
            )));
        }
        let guard: syn::Stmt =
            syn::parse_str("ensure!(!spent && !refused, \"backup_image_transfer_spent\");")
                .unwrap();
        let guard = guard.to_token_stream().to_string();
        assert_eq!(method.matches(&guard).count(), 1);
        let without = method.replacen(&guard, "", 1);
        let before = "let requested = std :: panic :: catch_unwind";
        assert_eq!(without.matches(before).count(), 1);
        let changed = without.replacen(before, &format!("{guard}{before}"), 1);
        assert!(!actual(&normal.replacen(&method, &changed, 1)));
        let normal = syn::parse_file(source)
            .unwrap()
            .to_token_stream()
            .to_string();
        let post:syn::Stmt=syn::parse_str("let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check()));").unwrap();
        let target = post.to_token_stream().to_string();
        assert_eq!(normal.matches(&target).count(), 1);
        for changed in [
            "let checked=Ok(Ok(()));",
            "let checked=if requested.is_ok() {std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check()))} else {Ok(Ok(()))};",
        ] {
            let changed: syn::Stmt = syn::parse_str(changed).unwrap();
            assert!(!actual(&normal.replacen(
                &target,
                &changed.to_token_stream().to_string(),
                1
            )));
        }
    }

    #[test]
    fn actual_image_send_is_one_fixed_rights_attempt_with_an_unconditional_retained_post() {
        use quote::ToTokens;
        fn guarded(source: &str) -> bool {
            let parsed = syn::parse_file(source).unwrap();
            let methods=parsed.items.iter().filter_map(|i|match i {syn::Item::Impl(i) if matches!(&*i.self_ty,syn::Type::Path(p) if p.path.is_ident("ImageDescriptorAttempt"))=>Some(i),_=>None}).flat_map(|i|i.items.iter()).filter_map(|i|match i {syn::ImplItem::Fn(f) if f.sig.ident=="send_once_data"=>Some(f),_=>None}).collect::<Vec<_>>();
            let [method] = methods.as_slice() else {
                return false;
            };
            let post:syn::Stmt=syn::parse_str("let checked=std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { self.check_descriptor_data() }));").unwrap();
            let posts=method.block.stmts.iter().filter(|s|matches!(s,syn::Stmt::Local(l) if matches!(&l.pat,syn::Pat::Ident(p) if p.ident=="checked"))).collect::<Vec<_>>();
            if posts.len() != 1
                || posts[0].to_token_stream().to_string() != post.to_token_stream().to_string()
            {
                return false;
            }
            let body = method.block.to_token_stream().to_string();
            let mut remaining = body.as_str();
            for part in [
                "replace (& mut self . send_attempted , true)",
                "replace (& mut self . refused , true)",
                "catch_unwind",
                "! sent && ! refused && self . attempted",
                "self . check_descriptor_data () ?",
                "sockopt :: socket_type",
                "SocketType :: SEQPACKET",
                "sockopt :: socket_domain",
                "AddressFamily :: UNIX",
                "self . capture_packet = Some",
                "encode_scheduled_backup_capture_data (pending , frame ,)",
                "let packet = self . capture_packet . as_ref ()",
                "let descriptors = [descriptor . as_fd () , exclusion . as_fd ()]",
                "ScmRights (2)",
                "SendAncillaryMessage :: ScmRights (& descriptors)",
                "rustix :: net :: sendmsg",
                "IoSlice :: new (packet)",
                "SendFlags :: DONTWAIT | SendFlags :: NOSIGNAL",
                "bytes == packet . len ()",
                "let checked",
                "self . check_descriptor_data ()",
                "match requested",
                "self . refused = false",
            ] {
                let Some((_, tail)) = remaining.split_once(part) else {
                    return false;
                };
                remaining = tail;
            }
            body.matches("rustix :: net :: sendmsg").count() == 1
                && !body.contains(". take (")
                && !body.contains("drop (")
                && !body.contains("loop {")
        }
        let source = include_str!("immutable.rs")
            .split("\n#[cfg(test)]\nmod")
            .next()
            .unwrap();
        assert!(guarded(source));
        let normal = syn::parse_file(source)
            .unwrap()
            .to_token_stream()
            .to_string();
        for (old, new) in [
            ("! sent && ! refused && self . attempted", "true"),
            ("SocketType :: SEQPACKET", "SocketType :: STREAM"),
            ("AddressFamily :: UNIX", "AddressFamily :: INET"),
            ("ScmRights (2)", "ScmRights (1)"),
            ("ScmRights (2)", "ScmRights (3)"),
            (
                "SendFlags :: DONTWAIT | SendFlags :: NOSIGNAL",
                "SendFlags :: NOSIGNAL",
            ),
            (
                "[descriptor . as_fd () , exclusion . as_fd ()]",
                "[foreign . as_fd () , exclusion . as_fd ()]",
            ),
            (
                "[descriptor . as_fd () , exclusion . as_fd ()]",
                "[descriptor . as_fd ()]",
            ),
            (
                "[descriptor . as_fd () , exclusion . as_fd ()]",
                "[exclusion . as_fd () , descriptor . as_fd ()]",
            ),
            (
                "[descriptor . as_fd () , exclusion . as_fd ()]",
                "[descriptor . as_fd () , descriptor . as_fd ()]",
            ),
            (
                "encode_scheduled_backup_capture_data (pending , frame ,)",
                "encode_scheduled_backup_capture_data (other_pending , frame ,)",
            ),
            (
                "encode_scheduled_backup_capture_data (pending , frame ,)",
                "encode_scheduled_backup_capture_data (pending , other_frame ,)",
            ),
            ("IoSlice :: new (packet)", "IoSlice :: new (frame)"),
            ("bytes == packet . len ()", "true"),
            ("bytes == packet . len ()", "bytes == IMAGE_FRAME_BYTES"),
        ] {
            assert_eq!(normal.matches(old).count(), 1);
            assert!(!guarded(&normal.replacen(old, new, 1)));
        }
        let post:syn::Stmt=syn::parse_str("let checked=std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { self.check_descriptor_data() }));").unwrap();
        let target = post.to_token_stream().to_string();
        assert_eq!(normal.matches(&target).count(), 1);
        for changed in [
            "let checked=Ok(Ok(()));",
            "let checked=if requested.is_ok(){std::panic::catch_unwind(std::panic::AssertUnwindSafe(||self.check_descriptor_data()))}else{Ok(Ok(()))};",
        ] {
            let changed: syn::Stmt = syn::parse_str(changed).unwrap();
            assert!(!guarded(&normal.replacen(
                &target,
                &changed.to_token_stream().to_string(),
                1
            )));
        }
    }
}

#[cfg(test)]
#[cfg(target_os = "linux")]
mod tests {
    use super::*;

    #[test]
    fn fresh_sealed_member_refuses_writes_growth_shrink_and_unsealed_substitution() -> Result<()> {
        use rustix::fs::SealFlags;
        let mut file = create_sealed_target()?;
        assert!(rustix::io::fcntl_getfd(&file)?.contains(rustix::io::FdFlags::CLOEXEC));
        file.write_all(b"controlled historical DATA, not an authority fixture")?;
        let bytes = file.metadata()?.len();
        let mut prior_alias = file.try_clone()?;
        assert!(check_target(&file, bytes).is_err());
        seal_target(&file, bytes)?;
        assert!(file.write_all(b"changed").is_err());
        assert!(prior_alias.write_all(b"changed").is_err());
        assert!(file.set_len(bytes - 1).is_err());
        assert!(file.set_len(bytes + 1).is_err());
        check_target(&prior_alias, bytes)?;
        assert!(check_target(&file, bytes + 1).is_err());
        let mut unsealed = create_sealed_target()?;
        unsealed.write_all(&vec![0; usize::try_from(bytes)?])?;
        assert!(check_target(&unsealed, bytes).is_err());
        rustix::fs::fcntl_add_seals(
            &unsealed,
            SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL,
        )?;
        assert!(check_target(&unsealed, bytes).is_err());
        assert!(seal_target(&unsealed, bytes).is_err());
        let required = SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL;
        for absent in [
            SealFlags::WRITE,
            SealFlags::GROW,
            SealFlags::SHRINK,
            SealFlags::SEAL,
        ] {
            let mut target = create_sealed_target()?;
            target.write_all(b"fixture")?;
            let mut incomplete = required;
            incomplete.remove(absent);
            rustix::fs::fcntl_add_seals(&target, incomplete)?;
            assert!(check_target(&target, 7).is_err());
        }
        Ok(())
    }
}

// Normal Build fixture only: actual production encoder and sealing machinery,
// never a native owner, accepting handoff, destination or upload constructor.
#[cfg(test)]
#[cfg(target_os = "linux")]
pub(super) fn fixture_cuts(
    image: &super::super::SnapshotImage,
    manifest: &Manifest,
    artifact: &crate::artifact::LoadedArtifact,
) -> Result<()> {
    use super::super::{CopyProgress, SnapshotImage};
    use super::ArchiveWriter;
    let fresh = || -> Result<HistoricalArchive> {
        let copied = SnapshotImage {
            bytes: Zeroizing::new(image.bytes.to_vec()),
        };
        let manifest = crate::json::decode_evidence(&serde_json::to_vec(manifest)?)?;
        let mut writer = ArchiveWriter::new(copied, manifest, artifact)?;
        while writer.step()? != CopyProgress::Complete {}
        writer.finish()
    };
    // Mechanical DATA fixture only. The extra controlled paths exercise the
    // actual production packer, not admitted artifact/native-source authority.
    // PathBuf and canonical String order disagree for a.b versus a/c.
    {
        let mut archive = fresh()?;
        archive.tree.create_directory(Path::new("a"))?;
        for (name, bytes) in [("a.b", &b"first-data"[..]), ("a/c", &b"other-data"[..])] {
            let mut file = archive.tree.create_file(Path::new(name), false)?;
            file.write_all(bytes)?;
            archive.files.insert(
                PathBuf::from(name),
                super::HeldFile {
                    identity: Identity::of(&file.metadata()?),
                    file,
                    digest: crate::digest(bytes),
                },
            );
        }
        let a = super::super::files::directory_at(&archive.tree.root, "a")?;
        archive.directories.insert(
            PathBuf::from("a"),
            (a.try_clone()?, Identity::of(&a.metadata()?)),
        );
        let root_identity = Identity::of(&archive.tree.root.metadata()?);
        archive
            .directories
            .get_mut(Path::new(""))
            .context("fixture root")?
            .1 = root_identity;
        let mut inventory = BTreeMap::new();
        for name in archive.directories.keys() {
            inventory.insert(
                name.to_str().context("fixture name")?.to_owned(),
                NativeArchiveMember::Directory { mode: 0o700 },
            );
        }
        for (name, held) in &archive.files {
            let m = held.file.metadata()?;
            inventory.insert(
                name.to_str().context("fixture name")?.to_owned(),
                NativeArchiveMember::File {
                    bytes: m.len(),
                    sha256: Digest::try_from(held.digest.clone())?,
                    mode: m.mode() & 0o7777,
                },
            );
        }
        archive.commitment = native_archive_commitment(&archive.manifest, &inventory)?;
        let mut copying = ImageCopy::new(&archive)?;
        while !copying.step()? {}
        let image = copying.finish()?;
        // Actual production cursor: pure inventory, one container, then one
        // held member per explicit step. These are mechanical kernel checks,
        // not genuine native owners or source/creator provenance.
        let mut checked = image.begin_check();
        assert!(!checked.step()?);
        assert!(!checked.step()?);
        for _ in 0..image.files.len() {
            assert!(!checked.step()?);
        }
        assert!(checked.step()?);
        checked.finish()?;
        assert!(image.begin_check().finish().is_err());
        let mut refused = image.begin_check();
        refused.phase = 3;
        assert!(refused.step().is_err());
        refused.phase = 0;
        assert!(refused.step().is_err());
        assert!(refused.finish().is_err());
        let mut spent = image.begin_check();
        while !spent.step()? {}
        assert!(spent.step().is_err());
        assert!(spent.finish().is_err());
        let mut header = [0; super::container::HEADER_BYTES];
        image.container.file.read_exact_at(&mut header, 0)?;
        let index_bytes = usize::try_from(u64::from_be_bytes(header[16..24].try_into()?))?;
        let mut frame = Zeroizing::new(vec![0; header.len() + index_bytes]);
        image.container.file.read_exact_at(&mut frame, 0)?;
        let decoded =
            super::container::decode_index_data(&frame, image.container.bytes, &image.commitment)?;
        let mut offset = frame.len() as u64;
        let mut observed = BTreeMap::new();
        for (name, entry) in decoded {
            if let NativeArchiveMember::File { bytes, .. } = entry {
                if name == "a.b" || name == "a/c" {
                    let mut actual = Zeroizing::new([0; 10]);
                    assert_eq!(bytes, actual.len() as u64);
                    image.container.file.read_exact_at(&mut *actual, offset)?;
                    observed.insert(name, *actual);
                }
                offset += bytes;
            }
        }
        assert_eq!(
            observed,
            BTreeMap::from([
                ("a.b".into(), *b"first-data"),
                ("a/c".into(), *b"other-data")
            ])
        );
        assert_eq!(offset, image.container.bytes);
    }
    for _ in 0..2 {
        let archive = fresh()?;
        let mut copying = ImageCopy::new(&archive)?;
        while !copying.step()? {}
        let mut frozen = copying.finish()?;
        frozen.check()?;
        let expected = std::fs::read(archive.directory().join("backup.json"))?;
        std::fs::write(archive.directory().join("backup.json"), b"{}")?;
        // Changing/replacing the named source cannot alter the held image.
        frozen.check()?;
        let member = frozen
            .files
            .get("backup.json")
            .context("backup_image_fixture_manifest")?;
        let mut received = vec![0; expected.len()];
        member.file.read_exact_at(&mut received, 0)?;
        assert_eq!(received, expected);
        assert!(archive.check().is_err());
        let held = frozen.files.remove("backup.json").unwrap();
        assert!(frozen.check().is_err());
        frozen.files.insert("backup.json".into(), held);
        frozen.check()?;
        let row = frozen.inventory.remove("backup.json").unwrap();
        assert!(frozen.check().is_err());
        frozen.inventory.insert("backup.json".into(), row);
        frozen.check()?;
        frozen.inventory.insert(
            "extra".into(),
            NativeArchiveMember::Directory { mode: 0o700 },
        );
        assert!(frozen.check().is_err());
        frozen.inventory.remove("extra");
        let held = frozen.files.get_mut("backup.json").unwrap();
        let mut replacement = create_sealed_target()?;
        replacement.write_all(&vec![0; usize::try_from(held.bytes)?])?;
        seal_target(&replacement, held.bytes)?;
        let original = std::mem::replace(&mut held.file, replacement);
        assert!(frozen.check().is_err());
        frozen.files.get_mut("backup.json").unwrap().file = original;
        frozen.check()?;

        let archive = fresh()?;
        let mut copying = ImageCopy::new(&archive)?;
        std::fs::write(archive.directory().join("backup.json"), b"{}")?;
        loop {
            match copying.step() {
                Ok(false) => {}
                Ok(true) => anyhow::bail!("changed archive was accepted"),
                Err(_) => break,
            }
        }
        assert!(copying.step().is_err());
        assert!(copying.finish().is_err());

        let archive = fresh()?;
        let mut copying = ImageCopy::new(&archive)?;
        loop {
            assert!(!copying.step()?);
            if let Some(member) = &copying.copying
                && member.path == Path::new("backup.json")
                && member.position == archive.files[&member.path].file.metadata()?.len()
            {
                let mut byte = [0];
                member.output.read_exact_at(&mut byte, 0)?;
                byte[0] ^= 1;
                member.output.write_all_at(&byte, 0)?;
                break;
            }
        }
        // Mutate the actual target before sealing, after its source hash was
        // collected. Only the real sealed-target readback can detect this cut.
        loop {
            match copying.step() {
                Ok(false) => {}
                Ok(true) => anyhow::bail!("changed sealed target was accepted"),
                Err(error) => {
                    assert_eq!(error.to_string(), "backup_image_readback_digest");
                    break;
                }
            }
        }
        assert!(copying.finish().is_err());
        archive.check()?;

        let archive = fresh()?;
        let mut copying = ImageCopy::new(&archive)?;
        while !copying.step()? {}
        assert!(copying.step().is_err());
        assert!(copying.finish().is_err());

        let archive = fresh()?;
        let mut copying = ImageCopy::new(&archive)?;
        std::fs::write(archive.directory().join("unexpected"), b"fixture")?;
        assert!(archive.check().is_err());
        assert_eq!(
            copying.step().unwrap_err().to_string(),
            "backup_image_source_refused"
        );
        assert!(copying.step().is_err());
        assert!(copying.finish().is_err());

        let archive = fresh()?;
        let mut copying = ImageCopy::new(&archive)?;
        while !copying.step()? {}
        std::fs::write(archive.directory().join("unexpected"), b"fixture")?;
        assert!(archive.check().is_err());
        let error = copying
            .finish()
            .err()
            .context("refused source became an image")?;
        assert_eq!(error.to_string(), "backup_image_source_refused");
    }
    Ok(())
}
