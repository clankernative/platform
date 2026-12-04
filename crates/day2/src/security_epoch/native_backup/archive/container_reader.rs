//! Mechanical readonly container validation DATA, not creator authentication,
//! native admission, ACK, completion publication or upload permission.
use super::container::{CONTAINER_BYTES, FRAMING_BYTES, HEADER_BYTES, decode_index_data};
use super::immutable::check_target;
use super::{CHUNK, ENTRY_LIMIT};
use crate::backup_archive::NativeArchiveMember;
use crate::security_epoch::native_backup::files::Identity;
use anyhow::{Context, Result, ensure};
use day2_capabilities::Digest;
use std::{collections::VecDeque, fs::File, os::unix::fs::FileExt};
use zeroize::Zeroizing;

const STEP_LIMIT: usize = CONTAINER_BYTES as usize / CHUNK + 2 * ENTRY_LIMIT + 16;

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReadStage {
    Header,
    Index,
    Payload,
    Complete,
}

struct MemberRead {
    bytes: u64,
    digest: Digest,
    read: u64,
    hash: ring::digest::Context,
}

/// Fileless byte parser. Every fixed call borrows only its Received parent's
/// actual file; this type cannot supply a descriptor or native recipient.
struct PendingContainerData {
    identity: Identity,
    bytes: u64,
    expected: Digest,
    stage: ReadStage,
    index_bytes: usize,
    frame: Zeroizing<Vec<u8>>,
    pending: VecDeque<MemberRead>,
    current: Option<MemberRead>,
    offset: u64,
    steps: usize,
    refused: bool,
}

/// Preinstalled actual received resource. Construction is only an inert move;
/// all fallible profile/byte/completion checks borrow this owner. The native
/// caller keeps it (including failure) until every independent post finishes.
pub(in crate::security_epoch) struct ReceivedContainerData {
    // Never moved out or replaced, including allocation failure and unwind.
    file: File,
    reading: Option<Box<PendingContainerData>>,
    attempted: bool,
    refused: bool,
    validated: bool,
}

impl ReceivedContainerData {
    pub(in crate::security_epoch) fn capture_data(file: File) -> Self {
        Self {
            file,
            reading: None,
            attempted: false,
            refused: false,
            validated: false,
        }
    }

    pub(in crate::security_epoch) fn begin_data(&mut self, expected: Digest) -> Result<()> {
        let was_attempted = std::mem::replace(&mut self.attempted, true);
        let was_refused = std::mem::replace(&mut self.refused, true);
        ensure!(
            !was_attempted && !was_refused,
            "backup_container_receive_spent"
        );
        let requested = (|| {
            let file = &self.file;
            require_readonly(file)?;
            let metadata = file.metadata()?;
            let bytes = metadata.len();
            ensure!(
                bytes >= HEADER_BYTES as u64 && bytes <= CONTAINER_BYTES,
                "backup_container_size"
            );
            check_target(file, bytes)?;
            // The actual File stays in its preinstalled parent while this
            // fileless parser is allocated and installed before any parser work.
            self.reading = Some(Box::new(PendingContainerData {
                identity: Identity::of(&metadata),
                bytes,
                expected,
                stage: ReadStage::Header,
                index_bytes: 0,
                frame: Zeroizing::new(Vec::new()),
                pending: VecDeque::new(),
                current: None,
                offset: 0,
                steps: 0,
                refused: false,
            }));
            self.reading
                .as_ref()
                .expect("installed parsing owner")
                .check_file(&self.file)
        })();
        if requested.is_ok() {
            self.refused = false;
        }
        requested
    }

    pub(in crate::security_epoch) fn step_data(&mut self) -> Result<bool> {
        let was_refused = std::mem::replace(&mut self.refused, true);
        ensure!(
            !was_refused && self.attempted && !self.validated,
            "backup_container_read_refused"
        );
        let result = self
            .reading
            .as_mut()
            .context("backup_container_read_not_started")?
            .step_data(&self.file);
        if result.is_ok() {
            self.refused = false;
        }
        result
    }

    /// The caller still owns the actual descriptor on every error or unwind.
    /// This is byte/profile validation only, never ACK or native completion.
    pub(in crate::security_epoch) fn validate_complete_data(&mut self) -> Result<()> {
        let was_refused = std::mem::replace(&mut self.refused, true);
        ensure!(
            !was_refused && self.attempted && !self.validated,
            "backup_container_read_incomplete"
        );
        self.reading
            .as_ref()
            .context("backup_container_read_not_started")?
            .check_complete_data(&self.file)?;
        self.validated = true;
        self.refused = false;
        Ok(())
    }

    pub(in crate::security_epoch) fn refuse_data(&mut self) {
        self.refused = true;
        if let Some(reader) = &mut self.reading {
            reader.refused = true;
        }
    }

    /// Pure local owning transition. The WHOLE successful/failed result must
    /// stay in its native parent before any fallible independent post. A failed
    /// result retains the exact File and can never resume or validate again.
    pub(in crate::security_epoch) fn into_validated_data(
        mut self,
    ) -> std::result::Result<ValidatedContainerData, Self> {
        if !self.refused && self.validated && self.reading.is_some() {
            return Ok(ValidatedContainerData { owner: self });
        }
        self.refuse_data();
        Err(self)
    }
}

/// Complete historical byte comparison only. The file stays owned and private;
/// no descriptor, ACK, source, genuine creator or uploader constructor exists.
pub(in crate::security_epoch) struct ValidatedContainerData {
    // Keep the whole File parent and its parser allocation. Completion performs
    // no allocation or buffer cleanup before the caller's final posts.
    owner: ReceivedContainerData,
}

impl ValidatedContainerData {
    /// A complete mechanical byte-validation result only. The fixed native
    /// caller still holds and posts its real creator/request/actor/original
    /// operands. No File, source/read grant or native owner can escape here.
    pub(in crate::security_epoch) fn binding_for_intent_data(
        &mut self,
        intent: &[u8],
    ) -> Result<day2_completion_page::Binding> {
        let checked = (|| {
            ensure!(
                !self.owner.refused && self.owner.validated,
                "backup_container_read_incomplete"
            );
            let reader = self
                .owner
                .reading
                .as_ref()
                .context("backup_container_read_incomplete")?;
            reader.check_complete_data(&self.owner.file)?;
            crate::security_epoch::scheduled_backup::requester::completion_binding_data(
                intent,
                &reader.expected,
            )
        })();
        if checked.is_err() {
            self.owner.refuse_data();
        }
        checked
    }

    pub(in crate::security_epoch) fn refuse_data(&mut self) {
        self.owner.refuse_data();
    }
}

#[cfg(target_os = "linux")]
fn require_readonly(file: &File) -> Result<()> {
    use rustix::fs::OFlags;
    ensure!(
        rustix::fs::fcntl_getfl(file)? & OFlags::ACCMODE == OFlags::RDONLY
            && rustix::io::fcntl_getfd(file)?.contains(rustix::io::FdFlags::CLOEXEC),
        "backup_container_readonly_required"
    );
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn require_readonly(_file: &File) -> Result<()> {
    anyhow::bail!("backup_container_linux_profile_required")
}

// Both observations have already run. Preserve the first owned error/panic;
// neither a successful byte comparison nor a later post can replace it.
fn settle_read_data<T>(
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

impl PendingContainerData {
    fn check_file(&self, file: &File) -> Result<()> {
        require_readonly(file)?;
        check_target(file, self.bytes)?;
        ensure!(
            Identity::of(&file.metadata()?) == self.identity,
            "backup_container_identity"
        );
        Ok(())
    }

    /// Each step is charged to the future actual recipient's SAME original.
    /// This DATA component never creates, renews or samples a clock itself.
    fn step_data(&mut self, file: &File) -> Result<bool> {
        ensure!(!self.refused, "backup_container_read_refused");
        self.refused = true;
        ensure!(
            self.stage != ReadStage::Complete,
            "backup_container_read_spent"
        );
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check_file(file)?;
            self.steps = self.steps.checked_add(1).context("backup_container_work")?;
            ensure!(self.steps <= STEP_LIMIT, "backup_container_work");
            self.advance(file)
        }));
        let checked =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check_file(file)));
        let result = settle_read_data(requested, checked);
        if result.is_ok() {
            self.refused = false;
        }
        result
    }

    fn advance(&mut self, file: &File) -> Result<bool> {
        match self.stage {
            ReadStage::Header => {
                let mut header = [0; HEADER_BYTES];
                ensure!(
                    file.read_at(&mut header, 0)? == header.len(),
                    "backup_container_short_read"
                );
                self.index_bytes = super::container::index_frame_bytes_data(&header, self.bytes)?;
                self.frame.extend_from_slice(&header);
                self.offset = HEADER_BYTES as u64;
                self.stage = ReadStage::Index;
                Ok(false)
            }
            ReadStage::Index => {
                if self.frame.len() < self.index_bytes {
                    let count = (self.index_bytes - self.frame.len()).min(CHUNK);
                    let mut buffer = Zeroizing::new([0; CHUNK]);
                    ensure!(
                        file.read_at(&mut buffer[..count], self.offset)? == count,
                        "backup_container_short_read"
                    );
                    self.frame.extend_from_slice(&buffer[..count]);
                    ensure!(
                        self.frame.len() <= FRAMING_BYTES,
                        "backup_container_framing"
                    );
                    self.offset = self
                        .offset
                        .checked_add(u64::try_from(count)?)
                        .context("backup_container_offset")?;
                } else {
                    let inventory = decode_index_data(&self.frame, self.bytes, &self.expected)?;
                    for (_, entry) in inventory {
                        if let NativeArchiveMember::File { bytes, sha256, .. } = entry {
                            self.pending.push_back(MemberRead {
                                bytes,
                                digest: sha256,
                                read: 0,
                                hash: ring::digest::Context::new(&ring::digest::SHA256),
                            });
                        }
                    }
                    self.stage = ReadStage::Payload;
                }
                Ok(false)
            }
            ReadStage::Payload => {
                if self.current.is_none() {
                    self.current = self.pending.pop_front();
                }
                let Some(member) = self.current.as_mut() else {
                    ensure!(
                        self.offset == self.bytes,
                        "backup_container_trailing_payload"
                    );
                    self.stage = ReadStage::Complete;
                    return Ok(true);
                };
                if member.read < member.bytes {
                    let count = usize::try_from((member.bytes - member.read).min(CHUNK as u64))?;
                    let end = self
                        .offset
                        .checked_add(u64::try_from(count)?)
                        .context("backup_container_offset")?;
                    ensure!(end <= self.bytes, "backup_container_size");
                    let mut buffer = Zeroizing::new([0; CHUNK]);
                    ensure!(
                        file.read_at(&mut buffer[..count], self.offset)? == count,
                        "backup_container_short_read"
                    );
                    member.hash.update(&buffer[..count]);
                    member.read += u64::try_from(count)?;
                    self.offset = end;
                } else {
                    let member = self.current.take().context("backup_container_member")?;
                    ensure!(
                        super::hash_text(member.hash.finish()) == member.digest.as_str(),
                        "backup_container_payload_digest"
                    );
                }
                Ok(false)
            }
            ReadStage::Complete => anyhow::bail!("backup_container_read_spent"),
        }
    }

    fn check_complete_data(&self, file: &File) -> Result<()> {
        ensure!(
            !self.refused
                && self.stage == ReadStage::Complete
                && self.offset == self.bytes
                && self.pending.is_empty()
                && self.current.is_none(),
            "backup_container_read_incomplete"
        );
        self.check_file(file)?;
        Ok(())
    }
}
