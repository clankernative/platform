//! Canonical single-descriptor archive framing DATA. This neither authenticates
//! a creator nor acknowledges a native action, source, completion or upload.
use super::{ENTRY_LIMIT, FILE_LIMIT, MANIFEST_LIMIT};
use crate::backup_archive::{Manifest, NativeArchiveMember, native_archive_commitment};
use crate::security_epoch::native_backup::files::{
    MEMBER_COMPONENTS, MEMBER_NAME_BYTES, member_path_data,
};
use anyhow::{Context, Result, ensure};
use day2_capabilities::Digest;
use std::{collections::BTreeMap, path::Path};
use zeroize::Zeroizing;

const MAGIC: &[u8; 16] = b"DAY2ARCHIVEIMG01";
#[cfg(test)]
mod tests;
pub(super) const HEADER_BYTES: usize = 24;
// Same payload limits as immutable image capture, with separately derived
// framing: manifest + count/length words + each maximal normalized path and
// file tag/mode/path-length/length/SHA256. No payload allowance is increased.
pub(super) const PAYLOAD_BYTES: u64 = 256 * 1024 * 1024 + 16 * 1024 * 1024 + 1024 * 1024;
const PATH_BYTES: usize = MEMBER_COMPONENTS * (MEMBER_NAME_BYTES + 1) - 1;
const MEMBER_FRAMING: usize = 1 + 4 + 2 + PATH_BYTES + 8 + 32;
const INDEX_BYTES: usize = 4 + MANIFEST_LIMIT as usize + 4 + ENTRY_LIMIT * MEMBER_FRAMING;
pub(super) const FRAMING_BYTES: usize = HEADER_BYTES + INDEX_BYTES;
pub(super) const CONTAINER_BYTES: u64 = PAYLOAD_BYTES + FRAMING_BYTES as u64;

pub(super) struct IndexData {
    pub(super) frame: Zeroizing<Vec<u8>>,
    pub(super) container_bytes: u64,
    pub(super) commitment: Digest,
}

fn profile(inventory: &BTreeMap<String, NativeArchiveMember>) -> Result<u64> {
    ensure!(
        !inventory.is_empty()
            && inventory.len() <= ENTRY_LIMIT
            && matches!(
                inventory.get(""),
                Some(NativeArchiveMember::Directory { mode: 0o700 })
            ),
        "backup_container_inventory"
    );
    let mut total = 0_u64;
    let mut files = 0_usize;
    for (name, member) in inventory {
        if !name.is_empty() {
            member_path_data(Path::new(name))?;
            let parent = Path::new(name)
                .parent()
                .context("backup_container_parent")?;
            ensure!(
                matches!(
                    inventory.get(parent.to_str().context("backup_container_path")?),
                    Some(NativeArchiveMember::Directory { mode: 0o700 })
                ),
                "backup_container_parent"
            );
        }
        match member {
            NativeArchiveMember::Directory { mode } => {
                ensure!(*mode == 0o700, "backup_container_mode");
            }
            NativeArchiveMember::File { bytes, mode, .. } => {
                ensure!(
                    !name.is_empty() && *bytes <= FILE_LIMIT,
                    "backup_container_member"
                );
                let expected =
                    if Path::new(name).file_name() == Some(std::ffi::OsStr::new("worker")) {
                        0o700
                    } else {
                        0o600
                    };
                ensure!(*mode == expected, "backup_container_mode");
                total = total.checked_add(*bytes).context("backup_container_size")?;
                ensure!(total <= PAYLOAD_BYTES, "backup_container_size");
                files += 1;
            }
        }
    }
    ensure!(files > 0, "backup_container_empty");
    Ok(total)
}

fn digest_bytes(digest: &Digest) -> Result<[u8; 32]> {
    let text = day2_assets::hash_part(digest.as_str())?;
    let mut bytes = [0; 32];
    for (out, pair) in bytes.iter_mut().zip(text.as_bytes().as_chunks::<2>().0) {
        let value = |b: u8| match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            _ => Err(anyhow::anyhow!("backup_container_digest")),
        };
        *out = value(pair[0])? * 16 + value(pair[1])?;
    }
    ensure!(text.len() == 64, "backup_container_digest");
    Ok(bytes)
}

fn decoded_digest(bytes: &[u8]) -> Result<Digest> {
    ensure!(bytes.len() == 32, "backup_container_digest");
    let text = bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    Digest::try_from(format!("sha256:{text}"))
}

pub(super) fn encode_index_data(
    manifest: &Manifest,
    inventory: &BTreeMap<String, NativeArchiveMember>,
) -> Result<IndexData> {
    crate::security_epoch::restore_staging::require_native_archive_graph(manifest)?;
    manifest.artifact_relative()?;
    let payload = profile(inventory)?;
    let manifest = Zeroizing::new(serde_json::to_vec(manifest)?);
    ensure!(
        manifest.len() as u64 <= MANIFEST_LIMIT,
        "backup_container_manifest"
    );
    let mut frame = Zeroizing::new(Vec::new());
    frame.extend_from_slice(MAGIC);
    frame.extend_from_slice(&0_u64.to_be_bytes());
    frame.extend_from_slice(&u32::try_from(manifest.len())?.to_be_bytes());
    frame.extend_from_slice(&manifest);
    frame.extend_from_slice(&u32::try_from(inventory.len())?.to_be_bytes());
    for (name, member) in inventory {
        let (tag, mode) = match member {
            NativeArchiveMember::Directory { mode } => (0, mode),
            NativeArchiveMember::File { mode, .. } => (1, mode),
        };
        frame.push(tag);
        frame.extend_from_slice(&mode.to_be_bytes());
        frame.extend_from_slice(&u16::try_from(name.len())?.to_be_bytes());
        frame.extend_from_slice(name.as_bytes());
        if let NativeArchiveMember::File { bytes, sha256, .. } = member {
            frame.extend_from_slice(&bytes.to_be_bytes());
            frame.extend_from_slice(&digest_bytes(sha256)?);
        }
        ensure!(frame.len() <= FRAMING_BYTES, "backup_container_framing");
    }
    let index_len = u64::try_from(frame.len() - HEADER_BYTES)?;
    frame[16..HEADER_BYTES].copy_from_slice(&index_len.to_be_bytes());
    let container_bytes = u64::try_from(frame.len())?
        .checked_add(payload)
        .context("backup_container_size")?;
    ensure!(container_bytes <= CONTAINER_BYTES, "backup_container_size");
    let manifest = crate::json::decode_evidence::<Manifest>(&manifest)
        .map_err(|_| anyhow::anyhow!("backup_container_manifest"))?;
    Ok(IndexData {
        frame,
        container_bytes,
        commitment: native_archive_commitment(&manifest, inventory)?,
    })
}

struct Cursor<'a> {
    bytes: &'a [u8],
    position: usize,
}

/// Exact finite metadata prefix size. No file, allocation or identity is
/// selected by these public bytes; the actual reader retains its input file.
pub(super) fn index_frame_bytes_data(header: &[u8], actual_bytes: u64) -> Result<usize> {
    ensure!(
        header.len() == HEADER_BYTES && actual_bytes <= CONTAINER_BYTES,
        "backup_container_framing"
    );
    ensure!(&header[..16] == MAGIC, "backup_container_version");
    let index = u64::from_be_bytes(header[16..HEADER_BYTES].try_into()?);
    let end = index
        .checked_add(HEADER_BYTES as u64)
        .context("backup_container_index")?;
    ensure!(
        index >= 8 && end <= FRAMING_BYTES as u64 && end <= actual_bytes,
        "backup_container_index"
    );
    Ok(usize::try_from(end)?)
}

impl<'a> Cursor<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8]> {
        let end = self
            .position
            .checked_add(count)
            .context("backup_container_index")?;
        let bytes = self
            .bytes
            .get(self.position..end)
            .context("backup_container_index")?;
        self.position = end;
        Ok(bytes)
    }

    fn number<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("backup_container_index"))
    }
}

/// Bounded comparison DATA only. A later receiver must independently hash the
/// complete payload, join the SAME held sealed file and authenticated creator,
/// and finish before ACK. This function supplies none of those owners.
pub(super) fn decode_index_data(
    frame: &[u8],
    actual_container_bytes: u64,
    expected: &Digest,
) -> Result<BTreeMap<String, NativeArchiveMember>> {
    ensure!(
        frame.len() <= FRAMING_BYTES && actual_container_bytes <= CONTAINER_BYTES,
        "backup_container_framing"
    );
    let prefix = frame
        .get(..HEADER_BYTES)
        .context("backup_container_index")?;
    ensure!(
        index_frame_bytes_data(prefix, actual_container_bytes)? == frame.len(),
        "backup_container_index"
    );
    let mut cursor = Cursor {
        bytes: frame,
        position: HEADER_BYTES,
    };
    let manifest_len = usize::try_from(u32::from_be_bytes(cursor.number()?))?;
    ensure!(
        manifest_len as u64 <= MANIFEST_LIMIT,
        "backup_container_manifest"
    );
    let raw_manifest = cursor.take(manifest_len)?;
    let manifest = crate::json::decode::<Manifest>(raw_manifest)
        .map_err(|_| anyhow::anyhow!("backup_container_manifest"))?;
    ensure!(
        serde_json::to_vec(&manifest)? == raw_manifest,
        "backup_container_manifest"
    );
    crate::security_epoch::restore_staging::require_native_archive_graph(&manifest)?;
    manifest.artifact_relative()?;
    let count = usize::try_from(u32::from_be_bytes(cursor.number()?))?;
    ensure!(
        count > 0 && count <= ENTRY_LIMIT,
        "backup_container_inventory"
    );
    let mut inventory = BTreeMap::new();
    let mut previous = None;
    for _ in 0..count {
        let tag = cursor.take(1)?[0];
        let mode = u32::from_be_bytes(cursor.number()?);
        let name_len = usize::from(u16::from_be_bytes(cursor.number()?));
        ensure!(name_len <= PATH_BYTES, "backup_container_path");
        let name = std::str::from_utf8(cursor.take(name_len)?)
            .map_err(|_| anyhow::anyhow!("backup_container_path"))?
            .to_owned();
        ensure!(
            previous.as_ref().is_none_or(|old: &String| old < &name),
            "backup_container_order"
        );
        previous = Some(name.clone());
        let member = match tag {
            0 => NativeArchiveMember::Directory { mode },
            1 => NativeArchiveMember::File {
                bytes: u64::from_be_bytes(cursor.number()?),
                sha256: decoded_digest(cursor.take(32)?)?,
                mode,
            },
            _ => anyhow::bail!("backup_container_kind"),
        };
        ensure!(
            inventory.insert(name, member).is_none(),
            "backup_container_duplicate"
        );
    }
    ensure!(
        cursor.position == frame.len(),
        "backup_container_trailing_index"
    );
    let payload = profile(&inventory)?;
    ensure!(
        u64::try_from(frame.len())?.checked_add(payload) == Some(actual_container_bytes)
            && native_archive_commitment(&manifest, &inventory)? == *expected,
        "backup_container_commitment"
    );
    Ok(inventory)
}
