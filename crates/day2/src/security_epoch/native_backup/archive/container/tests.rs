//! Portable framing DATA controls, never a native source/creator fixture.
use super::*;
use serde_json::json;

fn fixture() -> Result<(Manifest, BTreeMap<String, NativeArchiveMember>)> {
    let artifact = Digest::new(b"controlled artifact DATA");
    let database = Digest::new(b"controlled SQLite DATA");
    let root = format!("artifacts/{}", day2_assets::hash_part(artifact.as_str())?);
    let manifest: Manifest = serde_json::from_value(json!({
        "format":3,"scope":"installation/environment/app","artifact":artifact,"database":database,
        "rollout_artifacts":null,"companion_state":{},"app":"app",
        "authority":{"epoch":"historical-sql-identity","revision":1},
        "instance":{"installation":"installation","environment":"environment","apps":{
            "app":{"artifact":root,"readers":[],"writers":[]}
        }}
    }))?;
    let raw_manifest = serde_json::to_vec(&manifest)?;
    let inventory = BTreeMap::from([
        ("".into(), NativeArchiveMember::Directory { mode: 0o700 }),
        (
            "app.sqlite".into(),
            NativeArchiveMember::File {
                bytes: 22,
                sha256: database,
                mode: 0o600,
            },
        ),
        (
            "artifacts".into(),
            NativeArchiveMember::Directory { mode: 0o700 },
        ),
        (root.clone(), NativeArchiveMember::Directory { mode: 0o700 }),
        (
            format!("{root}/worker"),
            NativeArchiveMember::File {
                bytes: 6,
                sha256: Digest::new(b"worker"),
                mode: 0o700,
            },
        ),
        (
            "backup.json".into(),
            NativeArchiveMember::File {
                bytes: raw_manifest.len() as u64,
                sha256: Digest::new(&raw_manifest),
                mode: 0o600,
            },
        ),
    ]);
    Ok((manifest, inventory))
}

fn framed(index: &[u8]) -> Vec<u8> {
    let mut bytes = b"DAY2ARCHIVEIMG01".to_vec();
    bytes.extend_from_slice(&(index.len() as u64).to_be_bytes());
    bytes.extend_from_slice(index);
    bytes
}

#[test]
fn full_inventory_roundtrips_twice_and_is_bound_to_manifest_modes_and_payload_size() -> Result<()> {
    let (manifest, inventory) = fixture()?;
    let expected = native_archive_commitment(&manifest, &inventory)?;
    for _ in 0..2 {
        let encoded = encode_index_data(&manifest, &inventory)?;
        assert_eq!(encoded.commitment, expected);
        assert!(encoded.frame.len() <= FRAMING_BYTES);
        let decoded = decode_index_data(&encoded.frame, encoded.container_bytes, &expected)?;
        assert_eq!(
            serde_json::to_vec(&decoded)?,
            serde_json::to_vec(&inventory)?
        );
        assert!(decode_index_data(&encoded.frame, encoded.container_bytes + 1, &expected).is_err());
        assert!(decode_index_data(&encoded.frame, encoded.container_bytes - 1, &expected).is_err());
        assert!(
            decode_index_data(
                &encoded.frame,
                encoded.container_bytes,
                &Digest::new(b"another complete archive")
            )
            .is_err()
        );
    }
    Ok(())
}

#[test]
fn malformed_paths_prefixes_modes_lengths_counts_and_payload_bounds_refuse() -> Result<()> {
    for altered in 0..11 {
        let (manifest, mut inventory) = fixture()?;
        match altered {
            0 => {
                inventory.remove("");
            }
            1 => {
                inventory.insert(
                    "".into(),
                    NativeArchiveMember::File {
                        bytes: 0,
                        sha256: Digest::new(b""),
                        mode: 0o600,
                    },
                );
            }
            2 => {
                inventory.insert(
                    "../escape".into(),
                    NativeArchiveMember::Directory { mode: 0o700 },
                );
            }
            3 => {
                inventory.insert(
                    "artifacts//alias".into(),
                    NativeArchiveMember::Directory { mode: 0o700 },
                );
            }
            4 => {
                inventory.insert(
                    "app.sqlite/child".into(),
                    NativeArchiveMember::Directory { mode: 0o700 },
                );
            }
            5 => {
                inventory.insert(
                    "unknown/child".into(),
                    NativeArchiveMember::Directory { mode: 0o700 },
                );
            }
            6 => {
                inventory.insert(
                    "unknown".into(),
                    NativeArchiveMember::Directory { mode: 0o755 },
                );
            }
            7 => {
                inventory.insert(
                    "app.sqlite".into(),
                    NativeArchiveMember::File {
                        bytes: 1,
                        sha256: Digest::new(b"x"),
                        mode: 0o700,
                    },
                );
            }
            8 => {
                inventory.insert(
                    "app.sqlite".into(),
                    NativeArchiveMember::File {
                        bytes: u64::MAX,
                        sha256: Digest::new(b"x"),
                        mode: 0o600,
                    },
                );
            }
            9 => {
                for index in 0..5 {
                    inventory.insert(
                        format!("large{index}"),
                        NativeArchiveMember::File {
                            bytes: FILE_LIMIT,
                            sha256: Digest::new(b"x"),
                            mode: 0o600,
                        },
                    );
                }
            }
            10 => {
                for index in 0..ENTRY_LIMIT {
                    inventory.insert(
                        format!("extra{index}"),
                        NativeArchiveMember::Directory { mode: 0o700 },
                    );
                }
            }
            _ => unreachable!(),
        }
        assert!(
            encode_index_data(&manifest, &inventory).is_err(),
            "alteration{altered}"
        );
    }
    let mut cursor = Cursor {
        bytes: &[0],
        position: 1,
    };
    assert!(cursor.take(usize::MAX).is_err());
    Ok(())
}

#[test]
fn wire_truncation_trailing_fields_reordering_duplicates_and_unknown_kinds_refuse() -> Result<()> {
    let (manifest, inventory) = fixture()?;
    let encoded = encode_index_data(&manifest, &inventory)?;
    for end in 0..encoded.frame.len() {
        assert!(
            decode_index_data(
                &encoded.frame[..end],
                encoded.container_bytes,
                &encoded.commitment
            )
            .is_err()
        );
    }
    let manifest_len = u32::from_be_bytes(encoded.frame[24..28].try_into()?) as usize;
    let count_at = 28 + manifest_len;
    let rows_at = count_at + 4;
    // Root directory is exactly tag/mode/zero name length. The next row is the
    // controlled app.sqlite file; derive its width from the frozen wire spec.
    assert_eq!(
        &encoded.frame[rows_at..rows_at + 7],
        &[0, 0, 0, 1, 192, 0, 0]
    );
    let first_end = rows_at + 7;
    let second_end = first_end + 7 + "app.sqlite".len() + 8 + 32;
    let raw = &encoded.frame;
    let length_at = first_end + 7 + "app.sqlite".len();
    for at in [first_end + 4, length_at, length_at + 8] {
        let mut changed = raw.to_vec();
        changed[at] ^= 1;
        assert!(decode_index_data(&changed, encoded.container_bytes, &encoded.commitment).is_err());
    }
    let mut overflow = raw.to_vec();
    overflow[length_at..length_at + 8].copy_from_slice(&u64::MAX.to_be_bytes());
    assert!(decode_index_data(&overflow, encoded.container_bytes, &encoded.commitment).is_err());
    let changes = [
        // Duplicate root, and reversed first two entries, keep counts/widths
        // coherent so rejection actually exercises uniqueness/order.
        [
            raw[24..rows_at].to_vec(),
            raw[rows_at..first_end].to_vec(),
            raw[rows_at..first_end].to_vec(),
            raw[second_end..].to_vec(),
        ]
        .concat(),
        [
            raw[24..rows_at].to_vec(),
            raw[first_end..second_end].to_vec(),
            raw[rows_at..first_end].to_vec(),
            raw[second_end..].to_vec(),
        ]
        .concat(),
        [raw[24..].to_vec(), vec![0]].concat(),
    ];
    for index in changes {
        let changed = framed(&index);
        assert!(decode_index_data(&changed, encoded.container_bytes, &encoded.commitment).is_err());
    }
    let mut changed = raw.to_vec();
    changed[rows_at] = 2;
    assert!(decode_index_data(&changed, encoded.container_bytes, &encoded.commitment).is_err());
    changed[rows_at] = 0;
    changed[count_at..count_at + 4].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(decode_index_data(&changed, encoded.container_bytes, &encoded.commitment).is_err());
    changed[..16].copy_from_slice(b"DAY2ARCHIVEIMG02");
    assert!(decode_index_data(&changed, encoded.container_bytes, &encoded.commitment).is_err());
    Ok(())
}

#[test]
fn manifest_nested_duplicates_unknowns_and_noncanonical_json_never_normalize() -> Result<()> {
    let (manifest, inventory) = fixture()?;
    let encoded = encode_index_data(&manifest, &inventory)?;
    let size = u32::from_be_bytes(encoded.frame[24..28].try_into()?) as usize;
    let original = std::str::from_utf8(&encoded.frame[28..28 + size])?;
    for changed in [
        original.replacen("\"format\":3", "\"format\":3,\"format\":3", 1),
        original.replacen("\"revision\":1", "\"revision\":1,\"revision\":1", 1),
        original.replacen("\"revision\":1", "\"revision\":1,\"unknown\":true", 1),
        format!(" {original}"),
        "[]".into(),
    ] {
        assert_ne!(changed, original);
        let index = [
            (changed.len() as u32).to_be_bytes().to_vec(),
            changed.into_bytes(),
            encoded.frame[28 + size..].to_vec(),
        ]
        .concat();
        let frame = framed(&index);
        let actual = encoded.container_bytes - encoded.frame.len() as u64 + frame.len() as u64;
        assert!(decode_index_data(&frame, actual, &encoded.commitment).is_err());
    }
    Ok(())
}
