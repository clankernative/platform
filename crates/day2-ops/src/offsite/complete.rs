//! Historical COMPLETE inventory DATA only. No bucket authentication, object
//! generation, native creator, ACK, Known, restore or upload authority follows.
//! No filesystem, network or clock is used by this codec. The caller still
//! verifies the complete archive and its independently selected storage source.
use anyhow::{Result, anyhow, ensure};
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{DeserializeSeed, MapAccess, SeqAccess, Visitor, value::MapAccessDeserializer},
};
use std::{collections::BTreeMap, fmt};

// Cover the existing 32,768-file producer, without changing the shared JSON
// decoder's 20,000-node default. The exact typed schema has 5 + 3*N values.
const MAX_MARKER_BYTES: usize = 64 * 1024 * 1024;
const MAX_JSON_NODES: usize = 5 + 3 * super::MAX_FILES;
const MAX_OBJECT_NAME_BYTES: usize = 1024;

// Keep the existing format-1 field order emitted by serde_json::Value.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Marker {
    backup_json_sha256: String,
    bytes: u64,
    format: u8,
    objects: Members,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Member {
    bytes: u64,
    name: String,
}

struct MapOnly<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for MapOnly<T> {
    fn deserialize<D: Deserializer<'de>>(decoder: D) -> std::result::Result<Self, D::Error> {
        struct Object<T>(std::marker::PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for Object<T> {
            type Value = T;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a COMPLETE object")
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> std::result::Result<T, A::Error> {
                T::deserialize(MapAccessDeserializer::new(map))
            }
        }
        decoder
            .deserialize_map(Object(std::marker::PhantomData))
            .map(Self)
    }
}

#[derive(Serialize)]
#[serde(transparent)]
struct Members(Vec<Member>);

impl<'de> Deserialize<'de> for Members {
    fn deserialize<D: Deserializer<'de>>(decoder: D) -> std::result::Result<Self, D::Error> {
        struct Next {
            room: bool,
        }
        impl<'de> DeserializeSeed<'de> for Next {
            type Value = Member;

            fn deserialize<D: Deserializer<'de>>(
                self,
                decoder: D,
            ) -> std::result::Result<Member, D::Error> {
                if !self.room {
                    return Err(serde::de::Error::custom("COMPLETE member limit"));
                }
                MapOnly::<Member>::deserialize(decoder).map(|value| value.0)
            }
        }
        struct List;
        impl<'de> Visitor<'de> for List {
            type Value = Members;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a bounded COMPLETE member array")
            }

            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut values: A,
            ) -> std::result::Result<Members, A::Error> {
                let mut members = Vec::new();
                while let Some(member) = values.next_element_seed(Next {
                    room: members.len() < super::MAX_FILES,
                })? {
                    members.push(member);
                }
                Ok(Members(members))
            }
        }
        decoder.deserialize_seq(List)
    }
}

fn digest_data(value: &str) -> Result<()> {
    let hash = value.strip_prefix("sha256:").unwrap_or_default();
    ensure!(
        hash.len() == 64
            && hash
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "offsite_complete_digest"
    );
    Ok(())
}

fn inventory_data<'a>(
    prefix: &str,
    entries: impl Iterator<Item = (&'a str, u64)>,
) -> Result<(BTreeMap<&'a str, u64>, u64)> {
    super::validate_prefix(prefix).map_err(|_| anyhow!("offsite_complete_prefix"))?;
    let start = format!("{prefix}/");
    let mut found = BTreeMap::new();
    let mut total = 0_u64;
    for (name, bytes) in entries {
        ensure!(found.len() < super::MAX_FILES, "offsite_complete_members");
        ensure!(name.len() <= MAX_OBJECT_NAME_BYTES, "offsite_complete_name");
        let relative = name
            .strip_prefix(&start)
            .ok_or_else(|| anyhow!("offsite_complete_prefix"))?;
        ensure!(
            relative != super::COMPLETE
                && relative.split('/').count() <= super::MAX_DEPTH + 1
                && relative.split('/').all(|part| {
                    !part.is_empty()
                        && part != "."
                        && part != ".."
                        && part.bytes().all(|byte| {
                            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')
                        })
                }),
            "offsite_complete_name"
        );
        // Detect duplicates before map insertion on BOTH compared inventories.
        ensure!(!found.contains_key(name), "offsite_complete_duplicate");
        found.insert(name, bytes);
        total = total
            .checked_add(bytes)
            .ok_or_else(|| anyhow!("offsite_complete_bytes"))?;
    }
    ensure!(
        found.contains_key(format!("{prefix}/backup.json").as_str()),
        "offsite_complete_manifest"
    );
    Ok((found, total))
}

/// Prepare all known inventory/path/size/budget refusals before token lookup or
/// the first member send. The result is inert marker bytes, not permission.
pub(super) fn prepare_marker_data(
    prefix: &str,
    manifest_digest: &str,
    entries: Vec<(String, u64)>,
) -> Result<Vec<u8>> {
    digest_data(manifest_digest)?;
    let total = inventory_data(
        prefix,
        entries.iter().map(|(name, bytes)| (name.as_str(), *bytes)),
    )?
    .1;
    let marker = Marker {
        backup_json_sha256: manifest_digest.to_owned(),
        bytes: total,
        format: 1,
        objects: Members(
            entries
                .into_iter()
                .map(|(name, bytes)| Member { bytes, name })
                .collect(),
        ),
    };
    let body = serde_json::to_vec_pretty(&marker).map_err(|_| anyhow!("offsite_complete_codec"))?;
    ensure!(body.len() <= MAX_MARKER_BYTES, "offsite_complete_budget");
    ensure!(
        total.checked_add(body.len() as u64).is_some(),
        "offsite_complete_bytes"
    );
    Ok(body)
}

/// Compare every format-1 inventory field against independent expected DATA.
/// Returns no owner, authenticated storage proof or completion capability.
pub(super) fn verify_marker_data(
    body: &[u8],
    prefix: &str,
    manifest_digest: &str,
    expected: &[(String, u64)],
) -> Result<()> {
    ensure!(body.len() <= MAX_MARKER_BYTES, "offsite_complete_budget");
    digest_data(manifest_digest)?;
    let (expected, expected_bytes) = inventory_data(
        prefix,
        expected.iter().map(|(name, bytes)| (name.as_str(), *bytes)),
    )?;
    let mut decoder = serde_json::Deserializer::from_slice(body);
    let marker = MapOnly::<Marker>::deserialize(&mut decoder)
        .map_err(|_| anyhow!("offsite_complete_codec"))?
        .0;
    decoder
        .end()
        .map_err(|_| anyhow!("offsite_complete_codec"))?;
    ensure!(
        5 + 3 * marker.objects.0.len() <= MAX_JSON_NODES,
        "offsite_complete_budget"
    );
    digest_data(&marker.backup_json_sha256)?;
    let (observed, observed_bytes) = inventory_data(
        prefix,
        marker
            .objects
            .0
            .iter()
            .map(|member| (member.name.as_str(), member.bytes)),
    )?;
    ensure!(
        marker.format == 1
            && marker.backup_json_sha256 == manifest_digest
            && observed == expected
            && marker.bytes == observed_bytes
            && marker.bytes == expected_bytes
            && observed_bytes.checked_add(body.len() as u64).is_some(),
        "offsite_complete_mismatch"
    );
    Ok(())
}

#[cfg(test)]
mod tests;
