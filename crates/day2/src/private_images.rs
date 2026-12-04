//! Asset catalogs committed with the app, with binary image packs provisioned
//! separately by the installation operator.

use crate::{artifact::Page, digest, error::Failure, store::Runtime, web_security::Session};
use anyhow::{Context, Result, ensure};
use axum::{
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use day2_assets::{hash_part, read_regular};
use serde::Deserialize;
use std::{fs, path::PathBuf};

pub const MANIFEST_FILE: &str = "private-images.json";
pub const MANIFEST_BYTES: u64 = 256 * 1024;
pub const SOURCE_KEY: &str = "app/private-images.json";
pub(crate) const PREFIX: &str = "/assets/private/";
const MAX_IMAGES: usize = 2048;
const MAX_IMAGE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_PACK_BYTES: u64 = 256 * 1024 * 1024;
const PNG_HEADER: &[u8] = b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Image {
    digest: String,
    bytes: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    format: u8,
    page_operation: String,
    images: Vec<Image>,
}

impl Manifest {
    fn parse(bytes: &[u8], pages: &[Page]) -> Result<Self> {
        let manifest: Self = crate::json::decode_with_limits(bytes, MANIFEST_BYTES as usize, 8192)?;
        ensure!(
            manifest.format == 1,
            "unsupported private image pack format"
        );
        ensure!(
            pages
                .iter()
                .any(|page| page.operation == manifest.page_operation),
            "private image pack operation must serve an app page"
        );
        ensure!(
            (1..=MAX_IMAGES).contains(&manifest.images.len()),
            "private image pack count"
        );
        let mut total = 0;
        let mut previous = "";
        for image in &manifest.images {
            let hash = hash_part(&image.digest)?;
            ensure!(
                previous < hash,
                "private image digests must be strictly sorted"
            );
            previous = hash;
            ensure!(
                (24..=MAX_IMAGE_BYTES).contains(&image.bytes),
                "private image byte limit"
            );
            total += image.bytes;
        }
        ensure!(total <= MAX_PACK_BYTES, "private image pack byte limit");
        Ok(manifest)
    }
}

pub fn validate_manifest(bytes: &[u8], pages: &[Page]) -> Result<()> {
    Manifest::parse(bytes, pages)?;
    Ok(())
}

pub(crate) struct Pack {
    directory: PathBuf,
    manifest: Manifest,
}

impl Pack {
    pub(crate) fn load(runtime: &Runtime) -> Result<Option<Self>> {
        let artifact = runtime.artifact().contract();
        let Some(expected) = artifact.sources.get(SOURCE_KEY) else {
            return Ok(None);
        };
        let mut directory = runtime
            .instance_path()
            .parent()
            .context("private image pack instance directory")?
            .to_path_buf();
        for segment in ["private-images", runtime.app(), hash_part(expected)?] {
            directory.push(segment);
            ensure!(
                fs::symlink_metadata(&directory)?.file_type().is_dir(),
                "private image pack directory"
            );
        }
        let bytes = read_regular(&directory.join(MANIFEST_FILE), MANIFEST_BYTES)?;
        ensure!(
            digest(&bytes) == *expected,
            "private image manifest digest mismatch"
        );
        let manifest = Manifest::parse(&bytes, &artifact.pages)?;
        let pack = Self {
            directory,
            manifest,
        };
        for image in &pack.manifest.images {
            pack.read(image)?;
        }
        Ok(Some(pack))
    }

    fn read(&self, image: &Image) -> Result<Vec<u8>> {
        let filename = format!("{}.png", hash_part(&image.digest)?);
        let bytes = read_regular(&self.directory.join(filename), image.bytes)?;
        ensure!(
            bytes.len() as u64 == image.bytes && digest(&bytes) == image.digest,
            "private image digest or length mismatch"
        );
        ensure!(bytes.starts_with(PNG_HEADER), "invalid private PNG header");
        let width = u32::from_be_bytes(bytes[16..20].try_into()?);
        let height = u32::from_be_bytes(bytes[20..24].try_into()?);
        ensure!(
            (1..=8192).contains(&width)
                && (1..=8192).contains(&height)
                && u64::from(width) * u64::from(height) <= 16 * 1024 * 1024,
            "private PNG dimension limit"
        );
        Ok(bytes)
    }

    pub(crate) fn serve(
        &self,
        runtime: &Runtime,
        filename: &str,
        session: Option<&Session>,
        headers: &HeaderMap,
    ) -> Result<Response> {
        let session = session.context(Failure::SignInRequired)?;
        runtime.sql_read(|db| {
            crate::authority_state::authorize_in(
                db,
                runtime,
                &self.manifest.page_operation,
                &session.actor,
            )?;
            Ok(())
        })?;
        let Some(hash) = filename.strip_suffix(".png") else {
            return Ok(StatusCode::NOT_FOUND.into_response());
        };
        let key = format!("sha256:{hash}");
        let Ok(index) = self
            .manifest
            .images
            .binary_search_by(|image| image.digest.cmp(&key))
        else {
            return Ok(StatusCode::NOT_FOUND.into_response());
        };
        crate::web_assets::bytes(
            "image/png",
            self.read(&self.manifest.images[index])?,
            crate::web_assets::CachePolicy::PrivateRevalidate,
            headers,
        )
    }
}
