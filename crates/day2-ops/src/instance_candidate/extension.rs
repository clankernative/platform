//! A new selection's public downloads against day2.json's extension pin
//! (docs/CHROME-EXTENSIONS.md, "Deploys"). App CI checks a release against the
//! pin its workflow carried when it ran; the pin can change afterwards with no
//! app commit, and a build can answer with a candidate built long before. So
//! every answer of `instance candidate build` must serve a release of the
//! extension day2.json pins for the app now, or nothing when it pins none
//! (`day2::chrome_extension::promoted`).
//!
//! A native build checks the checked artifact it downloaded, before the build
//! host is used, and records the outcome once the build host's admission has
//! accepted that artifact: under the artifact's ID, with the pin it passed
//! against. A release passes against exactly one pin (its signer is the ID and
//! it names the update URL), so a stored or cached candidate is answered only
//! when its artifact's record names the current pin. Without a record it is
//! never answered: a cached result is built again from this commit's checked
//! artifact, and a stored candidate is refused.
//!
//! The record vouches for what `promoted` accepted when it was written. The
//! check's version is part of its path, so a change to what `promoted` accepts
//! bumps [`VERSION`] and every artifact is checked again.
use crate::instance_candidate::{native, read_bounded, record};
use crate::instance_source::{ARTIFACT_LIMIT, object_with};
use anyhow::{Context, Result, ensure};
use day2::chrome_extension::{Binding, Files};
use day2::public_downloads::{self, Catalog};
use serde_json::{Value, json};
use std::path::Path;

/// The extension check's version, in each record and its path.
pub const VERSION: u64 = 1;

/// `gs://<bucket>/day2/app-releases/<app>/extensions/v<version>/<artifact
/// ID>.json`: the pin the artifact's downloads passed against.
pub fn uri(bucket: &str, app: &str, artifact_id: &str) -> String {
    format!(
        "{}/{app}/extensions/v{VERSION}/{artifact_id}.json",
        record::state(bucket)
    )
}

/// The record of a passed check: the app, the artifact and the pin, which is
/// null when the app has none.
pub fn checked(app: &str, artifact_id: &str, pin: Option<&Binding>) -> Value {
    json!({"version": VERSION, "app": app, "artifact_id": artifact_id, "extension": pin})
}

/// A stored record must be this app's and artifact's, checked against the pin
/// day2.json has now.
pub fn check(value: &Value, app: &str, artifact_id: &str, pin: Option<&Binding>) -> Result<()> {
    ensure!(
        object_with(value, &["version", "app", "artifact_id", "extension"])
            && value["version"] == VERSION
            && value["app"] == app
            && value["artifact_id"] == artifact_id,
        "invalid extension check record for artifact {artifact_id}"
    );
    ensure!(
        value["extension"] == serde_json::to_value(pin)?,
        "artifact {artifact_id} serves the release of another extension than day2.json pins for {app} \
         ({}); push a main commit that releases the pinned extension with `day2 instance extension pack`, or \
         that removes the release when day2.json pins none",
        pin.map_or("it now pins none".to_owned(), |pin| format!(
            "now {} at {}",
            pin.id, pin.update_url
        ))
    );
    Ok(())
}

/// The public downloads a checked artifact archive serves: its contract's
/// catalog and the blobs it names, each matching its digest. The archive is
/// extracted below `work` as the build host extracts it, against `receipt`.
pub fn served(archive: &Path, receipt: &Value, work: &Path) -> Result<Files> {
    let destination = tempfile::Builder::new()
        .prefix("promoted-")
        .tempdir_in(work)
        .context("a private directory for the checked artifact")?;
    let artifact_id = native::extract(archive, destination.path(), receipt)?;
    let directory = destination.path().join(&artifact_id);
    let contract: Value = day2::json::decode_with_limits(
        &read_bounded(&directory.join("artifact.json"), ARTIFACT_LIMIT)?,
        ARTIFACT_LIMIT as usize,
        ARTIFACT_LIMIT as usize,
    )
    .context("invalid checked artifact contract")?;
    let catalog: Catalog = match contract.get("public_downloads") {
        Some(catalog) => serde_json::from_value(catalog.clone())
            .context("invalid checked artifact public downloads")?,
        None => Catalog::new(),
    };
    public_downloads::validate(&catalog)?;
    catalog
        .iter()
        .map(|(name, file)| Ok((name.clone(), public_downloads::read_blob(&directory, file)?)))
        .collect()
}
