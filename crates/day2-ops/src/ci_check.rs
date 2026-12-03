//! `day2 ci check`: an app repository's CI over local source trees, with no
//! forge, network or git. The CLI renders the request (the head tree, an
//! optional base tree, the instance's verification case count and a new output
//! directory); CiCheck.roc chooses the step order; this adapter validates the
//! request, routes the change, runs the JavaScript checks, packs the checked
//! artifact and writes the receipt, refusing any step out of order or outside
//! its lane. The host records the build it ran for the session and runs the
//! extension check itself, so the receipt never trusts a recipe's account of
//! them. The extension check verifies against day2.json's pin for the app,
//! which the rendered workflow passes in `DAY2_CI_EXTENSION`: `null`, or the
//! pinned ID, CRX filename and update URL.
//!
//! The app lives in `app/` of its repository. The seed is fixed. Forge
//! identity (repository, commit, run) is not known here and is not recorded.
//!
//! Routing against a base tree is only a pull-request gate optimisation: it
//! may skip the native build, the one expensive lane, when the change cannot
//! affect it. A change that selects the native lane runs every lane, so a run
//! that builds is a complete run whatever its base, and its artifact and
//! receipt (which record nothing of the base) are what a push run of the same
//! head writes: `ci store` keeps a pull request's in its own lane, for main's
//! push run to reuse. A routed run that skips the build writes no artifact. A
//! push run passes no base: every lane runs and, with a qualified SDK's
//! tooling, the artifact and its receipt are written. Identical trees run
//! every lane, as an empty diff did. Without the SDK's precompiled tooling
//! distribution there is no SDK identity to record, so every check still runs
//! but no artifact or receipt is written.
//!
//! A push run may name `ci reuse`'s directory (`--reuse`). When it reused an
//! earlier run's result (main's or a pull request's), that result is verified
//! again before any step:
//! its receipt is a complete run's, written as this command writes one, for
//! the head app's source inputs (recomputed), the request's cases, seed 42 and
//! this tooling's own SDK distribution, and the archive is the receipt's. Then
//! the JavaScript, format and extension checks run, the native build and its
//! campaign do not, and the reused archive and receipt are written to the
//! output directory exactly as a built artifact's would be (`reused`). A
//! reused result that fails is a refusal, never a silent rebuild: only a bad
//! reuse record can produce one. A record of a miss changes nothing.
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    fs,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

mod artifact;
mod route;
#[cfg(test)]
pub(crate) mod tests;

pub use artifact::{File, files, pack, source_inputs};
pub use route::{Entry, Lanes, Reason, Route, Tree, read_tree, route, ui_only};

/// Every app CI campaign's seed.
pub const SEED: u64 = 42;
/// The checks a completed native campaign reports, publish_artifact.CHECKS.
pub const CHECKS: [&str; 5] = [
    "command-trace-replay",
    "duplicate-delivery",
    "empty-state-properties",
    "properties-after-each-command-and-completion",
    "schema-invalid-input-rejection",
];
/// The JavaScript findings a result lists; the count is always complete.
pub const FINDING_LIMIT: usize = 256;
const REQUEST_LIMIT: u64 = 65_536;
/// Each JavaScript file the checks read.
const SOURCE_LIMIT: u64 = 4 << 20;
/// Each fixed platform tool the checks run: the formatter and the linter.
const TOOL_DEADLINE: Duration = Duration::from_secs(900);
/// day2.json's extension pin for the run's app, as the rendered workflow
/// passes it: `null` or a [`day2::chrome_extension::Binding`].
pub const EXTENSION: &str = "DAY2_CI_EXTENSION";
const EXTENSION_LIMIT: usize = 1024;

/// The pin `DAY2_CI_EXTENSION` names. The workflow always sets it, so an unset
/// variable is a refusal, never an app without an extension.
pub fn extension_pin(
    value: Option<std::ffi::OsString>,
) -> Result<Option<day2::chrome_extension::Binding>> {
    let value = value
        .with_context(|| format!("{EXTENSION} must name day2.json's extension pin, or null"))?
        .into_string()
        .map_err(|_| anyhow::anyhow!("{EXTENSION} must be UTF-8 JSON"))?;
    ensure!(
        value.len() <= EXTENSION_LIMIT,
        "{EXTENSION} exceeds {EXTENSION_LIMIT} bytes"
    );
    let pin: Option<day2::chrome_extension::Binding> =
        day2::json::decode(value.as_bytes()).with_context(|| format!("invalid {EXTENSION}"))?;
    if let Some(binding) = &pin {
        binding.validate()?;
    }
    Ok(pin)
}

/// What the CLI hands the host.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub head: PathBuf,
    pub base: Option<PathBuf>,
    pub cases: u64,
    pub output: PathBuf,
    /// `ci reuse`'s directory, `DIRECTORY/reuse`.
    pub reuse: Option<PathBuf>,
}

impl Request {
    fn read(path: &Path) -> Result<Self> {
        let metadata = fs::symlink_metadata(path)?;
        ensure!(
            metadata.is_file() && metadata.len() <= REQUEST_LIMIT,
            "invalid CI check request file"
        );
        let request: Self = day2::json::decode(&fs::read(path)?)?;
        let head = real_directory(&request.head, "the head tree")?;
        let app = real_directory(&head.join(day2::app_capture::ROOT), "the head tree's app/")?;
        ensure!(
            fs::symlink_metadata(app.join("App.roc")).is_ok_and(|entry| entry.is_file()),
            "the head tree's app/ needs App.roc"
        );
        let base = match &request.base {
            Some(base) => Some(real_directory(base, "the base tree")?),
            None => None,
        };
        ensure!(
            (4..=100).contains(&request.cases),
            "verification cases must be 4 to 100"
        );
        let output = std::path::absolute(&request.output)?;
        ensure!(
            fs::symlink_metadata(&output).is_err(),
            "ci check requires a new output directory: {}",
            output.display()
        );
        ensure!(
            output.parent().is_some_and(Path::is_dir),
            "the new output directory's parent must exist: {}",
            output.display()
        );
        let reuse = request
            .reuse
            .as_ref()
            .map(|reuse| real_directory(reuse, "the reuse directory"))
            .transpose()?;
        Ok(Self {
            head,
            base,
            cases: request.cases,
            output,
            reuse,
        })
    }
}

fn real_directory(path: &Path, role: &str) -> Result<PathBuf> {
    let path = std::path::absolute(path)?;
    ensure!(
        fs::symlink_metadata(&path).is_ok_and(|entry| entry.file_type().is_dir()),
        "{role} must be a real directory: {}",
        path.display()
    );
    Ok(path)
}

/// The build the host ran for the session.
struct Built {
    receipt: day2::development::BuildReceipt,
    cases: u64,
}

/// The checked artifact written to the output directory.
struct Packed {
    artifact_id: String,
    archive: day2::sdk_release::BlobIdentity,
    examples: usize,
    generated: usize,
}

/// What became of the artifact: the report's `artifact` field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Artifact {
    /// No native lane ran, so nothing was built.
    NotBuilt,
    /// Built and checked, but this tooling has no SDK identity to record.
    NoSdkIdentity,
    /// `app.tar.gz` and `receipt.json` are in the output directory: a run that
    /// builds runs every lane, with or without a base.
    Written,
    /// An earlier run's result (main's or a pull request's), verified again,
    /// is in the output directory as `app.tar.gz` and `receipt.json`; nothing
    /// was built.
    Reused,
}

impl Artifact {
    fn name(self) -> &'static str {
        match self {
            Self::NotBuilt => "not_built",
            Self::NoSdkIdentity => "no_sdk_identity",
            Self::Written => "written",
            Self::Reused => "reused",
        }
    }
}

/// What `--reuse` named: `ci reuse`'s record and, when it reused a result,
/// that result once verified again.
struct Reuse {
    record: crate::ci_reuse::Record,
    result: Option<Reused>,
}

/// A reused result: its receipt and archive bytes.
struct Reused {
    receipt: Receipt,
    archive: Vec<u8>,
}

/// `ci reuse`'s directory: exactly its record, and on a hit the reused
/// `app.tar.gz` and `receipt.json`, verified again against the head app, the
/// request's cases and this tooling's SDK identity.
fn reuse_directory(
    directory: &Path,
    app: &Path,
    cases: u64,
    sdk: Option<&day2::sdk_release::BlobIdentity>,
) -> Result<Reuse> {
    use crate::ci_reuse::{ARCHIVE, RECEIPT, RECORD};
    let record = crate::ci_reuse::Record::read(directory)?;
    let mut names = Vec::new();
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        ensure!(
            entry.file_type()?.is_file(),
            "ci reuse's directory holds only regular files"
        );
        names.push(entry.file_name().into_string().unwrap_or_default());
    }
    names.sort();
    let Some(source) = &record.source else {
        ensure!(
            names == [RECORD],
            "ci reuse's directory holds only its record when it reused nothing"
        );
        return Ok(Reuse {
            record,
            result: None,
        });
    };
    let checked = (|| -> Result<Reused> {
        ensure!(
            names == [ARCHIVE, RECEIPT, RECORD],
            "ci reuse's directory must hold exactly app.tar.gz, receipt.json and reuse.json"
        );
        let bytes = day2_assets::read_regular(&directory.join(RECEIPT), RECEIPT_LIMIT)?;
        let receipt: Receipt = day2::json::decode(&bytes).context("invalid reused receipt")?;
        receipt.check()?;
        ensure!(
            receipt.bytes()? == bytes,
            "the reused receipt is not as ci check writes one"
        );
        ensure!(
            receipt.source_inputs == source_inputs(app)?,
            "the reused result was checked for other source inputs than the selected tree's app"
        );
        ensure!(
            receipt.verification.cases == cases,
            "the reused result was checked with another case count than the request's"
        );
        let sdk = sdk.context(
            "this tooling has no SDK identity to verify a reused result with: only the SDK's \
             precompiled tooling reuses",
        )?;
        ensure!(
            receipt.sdk_distribution == *sdk,
            "the reused result was checked on another SDK's tooling distribution than this \
             image's"
        );
        let inputs = receipt.source_inputs.trim_start_matches("sha256:");
        for (object, file) in [
            (&source.receipt, crate::instance_source::app_ci::RECEIPT),
            (&source.artifact, crate::instance_source::app_ci::ARTIFACT),
        ] {
            ensure!(
                object.name.ends_with(&format!(
                    "/{inputs}-{cases}/{}/{}/{file}",
                    source.run, source.attempt
                )),
                "the reuse record names objects of another key"
            );
        }
        let archive = day2_assets::read_regular(
            &directory.join(ARCHIVE),
            crate::instance_source::ARTIFACT_LIMIT,
        )?;
        ensure!(
            day2::sdk_release::BlobIdentity::of(&archive) == receipt.archive,
            "the reused artifact is not the archive its receipt names"
        );
        Ok(Reused { receipt, archive })
    })()
    .context("the reused result fails verification")?;
    Ok(Reuse {
        record,
        result: Some(checked),
    })
}

pub struct Session {
    request: Request,
    platform: PathBuf,
    /// The tooling's SDK identity, read once when the session starts.
    sdk: Option<day2::sdk_release::BlobIdentity>,
    head: Tree,
    route: Option<Route>,
    done: BTreeSet<&'static str>,
    javascript: Option<u64>,
    format: Option<u64>,
    /// day2.json's extension pin for the app.
    pin: Option<day2::chrome_extension::Binding>,
    /// Whether the extension check ran, and whether the app had a pin.
    extension: Option<bool>,
    built: Option<Built>,
    packed: Option<Packed>,
    artifact: Artifact,
    /// What `--reuse` named, verified when the session starts.
    reuse: Option<Reuse>,
}

impl Session {
    /// Validate the request, read the tooling's SDK identity and the head tree.
    pub fn prepare(path: &Path, platform: &Path) -> Result<Self> {
        let session = Self::with_sdk(
            path,
            platform,
            sdk_distribution(platform)?,
            extension_pin(std::env::var_os(EXTENSION))?,
        )?;
        seed_abi(platform, Path::new(ABI_SEED))?;
        Ok(session)
    }

    fn with_sdk(
        path: &Path,
        platform: &Path,
        sdk: Option<day2::sdk_release::BlobIdentity>,
        pin: Option<day2::chrome_extension::Binding>,
    ) -> Result<Self> {
        let request = Request::read(path)?;
        let head = read_tree(&request.head)?;
        let reuse = match &request.reuse {
            Some(directory) => {
                let source = request.base.as_ref().unwrap_or(&request.head);
                let cached = reuse_directory(
                    directory,
                    &source.join(day2::app_capture::ROOT),
                    request.cases,
                    sdk.as_ref(),
                )?;
                if let (Some(base), Some(origin)) = (&request.base, &cached.record.source) {
                    let run = directory.parent().context("the fetched CI directory")?;
                    ensure!(
                        *directory == run.join(crate::ci_reuse::REUSE)
                            && request.head == run.join("head")
                            && *base == run.join("base")
                            && origin.lane == crate::instance_source::app_ci::Lane::Main
                            && crate::ci_fetch::Event::read(run)?.base.as_ref()
                                == Some(&origin.head),
                        "the native cache must be a main result for the fetched merge base"
                    );
                }
                Some(cached)
            }
            None => None,
        };
        Ok(Self {
            request,
            platform: platform.to_path_buf(),
            sdk,
            head,
            route: None,
            done: BTreeSet::new(),
            javascript: None,
            format: None,
            pin,
            extension: None,
            built: None,
            packed: None,
            artifact: Artifact::NotBuilt,
            reuse,
        })
    }

    /// The app root the recipe checks and builds.
    pub fn app(&self) -> PathBuf {
        self.request.head.join(day2::app_capture::ROOT)
    }

    fn lanes(&self) -> Result<Lanes> {
        Ok(self.route.as_ref().context("route the change first")?.lanes)
    }

    /// The reused result, verified when the session started.
    fn reused(&self) -> Option<&Reused> {
        if self.request.base.is_none() {
            self.reuse.as_ref().and_then(|reuse| reuse.result.as_ref())
        } else {
            None
        }
    }

    /// Extract the previously verified merge-base artifact as a private build
    /// input. The compiler adapter independently checks its native inputs.
    pub fn native_base(&self, output: &Path) -> Result<Option<PathBuf>> {
        let Some(base) = &self.request.base else {
            return Ok(None);
        };
        let Some(reuse) = &self.reuse else {
            return Ok(None);
        };
        let (Some(result), Some(directory)) = (&reuse.result, &self.request.reuse) else {
            return Ok(None);
        };
        if !ui_only(&read_tree(&self.request.head)?, &read_tree(base)?) {
            return Ok(None);
        }
        let id = crate::instance_candidate::native::extract(
            &directory.join(crate::ci_reuse::ARCHIVE),
            output,
            &serde_json::to_value(&result.receipt)?,
        )?;
        Ok(Some(output.join(id)))
    }

    pub fn step(&mut self, name: &str) -> Result<Value> {
        let step = match name {
            "route" => "route",
            "javascript" => "javascript",
            "format" => "format",
            "extension" => "extension",
            "artifact" => "artifact",
            "result" => "result",
            _ => bail!("unknown CI check step: {name}"),
        };
        ensure!(self.done.insert(step), "CI check step repeated: {name}");
        if step != "route" {
            ensure!(self.route.is_some(), "route the change first");
        }
        match step {
            "route" => self.route(),
            "javascript" => self.javascript(),
            "format" => self.format(),
            "extension" => self.extension(),
            "artifact" => self.artifact(),
            _ => self.result(),
        }
    }

    fn route(&mut self) -> Result<Value> {
        let base = match &self.request.base {
            Some(base) => Some(read_tree(base)?),
            None => None,
        };
        let mut route = self
            .fetched_javascript_route(base.as_ref())?
            .unwrap_or_else(|| route(&self.head, base.as_ref()));
        // A run that builds checks every lane: the JavaScript checks are cheap
        // beside the build, and a complete run's artifact and receipt do not
        // depend on the base, so a pull request's is a push run's for the same
        // head and main's push run can reuse it.
        if route.lanes.native {
            route.lanes = Lanes::ALL;
        }
        let lanes = route.lanes;
        self.route = Some(route);
        Ok(json!({
            "root": self.app(),
            "seed": SEED,
            "cases": self.request.cases,
            "native": lanes.native,
            "extension": lanes.extension,
            "javascript": lanes.javascript,
            "reused": self.reused().is_some(),
        }))
    }

    fn fetched_javascript_route(&self, base: Option<&Tree>) -> Result<Option<Route>> {
        let Some(directory) = self.request.head.parent() else {
            return Ok(None);
        };
        if !base.is_some_and(Tree::is_empty)
            || self.request.head != directory.join("head")
            || self.request.base.as_ref() != Some(&directory.join("base"))
            || !directory.join(crate::ci_fetch::EVENT_FILE).try_exists()?
        {
            return Ok(None);
        }
        let event = crate::ci_fetch::Event::read(directory)?;
        if event.javascript_paths.is_empty() {
            return Ok(None);
        }
        crate::ci_fetch::verify_javascript_paths(&event)?;
        Ok(Some(Route {
            lanes: Lanes {
                javascript: true,
                ..Lanes::default()
            },
            base: true,
            changed: event.javascript_paths.len(),
            reasons: event
                .javascript_paths
                .into_iter()
                .map(|path| Reason {
                    path,
                    change: "changed".into(),
                    lanes: vec!["javascript".into()],
                    rules: vec!["forge compared regular JavaScript paths".into()],
                })
                .collect(),
        }))
    }

    /// Syntax and formatting of every regular JavaScript file in the head tree,
    /// then the SDK's pinned oxlint with the platform's one configuration over
    /// every file that parsed. All findings are reported together.
    fn javascript(&mut self) -> Result<Value> {
        ensure!(
            self.lanes()?.javascript,
            "the change selects no JavaScript checks"
        );
        let minified: Vec<&str> = self
            .head
            .keys()
            .filter(|path| {
                day2::app_javascript::selected(path) && day2::app_javascript::minified(path)
            })
            .map(String::as_str)
            .collect();
        ensure!(
            minified.is_empty(),
            "the platform lints only JavaScript source it can check, and its linter never \
             reads a name containing .min., -min. or _min.; commit the source instead: {}",
            minified.join(", ")
        );
        let mut findings: Vec<(String, u64, String, String)> = Vec::new();
        let mut parsed = Vec::new();
        let mut checked = 0;
        for (path, entry) in &self.head {
            if !day2::app_javascript::selected(path) || *entry == Entry::Directory {
                continue;
            }
            ensure!(
                matches!(entry, Entry::File { .. }),
                "expected regular JavaScript source: {path}"
            );
            let file = self.request.head.join(path);
            ensure!(
                fs::metadata(&file)?.len() <= SOURCE_LIMIT,
                "JavaScript source budget exceeded: {path}"
            );
            checked += 1;
            let found = day2::app_javascript::check(path, &fs::read(&file)?);
            if !found.iter().any(|finding| finding.rule == "syntax") {
                parsed.push(path.clone());
            }
            for finding in found {
                findings.push((
                    path.clone(),
                    finding.line as u64,
                    finding.rule.to_owned(),
                    finding.message,
                ));
            }
        }
        findings.extend(self.lint(&parsed)?);
        if !findings.is_empty() {
            findings.sort();
            let listed = findings
                .iter()
                .take(FINDING_LIMIT)
                .map(|(path, line, rule, message)| format!("{path}:{line}: {message} ({rule})"))
                .collect::<Vec<_>>()
                .join("; ");
            // One line: the CLI prints a failure without control characters.
            bail!(
                "{} JavaScript finding(s) in {checked} file(s): {listed}",
                findings.len()
            );
        }
        self.javascript = Some(checked);
        Ok(json!({ "files": checked }))
    }

    /// The pinned oxlint over `files`, through the distribution's own
    /// `cli/xtask ci-javascript-lint`, which verifies the installed binary.
    fn lint(&self, files: &[String]) -> Result<Vec<(String, u64, String, String)>> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Linted {
            files: usize,
            findings: Vec<Finding>,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Finding {
            path: String,
            line: u64,
            rule: String,
            message: String,
        }
        if files.is_empty() {
            return Ok(Vec::new());
        }
        let directory = operations(&self.platform, "ci-lint-")?;
        let list = directory.path().join("files.json");
        fs::write(&list, serde_json::to_vec(files)?)?;
        let result = directory.path().join("lint.json");
        let mut command = Command::new(self.platform.join("cli/xtask"));
        command
            .arg("ci-javascript-lint")
            .arg(&self.request.head)
            .arg(&list)
            .arg(&result);
        let directory = run_tool(&mut command, &self.platform, directory, "lint.log")?;
        let linted: Linted = day2::json::decode(&day2_assets::read_regular(&result, 32 << 20)?)?;
        drop(directory);
        ensure!(linted.files == files.len(), "invalid lint result");
        Ok(linted
            .findings
            .into_iter()
            .map(|finding| (finding.path, finding.line, finding.rule, finding.message))
            .collect())
    }

    /// `roc fmt --check` on every regular `.roc` file, with the SDK's reviewed formatter.
    fn format(&mut self) -> Result<Value> {
        ensure!(self.lanes()?.native, "the change selects no native checks");
        let directory = operations(&self.platform, "ci-format-")?;
        let result = directory.path().join("format.json");
        let mut command = Command::new(self.platform.join("cli/xtask"));
        command
            .arg("ci-roc-format")
            .arg(&self.request.head)
            .arg(&result);
        let directory = run_tool(&mut command, &self.platform, directory, "format.log")?;
        let decoded: Value = day2::json::decode(&fs::read(&result)?)?;
        drop(directory);
        let files = decoded["files"]
            .as_u64()
            .filter(|files| *files > 0)
            .context("invalid formatter result")?;
        self.format = Some(files);
        Ok(json!({ "files": files }))
    }

    /// The head tree's extension release against day2.json's pin: the native
    /// lane's build publishes its downloads, and the extension lane is its source.
    fn extension(&mut self) -> Result<Value> {
        let lanes = self.lanes()?;
        ensure!(
            lanes.native || lanes.extension,
            "the change selects no extension check"
        );
        let verified = crate::chrome_extension::verify(&self.app(), self.pin.as_ref())?;
        self.extension = Some(self.pin.is_some());
        Ok(verified)
    }

    /// The host is about to build `source`: only the head tree's app, once,
    /// tested, with the fixed seed and the request's cases.
    pub fn building(&self, source: &Path, seed: &str, cases: u64, tests: bool) -> Result<()> {
        ensure!(self.lanes()?.native, "the change selects no native build");
        ensure!(
            self.reused().is_none(),
            "a reused result is verified again, not built again"
        );
        ensure!(self.built.is_none(), "CI builds the app once");
        ensure!(
            std::path::absolute(source)? == self.app()
                && seed == SEED.to_string()
                && cases == self.request.cases
                && tests,
            "CI builds the head tree's app with its tests, seed {SEED} and the instance's cases"
        );
        Ok(())
    }

    /// The host built the app.
    pub fn built(&mut self, receipt: day2::development::BuildReceipt) {
        self.built = Some(Built {
            receipt,
            cases: self.request.cases,
        });
    }

    /// Bind the build's selected artifact, then pack it as publish_artifact.pack
    /// did when the tooling has an SDK identity; a run that builds ran every
    /// lane. A reused result's verified archive is written instead, as a packed
    /// one is.
    fn artifact(&mut self) -> Result<Value> {
        let lanes = self.lanes()?;
        ensure!(lanes.native, "the change selects no native build");
        if let Some(reused) = self.reused() {
            ensure!(
                lanes == Lanes::ALL && self.built.is_none(),
                "a reused result replaces a push run's build"
            );
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&self.request.output)?;
            crate::instance_source::write_new(
                &self.request.output.join("app.tar.gz"),
                &reused.archive,
            )?;
            self.artifact = Artifact::Reused;
            return Ok(json!({ "artifact": self.artifact.name() }));
        }
        let built = self.built.as_ref().context("build the app first")?;
        let verification = &built.receipt.verification;
        let current: Value =
            day2::json::decode(&fs::read(self.platform.join("artifacts/current.json"))?)?;
        let id = verification
            .artifact
            .strip_prefix("sha256:")
            .context("invalid checked artifact")?;
        ensure!(
            current["artifact"].as_str() == Some(verification.artifact.as_str())
                && built.receipt.artifact == self.platform.join("artifacts").join(id),
            "native check does not bind the selected artifact"
        );
        let checks: BTreeSet<&str> = verification.checks.iter().map(String::as_str).collect();
        ensure!(
            checks == CHECKS.into_iter().collect()
                && verification.seed == SEED.to_string()
                && verification.generated > 0,
            "native check does not bind this artifact/profile"
        );
        ensure!(lanes == Lanes::ALL, "a run that builds checks every lane");
        self.artifact = if self.sdk.is_none() {
            Artifact::NoSdkIdentity
        } else {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&self.request.output)?;
            let archive = pack(&built.receipt.artifact, id, &self.request.output)?;
            self.packed = Some(Packed {
                artifact_id: id.to_owned(),
                archive,
                examples: verification.examples,
                generated: verification.generated,
            });
            Artifact::Written
        };
        Ok(json!({ "artifact": self.artifact.name() }))
    }

    /// Every selected lane ran; write the receipt when an artifact was packed or
    /// reused.
    fn result(&mut self) -> Result<Value> {
        let route = self.route.as_ref().context("route the change first")?;
        let lanes = route.lanes;
        ensure!(
            (!lanes.javascript || self.javascript.is_some())
                && (!lanes.native
                    || (self.format.is_some() && self.artifact != Artifact::NotBuilt))
                && (!(lanes.native || lanes.extension) || self.extension.is_some()),
            "a selected CI lane did not run"
        );
        let source_inputs = source_inputs(&self.app())?;
        let names: Vec<String> = lanes.names().into_iter().map(str::to_owned).collect();
        let receipt = match (&self.packed, &self.built, &self.sdk) {
            (Some(packed), Some(built), Some(sdk)) if self.artifact == Artifact::Written => {
                let receipt = Receipt {
                    version: 1,
                    source_inputs: source_inputs.clone(),
                    artifact_id: packed.artifact_id.clone(),
                    sdk_distribution: sdk.clone(),
                    verification: Verification {
                        version: 1,
                        seed: SEED,
                        cases: built.cases,
                    },
                    archive: packed.archive.clone(),
                    examples: packed.examples as u64,
                    generated: packed.generated as u64,
                    lanes: names.clone(),
                };
                receipt.write(&self.request.output)?;
                Some(receipt)
            }
            _ if self.artifact == Artifact::Reused => {
                let receipt = self.reused().context("the reused result")?.receipt.clone();
                ensure!(
                    receipt.source_inputs == source_inputs && receipt.lanes == names,
                    "the reused result no longer binds the head tree's app"
                );
                receipt.write(&self.request.output)?;
                Some(receipt)
            }
            _ => None,
        };
        let report = Report {
            format: 1,
            lanes: names,
            base: route.base,
            changed: route.changed as u64,
            reasons: route.reasons.clone(),
            javascript_files: self.javascript,
            roc_files: self.format,
            extension_pinned: self.extension,
            source_inputs,
            artifact: self.artifact.name().to_owned(),
            native_reused: self
                .built
                .as_ref()
                .is_some_and(|built| built.receipt.native_reused),
            output: receipt.as_ref().map(|_| self.request.output.clone()),
            receipt,
            reuse: self.reuse.as_ref().map(|reuse| reuse.record.clone()),
        };
        Ok(serde_json::to_value(report)?)
    }
}

/// What `day2 ci check` prints: the lanes that ran (every lane once the native
/// lane is selected) and why each changed path selected its own, what each
/// lane checked, the app's source inputs, what became of the artifact
/// (`not_built`, `no_sdk_identity`, `written` or `reused`) and, once
/// written or reused, the output directory and its receipt, and `ci reuse`'s
/// record when `--reuse` named one. cli/fixtures/ci-check-report.json pins
/// the shape for the host and the CLI.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub format: u32,
    pub lanes: Vec<String>,
    pub base: bool,
    pub changed: u64,
    pub reasons: Vec<Reason>,
    pub javascript_files: Option<u64>,
    pub roc_files: Option<u64>,
    pub extension_pinned: Option<bool>,
    pub source_inputs: String,
    pub artifact: String,
    pub native_reused: bool,
    pub output: Option<PathBuf>,
    pub receipt: Option<Receipt>,
    pub reuse: Option<crate::ci_reuse::Record>,
}

/// `receipt.json` beside `app.tar.gz`: what the deploy side binds a checked
/// artifact to. Forge identity is added where the forge is known.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub version: u32,
    pub source_inputs: String,
    pub artifact_id: String,
    pub sdk_distribution: day2::sdk_release::BlobIdentity,
    pub verification: Verification,
    pub archive: day2::sdk_release::BlobIdentity,
    pub examples: u64,
    pub generated: u64,
    pub lanes: Vec<String>,
}

/// The campaign the build ran as its required verification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Verification {
    pub version: u32,
    pub seed: u64,
    pub cases: u64,
}

/// Every lane, in the order a complete run records them.
pub const LANES: [&str; 3] = ["native", "extension", "javascript"];

/// The most a receipt may hold.
pub const RECEIPT_LIMIT: u64 = 65_536;

impl Receipt {
    /// A complete run's receipt: version 1, every lane, seed 42, 4 to 100
    /// cases, digests in their exact form and an archive within the artifact
    /// budget. `ci store` checks this before it uploads, and a deploy again
    /// after it reads the stored receipt.
    pub fn check(&self) -> Result<()> {
        let verification = &self.verification;
        ensure!(
            self.version == 1
                && self.lanes == LANES
                && crate::instance_source::hash(&self.source_inputs)
                && crate::instance_source::lower_hex(&self.artifact_id, 64)
                && crate::instance_source::hash(&self.sdk_distribution.digest)
                && self.sdk_distribution.bytes > 0
                && crate::instance_source::hash(&self.archive.digest)
                && (1..=crate::instance_source::ARTIFACT_LIMIT).contains(&self.archive.bytes)
                && verification.version == 1
                && verification.seed == SEED
                && (4..=100).contains(&verification.cases)
                && self.generated > 0,
            "invalid ci check receipt"
        );
        Ok(())
    }

    /// Key-sorted, as `json.dumps(receipt, sort_keys=True)` wrote it, and a newline.
    pub fn bytes(&self) -> Result<Vec<u8>> {
        let mut bytes = day2::python_json::dumps(
            &serde_json::to_value(self)?,
            day2::python_json::Layout::Default,
        )?;
        bytes.push(b'\n');
        Ok(bytes)
    }

    /// `receipt.json` in `output`, as [`Receipt::bytes`].
    fn write(&self, output: &Path) -> Result<()> {
        use std::{io::Write, os::unix::fs::OpenOptionsExt};
        let bytes = self.bytes()?;
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(output.join("receipt.json"))?
            .write_all(&bytes)?;
        Ok(())
    }
}

/// Run a fixed platform tool under the process supervisor, its log in
/// `directory`. A failure keeps the directory and carries the log's last 4 KiB
/// on one line, since CI keeps only this message; a success hands the
/// directory back, to be removed once its result is read.
fn run_tool(
    command: &mut Command,
    platform: &Path,
    directory: tempfile::TempDir,
    log: &str,
) -> Result<tempfile::TempDir> {
    let log = directory.path().join(log);
    if let Err(error) = crate::process::run(command, platform, &log, TOOL_DEADLINE) {
        // The error names the log, so it outlives this run.
        let _kept = directory.keep();
        let tail = fs::read(&log).unwrap_or_default();
        let tail = String::from_utf8_lossy(&tail[tail.len().saturating_sub(4096)..]);
        let tail: Vec<&str> = tail
            .lines()
            .map(str::trim_end)
            .filter(|line| !line.is_empty())
            .collect();
        bail!("{error:#}: {}", tail.join(" | "));
    }
    Ok(directory)
}

/// A private directory for one tool's log and result, removed when dropped.
fn operations(platform: &Path, prefix: &str) -> Result<tempfile::TempDir> {
    fs::create_dir_all(platform.join("artifacts/operations"))?;
    Ok(tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in(platform.join("artifacts/operations"))?)
}

/// Where the SDK tooling image keeps the reviewed worker ABI, outside the
/// bounded `crates/worker/generated` mount app CI's job puts over its copy:
/// the build host's newest seed.
pub const ABI_SEED: &str = crate::instance_candidate::native::SEEDS[0];

/// A job that mounts a fresh `crates/worker/generated` (app CI's bounded
/// tmpfs) hides the reviewed ABI the build compares its generated glue with:
/// initialize it from the tooling image's seed, as the instance build host
/// does. The build still requires the glue it generates to equal it, so a
/// wrong seed fails the build; an existing ABI is never replaced.
fn seed_abi(platform: &Path, seed: &Path) -> Result<()> {
    let target = platform.join("crates/worker/generated/roc_platform_abi.rs");
    if fs::symlink_metadata(&target).is_ok() {
        return Ok(());
    }
    let bytes = day2_assets::read_regular(seed, 16 << 20).with_context(|| {
        format!(
            "the platform's worker ABI is missing and {} holds no reviewed seed",
            seed.display()
        )
    })?;
    fs::create_dir_all(target.parent().context("worker ABI directory")?)?;
    crate::instance_source::write_new(&target, &bytes)
}

/// The SDK identity this tooling knows: its precompiled tooling distribution,
/// which a qualified release manifest names as its `distribution`. A source
/// checkout has none.
fn sdk_distribution(platform: &Path) -> Result<Option<day2::sdk_release::BlobIdentity>> {
    let path = platform.join("build-out/tooling/distribution.json");
    match std::env::var("DAY2_PRECOMPILED_TOOLING") {
        Err(std::env::VarError::NotPresent) => return Ok(None),
        Ok(value) if value == "1" => {}
        _ => bail!("DAY2_PRECOMPILED_TOOLING must be 1 or unset"),
    }
    let bytes = day2_assets::read_regular(&path, day2::sdk_release::DISTRIBUTION_LIMIT)?;
    let distribution: day2::sdk_release::Distribution = day2::json::decode(&bytes)?;
    ensure!(
        distribution.workflow_sources == day2::automation::source_digest()
            && distribution.toolchain == day2::automation::toolchain_digest(),
        "the tooling distribution belongs to another SDK"
    );
    Ok(Some(day2::sdk_release::BlobIdentity::of(&bytes)))
}
