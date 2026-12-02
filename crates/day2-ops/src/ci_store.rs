//! `day2 ci store DIRECTORY CASES`: the last step of the org-scoped app CI
//! workflow. After `day2 ci fetch DIRECTORY` and `day2 ci check
//! DIRECTORY/head [DIRECTORY/base] CASES DIRECTORY/out`, it stores the
//! checked artifact and its receipt, write-once, in the app's CI bucket, in
//! the run's lane ([`Lane`]):
//!
//! `gs://<project>-<app>-ci/<sdk>/<source inputs>-<cases>/<run>/<attempt>/`
//! for a push run on main, and
//! `gs://<project>-<app>-ci/pr/<sdk>/<source inputs>-<cases>/<run>/<attempt>/`
//! for a pull request run,
//!
//! with `artifact.tar.gz` first and `receipt.json`, the commit marker, last.
//! `<sdk>` is the hex of the app's selected SDK release manifest digest,
//! `<source inputs>` the hex of the fetched head `app/`'s source inputs and
//! `<cases>` CASES, the instance's verification cases, which a receipt must
//! name.
//!
//! - **The run marker.** Every pull request run that reaches this step with a
//!   key (its head tree has `app/`) first creates `run.json` under its own
//!   `<run>/<attempt>/`, create-only and with the same metadata, whose body is
//!   exactly `{"format":1,"built":true}` when it stores an artifact and
//!   `{"format":1,"built":false}` when it built nothing. `ci reuse` takes a
//!   pull request result only beside a `built: true` marker. The pull request
//!   principal is the repository's, so any pull request run's token can create
//!   names under another run's prefix; the marker makes every successful run
//!   claim its own: either its create-only writes took every name, or one of
//!   them collided with a name created first and the run failed. Main's lane
//!   needs none: only main's own push runs write there, and each must store.
//! - **Nothing to store.** A pull request run whose change selects no native
//!   lane builds nothing, so check writes no artifact: only its marker is
//!   stored. One whose head tree has no `app/` has no key, which main's tree
//!   could never share, so it writes nothing and reads no store input. A run
//!   that builds checks every lane, base or no base, so its receipt is a
//!   complete run's either way. A push run checks every lane, so it must have
//!   an artifact.
//! - **Lanes.** The two lanes are kept apart by identity, not by this command:
//!   the rendered workflow gives a pull request run the pull request provider's
//!   audience, whose principal can create objects only below `pr/`, and a push
//!   run the push provider's. A deploy reads only the main lane; main's push
//!   run reuses from both (`ci reuse`).
//! - **Run.** `DIRECTORY/event.json` must be the step's own run: its
//!   repository, event, head, run, attempt and workflow commit are the step's
//!   `GITHUB_*` variables.
//! - **Inputs.** The token request, the bucket, the workload identity provider
//!   audience, the SDK release and its tooling distribution come from the
//!   rendered workflow (the store step's own `env:`, which `$GITHUB_ENV` cannot
//!   override), never from the app repository: `ACTIONS_ID_TOKEN_REQUEST_URL`
//!   (exactly `https://<forge.oidc>/token?v=1&repository=<the run's>`),
//!   `DAY2_CI_BUCKET` (`<project>-<app>-ci` for the run's app),
//!   `DAY2_CI_AUDIENCE` (the push provider's for a push run, the pull request
//!   provider's for a pull request run), `DAY2_CI_SDK` and
//!   `DAY2_CI_DISTRIBUTION`.
//! - **Receipt.** It must name that distribution and the source inputs of the
//!   fetched head's `app/`, recomputed here.
//! - **Credential.** git-oidc mints the job an OIDC token for the audience
//!   (`GET ${ACTIONS_ID_TOKEN_REQUEST_URL}&audience=<audience>` with
//!   `Authorization: bearer ${ACTIONS_ID_TOKEN_REQUEST_TOKEN}`, retried as the
//!   instance workflows retry it); Google STS exchanges it for a federated
//!   access token limited to Cloud Storage. There is no service account and
//!   no key. Neither token, nor the job token, is ever printed.
//! - **Uploads.** Create-only (`ifGenerationMatch=0`), each with the run,
//!   attempt, head commit, event and (when known) workflow commit as object
//!   metadata, the same keys in both lanes: a pull request run's marker
//!   first, then the artifact and the receipt. The artifact's digest is
//!   checked against the receipt's again immediately before its bytes are
//!   sent. Any failure, a precondition failure (a name already taken)
//!   included, fails the step and so the required job, in either lane.
use crate::{
    ci_check::Receipt,
    ci_fetch::{Environment, Event, Transient, Waiting, retrying_within},
    instance_source::{self, app_ci::Lane},
    offsite::{self, Uploader},
};
use anyhow::{Context, Result, anyhow, bail, ensure};
use day2::sdk_release::BlobIdentity;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs,
    io::Read,
    path::{Path, PathBuf},
    time::Duration,
};

#[cfg(test)]
pub(crate) mod tests;

/// The git-oidc request URL the runner or workflow provides.
pub const ID_TOKEN_URL: &str = "ACTIONS_ID_TOKEN_REQUEST_URL";
/// The job token git-oidc checks the request with.
pub const ID_TOKEN: &str = "ACTIONS_ID_TOKEN_REQUEST_TOKEN";
pub const BUCKET: &str = "DAY2_CI_BUCKET";
pub const AUDIENCE: &str = "DAY2_CI_AUDIENCE";
pub const SDK: &str = "DAY2_CI_SDK";
pub const DISTRIBUTION: &str = "DAY2_CI_DISTRIBUTION";
/// Where `day2 ci check` writes the artifact in the run's directory.
pub const OUTPUT: &str = "out";
pub const STS: &str = "https://sts.googleapis.com/v1/token";
/// The only access the exchanged token carries.
pub const SCOPE: &str = "https://www.googleapis.com/auth/devstorage.read_write";
/// Why a run stores no artifact: a pull request run for which check wrote
/// none, as for a change that selects no native lane and so builds nothing.
/// Its marker, `built: false`, still claims its name.
pub const NOTHING: &str = "ci check wrote no artifact for this pull request run, whose change \
     built nothing: only its run marker, built false, is stored";
/// Why a run stores nothing at all: a pull request whose head tree has no
/// `app/`, so no key, and which main's tree, which has one, could never share.
pub const NO_KEY: &str = "this pull request run's head tree has no app/, so it has no key to \
     claim and nothing is stored";
const ARTIFACT: &str = instance_source::app_ci::ARTIFACT;
const RECEIPT: &str = instance_source::app_ci::RECEIPT;
const MARKER: &str = instance_source::app_ci::MARKER;
const REQUEST_LIMIT: u64 = 65_536;
const RESPONSE_LIMIT: u64 = 65_536;
/// One mint request's longest wait, as the instance workflows' `--max-time`.
const MINT_ATTEMPT: Duration = Duration::from_secs(45);
const EXCHANGE: Duration = Duration::from_secs(60);
const UPLOAD: Duration = Duration::from_secs(900);

/// What the store step's environment provides.
#[derive(Clone)]
pub struct Inputs {
    pub id_token_url: String,
    pub id_token: String,
    pub bucket: String,
    /// The provider's https audience:
    /// `https://iam.googleapis.com/projects/<number>/locations/global/workloadIdentityPools/<pool>/providers/<provider>`.
    pub audience: String,
    /// The app's selected SDK release manifest, `sha256:<hex>`.
    pub sdk: String,
    /// That release's precompiled tooling distribution, `sha256:<hex>`: the SDK
    /// identity a receipt checked on its tooling records.
    pub distribution: String,
}

impl Inputs {
    /// Read and validate the variables. A value is never echoed in a refusal.
    pub fn read(variable: impl Fn(&str) -> Option<OsString>, https: bool) -> Result<Self> {
        Self::read_for(variable, https, "to store the artifact")
    }

    /// As [`Inputs::read`], for `purpose` (`to store the artifact`, `to reuse
    /// a stored result`), which a missing variable's refusal names.
    pub fn read_for(
        variable: impl Fn(&str) -> Option<OsString>,
        https: bool,
        purpose: &str,
    ) -> Result<Self> {
        let required = |name: &str| -> Result<String> {
            variable(name)
                .filter(|value| !value.is_empty())
                .with_context(|| {
                    format!(
                        "{name} is required {purpose}: the workflow rendered from day2.json with \
                         forge.oidc sets it"
                    )
                })?
                .into_string()
                .map_err(|_| anyhow!("{name} must be UTF-8"))
        };
        let inputs = Self {
            id_token_url: required(ID_TOKEN_URL)?,
            id_token: required(ID_TOKEN)?,
            bucket: required(BUCKET)?,
            audience: required(AUDIENCE)?,
            sdk: required(SDK)?,
            distribution: required(DISTRIBUTION)?,
        };
        let url = reqwest::Url::parse(&inputs.id_token_url)
            .map_err(|_| anyhow!("{ID_TOKEN_URL} must be a URL"))?;
        // Exactly the request the rendered workflow pins: `<forge.oidc>/token?v=1
        // &repository=<org>/<app>`; the repository is checked against the run.
        let query: Vec<(String, String)> = url.query_pairs().into_owned().collect();
        ensure!(
            ((url.scheme() == "https" && url.port().is_none()) || !https)
                && url.fragment().is_none()
                && url.username().is_empty()
                && url.password().is_none()
                && url.path() == "/token"
                && query.len() == 2
                && query[0] == ("v".to_owned(), "1".to_owned())
                && query[1].0 == "repository",
            "{ID_TOKEN_URL} must be the rendered https://<broker>/token?v=1&repository=<repository>"
        );
        ensure!(
            inputs.id_token.bytes().all(|b| b.is_ascii_graphic()),
            "{ID_TOKEN} must be a token"
        );
        offsite::validate_bucket(&inputs.bucket).context(BUCKET)?;
        ensure!(
            provider(&inputs.audience),
            "{AUDIENCE} must be a workload identity provider's https audience"
        );
        ensure!(
            instance_source::hash(&inputs.sdk),
            "{SDK} must be a release manifest digest, sha256:<hex>"
        );
        ensure!(
            instance_source::hash(&inputs.distribution),
            "{DISTRIBUTION} must be a tooling distribution digest, sha256:<hex>"
        );
        Ok(inputs)
    }

    /// The STS audience: the provider's full resource name, the https
    /// audience without its scheme.
    pub fn sts_audience(&self) -> &str {
        self.audience.trim_start_matches("https:")
    }

    /// The inputs are the run's: the bucket is its app's and the token
    /// request names its repository.
    pub fn for_run(&self, event: &Event) -> Result<()> {
        ensure!(
            app_bucket(&self.bucket, event.app()),
            "{BUCKET} is not the app's CI bucket, <project>-{}-ci",
            event.app()
        );
        ensure!(
            self.repository().as_deref() == Some(event.repository.as_str()),
            "{ID_TOKEN_URL} names another repository than the run's"
        );
        Ok(())
    }

    /// The repository the token request names.
    fn repository(&self) -> Option<String> {
        reqwest::Url::parse(&self.id_token_url)
            .ok()?
            .query_pairs()
            .find(|(key, _)| key == "repository")
            .map(|(_, value)| value.into_owned())
    }
}

/// The receipt belongs to this run: it was checked on the selected release's
/// tooling distribution, and its source inputs are `head`, the fetched head
/// app's, recomputed.
fn bound(inputs: &Inputs, receipt: &Receipt, head: Option<&str>) -> Result<()> {
    ensure!(
        receipt.sdk_distribution.digest == inputs.distribution,
        "the artifact was checked on another SDK's tooling than {DISTRIBUTION} names"
    );
    ensure!(
        Some(receipt.source_inputs.as_str()) == head,
        "the receipt's source inputs are not the fetched head app's"
    );
    Ok(())
}

/// `https://iam.googleapis.com/projects/<number>/locations/global/workloadIdentityPools/<pool>/providers/<provider>`.
pub fn provider(audience: &str) -> bool {
    let name = |part: &str| {
        (4..=32).contains(&part.len())
            && part
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    let Some(rest) = audience.strip_prefix("https://iam.googleapis.com/projects/") else {
        return false;
    };
    let parts: Vec<&str> = rest.split('/').collect();
    matches!(
        parts.as_slice(),
        [number, "locations", "global", "workloadIdentityPools", pool, "providers", provider]
            if !number.is_empty()
                && number.len() <= 20
                && number.bytes().all(|b| b.is_ascii_digit())
                && name(pool)
                && name(provider)
    )
}

/// The app's CI bucket, as InstanceSpec derives it: `<project>-<app>-ci`.
fn app_bucket(bucket: &str, app: &str) -> bool {
    bucket
        .strip_suffix(&format!("-{app}-ci"))
        .is_some_and(|project| (6..=30).contains(&project.len()))
}

/// Where the token exchange and the uploads go. Tests pass a local server.
pub struct Endpoints {
    pub sts: String,
    pub upload: String,
    /// Whether every endpoint, git-oidc's included, must be https: always,
    /// except against a test's local servers.
    pub https: bool,
}

impl Endpoints {
    pub fn google() -> Self {
        Self {
            sts: STS.to_owned(),
            upload: offsite::GCS_UPLOAD_URL.to_owned(),
            https: true,
        }
    }
}

/// A step's environment, by variable name.
pub type Variables = Box<dyn Fn(&str) -> Option<OsString>>;

/// What the session reaches outside itself.
pub struct Effects {
    pub client: reqwest::blocking::Client,
    pub waiting: Box<dyn Waiting>,
    pub endpoints: Endpoints,
    /// The step's environment: the run as the runner describes it, and the
    /// store inputs, read only when there is an artifact to store.
    pub variables: Variables,
}

impl Effects {
    /// HTTPS only, no redirects and no proxy; Google's endpoints; the process
    /// environment.
    pub fn native() -> Result<Self> {
        Ok(Self {
            client: client(true)?,
            waiting: Box::new(instance_source::System::new()),
            endpoints: Endpoints::google(),
            variables: Box::new(|name| std::env::var_os(name)),
        })
    }
}

/// A client that never follows a redirect, connects within 10 s and ignores
/// proxy variables, which an earlier step could set through `$GITHUB_ENV`.
pub fn client(https_only: bool) -> Result<reqwest::blocking::Client> {
    reqwest::blocking::Client::builder()
        .no_proxy()
        .connect_timeout(Duration::from_secs(10))
        .timeout(UPLOAD)
        .redirect(reqwest::redirect::Policy::none())
        .https_only(https_only)
        .build()
        .context("CI store HTTP client")
}

/// What the CLI hands the host.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub directory: PathBuf,
    /// The instance's verification cases, the key's `<cases>`.
    pub cases: u64,
}

/// One stored object.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Object {
    pub name: String,
    pub bytes: u64,
    pub digest: String,
    pub generation: String,
}

/// What `day2 ci store` prints. cli/fixtures/ci-store-report.json pins the
/// shape for the host and the CLI.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub format: u32,
    pub repository: String,
    pub event: String,
    pub run: u64,
    pub attempt: u64,
    /// Whether the run's artifact was stored; when not, why.
    pub stored: bool,
    pub reason: Option<String>,
    /// Where, once anything was stored: a pull request run's marker alone, or
    /// with its artifact and receipt.
    pub bucket: Option<String>,
    pub prefix: Option<String>,
    /// In the order written: a pull request run's `run.json` first.
    pub objects: Vec<Object>,
}

/// The checked artifact `ci check` wrote: its receipt, exactly as read.
struct Checked {
    receipt: Receipt,
    bytes: Vec<u8>,
}

pub struct Session {
    directory: PathBuf,
    effects: Effects,
    event: Event,
    /// The lane the run's event stores into.
    lane: Lane,
    /// The key's cases and the fetched head `app/`'s source inputs, when the
    /// head tree has one.
    cases: u64,
    source: Option<String>,
    checked: Option<Checked>,
    /// Whether this run writes its marker: a pull request run with a key.
    marker: bool,
    inputs: Option<Inputs>,
    done: Vec<&'static str>,
    subject: Option<String>,
    access: Option<String>,
    objects: Vec<Object>,
}

impl Session {
    /// Validate the request, the run's record, the inputs against it and, when
    /// `ci check` wrote one, the artifact's receipt. Nothing leaves the host.
    pub fn prepare(path: &Path, effects: Effects) -> Result<Self> {
        let raw = day2_assets::read_regular(path, REQUEST_LIMIT)?;
        let request: Request = day2::json::decode(&raw)?;
        ensure!(
            (4..=100).contains(&request.cases),
            "verification cases must be 4 to 100"
        );
        let directory = std::path::absolute(&request.directory)?;
        ensure!(
            fs::symlink_metadata(&directory).is_ok_and(|metadata| metadata.is_dir()),
            "ci store requires the run's directory, as ci fetch wrote it: {}",
            directory.display()
        );
        let event = Event::read(&directory)?;
        let run = Environment::read(&*effects.variables)?;
        ensure!(
            event.repository == run.repository
                && event.event == run.event_name
                && event.head == run.sha
                && event.run == run.run
                && event.attempt == run.attempt
                && event.workflow_commit == run.workflow_sha,
            "the run's record is not this run's: ci fetch writes it for the job's own run"
        );
        let lane = Lane::of(&event.event).context("invalid CI event record")?;
        // The key's source inputs: the fetched head's app/, when it has one.
        let app = directory.join("head").join(crate::ci_fetch::APP);
        let source = match fs::symlink_metadata(&app) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
            Ok(_) => Some(crate::ci_check::source_inputs(&app)?),
        };
        // A pull request run that built nothing stores only its marker. Which
        // lane a result lands in is the identity's: the pull request identity
        // creates objects only below `pr/`.
        let output = directory.join(OUTPUT);
        let checked = match fs::symlink_metadata(&output) {
            Err(error)
                if error.kind() == std::io::ErrorKind::NotFound && lane == Lane::PullRequest =>
            {
                None
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => bail!(
                "a push run checks every lane and must store its artifact, but ci check wrote \
                 none to {}",
                output.display()
            ),
            Err(error) => return Err(error.into()),
            Ok(metadata) => {
                ensure!(
                    metadata.is_dir(),
                    "{} must be ci check's output directory",
                    output.display()
                );
                Some(checked(&output)?)
            }
        };
        // Every pull request run with a key claims its name, built or not.
        let marker = lane == Lane::PullRequest && source.is_some();
        // Only something to store needs the store inputs and the credential.
        let inputs = if checked.is_some() || marker {
            let inputs = Inputs::read(&*effects.variables, effects.endpoints.https)?;
            inputs.for_run(&event)?;
            if let Some(checked) = &checked {
                bound(&inputs, &checked.receipt, source.as_deref())?;
                ensure!(
                    checked.receipt.verification.cases == request.cases,
                    "the artifact was checked with another case count than CASES"
                );
            }
            Some(inputs)
        } else {
            None
        };
        Ok(Self {
            directory,
            effects,
            event,
            lane,
            cases: request.cases,
            source,
            checked,
            marker,
            inputs,
            done: Vec::new(),
            subject: None,
            access: None,
            objects: Vec::new(),
        })
    }

    fn inputs(&self) -> Result<&Inputs> {
        self.inputs.as_ref().context("the store inputs")
    }

    /// Whether this run writes its marker and whether it has an artifact to
    /// store, which the recipe's order follows.
    pub fn plan(&self) -> Value {
        json!({"marker": self.marker, "artifact": self.checked.is_some()})
    }

    fn next(&self) -> Option<&'static str> {
        let mut steps = Vec::new();
        if self.marker || self.checked.is_some() {
            steps.extend(["mint", "exchange"]);
        }
        if self.marker {
            steps.push("marker");
        }
        if self.checked.is_some() {
            steps.extend(["artifact", "receipt"]);
        }
        steps.push("result");
        steps.get(self.done.len()).copied()
    }

    /// Run the next step, which must be `name`.
    pub fn step(&mut self, name: &str) -> Result<Value> {
        let expected = self.next();
        let Some(step) = expected.filter(|step| *step == name) else {
            bail!(
                "ci store runs {} next, not {name}",
                expected.unwrap_or("nothing more")
            );
        };
        let value = match step {
            "mint" => self.mint()?,
            "exchange" => self.exchange()?,
            "marker" => self.marker()?,
            "artifact" => self.artifact()?,
            "receipt" => self.receipt()?,
            _ => self.result()?,
        };
        self.done.push(step);
        Ok(value)
    }

    /// git-oidc's token for the audience ([`mint`]).
    fn mint(&mut self) -> Result<Value> {
        let inputs = self.inputs.as_ref().context("the store inputs")?;
        let subject = mint(
            &self.effects.client,
            self.effects.waiting.as_mut(),
            inputs,
            None,
        )?;
        self.subject = Some(subject);
        Ok(json!({"minted": true}))
    }

    /// Google STS's federated access token for reads and writes ([`exchange`]).
    fn exchange(&mut self) -> Result<Value> {
        let subject = self.subject.take().context("the minted token")?;
        let access = exchange(
            &self.effects.client,
            &self.effects.endpoints.sts,
            self.inputs()?,
            &subject,
            SCOPE,
            None,
        )?;
        self.access = Some(access);
        Ok(json!({"exchanged": true}))
    }

    /// `<sdk>/<source inputs>-<cases>/<run>/<attempt>`, below `pr/` for a
    /// pull request run: the fetched head app's source inputs and CASES,
    /// which a receipt was checked to name.
    fn prefix(&self) -> Result<String> {
        let source = self.source.as_deref().context("the head app's key")?;
        Ok(format!(
            "{}{}/{}",
            self.lane.key(&self.inputs()?.sdk, source, self.cases),
            self.event.run,
            self.event.attempt
        ))
    }

    /// `run.json`, a pull request run's first write: whether it built, under
    /// its own name, create-only, so no one else's objects can stand there
    /// for it once it succeeded.
    fn marker(&mut self) -> Result<Value> {
        let built = self.checked.is_some();
        self.upload(
            MARKER,
            instance_source::app_ci::marker(built),
            "application/json",
        )
    }

    /// The run as object metadata, the same keys in both lanes: a deploy and
    /// `ci reuse` compare the map exactly (`app_ci::Run::wrote`).
    fn metadata(&self) -> BTreeMap<String, String> {
        let mut metadata = BTreeMap::new();
        metadata.insert("run".into(), self.event.run.to_string());
        metadata.insert("attempt".into(), self.event.attempt.to_string());
        metadata.insert("head".into(), self.event.head.clone());
        metadata.insert("event".into(), self.lane.event().to_owned());
        if let Some(commit) = &self.event.workflow_commit {
            metadata.insert("workflow_commit".into(), commit.clone());
        }
        metadata
    }

    fn upload(&mut self, file: &str, bytes: &[u8], content_type: &str) -> Result<Value> {
        let name = format!("{}/{file}", self.prefix()?);
        let token = self.access.clone().context("the access token")?;
        let uploader = Uploader::new(
            self.effects.client.clone(),
            &self.effects.endpoints.upload,
            &self.inputs()?.bucket,
            token,
        )?;
        let stored = uploader.put_with_metadata(&name, bytes, content_type, &self.metadata())?;
        let object = Object {
            name,
            bytes: bytes.len() as u64,
            digest: day2::digest(bytes),
            generation: stored["generation"]
                .as_str()
                .context("stored generation")?
                .to_owned(),
        };
        self.objects.push(object.clone());
        Ok(serde_json::to_value(object)?)
    }

    /// `artifact.tar.gz`: the bytes are read once, checked against the
    /// receipt's archive and only then sent.
    fn artifact(&mut self) -> Result<Value> {
        let expected = self
            .checked
            .as_ref()
            .context("the checked artifact")?
            .receipt
            .archive
            .clone();
        let path = self.directory.join(OUTPUT).join("app.tar.gz");
        let bytes = day2_assets::read_regular(&path, instance_source::ARTIFACT_LIMIT)?;
        ensure!(
            BlobIdentity::of(&bytes) == expected,
            "the artifact changed after ci check: its digest is not the receipt's"
        );
        self.upload(ARTIFACT, &bytes, "application/gzip")
    }

    /// `receipt.json`, unchanged since it was checked, last: the marker that
    /// the artifact beside it is complete.
    fn receipt(&mut self) -> Result<Value> {
        let path = self.directory.join(OUTPUT).join(RECEIPT);
        let bytes = day2_assets::read_regular(&path, REQUEST_LIMIT)?;
        let checked = self.checked.as_ref().context("the checked artifact")?;
        ensure!(
            bytes == checked.bytes,
            "the receipt changed after it was checked"
        );
        self.upload(RECEIPT, &bytes, "application/json")
    }

    fn result(&mut self) -> Result<Value> {
        let stored = self.checked.is_some();
        let written = !self.objects.is_empty();
        let reason = match (stored, self.marker) {
            (true, _) => None,
            (false, true) => Some(NOTHING.to_owned()),
            (false, false) => Some(NO_KEY.to_owned()),
        };
        Ok(serde_json::to_value(Report {
            format: 1,
            repository: self.event.repository.clone(),
            event: self.event.event.clone(),
            run: self.event.run,
            attempt: self.event.attempt,
            stored,
            reason,
            bucket: written
                .then(|| self.inputs.as_ref().map(|inputs| inputs.bucket.clone()))
                .flatten(),
            prefix: if written { Some(self.prefix()?) } else { None },
            objects: self.objects.clone(),
        })?)
    }
}

/// `ci check`'s output: exactly `app.tar.gz` and `receipt.json`, regular
/// files, the receipt a complete run's: every lane, seed 42, 4 to 100 cases,
/// an archive within the artifact budget whose size the file has.
fn checked(output: &Path) -> Result<Checked> {
    let mut names = Vec::new();
    for entry in fs::read_dir(output)? {
        let entry = entry?;
        ensure!(
            entry.file_type()?.is_file(),
            "ci check's output holds only regular files"
        );
        names.push(entry.file_name());
    }
    names.sort();
    ensure!(
        names == [OsString::from("app.tar.gz"), OsString::from(RECEIPT)],
        "ci check's output must hold exactly app.tar.gz and receipt.json"
    );
    let bytes = day2_assets::read_regular(&output.join(RECEIPT), crate::ci_check::RECEIPT_LIMIT)?;
    let receipt: Receipt = day2::json::decode(&bytes).context("invalid ci check receipt")?;
    receipt.check()?;
    ensure!(
        fs::symlink_metadata(output.join("app.tar.gz"))?.len() == receipt.archive.bytes,
        "the artifact is not the size its receipt names"
    );
    Ok(Checked { receipt, bytes })
}

/// git-oidc's token for the inputs' audience, as the instance workflows
/// request it: network failures, 408, 429 and 5xx are retried within 120 s;
/// any other answer fails at once with git-oidc's reason. `ci store` and `ci
/// reuse` mint the same way; given `within`, retries and each attempt end by
/// then.
pub fn mint(
    client: &reqwest::blocking::Client,
    waiting: &mut dyn Waiting,
    inputs: &Inputs,
    within: Option<Duration>,
) -> Result<String> {
    // The URL already has its query (checked when the inputs were read).
    let url = format!(
        "{}&audience={}",
        inputs.id_token_url,
        instance_source::quote(&inputs.audience)
    );
    let authorization = header(&format!("bearer {}", inputs.id_token))?;
    let limit = within.unwrap_or(crate::ci_fetch::DEADLINE);
    let token = retrying_within(waiting, "git-oidc's token mint", limit, |left| {
        let response = client
            .get(&url)
            .header(reqwest::header::AUTHORIZATION, authorization.clone())
            .timeout(left.min(MINT_ATTEMPT))
            .send()
            .map_err(|_| Transient("git-oidc could not be reached".to_owned()))?;
        let status = response.status().as_u16();
        let body = bounded(response)?;
        match status {
            200 => Ok(body),
            408 | 429 | 500.. => Err(Transient(format!(
                "git-oidc answered HTTP {status}: {}",
                excerpt(&body)
            ))
            .into()),
            _ => bail!(
                "git-oidc refused the token request with HTTP {status}: {}",
                excerpt(&body)
            ),
        }
    })?;
    let value: Value =
        serde_json::from_slice(&token).map_err(|_| anyhow!("git-oidc returned no JSON"))?;
    let subject = value["value"]
        .as_str()
        .filter(|token| jwt(token))
        .context("git-oidc returned no token")?;
    Ok(subject.to_owned())
}

/// Google STS at `sts`: the subject token for a federated access token
/// limited to `scope`, one Cloud Storage scope, within 60 s or `within` when
/// sooner. A refusal fails at once with STS's error code.
pub fn exchange(
    client: &reqwest::blocking::Client,
    sts: &str,
    inputs: &Inputs,
    subject: &str,
    scope: &str,
    within: Option<Duration>,
) -> Result<String> {
    let body = json!({
        "audience": inputs.sts_audience(),
        "grantType": "urn:ietf:params:oauth:grant-type:token-exchange",
        "requestedTokenType": "urn:ietf:params:oauth:token-type:access_token",
        "scope": scope,
        "subjectTokenType": "urn:ietf:params:oauth:token-type:jwt",
        "subjectToken": subject,
    });
    let response = client
        .post(sts)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(body.to_string())
        .timeout(within.map_or(EXCHANGE, |within| within.min(EXCHANGE)))
        .send()
        .map_err(|_| anyhow!("Google STS could not be reached"))?;
    let status = response.status().as_u16();
    let bytes = bounded(response)?;
    let value: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    ensure!(
        status == 200,
        "Google STS refused the token exchange with HTTP {status}: {}",
        excerpt(
            format!(
                "{} {}",
                value["error"].as_str().unwrap_or_default(),
                value["error_description"].as_str().unwrap_or_default()
            )
            .as_bytes()
        )
    );
    let access = value["access_token"]
        .as_str()
        .filter(|token| !token.is_empty() && token.bytes().all(|b| b.is_ascii_graphic()))
        .filter(|_| {
            value["token_type"]
                .as_str()
                .is_some_and(|kind| kind.eq_ignore_ascii_case("bearer"))
        })
        .context("Google STS returned no bearer access token")?;
    Ok(access.to_owned())
}

fn header(value: &str) -> Result<reqwest::header::HeaderValue> {
    let mut value = reqwest::header::HeaderValue::from_str(value)
        .map_err(|_| anyhow!("the token is not a valid header value"))?;
    value.set_sensitive(true);
    Ok(value)
}

/// A response body of at most 64 KiB; a longer or unreadable one is transient.
fn bounded(response: reqwest::blocking::Response) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    response
        .take(RESPONSE_LIMIT + 1)
        .read_to_end(&mut body)
        .map_err(|_| Transient("the response body could not be read".to_owned()))?;
    ensure!(
        body.len() as u64 <= RESPONSE_LIMIT,
        "the response exceeds 64 KiB"
    );
    Ok(body)
}

/// At most 512 bytes of a reason, printable ASCII only.
fn excerpt(body: &[u8]) -> String {
    body.iter()
        .take(512)
        .map(|byte| {
            if byte.is_ascii_graphic() || *byte == b' ' {
                char::from(*byte)
            } else {
                '?'
            }
        })
        .collect::<String>()
        .trim()
        .to_owned()
}

/// Three base64url segments: a JWT, not an arbitrary string.
fn jwt(token: &str) -> bool {
    let parts: Vec<&str> = token.split('.').collect();
    parts.len() == 3
        && parts.iter().all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}
