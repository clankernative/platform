//! `day2 ci reuse DIRECTORY CASES`: the org-scoped app CI workflow's second
//! step, after `day2 ci fetch DIRECTORY` and before `day2 ci check --reuse
//! DIRECTORY/reuse DIRECTORY/head CASES DIRECTORY/out`. A push run on main
//! looks for the result an earlier run built and verified for the same app
//! source, so check can verify it again instead of building the app and
//! running its campaign. It looks in both of `ci store`'s lanes ([`Lane`]):
//!
//! `gs://<project>-<app>-ci/<sdk>/<source inputs>-<cases>/<run>/<attempt>/`,
//! an earlier push run on main's, and
//! `gs://<project>-<app>-ci/pr/<sdk>/<source inputs>-<cases>/<run>/<attempt>/`,
//! a pull request run's.
//!
//! - **Pull requests.** For a UI-only diff, find the successful scoped run
//!   on main of the exact merge base, under the base app's key. Use the same
//!   custody checks and read its objects by name, without listing the bucket.
//!   Check uses that result only as a source of native compilation outputs.
//!   Other pull request diffs skip the lookup.
//! - **Run.** `DIRECTORY/event.json` must be the step's own run, as `ci store`
//!   checks it, `DIRECTORY/reuse` must not exist yet, and the job token
//!   (`GITHUB_TOKEN`) and the store inputs must be present and the run's.
//! - **Key.** The store inputs' SDK (`DAY2_CI_SDK`), the source inputs of
//!   `DIRECTORY/head/app`, recomputed as check and store compute them, and
//!   CASES, the instance's verification cases the check step is rendered with.
//! - **Trust.** A stored entry's key and receipt were written by its own run's
//!   `ci store` from a directory the check step's app code could rewrite, so
//!   neither proves which source the result is for. A result is reused only
//!   when the forge binds it: the stored attempt is the current, successful
//!   attempt of a scoped app CI run of this repository in the entry's lane (a
//!   push run on main, or a pull request run), and the forge's archive of
//!   that run's own commit has exactly this run's `app/` source inputs, as a
//!   deploy binds its own commit's archive to the receipt it reads. The run
//!   must also have run this run's `<org>/day2-ci` workflow commit, whose
//!   rendered workflow fixed the key's SDK and cases.
//! - **Who wrote it.** In the main lane only main's own push runs write, and
//!   every successful one stored, so a successful run's create-only uploads
//!   took the names it is found under: one planted there first would have
//!   collided with them. The pull request principal is the repository's, so
//!   any pull request run's token can create names under another pull
//!   request run's prefix. So every pull request run with a key creates its
//!   `run.json` marker first, saying whether it built, and the pull request
//!   lane takes a result only beside a `built: true` marker of the run's own
//!   metadata and window. All three names are create-only and the marker is
//!   written first: either the successful run's own writes took every name,
//!   or one of them collided with a name created before it and the run
//!   failed. A run that built nothing wrote `built: false`, so whatever
//!   stands beside it is another writer's.
//! - **Whose tree.** The tree binding is what makes a pull request result
//!   main's: a pull request run whose code escaped the check step can plant a
//!   result for its own run, but it is reused only when the forge's git tree
//!   of its own head commit is exactly the git tree of this run's head
//!   commit. Every file that pull request's check step read, `app/` and the
//!   `.roc` and JavaScript files outside it its formatter and linter parsed,
//!   is then main's own reviewed file, which this run would read and run
//!   itself. A pull request that was not up to date with main when it merged
//!   misses and main builds.
//! - **Custody**, per stored attempt, at most [`CANDIDATES`] in all: the main
//!   lane's, newest run first, and only once every one of them was refused,
//!   the pull request lane's, as `ops/CiReuse.roc` orders the steps:
//!   `candidate` (the forge's record of that run: app CI's scoped
//!   verification run of this repository, a push to main or a pull request
//!   as its lane says, of this run's workflow commit, its current attempt the
//!   stored one, terminal and successful, not this run), for the pull request
//!   lane only `marker` (its `run.json`: stored, the run's metadata, created
//!   during the attempt, exactly `{"format":1,"built":true}`), `source` (the
//!   forge's archive of that run's commit, whose `app/` source inputs must be
//!   the key's), for the pull request lane only `tree`
//!   (the forge's git tree of that commit, `commit.tree.sha` of `GET
//!   /git/commits/<commit>`, must be this run's head commit's, read once with
//!   the job token's `contents: read`), `receipt` (this attempt's metadata,
//!   its lane's event included, and creation window, a complete run's receipt
//!   for the key's inputs and cases, seed 42 and `DAY2_CI_DISTRIBUTION`),
//!   `artifact` and `download` (the receipt's archive) and `attempt` (the run
//!   read again is the same attempt). The object, receipt, archive and
//!   re-read checks are the deploy reader's own ([`app_ci`]), in the entry's
//!   lane. Unlike a deploy, reuse does not require the newest run of a commit,
//!   and it takes the CI repository's ID from this run's own scoped record:
//!   the job token reads only its own repository. Main's lane is listed and
//!   tried to its end first because its runs ran reviewed code, and so that
//!   writes below `pr/`, which any pull request run can make, can never keep
//!   a main result from being reused: `pr/` is not even listed until every
//!   main attempt was refused.
//! - **Credential.** git-oidc and Google STS, as `ci store` mints and
//!   exchanges, but for `devstorage.read_only`: the push identity's object
//!   read access, which includes listing both lanes.
//! - **Deadline.** The lookup is bounded, with a shorter budget for the
//!   pull request's optional native cache. Every forge,
//!   git-oidc, STS and bucket request, downloads included, is bounded by the
//!   time left as well as by its own deadline, and retries end there too.
//! - **Misses and failures.** Absence under the key in both lanes, every
//!   candidate refused, a read that stayed transient, the deadline, a refused
//!   mint or exchange (which store fails on itself; recorded by step, never by
//!   provider text) and a listing reply the bucket's contents shaped (too
//!   large, undecodable, a name outside the key, more than [`PAGES`] pages in
//!   a lane) are recorded as why nothing was reused, and the command
//!   succeeds, so check builds the app. A stored attempt refused by a custody
//!   check or by a non-transient read refuses only that attempt.
//!   Misconfiguration fails the command (exit 6): an unusable request, run
//!   record or directory, a missing or invalid input, this run's own forge
//!   record refused or not app CI's or without its workflow commit, this
//!   run's own head commit refused or naming no tree, or a listing GCS
//!   refuses outright (401, 403, 404).
//! - **Output.** For a push run, `DIRECTORY/reuse/` (0700) with `reuse.json`
//!   ([`Record`], whose source names its lane) written last and, when a
//!   result was reused, its `app.tar.gz` and its `receipt.json`, the stored
//!   bytes. Store then stores them as this run's own main entry, with this
//!   run's metadata and nothing more.
use crate::{
    ci_check::{Receipt as Checked, SEED},
    ci_fetch::{self, Environment, Event, Waiting, retrying_within, transient},
    ci_results::{Gcs, Storage, Stored, decimal},
    ci_store::{self, Inputs, Variables},
    instance_source::{
        self, Forge, System, Transport,
        app_ci::{self, Lane},
    },
};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    ffi::OsString,
    fs,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    time::Duration,
};

#[cfg(test)]
mod tests;

/// `DIRECTORY/reuse`, which `ci check --reuse` reads.
pub const REUSE: &str = "reuse";
/// The record in it, written last.
pub const RECORD: &str = "reuse.json";
/// The reused result's files in it, as `ci check` names its own output.
pub const ARCHIVE: &str = "app.tar.gz";
pub const RECEIPT: &str = "receipt.json";
/// The only access the exchanged token carries.
pub const SCOPE: &str = "https://www.googleapis.com/auth/devstorage.read_only";
/// Why a pull request run skips the merge-base lookup.
pub const PULL_REQUEST: &str = "the pull request changes inputs outside the browser UI";
/// Why a push run found nothing: plain absence.
pub const ABSENT: &str = "no earlier run stored a result under this key in either lane";
/// The stored attempts tried, at most, in both lanes: main's lane first and
/// to its end, then the pull request lane, each newest first.
pub const CANDIDATES: usize = 8;
/// The pages of names read, at most, in each lane.
pub const PAGES: usize = 10;
/// The whole lookup's deadline, from when it starts: every request is
/// bounded by the time left, and a step that would begin later misses.
pub const BUDGET: Duration = Duration::from_secs(300);
const PULL_REQUEST_BUDGET: Duration = Duration::from_secs(30);
const REQUEST_LIMIT: u64 = 65_536;
const RECORD_LIMIT: u64 = 65_536;

/// What the CLI hands the host.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub directory: PathBuf,
    pub cases: u64,
}

/// One object of the reused attempt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Object {
    pub name: String,
    pub generation: String,
    pub time_created: String,
}

/// The stored attempt a result was reused from, as the forge and the bucket
/// described it when its custody was checked.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    /// `main` (an earlier push run on main) or `pull_request`.
    pub lane: Lane,
    pub run: u64,
    pub attempt: u64,
    /// The commit that run checked.
    pub head: String,
    pub workflow_commit: String,
    pub started_at: String,
    pub completed_at: String,
    pub bucket: String,
    pub receipt: Object,
    pub artifact: Object,
}

/// `DIRECTORY/reuse/reuse.json`: whether a result was reused and from where,
/// or why not. `ci check --reuse` reads it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub format: u32,
    pub reused: bool,
    pub reason: Option<String>,
    pub source: Option<Source>,
}

impl Record {
    /// Format 1: a reused result with its source and no reason, or a reason
    /// and nothing. A source names its attempt's two objects in one bucket,
    /// in its lane: below `pr/` exactly for the pull request lane.
    pub fn validate(&self) -> Result<()> {
        let shaped = match (&self.source, &self.reason) {
            (Some(source), None) if self.reused => {
                let object = |object: &Object, file: &str| {
                    object.name.starts_with(Lane::PullRequest.prefix())
                        == (source.lane == Lane::PullRequest)
                        && object
                            .name
                            .ends_with(&format!("/{}/{}/{file}", source.run, source.attempt))
                        && decimal(&object.generation).is_some_and(|generation| generation > 0)
                        && app_ci::gcs_seconds(&object.time_created).is_some()
                };
                source.run > 0
                    && source.attempt > 0
                    && ci_fetch::canonical(&source.head)
                    && ci_fetch::canonical(&source.workflow_commit)
                    && app_ci::gcs_seconds(&source.started_at).is_some()
                    && app_ci::gcs_seconds(&source.completed_at).is_some()
                    && crate::offsite::validate_bucket(&source.bucket).is_ok()
                    && object(&source.receipt, app_ci::RECEIPT)
                    && object(&source.artifact, app_ci::ARTIFACT)
            }
            (None, Some(reason)) => !self.reused && !reason.is_empty(),
            _ => false,
        };
        ensure!(self.format == 1 && shaped, "invalid CI reuse record");
        Ok(())
    }

    /// `DIRECTORY/reuse.json`, exactly.
    pub fn read(directory: &Path) -> Result<Self> {
        let path = directory.join(RECORD);
        let bytes = day2_assets::read_regular(&path, RECORD_LIMIT)
            .with_context(|| format!("read {}", path.display()))?;
        let record: Self = day2::json::decode(&bytes).context("invalid CI reuse record")?;
        record.validate()?;
        Ok(record)
    }
}

/// One stored attempt the lookup tried, in its lane, and why it was refused.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tried {
    pub lane: Lane,
    pub run: u64,
    pub attempt: u64,
    pub accepted: bool,
    pub reason: Option<String>,
}

/// What `day2 ci reuse` prints. cli/fixtures/ci-reuse-report.json pins the
/// shape for the host and the CLI.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub format: u32,
    pub repository: String,
    pub event: String,
    pub run: u64,
    pub attempt: u64,
    /// Whether a stored result was reused; when not, why.
    pub reused: bool,
    pub reason: Option<String>,
    /// The bucket and the key listed, once the inputs were read: the main
    /// lane's; the pull request lane's is the same below `pr/`.
    pub bucket: Option<String>,
    pub key: Option<String>,
    /// The stored attempts the key holds in the lanes listed (the pull request
    /// lane only once every main attempt was refused), and those tried, in
    /// the order tried.
    pub listed: u64,
    pub tried: Vec<Tried>,
    pub source: Option<Source>,
    /// `DIRECTORY/reuse`, for a push run.
    pub output: Option<PathBuf>,
}

/// The bucket a session reads, once Google STS has exchanged its token.
pub type Storages = Box<dyn FnMut(String) -> Result<Box<dyn Storage>>>;

/// What the session reaches outside itself.
pub struct Effects {
    /// The forge, with the job token.
    pub transport: Box<dyn Transport>,
    /// git-oidc and Google STS.
    pub client: reqwest::blocking::Client,
    pub waiting: Box<dyn Waiting>,
    pub sts: String,
    /// Whether git-oidc must be https: always, except against a test's
    /// local servers.
    pub https: bool,
    pub storage: Storages,
    /// The step's environment: the run, the job token and the store inputs.
    pub variables: Variables,
}

impl Effects {
    /// The forge over HTTPS; git-oidc and STS with `ci store`'s client; the
    /// JSON API with the exchanged token; the system clock; the process
    /// environment.
    pub fn native() -> Result<Self> {
        Ok(Self {
            transport: Box::new(instance_source::Native::new()?),
            client: ci_store::client(true)?,
            waiting: Box::new(System::new()),
            sts: ci_store::STS.to_owned(),
            https: true,
            storage: Box::new(|token| Ok(Box::new(Gcs::with_token(token)?) as Box<dyn Storage>)),
            variables: Box::new(|name| std::env::var_os(name)),
        })
    }
}

/// Where the lookup is: each step, in order, until it ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    Run,
    Mint,
    Exchange,
    /// A lane's listing: the main lane's, then, once every main attempt was
    /// refused, the pull request lane's.
    List(Lane),
    /// The next stored attempt, at one of its custody steps.
    Candidate(Custody),
    Done,
}

/// A stored attempt's custody steps, in `ops/CiReuse.roc`'s order: the deploy
/// reader's run, source binding, receipt, artifact, download and re-read, and
/// for the pull request lane the run's marker after its run and the tree
/// binding after the source binding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Custody {
    Run,
    Marker,
    Source,
    Tree,
    Receipt,
    Artifact,
    Download,
    Attempt,
}

impl Custody {
    fn name(self) -> &'static str {
        match self {
            Self::Run => "candidate",
            Self::Marker => "marker",
            Self::Source => "source",
            Self::Tree => "tree",
            Self::Receipt => "receipt",
            Self::Artifact => "artifact",
            Self::Download => "download",
            Self::Attempt => "attempt",
        }
    }

    /// The step after this one for an attempt of `lane`: only the pull
    /// request lane reads its run's marker and binds its run's whole tree.
    fn next(self, lane: Lane) -> Option<Self> {
        let pulled = lane == Lane::PullRequest;
        match self {
            Self::Run if pulled => Some(Self::Marker),
            Self::Run | Self::Marker => Some(Self::Source),
            Self::Source if pulled => Some(Self::Tree),
            Self::Source | Self::Tree => Some(Self::Receipt),
            Self::Receipt => Some(Self::Artifact),
            Self::Artifact => Some(Self::Download),
            Self::Download => Some(Self::Attempt),
            Self::Attempt => None,
        }
    }
}

/// What the current stored attempt's custody steps found so far.
#[derive(Default)]
struct Examined {
    run: Option<app_ci::Run>,
    /// The commit that run checked.
    head: Option<String>,
    receipt: Option<(Stored, Vec<u8>, Checked)>,
    artifact: Option<Stored>,
    archive: Option<Vec<u8>>,
}

/// A stored attempt that passed custody, and its bytes.
struct Found {
    source: Source,
    receipt: Vec<u8>,
    archive: Vec<u8>,
}

pub struct Session {
    directory: PathBuf,
    cases: u64,
    effects: Effects,
    event: Event,
    server: String,
    token: Option<String>,
    inputs: Option<Inputs>,
    /// The head app's source inputs and the key they are listed under.
    head: Option<String>,
    key: Option<String>,
    /// The CI repository the forge names for this run: its ID and name.
    source: Option<(u64, String)>,
    /// The `<org>/day2-ci` commit whose workflow this run runs, as the forge
    /// records it. That rendered workflow fixes each app's SDK, tooling
    /// distribution and cases, so only a run of the same commit stored under
    /// this key by its own workflow.
    workflow_commit: Option<String>,
    workflow_recipe: Option<String>,
    /// When the lookup ends, on the session's clock.
    budget: Duration,
    deadline: Duration,
    stage: Stage,
    finished: bool,
    missed: Option<String>,
    subject: Option<String>,
    storage: Option<Box<dyn Storage>>,
    listed: u64,
    /// The stored attempts to try, in order: each one's lane, run and attempt.
    candidates: Vec<(Lane, u64, u64)>,
    /// The git tree of this run's own head commit, as the forge reports it:
    /// read once, at the first pull request attempt's `tree` step.
    tree: Option<String>,
    examined: Examined,
    tried: Vec<Tried>,
    found: Option<Found>,
}

impl Session {
    /// Validate the request, the run's record against the step's run and, for
    /// an eligible lookup, the job token, the inputs and the key. Nothing leaves the
    /// host. Anything missing or invalid fails: it is misconfiguration.
    pub fn prepare(path: &Path, mut effects: Effects) -> Result<Self> {
        let raw = day2_assets::read_regular(path, REQUEST_LIMIT)?;
        let request: Request = day2::json::decode(&raw)?;
        ensure!(
            (4..=100).contains(&request.cases),
            "verification cases must be 4 to 100"
        );
        let directory = std::path::absolute(&request.directory)?;
        ensure!(
            fs::symlink_metadata(&directory).is_ok_and(|metadata| metadata.is_dir()),
            "ci reuse requires the run's directory, as ci fetch wrote it: {}",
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
        ensure!(
            fs::symlink_metadata(directory.join(REUSE)).is_err(),
            "ci reuse runs once per run: {} exists",
            directory.join(REUSE).display()
        );
        let eligible = if !event.javascript_paths.is_empty() {
            false
        } else if event.base.is_some() {
            crate::ci_check::ui_only(
                &crate::ci_check::read_tree(&directory.join("head"))?,
                &crate::ci_check::read_tree(&directory.join("base"))?,
            )
        } else {
            true
        };
        let budget = if event.base.is_some() {
            PULL_REQUEST_BUDGET
        } else {
            BUDGET
        };
        let deadline = effects.waiting.now() + budget;
        let mut session = Self {
            directory,
            cases: request.cases,
            effects,
            event,
            server: run.server,
            token: None,
            inputs: None,
            head: None,
            key: None,
            source: None,
            workflow_commit: None,
            workflow_recipe: None,
            budget,
            deadline,
            stage: Stage::Done,
            finished: false,
            missed: None,
            subject: None,
            storage: None,
            listed: 0,
            candidates: Vec::new(),
            tree: None,
            examined: Examined::default(),
            tried: Vec::new(),
            found: None,
        };
        if !eligible {
            session.missed = Some(PULL_REQUEST.to_owned());
            return Ok(session);
        }
        session.keyed()?;
        session.stage = Stage::Run;
        Ok(session)
    }

    /// The job token, the store inputs (the run's) and the key: the release,
    /// the head or merge-base app's source inputs and the cases.
    fn keyed(&mut self) -> Result<()> {
        let variables = &self.effects.variables;
        let token = variables(ci_fetch::TOKEN)
            .filter(|value| !value.is_empty())
            .with_context(|| {
                format!(
                    "ci reuse reads the forge with the job token in {}",
                    ci_fetch::TOKEN
                )
            })?
            .into_string()
            .map_err(|_: OsString| anyhow::anyhow!("{} must be UTF-8", ci_fetch::TOKEN))?;
        let inputs =
            Inputs::read_for(&**variables, self.effects.https, "to reuse a stored result")?;
        inputs.for_run(&self.event)?;
        let tree = if self.event.base.is_some() {
            "base"
        } else {
            "head"
        };
        let source =
            crate::ci_check::source_inputs(&self.directory.join(tree).join(ci_fetch::APP))?;
        self.key = Some(app_ci::key(&inputs.sdk, &source, self.cases));
        self.head = Some(source);
        self.token = Some(token);
        self.inputs = Some(inputs);
        Ok(())
    }

    /// Whether to look: a push run.
    pub fn plan(&self) -> Value {
        json!({"lookup": self.stage != Stage::Done})
    }

    fn next(&self) -> Option<&'static str> {
        if self.finished {
            return None;
        }
        Some(match self.stage {
            Stage::Run => "run",
            Stage::Mint => "mint",
            Stage::Exchange => "exchange",
            Stage::List(_) => "list",
            Stage::Candidate(custody) => custody.name(),
            Stage::Done => "result",
        })
    }

    /// The time left before the lookup's deadline.
    fn left(&mut self) -> Duration {
        self.deadline.saturating_sub(self.effects.waiting.now())
    }

    /// The lookup ends with nothing reused, for `reason`.
    fn miss(&mut self, reason: String) {
        self.missed = Some(reason);
        self.examined = Examined::default();
        self.stage = Stage::Done;
    }

    /// The current stored attempt: its lane, run and attempt.
    fn current(&self) -> Result<(Lane, u64, u64)> {
        self.candidates
            .get(self.tried.len())
            .copied()
            .context("no stored attempt is left")
    }

    /// The current stored attempt is refused for `reason`; the next is tried,
    /// or, after the last, the lookup misses.
    fn refuse(&mut self, reason: String) -> Result<()> {
        let (lane, run, attempt) = self.current()?;
        self.tried.push(Tried {
            lane,
            run,
            attempt,
            accepted: false,
            reason: Some(reason),
        });
        self.examined = Examined::default();
        if self.tried.len() < self.candidates.len() {
            self.stage = Stage::Candidate(Custody::Run);
        } else {
            self.lane_done(lane);
        }
        Ok(())
    }

    /// Every attempt listed in `lane` was refused, or it listed none: the pull
    /// request lane is listed next, unless it was the one or the attempts
    /// tried reached [`CANDIDATES`]; then the lookup misses.
    fn lane_done(&mut self, lane: Lane) {
        if lane == Lane::Main && self.event.base.is_none() && self.candidates.len() < CANDIDATES {
            self.stage = Stage::List(Lane::PullRequest);
        } else if self.tried.is_empty() {
            self.miss(ABSENT.to_owned());
        } else {
            self.miss(format!(
                "custody refused every stored result tried under this key ({})",
                self.tried.len()
            ));
        }
    }

    /// Run the next step, which must be `name`. A step that fails transiently
    /// (after its retries, or at the deadline), or a refused mint or exchange,
    /// ends the lookup with nothing reused; a stored attempt's custody step
    /// that fails otherwise refuses only that attempt. This run's own record
    /// or the listing refused outright is misconfiguration: the step fails.
    pub fn step(&mut self, name: &str) -> Result<Value> {
        let expected = self.next();
        let Some(step) = expected.filter(|step| *step == name) else {
            bail!(
                "ci reuse runs {} next, not {name}",
                expected.unwrap_or("nothing more")
            );
        };
        if step == "result" {
            self.finished = true;
            return self.result();
        }
        let stage = self.stage;
        let mut refused = false;
        // A listing reports the attempts it added: its own lane's.
        let listed_before = self.candidates.len();
        if self.left().is_zero() {
            self.note(
                stage,
                &format!(
                    "the lookup's {} s deadline passed before {step}",
                    self.budget.as_secs()
                ),
            );
        } else {
            let outcome = match stage {
                Stage::Run => self.run(),
                Stage::Mint => self.mint(),
                Stage::Exchange => self.exchange(),
                Stage::List(lane) => self.list(lane),
                Stage::Candidate(custody) => self.custody(custody),
                Stage::Done => bail!("the lookup has ended"),
            };
            if let Err(error) = outcome {
                match stage {
                    // The tree step reads this run's own head commit first and
                    // keeps its tree; still without one, the refusal is that
                    // read's, which is this run's own record's rule.
                    Stage::Candidate(Custody::Tree)
                        if self.tree.is_none() && !transient(&error) =>
                    {
                        return Err(error.context(
                            "ci reuse could not read this run's own head commit's tree: the job \
                             token, its contents: read permission or the forge is misconfigured",
                        ));
                    }
                    Stage::Candidate(_) if !transient(&error) => {
                        self.refuse(format!("{error:#}"))?;
                        refused = true;
                    }
                    Stage::Run if !transient(&error) => {
                        return Err(error.context(
                            "ci reuse could not bind this run's own forge record: the job token, \
                             its actions: read permission or the run is misconfigured",
                        ));
                    }
                    // Only the bucket refusing the push identity is a
                    // misconfiguration. A reply the bucket's contents shape
                    // (too large, undecodable, a name outside the key) is
                    // something any writer could cause, so it is a miss.
                    Stage::List(_) if access_refused(&error) => {
                        return Err(error.context(
                            "ci reuse could not list its key in the results bucket: the push \
                             identity's read access or the bucket is misconfigured",
                        ));
                    }
                    _ => {
                        // git-oidc's and STS's refusals carry provider text,
                        // which a record never keeps: only the step is named.
                        let detail = match stage {
                            Stage::Mint => "git-oidc did not mint this run's token".to_owned(),
                            Stage::Exchange => {
                                "Google STS did not exchange this run's token".to_owned()
                            }
                            _ => format!("{error:#}"),
                        };
                        let reason = if self.left().is_zero() {
                            format!(
                                "the lookup's {} s deadline passed during {step}: {detail}",
                                self.budget.as_secs()
                            )
                        } else {
                            detail
                        };
                        self.note(stage, &reason);
                    }
                }
            }
        }
        let missed = self.stage == Stage::Done && self.found.is_none();
        Ok(match stage {
            Stage::List(_) => json!({"missed": missed, "candidates": self.candidates
                .get(listed_before..).unwrap_or_default().iter()
                .map(|(lane, run, attempt)| json!({"lane": lane, "run": run, "attempt": attempt}))
                .collect::<Vec<_>>()}),
            Stage::Candidate(_) => json!({"missed": missed, "refused": refused}),
            _ => json!({"missed": missed}),
        })
    }

    /// The lookup misses for `reason`, which a stored attempt being examined
    /// also records as its own.
    fn note(&mut self, stage: Stage, reason: &str) {
        if let (Stage::Candidate(_), Ok((lane, run, attempt))) = (stage, self.current()) {
            self.tried.push(Tried {
                lane,
                run,
                attempt,
                accepted: false,
                reason: Some(reason.to_owned()),
            });
        }
        self.miss(reason.to_owned());
    }

    fn inputs(&self) -> Result<&Inputs> {
        self.inputs.as_ref().context("the reuse inputs")
    }

    /// One read from the run's own repository with the job token, retried
    /// while it fails transiently, each request and the retries bounded by
    /// the time left.
    fn forge<T>(&mut self, what: &str, read: impl Fn(&mut Forge<'_>) -> Result<T>) -> Result<T> {
        let limit = self.left();
        let effects = &mut self.effects;
        let transport = &mut effects.transport;
        let token = self.token.as_deref();
        let (server, repository) = (&self.server, &self.event.repository);
        retrying_within(effects.waiting.as_mut(), what, limit, |left| {
            read(&mut Forge::new(transport.as_mut(), token, server, repository).within(left))
        })
    }

    /// A JSON read below the repository's API prefix.
    fn forge_json(&mut self, path: &str) -> Result<Value> {
        self.forge("a forge read", |forge| {
            let url = format!("{}{path}", forge.prefix);
            forge.json(&url)
        })
    }

    /// run: the forge's record of this run names the CI repository, as a
    /// scoped run of `<org>/day2-ci`'s verification workflow for this push.
    fn run(&mut self) -> Result<()> {
        let event = self.event.clone();
        let record = self.forge_json(&format!("/actions/runs/{}", event.run))?;
        let org = event.repository.split('/').next().unwrap_or_default();
        let source = format!("{org}/day2-ci");
        let source_id = record
            .get("workflow_repository_id")
            .and_then(instance_source::proof_id)
            .context("the forge names no workflow repository for this run")?;
        Lane::of(&event.event)
            .context("unknown scoped CI event")?
            .identity(&record, source_id, &source, &json!(event.repository_id))?;
        let workflow_commit = record
            .get("workflow_commit_sha")
            .and_then(Value::as_str)
            .filter(|commit| ci_fetch::canonical(commit))
            .context("the forge names no workflow commit for this run")?
            .to_owned();
        ensure!(
            record.get("id").and_then(instance_source::proof_id) == Some(event.run)
                && record.get("head_sha") == Some(&json!(event.head))
                && record.get("run_attempt") == Some(&json!(event.attempt))
                && record.get("event") == Some(&json!(event.event))
                && event.workflow_commit.as_ref().is_none_or(|commit| {
                    record.get("workflow_commit_sha") == Some(&json!(commit))
                }),
            "the forge's record of this run is not the run's"
        );
        self.source = Some((source_id, source));
        self.workflow_commit = Some(workflow_commit);
        self.workflow_recipe = record["workflow_recipe_sha256"]
            .as_str()
            .filter(|digest| instance_source::hash(digest))
            .map(str::to_owned);
        self.stage = Stage::Mint;
        Ok(())
    }

    /// mint: git-oidc's token for the audience, as `ci store` mints it.
    fn mint(&mut self) -> Result<()> {
        let within = Some(self.left());
        let inputs = self.inputs.as_ref().context("the reuse inputs")?;
        let subject = ci_store::mint(
            &self.effects.client,
            self.effects.waiting.as_mut(),
            inputs,
            within,
        )?;
        self.subject = Some(subject);
        self.stage = Stage::Exchange;
        Ok(())
    }

    /// exchange: Google STS's federated token, read only.
    fn exchange(&mut self) -> Result<()> {
        let within = Some(self.left());
        let subject = self.subject.take().context("the minted token")?;
        let access = ci_store::exchange(
            &self.effects.client,
            &self.effects.sts,
            self.inputs()?,
            &subject,
            SCOPE,
            within,
        )?;
        self.storage = Some((self.effects.storage)(access)?);
        self.stage = Stage::List(Lane::Main);
        Ok(())
    }

    /// list: every name under the key in `lane` (`<key>`, or `pr/<key>`), at
    /// most [`PAGES`] pages; each `<run>/<attempt>/receipt.json`, the commit
    /// marker `ci store` writes last, is a stored attempt, tried newest first
    /// while the attempts tried in both lanes stay within [`CANDIDATES`]. The
    /// main lane is listed first and the pull request lane only once every
    /// main attempt was refused, so nothing below `pr/` can keep a main
    /// result from being reused. A lane with more pages is a miss, never a
    /// partial newest-first.
    fn list(&mut self, lane: Lane) -> Result<()> {
        if let Some(base) = self.event.base.clone() {
            ensure!(
                lane == Lane::Main,
                "a pull request reads only main's results"
            );
            return self.merge_base(&base);
        }
        let key = self.key.clone().context("the key")?;
        let bucket = self.inputs()?.bucket.clone();
        let prefix = format!("{}{key}", lane.prefix());
        let mut attempts = BTreeSet::new();
        let mut page: Option<String> = None;
        for _ in 0..PAGES {
            let limit = self.left();
            let storage = self.storage.as_mut().context("the results bucket")?;
            let listing = retrying_within(
                self.effects.waiting.as_mut(),
                "a results listing",
                limit,
                |left| storage.list(&bucket, &prefix, page.as_deref(), Some(left)),
            )?;
            for name in &listing.names {
                let rest = name
                    .strip_prefix(&prefix)
                    .context("the listing names an object outside the key")?;
                if let Some(attempt) = stored(rest) {
                    attempts.insert(attempt);
                }
            }
            page = listing.next;
            if page.is_none() {
                break;
            }
        }
        if page.is_some() {
            self.miss(format!(
                "the key holds more than {PAGES} pages of results in its {} lane, more than the \
                 lookup reads",
                lane_name(lane)
            ));
            return Ok(());
        }
        self.listed += attempts.len() as u64;
        let room = CANDIDATES.saturating_sub(self.candidates.len());
        let added = attempts.len().min(room);
        self.candidates.extend(
            attempts
                .into_iter()
                .rev()
                .take(room)
                .map(|(run, attempt)| (lane, run, attempt)),
        );
        if added == 0 {
            self.lane_done(lane);
        } else {
            self.stage = Stage::Candidate(Custody::Run);
        }
        Ok(())
    }

    /// Discover the base's run from the forge; the PR identity can GET
    /// individual main objects by name and cannot list the bucket.
    fn merge_base(&mut self, base: &str) -> Result<()> {
        let (source_id, source) = self.source.clone().context("the CI repository")?;
        let records = self.forge_json(&format!(
            "/actions/workflows/{}/runs?scoped_workflow_source_repo_id={source_id}\
             &branch=main&head_sha={base}&limit=50",
            app_ci::WORKFLOW,
        ))?;
        let found = app_ci::newest(
            &records,
            base,
            source_id,
            &source,
            &json!(self.event.repository_id),
        )?;
        if let Some(run) = found.and_then(|run| app_ci::completed(run).ok().flatten()) {
            self.candidates.push((Lane::Main, run.id, run.attempt));
            self.listed += 1;
            self.stage = Stage::Candidate(Custody::Run);
        } else {
            self.miss("the merge base has no successful scoped run on main".to_owned());
        }
        Ok(())
    }

    /// One custody step of the current stored attempt; on success, the next.
    /// The last accepts the attempt.
    fn custody(&mut self, custody: Custody) -> Result<()> {
        let (lane, _, _) = self.current()?;
        match custody {
            Custody::Run => self.candidate_run()?,
            Custody::Marker => self.candidate_marker()?,
            Custody::Source => self.candidate_source()?,
            Custody::Tree => self.candidate_tree()?,
            Custody::Receipt => self.candidate_receipt()?,
            Custody::Artifact => self.candidate_artifact()?,
            Custody::Download => self.candidate_download()?,
            Custody::Attempt => self.candidate_attempt()?,
        }
        if let Some(next) = custody.next(lane) {
            self.stage = Stage::Candidate(next);
        }
        Ok(())
    }

    fn object(&mut self, bucket: &str, name: &str) -> Result<Option<Stored>> {
        let limit = self.left();
        let storage = self.storage.as_mut().context("the results bucket")?;
        retrying_within(
            self.effects.waiting.as_mut(),
            "a results read",
            limit,
            |left| storage.object(bucket, name, Some(left)),
        )
    }

    fn media(&mut self, bucket: &str, name: &str, stored: &Stored) -> Result<Vec<u8>> {
        let limit = self.left();
        let storage = self.storage.as_mut().context("the results bucket")?;
        retrying_within(
            self.effects.waiting.as_mut(),
            "a results download",
            limit,
            |left| storage.media(bucket, name, &stored.generation, stored.size, Some(left)),
        )
    }

    /// `<key><run>/<attempt>/<file>` for the current stored attempt, below
    /// `pr/` in the pull request lane.
    fn object_name(&self, file: &str) -> Result<String> {
        let (lane, run, attempt) = self.current()?;
        Ok(format!(
            "{}{}{run}/{attempt}/{file}",
            lane.prefix(),
            self.key.as_deref().context("the key")?
        ))
    }

    fn examined_run(&self) -> Result<(app_ci::Run, String)> {
        Ok((
            self.examined
                .run
                .clone()
                .context("the stored attempt's run")?,
            self.examined
                .head
                .clone()
                .context("the stored attempt's commit")?,
        ))
    }

    /// candidate: the next stored attempt's run, as the forge reports it by
    /// ID ([`candidate`]), a run of its lane; never this run.
    fn candidate_run(&mut self) -> Result<()> {
        let (lane, id, attempt) = self.current()?;
        ensure!(id != self.event.run, "it is this run's own result");
        let (source_id, source) = self.source.clone().context("the CI repository")?;
        let record = self.forge_json(&format!("/actions/runs/{id}"))?;
        let (run, head) = candidate(
            lane,
            &record,
            id,
            attempt,
            source_id,
            &source,
            &json!(self.event.repository_id),
        )?;
        ensure!(
            self.event.base.as_ref().is_none_or(|base| base == &head),
            "the stored result belongs to another commit than the pull request's merge base"
        );
        // The immutable source or the forge's digest of the executed
        // repository-specific workflow binds the run's tooling and storage key.
        // The receipt alone only claims those inputs.
        ensure!(
            Some(&run.workflow_commit) == self.workflow_commit.as_ref()
                || self.workflow_recipe.as_deref().is_some_and(|recipe| {
                    record["workflow_recipe_sha256"].as_str() == Some(recipe)
                }),
            "app CI ran it from another <org>/day2-ci workflow commit than this run's"
        );
        self.examined = Examined {
            run: Some(run),
            head: Some(head),
            ..Examined::default()
        };
        Ok(())
    }

    /// marker, the pull request lane only: the attempt's `run.json`, which
    /// `ci store` creates first for every pull request run with a key, must
    /// be stored, carry exactly the run's metadata, have been created during
    /// its attempt and say it built. The pull request principal is the
    /// repository's, so any pull request run could have created the
    /// attempt's other names; the marker is what binds them to the run that
    /// succeeded. Its create-only writes either took every name, or one of
    /// them collided and the run failed. A run that built nothing wrote only
    /// a `built: false` marker, so whatever stands beside it is another
    /// writer's.
    fn candidate_marker(&mut self) -> Result<()> {
        let (run, head) = self.examined_run()?;
        let bucket = self.inputs()?.bucket.clone();
        let name = self.object_name(app_ci::MARKER)?;
        let stored = self.object(&bucket, &name)?.context(
            "its run marker is not stored: the run never claimed its name, so nothing under it \
             is its own",
        )?;
        Lane::PullRequest.marker_object(&stored, &run, &head)?;
        let bytes = self.media(&bucket, &name, &stored)?;
        app_ci::built(&bytes)
    }

    /// The candidate commit must have the same archived `app/` inputs as
    /// this run's cache key. Fetch already gave us the archive for the key's
    /// commit. For another commit, independently verify the archived inputs.
    fn candidate_source(&mut self) -> Result<()> {
        let (_, head) = self.examined_run()?;
        let keyed_commit = self.event.base.as_ref().unwrap_or(&self.event.head);
        if &head == keyed_commit {
            return Ok(());
        }
        let archive = self.forge("a forge archive read", |forge| forge.archive(&head))?;
        let inputs = crate::instance_candidate::source_inputs(&archive, ci_fetch::APP)
            .context("the forge's archive of the run's commit")?;
        ensure!(
            Some(&inputs) == self.head.as_ref(),
            "the forge's archive of the run's commit {head} has other app/ source inputs than \
             this run's"
        );
        Ok(())
    }

    /// tree, the pull request lane only: the forge's git tree of the run's
    /// head commit must be exactly the git tree of this run's own head commit,
    /// which is read once and kept. `source` bound only `app/`; this binds
    /// every file the pull request's check step read, the ones outside `app/`
    /// its formatter and linter parsed included, to main's own reviewed tree.
    fn candidate_tree(&mut self) -> Result<()> {
        let (_, head) = self.examined_run()?;
        let own = match self.tree.clone() {
            Some(tree) => tree,
            None => {
                let commit = self.event.head.clone();
                let tree = tree_of(&self.forge_json(&commit_path(&commit))?, &commit)?;
                self.tree = Some(tree.clone());
                tree
            }
        };
        let theirs = tree_of(&self.forge_json(&commit_path(&head))?, &head)?;
        ensure!(
            theirs == own,
            "its head's tree is not this run's head tree: the pull request's commit {head} has \
             tree {theirs}, this run's {own}"
        );
        Ok(())
    }

    /// receipt: this attempt's, written in its lane and created during it, a
    /// complete run's for the key's source inputs and cases, seed 42 and
    /// `DAY2_CI_DISTRIBUTION`.
    fn candidate_receipt(&mut self) -> Result<()> {
        let (run, head) = self.examined_run()?;
        let (lane, _, _) = self.current()?;
        let (bucket, distribution) = {
            let inputs = self.inputs()?;
            (inputs.bucket.clone(), inputs.distribution.clone())
        };
        let name = self.object_name(app_ci::RECEIPT)?;
        let stored = self
            .object(&bucket, &name)?
            .context("its receipt is no longer stored")?;
        lane.receipt_object(&stored, &run, &head)?;
        let bytes = self.media(&bucket, &name, &stored)?;
        let checked = app_ci::decoded_receipt(&bytes)?;
        let inputs = self.head.clone().context("the head's source inputs")?;
        app_ci::binds(
            &checked,
            &inputs,
            &json!({"version": 1, "seed": SEED, "cases": self.cases}),
        )?;
        ensure!(
            checked.sdk_distribution.digest == distribution,
            "app CI checked the artifact on another SDK's tooling distribution"
        );
        self.examined.receipt = Some((stored, bytes, checked));
        Ok(())
    }

    /// artifact: this attempt's, written in its lane and created during it,
    /// the receipt's size.
    fn candidate_artifact(&mut self) -> Result<()> {
        let (run, head) = self.examined_run()?;
        let (lane, _, _) = self.current()?;
        let bucket = self.inputs()?.bucket.clone();
        let expected = self
            .examined
            .receipt
            .as_ref()
            .context("the stored receipt")?
            .2
            .archive
            .clone();
        let name = self.object_name(app_ci::ARTIFACT)?;
        let stored = self
            .object(&bucket, &name)?
            .context("its artifact is no longer stored")?;
        lane.artifact_object(&stored, &run, &head, &expected)?;
        self.examined.artifact = Some(stored);
        Ok(())
    }

    /// download: the artifact's bytes at that generation, the receipt's
    /// archive.
    fn candidate_download(&mut self) -> Result<()> {
        let bucket = self.inputs()?.bucket.clone();
        let stored = self
            .examined
            .artifact
            .clone()
            .context("the stored artifact")?;
        let expected = self
            .examined
            .receipt
            .as_ref()
            .context("the stored receipt")?
            .2
            .archive
            .clone();
        let name = self.object_name(app_ci::ARTIFACT)?;
        let archive = self.media(&bucket, &name, &stored)?;
        app_ci::archive(&archive, &expected)?;
        self.examined.archive = Some(archive);
        Ok(())
    }

    /// attempt: the run read again is still its lane's same successful
    /// attempt of the same commit; only then is the stored attempt accepted.
    fn candidate_attempt(&mut self) -> Result<()> {
        let (run, head) = self.examined_run()?;
        let (lane, id, attempt) = self.current()?;
        let (source_id, source) = self.source.clone().context("the CI repository")?;
        let latest = self.forge_json(&format!("/actions/runs/{id}"))?;
        lane.unchanged(
            &latest,
            &head,
            source_id,
            &source,
            &json!(self.event.repository_id),
            &run,
        )?;
        let bucket = self.inputs()?.bucket.clone();
        let receipt_name = self.object_name(app_ci::RECEIPT)?;
        let artifact_name = self.object_name(app_ci::ARTIFACT)?;
        let examined = std::mem::take(&mut self.examined);
        let (receipt, bytes, _) = examined.receipt.context("the stored receipt")?;
        let artifact = examined.artifact.context("the stored artifact")?;
        let archive = examined.archive.context("the downloaded artifact")?;
        self.tried.push(Tried {
            lane,
            run: id,
            attempt,
            accepted: true,
            reason: None,
        });
        self.found = Some(Found {
            source: Source {
                lane,
                run: run.id,
                attempt: run.attempt,
                head,
                workflow_commit: run.workflow_commit.clone(),
                started_at: run.started_at.clone(),
                completed_at: run.completed_at.clone(),
                bucket,
                receipt: Object {
                    name: receipt_name,
                    generation: receipt.generation,
                    time_created: receipt.time_created,
                },
                artifact: Object {
                    name: artifact_name,
                    generation: artifact.generation,
                    time_created: artifact.time_created,
                },
            },
            receipt: bytes,
            archive,
        });
        self.stage = Stage::Done;
        Ok(())
    }

    /// result: `DIRECTORY/reuse/` with the reused result's files and, last,
    /// its record; then the report.
    fn result(&mut self) -> Result<Value> {
        let output = self.directory.join(REUSE);
        let record = Record {
            format: 1,
            reused: self.found.is_some(),
            reason: if self.found.is_some() {
                None
            } else {
                Some(self.missed.clone().unwrap_or_else(|| ABSENT.to_owned()))
            },
            source: self.found.as_ref().map(|found| found.source.clone()),
        };
        record.validate()?;
        fs::DirBuilder::new().mode(0o700).create(&output)?;
        if let Some(found) = &self.found {
            instance_source::write_new(&output.join(ARCHIVE), &found.archive)?;
            instance_source::write_new(&output.join(RECEIPT), &found.receipt)?;
        }
        let mut bytes = serde_json::to_vec_pretty(&record)?;
        bytes.push(b'\n');
        instance_source::write_new(&output.join(RECORD), &bytes)?;
        Ok(serde_json::to_value(Report {
            format: 1,
            repository: self.event.repository.clone(),
            event: self.event.event.clone(),
            run: self.event.run,
            attempt: self.event.attempt,
            reused: record.reused,
            reason: record.reason,
            bucket: self.inputs.as_ref().map(|inputs| inputs.bucket.clone()),
            key: self.key.clone(),
            listed: self.listed,
            tried: self.tried.clone(),
            source: record.source,
            output: Some(output),
        })?)
    }
}

/// A lane as a reason names it.
fn lane_name(lane: Lane) -> &'static str {
    match lane {
        Lane::Main => "main",
        Lane::PullRequest => "pull request",
    }
}

/// `<run>/<attempt>/receipt.json` below the key: a stored attempt.
fn stored(rest: &str) -> Option<(u64, u64)> {
    let parts: Vec<&str> = rest.split('/').collect();
    let [run, attempt, file] = parts.as_slice() else {
        return None;
    };
    if *file != app_ci::RECEIPT {
        return None;
    }
    let positive = |part: &str| decimal(part).filter(|value| *value > 0);
    Some((positive(run)?, positive(attempt)?))
}

/// The forge's record of one commit of the run's repository, `GET
/// /repos/<org>/<id>/git/commits/<commit>`, without the diff stats,
/// verification or file list Gitea adds by default.
fn commit_path(commit: &str) -> String {
    format!("/git/commits/{commit}?stat=false&verification=false&files=false")
}

/// The git tree a commit record names, as Gitea writes one: the record is
/// that commit's (`sha`), and `commit.tree.sha` is a full lowercase commit-style
/// object name. Anything else names no tree.
fn tree_of(record: &Value, commit: &str) -> Result<String> {
    ensure!(
        record.get("sha") == Some(&json!(commit)),
        "the forge answered for another commit than {commit}"
    );
    record
        .get("commit")
        .and_then(|value| value.get("tree"))
        .and_then(|value| value.get("sha"))
        .and_then(Value::as_str)
        .filter(|tree| ci_fetch::canonical(tree))
        .map(str::to_owned)
        .with_context(|| format!("the forge's record of commit {commit} names no tree"))
}

/// Whether the results bucket refused the request outright: 401, 403 or 404.
fn access_refused(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        matches!(
            cause.to_string().as_str(),
            "app_ci_results_http_401" | "app_ci_results_http_403" | "app_ci_results_http_404"
        )
    })
}

/// A stored attempt's run, as the forge reports it by ID: app CI's scoped
/// verification run of its lane, a push to main or a pull request
/// ([`Lane::identity`]), the run asked for, with a head commit, its current
/// attempt terminal, successful and the stored one.
fn candidate(
    lane: Lane,
    record: &Value,
    id: u64,
    attempt: u64,
    source_id: u64,
    source: &str,
    repository_id: &Value,
) -> Result<(app_ci::Run, String)> {
    lane.identity(record, source_id, source, repository_id)?;
    ensure!(
        record.get("id").and_then(instance_source::proof_id) == Some(id),
        "the forge answered for another run than {id}"
    );
    let head = record
        .get("head_sha")
        .and_then(Value::as_str)
        .filter(|head| ci_fetch::canonical(head))
        .context("the run names no head commit")?
        .to_owned();
    let run = app_ci::completed(record)?.context("the run's current attempt is not terminal")?;
    ensure!(
        run.attempt == attempt,
        "the stored attempt {attempt} is not the run's current attempt {}",
        run.attempt
    );
    Ok((run, head))
}
