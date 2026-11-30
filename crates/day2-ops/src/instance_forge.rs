//! The instance's forge org (docs/INSTANCE.md, "Forge"), for `day2 instance
//! plan` and `day2 instance apply`. The CLI derives the desired state from
//! day2.json and renders it into the plan or apply request: `<org>/day2-ci`
//! and `<org>/<id>` for every app, the one `main` protection rule each
//! carries, the org team whose read access the deploy reads need, app CI's
//! rendered workflow file and its scoped-workflow registration.
//! InstanceForge.roc owns the step order; this session refuses a step out of
//! order.
//!
//! - **Apply** reconciles, before any root runs, as the forge bot. Its token
//!   comes from the Secret Manager secret `SECRET`, which names the forge it
//!   belongs to (`credential`); the roots session reads it as it reads the DNS
//!   token and a server other than day2.json's is refused before any request.
//!   The first step checks the token's identity against the derived bot. It
//!   creates a missing repository with one initial commit on `main`, enables
//!   Actions, creates or normalizes the one protection rule, adds a repository
//!   to the team, commits the workflow file when it differs (only as the
//!   reviewed plan rendered it) and sets the registration. It never deletes,
//!   renames, transfers, archives or reorders anything, and changes nothing
//!   else.
//! - **Failures** of one app's repository are that app's: the repository is
//!   recorded as failed, the session goes on with the others, and the roots
//!   session fails only that app's roots. Any failure of the identity,
//!   `<org>/day2-ci`, the team, the workflow or the registration stops an
//!   apply, and then no root runs.
//! - **Plan** reads with the read token (`instance_source::token()`), never
//!   the bot's, and reports what that token can see. What it cannot read (a
//!   repository it gets a 404 for, which may be private to it; a protection
//!   rule, which needs repository admin; the registration, which needs an org
//!   owner) is `unreadable`: apply reconciles it, and the plan makes no guess.
//!   A refused read token (401) fails the plan.
//! - **Writes** go through `Write`, the only POST, PUT and PATCH transport, and
//!   each one is admitted first against the desired state (`Session::admit`):
//!   only a declared repository, only the canonical rule body, only the one
//!   team, only the workflow's path and content, only the one source and
//!   workflow. A write is never retried: an unanswered one may have happened,
//!   and the next apply reads the forge again before it writes.
//! - **Reads and replies** never follow a redirect, are bounded by
//!   `JSON_LIMIT` and decode exactly the fields this session uses; protection
//!   rules and the registration decode exactly, every field, so an unknown
//!   field fails closed. Failures are fixed codes with derived names, never a
//!   forge value, a decoder's message or the token. The workflow diff, which
//!   holds the forge's current file, is never in the receipt: the roots
//!   session writes it to its own file.
#[cfg(test)]
pub(crate) mod tests;

use crate::instance_source::{self, JSON_LIMIT, Response, TIMEOUT, Transport};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    io::Read,
};

/// Every platform repository's default branch, the protection rule's name and
/// the branch the workflow is committed to.
pub const BRANCH: &str = "main";

/// The forge user apply reconciles as, exactly as InstanceSpec.roc derives it.
pub const BOT: &str = "day2-instance";

/// The org team every platform repository is in, exactly as InstanceSpec.roc derives it.
pub const TEAM: &str = "day2-application-sources";

/// The Secret Manager secret, in the instance's project, that holds the bot's
/// token and the forge it belongs to, exactly as InstanceSpec.roc derives it.
/// Only an apply reads it.
pub const SECRET: &str = "day2-forge-token";

/// The workflow commit's message. The bot is its author and committer.
pub const MESSAGE: &str = "Render app CI's workflow from day2.json";

/// The scoped-workflow directory of a source repository.
pub const SCOPED: &str = ".gitea/scoped_workflows/";

const WORKFLOW_LIMIT: usize = 256 << 10;
const PATTERN_LIMIT: usize = 16;
const TEAM_PAGE: usize = 50;
const TOKEN_LIMIT: usize = 1024;
const DIFF_CONTEXT: usize = 3;
/// The most line pairs the workflow diff compares; a larger middle is shown as
/// removed and added whole.
const DIFF_CELLS: usize = 4 << 20;

/// What a session may do: `day2 instance plan` only reads; `day2 instance
/// apply` reconciles. The roots session's mode fixes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Plan,
    Apply,
}

impl Mode {
    pub fn name(self) -> &'static str {
        match self {
            Self::Plan => "plan",
            Self::Apply => "apply",
        }
    }

    /// The steps a session runs, in order.
    pub fn steps(self) -> &'static [&'static str] {
        match self {
            Self::Plan => &[
                "repositories",
                "protection",
                "team",
                "workflow",
                "registration",
            ],
            Self::Apply => &[
                "identity",
                "repositories",
                "protection",
                "team",
                "workflow",
                "registration",
            ],
        }
    }
}

/// The forge as the CLI derived it from day2.json.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// forge.server, `https://<host>`.
    pub server: String,
    /// forge.org.
    pub org: String,
    /// `BOT`.
    pub bot: String,
    /// `TEAM`.
    pub team: String,
    /// `SECRET`.
    pub secret: String,
    /// `<org>/day2-ci`.
    pub ci_repository: String,
    /// `<org>/<id>` for every app, in app order.
    pub app_repositories: Vec<String>,
    /// App CI's rendered workflow, only with forge.oidc.
    #[serde(deserialize_with = "Option::deserialize")]
    pub workflow: Option<Workflow>,
}

/// App CI's workflow in `<org>/day2-ci` and its registration.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Workflow {
    /// `.gitea/scoped_workflows/<id>`.
    pub path: String,
    /// The registration's workflow ID, the file's name.
    pub id: String,
    /// The file's exact text, as `day2 instance ci-workflow` renders it, or
    /// null when the CLI could not render it (`error`).
    #[serde(deserialize_with = "Option::deserialize")]
    pub text: Option<String>,
    /// Why the CLI could not render the file, such as a failed read of the
    /// project's number or an app's SDK release; the workflow step fails with it.
    #[serde(deserialize_with = "Option::deserialize")]
    pub error: Option<String>,
    /// The registration's required patterns.
    pub patterns: Vec<String>,
}

impl Request {
    /// The request must name exactly the derived forge: the bot, the team, the
    /// secret, `<org>/day2-ci` and `<org>/<app>` for each of `apps`, the app
    /// edges' apps in order. A workflow comes exactly with app CI (`app_ci`,
    /// forge.oidc).
    pub fn validate(&self, apps: &[&str], app_ci: bool) -> Result<()> {
        instance_source::validate_forge(&self.server, &self.org)?;
        ensure!(
            self.bot == BOT && self.team == TEAM && self.secret == SECRET,
            "the forge bot, team and secret are {BOT}, {TEAM} and {SECRET}"
        );
        ensure!(
            self.ci_repository == format!("{}/day2-ci", self.org),
            "the forge's CI repository is <org>/day2-ci"
        );
        let expected: Vec<String> = apps
            .iter()
            .map(|app| format!("{}/{app}", self.org))
            .collect();
        ensure!(
            self.app_repositories == expected,
            "the forge's app repositories are <org>/<id> for every app edge, in app order"
        );
        ensure!(
            self.workflow.is_some() == app_ci,
            "app CI's workflow is reconciled exactly when app CI is rendered (forge.oidc)"
        );
        if let Some(workflow) = &self.workflow {
            let id = workflow.id.strip_suffix(".yml").unwrap_or_default();
            ensure!(
                !id.is_empty()
                    && id.len() <= 64
                    && id.bytes().all(|b| b.is_ascii_lowercase()
                        || b.is_ascii_digit()
                        || b == b'-'
                        || b == b'_')
                    && workflow.path == format!("{SCOPED}{}", workflow.id),
                "app CI's workflow is .gitea/scoped_workflows/<id>.yml"
            );
            match (&workflow.text, &workflow.error) {
                (Some(text), None) => ensure!(
                    !text.is_empty() && text.len() <= WORKFLOW_LIMIT && !text.contains('\0'),
                    "app CI's workflow must be 1 byte to 256 KiB of text"
                ),
                (None, Some(error)) => ensure!(
                    !error.is_empty() && error.len() <= 16 << 10,
                    "why app CI's workflow was not rendered must be 1 byte to 16 KiB"
                ),
                _ => bail!("app CI's workflow is either rendered or says why it is not"),
            }
            ensure!(
                (1..=PATTERN_LIMIT).contains(&workflow.patterns.len())
                    && workflow.patterns.windows(2).all(|pair| pair[0] < pair[1])
                    && workflow.patterns.iter().all(|pattern| {
                        !pattern.is_empty()
                            && pattern.len() <= 256
                            && pattern.trim() == pattern
                            && !pattern.chars().any(char::is_control)
                    }),
                "app CI's registration needs 1 to 16 sorted, distinct, trimmed patterns"
            );
        }
        Ok(())
    }

    /// Every repository the forge must have, `<org>/day2-ci` first.
    pub fn repositories(&self) -> Vec<&str> {
        std::iter::once(self.ci_repository.as_str())
            .chain(self.app_repositories.iter().map(String::as_str))
            .collect()
    }

    /// The canonical `main` rule of `repository`: direct push disabled, the
    /// branch's own status checks off (the scoped workflow's gate needs only a
    /// rule), no required approvals, no admin merge override, and every other
    /// field at Gitea's default. On `<org>/day2-ci` only the bot may push or
    /// merge, since apply commits the workflow there directly and nothing else
    /// may change it.
    pub fn rule(&self, repository: &str) -> Rule {
        let mut rule = Rule {
            block_admin_merge_override: true,
            ..Rule::default()
        };
        if repository == self.ci_repository {
            rule.enable_push = true;
            rule.enable_push_whitelist = true;
            rule.push_whitelist_usernames = vec![self.bot.clone()];
            rule.enable_merge_whitelist = true;
            rule.merge_whitelist_usernames = vec![self.bot.clone()];
        }
        rule
    }
}

/// The forge bot's credential: the secret's exact payload.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Credential {
    server: String,
    token: String,
}

/// The bot's token from `SECRET`'s payload, exact JSON `{"server", "token"}`
/// that must name exactly `server`, day2.json's forge: a secret for another
/// forge is refused before the token goes anywhere. Fails with a fixed code.
pub fn credential(payload: &[u8], server: &str) -> Result<String, &'static str> {
    // Only an object: a derived struct decoder would also take a JSON array.
    let value: Value = day2::json::decode(payload).map_err(|_| "forge_credential_invalid")?;
    if !value.is_object() {
        return Err("forge_credential_invalid");
    }
    let credential: Credential =
        serde_json::from_value(value).map_err(|_| "forge_credential_invalid")?;
    if credential.server != server {
        return Err("forge_credential_server_mismatch");
    }
    let token = credential.token;
    if token.is_empty() || token.len() > TOKEN_LIMIT || !token.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err("forge_credential_invalid");
    }
    Ok(token)
}

/// A null list, as Go encodes an empty slice, is an empty list.
fn list<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<String>, D::Error> {
    Ok(Option::<Vec<String>>::deserialize(deserializer)?.unwrap_or_default())
}

/// Every platform-owned field of a Gitea branch protection rule
/// (`BranchProtection` without its name, priority and timestamps), exactly.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub enable_push: bool,
    pub enable_push_whitelist: bool,
    #[serde(deserialize_with = "list")]
    pub push_whitelist_usernames: Vec<String>,
    #[serde(deserialize_with = "list")]
    pub push_whitelist_teams: Vec<String>,
    pub push_whitelist_deploy_keys: bool,
    pub enable_force_push: bool,
    pub enable_force_push_allowlist: bool,
    #[serde(deserialize_with = "list")]
    pub force_push_allowlist_usernames: Vec<String>,
    #[serde(deserialize_with = "list")]
    pub force_push_allowlist_teams: Vec<String>,
    pub force_push_allowlist_deploy_keys: bool,
    pub enable_merge_whitelist: bool,
    pub restrict_merge_to_author: bool,
    #[serde(deserialize_with = "list")]
    pub merge_whitelist_usernames: Vec<String>,
    #[serde(deserialize_with = "list")]
    pub merge_whitelist_teams: Vec<String>,
    pub enable_bypass_allowlist: bool,
    #[serde(deserialize_with = "list")]
    pub bypass_allowlist_usernames: Vec<String>,
    #[serde(deserialize_with = "list")]
    pub bypass_allowlist_teams: Vec<String>,
    pub enable_status_check: bool,
    #[serde(deserialize_with = "list")]
    pub status_check_contexts: Vec<String>,
    pub required_approvals: i64,
    pub enable_approval_policy: bool,
    pub enable_approvals_whitelist: bool,
    #[serde(deserialize_with = "list")]
    pub approvals_whitelist_username: Vec<String>,
    #[serde(deserialize_with = "list")]
    pub approvals_whitelist_teams: Vec<String>,
    pub block_on_rejected_reviews: bool,
    pub block_on_unresolved_conversations: bool,
    pub block_on_official_review_requests: bool,
    pub block_on_codeowner_reviews: bool,
    pub block_on_outdated_branch: bool,
    pub dismiss_stale_approvals: bool,
    pub ignore_stale_approvals: bool,
    pub require_signed_commits: bool,
    pub protected_file_patterns: String,
    pub unprotected_file_patterns: String,
    pub block_admin_merge_override: bool,
    pub allow_merge_by_reviewers: bool,
}

/// The fields of a reported rule that are not the platform's.
const RULE_IDENTITY: [&str; 5] = [
    "branch_name",
    "rule_name",
    "priority",
    "created_at",
    "updated_at",
];

/// One protection rule as Gitea reports it: its name and every platform-owned field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reported {
    pub name: String,
    pub rule: Rule,
}

impl Reported {
    /// Exactly the platform-owned fields and `RULE_IDENTITY`; anything else fails closed.
    pub fn decode(value: &Value) -> Result<Self> {
        let mut fields = value
            .as_object()
            .cloned()
            .context("forge_protection_invalid")?;
        let name = fields
            .get("rule_name")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .context("forge_protection_invalid")?;
        ensure!(
            !name.is_empty()
                && fields.get("priority").is_some_and(Value::is_i64)
                && ["branch_name", "created_at", "updated_at"]
                    .iter()
                    .all(|name| fields.get(*name).is_some_and(Value::is_string)),
            "forge_protection_invalid"
        );
        for identity in RULE_IDENTITY {
            fields.remove(identity);
        }
        let rule = serde_json::from_value(Value::Object(fields))
            .map_err(|_| anyhow::anyhow!("forge_protection_invalid"))?;
        Ok(Self { name, rule })
    }

    /// A repository's rules, as `GET /repos/{repository}/branch_protections` lists them.
    pub fn list(body: &[u8]) -> Result<Vec<Self>> {
        let values: Vec<Value> =
            day2::json::decode(body).map_err(|_| anyhow::anyhow!("forge_protection_invalid"))?;
        values.iter().map(Self::decode).collect()
    }
}

impl Rule {
    /// The one rule a body reports, for `BRANCH`.
    pub fn reported(body: &[u8]) -> Result<Self> {
        let value: Value =
            day2::json::decode(body).map_err(|_| anyhow::anyhow!("forge_protection_invalid"))?;
        let reported = Reported::decode(&value)?;
        ensure!(reported.name == BRANCH, "forge_protection_invalid");
        Ok(reported.rule)
    }

    fn fields(&self) -> Map<String, Value> {
        match serde_json::to_value(self) {
            Ok(Value::Object(fields)) => fields,
            _ => Map::new(),
        }
    }

    /// The platform-owned fields whose values differ, sorted by name.
    pub fn differences(&self, other: &Self) -> Vec<String> {
        let (mine, theirs) = (self.fields(), other.fields());
        mine.iter()
            .filter(|(name, value)| theirs.get(*name) != Some(value))
            .map(|(name, _)| name.clone())
            .collect()
    }
}

/// The selected fields of a Gitea repository record.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct Repository {
    pub id: u64,
    pub name: String,
    pub full_name: String,
    pub owner: Owner,
    pub private: bool,
    pub has_actions: bool,
    pub default_branch: String,
    pub archived: bool,
    pub empty: bool,
    pub mirror: bool,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct Owner {
    pub id: u64,
    pub login: String,
}

#[derive(Deserialize)]
struct User {
    id: u64,
    login: String,
}

#[derive(Deserialize)]
struct Teams {
    ok: bool,
    data: Vec<Team>,
}

#[derive(Deserialize)]
struct Team {
    id: u64,
    name: String,
}

#[derive(Deserialize)]
struct Contents {
    #[serde(rename = "type")]
    kind: String,
    path: String,
    sha: String,
    #[serde(deserialize_with = "Option::deserialize")]
    encoding: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    content: Option<String>,
}

#[derive(Deserialize)]
struct FileResponse {
    content: FileContent,
    commit: FileCommit,
}

#[derive(Deserialize)]
struct FileContent {
    path: String,
}

#[derive(Deserialize)]
struct FileCommit {
    sha: String,
}

/// A registered scoped-workflow source, exactly as the forge's
/// `GET /orgs/{org}/actions/scoped-workflows` reports it.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub repository: SourceRepository,
    pub workflows: Vec<SourceWorkflow>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SourceRepository {
    pub id: u64,
    pub name: String,
    pub owner: String,
    pub full_name: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SourceWorkflow {
    pub workflow_id: String,
    pub required: bool,
    #[serde(deserialize_with = "list")]
    pub patterns: Vec<String>,
    pub exists: bool,
}

/// The only write methods.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Post,
    Put,
    Patch,
}

impl Method {
    pub fn name(self) -> &'static str {
        match self {
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
        }
    }
}

/// HTTP POST, PUT and PATCH with closed semantics, beside the GET-only
/// `instance_source::Transport`. Tests substitute a fake.
pub trait Write {
    /// Send `method` to `url` with `Accept: application/json`,
    /// `Authorization: token <token>` and, given a body, that JSON body. A
    /// redirect is never followed: any non-2xx response comes back with its
    /// Location and no body. A 2xx body is read up to `limit + 1` bytes. A
    /// failed connection, a timeout or a failed body read is an error, and the
    /// write may have happened.
    fn send(
        &mut self,
        method: Method,
        url: &str,
        token: &str,
        body: Option<&[u8]>,
        limit: u64,
    ) -> Result<Response>;
}

/// reqwest over rustls: HTTPS only, no redirects, `TIMEOUT` up to the response
/// headers and again for each body read. Proxies come from the environment.
pub struct Native {
    client: reqwest::blocking::Client,
}

impl Native {
    pub fn new() -> Result<Self> {
        let client = reqwest::blocking::Client::builder()
            .timeout(TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .https_only(true)
            .build()
            .context("forge HTTP client")?;
        Ok(Self { client })
    }
}

impl Write for Native {
    fn send(
        &mut self,
        method: Method,
        url: &str,
        token: &str,
        body: Option<&[u8]>,
        limit: u64,
    ) -> Result<Response> {
        let mut request = match method {
            Method::Post => self.client.post(url),
            Method::Put => self.client.put(url),
            Method::Patch => self.client.patch(url),
        }
        .header(reqwest::header::ACCEPT, "application/json");
        let mut value = reqwest::header::HeaderValue::from_str(&format!("token {token}"))
            .map_err(|_| Hard::code("forge_credential_invalid"))?;
        value.set_sensitive(true);
        request = request.header(reqwest::header::AUTHORIZATION, value);
        if let Some(body) = body {
            request = request
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body.to_vec());
        }
        // Never format a transport error: it names the URL.
        let response = match request.send() {
            Ok(response) => response,
            Err(_) => bail!("forge_write_unanswered"),
        };
        let status = response.status().as_u16();
        if !(200..300).contains(&status) {
            let location = response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned);
            return Ok(Response {
                status,
                location,
                body: Vec::new(),
            });
        }
        let declared = response.content_length();
        let mut body = Vec::new();
        let read = response.take(limit + 1).read_to_end(&mut body);
        let short = declared.is_some_and(|length| (body.len() as u64) < length.min(limit + 1));
        ensure!(read.is_ok() && !short, "forge_write_unanswered");
        Ok(Response {
            status,
            location: None,
            body,
        })
    }
}

/// What a session reaches outside itself. The token is the roots session's to
/// supply: the read token for a plan, the bot's from `SECRET` for an apply.
pub struct Effects {
    pub reads: Box<dyn Transport>,
    /// An apply's writes; a plan has none.
    pub writes: Option<Box<dyn Write>>,
}

impl Effects {
    /// A plan only reads; an apply reads and writes.
    pub fn native(mode: Mode) -> Result<Self> {
        Ok(Self {
            reads: Box::new(instance_source::Native::new()?),
            writes: match mode {
                Mode::Plan => None,
                Mode::Apply => Some(Box::new(Native::new()?)),
            },
        })
    }
}

/// A failure that is never an app's alone: the token, or a read that tells
/// nothing about one repository. Its text is a fixed code.
#[derive(Debug)]
pub struct Hard(pub &'static str);

impl Hard {
    pub fn code(code: &'static str) -> anyhow::Error {
        Self(code).into()
    }
}

impl fmt::Display for Hard {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.0)
    }
}

impl std::error::Error for Hard {}

/// The fixed code a failure records: the outermost message only, so a
/// decoder's or transport's text underneath it never reaches the receipt.
fn code(error: &anyhow::Error) -> String {
    error.to_string()
}

/// One write, exactly as it would be sent: what `Session::admit` checks.
#[derive(Clone, Debug, PartialEq)]
pub struct Planned {
    pub method: Method,
    /// Below `<server>/api/v1`.
    pub path: String,
    pub body: Option<Value>,
}

/// One reconciled or planned subject, as the receipt records it.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Item {
    /// `repository`, `protection`, `team`, `workflow`, `registration` or `required`.
    pub kind: &'static str,
    /// The repository it is about.
    pub target: String,
    /// A plan's `unchanged`, `create`, `change`, `unreadable` or `refused`; an
    /// apply's `unchanged`, `created`, `changed` or `refused`, never
    /// `unreadable`; `failed` when this repository's step failed and `skipped`
    /// after it did; `unrendered` for app CI's workflow and registration without
    /// forge.oidc. A plan never reports a repository as `create`: it cannot tell
    /// a missing one from one it cannot see.
    pub outcome: &'static str,
    /// The platform-owned fields that differ (`change`, `refused`) or changed.
    pub fields: Vec<String>,
    /// The workflow commit apply made.
    pub commit: Option<String>,
}

/// The workflow file: its rendered and current digests. The diff between them
/// stays out of the receipt (`Session::diff`).
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct WorkflowReport {
    pub path: String,
    pub rendered: String,
    /// None when the file does not exist or could not be read.
    pub current: Option<String>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Failure {
    pub step: &'static str,
    /// The app repository this failure is scoped to; none when it stops an apply.
    pub repository: Option<String>,
    /// A fixed code.
    pub error: String,
}

/// The workflow file on `main`, as a step read it.
#[derive(Clone, Debug, PartialEq)]
enum File {
    /// Its blob SHA and bytes.
    Present(String, Vec<u8>),
    Missing,
    /// Not readable with a plan's token.
    Unread,
}

/// A read's answer: a 2xx body, or another status.
enum Got {
    Body(Vec<u8>),
    Status(u16),
}

/// What one repository's step reconciled, or why it was refused.
type Reconciled = Result<(&'static str, Vec<String>)>;

pub struct Session {
    request: Request,
    mode: Mode,
    effects: Effects,
    /// The plan's read token, or the bot's; an apply's credential failure instead.
    token: Result<Option<String>, &'static str>,
    /// The rendered workflow digest the reviewed plan recorded; an apply commits
    /// only that.
    reviewed: Option<String>,
    next: usize,
    failures: Vec<Failure>,
    /// A failure no app owns: an apply runs nothing after it.
    stopped: bool,
    /// App repositories whose own step failed: only their apps' roots stop.
    failed: BTreeSet<String>,
    identity: Option<String>,
    /// Each repository the repositories step saw and kept, or None when a plan
    /// could not read it or it was refused: later steps read nothing more of it.
    repositories: BTreeMap<String, Option<Repository>>,
    /// The team's ID, or None when a plan could not read it.
    team: Option<u64>,
    items: Vec<Item>,
    workflow: Option<WorkflowReport>,
    diff: Vec<String>,
}

impl Session {
    /// The desired state is the validated roots request's. A plan has no write
    /// transport and reads with the read token; an apply writes with the bot's
    /// token, or fails its identity step with why the credential could not be
    /// read, and commits only the workflow `reviewed` names.
    pub fn prepare(
        request: Request,
        mode: Mode,
        effects: Effects,
        token: Result<Option<String>, &'static str>,
        reviewed: Option<String>,
    ) -> Result<Self> {
        ensure!(
            (mode == Mode::Apply) == effects.writes.is_some(),
            "only an apply writes to the forge"
        );
        Ok(Self {
            request,
            mode,
            effects,
            token,
            reviewed,
            next: 0,
            failures: Vec::new(),
            stopped: false,
            failed: BTreeSet::new(),
            identity: None,
            repositories: BTreeMap::new(),
            team: None,
            items: Vec::new(),
            workflow: None,
            diff: Vec::new(),
        })
    }

    /// Whether every step ran, or an apply stopped at a failure and nothing more runs.
    pub fn finished(&self) -> bool {
        self.next == self.mode.steps().len() || (self.mode == Mode::Apply && self.stopped)
    }

    /// Whether every step ran and nothing stopped it: an apply's roots may run,
    /// except those of a `failed_apps` repository.
    pub fn reconciled(&self) -> bool {
        self.next == self.mode.steps().len() && !self.stopped
    }

    /// Whether every step ran without any failure.
    pub fn ok(&self) -> bool {
        self.reconciled() && self.failures.is_empty()
    }

    /// The app repositories whose own step failed, with their failures' codes.
    pub fn failed_apps(&self) -> BTreeMap<String, Vec<String>> {
        let mut failed: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for failure in &self.failures {
            if let Some(repository) = &failure.repository {
                failed
                    .entry(repository.clone())
                    .or_default()
                    .push(format!("{}: {}", failure.step, failure.error));
            }
        }
        failed
    }

    /// The unified diff of the forge's current workflow file to the rendered one,
    /// which holds forge content and so never enters the receipt.
    pub fn diff(&self) -> &[String] {
        &self.diff
    }

    /// Why the CLI could not render app CI's workflow, from the request; never forge text.
    pub fn unrendered(&self) -> Option<&str> {
        self.request
            .workflow
            .as_ref()
            .and_then(|workflow| workflow.error.as_deref())
    }

    /// The rendered workflow digest, which an apply's reviewed plan must match.
    pub fn rendered(&self) -> Option<&str> {
        self.workflow
            .as_ref()
            .map(|report| report.rendered.as_str())
    }

    /// Run the next step, which must be `name`. A forge failure is recorded and
    /// returned as `ok: false` when it stops an apply; an app repository's
    /// failure is recorded against it and the step goes on.
    pub fn step(&mut self, name: &str) -> Result<Value> {
        let steps = self.mode.steps();
        ensure!(
            self.mode == Mode::Plan || !self.stopped,
            "a forge step failed; an apply runs no forge step after it"
        );
        let Some(step) = steps.get(self.next).copied().filter(|step| *step == name) else {
            bail!(
                "the forge runs {} next, not {name}",
                steps.get(self.next).copied().unwrap_or("nothing more")
            );
        };
        self.next += 1;
        let ran = match step {
            "identity" => self.identity(),
            "repositories" => self.each(step, "repository", Self::repository),
            "protection" => self.each(step, "protection", Self::protection),
            "team" => self.team(),
            "workflow" => self.workflow(),
            _ => self.registration(),
        }
        .and_then(|()| {
            // An apply reads everything it reconciles: it never reports a subject it could not read.
            if self.applies() && self.items.iter().any(|item| item.outcome == "unreadable") {
                Err(Hard::code("forge_apply_unreadable"))
            } else {
                Ok(())
            }
        });
        Ok(match ran {
            Ok(()) => json!({"ok": true}),
            Err(error) => {
                let error = code(&error);
                self.failures.push(Failure {
                    step,
                    repository: None,
                    error: error.clone(),
                });
                self.stopped = true;
                json!({"ok": false, "error": error})
            }
        })
    }

    /// The forge's part of the roots receipt; `diff` is where the roots session
    /// wrote the workflow diff, if there is one.
    pub fn receipt(&self, diff: Option<String>) -> Value {
        json!({
            "mode": self.mode.name(),
            "ok": self.ok(),
            "token": match (self.mode, &self.token) {
                (Mode::Apply, _) => "bot",
                (Mode::Plan, Ok(Some(_))) => "read",
                (Mode::Plan, _) => "none",
            },
            "identity": self.identity,
            "failures": self.failures,
            "items": self.items,
            "workflow": self.workflow.as_ref().map(|report| json!({
                "path": report.path,
                "rendered": report.rendered,
                "current": report.current,
                "diff": diff,
            })),
        })
    }

    /// The receipt of a forge step that never ran.
    pub fn not_run(mode: Mode) -> Value {
        json!({
            "mode": mode.name(),
            "ok": false,
            "token": if mode == Mode::Apply { "bot" } else { "none" },
            "identity": null,
            "failures": [{"step": mode.steps()[0], "repository": null, "error": "forge_step_not_run"}],
            "items": [],
            "workflow": null,
        })
    }

    fn item(
        &mut self,
        kind: &'static str,
        target: &str,
        outcome: &'static str,
        fields: Vec<String>,
    ) {
        self.items.push(Item {
            kind,
            target: target.to_owned(),
            outcome,
            fields,
            commit: None,
        });
    }

    /// Every repository the forge must have, owned, `<org>/day2-ci` first.
    fn names(&self) -> Vec<String> {
        self.request
            .repositories()
            .into_iter()
            .map(str::to_owned)
            .collect()
    }

    fn applies(&self) -> bool {
        self.mode == Mode::Apply
    }

    /// A plan's outcome, or an apply's after it acted.
    fn outcome(&self, planned: &'static str, applied: &'static str) -> &'static str {
        if self.applies() { applied } else { planned }
    }

    /// The token to send, or why there is none: an apply's unreadable credential
    /// fails before any request.
    fn token(&self) -> Result<Option<&str>> {
        match &self.token {
            Ok(token) => Ok(token.as_deref()),
            Err(code) => Err(Hard::code(code)),
        }
    }

    /// Whether a plan may read at all: without a read token it reads nothing.
    fn readable(&self) -> bool {
        self.applies() || matches!(self.token, Ok(Some(_)))
    }

    fn url(&self, path: &str) -> String {
        format!("{}/api/v1{path}", self.request.server)
    }

    /// A GET with the session's token: 408, 429 and 5xx are a temporary
    /// failure, and 401 a refused token, which no app owns; a 2xx body over
    /// `JSON_LIMIT` is refused; any other status is the caller's to read.
    fn get(&mut self, path: &str) -> Result<Got> {
        let token = self.token()?.map(str::to_owned);
        let url = self.url(path);
        let response = self
            .effects
            .reads
            .get(&url, token.as_deref(), JSON_LIMIT, None)
            .map_err(|_| Hard::code("forge_read_unanswered"))?;
        match response.status {
            200..=299 => {
                ensure!(
                    response.body.len() as u64 <= JSON_LIMIT,
                    "forge_response_byte_limit"
                );
                Ok(Got::Body(response.body))
            }
            401 if self.applies() => Err(Hard::code("forge_token_refused")),
            401 => Err(Hard::code("forge_read_token_refused")),
            // The bot owns the org, so a 403 is a token without the scopes apply needs.
            403 if self.applies() => Err(Hard::code("forge_token_scope")),
            408 | 429 | 500.. => Err(Hard::code("forge_temporarily_unavailable")),
            status => Ok(Got::Status(status)),
        }
    }

    /// Admit, then send, one write; its reply must be `expected`.
    fn write(&mut self, planned: Planned, expected: u16) -> Result<Vec<u8>> {
        self.admit(&planned)?;
        let token = self
            .token()?
            .map(str::to_owned)
            .context("forge_credential_unreadable")?;
        let url = self.url(&planned.path);
        let body = planned.body.as_ref().map(serde_json::to_vec).transpose()?;
        let writes = self
            .effects
            .writes
            .as_mut()
            .context("forge_write_refused")?;
        let response = writes
            .send(planned.method, &url, &token, body.as_deref(), JSON_LIMIT)
            .map_err(|_| anyhow::anyhow!("forge_write_unanswered"))?;
        ensure!(
            response.status == expected,
            "forge_write_http_{}",
            response.status
        );
        ensure!(
            response.body.len() as u64 <= JSON_LIMIT,
            "forge_response_byte_limit"
        );
        Ok(response.body)
    }

    /// The narrow write capability: only an apply writes, and only these, each
    /// exactly as the desired state derives it. Anything else is refused.
    pub fn admit(&self, planned: &Planned) -> Result<()> {
        ensure!(self.applies(), "forge_write_refused");
        let request = &self.request;
        let org = request.org.as_str();
        let declared = |name: &str| declared(request, name);
        let segments: Vec<&str> = planned.path.trim_start_matches('/').split('/').collect();
        let body = planned.body.as_ref();
        let admitted = match (planned.method, segments.as_slice()) {
            (Method::Post, ["orgs", owner, "repos"]) if *owner == org => body.is_some_and(|body| {
                body.get("name")
                    .and_then(Value::as_str)
                    .is_some_and(|name| declared(name).is_some())
                    && *body == create_repository(body["name"].as_str().unwrap_or_default())
            }),
            (Method::Patch, ["repos", owner, name]) if *owner == org => {
                declared(name).is_some() && body == Some(&json!({"has_actions": true}))
            }
            (Method::Post, ["repos", owner, name, "branch_protections"]) if *owner == org => {
                declared(name)
                    .is_some_and(|repository| body == Some(&create_rule(&request.rule(repository))))
            }
            (Method::Patch, ["repos", owner, name, "branch_protections", branch])
                if *owner == org && *branch == BRANCH =>
            {
                declared(name).is_some_and(|repository| {
                    body == Some(
                        &serde_json::to_value(request.rule(repository)).unwrap_or_default(),
                    )
                })
            }
            (Method::Put, ["teams", team, "repos", owner, name]) if *owner == org => {
                self.team == Some(team.parse().unwrap_or(0))
                    && declared(name).is_some()
                    && body.is_none()
            }
            (method @ (Method::Post | Method::Put), ["repos", owner, name, "contents", ..])
                if *owner == org =>
            {
                request.workflow.as_ref().is_some_and(|workflow| {
                    format!(
                        "/repos/{}/contents/{}",
                        request.ci_repository, workflow.path
                    ) == planned.path
                        && declared(name) == Some(request.ci_repository.as_str())
                        && body.is_some_and(|body| file_body(body, workflow, method))
                })
            }
            (Method::Put, ["orgs", owner, "actions", "scoped-workflows", name])
                if *owner == org =>
            {
                request.workflow.is_some()
                    && declared(name) == Some(request.ci_repository.as_str())
                    && body.is_none()
            }
            (
                Method::Put,
                [
                    "orgs",
                    owner,
                    "actions",
                    "scoped-workflows",
                    name,
                    "workflows",
                    id,
                ],
            ) if *owner == org => request.workflow.as_ref().is_some_and(|workflow| {
                declared(name) == Some(request.ci_repository.as_str())
                    && *id == workflow.id
                    && body == Some(&json!({"required": true, "patterns": workflow.patterns}))
            }),
            _ => false,
        };
        ensure!(admitted, "forge_write_refused");
        Ok(())
    }

    /// Run one repository's part of a step for each repository not already
    /// failed. An app repository's failure is recorded against it, with its
    /// item, and the step goes on; `<org>/day2-ci`'s, or a `Hard` one, fails
    /// the step.
    fn each(
        &mut self,
        step: &'static str,
        kind: &'static str,
        reconcile: fn(&mut Self, &str) -> Reconciled,
    ) -> Result<()> {
        let mut stopping = None;
        for repository in self.names() {
            if self.failed.contains(&repository) {
                self.item(kind, &repository, "skipped", Vec::new());
                continue;
            }
            let before = self.items.len();
            match reconcile(self, &repository) {
                Ok((outcome, fields)) => self.item(kind, &repository, outcome, fields),
                Err(error) => {
                    if self.items.len() == before {
                        self.item(kind, &repository, "failed", Vec::new());
                    }
                    if repository == self.request.ci_repository || error.is::<Hard>() {
                        // day2-ci and a refused token stop the step after this repository is reported.
                        stopping.get_or_insert(error);
                        if self.applies() {
                            break;
                        }
                        continue;
                    }
                    self.failures.push(Failure {
                        step,
                        repository: Some(repository.clone()),
                        error: code(&error),
                    });
                    self.failed.insert(repository);
                }
            }
        }
        stopping.map_or(Ok(()), Err)
    }

    /// The token must be exactly the forge bot's, and the credential must have
    /// named day2.json's forge.
    fn identity(&mut self) -> Result<()> {
        if self.token()?.is_none() {
            return Err(Hard::code("forge_credential_unreadable"));
        }
        let user: User = match self.get("/user")? {
            Got::Body(body) => {
                day2::json::decode(&body).map_err(|_| anyhow::anyhow!("forge_user_invalid"))?
            }
            Got::Status(status) => bail!("forge_user_http_{status}"),
        };
        ensure!(
            user.id > 0 && user.login == self.request.bot,
            "forge_token_not_bot"
        );
        self.identity = Some(user.login);
        Ok(())
    }

    /// The repository exists exactly under its derived name, private, on
    /// `main` with at least one commit, and not archived or a mirror; apply
    /// creates a missing one with one initial commit and enables Actions. A
    /// repository that differs otherwise is refused and left for an operator.
    fn repository(&mut self, repository: &str) -> Reconciled {
        if !self.readable() {
            self.repositories.insert(repository.to_owned(), None);
            return Ok(("unreadable", Vec::new()));
        }
        let found = match self.get(&format!("/repos/{repository}"))? {
            Got::Body(body) => Some(self.checked_repository(repository, &body)?),
            Got::Status(404) if self.applies() => None,
            // A plan's 404 is a missing repository or a private one the read token cannot see; an apply's 403 is
            // already a refused scope.
            Got::Status(403 | 404) => {
                self.repositories.insert(repository.to_owned(), None);
                return Ok(("unreadable", Vec::new()));
            }
            Got::Status(301..=308) => bail!("forge_repository_moved"),
            Got::Status(status) => bail!("forge_repository_http_{status}"),
        };
        let Some(found) = found else {
            let name = repository.rsplit('/').next().unwrap_or_default();
            let body = self.write(
                Planned {
                    method: Method::Post,
                    path: format!("/orgs/{}/repos", self.request.org),
                    body: Some(create_repository(name)),
                },
                201,
            )?;
            let created = self.checked_repository(repository, &body)?;
            ensure!(
                created.private
                    && created.default_branch == BRANCH
                    && !created.archived
                    && !created.empty,
                "forge_repository_not_initialized"
            );
            let created = self.actions(repository, created)?;
            self.repositories
                .insert(repository.to_owned(), Some(created));
            return Ok(("created", Vec::new()));
        };
        let mut wrong = Vec::new();
        for (field, conforms) in [
            ("private", found.private),
            ("default_branch", found.default_branch == BRANCH),
            ("archived", !found.archived),
            ("mirror", !found.mirror),
            ("empty", !found.empty),
        ] {
            if !conforms {
                wrong.push(field.to_owned());
            }
        }
        if !wrong.is_empty() {
            self.repositories.insert(repository.to_owned(), None);
            self.item("repository", repository, "refused", wrong);
            bail!("forge_repository_refused");
        }
        let (repository_seen, outcome, fields) = if found.has_actions {
            (found, "unchanged", Vec::new())
        } else if self.applies() {
            let enabled = self.actions(repository, found)?;
            (enabled, "changed", vec!["has_actions".to_owned()])
        } else {
            (found, "change", vec!["has_actions".to_owned()])
        };
        self.repositories
            .insert(repository.to_owned(), Some(repository_seen));
        Ok((outcome, fields))
    }

    /// A repository record that is exactly `repository` in the org.
    fn checked_repository(&self, repository: &str, body: &[u8]) -> Result<Repository> {
        let found: Repository =
            day2::json::decode(body).map_err(|_| anyhow::anyhow!("forge_repository_invalid"))?;
        ensure!(
            found.id > 0
                && found.full_name == repository
                && found.owner.login == self.request.org
                && repository.rsplit('/').next() == Some(found.name.as_str()),
            "forge_repository_mismatch"
        );
        Ok(found)
    }

    /// Enable Actions on a repository that has them off.
    fn actions(&mut self, repository: &str, found: Repository) -> Result<Repository> {
        if found.has_actions {
            return Ok(found);
        }
        let body = self.write(
            Planned {
                method: Method::Patch,
                path: format!("/repos/{repository}"),
                body: Some(json!({"has_actions": true})),
            },
            200,
        )?;
        let enabled = self.checked_repository(repository, &body)?;
        ensure!(enabled.has_actions, "forge_actions_not_enabled");
        Ok(enabled)
    }

    /// The repository's rules, or None when a plan's token cannot list them.
    fn rules(&mut self, repository: &str) -> Result<Option<Vec<Reported>>> {
        match self.get(&format!("/repos/{repository}/branch_protections"))? {
            Got::Body(body) => Ok(Some(Reported::list(&body)?)),
            Got::Status(403 | 404) if !self.applies() => Ok(None),
            Got::Status(status) => bail!("forge_protection_http_{status}"),
        }
    }

    /// The repository has exactly one protection rule, `main`, in its canonical
    /// shape, so no other rule can match `main` ahead of it: apply creates a
    /// missing rule and normalizes every platform-owned field of a drifted one.
    /// Any other rule is refused, never deleted or reordered.
    fn protection(&mut self, repository: &str) -> Reconciled {
        if !matches!(self.repositories.get(repository), Some(Some(_))) {
            return Ok(("unreadable", Vec::new()));
        }
        let canonical = self.request.rule(repository);
        let Some(rules) = self.rules(repository)? else {
            return Ok(("unreadable", Vec::new()));
        };
        if rules.iter().any(|reported| reported.name != BRANCH) {
            self.item(
                "protection",
                repository,
                "refused",
                vec!["other_rules".to_owned()],
            );
            bail!("forge_protection_refused");
        }
        let (outcome, fields) = match rules.into_iter().next() {
            Some(current) if current.rule == canonical => return Ok(("unchanged", Vec::new())),
            Some(current) => {
                let fields = canonical.differences(&current.rule);
                if self.applies() {
                    self.write(
                        Planned {
                            method: Method::Patch,
                            path: format!("/repos/{repository}/branch_protections/{BRANCH}"),
                            body: Some(serde_json::to_value(&canonical)?),
                        },
                        200,
                    )?;
                }
                (self.outcome("change", "changed"), fields)
            }
            None => {
                if self.applies() {
                    self.write(
                        Planned {
                            method: Method::Post,
                            path: format!("/repos/{repository}/branch_protections"),
                            body: Some(create_rule(&canonical)),
                        },
                        201,
                    )?;
                }
                (self.outcome("create", "created"), Vec::new())
            }
        };
        if self.applies() {
            // Exactly the one canonical rule now, and nothing else beside it.
            let now = self.rules(repository)?.unwrap_or_default();
            ensure!(
                now.len() == 1 && now[0].name == BRANCH && now[0].rule == canonical,
                "forge_protection_not_normalized"
            );
        }
        Ok((outcome, fields))
    }

    /// Every repository is in the org team. The team must exist; its units and
    /// members are never changed, and no other team is touched.
    fn team(&mut self) -> Result<()> {
        let team = self.request.team.clone();
        let org = self.request.org.clone();
        let found = if self.readable() {
            match self.get(&format!(
                "/orgs/{org}/teams/search?q={team}&include_desc=false&limit={TEAM_PAGE}"
            ))? {
                Got::Body(body) => {
                    let teams: Teams = day2::json::decode(&body)
                        .map_err(|_| anyhow::anyhow!("forge_teams_invalid"))?;
                    ensure!(teams.ok, "forge_teams_invalid");
                    let matching: Vec<&Team> = teams
                        .data
                        .iter()
                        .filter(|found| found.name == team)
                        .collect();
                    match matching.as_slice() {
                        [found] if found.id > 0 => Some(found.id),
                        [] if teams.data.len() < TEAM_PAGE => bail!("forge_team_missing"),
                        _ => bail!("forge_teams_ambiguous"),
                    }
                }
                Got::Status(403 | 404) if !self.applies() => None,
                Got::Status(status) => bail!("forge_teams_http_{status}"),
            }
        } else {
            None
        };
        self.team = found;
        self.each("team", "team", Self::membership)
    }

    /// One repository's membership in the team.
    fn membership(&mut self, repository: &str) -> Reconciled {
        let Some(id) = self.team else {
            return Ok(("unreadable", Vec::new()));
        };
        if !matches!(self.repositories.get(repository), Some(Some(_))) {
            return Ok(("unreadable", Vec::new()));
        }
        let name = repository.rsplit('/').next().unwrap_or_default().to_owned();
        let path = format!("/teams/{id}/repos/{}/{name}", self.request.org);
        let member = match self.get(&path)? {
            Got::Body(body) => {
                self.checked_repository(repository, &body)?;
                true
            }
            // The repository was readable, so a 404 is a repository outside the team.
            Got::Status(404) => false,
            Got::Status(403) if !self.applies() => return Ok(("unreadable", Vec::new())),
            Got::Status(status) => bail!("forge_team_http_{status}"),
        };
        if member {
            return Ok(("unchanged", Vec::new()));
        }
        if self.applies() {
            self.write(
                Planned {
                    method: Method::Put,
                    path: path.clone(),
                    body: None,
                },
                204,
            )?;
            match self.get(&path)? {
                Got::Body(body) => {
                    self.checked_repository(repository, &body)?;
                }
                Got::Status(_) => bail!("forge_team_not_added"),
            }
        }
        Ok((self.outcome("create", "created"), Vec::new()))
    }

    /// The workflow file on `<org>/day2-ci` `main` is exactly the rendered one;
    /// apply commits it, as the bot, when it differs, and only as the reviewed
    /// plan rendered it.
    fn workflow(&mut self) -> Result<()> {
        let ci = self.request.ci_repository.clone();
        let Some(workflow) = self.request.workflow.clone() else {
            self.item("workflow", &ci, "unrendered", Vec::new());
            return Ok(());
        };
        // Why the CLI could not render it is the request's, which the roots session writes beside the receipt.
        let Some(text) = workflow.text.clone() else {
            self.item("workflow", &ci, "failed", Vec::new());
            bail!("forge_workflow_unrendered");
        };
        let rendered = text.as_bytes();
        let digest = day2::digest(rendered);
        self.workflow = Some(WorkflowReport {
            path: workflow.path.clone(),
            rendered: digest.clone(),
            current: None,
        });
        let current = match self.repositories.get(&ci) {
            Some(Some(_)) => self.current_file(&ci, &workflow.path)?,
            _ => File::Unread,
        };
        if let File::Present(_, bytes) = &current {
            if let Some(report) = self.workflow.as_mut() {
                report.current = Some(day2::digest(bytes));
            }
            if bytes.as_slice() != rendered {
                self.diff = diff(&workflow.path, &String::from_utf8_lossy(bytes), &text);
            }
        }
        let (outcome, sha) = match current {
            File::Unread => {
                self.item("workflow", &ci, "unreadable", Vec::new());
                return Ok(());
            }
            File::Present(_, bytes) if bytes.as_slice() == rendered => {
                self.item("workflow", &ci, "unchanged", Vec::new());
                return Ok(());
            }
            File::Present(sha, _) => (self.outcome("change", "changed"), Some(sha)),
            File::Missing => (self.outcome("create", "created"), None),
        };
        let mut commit = None;
        if self.applies() {
            // Only the file the reviewed plan rendered is ever committed.
            if self.reviewed.as_deref() != Some(digest.as_str()) {
                self.item("workflow", &ci, "failed", Vec::new());
                bail!("forge_workflow_unreviewed");
            }
            let path = format!("/repos/{ci}/contents/{}", workflow.path);
            let mut body = json!({
                "content": base64(rendered),
                "message": MESSAGE,
                "branch": BRANCH,
            });
            let (method, expected) = match &sha {
                Some(sha) => {
                    body["sha"] = json!(sha);
                    (Method::Put, 200)
                }
                None => (Method::Post, 201),
            };
            let reply = self.write(
                Planned {
                    method,
                    path,
                    body: Some(body),
                },
                expected,
            )?;
            let reply: FileResponse =
                day2::json::decode(&reply).map_err(|_| anyhow::anyhow!("forge_file_invalid"))?;
            ensure!(
                reply.content.path == workflow.path && instance_source::commit(&reply.commit.sha),
                "forge_file_invalid"
            );
            // The commit is on main only if the file now reads back as rendered.
            match self.current_file(&ci, &workflow.path)? {
                File::Present(_, bytes) if bytes.as_slice() == rendered => {}
                _ => bail!("forge_workflow_not_committed"),
            }
            commit = Some(reply.commit.sha);
        }
        self.items.push(Item {
            kind: "workflow",
            target: ci,
            outcome,
            fields: Vec::new(),
            commit,
        });
        Ok(())
    }

    /// The workflow file on main: its blob SHA and bytes, Missing when absent.
    fn current_file(&mut self, ci: &str, path: &str) -> Result<File> {
        if !self.readable() {
            return Ok(File::Unread);
        }
        let contents: Contents =
            match self.get(&format!("/repos/{ci}/contents/{path}?ref={BRANCH}"))? {
                Got::Body(body) => day2::json::decode(&body)
                    .map_err(|_| anyhow::anyhow!("forge_contents_invalid"))?,
                Got::Status(404) => return Ok(File::Missing),
                Got::Status(403) => return Ok(File::Unread),
                Got::Status(status) => bail!("forge_contents_http_{status}"),
            };
        ensure!(
            contents.kind == "file"
                && contents.path == path
                && instance_source::commit(&contents.sha)
                && contents.encoding.as_deref() == Some("base64"),
            "forge_contents_not_file"
        );
        let bytes = unbase64(contents.content.as_deref().unwrap_or_default())
            .map_err(|_| anyhow::anyhow!("forge_contents_invalid"))?;
        ensure!(bytes.len() <= WORKFLOW_LIMIT, "forge_contents_too_large");
        Ok(File::Present(contents.sha, bytes))
    }

    /// `<org>/day2-ci` is a registered scoped-workflow source and its workflow is
    /// required with exactly the derived patterns. Other sources, and the
    /// source's other workflows, are left alone.
    fn registration(&mut self) -> Result<()> {
        let ci = self.request.ci_repository.clone();
        let Some(workflow) = self.request.workflow.clone() else {
            self.item("registration", &ci, "unrendered", Vec::new());
            self.item("required", &ci, "unrendered", Vec::new());
            return Ok(());
        };
        let target = format!("{ci} {}", workflow.id);
        let source = if self.readable() {
            self.sources()?
        } else {
            None
        };
        let Some(source) = source else {
            self.item("registration", &ci, "unreadable", Vec::new());
            self.item("required", &target, "unreadable", Vec::new());
            return Ok(());
        };
        let name = ci.rsplit('/').next().unwrap_or_default().to_owned();
        let org = self.request.org.clone();
        let registered = source.is_some();
        if !registered && self.applies() {
            self.write(
                Planned {
                    method: Method::Put,
                    path: format!("/orgs/{org}/actions/scoped-workflows/{name}"),
                    body: None,
                },
                204,
            )?;
        }
        let registration = if registered {
            "unchanged"
        } else {
            self.outcome("create", "created")
        };
        self.item("registration", &ci, registration, Vec::new());
        let current = source.as_ref().and_then(|source| {
            source
                .workflows
                .iter()
                .find(|found| found.workflow_id == workflow.id)
        });
        let mut fields = Vec::new();
        if current.is_none_or(|found| !found.required) {
            fields.push("required".to_owned());
        }
        if current.is_none_or(|found| found.patterns != workflow.patterns) {
            fields.push("patterns".to_owned());
        }
        if fields.is_empty() {
            self.item("required", &target, "unchanged", Vec::new());
            return Ok(());
        }
        let outcome = if current.is_some() {
            self.outcome("change", "changed")
        } else {
            self.outcome("create", "created")
        };
        if self.applies() {
            self.write(
                Planned {
                    method: Method::Put,
                    path: format!(
                        "/orgs/{org}/actions/scoped-workflows/{name}/workflows/{}",
                        workflow.id
                    ),
                    body: Some(json!({"required": true, "patterns": workflow.patterns})),
                },
                204,
            )?;
            let source = self.sources()?.flatten();
            ensure!(
                source.is_some_and(|source| source.workflows.iter().any(|found| {
                    found.workflow_id == workflow.id
                        && found.required
                        && found.patterns == workflow.patterns
                        && found.exists
                })),
                "forge_registration_not_set"
            );
        }
        self.item("required", &target, outcome, fields);
        Ok(())
    }

    /// The org's registration of `<org>/day2-ci`: `Some(None)` when it is not a
    /// source, `None` when a plan's token cannot read the registrations.
    fn sources(&mut self) -> Result<Option<Option<Source>>> {
        let ci = self.request.ci_repository.clone();
        let sources: Vec<Source> = match self.get(&format!(
            "/orgs/{}/actions/scoped-workflows",
            self.request.org
        ))? {
            Got::Body(body) => day2::json::decode(&body)
                .map_err(|_| anyhow::anyhow!("forge_scoped_workflows_invalid"))?,
            Got::Status(403 | 404) if !self.applies() => return Ok(None),
            Got::Status(status) => bail!("forge_scoped_workflows_http_{status}"),
        };
        let mut seen = BTreeSet::new();
        for source in &sources {
            ensure!(
                source.repository.id > 0
                    && source.repository.full_name
                        == format!("{}/{}", source.repository.owner, source.repository.name)
                    && seen.insert(source.repository.full_name.clone()),
                "forge_scoped_workflows_invalid"
            );
        }
        Ok(Some(sources.into_iter().find(|source| {
            source.repository.full_name == ci && source.repository.owner == self.request.org
        })))
    }
}

/// The declared repository named `name` in the org, if any.
fn declared<'a>(request: &'a Request, name: &str) -> Option<&'a str> {
    request
        .repositories()
        .into_iter()
        .find(|repository| repository.strip_prefix(&format!("{}/", request.org)) == Some(name))
}

/// A new repository's body: private, on `main`, with one initial commit (Gitea's
/// default README), so `main` exists before its rule blocks direct pushes and an
/// app's first change is a gated pull request.
fn create_repository(name: &str) -> Value {
    json!({"name": name, "private": true, "auto_init": true, "default_branch": BRANCH})
}

/// A new rule's body: the canonical fields and its name.
fn create_rule(rule: &Rule) -> Value {
    let mut body = serde_json::to_value(rule).unwrap_or_default();
    body["rule_name"] = json!(BRANCH);
    body
}

/// A contents write's body: exactly the rendered content, the fixed message and
/// `main`, and for an update the current blob's SHA.
fn file_body(body: &Value, workflow: &Workflow, method: Method) -> bool {
    let Some(text) = &workflow.text else {
        return false;
    };
    let mut expected = json!({
        "content": base64(text.as_bytes()),
        "message": MESSAGE,
        "branch": BRANCH,
    });
    if method == Method::Put {
        match body.get("sha").and_then(Value::as_str) {
            Some(sha) if instance_source::commit(sha) => expected["sha"] = json!(sha),
            _ => return false,
        }
    }
    *body == expected
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64 with padding, as the contents API takes and returns it.
pub fn base64(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let triple = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let value = u32::from(triple[0]) << 16 | u32::from(triple[1]) << 8 | u32::from(triple[2]);
        for index in 0..4 {
            if index <= chunk.len() {
                out.push(char::from(
                    ALPHABET[(value >> (18 - 6 * index) & 63) as usize],
                ));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Decode standard padded base64, ignoring line breaks; anything else is refused.
pub fn unbase64(text: &str) -> Result<Vec<u8>> {
    let symbols: Vec<u8> = text
        .bytes()
        .filter(|b| *b != b'\n' && *b != b'\r')
        .collect();
    ensure!(symbols.len().is_multiple_of(4), "invalid base64");
    let mut out = Vec::with_capacity(symbols.len() / 4 * 3);
    for (index, chunk) in symbols.chunks(4).enumerate() {
        let last = index + 1 == symbols.len() / 4;
        let padding = chunk.iter().rev().take_while(|b| **b == b'=').count();
        ensure!(padding <= 2 && (padding == 0 || last), "invalid base64");
        let mut value = 0u32;
        for symbol in &chunk[..4 - padding] {
            let digit = ALPHABET
                .iter()
                .position(|candidate| candidate == symbol)
                .context("invalid base64")?;
            value = value << 6 | digit as u32;
        }
        value <<= 6 * padding as u32;
        let decoded = [(value >> 16) as u8, (value >> 8) as u8, value as u8];
        out.extend_from_slice(&decoded[..3 - padding]);
    }
    ensure!(
        base64(&out) == String::from_utf8_lossy(&symbols),
        "invalid base64"
    );
    Ok(out)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Edit {
    Keep,
    Remove,
    Add,
}

/// A unified diff of `before` to `after` with three lines of context, or
/// nothing when they are equal.
pub fn diff(path: &str, before: &str, after: &str) -> Vec<String> {
    let old: Vec<&str> = before.lines().collect();
    let new: Vec<&str> = after.lines().collect();
    if before == after {
        return Vec::new();
    }
    let prefix = old.iter().zip(&new).take_while(|(a, b)| a == b).count();
    let suffix = old[prefix..]
        .iter()
        .rev()
        .zip(new[prefix..].iter().rev())
        .take_while(|(a, b)| a == b)
        .count();
    let (middle_old, middle_new) = (
        &old[prefix..old.len() - suffix],
        &new[prefix..new.len() - suffix],
    );
    let mut edits: Vec<(Edit, &str)> = old[..prefix]
        .iter()
        .map(|line| (Edit::Keep, *line))
        .collect();
    if middle_old.len().saturating_mul(middle_new.len()) <= DIFF_CELLS {
        // The longest common subsequence of the middle, by dynamic programming.
        let (n, m) = (middle_old.len(), middle_new.len());
        let mut table = vec![0u32; (n + 1) * (m + 1)];
        for i in (0..n).rev() {
            for j in (0..m).rev() {
                table[i * (m + 1) + j] = if middle_old[i] == middle_new[j] {
                    table[(i + 1) * (m + 1) + j + 1] + 1
                } else {
                    table[(i + 1) * (m + 1) + j].max(table[i * (m + 1) + j + 1])
                };
            }
        }
        let (mut i, mut j) = (0, 0);
        while i < n || j < m {
            if i < n && j < m && middle_old[i] == middle_new[j] {
                edits.push((Edit::Keep, middle_old[i]));
                i += 1;
                j += 1;
            } else if i < n
                && (j == m || table[(i + 1) * (m + 1) + j] >= table[i * (m + 1) + j + 1])
            {
                // A removal comes before the addition that replaces it.
                edits.push((Edit::Remove, middle_old[i]));
                i += 1;
            } else {
                edits.push((Edit::Add, middle_new[j]));
                j += 1;
            }
        }
    } else {
        edits.extend(middle_old.iter().map(|line| (Edit::Remove, *line)));
        edits.extend(middle_new.iter().map(|line| (Edit::Add, *line)));
    }
    edits.extend(
        old[old.len() - suffix..]
            .iter()
            .map(|line| (Edit::Keep, *line)),
    );
    let mut lines = vec![format!("--- a/{path}"), format!("+++ b/{path}")];
    let changed: Vec<usize> = edits
        .iter()
        .enumerate()
        .filter(|(_, (edit, _))| *edit != Edit::Keep)
        .map(|(index, _)| index)
        .collect();
    if changed.is_empty() {
        // Only the final newline differs.
        lines.push("@@ the files differ only in their final newline @@".to_owned());
        return lines;
    }
    // Group changes into hunks whose context does not overlap.
    let mut hunks: Vec<(usize, usize)> = Vec::new();
    for index in changed {
        let start = index.saturating_sub(DIFF_CONTEXT);
        let end = (index + DIFF_CONTEXT + 1).min(edits.len());
        match hunks.last_mut() {
            Some(last) if start <= last.1 => last.1 = end,
            _ => hunks.push((start, end)),
        }
    }
    for (start, end) in hunks {
        let line_of = |kind: Edit| {
            1 + edits[..start]
                .iter()
                .filter(|(edit, _)| *edit == Edit::Keep || *edit == kind)
                .count()
        };
        let count = |kind: Edit| {
            edits[start..end]
                .iter()
                .filter(|(edit, _)| *edit == Edit::Keep || *edit == kind)
                .count()
        };
        lines.push(format!(
            "@@ -{},{} +{},{} @@",
            line_of(Edit::Remove),
            count(Edit::Remove),
            line_of(Edit::Add),
            count(Edit::Add)
        ));
        for (edit, line) in &edits[start..end] {
            let mark = match edit {
                Edit::Keep => ' ',
                Edit::Remove => '-',
                Edit::Add => '+',
            };
            lines.push(format!("{mark}{line}"));
        }
    }
    lines
}
