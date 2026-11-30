use super::*;
use std::{cell::RefCell, rc::Rc};

const SERVER: &str = "https://git.example.com";
const BOT_TOKEN: &str = "synthetic-bot-token";
const READ_TOKEN: &str = "synthetic-read-token";
const TEAM_ID: u64 = 106;
const WORKFLOW_PATH: &str = ".gitea/scoped_workflows/verification.yml";
const PATTERN: &str = "tools/day2-ci: day2 / verification (pull_request)";
const RENDERED: &str = "name: day2\non:\n  pull_request:\n  push:\n    branches: [main]\n";

fn request() -> Request {
    Request {
        server: SERVER.into(),
        org: "tools".into(),
        bot: BOT.into(),
        team: TEAM.into(),
        secret: SECRET.into(),
        ci_repository: "tools/day2-ci".into(),
        app_repositories: vec!["tools/go".into(), "tools/home".into()],
        workflow: Some(Workflow {
            path: WORKFLOW_PATH.into(),
            id: "verification.yml".into(),
            text: Some(RENDERED.into()),
            error: None,
            patterns: vec![PATTERN.into()],
        }),
    }
}

/// One repository on the fake forge.
#[derive(Clone)]
struct Repo {
    id: u64,
    private: bool,
    has_actions: bool,
    default_branch: String,
    archived: bool,
    empty: bool,
    /// Its protection rules by name: priority and platform-owned fields.
    rules: BTreeMap<String, (i64, Value)>,
    files: BTreeMap<String, (String, Vec<u8>)>,
}

impl Repo {
    fn new(id: u64) -> Self {
        Self {
            id,
            private: true,
            has_actions: true,
            default_branch: BRANCH.into(),
            archived: false,
            empty: false,
            rules: BTreeMap::new(),
            files: BTreeMap::from([("README.md".to_owned(), ("a".repeat(40), b"# r\n".to_vec()))]),
        }
    }
}

/// A fake Gitea org. The bot sees everything. The read token reads the
/// repositories in `readable` (a private repository it cannot see is a 404),
/// their team membership and contents, but neither a protection rule
/// (repository admin) nor the scoped-workflow registrations (org owner), unless
/// `reader_admin`. A token the forge does not know is a 401.
#[derive(Default)]
struct World {
    repos: BTreeMap<String, Repo>,
    readable: BTreeSet<String>,
    reader_admin: bool,
    /// The org's teams by ID.
    teams: BTreeMap<u64, String>,
    team_repos: BTreeSet<(u64, String)>,
    /// Registered sources: their workflows' (required, patterns).
    sources: BTreeMap<String, BTreeMap<String, (bool, Vec<String>)>>,
    /// Whether a created repository has Actions on.
    actions_by_default: bool,
    /// The user each token belongs to.
    users: BTreeMap<String, String>,
    /// Tokens without repository or organization scope: every read but `/user` is a 403.
    scopeless: BTreeSet<String>,
    /// Write paths the forge answers with 422.
    unprocessable: BTreeSet<String>,
    gets: Vec<String>,
    writes: Vec<(Method, String, Option<Value>)>,
    next_id: u64,
    next_sha: u64,
}

#[derive(Clone)]
struct Fake(Rc<RefCell<World>>);

fn ok(body: Value) -> Response {
    status(200, body)
}

fn status(code: u16, body: Value) -> Response {
    Response {
        status: code,
        location: None,
        body: if body.is_null() {
            Vec::new()
        } else {
            serde_json::to_vec(&body).unwrap()
        },
    }
}

fn repository_json(full: &str, repo: &Repo) -> Value {
    let (owner, name) = full.split_once('/').unwrap();
    json!({
        "id": repo.id, "name": name, "full_name": full,
        "owner": {"id": 7, "login": owner, "full_name": ""},
        "private": repo.private, "has_actions": repo.has_actions,
        "default_branch": repo.default_branch, "archived": repo.archived,
        "empty": repo.empty, "mirror": false, "fork": false, "internal": false,
        "description": "", "html_url": format!("{SERVER}/{full}"),
    })
}

/// A rule as Gitea reports it: its fields with its name, priority and timestamps.
fn reported(name: &str, priority: i64, fields: &Value) -> Value {
    let mut body = fields.clone();
    body["branch_name"] = json!(name);
    body["rule_name"] = json!(name);
    body["priority"] = json!(priority);
    body["created_at"] = json!("2026-11-21T10:00:00Z");
    body["updated_at"] = json!("2026-11-21T10:00:00Z");
    body
}

fn canonical(repository: &str) -> Value {
    serde_json::to_value(request().rule(repository)).unwrap()
}

impl World {
    fn new() -> Self {
        let mut users = BTreeMap::new();
        users.insert(BOT_TOKEN.to_owned(), BOT.to_owned());
        users.insert(READ_TOKEN.to_owned(), TEAM.to_owned());
        let mut teams = BTreeMap::new();
        teams.insert(TEAM_ID, TEAM.to_owned());
        teams.insert(38, "Owners".to_owned());
        teams.insert(51, "app-maintainers".to_owned());
        Self {
            teams,
            users,
            actions_by_default: false,
            next_id: 300,
            next_sha: 1,
            ..Self::default()
        }
    }

    /// A forge already exactly in the desired state, every repository readable.
    fn reconciled() -> Self {
        Self::reconciled_for(&request())
    }

    /// A forge already exactly in `desired`'s state, every repository readable.
    fn reconciled_for(desired: &Request) -> Self {
        let mut world = Self::new();
        for (index, full) in desired.repositories().into_iter().enumerate() {
            let mut repo = Repo::new(200 + index as u64);
            repo.rules.insert(
                BRANCH.to_owned(),
                (1, serde_json::to_value(desired.rule(full)).unwrap()),
            );
            world.repos.insert(full.to_owned(), repo);
            world.readable.insert(full.to_owned());
            world.team_repos.insert((TEAM_ID, full.to_owned()));
        }
        if let Some(workflow) = &desired.workflow {
            let text = workflow.text.clone().unwrap_or_default();
            world
                .repos
                .get_mut(&desired.ci_repository)
                .unwrap()
                .files
                .insert(workflow.path.clone(), ("a".repeat(40), text.into_bytes()));
            world.sources.insert(
                desired.ci_repository.clone(),
                BTreeMap::from([(workflow.id.clone(), (true, workflow.patterns.clone()))]),
            );
        }
        world
    }

    fn sha(&mut self) -> String {
        self.next_sha += 1;
        format!("{:040x}", self.next_sha)
    }

    fn get(&mut self, path: &str, token: Option<&str>) -> Response {
        let user = token.and_then(|token| self.users.get(token).cloned());
        if token.is_some() && user.is_none() {
            return status(401, Value::Null);
        }
        let bot = user.as_deref() == Some(BOT);
        let admin = bot || self.reader_admin;
        let (route, query) = path.split_once('?').unwrap_or((path, ""));
        let segments: Vec<&str> = route.trim_start_matches('/').split('/').collect();
        if token.is_some_and(|token| self.scopeless.contains(token)) && segments != ["user"] {
            return status(403, Value::Null);
        }
        let sees = |full: &str| bot || (user.is_some() && self.readable.contains(full));
        match segments.as_slice() {
            ["user"] => match user {
                Some(login) => ok(json!({"id": 184, "login": login, "is_admin": false})),
                None => status(401, Value::Null),
            },
            ["repos", owner, name] => {
                let full = format!("{owner}/{name}");
                match self.repos.get(&full) {
                    Some(repo) if sees(&full) => ok(repository_json(&full, repo)),
                    _ => status(404, Value::Null),
                }
            }
            ["repos", owner, name, "branch_protections"] => {
                if !admin {
                    return status(403, Value::Null);
                }
                let mut rules: Vec<(i64, Value)> = self.repos[&format!("{owner}/{name}")]
                    .rules
                    .iter()
                    .map(|(name, (priority, fields))| {
                        (*priority, reported(name, *priority, fields))
                    })
                    .collect();
                rules.sort_by_key(|(priority, _)| *priority);
                ok(json!(
                    rules.into_iter().map(|(_, rule)| rule).collect::<Vec<_>>()
                ))
            }
            ["repos", owner, name, "contents", rest @ ..] => {
                assert_eq!(query, "ref=main");
                let file = rest.join("/");
                let full = format!("{owner}/{name}");
                match self.repos.get(&full).and_then(|repo| repo.files.get(&file)) {
                    Some((sha, bytes)) if sees(&full) => ok(json!({
                        "name": file.rsplit('/').next(), "path": file, "sha": sha,
                        "type": "file", "mode": "100644", "size": bytes.len(),
                        "encoding": "base64", "content": base64(bytes), "target": null,
                    })),
                    _ => status(404, Value::Null),
                }
            }
            ["orgs", "tools", "teams", "search"] => {
                assert!(query.contains("include_desc=false"));
                let q = query
                    .split('&')
                    .find_map(|part| part.strip_prefix("q="))
                    .unwrap_or_default();
                let data: Vec<Value> = self
                    .teams
                    .iter()
                    .filter(|(_, name)| name.contains(q))
                    .map(|(id, name)| json!({"id": id, "name": name, "permission": "none"}))
                    .collect();
                ok(json!({"ok": true, "data": data}))
            }
            ["teams", id, "repos", owner, name] => {
                let full = format!("{owner}/{name}");
                let id: u64 = id.parse().unwrap();
                match self.repos.get(&full) {
                    Some(repo) if sees(&full) && self.team_repos.contains(&(id, full.clone())) => {
                        ok(repository_json(&full, repo))
                    }
                    _ => status(404, Value::Null),
                }
            }
            ["orgs", "tools", "actions", "scoped-workflows"] => {
                if !admin {
                    return status(403, Value::Null);
                }
                let sources: Vec<Value> = self
                    .sources
                    .iter()
                    .map(|(full, workflows)| {
                        let (owner, name) = full.split_once('/').unwrap();
                        let repo = &self.repos[full];
                        json!({
                            "repository": {"id": repo.id, "name": name, "owner": owner, "full_name": full},
                            "workflows": workflows.iter().map(|(id, (required, patterns))| json!({
                                "workflow_id": id, "required": required, "patterns": patterns,
                                "exists": repo.files.contains_key(&format!("{SCOPED}{id}")),
                            })).collect::<Vec<_>>(),
                        })
                    })
                    .collect();
                ok(json!(sources))
            }
            _ => panic!("unexpected GET {path}"),
        }
    }

    fn write(&mut self, method: Method, path: &str, token: &str, body: Option<Value>) -> Response {
        assert_eq!(self.users.get(token).map(String::as_str), Some(BOT));
        self.writes.push((method, path.to_owned(), body.clone()));
        if self.unprocessable.contains(path) {
            return status(422, Value::Null);
        }
        let body = body.unwrap_or(Value::Null);
        let segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        match (method, segments.as_slice()) {
            (Method::Post, ["orgs", owner, "repos"]) => {
                let full = format!("{owner}/{}", body["name"].as_str().unwrap());
                self.next_id += 1;
                let mut repo = Repo::new(self.next_id);
                // Gitea's auto_init commits the default README to the default branch.
                assert_eq!(body["auto_init"], true);
                repo.default_branch = body["default_branch"].as_str().unwrap().to_owned();
                repo.has_actions = self.actions_by_default;
                self.repos.insert(full.clone(), repo.clone());
                status(201, repository_json(&full, &repo))
            }
            (Method::Patch, ["repos", owner, name]) => {
                let full = format!("{owner}/{name}");
                let repo = self.repos.get_mut(&full).unwrap();
                repo.has_actions = body["has_actions"] == true;
                let repo = repo.clone();
                ok(repository_json(&full, &repo))
            }
            (Method::Post, ["repos", owner, name, "branch_protections"]) => {
                let mut fields = body.clone();
                let rule_name = fields.as_object_mut().unwrap().remove("rule_name").unwrap();
                let repo = self.repos.get_mut(&format!("{owner}/{name}")).unwrap();
                // A rule blocks creating its branch: the branch must already exist.
                assert!(
                    !repo.empty,
                    "a rule on an empty repository blocks its first commit"
                );
                assert!(repo.rules.is_empty());
                repo.rules
                    .insert(rule_name.as_str().unwrap().to_owned(), (1, fields.clone()));
                status(201, reported(BRANCH, 1, &fields))
            }
            (Method::Patch, ["repos", owner, name, "branch_protections", rule]) => {
                let repo = self.repos.get_mut(&format!("{owner}/{name}")).unwrap();
                let (priority, fields) = repo.rules.get_mut(*rule).unwrap();
                for (key, value) in body.as_object().unwrap() {
                    fields[key] = value.clone();
                }
                ok(reported(rule, *priority, fields))
            }
            (Method::Put, ["teams", id, "repos", owner, name]) => {
                self.team_repos
                    .insert((id.parse().unwrap(), format!("{owner}/{name}")));
                status(204, Value::Null)
            }
            (Method::Post | Method::Put, ["repos", owner, name, "contents", rest @ ..]) => {
                let file = rest.join("/");
                let sha = self.sha();
                let content = unbase64(body["content"].as_str().unwrap()).unwrap();
                let repo = self.repos.get_mut(&format!("{owner}/{name}")).unwrap();
                assert!(!repo.empty);
                if method == Method::Put {
                    assert_eq!(
                        repo.files.get(&file).map(|(sha, _)| json!(sha)),
                        Some(body["sha"].clone())
                    );
                }
                repo.files.insert(file.clone(), ("b".repeat(40), content));
                status(
                    if method == Method::Post { 201 } else { 200 },
                    json!({"content": {"path": file, "sha": "b".repeat(40)}, "commit": {"sha": sha},
                        "verification": null}),
                )
            }
            (Method::Put, ["orgs", owner, "actions", "scoped-workflows", name]) => {
                self.sources.entry(format!("{owner}/{name}")).or_default();
                status(204, Value::Null)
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
            ) => {
                let patterns: Vec<String> =
                    serde_json::from_value(body["patterns"].clone()).unwrap();
                self.sources
                    .get_mut(&format!("{owner}/{name}"))
                    .unwrap()
                    .insert((*id).to_owned(), (body["required"] == true, patterns));
                status(204, Value::Null)
            }
            _ => panic!("unexpected {} {path}", method.name()),
        }
    }
}

fn path(url: &str) -> &str {
    url.strip_prefix(&format!("{SERVER}/api/v1")).unwrap()
}

impl Transport for Fake {
    fn get(
        &mut self,
        url: &str,
        token: Option<&str>,
        _limit: u64,
        _within: Option<std::time::Duration>,
    ) -> Result<Response> {
        let mut world = self.0.borrow_mut();
        world.gets.push(path(url).to_owned());
        Ok(world.get(path(url), token))
    }
}

impl Write for Fake {
    fn send(
        &mut self,
        method: Method,
        url: &str,
        token: &str,
        body: Option<&[u8]>,
        _limit: u64,
    ) -> Result<Response> {
        let body = body.map(|body| serde_json::from_slice(body).unwrap());
        Ok(self.0.borrow_mut().write(method, path(url), token, body))
    }
}

fn reviewed() -> Option<String> {
    Some(day2::digest(RENDERED.as_bytes()))
}

/// A session of `desired` on `world`, with `token` as the session gets it.
fn prepared(
    world: World,
    desired: Request,
    mode: Mode,
    token: Result<Option<String>, &'static str>,
    reviewed: Option<String>,
) -> (Fake, Session) {
    let fake = Fake(Rc::new(RefCell::new(world)));
    let effects = Effects {
        reads: Box::new(fake.clone()),
        writes: (mode == Mode::Apply).then(|| Box::new(fake.clone()) as Box<dyn Write>),
    };
    let session = Session::prepare(desired, mode, effects, token, reviewed).unwrap();
    (fake, session)
}

/// An apply with the bot's token and the reviewed rendering, or a plan with the read token.
fn session_with(world: World, mode: Mode) -> (Fake, Session) {
    match mode {
        Mode::Apply => prepared(
            world,
            request(),
            mode,
            Ok(Some(BOT_TOKEN.into())),
            reviewed(),
        ),
        Mode::Plan => prepared(world, request(), mode, Ok(Some(READ_TOKEN.into())), None),
    }
}

/// Run every step of `mode`, as InstanceForge.roc does: a plan runs them all, an apply stops at the first failure.
fn run(session: &mut Session, mode: Mode) -> Vec<bool> {
    let mut results = Vec::new();
    for step in mode.steps() {
        let ok = session.step(step).unwrap()["ok"] == true;
        results.push(ok);
        if mode == Mode::Apply && !ok {
            break;
        }
    }
    results
}

fn outcomes(session: &Session, kind: &str) -> Vec<(String, &'static str, Vec<String>)> {
    session
        .items
        .iter()
        .filter(|item| item.kind == kind)
        .map(|item| (item.target.clone(), item.outcome, item.fields.clone()))
        .collect()
}

fn writes(fake: &Fake) -> Vec<(Method, String)> {
    fake.0
        .borrow()
        .writes
        .iter()
        .map(|(method, path, _)| (*method, path.clone()))
        .collect()
}

fn unchanged(repositories: &[&str]) -> Vec<(String, &'static str, Vec<String>)> {
    repositories
        .iter()
        .map(|repository| ((*repository).to_owned(), "unchanged", Vec::new()))
        .collect()
}

#[test]
fn the_request_names_exactly_the_derived_forge() {
    let apps = ["go", "home"];
    request().validate(&apps, true).unwrap();
    // Without app CI there is no workflow to reconcile, and with it there must be one.
    assert!(request().validate(&apps, false).is_err());
    let mut unrendered = request();
    unrendered.workflow = None;
    unrendered.validate(&apps, false).unwrap();
    for broken in [
        Request {
            ci_repository: "tools/ci".into(),
            ..request()
        },
        Request {
            app_repositories: vec!["tools/go".into()],
            ..request()
        },
        Request {
            app_repositories: vec!["tools/home".into(), "tools/go".into()],
            ..request()
        },
        Request {
            app_repositories: vec!["other/go".into(), "tools/home".into()],
            ..request()
        },
        // The bot, the team and the secret are exactly the derived names.
        Request {
            bot: "instance-bot".into(),
            ..request()
        },
        Request {
            bot: "day2-other".into(),
            ..request()
        },
        Request {
            team: "app-maintainers".into(),
            ..request()
        },
        Request {
            team: "day2-sources".into(),
            ..request()
        },
        Request {
            secret: "day2-token".into(),
            ..request()
        },
        Request {
            server: "http://git.example.com".into(),
            ..request()
        },
    ] {
        assert!(broken.validate(&apps, true).is_err(), "{broken:?}");
    }
    let mut workflow = request();
    workflow.workflow.as_mut().unwrap().path = ".gitea/workflows/verification.yml".into();
    assert!(workflow.validate(&apps, true).is_err());
    let mut patterns = request();
    patterns.workflow.as_mut().unwrap().patterns = Vec::new();
    assert!(patterns.validate(&apps, true).is_err());
    let mut untrimmed = request();
    untrimmed.workflow.as_mut().unwrap().patterns = vec![format!(" {PATTERN}")];
    assert!(untrimmed.validate(&apps, true).is_err());
    // A workflow is rendered or says why it is not: never both, never neither.
    let mut both = request();
    both.workflow.as_mut().unwrap().error = Some("no project number".into());
    assert!(both.validate(&apps, true).is_err());
    let mut neither = request();
    neither.workflow.as_mut().unwrap().text = None;
    assert!(neither.validate(&apps, true).is_err());
    neither.workflow.as_mut().unwrap().error = Some("no project number".into());
    neither.validate(&apps, true).unwrap();
}

#[test]
fn the_secret_is_exact_json_for_day2_json_s_forge() {
    let payload = |value: Value| serde_json::to_vec(&value).unwrap();
    assert_eq!(
        credential(
            &payload(json!({"server": SERVER, "token": BOT_TOKEN})),
            SERVER
        ),
        Ok(BOT_TOKEN.to_owned())
    );
    // A trailing newline, as `echo` writes one, is still the same document.
    let mut newline = payload(json!({"server": SERVER, "token": BOT_TOKEN}));
    newline.push(b'\n');
    assert_eq!(credential(&newline, SERVER), Ok(BOT_TOKEN.to_owned()));
    for (bytes, code) in [
        (b"not json".to_vec(), "forge_credential_invalid"),
        (payload(json!(BOT_TOKEN)), "forge_credential_invalid"),
        // The fields as an array are not the object.
        (payload(json!([SERVER, BOT_TOKEN])), "forge_credential_invalid"),
        (payload(json!({"token": BOT_TOKEN})), "forge_credential_invalid"),
        (payload(json!({"server": SERVER, "token": BOT_TOKEN, "user": BOT})), "forge_credential_invalid"),
        (payload(json!({"server": SERVER, "token": ""})), "forge_credential_invalid"),
        (payload(json!({"server": SERVER, "token": "two words"})), "forge_credential_invalid"),
        (payload(json!({"server": SERVER, "token": "line\n"})), "forge_credential_invalid"),
        (
            br#"{"server":"https://git.example.com","server":"https://git.example.com","token":"t"}"#.to_vec(),
            "forge_credential_invalid",
        ),
        // A secret for another forge never sends its token anywhere.
        (payload(json!({"server": "https://git.other.example", "token": BOT_TOKEN})), "forge_credential_server_mismatch"),
        (payload(json!({"server": format!("{SERVER}/"), "token": BOT_TOKEN})), "forge_credential_server_mismatch"),
    ] {
        assert_eq!(credential(&bytes, SERVER), Err(code), "{}", String::from_utf8_lossy(&bytes));
    }
}

#[test]
fn an_unreadable_or_foreign_credential_fails_the_identity_before_any_request() {
    for code in [
        "forge_credential_unreadable",
        "forge_credential_server_mismatch",
        "forge_credential_invalid",
    ] {
        let (fake, mut session) = prepared(
            World::reconciled(),
            request(),
            Mode::Apply,
            Err(code),
            reviewed(),
        );
        let result = session.step("identity").unwrap();
        assert_eq!(result, json!({"ok": false, "error": code}));
        assert!(session.finished() && !session.reconciled());
        assert!(session.step("repositories").is_err());
        assert!(fake.0.borrow().gets.is_empty() && writes(&fake).is_empty());
    }
}

#[test]
fn a_workflow_the_cli_could_not_render_fails_its_step_after_the_rest_reconciled() {
    let mut desired = request();
    let workflow = desired.workflow.as_mut().unwrap();
    workflow.text = None;
    workflow.error = Some("gcloud returned no project number".into());
    let mut world = World::reconciled();
    world.team_repos.remove(&(TEAM_ID, "tools/go".to_owned()));
    let (fake, mut session) = prepared(
        world,
        desired.clone(),
        Mode::Apply,
        Ok(Some(BOT_TOKEN.into())),
        reviewed(),
    );
    assert_eq!(
        run(&mut session, Mode::Apply),
        [true, true, true, true, false]
    );
    assert_eq!(session.failures[0].step, "workflow");
    assert_eq!(session.failures[0].error, "forge_workflow_unrendered");
    // Why is the request's, for the roots session to write beside the receipt; never in the receipt.
    assert_eq!(
        session.unrendered(),
        Some("gcloud returned no project number")
    );
    assert!(!session.receipt(None).to_string().contains("gcloud"));
    // Repositories, rules and team access reconciled before it; nothing touched the file or the registration.
    assert_eq!(
        writes(&fake),
        [(Method::Put, format!("/teams/{TEAM_ID}/repos/tools/go"))]
    );
    // A plan reports it and still reads the registration.
    let (_, mut session) = prepared(
        World::reconciled(),
        desired,
        Mode::Plan,
        Ok(Some(READ_TOKEN.into())),
        None,
    );
    assert_eq!(
        run(&mut session, Mode::Plan),
        [true, true, true, false, true]
    );
    assert_eq!(outcomes(&session, "registration")[0].1, "unreadable");
}

/// The live atlascanary rule, exactly as Gitea reports it.
fn atlascanary() -> Value {
    json!({
        "branch_name": "main", "rule_name": "main", "priority": 1,
        "enable_push": false, "enable_push_whitelist": false, "push_whitelist_usernames": [],
        "push_whitelist_teams": [], "push_whitelist_deploy_keys": false,
        "enable_force_push": false, "enable_force_push_allowlist": false,
        "force_push_allowlist_usernames": [], "force_push_allowlist_teams": [],
        "force_push_allowlist_deploy_keys": false,
        "enable_merge_whitelist": false, "restrict_merge_to_author": false,
        "merge_whitelist_usernames": [], "merge_whitelist_teams": [],
        "enable_bypass_allowlist": false, "bypass_allowlist_usernames": [], "bypass_allowlist_teams": [],
        "enable_status_check": false, "status_check_contexts": null, "required_approvals": 0,
        "enable_approval_policy": false, "enable_approvals_whitelist": false,
        "approvals_whitelist_username": [], "approvals_whitelist_teams": [],
        "block_on_rejected_reviews": false, "block_on_unresolved_conversations": false,
        "block_on_official_review_requests": false, "block_on_codeowner_reviews": false,
        "block_on_outdated_branch": false, "dismiss_stale_approvals": false,
        "ignore_stale_approvals": false, "require_signed_commits": false,
        "protected_file_patterns": "", "unprotected_file_patterns": "",
        "block_admin_merge_override": true,
        "created_at": "2026-11-21T10:00:00Z", "updated_at": "2026-11-21T10:00:00Z",
        "allow_merge_by_reviewers": false,
    })
}

#[test]
fn the_canonical_rule_is_the_live_app_rule_and_day2_ci_lets_only_the_bot_push_or_merge() {
    let desired = request();
    let live = Rule::reported(&serde_json::to_vec(&atlascanary()).unwrap()).unwrap();
    assert_eq!(live, desired.rule("tools/go"));
    // go's rule has its own status checks on, with no contexts: only that field differs.
    let mut go = atlascanary();
    go["enable_status_check"] = json!(true);
    go["status_check_contexts"] = json!([]);
    let go = Rule::reported(&serde_json::to_vec(&go).unwrap()).unwrap();
    assert_eq!(
        desired.rule("tools/go").differences(&go),
        ["enable_status_check"]
    );
    let ci = desired.rule("tools/day2-ci");
    assert!(ci.enable_push && ci.enable_push_whitelist && ci.enable_merge_whitelist);
    assert_eq!(ci.push_whitelist_usernames, [BOT]);
    assert_eq!(ci.merge_whitelist_usernames, [BOT]);
    assert_eq!(
        desired.rule("tools/go").differences(&ci),
        [
            "enable_merge_whitelist",
            "enable_push",
            "enable_push_whitelist",
            "merge_whitelist_usernames",
            "push_whitelist_usernames"
        ]
    );
    // An unknown field, a missing one or another rule's name fails closed.
    let mut unknown = atlascanary();
    unknown["require_linear_history"] = json!(true);
    assert!(Rule::reported(&serde_json::to_vec(&unknown).unwrap()).is_err());
    let mut missing = atlascanary();
    missing
        .as_object_mut()
        .unwrap()
        .remove("block_admin_merge_override");
    assert!(Rule::reported(&serde_json::to_vec(&missing).unwrap()).is_err());
    let mut renamed = atlascanary();
    renamed["rule_name"] = json!("release/*");
    assert!(Rule::reported(&serde_json::to_vec(&renamed).unwrap()).is_err());
    // A decoder's message never becomes the failure's text.
    let error = Reported::decode(&unknown).unwrap_err();
    assert_eq!(code(&error), "forge_protection_invalid");
}

#[test]
fn an_apply_on_an_empty_org_creates_initialized_repositories_and_a_second_apply_changes_nothing() {
    let (fake, mut session) = session_with(World::new(), Mode::Apply);
    assert_eq!(run(&mut session, Mode::Apply), [true; 6]);
    assert!(session.finished() && session.reconciled() && session.ok());
    let created: Vec<_> = ["tools/day2-ci", "tools/go", "tools/home"]
        .iter()
        .map(|repository| ((*repository).to_owned(), "created", Vec::<String>::new()))
        .collect();
    assert_eq!(outcomes(&session, "repository"), created);
    assert_eq!(outcomes(&session, "protection"), created);
    assert_eq!(outcomes(&session, "team"), created);
    assert_eq!(
        outcomes(&session, "registration"),
        [("tools/day2-ci".to_owned(), "created", Vec::new())]
    );
    assert_eq!(
        outcomes(&session, "required"),
        [(
            "tools/day2-ci verification.yml".to_owned(),
            "created",
            vec!["required".to_owned(), "patterns".to_owned()]
        )]
    );
    let world = fake.0.borrow();
    // Each repository was created private with one initial commit on main, so main exists before its rule blocks
    // direct pushes, then had Actions enabled.
    let created = &world.writes[0];
    assert_eq!(created.1, "/orgs/tools/repos");
    assert_eq!(
        created.2,
        Some(
            json!({"name": "day2-ci", "private": true, "auto_init": true, "default_branch": "main"})
        )
    );
    assert_eq!(world.writes[1].1, "/repos/tools/day2-ci");
    for repo in world.repos.values() {
        assert!(repo.private && repo.has_actions && !repo.empty && repo.default_branch == BRANCH);
        assert!(repo.files.contains_key("README.md"));
    }
    // The workflow was committed, as the bot, before day2-ci was registered as its source.
    let ci = &world.repos["tools/day2-ci"];
    assert_eq!(ci.files[WORKFLOW_PATH].1, RENDERED.as_bytes());
    assert_eq!(ci.rules[BRANCH].1, canonical("tools/day2-ci"));
    let order: Vec<&str> = world
        .writes
        .iter()
        .map(|(_, path, _)| path.as_str())
        .collect();
    let commit = order
        .iter()
        .position(|path| path.contains("/contents/"))
        .unwrap();
    let register = order
        .iter()
        .position(|path| *path == "/orgs/tools/actions/scoped-workflows/day2-ci")
        .unwrap();
    assert!(
        order[..commit]
            .iter()
            .any(|path| path.ends_with("/branch_protections"))
    );
    assert!(commit < register);
    assert_eq!(
        world.sources["tools/day2-ci"]["verification.yml"],
        (true, vec![PATTERN.to_owned()])
    );
    let committed = session
        .items
        .iter()
        .find(|item| item.kind == "workflow")
        .unwrap();
    assert_eq!(committed.outcome, "created");
    assert!(
        committed
            .commit
            .as_deref()
            .is_some_and(instance_source::commit)
    );
    // No other team was touched.
    assert!(world.team_repos.iter().all(|(team, _)| *team == TEAM_ID));
    drop(world);
    let receipt = session.receipt(None);
    assert_eq!(receipt["ok"], true);
    assert_eq!(receipt["token"], "bot");
    assert_eq!(receipt["identity"], BOT);
    assert!(!receipt.to_string().contains(BOT_TOKEN));

    // Again, on what that apply left: nothing to write.
    let world = std::mem::take(&mut *fake.0.borrow_mut());
    let (fake, mut session) = session_with(
        World {
            writes: Vec::new(),
            ..world
        },
        Mode::Apply,
    );
    assert_eq!(run(&mut session, Mode::Apply), [true; 6]);
    assert!(writes(&fake).is_empty());
    assert!(
        session.items.iter().all(|item| item.outcome == "unchanged"),
        "{:?}",
        session.items
    );
}

#[test]
fn a_missing_app_repository_is_created_and_an_existing_one_is_left_alone() {
    let mut world = World::reconciled();
    world.repos.remove("tools/home");
    world.team_repos.remove(&(TEAM_ID, "tools/home".to_owned()));
    world.actions_by_default = true;
    let (fake, mut session) = session_with(world, Mode::Apply);
    assert_eq!(run(&mut session, Mode::Apply), [true; 6]);
    assert_eq!(
        outcomes(&session, "repository"),
        [
            ("tools/day2-ci".to_owned(), "unchanged", Vec::new()),
            ("tools/go".to_owned(), "unchanged", Vec::new()),
            ("tools/home".to_owned(), "created", Vec::new()),
        ]
    );
    // Only home was written: created (Actions already on), its rule, its team access.
    assert_eq!(
        writes(&fake),
        [
            (Method::Post, "/orgs/tools/repos".to_owned()),
            (
                Method::Post,
                "/repos/tools/home/branch_protections".to_owned()
            ),
            (Method::Put, format!("/teams/{TEAM_ID}/repos/tools/home")),
        ]
    );
}

#[test]
fn a_drifted_rule_is_normalized_and_actions_are_enabled() {
    let mut world = World::reconciled();
    let go = world.repos.get_mut("tools/go").unwrap();
    go.has_actions = false;
    let rule = &mut go.rules.get_mut(BRANCH).unwrap().1;
    rule["enable_status_check"] = json!(true);
    rule["required_approvals"] = json!(1);
    let (fake, mut session) = session_with(world, Mode::Apply);
    assert_eq!(run(&mut session, Mode::Apply), [true; 6]);
    assert_eq!(
        outcomes(&session, "repository")[1],
        (
            "tools/go".to_owned(),
            "changed",
            vec!["has_actions".to_owned()]
        )
    );
    assert_eq!(
        outcomes(&session, "protection")[1],
        (
            "tools/go".to_owned(),
            "changed",
            vec![
                "enable_status_check".to_owned(),
                "required_approvals".to_owned()
            ]
        )
    );
    let world = fake.0.borrow();
    let (method, path, body) = &world.writes[1];
    assert_eq!(
        (*method, path.as_str()),
        (Method::Patch, "/repos/tools/go/branch_protections/main")
    );
    // The whole canonical rule is sent, not only the drifted fields.
    assert_eq!(body.as_ref(), Some(&canonical("tools/go")));
    assert_eq!(
        world.repos["tools/go"].rules[BRANCH].1,
        canonical("tools/go")
    );
}

#[test]
fn any_other_protection_rule_refuses_its_repository_and_is_never_removed_or_reordered() {
    // A repository admin's wildcard rule, ahead of main, that allows pushes to every branch.
    let mut wildcard = canonical("tools/go");
    wildcard["enable_push"] = json!(true);
    let mut world = World::reconciled();
    world
        .repos
        .get_mut("tools/go")
        .unwrap()
        .rules
        .insert("*".into(), (0, wildcard.clone()));
    // A second rule alone, with main missing, is refused the same way.
    let home = world.repos.get_mut("tools/home").unwrap();
    home.rules.clear();
    home.rules
        .insert("release/*".into(), (1, canonical("tools/home")));
    let (fake, mut session) = session_with(world, Mode::Apply);
    assert_eq!(run(&mut session, Mode::Apply), [true; 6]);
    assert_eq!(
        outcomes(&session, "protection"),
        [
            ("tools/day2-ci".to_owned(), "unchanged", Vec::new()),
            (
                "tools/go".to_owned(),
                "refused",
                vec!["other_rules".to_owned()]
            ),
            (
                "tools/home".to_owned(),
                "refused",
                vec!["other_rules".to_owned()]
            ),
        ]
    );
    // Each is that app's failure: its later steps are skipped, the rest reconciles, and nothing touched its rules.
    assert!(session.reconciled() && !session.ok());
    assert_eq!(
        session.failed_apps(),
        BTreeMap::from([
            (
                "tools/go".to_owned(),
                vec!["protection: forge_protection_refused".to_owned()]
            ),
            (
                "tools/home".to_owned(),
                vec!["protection: forge_protection_refused".to_owned()]
            ),
        ])
    );
    assert_eq!(
        outcomes(&session, "team")[1..]
            .iter()
            .map(|item| item.1)
            .collect::<Vec<_>>(),
        ["skipped", "skipped"]
    );
    assert!(writes(&fake).is_empty());
    assert_eq!(fake.0.borrow().repos["tools/go"].rules["*"], (0, wildcard));
    // The same on day2-ci stops the apply: no root may run.
    let mut world = World::reconciled();
    world
        .repos
        .get_mut("tools/day2-ci")
        .unwrap()
        .rules
        .insert("*".into(), (0, canonical("tools/go")));
    let (_, mut session) = session_with(world, Mode::Apply);
    assert_eq!(run(&mut session, Mode::Apply), [true, true, false]);
    assert_eq!(session.failures[0].error, "forge_protection_refused");
    assert_eq!(session.failures[0].repository, None);
    assert!(session.finished() && !session.reconciled());
    // A plan whose token can list rules reports them the same way.
    let mut world = World::reconciled();
    world.reader_admin = true;
    world
        .repos
        .get_mut("tools/go")
        .unwrap()
        .rules
        .insert("*".into(), (0, canonical("tools/go")));
    let (_, mut session) = session_with(world, Mode::Plan);
    run(&mut session, Mode::Plan);
    assert_eq!(
        outcomes(&session, "protection")[1],
        (
            "tools/go".to_owned(),
            "refused",
            vec!["other_rules".to_owned()]
        )
    );
}

#[test]
fn an_app_repository_s_failed_write_stops_only_that_app() {
    let mut world = World::reconciled();
    world.team_repos.remove(&(TEAM_ID, "tools/go".to_owned()));
    world.team_repos.remove(&(TEAM_ID, "tools/home".to_owned()));
    world
        .unprocessable
        .insert(format!("/teams/{TEAM_ID}/repos/tools/go"));
    let (fake, mut session) = session_with(world, Mode::Apply);
    assert_eq!(run(&mut session, Mode::Apply), [true; 6]);
    assert_eq!(
        outcomes(&session, "team"),
        [
            ("tools/day2-ci".to_owned(), "unchanged", Vec::new()),
            ("tools/go".to_owned(), "failed", Vec::new()),
            ("tools/home".to_owned(), "created", Vec::new()),
        ]
    );
    assert_eq!(
        session.failures,
        [Failure {
            step: "team",
            repository: Some("tools/go".into()),
            error: "forge_write_http_422".into(),
        }]
    );
    assert!(session.reconciled() && !session.ok());
    assert!(
        fake.0
            .borrow()
            .team_repos
            .contains(&(TEAM_ID, "tools/home".to_owned()))
    );
    let receipt = session.receipt(None);
    assert_eq!(receipt["ok"], false);
    assert_eq!(receipt["failures"][0]["repository"], "tools/go");
}

#[test]
fn a_repository_outside_the_team_is_added_and_no_other_team_is_touched() {
    let mut world = World::reconciled();
    world.team_repos.remove(&(TEAM_ID, "tools/go".to_owned()));
    world.team_repos.insert((51, "tools/home".to_owned()));
    let (fake, mut session) = session_with(world, Mode::Apply);
    assert_eq!(run(&mut session, Mode::Apply), [true; 6]);
    assert_eq!(
        outcomes(&session, "team"),
        [
            ("tools/day2-ci".to_owned(), "unchanged", Vec::new()),
            ("tools/go".to_owned(), "created", Vec::new()),
            ("tools/home".to_owned(), "unchanged", Vec::new()),
        ]
    );
    assert_eq!(
        writes(&fake),
        [(Method::Put, format!("/teams/{TEAM_ID}/repos/tools/go"))]
    );
    assert!(
        fake.0
            .borrow()
            .team_repos
            .contains(&(51, "tools/home".to_owned()))
    );
}

#[test]
fn an_unchanged_workflow_is_not_committed_and_a_changed_one_is_committed_with_its_blob() {
    let (fake, mut session) = session_with(World::reconciled(), Mode::Apply);
    assert_eq!(run(&mut session, Mode::Apply), [true; 6]);
    assert!(writes(&fake).is_empty());
    let report = session.workflow.clone().unwrap();
    assert_eq!(report.current, Some(report.rendered.clone()));
    assert!(session.diff().is_empty());

    let mut world = World::reconciled();
    world.repos.get_mut("tools/day2-ci").unwrap().files.insert(
        WORKFLOW_PATH.into(),
        (
            "c".repeat(40),
            b"name: day2\non:\n  pull_request:\n".to_vec(),
        ),
    );
    let (fake, mut session) = session_with(world, Mode::Apply);
    assert_eq!(run(&mut session, Mode::Apply), [true; 6]);
    let world = fake.0.borrow();
    assert_eq!(world.writes.len(), 1);
    let (method, path, body) = &world.writes[0];
    assert_eq!(*method, Method::Put);
    assert_eq!(
        path,
        &format!("/repos/tools/day2-ci/contents/{WORKFLOW_PATH}")
    );
    assert_eq!(
        body.as_ref(),
        Some(
            &json!({"content": base64(RENDERED.as_bytes()), "message": MESSAGE, "branch": "main",
            "sha": "c".repeat(40)})
        )
    );
    assert_eq!(
        world.repos["tools/day2-ci"].files[WORKFLOW_PATH].1,
        RENDERED.as_bytes()
    );
    let item = session
        .items
        .iter()
        .find(|item| item.kind == "workflow")
        .unwrap();
    assert_eq!(item.outcome, "changed");
    assert_eq!(
        session.diff(),
        [
            format!("--- a/{WORKFLOW_PATH}"),
            format!("+++ b/{WORKFLOW_PATH}"),
            "@@ -1,3 +1,5 @@".to_owned(),
            " name: day2".to_owned(),
            " on:".to_owned(),
            "   pull_request:".to_owned(),
            "+  push:".to_owned(),
            "+    branches: [main]".to_owned(),
        ]
    );
    // The receipt keeps digests and where the diff was written, never the forge's file.
    let receipt = session.receipt(Some("/o/forge-workflow.diff".into()));
    assert_eq!(receipt["workflow"]["diff"], "/o/forge-workflow.diff");
    assert_eq!(
        receipt["workflow"]["current"],
        day2::digest(b"name: day2\non:\n  pull_request:\n")
    );
    assert!(!receipt.to_string().contains("pull_request:"));
}

#[test]
fn an_apply_commits_only_the_workflow_its_reviewed_plan_rendered() {
    let mut world = World::reconciled();
    world.repos.get_mut("tools/day2-ci").unwrap().files.insert(
        WORKFLOW_PATH.into(),
        ("c".repeat(40), b"name: old\n".to_vec()),
    );
    for reviewed in [None, Some(day2::digest(b"name: other\n"))] {
        let world = World {
            repos: world.repos.clone(),
            readable: world.readable.clone(),
            team_repos: world.team_repos.clone(),
            sources: world.sources.clone(),
            ..World::new()
        };
        let (fake, mut session) = prepared(
            world,
            request(),
            Mode::Apply,
            Ok(Some(BOT_TOKEN.into())),
            reviewed,
        );
        assert_eq!(
            run(&mut session, Mode::Apply),
            [true, true, true, true, false]
        );
        assert_eq!(session.failures[0].error, "forge_workflow_unreviewed");
        assert!(!session.reconciled());
        assert!(writes(&fake).is_empty());
        assert_eq!(
            fake.0.borrow().repos["tools/day2-ci"].files[WORKFLOW_PATH].1,
            b"name: old\n"
        );
    }
    // An apply with nothing to commit is not stopped: the check binds only what is committed.
    let (fake, mut session) = prepared(
        World::reconciled(),
        request(),
        Mode::Apply,
        Ok(Some(BOT_TOKEN.into())),
        None,
    );
    assert_eq!(run(&mut session, Mode::Apply), [true; 6]);
    assert!(session.ok() && writes(&fake).is_empty());
    // A plan records the digest an apply must match.
    let (_, mut session) = session_with(World::reconciled(), Mode::Plan);
    run(&mut session, Mode::Plan);
    assert_eq!(session.rendered(), reviewed().as_deref());
}

#[test]
fn a_bot_token_without_repository_scope_fails_the_apply_instead_of_reading_nothing() {
    let mut world = World::reconciled();
    world.scopeless.insert(BOT_TOKEN.into());
    let (fake, mut session) = session_with(world, Mode::Apply);
    // The identity reads; the first repository read is a 403, which stops the apply.
    assert_eq!(run(&mut session, Mode::Apply), [true, false]);
    assert_eq!(session.failures[0].error, "forge_token_scope");
    assert_eq!(session.failures[0].repository, None);
    assert!(!session.reconciled() && !session.ok());
    assert!(
        session
            .items
            .iter()
            .all(|item| item.outcome != "unreadable")
    );
    assert!(writes(&fake).is_empty());
}

#[test]
fn an_apply_never_reports_a_subject_it_could_not_read() {
    let (_, mut session) = session_with(World::reconciled(), Mode::Apply);
    session.item("repository", "tools/go", "unreadable", Vec::new());
    assert_eq!(
        session.step("identity").unwrap(),
        json!({"ok": false, "error": "forge_apply_unreadable"})
    );
    assert!(!session.reconciled());
}

#[test]
fn a_registration_is_set_when_it_differs_and_left_when_it_is_correct() {
    let mut world = World::reconciled();
    world.sources.get_mut("tools/day2-ci").unwrap().insert(
        "verification.yml".into(),
        (
            false,
            vec!["tools/day2-ci: day2 / verification (push)".into()],
        ),
    );
    // Another source and another workflow of day2-ci are not the platform's.
    world.repos.insert("tools/other".into(), Repo::new(900));
    world.sources.insert(
        "tools/other".into(),
        BTreeMap::from([("lint.yml".to_owned(), (true, vec!["x".to_owned()]))]),
    );
    world
        .sources
        .get_mut("tools/day2-ci")
        .unwrap()
        .insert("nightly.yml".into(), (false, Vec::new()));
    let (fake, mut session) = session_with(world, Mode::Apply);
    assert_eq!(run(&mut session, Mode::Apply), [true; 6]);
    assert_eq!(
        outcomes(&session, "required"),
        [(
            "tools/day2-ci verification.yml".to_owned(),
            "changed",
            vec!["required".to_owned(), "patterns".to_owned()]
        )]
    );
    let world = fake.0.borrow();
    assert_eq!(
        world.writes,
        [(
            Method::Put,
            "/orgs/tools/actions/scoped-workflows/day2-ci/workflows/verification.yml".to_owned(),
            Some(json!({"required": true, "patterns": [PATTERN]}))
        )]
    );
    assert_eq!(
        world.sources["tools/other"]["lint.yml"],
        (true, vec!["x".to_owned()])
    );
    assert_eq!(
        world.sources["tools/day2-ci"]["nightly.yml"],
        (false, Vec::new())
    );
    drop(world);

    let (fake, mut session) = session_with(World::reconciled(), Mode::Apply);
    assert_eq!(run(&mut session, Mode::Apply), [true; 6]);
    assert!(writes(&fake).is_empty());
    assert_eq!(outcomes(&session, "registration")[0].1, "unchanged");
    assert_eq!(outcomes(&session, "required")[0].1, "unchanged");
}

#[test]
fn another_token_s_identity_stops_the_apply_before_any_other_forge_read_or_write() {
    let mut world = World::reconciled();
    world.users.insert("someone-else".into(), "ada".into());
    let (fake, mut session) = prepared(
        world,
        request(),
        Mode::Apply,
        Ok(Some("someone-else".into())),
        reviewed(),
    );
    let result = session.step("identity").unwrap();
    assert_eq!(result, json!({"ok": false, "error": "forge_token_not_bot"}));
    // Neither the other user's login nor the token appears in the receipt.
    let receipt = session.receipt(None).to_string();
    assert!(!receipt.contains("ada") && !receipt.contains("someone-else"));
    assert!(session.finished() && !session.reconciled());
    assert!(session.step("repositories").is_err());
    assert_eq!(fake.0.borrow().gets, ["/user"]);
    assert!(writes(&fake).is_empty());
    // A token the forge refuses.
    let (_, mut session) = prepared(
        World::reconciled(),
        request(),
        Mode::Apply,
        Ok(Some("expired".into())),
        reviewed(),
    );
    assert_eq!(
        session.step("identity").unwrap()["error"],
        "forge_token_refused"
    );
}

#[test]
fn a_missing_team_fails_the_apply_and_creates_no_team() {
    let mut world = World::reconciled();
    world.teams.remove(&TEAM_ID);
    let (fake, mut session) = session_with(world, Mode::Apply);
    assert_eq!(run(&mut session, Mode::Apply), [true, true, true, false]);
    assert_eq!(session.failures[0].step, "team");
    assert_eq!(session.failures[0].error, "forge_team_missing");
    assert!(writes(&fake).is_empty());
    assert!(session.step("workflow").is_err());
    assert_eq!(session.receipt(None)["ok"], false);
}

#[test]
fn only_declared_repositories_and_canonical_bodies_are_admitted() {
    let (_, mut session) = session_with(World::reconciled(), Mode::Apply);
    session.team = Some(TEAM_ID);
    let admitted = |method, path: &str, body: Option<Value>| {
        session.admit(&Planned {
            method,
            path: path.to_owned(),
            body,
        })
    };
    let create = |name: &str| json!({"name": name, "private": true, "auto_init": true, "default_branch": "main"});
    let content =
        |text: &[u8]| json!({"content": base64(text), "message": MESSAGE, "branch": "main"});
    admitted(Method::Post, "/orgs/tools/repos", Some(create("go"))).unwrap();
    admitted(
        Method::Patch,
        "/repos/tools/home",
        Some(json!({"has_actions": true})),
    )
    .unwrap();
    admitted(
        Method::Patch,
        "/repos/tools/day2-ci/branch_protections/main",
        Some(canonical("tools/day2-ci")),
    )
    .unwrap();
    admitted(
        Method::Put,
        &format!("/teams/{TEAM_ID}/repos/tools/go"),
        None,
    )
    .unwrap();
    admitted(
        Method::Put,
        "/orgs/tools/actions/scoped-workflows/day2-ci",
        None,
    )
    .unwrap();
    admitted(
        Method::Post,
        &format!("/repos/tools/day2-ci/contents/{WORKFLOW_PATH}"),
        Some(content(RENDERED.as_bytes())),
    )
    .unwrap();
    for (method, path, body) in [
        // An undeclared repository, in every write.
        (
            Method::Post,
            "/orgs/tools/repos".to_owned(),
            Some(create("notes")),
        ),
        (
            Method::Post,
            "/orgs/tools/repos".to_owned(),
            Some(create("day2-instance")),
        ),
        (
            Method::Patch,
            "/repos/tools/notes".to_owned(),
            Some(json!({"has_actions": true})),
        ),
        (
            Method::Put,
            format!("/teams/{TEAM_ID}/repos/tools/notes"),
            None,
        ),
        (
            Method::Put,
            "/orgs/tools/actions/scoped-workflows/go".to_owned(),
            None,
        ),
        // Another org.
        (
            Method::Post,
            "/orgs/other/repos".to_owned(),
            Some(create("go")),
        ),
        // A body other than the canonical one: an empty repository, a public one, another default branch.
        (
            Method::Post,
            "/orgs/tools/repos".to_owned(),
            Some(
                json!({"name": "go", "private": true, "auto_init": false, "default_branch": "main"}),
            ),
        ),
        (
            Method::Post,
            "/orgs/tools/repos".to_owned(),
            Some(
                json!({"name": "go", "private": false, "auto_init": true, "default_branch": "main"}),
            ),
        ),
        (
            Method::Post,
            "/orgs/tools/repos".to_owned(),
            Some(
                json!({"name": "go", "private": true, "auto_init": true, "default_branch": "dev"}),
            ),
        ),
        (
            Method::Patch,
            "/repos/tools/go".to_owned(),
            Some(json!({"has_actions": true, "archived": true})),
        ),
        (
            Method::Patch,
            "/repos/tools/go/branch_protections/main".to_owned(),
            Some(canonical("tools/day2-ci")),
        ),
        (
            Method::Post,
            "/repos/tools/go/branch_protections".to_owned(),
            Some(canonical("tools/go")),
        ),
        (
            Method::Patch,
            "/repos/tools/go/branch_protections/release".to_owned(),
            Some(canonical("tools/go")),
        ),
        // Another team, or a team with a body.
        (Method::Put, "/teams/51/repos/tools/go".to_owned(), None),
        (
            Method::Put,
            format!("/teams/{TEAM_ID}/repos/tools/go"),
            Some(json!({})),
        ),
        // Another file, other content, or another repository's contents.
        (
            Method::Post,
            "/repos/tools/day2-ci/contents/.gitea/workflows/other.yml".to_owned(),
            Some(content(RENDERED.as_bytes())),
        ),
        (
            Method::Post,
            format!("/repos/tools/day2-ci/contents/{WORKFLOW_PATH}"),
            Some(content(b"name: other\n")),
        ),
        (
            Method::Post,
            format!("/repos/tools/go/contents/{WORKFLOW_PATH}"),
            Some(content(RENDERED.as_bytes())),
        ),
        (
            Method::Put,
            format!("/repos/tools/day2-ci/contents/{WORKFLOW_PATH}"),
            Some(content(RENDERED.as_bytes())),
        ),
        // Another workflow, an unrequired one or other patterns.
        (
            Method::Put,
            "/orgs/tools/actions/scoped-workflows/day2-ci/workflows/nightly.yml".to_owned(),
            Some(json!({"required": true, "patterns": [PATTERN]})),
        ),
        (
            Method::Put,
            "/orgs/tools/actions/scoped-workflows/day2-ci/workflows/verification.yml".to_owned(),
            Some(json!({"required": false, "patterns": [PATTERN]})),
        ),
        (
            Method::Put,
            "/orgs/tools/actions/scoped-workflows/day2-ci/workflows/verification.yml".to_owned(),
            Some(json!({"required": true, "patterns": ["*"]})),
        ),
        // Never a deletion-shaped, archiving or reordering write.
        (
            Method::Patch,
            "/repos/tools/go".to_owned(),
            Some(json!({"archived": true})),
        ),
        (
            Method::Post,
            "/repos/tools/go/transfer".to_owned(),
            Some(json!({"new_owner": "other"})),
        ),
        (
            Method::Post,
            "/repos/tools/go/branch_protections/priority".to_owned(),
            Some(json!({"ids": [1, 2]})),
        ),
    ] {
        let refused = admitted(method, &path, body.clone()).unwrap_err();
        assert_eq!(
            code(&refused),
            "forge_write_refused",
            "{} {path} {body:?}",
            method.name()
        );
    }
    // A plan admits nothing at all.
    let (_, plan) = session_with(World::reconciled(), Mode::Plan);
    assert!(
        plan.admit(&Planned {
            method: Method::Post,
            path: "/orgs/tools/repos".into(),
            body: Some(create("go")),
        })
        .is_err()
    );
}

#[test]
fn a_plan_reports_what_its_read_token_sees_and_never_writes() {
    let mut world = World::reconciled();
    world.repos.get_mut("tools/go").unwrap().has_actions = false;
    world.team_repos.remove(&(TEAM_ID, "tools/go".to_owned()));
    world.repos.get_mut("tools/day2-ci").unwrap().files.insert(
        WORKFLOW_PATH.into(),
        ("c".repeat(40), b"name: day2\n".to_vec()),
    );
    // home exists, but is private to the read token: a 404, exactly as a missing repository would be.
    world.readable.remove("tools/home");
    let fake = Fake(Rc::new(RefCell::new(world)));
    // Even a plan given a write transport by mistake is refused at prepare.
    assert!(
        Session::prepare(
            request(),
            Mode::Plan,
            Effects {
                reads: Box::new(fake.clone()),
                writes: Some(Box::new(fake.clone())),
            },
            Ok(Some(READ_TOKEN.into())),
            None,
        )
        .is_err()
    );
    let (fake, mut session) = session_with(std::mem::take(&mut *fake.0.borrow_mut()), Mode::Plan);
    assert_eq!(run(&mut session, Mode::Plan), [true; 5]);
    assert!(session.ok());
    assert_eq!(
        outcomes(&session, "repository"),
        [
            ("tools/day2-ci".to_owned(), "unchanged", Vec::new()),
            (
                "tools/go".to_owned(),
                "change",
                vec!["has_actions".to_owned()]
            ),
            // Never "create": the plan cannot tell a missing repository from one it cannot see.
            ("tools/home".to_owned(), "unreadable", Vec::new()),
        ]
    );
    // A protection rule needs repository admin: unreadable, never guessed.
    assert_eq!(
        outcomes(&session, "protection")
            .iter()
            .map(|item| item.1)
            .collect::<Vec<_>>(),
        ["unreadable"; 3]
    );
    assert_eq!(
        outcomes(&session, "team"),
        [
            ("tools/day2-ci".to_owned(), "unchanged", Vec::new()),
            ("tools/go".to_owned(), "create", Vec::new()),
            ("tools/home".to_owned(), "unreadable", Vec::new()),
        ]
    );
    assert_eq!(outcomes(&session, "workflow")[0].1, "change");
    assert_eq!(
        session.diff()[2..],
        [
            "@@ -1,1 +1,5 @@",
            " name: day2",
            "+on:",
            "+  pull_request:",
            "+  push:",
            "+    branches: [main]"
        ]
    );
    // The registration needs an org owner.
    assert_eq!(outcomes(&session, "registration")[0].1, "unreadable");
    assert_eq!(outcomes(&session, "required")[0].1, "unreadable");
    assert!(fake.0.borrow().writes.is_empty());
    let receipt = session.receipt(None);
    assert_eq!(receipt["token"], "read");
    assert_eq!(receipt["workflow"]["diff"], Value::Null);

    // Without any read token a plan reads nothing.
    let (fake, mut session) = prepared(World::reconciled(), request(), Mode::Plan, Ok(None), None);
    assert_eq!(run(&mut session, Mode::Plan), [true; 5]);
    assert!(fake.0.borrow().gets.is_empty());
    assert!(
        session
            .items
            .iter()
            .all(|item| item.outcome == "unreadable")
    );
    assert_eq!(session.receipt(None)["token"], "none");
}

#[test]
fn a_refused_read_token_fails_the_plan() {
    let (_, mut session) = prepared(
        World::reconciled(),
        request(),
        Mode::Plan,
        Ok(Some("expired".into())),
        None,
    );
    let results = run(&mut session, Mode::Plan);
    assert!(!results[0]);
    assert!(!session.ok());
    assert!(
        session
            .failures
            .iter()
            .all(|failure| failure.repository.is_none())
    );
    assert_eq!(session.failures[0].error, "forge_read_token_refused");
}

#[test]
fn a_repository_the_platform_must_not_change_is_refused_for_its_app_alone() {
    let mut world = World::reconciled();
    world.repos.get_mut("tools/go").unwrap().private = false;
    let home = world.repos.get_mut("tools/home").unwrap();
    home.archived = true;
    home.empty = true;
    let (fake, mut session) = session_with(world, Mode::Apply);
    assert_eq!(run(&mut session, Mode::Apply), [true; 6]);
    assert_eq!(
        outcomes(&session, "repository")[1..],
        [
            ("tools/go".to_owned(), "refused", vec!["private".to_owned()]),
            (
                "tools/home".to_owned(),
                "refused",
                vec!["archived".to_owned(), "empty".to_owned()]
            ),
        ]
    );
    assert_eq!(
        session.failed_apps().keys().cloned().collect::<Vec<_>>(),
        ["tools/go", "tools/home"]
    );
    for kind in ["protection", "team"] {
        assert_eq!(outcomes(&session, kind)[1].1, "skipped");
    }
    assert!(session.reconciled() && !session.ok());
    assert!(writes(&fake).is_empty());
    // day2-ci the same way stops the apply.
    let mut world = World::reconciled();
    world.repos.get_mut("tools/day2-ci").unwrap().default_branch = "master".into();
    let (_, mut session) = session_with(world, Mode::Apply);
    assert_eq!(run(&mut session, Mode::Apply), [true, false]);
    assert_eq!(session.failures[0].error, "forge_repository_refused");
    // A plan reports the refusal and fails, but still reads the rest.
    let mut world = World::reconciled();
    world.repos.get_mut("tools/go").unwrap().default_branch = "master".into();
    let (_, mut session) = session_with(world, Mode::Plan);
    assert_eq!(run(&mut session, Mode::Plan), [true; 5]);
    assert!(!session.ok());
}

#[test]
fn steps_run_once_in_order() {
    let (_, mut session) = session_with(World::reconciled(), Mode::Apply);
    assert!(session.step("repositories").is_err());
    assert!(session.step("identity").unwrap()["ok"] == true);
    assert!(session.step("identity").is_err());
    assert!(session.step("team").is_err());
    let (_, mut plan) = session_with(World::reconciled(), Mode::Plan);
    assert!(plan.step("identity").is_err());
    assert!(!plan.finished());
}

#[test]
fn without_app_ci_the_workflow_and_registration_are_unrendered() {
    let mut desired = request();
    desired.workflow = None;
    let (fake, mut session) = prepared(
        World::reconciled(),
        desired,
        Mode::Apply,
        Ok(Some(BOT_TOKEN.into())),
        None,
    );
    assert_eq!(run(&mut session, Mode::Apply), [true; 6]);
    for kind in ["workflow", "registration", "required"] {
        assert_eq!(outcomes(&session, kind)[0].1, "unrendered");
    }
    assert!(writes(&fake).is_empty());
    assert!(
        !fake
            .0
            .borrow()
            .gets
            .iter()
            .any(|path| path.contains("scoped-workflows") || path.contains("/contents/"))
    );
    assert_eq!(
        outcomes(&session, "protection"),
        unchanged(&["tools/day2-ci", "tools/go", "tools/home"])
    );
}

#[test]
fn base64_round_trips_exactly() {
    for bytes in [
        &b""[..],
        b"f",
        b"fo",
        b"foo",
        b"foob",
        RENDERED.as_bytes(),
        &[0, 255, 128, 7],
    ] {
        assert_eq!(unbase64(&base64(bytes)).unwrap(), bytes);
    }
    assert_eq!(base64(b"foob"), "Zm9vYg==");
    assert_eq!(unbase64("Zm9v\nYg==\n").unwrap(), b"foob");
    for invalid in ["Zm9", "Zm9vYg=", "Zm=vYg==", "Zm9vYh==", "Zm9v!g=="] {
        assert!(unbase64(invalid).is_err(), "{invalid}");
    }
}

#[test]
fn the_diff_is_unified_with_three_lines_of_context() {
    let before: String = (1..=12).map(|line| format!("line {line}\n")).collect();
    let after = before
        .replace("line 2\n", "line two\n")
        .replace("line 11\n", "");
    assert_eq!(
        diff("f.yml", &before, &after),
        [
            "--- a/f.yml",
            "+++ b/f.yml",
            "@@ -1,5 +1,5 @@",
            " line 1",
            "-line 2",
            "+line two",
            " line 3",
            " line 4",
            " line 5",
            "@@ -8,5 +8,4 @@",
            " line 8",
            " line 9",
            " line 10",
            "-line 11",
            " line 12",
        ]
    );
    assert!(diff("f.yml", &before, &before).is_empty());
    assert_eq!(
        diff("f.yml", "a\n", "a")[2],
        "@@ the files differ only in their final newline @@"
    );
}

/// A forge nobody may reach: the roots session's tests use a forge step that already ran.
pub(crate) struct Unreachable;

impl Transport for Unreachable {
    fn get(
        &mut self,
        url: &str,
        _token: Option<&str>,
        _limit: u64,
        _within: Option<std::time::Duration>,
    ) -> Result<Response> {
        panic!("unexpected forge read {url}")
    }
}

impl Write for Unreachable {
    fn send(
        &mut self,
        _method: Method,
        url: &str,
        _token: &str,
        _body: Option<&[u8]>,
        _limit: u64,
    ) -> Result<Response> {
        panic!("unexpected forge write {url}")
    }
}

/// An apply's forge step on a forge in `desired`'s state except that `missing`
/// does not exist yet, run to its end: the session, and the paths it wrote.
pub(crate) fn applied_without(desired: Request, missing: &str) -> (Session, Vec<String>) {
    let mut world = World::reconciled_for(&desired);
    world.repos.remove(missing);
    world.team_repos.remove(&(TEAM_ID, missing.to_owned()));
    let reviewed = desired
        .workflow
        .as_ref()
        .and_then(|workflow| workflow.text.as_ref())
        .map(|text| day2::digest(text.as_bytes()));
    let (fake, mut session) = prepared(
        world,
        desired,
        Mode::Apply,
        Ok(Some(BOT_TOKEN.into())),
        reviewed,
    );
    assert_eq!(run(&mut session, Mode::Apply), [true; 6]);
    let written = writes(&fake).into_iter().map(|(_, path)| path).collect();
    (session, written)
}

/// A forge step of `mode` that ran every step: reconciled, stopped at its
/// identity (`stopped`), or with the app repositories in `failed` failed alone.
pub(crate) fn ran(request: Request, mode: Mode, stopped: bool, failed: &[&str]) -> Session {
    let mut session = Session::prepare(
        request,
        mode,
        Effects {
            reads: Box::new(Unreachable),
            writes: (mode == Mode::Apply).then(|| Box::new(Unreachable) as Box<dyn Write>),
        },
        Ok(Some(BOT_TOKEN.into())),
        None,
    )
    .unwrap();
    session.next = mode.steps().len();
    if stopped {
        // An apply stops at its failed step; a plan runs every step.
        if mode == Mode::Apply {
            session.next = 1;
        }
        session.stopped = true;
        session.failures.push(Failure {
            step: mode.steps()[0],
            repository: None,
            error: "forge_token_refused".into(),
        });
    }
    for repository in failed {
        session.failed.insert((*repository).to_owned());
        session.failures.push(Failure {
            step: "protection",
            repository: Some((*repository).to_owned()),
            error: "forge_protection_refused".into(),
        });
    }
    session
}
