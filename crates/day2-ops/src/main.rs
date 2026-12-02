#![forbid(unsafe_code)]
use anyhow::{Context, Result, ensure};
use day2_ops::{
    backup, chrome_extension, ci_check, ci_fetch, ci_reuse, ci_store, ci_workflow, infra,
    instance_candidate, instance_deploy, instance_forge, instance_release, instance_roots,
    instance_selection, instance_source, local_dev, maintenance, process, projection,
};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{fs, path::PathBuf, process::Command, time::Duration};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    protocol: u32,
    action: String,
    input: String,
}

fn input<T: DeserializeOwned>(request: &Request) -> Result<T> {
    ensure!(
        request.protocol == 1 && request.input.len() <= 65_536,
        "unsupported host protocol or input size"
    );
    day2::json::decode(request.input.as_bytes())
}

fn platform() -> Result<PathBuf> {
    day2::automation::source_root()
}

struct Operations {
    development: Option<day2::development::Campaign>,
    infrastructure: Option<infra::Session>,
    /// The mode the host action fixed for `day2 instance plan|apply|deploy`, and its session.
    instance_mode: Option<instance_roots::Mode>,
    instance_session: Option<instance_roots::Session>,
    /// The mode the host action fixed for `day2 instance release publish|fetch`, and its session.
    release_mode: Option<instance_release::Mode>,
    release_session: Option<instance_release::Session>,
    /// The mode the host action fixed for `day2 instance source`, and its session.
    source_mode: Option<instance_source::Mode>,
    source_session: Option<instance_source::Session>,
    /// The mode the host action fixed for `day2 instance candidate`, and its session.
    candidate_mode: Option<instance_candidate::Mode>,
    candidate_session: Option<instance_candidate::Session>,
    deploy_session: Option<instance_deploy::Session>,
    selection_session: Option<instance_selection::Session>,
    /// `day2 instance extension`'s session; the host action fixes its mode.
    extension_session: Option<chrome_extension::Session>,
    /// Whether the host action started `day2 ci check`, and its session.
    ci_mode: bool,
    ci_session: Option<ci_check::Session>,
    /// Whether the host action started `day2 ci fetch`, and its session.
    fetch_mode: bool,
    fetch_session: Option<ci_fetch::Session>,
    /// Whether the host action started `day2 ci reuse`, and its session.
    reuse_mode: bool,
    reuse_session: Option<ci_reuse::Session>,
    /// Whether the host action started `day2 ci store`, and its session.
    store_mode: bool,
    store_session: Option<ci_store::Session>,
    /// Whether the host action started `day2 instance ci-workflow`, and its session.
    workflow_mode: bool,
    workflow_session: Option<ci_workflow::Session>,
    local: Option<local_dev::Session>,
    maintenance: Option<maintenance::Session>,
    maintenance_recovery: Option<maintenance::Recovery>,
    /// One interrupt for every session of a run: Ctrl-C during one attempt
    /// also ends the attempts after it.
    maintenance_interrupt: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    /// Sessions this run opened, and the request digest a restarted
    /// activation must reopen with.
    maintenance_attempts: u32,
    maintenance_restart: Option<String>,
}

impl Operations {
    fn maintenance(&mut self) -> Result<&mut maintenance::Session> {
        self.maintenance
            .as_mut()
            .context("maintenance session required")
    }

    fn effect(&mut self, request: Request) -> Result<Value> {
        if request.action == "local-resolve" {
            ensure!(self.local.is_none(), "one local session per workflow");
            let session = local_dev::Session::resolve(&platform()?, input(&request)?)?;
            let options = serde_json::to_value(&session.options)?;
            self.local = Some(session);
            return Ok(options);
        }
        if request.action.starts_with("local-")
            || (request.action.starts_with("dev-") && self.local.is_some())
        {
            return self
                .local
                .as_mut()
                .context("resolved local session required")?
                .effect(day2::automation::Request {
                    protocol: request.protocol,
                    action: request.action,
                    input: request.input,
                });
        }
        if request.action.starts_with("dev-")
            && !["dev-create", "dev-serve"].contains(&request.action.as_str())
        {
            let raw = serde_json::to_vec(
                &json!({"protocol":request.protocol,"action":request.action,"input":request.input}),
            )?;
            return self
                .development
                .as_mut()
                .context("development instance required")?
                .effect(day2::json::decode(&raw)?);
        }
        match request.action.as_str() {
            "restore-browser-entry" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    instance: PathBuf,
                    app_name: String,
                }
                let parameters: Input = input(&request)?;
                day2_ops::protected_restore::browser_entry(
                    &parameters.instance,
                    &parameters.app_name,
                )
            }
            "credential-provision-inputs" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    instance: PathBuf,
                    app_name: String,
                    operator: String,
                    plan_file: PathBuf,
                }
                let parameters: Input = input(&request)?;
                Ok(serde_json::to_value(day2::packaging::provisioning_inputs(
                    &parameters.instance,
                    &parameters.app_name,
                    &parameters.operator,
                    &parameters.plan_file,
                )?)?)
            }
            "credential-provision-mount" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    instance: PathBuf,
                    operator: String,
                    input_json: String,
                }
                let parameters: Input = input(&request)?;
                let mount: day2::integration_host::Mount =
                    day2::json::decode(parameters.input_json.as_bytes())?;
                ensure!(
                    mount.expected_fingerprint.is_some(),
                    "provisioning_requires_reviewed_fingerprint"
                );
                day2::integration_host::mount(&parameters.instance, &parameters.operator, &mount)
            }
            "resource-admin-serve" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    instance: PathBuf,
                    operator: String,
                }
                let parameters: Input = input(&request)?;
                tokio::runtime::Runtime::new()?.block_on(async move {
                    let server = day2::admin_web::AdminServer::bind(&parameters.instance, &parameters.operator, 0).await?;
                    println!("{}", json!({"origin":server.origin,"login_url":server.login_url,"mode":"local-operator-resource-administration","stop":"Ctrl-C"}));
                    server.serve(async { let _ = tokio::signal::ctrl_c().await; }).await
                })?;
                Ok(json!({"stopped":true}))
            }
            "resource-admin-operation" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    action: String,
                    instance: PathBuf,
                    app_name: String,
                    operator: String,
                    input_file: String,
                }
                let parameters: Input = input(&request)?;
                day2::resource_admin::authorize(&parameters.instance, &parameters.operator)?;
                let path = &parameters.instance;
                let app = &parameters.app_name;
                let operator = &parameters.operator;
                let raw = if parameters.input_file.is_empty() {
                    Vec::new()
                } else {
                    ensure!(
                        fs::metadata(&parameters.input_file)?.len() <= 1_048_576,
                        "resource input byte budget"
                    );
                    fs::read(&parameters.input_file)?
                };
                match parameters.action.as_str() {
                    "catalog" => Ok(serde_json::to_value(day2::resource_admin::authoring(
                        path, operator,
                    )?)?),
                    "company-setup" => day2::resource_admin::setup_company_budget(path, operator),
                    "company-budget" => day2::resource_admin::company_budget(path, operator),
                    "credential-mount" => {
                        day2::integration_host::mount(path, operator, &day2::json::decode(&raw)?)
                    }
                    "security-review" => day2::security_admission::review_instance(
                        path,
                        app,
                        operator,
                        &day2::json::decode(&raw)?,
                    ),
                    "pool-propose" => day2::resource_admin::propose_pool_reduction(
                        path,
                        operator,
                        &day2::json::decode(&raw)?,
                    ),
                    "pool-return" => day2::resource_admin::return_company_capacity(
                        path,
                        app,
                        operator,
                        &day2::json::decode(&raw)?,
                    ),
                    "pool-decide" => day2::resource_admin::decide_pool_reduction(
                        path,
                        operator,
                        &day2::json::decode(&raw)?,
                    ),
                    "pool-import" => day2::resource_admin::import_pool_reduction(
                        path,
                        app,
                        operator,
                        &day2::json::decode(&raw)?,
                    ),
                    // Retention is the only operator action that destroys
                    // anything, so it is two actions rather than one: a plan is
                    // read, and a sweep is handed back the plan that was read.
                    "retention-plan" => Ok(serde_json::to_value(day2::retention::plan(
                        path,
                        app,
                        operator,
                        day2::resource_admin::now_ms()? / 1000,
                    )?)?),
                    "retention-sweep" => Ok(serde_json::to_value(day2::retention::sweep(
                        path,
                        app,
                        operator,
                        day2::resource_admin::now_ms()? / 1000,
                        &day2::json::decode(&raw)?,
                    )?)?),
                    "preview" => day2::resource_admin::preview(path, app, operator),
                    "reviews" => day2::resource_admin::reviews(path, app, operator),
                    "save" => Ok(serde_json::to_value(day2::resource_admin::save(
                        path,
                        operator,
                        &day2::json::decode(&raw)?,
                    )?)?),
                    "attach" => Ok(serde_json::to_value(day2::resource_admin::attach(
                        path,
                        app,
                        operator,
                        &day2::json::decode(&raw)?,
                    )?)?),
                    "propose" => day2::resource_admin::propose(
                        path,
                        app,
                        operator,
                        &day2::json::decode(&raw)?,
                    ),
                    "decide" => day2::resource_admin::decide(
                        path,
                        app,
                        operator,
                        &day2::json::decode(&raw)?,
                    ),
                    "allocate" => day2::resource_admin::allocate(
                        path,
                        app,
                        operator,
                        &day2::json::decode(&raw)?,
                    ),
                    "recover" => day2::resource_admin::recover_budget(
                        path,
                        app,
                        operator,
                        &day2::json::decode(&raw)?,
                    ),
                    "resolve-overruns" => day2::resource_admin::resolve_overruns(
                        path,
                        app,
                        operator,
                        &day2::json::decode(&raw)?,
                    ),
                    "reconcile-usage" => day2::resource_admin::reconcile_usage(
                        path,
                        app,
                        operator,
                        &day2::json::decode(&raw)?,
                    ),
                    _ => anyhow::bail!("unknown resource administration operation"),
                }
            }
            "app-owners" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    action: String,
                    instance: PathBuf,
                    app_name: String,
                    operator: String,
                    input_json: String,
                }
                let parameters: Input = input(&request)?;
                ensure!(
                    parameters.input_json.len() <= 4096,
                    "owner_input_byte_budget"
                );
                let runtime =
                    day2::store::Runtime::load(&parameters.instance, &parameters.app_name)?;
                let operator =
                    day2::authority_state::LocalOperator::assert_local(&parameters.operator)?;
                let result = match parameters.action.as_str() {
                    "list" => {
                        #[derive(Deserialize)]
                        #[serde(deny_unknown_fields)]
                        struct Empty {}
                        let _: Empty = day2::json::decode(parameters.input_json.as_bytes())?;
                        serde_json::to_value(day2::owners::inspect(&runtime, &operator)?)?
                    }
                    "check" => {
                        #[derive(Deserialize)]
                        #[serde(deny_unknown_fields)]
                        struct Check {
                            actor: String,
                            permission: day2::owners::Permission,
                        }
                        let check: Check = day2::json::decode(parameters.input_json.as_bytes())?;
                        let allowed = day2::owners::check(
                            &runtime,
                            &operator,
                            &check.actor,
                            check.permission,
                        )?;
                        json!({"actor":check.actor,"permission":check.permission,"allowed":allowed})
                    }
                    "add" | "remove" => {
                        let change: day2::owners::Change =
                            day2::json::decode(parameters.input_json.as_bytes())?;
                        let operation = if parameters.action == "add" {
                            day2::owners::Operation::Add
                        } else {
                            day2::owners::Operation::Remove
                        };
                        let receipt =
                            day2::owners::change(&runtime, &operator, operation, &change)?;
                        json!({"owner":change.owner,"request_id":change.request_id,"expected":change.expected,"receipt":receipt,"desired_config_changed":false})
                    }
                    _ => anyhow::bail!("unknown_owner_operation"),
                };
                Ok(
                    json!({"protocol":1,"kind":"app-owners","scope":runtime.scope(),"app":parameters.app_name,"action":parameters.action,"mode":"local-operator-only","result":result}),
                )
            }
            "authority-inspect" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    instance: PathBuf,
                    app_name: String,
                }
                let parameters: Input = input(&request)?;
                let runtime =
                    day2::store::Runtime::load(&parameters.instance, &parameters.app_name)?;
                let db = rusqlite::Connection::open_with_flags(
                    runtime.db(),
                    rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
                )?;
                let active = if day2::authority_state::exists(&db)? {
                    Some(day2::authority_state::current(&db)?)
                } else {
                    None
                };
                Ok(json!({"scope":runtime.scope(),"active":active,"mode":"local-operator-only"}))
            }
            "authority-apply" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    instance: PathBuf,
                    app_name: String,
                    operator: String,
                    expected: String,
                    request_id: String,
                }
                let parameters: Input = input(&request)?;
                let runtime =
                    day2::store::Runtime::load(&parameters.instance, &parameters.app_name)?;
                let operator =
                    day2::authority_state::LocalOperator::assert_local(&parameters.operator)?;
                let expected = day2::json::decode(parameters.expected.as_bytes())?;
                let receipt = day2::authority_state::apply_desired(
                    &runtime,
                    &operator,
                    &parameters.request_id,
                    expected,
                )?;
                Ok(json!({"receipt":receipt,"mode":"local-operator-only"}))
            }
            "authority-activate" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    instance: PathBuf,
                    app_name: String,
                    target: PathBuf,
                    operator: String,
                    expected: String,
                    request_id: String,
                }
                let parameters: Input = input(&request)?;
                let runtime =
                    day2::store::Runtime::load(&parameters.instance, &parameters.app_name)?;
                let target = day2::artifact::LoadedArtifact::load(&parameters.target)?;
                let operator =
                    day2::authority_state::LocalOperator::assert_local(&parameters.operator)?;
                let expected = day2::json::decode(parameters.expected.as_bytes())?;
                let receipt = day2::migration::activate_checked(
                    &runtime,
                    &target,
                    &operator,
                    &expected,
                    &parameters.request_id,
                    &parameters.instance,
                )?;
                Ok(json!({"artifact":target.id(),"receipt":receipt,"mode":"local-operator-only"}))
            }
            "ui-lock" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    source: PathBuf,
                }
                let parameters: Input = input(&request)?;
                day2::build_dependencies::write_lock(&platform()?, &parameters.source)
            }
            "instance-extension-step" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    name: String,
                }
                let name = input::<Input>(&request)?.name;
                self.extension_session
                    .as_mut()
                    .context("instance extension session required")?
                    .step(&name)
            }
            "build-source" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    source: PathBuf,
                    // `platform check` runs its campaign as the build's required
                    // verification. Both are present or both are absent.
                    #[serde(default)]
                    seed: Option<String>,
                    #[serde(default)]
                    cases: Option<u64>,
                    // `day2 ci check` alone also runs the app's own tests.
                    #[serde(default)]
                    tests: bool,
                }
                let parameters: Input = input(&request)?;
                if let Some(session) = self.ci_session.as_ref() {
                    session.building(
                        &parameters.source,
                        parameters.seed.as_deref().unwrap_or_default(),
                        parameters.cases.unwrap_or_default(),
                        parameters.tests,
                    )?;
                }
                ensure!(
                    !parameters.tests || self.ci_session.is_some(),
                    "only day2 ci check runs a tested build"
                );
                let verification = match (parameters.seed, parameters.cases) {
                    (None, None) => None,
                    (Some(seed), Some(cases)) => {
                        ensure!(
                            seed.parse::<u64>().is_ok() && (1..=100).contains(&cases),
                            "build verification requires a U64 seed and 1..100 cases"
                        );
                        Some((seed, cases))
                    }
                    _ => anyhow::bail!("build verification requires both a seed and a case count"),
                };
                let root = platform()?;
                fs::create_dir_all(root.join("artifacts/operations"))?;
                let output = tempfile::Builder::new()
                    .prefix("build-")
                    .tempdir_in(root.join("artifacts/operations"))?
                    .keep();
                let receipt = output.join("build.json");
                if let Some(local) = self.local.as_mut() {
                    local.build_log(&output.join("build.log"))?;
                }
                let mut builder = Command::new(root.join("cli/xtask"));
                builder
                    .arg("build-receipt")
                    .arg(parameters.source.canonicalize()?)
                    .arg(&receipt);
                if let Some((seed, cases)) = &verification {
                    builder.arg(seed).arg(cases.to_string());
                }
                if parameters.tests {
                    builder.arg("tested");
                }
                if let Some(session) = &self.ci_session
                    && let Some(base) = session.native_base(&output.join("native-base"))?
                {
                    builder.arg(base);
                }
                // Required application verification scales with the operation and
                // obligation count, not with source size. A 26-operation app such as
                // People Ops exceeds ten minutes on a developer machine while still
                // succeeding, so the deadline bounds a hung tool rather than pacing a
                // legitimate build. It grows with a requested larger campaign: the
                // default two cases keep thirty minutes.
                let cases = verification.as_ref().map_or(2, |(_, cases)| *cases);
                let deadline = Duration::from_secs(1800 * cases.div_ceil(2));
                if let Some(local) = self.local.as_ref() {
                    process::run_cancellable(
                        &mut builder,
                        &root,
                        &output.join("build.log"),
                        deadline,
                        &local.cancelled(),
                    )?;
                } else {
                    process::run(&mut builder, &root, &output.join("build.log"), deadline)?;
                }
                let receipt: day2::development::BuildReceipt =
                    day2::json::decode(&fs::read(receipt)?)?;
                if let Some(session) = self.ci_session.as_mut() {
                    session.built(receipt.clone());
                }
                Ok(serde_json::to_value(receipt)?)
            }
            "dev-create" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    artifact: PathBuf,
                    output: String,
                    example: String,
                    seed: String,
                    count: u64,
                }
                let parameters: Input = input(&request)?;
                ensure!(
                    self.development.is_none(),
                    "one development instance per workflow"
                );
                let output = if parameters.output.is_empty() {
                    let root = platform()?.join("artifacts/operations");
                    fs::create_dir_all(&root)?;
                    tempfile::Builder::new()
                        .prefix("check-")
                        .tempdir_in(root)?
                        .keep()
                        .join("instance")
                } else {
                    PathBuf::from(parameters.output)
                };
                let runtime = day2::development::create(&parameters.artifact, &output, None)?;
                let example =
                    (!parameters.example.is_empty()).then_some(parameters.example.as_str());
                self.development = Some(day2::development::Campaign::new(
                    runtime,
                    example,
                    parameters.seed.parse()?,
                    parameters.count,
                    day2::development::CampaignTime::Local,
                )?);
                Ok(json!({}))
            }
            "dev-serve" => {
                let parameters = self
                    .development
                    .as_ref()
                    .context("seeded development instance required")?;
                ensure!(parameters.is_complete(), "development seeding incomplete");
                let parameters = &parameters.runtime;
                let runtime = day2::store::Runtime::load(parameters.instance_path(), "app")?;
                let instance = day2::artifact::Instance::load(parameters.instance_path())?;
                ensure!(
                    instance.installation == "localdev"
                        && instance.environment == "disposable"
                        && instance.control.is_none(),
                    "local server requires a disposable development instance"
                );
                tokio::runtime::Runtime::new()?.block_on(async move {
                let server = day2::web::LocalServer::bind(runtime.clone(), day2::development::ACTOR, 0).await?;
                println!("{}", json!({"origin":server.origin,"login_url":server.login_url,"instance":runtime.instance_path(),"mode":"local-development","stop":"Ctrl-C"}));
                server.serve(async { let _ = tokio::signal::ctrl_c().await; }).await
            })?;
                Ok(json!({"stopped":true}))
            }
            "instance-project" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    path: PathBuf,
                }
                projection::instance(&input::<Input>(&request)?.path)
            }
            "artifact-version" => Ok(json!({"version":day2::artifact::CURRENT_FORMAT})),
            "artifact-project" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    path: PathBuf,
                }
                projection::artifact(&input::<Input>(&request)?.path)
            }
            "backup-snapshot" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    instance: PathBuf,
                    app_name: String,
                    output: PathBuf,
                }
                let parameters: Input = input(&request)?;
                let manifest = backup::take(
                    &parameters.instance,
                    &parameters.app_name,
                    &parameters.output,
                )?;
                Ok(
                    json!({"backup":parameters.output.canonicalize()?,"scope":manifest.scope,"artifact":manifest.artifact,"database":manifest.database}),
                )
            }
            "backup-restore" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    backup: PathBuf,
                    output: PathBuf,
                }
                let parameters: Input = input(&request)?;
                Ok(
                    json!({"instance":backup::restore(&parameters.backup, &parameters.output)?,"activated":false}),
                )
            }
            "infra-settings" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    configuration: PathBuf,
                }
                infra::settings(&input::<Input>(&request)?.configuration)
            }
            "infra-prepare" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    configuration: PathBuf,
                    configuration_digest: String,
                    output: PathBuf,
                    graph: infra::Graph,
                }
                let parameters: Input = input(&request)?;
                ensure!(
                    self.infrastructure.is_none(),
                    "one infrastructure session per workflow"
                );
                self.infrastructure = Some(infra::Session::prepare(
                    &parameters.configuration,
                    &parameters.configuration_digest,
                    &parameters.graph,
                    &parameters.output,
                )?);
                Ok(json!({}))
            }
            "infra-command" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    operation: String,
                }
                self.infrastructure
                    .as_mut()
                    .context("infrastructure session required")?
                    .command(&input::<Input>(&request)?.operation)
            }
            "instance-roots-prepare" => {
                ensure!(
                    self.instance_session.is_none(),
                    "one instance session per workflow"
                );
                let mode = self.instance_mode.context(
                    "only day2 instance plan, apply or deploy starts an instance session",
                )?;
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    request: PathBuf,
                }
                let raw = input::<Input>(&request)?.request;
                if mode == instance_roots::Mode::Deploy {
                    self.deploy_session
                        .as_ref()
                        .context("deploy session required")?
                        .check_roots_request(&raw)?;
                }
                let session = instance_roots::Session::prepare(
                    &raw,
                    mode,
                    instance_roots::Effects::native()?,
                )?;
                let summary = session.summary();
                self.instance_session = Some(session);
                Ok(summary)
            }
            // A plan's or an apply's forge step, after the roots are prepared and before their credentials. The
            // roots session's mode fixes the forge's: a plan gets the read token and no write transport, an apply
            // the forge bot's token; a deploy has no forge step.
            "instance-forge-prepare" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {}
                input::<Input>(&request)?;
                let mode = match self.instance_mode {
                    Some(instance_roots::Mode::Plan) => instance_forge::Mode::Plan,
                    Some(instance_roots::Mode::Apply) => instance_forge::Mode::Apply,
                    _ => anyhow::bail!("only day2 instance plan or apply runs the forge step"),
                };
                let session = self
                    .instance_session
                    .as_mut()
                    .context("instance session required")?;
                session.forge_prepare(instance_forge::Effects::native(mode)?)
            }
            "instance-forge-step" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    name: String,
                }
                let name = input::<Input>(&request)?.name;
                self.instance_session
                    .as_mut()
                    .context("instance session required")?
                    .forge_step(&name)
            }
            "instance-roots-credentials" => self
                .instance_session
                .as_mut()
                .context("instance session required")?
                .credentials(),
            // The prepared roots again, for a deploy recipe's later steps: read only.
            "instance-roots-summary" => Ok(self
                .instance_session
                .as_ref()
                .context("instance session required")?
                .summary()),
            "instance-roots-operation" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    label: String,
                    operation: String,
                }
                let parameters: Input = input(&request)?;
                if let Some(deploy) = self.deploy_session.as_ref() {
                    deploy.check_roots_operation(&parameters.operation)?;
                }
                self.instance_session
                    .as_mut()
                    .context("instance session required")?
                    .operation(&parameters.label, &parameters.operation)
            }
            "instance-roots-receipt" => self
                .instance_session
                .as_ref()
                .context("instance session required")?
                .receipt(),
            "instance-release-prepare" => {
                ensure!(
                    self.release_session.is_none(),
                    "one release session per workflow"
                );
                let mode = self.release_mode.context(
                    "only day2 instance release publish or fetch starts a release session",
                )?;
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    request: PathBuf,
                }
                self.release_session = Some(instance_release::Session::prepare(
                    &input::<Input>(&request)?.request,
                    mode,
                    Box::new(instance_release::Native),
                    None,
                )?);
                Ok(json!({}))
            }
            "instance-release-image" | "instance-release-blob" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    name: String,
                }
                let name = input::<Input>(&request)?.name;
                let session = self
                    .release_session
                    .as_mut()
                    .context("release session required")?;
                if request.action == "instance-release-image" {
                    session.image(&name)
                } else {
                    session.blob(&name)
                }
            }
            "instance-release-manifest" => self
                .release_session
                .as_mut()
                .context("release session required")?
                .manifest(),
            "instance-release-operator" => self
                .release_session
                .as_mut()
                .context("release session required")?
                .operator(),
            "instance-source-prepare" => {
                ensure!(
                    self.source_session.is_none(),
                    "one source session per workflow"
                );
                let mode = self
                    .source_mode
                    .context("only day2 instance source starts a source session")?;
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    request: PathBuf,
                }
                self.source_session = Some(instance_source::Session::prepare(
                    &input::<Input>(&request)?.request,
                    mode,
                    instance_source::Effects::native()?,
                )?);
                Ok(json!({}))
            }
            "instance-source-step" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    name: String,
                }
                let name = input::<Input>(&request)?.name;
                // A retryable read reaches the CLI as exactly `retryable: <code>`.
                self.source_session
                    .as_mut()
                    .context("source session required")?
                    .step(&name)
                    .map_err(instance_source::reported)
            }
            "ci-check-prepare" => {
                ensure!(self.ci_session.is_none(), "one CI session per workflow");
                ensure!(self.ci_mode, "only day2 ci check starts a CI session");
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    request: PathBuf,
                }
                self.ci_session = Some(ci_check::Session::prepare(
                    &input::<Input>(&request)?.request,
                    &platform()?,
                )?);
                Ok(json!({}))
            }
            "ci-check-step" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    name: String,
                }
                let name = input::<Input>(&request)?.name;
                self.ci_session
                    .as_mut()
                    .context("CI session required")?
                    .step(&name)
            }
            "ci-fetch-prepare" => {
                ensure!(
                    self.fetch_session.is_none(),
                    "one CI fetch session per workflow"
                );
                ensure!(
                    self.fetch_mode,
                    "only day2 ci fetch starts a CI fetch session"
                );
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    request: PathBuf,
                }
                self.fetch_session = Some(ci_fetch::Session::prepare(
                    &input::<Input>(&request)?.request,
                    ci_fetch::Effects::native()?,
                )?);
                Ok(json!({}))
            }
            "ci-fetch-step" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    name: String,
                }
                let name = input::<Input>(&request)?.name;
                self.fetch_session
                    .as_mut()
                    .context("CI fetch session required")?
                    .step(&name)
            }
            "ci-reuse-prepare" => {
                ensure!(
                    self.reuse_session.is_none(),
                    "one CI reuse session per workflow"
                );
                ensure!(
                    self.reuse_mode,
                    "only day2 ci reuse starts a CI reuse session"
                );
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    request: PathBuf,
                }
                let session = ci_reuse::Session::prepare(
                    &input::<Input>(&request)?.request,
                    ci_reuse::Effects::native()?,
                )?;
                let plan = session.plan();
                self.reuse_session = Some(session);
                Ok(plan)
            }
            "ci-reuse-step" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    name: String,
                }
                let name = input::<Input>(&request)?.name;
                self.reuse_session
                    .as_mut()
                    .context("CI reuse session required")?
                    .step(&name)
            }
            "ci-store-prepare" => {
                ensure!(
                    self.store_session.is_none(),
                    "one CI store session per workflow"
                );
                ensure!(
                    self.store_mode,
                    "only day2 ci store starts a CI store session"
                );
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    request: PathBuf,
                }
                let session = ci_store::Session::prepare(
                    &input::<Input>(&request)?.request,
                    ci_store::Effects::native()?,
                )?;
                let plan = session.plan();
                self.store_session = Some(session);
                Ok(plan)
            }
            "ci-store-step" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    name: String,
                }
                let name = input::<Input>(&request)?.name;
                self.store_session
                    .as_mut()
                    .context("CI store session required")?
                    .step(&name)
            }
            "instance-ci-workflow-prepare" => {
                ensure!(
                    self.workflow_session.is_none(),
                    "one CI workflow session per workflow"
                );
                ensure!(
                    self.workflow_mode,
                    "only day2 instance ci-workflow starts a CI workflow session"
                );
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    request: PathBuf,
                }
                self.workflow_session = Some(ci_workflow::Session::prepare(
                    &input::<Input>(&request)?.request,
                    ci_workflow::Effects::native(),
                )?);
                Ok(json!({}))
            }
            "instance-ci-workflow-step" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    name: String,
                }
                let name = input::<Input>(&request)?.name;
                self.workflow_session
                    .as_mut()
                    .context("CI workflow session required")?
                    .step(&name)
            }
            "instance-candidate-prepare" => {
                ensure!(
                    self.candidate_session.is_none(),
                    "one candidate session per workflow"
                );
                let mode = self
                    .candidate_mode
                    .context("only day2 instance candidate starts a candidate session")?;
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    request: PathBuf,
                }
                self.candidate_session = Some(instance_candidate::Session::prepare(
                    &input::<Input>(&request)?.request,
                    mode,
                    instance_candidate::Effects::native(mode)?,
                )?);
                Ok(json!({}))
            }
            "instance-candidate-step" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    name: String,
                }
                let name = input::<Input>(&request)?.name;
                // A retryable forge read reaches the CLI as exactly `retryable: <code>`.
                self.candidate_session
                    .as_mut()
                    .context("candidate session required")?
                    .step(&name)
                    .map_err(instance_source::reported)
            }
            "instance-selection-read" | "instance-selection-blocked" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {}
                let _: Input = input(&request)?;
                let session = self
                    .selection_session
                    .as_mut()
                    .context("selection session required")?;
                if request.action == "instance-selection-read" {
                    session.read()
                } else {
                    session.blocked()
                }
            }
            "instance-deploy-prepare" => {
                ensure!(
                    self.instance_mode == Some(instance_roots::Mode::Deploy)
                        && self.deploy_session.is_none(),
                    "only day2 instance deploy starts one deploy session"
                );
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    request: PathBuf,
                }
                self.deploy_session = Some(instance_deploy::Session::prepare(
                    &input::<Input>(&request)?.request,
                    instance_deploy::Effects::native()?,
                )?);
                Ok(json!({}))
            }
            "instance-deploy-step" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    name: String,
                    detail: String,
                }
                let parameters: Input = input(&request)?;
                self.deploy_session
                    .as_mut()
                    .context("deploy session required")?
                    .step(
                        &parameters.name,
                        &day2::json::decode(parameters.detail.as_bytes())?,
                    )
            }
            "infra-receipt" => self
                .infrastructure
                .as_ref()
                .context("infrastructure session required")?
                .receipt(),
            "backup-verify" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    directory: PathBuf,
                }
                Ok(serde_json::to_value(backup::inspect(
                    &input::<Input>(&request)?.directory,
                )?)?)
            }
            "maintenance-open" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    operation: String,
                    request: PathBuf,
                }
                // A second session only follows an activation's restart.
                ensure!(
                    self.maintenance.is_none()
                        && self.maintenance_recovery.is_none()
                        && (self.maintenance_attempts == 0 || self.maintenance_restart.is_some()),
                    "one maintenance session per workflow"
                );
                let parameters: Input = input(&request)?;
                let interrupted = self
                    .maintenance_interrupt
                    .get_or_insert_with(maintenance::interrupt_flag)
                    .clone();
                let tools = maintenance::Tools::native(interrupted)?;
                let session =
                    maintenance::Session::open(&parameters.operation, &parameters.request, tools)?
                        .attempt(self.maintenance_attempts + 1)?;
                if let Some(digest) = self.maintenance_restart.take() {
                    ensure!(
                        parameters.operation == "activate" && session.request_digest() == digest,
                        "activation_restart_request_changed"
                    );
                }
                self.maintenance_attempts += 1;
                self.maintenance = Some(session);
                Ok(json!({}))
            }
            "maintenance-restart" => {
                let mut session = self
                    .maintenance
                    .take()
                    .context("maintenance session required")?;
                let restarted = session.restart()?;
                self.maintenance_restart = Some(session.request_digest().to_owned());
                Ok(restarted)
            }
            "maintenance-recovery-open" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    journal: PathBuf,
                }
                ensure!(
                    self.maintenance.is_none()
                        && self.maintenance_recovery.is_none()
                        && self.maintenance_attempts == 0,
                    "one maintenance session per workflow"
                );
                let parameters: Input = input(&request)?;
                self.maintenance_recovery = Some(maintenance::Recovery::open(
                    &parameters.journal,
                    maintenance::Tools::native(maintenance::interrupt_flag())?,
                )?);
                Ok(json!({}))
            }
            "maintenance-recovery-claim" => self
                .maintenance_recovery
                .as_mut()
                .context("recovery not open")?
                .claim(),
            "maintenance-recovery-cleanup" => self
                .maintenance_recovery
                .as_mut()
                .context("recovery not open")?
                .cleanup(),
            "maintenance-recovery-restore" => self
                .maintenance_recovery
                .as_mut()
                .context("recovery not open")?
                .restore(),
            "maintenance-artifacts" => self.maintenance()?.artifacts(),
            "maintenance-begin-preparation" => self.maintenance()?.begin_preparation(),
            "maintenance-operation-claim" => self.maintenance()?.claim_operation(),
            "maintenance-online-prepared" => self.maintenance()?.online_prepared(),
            "maintenance-rehearsal-copy" => self.maintenance()?.prepare_rehearsal(),
            "maintenance-checkpoint-discard" => self.maintenance()?.checkpoint_discard(),
            "maintenance-checkpoint-wait" => self.maintenance()?.checkpoint_wait(),
            "maintenance-stop" => self.maintenance()?.stop(),
            "maintenance-measure" => self.maintenance()?.measure(),
            "maintenance-pod" => self.maintenance()?.start_pod(),
            "maintenance-verify-preparation" => self.maintenance()?.verify_preparation(),
            "maintenance-workflow" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    workflow: String,
                }
                let name = input::<Input>(&request)?.workflow;
                self.maintenance()?.workflow(&name)
            }
            "maintenance-copy-backup" => self.maintenance()?.copy_backup(),
            "maintenance-migration" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    step: String,
                }
                let step = input::<Input>(&request)?.step;
                self.maintenance()?.migration(&step)
            }
            "maintenance-admission" => self.maintenance()?.admission(),
            "maintenance-store-admission" => self.maintenance()?.store_admission(),
            "maintenance-rollout-resume" => self.maintenance()?.rollout_resume(),
            "maintenance-offsite-backup" => self.maintenance()?.offsite_backup(),
            "maintenance-rollout" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    step: String,
                }
                let step = input::<Input>(&request)?.step;
                self.maintenance()?.rollout(&step)
            }
            "maintenance-runtime-rollout" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    step: String,
                }
                self.maintenance()?
                    .runtime_rollout(&input::<Input>(&request)?.step)
            }
            "maintenance-confirm" => self.maintenance()?.confirm(),
            "maintenance-fence" => self.maintenance()?.fence(),
            "maintenance-mark-activated" => self.maintenance()?.mark_activated(),
            "maintenance-finish" => self.maintenance()?.finish(),
            _ => anyhow::bail!("unknown private platform capability"),
        }
    }
}

/// The candidate command a host action starts: `instance-candidate-<mode>`.
fn candidate_mode(action: &str) -> Option<instance_candidate::Mode> {
    action
        .strip_prefix("instance-candidate-")
        .and_then(instance_candidate::Mode::from_name)
}

/// The extension command a host action starts: `instance-extension-<mode>`.
fn extension_mode(action: &str) -> Option<chrome_extension::Mode> {
    action
        .strip_prefix("instance-extension-")
        .and_then(chrome_extension::Mode::from_name)
}

/// The source command a host action starts: `instance-source-<mode>`.
fn source_mode(action: &str) -> Option<instance_source::Mode> {
    action
        .strip_prefix("instance-source-")
        .and_then(instance_source::Mode::from_name)
}

fn run(request: Request) -> Result<Value> {
    ensure!(
        request.protocol == 1 && request.input.len() <= 65_536,
        "unsupported host protocol or input size"
    );
    let mut operations = Operations {
        development: None,
        infrastructure: None,
        instance_mode: None,
        instance_session: None,
        release_mode: None,
        release_session: None,
        source_mode: None,
        source_session: None,
        candidate_mode: None,
        candidate_session: None,
        deploy_session: None,
        selection_session: None,
        extension_session: None,
        ci_mode: false,
        ci_session: None,
        fetch_mode: false,
        fetch_session: None,
        reuse_mode: false,
        reuse_session: None,
        store_mode: false,
        store_session: None,
        workflow_mode: false,
        workflow_session: None,
        local: None,
        maintenance: None,
        maintenance_recovery: None,
        maintenance_interrupt: None,
        maintenance_attempts: 0,
        maintenance_restart: None,
    };
    if ![
        "workflow",
        "local-session",
        "instance-plan",
        "instance-apply",
        "instance-deploy",
        "instance-selection",
        "instance-release-publish",
        "instance-release-fetch",
        "ci-check",
        "ci-fetch",
        "ci-reuse",
        "ci-store",
        "instance-ci-workflow",
    ]
    .contains(&request.action.as_str())
        && source_mode(&request.action).is_none()
        && candidate_mode(&request.action).is_none()
        && extension_mode(&request.action).is_none()
    {
        ensure!(
            ["instance-project", "artifact-project", "artifact-version"]
                .contains(&request.action.as_str()),
            "operation requires a Roc workflow supervisor"
        );
        return operations.effect(request);
    }
    let arguments: Vec<String> = if let Some(mode) = match request.action.as_str() {
        "instance-plan" => Some(instance_roots::Mode::Plan),
        "instance-apply" => Some(instance_roots::Mode::Apply),
        _ => None,
    } {
        // `day2 instance plan|apply` only: their recipes have no `day2 platform`
        // entry. The action fixes the session's mode; the request comes from the
        // CLI and the instance adapter validates it again, so it grants nothing
        // the request could otherwise widen.
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Input {
            request: PathBuf,
        }
        let input: Input = input(&request)?;
        operations.instance_mode = Some(mode);
        vec![
            format!("instance-{}-session", mode.name()),
            input
                .request
                .to_str()
                .context("instance request path must be UTF-8")?
                .to_owned(),
        ]
    } else if let Some(mode) = match request.action.as_str() {
        "instance-release-publish" => Some(instance_release::Mode::Publish),
        "instance-release-fetch" => Some(instance_release::Mode::Fetch),
        _ => None,
    } {
        // `day2 instance release publish|fetch` only, as for plan and apply: the
        // action fixes the session's mode and the adapter validates the request.
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Input {
            request: PathBuf,
        }
        let input: Input = input(&request)?;
        operations.release_mode = Some(mode);
        vec![
            format!("instance-release-{}-session", mode.name()),
            input
                .request
                .to_str()
                .context("release request path must be UTF-8")?
                .to_owned(),
        ]
    } else if let Some(mode) = source_mode(&request.action) {
        // `day2 instance source <mode>` only, as for release: the action fixes
        // the session's mode and the adapter validates the request.
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Input {
            request: PathBuf,
        }
        let input: Input = input(&request)?;
        operations.source_mode = Some(mode);
        vec![
            format!("instance-source-{}-session", mode.name()),
            input
                .request
                .to_str()
                .context("source request path must be UTF-8")?
                .to_owned(),
        ]
    } else if let Some(mode) = candidate_mode(&request.action) {
        // `day2 instance candidate <mode>` only, as for source: the action fixes
        // the session's mode and the adapter validates the request.
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Input {
            request: PathBuf,
        }
        let input: Input = input(&request)?;
        operations.candidate_mode = Some(mode);
        vec![
            format!("instance-candidate-{}-session", mode.name()),
            input
                .request
                .to_str()
                .context("candidate request path must be UTF-8")?
                .to_owned(),
        ]
    } else if request.action == "instance-deploy" {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Input {
            request: String,
            roots: String,
        }
        let input: Input = input(&request)?;
        operations.instance_mode = Some(instance_roots::Mode::Deploy);
        vec!["instance-deploy-session".into(), input.request, input.roots]
    } else if let Some(mode) = extension_mode(&request.action) {
        // `day2 instance extension <mode>` only: the action fixes the mode and
        // the session validates the request, including the pin, which the
        // recipe never names.
        operations.extension_session =
            Some(chrome_extension::Session::new(mode, input(&request)?)?);
        vec!["instance-extension-session".into(), mode.name().into()]
    } else if request.action == "instance-selection" {
        operations.selection_session = Some(instance_selection::Session::new(
            input(&request)?,
            Box::new(instance_candidate::tools::Gcloud::native()),
        )?);
        vec!["instance-selection-session".into()]
    } else if request.action == "ci-check" {
        // `day2 ci check` only, as for the instance commands: the action
        // starts the session and the adapter validates the request.
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Input {
            request: PathBuf,
        }
        let input: Input = input(&request)?;
        operations.ci_mode = true;
        vec![
            "ci-check-session".to_owned(),
            input
                .request
                .to_str()
                .context("CI check request path must be UTF-8")?
                .to_owned(),
        ]
    } else if request.action == "ci-fetch" {
        // `day2 ci fetch` only, as for ci check.
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Input {
            request: PathBuf,
        }
        let input: Input = input(&request)?;
        operations.fetch_mode = true;
        vec![
            "ci-fetch-session".to_owned(),
            input
                .request
                .to_str()
                .context("CI fetch request path must be UTF-8")?
                .to_owned(),
        ]
    } else if request.action == "ci-reuse" {
        // `day2 ci reuse` only, as for ci check.
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Input {
            request: PathBuf,
        }
        let input: Input = input(&request)?;
        operations.reuse_mode = true;
        vec![
            "ci-reuse-session".to_owned(),
            input
                .request
                .to_str()
                .context("CI reuse request path must be UTF-8")?
                .to_owned(),
        ]
    } else if request.action == "ci-store" {
        // `day2 ci store` only, as for ci check.
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Input {
            request: PathBuf,
        }
        let input: Input = input(&request)?;
        operations.store_mode = true;
        vec![
            "ci-store-session".to_owned(),
            input
                .request
                .to_str()
                .context("CI store request path must be UTF-8")?
                .to_owned(),
        ]
    } else if request.action == "instance-ci-workflow" {
        // `day2 instance ci-workflow` only, as for the other instance commands.
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Input {
            request: PathBuf,
        }
        let input: Input = input(&request)?;
        operations.workflow_mode = true;
        vec![
            "instance-ci-workflow-session".to_owned(),
            input
                .request
                .to_str()
                .context("CI workflow request path must be UTF-8")?
                .to_owned(),
        ]
    } else if request.action == "local-session" {
        let mut local = local_dev::Session::resolve(&platform()?, input(&request)?)?;
        local.detach_output();
        let raw = serde_json::to_string(&local.options)?;
        operations.local = Some(local);
        vec!["local-dev-session".into(), raw]
    } else {
        let input: Vec<String> = input(&request)?;
        ensure!(input.len() <= 128, "workflow argument budget");
        let mut arguments = vec!["platform".to_string()];
        arguments.extend(input);
        arguments
    };
    let interactive = arguments
        .first()
        .is_some_and(|arg| arg == "local-dev-session")
        || arguments.get(1).is_some_and(|arg| arg == "local-dev")
        || arguments.get(1).is_some_and(|arg| arg == "authority")
            && arguments.get(2).is_some_and(|arg| arg == "admin")
        // Maintenance reports progress and waits for the operator's confirmation.
        || arguments.get(1).is_some_and(|arg| arg == "maintain");
    let args: Vec<_> = arguments.iter().map(String::as_str).collect();
    let runner = day2::automation::checked_runner(
        &std::env::current_exe()?.with_file_name("day2-workflows"),
    )?;
    let effect = |request: day2::automation::Request| {
        operations.effect(Request {
            protocol: request.protocol,
            action: request.action,
            input: request.input,
        })
    };
    let result = if interactive {
        day2::automation::run_interactive(&runner, &args, effect)
    } else {
        day2::automation::run(&runner, &args, effect)
    };
    if let (Err(error), Some(local)) = (&result, &operations.local) {
        local.failed(error);
    }
    if let Some(campaign) = operations.development.as_mut() {
        campaign.persist(result.as_ref().err().map(|error| format!("{error:#}")))?;
    }
    result
}

fn main() {
    let mut streaming = false;
    let outcome = (|| -> Result<Value> {
        let mut args = std::env::args().skip(1);
        let raw = args
            .next()
            .context("one private JSON request is required")?;
        ensure!(
            raw.len() <= 131_072 && args.next().is_none(),
            "private request count or size"
        );
        let request: Request = day2::json::decode(raw.as_bytes())?;
        streaming = request.action == "local-session";
        if request.action == "workflow" {
            let args = input::<Vec<String>>(&request)?;
            streaming = args.first().is_some_and(|value| value == "local-dev")
                || args.first().is_some_and(|value| value == "authority")
                    && args.get(1).is_some_and(|value| value == "admin")
                || args.first().is_some_and(|value| value == "maintain");
        }
        run(request)
    })();
    let failed = outcome.is_err();
    let response = match outcome {
        Ok(value) => json!({"protocol":1,"ok":true,"result":value.to_string(),"error":""}),
        Err(error) => json!({"protocol":1,"ok":false,"result":"","error":format!("{error:#}")}),
    };
    if streaming {
        if failed {
            eprintln!(
                "{}",
                response["error"]
                    .as_str()
                    .unwrap_or("local development failed")
            );
        } else {
            println!("{}", response["result"].as_str().unwrap_or("{}"));
        }
    } else {
        println!("{response}");
    }
    if streaming && failed {
        std::process::exit(1);
    }
}
