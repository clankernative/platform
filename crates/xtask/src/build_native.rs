//! Native compiler capabilities. Build.roc owns their order; this adapter owns
//! pinned toolchains, admission, checked codecs and artifact publication.
use super::*;
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};

/// The required application verification that runs before a build selects its
/// artifact. `platform check` supplies its own seed and case count here, so its
/// campaign is the build's verification rather than a second campaign afterwards.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct VerificationProfile {
    seed: u64,
    cases: u64,
    /// `day2 ci check` also runs the top-level `expect`s of every captured app module, imported or not, on
    /// the checked stage, through Build.roc's tested recipe.
    tests: bool,
}

impl VerificationProfile {
    /// Every build verifies at least this many cases per obligation.
    const MINIMUM_CASES: u64 = 2;

    pub(crate) fn requested(seed: u64, cases: u64) -> Result<Self> {
        ensure!(
            (1..=100).contains(&cases),
            "verification requires 1..100 cases per obligation"
        );
        Ok(Self {
            seed,
            cases: cases.max(Self::MINIMUM_CASES),
            tests: false,
        })
    }

    /// The same profile, whose build also runs the app's own tests.
    pub(crate) fn tested(self) -> Self {
        Self {
            tests: true,
            ..self
        }
    }
}

/// How long each compiler subprocess may run, and how much the build verifies.
#[derive(Clone, Copy)]
pub(crate) struct BuildCampaign<'a> {
    pub(crate) budget: BuildCampaignBudget,
    pub(crate) verification: VerificationProfile,
    pub(crate) native_base: Option<&'a Path>,
}

impl Default for VerificationProfile {
    fn default() -> Self {
        Self {
            seed: day2::development::DEFAULT_SEED,
            cases: Self::MINIMUM_CASES,
            tests: false,
        }
    }
}

/// What a build's required verification proved, without its traces, recorded
/// when it passes and before selection decides where the artifact lives.
struct VerificationSummary {
    artifact: String,
    seed: String,
    examples: usize,
    generated: usize,
    checks: Vec<String>,
}

impl VerificationSummary {
    fn of(evidence: &day2::development::Evidence) -> Self {
        Self {
            artifact: evidence.artifact.clone(),
            seed: evidence.seed.clone(),
            examples: evidence.examples,
            generated: evidence.generated,
            checks: evidence.checks.clone(),
        }
    }

    /// The receipt for the selected artifact, whose verification.json holds the
    /// evidence this summarizes.
    fn selected(self, artifact: PathBuf, native_reused: bool) -> day2::development::BuildReceipt {
        day2::development::BuildReceipt {
            verification: day2::development::BuildVerification {
                artifact: self.artifact,
                seed: self.seed,
                examples: self.examples,
                generated: self.generated,
                checks: self.checks,
                evidence: artifact.join("verification.json"),
            },
            artifact,
            native_reused,
        }
    }
}

/// The generated `roc test` entry of a tested build; a module file name always
/// starts with its capitalized declaration, so it cannot collide.
pub(crate) const TEST_ENTRY: &str = "day2-tests.roc";

struct Prepared {
    roc: PathBuf,
    rust_glue: &'static str,
    pin: Value,
    target: native_toolchain::Target,
    stage: PathBuf,
    hashes: BTreeMap<String, String>,
    assets: day2_assets::Catalog,
    web_resources: day2::web_resources::Catalog,
    public_downloads: day2::public_downloads::Catalog,
    prototype: Option<day2::prototype::Page>,
    templates: day2::web_templates::Catalog,
    namespace: String,
    projection: day2::registry::Projection,
    shape: Option<day2::registry::AppShape>,
    platform_hashes: BTreeMap<String, String>,
    inference_sources: BTreeMap<String, String>,
    imports: Option<day2::instance_catalog::ImportedContracts>,
    import_fixtures: Vec<day2::development::ImportedQueryFixture>,
}

struct Bound {
    checked_types: Vec<u8>,
    schema: Schema,
    identities: day2::identity::Registry,
    outputs: day2::output_schema::Catalog,
    declarations: day2::registry::Catalog,
    connections: Vec<day2::connection_declaration::ConnectionDeclaration>,
    credentials: Vec<day2::credential_declaration::FamilyDeclaration>,
    credential_manifest: Vec<day2::credential_authority::ManifestFamily>,
}

fn prepare(
    root: &Path,
    app: &Path,
    overrides: Option<&Path>,
    import_context: Option<&BuildImportContext>,
) -> Result<Prepared> {
    let platform_hashes = platform_sources(root)?;
    let native_pin = native_toolchain::load(root)?;
    let roc = native_pin.verified_compiler(root)?;
    let rust_glue = native_pin.rust_glue_path();
    let target = native_pin.target;
    let pin = native_pin.value;
    let stage = root.join("artifacts/build");
    if stage.exists() {
        fs::remove_dir_all(&stage)?;
    }
    fs::create_dir_all(stage.join("sdk"))?;
    let mut hashes = BTreeMap::new();
    hashes.insert("compiler/roc".into(), digest(&fs::read(&roc)?));
    hashes.insert(
        target.pin_path().to_owned(),
        digest(&fs::read(root.join(target.pin_path()))?),
    );
    let captured = stage.join("sources/app");
    snapshot(app, &captured, &mut hashes, "app")?;
    if let Some(overrides) = overrides {
        snapshot(overrides, &captured, &mut hashes, "app")?;
    }
    let prototype = day2::prototype::capture(&captured, &hashes)?;
    ui_assembly::expand(root, &captured, &mut hashes)?;
    let modules = day2::app_sources::stage(&captured, &stage.join("app"))?;
    fs::write(
        stage.join("app-modules.json"),
        serde_json::to_vec_pretty(&modules)?,
    )?;
    fs::copy(
        captured.join(day2::identity::REGISTRY_FILE),
        stage.join("app").join(day2::identity::REGISTRY_FILE),
    )?;
    let namespace =
        day2::app_inference::namespace(&fs::read_to_string(stage.join("app/App.roc"))?)?;
    let projection =
        day2::registry::Projection::declared(&fs::read_to_string(stage.join("app/App.roc"))?)?;
    let mut import_fixtures = Vec::new();
    let imports = if let Some(context) = import_context {
        let metadata = fs::symlink_metadata(&context.lock)?;
        ensure!(
            metadata.file_type().is_file() && metadata.len() <= 1_048_576,
            "invalid import lock file"
        );
        let lock: day2::instance_catalog::ImportLock =
            day2::json::decode(&fs::read(&context.lock)?)?;
        ensure!(
            !lock.apps.contains_key(&namespace),
            "app cannot import its own exported contract"
        );
        let catalog =
            day2::instance_catalog::CandidateCatalog::from_instance_file(&context.instance)?;
        let imports =
            day2::instance_catalog::ImportedContracts::from_resolved(catalog.resolve(&lock)?)?;
        import_fixtures = day2::development::imported_query_fixtures(&context.instance, &imports)?;
        fs::write(
            stage.join("app").join(day2::import_codegen::MODULE),
            day2::import_codegen::module(&imports)?,
        )?;
        Some(imports)
    } else {
        None
    };
    fs::write(
        stage.join("app/AppIdentity.roc"),
        day2::app_inference::identity_module(&namespace)?,
    )?;
    fs::write(
        stage.join("app/SchemaSource.roc"),
        day2::app_inference::staged_schema_source(&stage.join("app"), &modules)?,
    )?;
    let assets = day2_assets::package(&captured.join("assets"), &stage)?;
    let web_resources = day2::web_resources::package(&captured.join("ui"), &stage)?;
    let public_downloads = day2::public_downloads::package(
        &captured.join(day2::public_downloads::SOURCE_DIRECTORY),
        &stage,
    )?;
    let templates = day2::web_templates::package(&captured.join("ui"), &stage)?;
    fs::write(
        stage.join("app/Assets.roc"),
        day2_assets::roc_module(&assets)?,
    )?;
    hashes.extend(day2::sdk::stage(&root.join("sdk"), &stage.join("sdk"))?);
    let inference_sources = ["Path.roc", "Read.roc", "Write.roc"]
        .into_iter()
        .map(|name| {
            Ok((
                name.to_owned(),
                fs::read_to_string(stage.join("sdk").join(name))?,
            ))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    fs::write(
        stage.join("sdk/Template.roc"),
        day2::web_templates::roc_sdk_module(&templates)?,
    )?;
    fs::write(
        stage.join("app/Templates.roc"),
        day2::web_templates::roc_module(&templates)?,
    )?;
    fs::copy(
        root.join("tools/schema-platform.roc"),
        stage.join("app/schema-platform.roc"),
    )?;
    Ok(Prepared {
        roc,
        rust_glue,
        pin,
        target,
        stage,
        hashes,
        assets,
        web_resources,
        public_downloads,
        prototype,
        templates,
        namespace,
        projection,
        shape: None,
        platform_hashes,
        inference_sources,
        imports,
        import_fixtures,
    })
}

fn data(_app: &Path, _isolated_job: Option<&Path>, prepared: &mut Prepared) -> Result<Bound> {
    let stage = &prepared.stage;
    let hashes = &mut prepared.hashes;
    let checked_types = fs::read(stage.join("checked-types.json"))?;
    let mut schema = Schema::from_checked_types(&checked_types)?;
    let identities = day2::identity::prepare(&stage.join("app"), &schema, true)?;
    let registry_bytes = fs::read(stage.join("app").join(day2::identity::REGISTRY_FILE))?;
    fs::write(
        stage.join("app").join(day2::identity::REGISTRY_FILE),
        &registry_bytes,
    )?;
    hashes.insert(
        format!("app/{}", day2::identity::REGISTRY_FILE),
        digest(&registry_bytes),
    );
    schema.bind_identities(&identities)?;
    let mut outputs = day2::output_schema::from_checked_types(&checked_types)?;
    for output in outputs.values_mut() {
        output.shape.bind_identities(&schema)?;
    }
    fs::write(stage.join("app/Data.roc"), schema.data_module()?)?;
    fs::write(
        stage.join("app/Domains.roc"),
        day2::domain::module(&schema, false)?,
    )?;
    fs::write(stage.join("app/Inputs.roc"), schema.inputs_module()?)?;
    fs::write(
        stage.join("app/Outputs.roc"),
        day2::output_schema::roc_module(&outputs)?,
    )?;
    let sources = hashes
        .keys()
        .filter(|path| path.starts_with("app/") && path.ends_with(".roc"))
        .map(|path| fs::read_to_string(stage.join("sources").join(path)))
        .collect::<std::io::Result<Vec<_>>>()?;
    for (name, source) in day2::app_inference::provisional_modules(&sources)? {
        fs::write(stage.join("app").join(name), source)?;
    }
    fs::write(stage.join("sdk/types.roc"), day2::sdk::reflection_package())?;
    for (name, source) in &prepared.inference_sources {
        fs::write(
            stage.join("sdk").join(name),
            day2::app_inference::provisional_sdk(name, source)?,
        )?;
    }
    fs::write(
        stage.join("app/app-platform.roc"),
        day2::registry::app_platform_for(None, prepared.projection),
    )?;
    Ok(Bound {
        checked_types,
        schema,
        identities,
        outputs,
        declarations: day2::registry::Catalog::default(),
        connections: Vec::new(),
        credentials: Vec::new(),
        credential_manifest: Vec::new(),
    })
}

fn checked_app(prepared: &Prepared, bound: &Bound) -> Result<(Vec<u8>, day2::registry::Catalog)> {
    let checked = fs::read(prepared.stage.join("checked-types.json"))?;
    let mut schema = Schema::from_checked_types(&checked)?;
    schema.bind_identities(&bound.identities)?;
    let mut outputs = day2::output_schema::from_checked_types(&checked)?;
    for output in outputs.values_mut() {
        output.shape.bind_identities(&schema)?;
    }
    ensure!(
        schema.models == bound.schema.models
            && schema.foreign_keys == bound.schema.foreign_keys
            && schema.domains == bound.schema.domains,
        "app reflection changed storage and domain definitions"
    );
    if bound.declarations.unified {
        ensure!(
            schema == bound.schema && outputs == bound.outputs,
            "final app reflection changed codec contracts"
        );
    }
    ensure!(
        Some(day2::registry::AppShape::from_checked_types(&checked)?) == prepared.shape,
        "App.definition changed during inference"
    );
    let catalog = day2::registry::from_checked_types(&checked)?;
    Ok((checked, catalog))
}

fn bind_codecs(prepared: &Prepared, bound: &mut Bound) -> Result<day2::registry::Catalog> {
    let (checked, catalog) = checked_app(prepared, bound)?;
    bound.checked_types = checked;
    bound.schema = Schema::from_checked_types(&bound.checked_types)?;
    bound.schema.bind_identities(&bound.identities)?;
    bound.outputs = day2::output_schema::from_checked_types(&bound.checked_types)?;
    for output in bound.outputs.values_mut() {
        output.shape.bind_identities(&bound.schema)?;
    }
    let stage = &prepared.stage;
    fs::write(stage.join("app/Inputs.roc"), bound.schema.inputs_module()?)?;
    fs::write(
        stage.join("app/Outputs.roc"),
        day2::output_schema::roc_module(&bound.outputs)?,
    )?;
    Ok(catalog)
}

fn bind(root: &Path, prepared: &mut Prepared, bound: &mut Bound) -> Result<()> {
    bound.declarations = bind_codecs(prepared, bound)?;
    let stage = &prepared.stage;
    for (name, source) in &prepared.inference_sources {
        fs::write(stage.join("sdk").join(name), source)?;
    }
    fs::write(
        stage.join("registry.json"),
        serde_json::to_vec(&bound.declarations)?,
    )?;
    for (name, source) in bound.declarations.modules(
        &bound.schema,
        &bound.outputs,
        &bound.connections,
        &bound.credential_manifest,
        false,
    )? {
        fs::write(stage.join("app").join(name), source)?;
    }
    fs::write(stage.join("sdk/main.roc"), day2::sdk::app_platform())?;
    fs::write(
        stage.join("app/main.roc"),
        day2::registry::entrypoint(false),
    )?;
    let admission = root.join("artifacts/admission");
    if admission.exists() {
        fs::remove_dir_all(&admission)?;
    }
    day2::admission::prepare(
        stage,
        &admission,
        &bound.schema,
        &bound.outputs,
        &prepared.assets,
        prepared.imports.as_ref(),
    )?;
    Ok(())
}

fn publish(root: &Path, prepared: &mut Prepared, bound: &Bound) -> Result<PathBuf> {
    let Prepared {
        stage,
        hashes,
        assets,
        web_resources,
        public_downloads,
        templates,
        pin,
        imports,
        ..
    } = prepared;
    let Bound {
        checked_types,
        schema,
        identities,
        outputs,
        declarations,
        connections,
        credentials,
        credential_manifest,
    } = bound;
    let mut worker = Worker::start(&stage.join("worker"))?;
    let raw_manifest = worker.exchange(b"manifest")?;
    fs::write(stage.join("manifest.json"), &raw_manifest)?;
    let manifest: Manifest = serde_json::from_slice(&raw_manifest)?;
    if hashes.contains_key(day2::private_images::SOURCE_KEY) {
        let image_manifest = stage.join("sources").join(day2::private_images::SOURCE_KEY);
        day2::private_images::validate_manifest(
            &day2_assets::read_regular(&image_manifest, day2::private_images::MANIFEST_BYTES)?,
            &manifest.pages,
        )?;
    }
    ensure!(
        manifest.namespace == prepared.namespace,
        "App.definition namespace differs from its static literal"
    );
    let mut names = std::collections::BTreeSet::new();
    for operation in &manifest.operations {
        ensure!(names.insert(&operation.name), "duplicate operation");
        ensure!(
            operation.name.len() <= 80
                && operation
                    .name
                    .split('.')
                    .all(|part| day2_contracts::names::identifier(part).is_ok()),
            "invalid operation name"
        );
        ensure!(
            ["command", "query"].contains(&operation.kind.as_str()),
            "unsupported operation kind"
        );
        ensure!(
            schema.inputs.contains_key(&operation.input_type),
            "missing checked input contract"
        );
    }
    day2::properties::validate_catalog(&manifest.properties)?;
    let app_contract = day2::app_contract::decode(&worker.exchange(b"app-contract")?)?;
    let worker_digest = digest(&fs::read(stage.join("worker"))?);
    let schema_digest = schema.hash()?;
    let platform_hashes = platform_sources(root)?;
    ensure!(
        platform_hashes == prepared.platform_hashes,
        "platform inputs changed during build; rebuild from one stable snapshot"
    );
    hashes.extend(platform_hashes);
    let mut artifact = serde_json::json!({
        "format": day2::artifact::CURRENT_FORMAT, "identities": identities, "namespace": manifest.namespace, "declarations": declarations,
        "checked_types_digest": digest(checked_types),
        "roc_version": pin["roc_version"], "worker_digest": worker_digest,
        "schema_digest": schema_digest, "schema": schema, "operations": manifest.operations,
        "properties": manifest.properties,
        "verification_limits": day2::artifact::VerificationLimits::QUALIFIED,
        "pages": manifest.pages,
        "schedules": manifest.schedules,
        "ingress": manifest.ingress,
        "redirects": manifest.redirects,
        "assets": assets,
        "web_resources": web_resources,
        "public_downloads": public_downloads,
        "outputs": outputs,
        "templates": templates,
        "app_contract": app_contract,
        "sources": &*hashes, "admission": "local-spike-only",
    });
    if let Some(prototype) = &prepared.prototype {
        artifact["prototype"] = serde_json::to_value(prototype)?;
    }
    let checked: day2::artifact::Artifact = serde_json::from_value(artifact.clone())?;
    let final_credentials =
        day2::credential_declaration::decode(&worker.exchange(b"credential-contract")?, &checked)?;
    ensure!(
        final_credentials == *credentials,
        "credential requirements changed after SDK binding"
    );
    if !credentials.is_empty() {
        artifact["credential_declarations"] = serde_json::to_value(credentials)?;
    }
    let with_declarations: day2::artifact::Artifact = serde_json::from_value(artifact.clone())?;
    let final_manifest = day2::credential_authority::manifest(&with_declarations)?;
    ensure!(
        final_manifest == *credential_manifest,
        "credential authority changed after SDK binding"
    );
    if !final_manifest.is_empty() {
        artifact["credential_manifest"] = serde_json::to_value(final_manifest)?;
    }
    let final_connections =
        day2::connection_declaration::decode(&worker.exchange(b"connection-contract")?, &checked)?;
    ensure!(
        final_connections == *connections,
        "connection requirements changed after SDK binding"
    );
    if !connections.is_empty() {
        artifact["connection_declarations"] = serde_json::to_value(connections)?;
    }
    artifact["export_manifest"] = serde_json::to_value(
        day2::operation_contract::Manifest::from_checked_artifact(&checked)?,
    )?;
    if let Some(imports) = imports {
        artifact["imports"] = serde_json::to_value(imports)?;
    }
    publish_contract(
        root,
        stage,
        hashes,
        assets,
        web_resources,
        templates,
        schema,
        artifact,
    )
}

pub(super) fn platform_sources(root: &Path) -> Result<BTreeMap<String, String>> {
    let mut hashes = BTreeMap::new();
    for path in [
        "Cargo.toml",
        "Cargo.lock",
        ".bazelrc",
        ".bazelversion",
        "BUILD.bazel",
        "MODULE.bazel",
        "MODULE.bazel.lock",
        "architecture-rules.json",
        "architecture-boundaries.json",
        "architecture-proofs.json",
        "architecture/clippy.toml",
        "rust-toolchain.toml",
        "toolchain.json",
        ".dockerignore",
        "build-dependencies/clanker-ui.json",
    ] {
        hashes.insert(path.to_string(), digest(&fs::read(root.join(path))?));
    }
    for directory in [
        "crates",
        "build/bazel",
        "tools",
        "vendor",
        "assets",
        "ops",
        "infra",
        "deploy",
        "toolchains",
    ] {
        hash_tree(root, &root.join(directory), &mut hashes)?;
    }
    Ok(hashes)
}

/// Re-capture through the ordinary build adapter before selecting a cached fixture.
/// The complete platform recipe and its runtime campaigns still run on this checkout.
pub(super) fn admit_cached_fixture(
    root: &Path,
    app: &Path,
    overrides: Option<&Path>,
    imports: Option<&BuildImportContext>,
    directory: &Path,
) -> Result<()> {
    let mut prepared = prepare(root, app, overrides, imports)?;
    let loaded = day2::artifact::LoadedArtifact::load(directory)?;
    loaded.require_current_api()?;
    native_toolchain::verify_executable_target(
        prepared.target,
        loaded.materialize_worker()?.as_ref(),
    )?;
    let contract = loaded.contract();
    ensure!(
        contract.namespace == prepared.namespace && contract.imports == prepared.imports,
        "cached fixture namespace or consumed import contract changed"
    );
    // Build.data allocates identities against these same retained checked types.
    // Re-derive that ledger instead of trusting the cache's original input index.
    let schema = Schema::from_checked_types(&fs::read(directory.join("checked-types.json"))?)?;
    let identities = day2::identity::prepare(&prepared.stage.join("app"), &schema, true)?;
    ensure!(
        serde_json::to_value(&identities)? == serde_json::to_value(&contract.identities)?,
        "cached fixture identity ledger changed"
    );
    prepared.hashes.insert(
        format!("app/{}", day2::identity::REGISTRY_FILE),
        digest(&fs::read(
            prepared
                .stage
                .join("app")
                .join(day2::identity::REGISTRY_FILE),
        )?),
    );
    prepared.hashes.extend(prepared.platform_hashes);
    prepared
        .hashes
        .extend(native_toolchain::stage_system_link_inputs(
            prepared.target,
            &prepared.stage,
        )?);
    admit_fixture_sources(prepared.target, &prepared.hashes, &contract.sources)
}

fn admit_fixture_sources(
    target: native_toolchain::Target,
    expected: &BTreeMap<String, String>,
    sources: &BTreeMap<String, String>,
) -> Result<()> {
    let mut actual = sources.clone();
    take_native_archive(target, &mut actual)?;
    ensure!(
        actual == *expected,
        "cached fixture closed source inputs changed"
    );
    Ok(())
}

fn take_native_archive(
    target: native_toolchain::Target,
    sources: &mut BTreeMap<String, String>,
) -> Result<(String, String)> {
    // The release host archive is an output, admitted by the artifact's worker
    // digest and the separate exact compiler/profile/source cache identity.
    let path = format!("native/{}/libhost.a", target.roc_target());
    let archive = sources
        .remove(&path)
        .context("cached native archive identity missing")?;
    ensure!(
        archive.len() == 71
            && archive.starts_with("sha256:")
            && archive[7..].bytes().all(|byte| byte.is_ascii_hexdigit()),
        "cached native archive identity invalid"
    );
    Ok((path, archive))
}

/// Reuse a checked worker only if the captured native inputs, including the
/// generated template and asset modules, are unchanged. The checked base
/// comes from the CI custody check for a successful run on main.
fn reuse_native(prepared: &mut Prepared, directory: &Path) -> Result<Option<Bound>> {
    let loaded = day2::artifact::LoadedArtifact::load(directory)?;
    loaded.require_current_api()?;
    let contract = loaded.contract();
    let stage = &prepared.stage;
    if contract.namespace != prepared.namespace
        || contract.imports != prepared.imports
        || day2_assets::roc_module(&contract.assets)?
            != fs::read_to_string(stage.join("app/Assets.roc"))?
        || day2::web_templates::roc_sdk_module(&contract.templates)?
            != fs::read_to_string(stage.join("sdk/Template.roc"))?
    {
        return Ok(None);
    }
    let mut sources = prepared.hashes.clone();
    sources.extend(prepared.platform_hashes.clone());
    sources.extend(native_toolchain::stage_system_link_inputs(
        prepared.target,
        stage,
    )?);
    let mut retained = contract.sources.clone();
    let archive = take_native_archive(prepared.target, &mut retained)?;
    if !native_sources_match(&sources, &retained) {
        return Ok(None);
    }
    for path in sources
        .keys()
        .filter(|path| path.starts_with("app/") && path.ends_with(".roc"))
    {
        // A file import can embed bytes from the stage, including from an
        // unlinked module's top-level tests. Build those apps normally.
        if file_import(&fs::read_to_string(stage.join("sources").join(path))?) {
            return Ok(None);
        }
    }
    let identity = day2::identity::prepare(&stage.join("app"), &contract.schema, true)?;
    ensure!(
        serde_json::to_value(identity)? == serde_json::to_value(&contract.identities)?,
        "cached native identity ledger differs"
    );
    let worker = loaded.materialize_worker()?;
    native_toolchain::verify_executable_target(prepared.target, worker.as_ref())?;
    let checked_types = fs::read(directory.join("checked-types.json"))?;
    fs::copy(worker.as_ref(), stage.join("worker"))?;
    fs::write(stage.join("checked-types.json"), &checked_types)?;
    sources.insert(archive.0, archive.1);
    prepared.hashes = sources;
    Ok(Some(Bound {
        checked_types,
        schema: contract.schema.clone(),
        identities: contract.identities.clone(),
        outputs: contract.outputs.clone(),
        declarations: contract.declarations.clone(),
        connections: contract.connection_declarations.clone(),
        credentials: contract.credential_declarations.clone(),
        credential_manifest: contract.credential_manifest.clone(),
    }))
}

fn native_sources_match(left: &BTreeMap<String, String>, right: &BTreeMap<String, String>) -> bool {
    let native = |path: &str| {
        !day2::app_capture::ui_presentation(path.strip_prefix("ui-source/").unwrap_or(path))
    };
    left.iter()
        .filter(|(path, _)| native(path))
        .eq(right.iter().filter(|(path, _)| native(path)))
}

fn file_import(source: &str) -> bool {
    source.match_indices("import").any(|(at, keyword)| {
        if source[..at]
            .chars()
            .next_back()
            .is_some_and(|previous| previous.is_alphanumeric() || previous == '_')
        {
            return false;
        }
        source[at + keyword.len()..]
            .lines()
            .map(str::trim_start)
            .find(|line| !line.is_empty() && !line.starts_with('#'))
            .is_some_and(|line| line.starts_with('"'))
    })
}

#[allow(clippy::too_many_arguments)]
fn publish_contract(
    _root: &Path,
    stage: &Path,
    _hashes: &BTreeMap<String, String>,
    assets: &day2_assets::Catalog,
    web_resources: &day2::web_resources::Catalog,
    templates: &day2::web_templates::Catalog,
    schema: &Schema,
    artifact: Value,
) -> Result<PathBuf> {
    let contract: day2::artifact::Artifact = serde_json::from_value(artifact.clone())?;
    contract
        .app_contract
        .as_ref()
        .context("complete application contract required")?
        .validate(&contract)?;
    day2::prototype::validate(&contract)?;
    let routes = day2::routing::Catalog::from_artifact(&contract)?;
    for page in &contract.pages {
        let context = contract.page_context_schema(page)?;
        if page.live {
            day2::web_templates::validate_live_page(
                stage,
                templates,
                &page.template,
                &context,
                assets,
                Some(&routes),
            )?;
        }
        day2::web_templates::validate_routed_page(
            stage,
            templates,
            &page.template,
            &context,
            assets,
            &routes,
        )?;
        day2::web_templates::validate_routed_bindings(
            stage, templates, page, &context, assets, &routes, &contract,
        )?;
    }
    let identity = digest(&serde_json::to_vec(&artifact)?);
    let directory = stage
        .join("candidates")
        .join(identity.trim_start_matches("sha256:"));
    fs::create_dir_all(&directory)?;
    day2::web_resources::copy_blobs(stage, &directory, web_resources)?;
    day2::public_downloads::copy_blobs(stage, &directory, &contract.public_downloads)?;
    day2::web_templates::copy_blobs(stage, &directory, templates)?;
    if !assets.is_empty() {
        fs::create_dir_all(directory.join("assets"))?;
        for asset in assets.values() {
            let name = format!("{}.png", day2_assets::hash_part(&asset.digest)?);
            fs::copy(
                stage.join("assets").join(&name),
                directory.join("assets").join(name),
            )?;
        }
    }
    fs::copy(stage.join("worker"), directory.join("worker"))?;
    fs::copy(
        stage.join("app").join(day2::identity::REGISTRY_FILE),
        directory.join(day2::identity::REGISTRY_FILE),
    )?;
    fs::copy(
        stage.join("checked-types.json"),
        directory.join("checked-types.json"),
    )?;
    fs::write(
        directory.join("artifact.json"),
        serde_json::to_vec_pretty(&artifact)?,
    )?;
    fs::write(
        directory.join("schema.sql"),
        schema.ddl()?.join(";\n") + ";\n",
    )?;
    day2::artifact::LoadedArtifact::load(&directory)
        .context("native build published candidate admission")?;
    println!("Built candidate; verifying required application obligations");
    Ok(directory)
}

pub fn execute(
    root: &Path,
    app: &Path,
    overrides: Option<&Path>,
    isolated_job: Option<&Path>,
    import_context: Option<&BuildImportContext>,
    runner: &Path,
    campaign: BuildCampaign<'_>,
) -> Result<day2::development::BuildReceipt> {
    let BuildCampaign {
        budget,
        verification,
        native_base,
    } = campaign;
    let mut prepared = None;
    let mut bound = None;
    let mut done = BTreeSet::new();
    let mut published = None;
    let mut verified = None;
    let mut reused_native = false;
    // Build.roc owns both orders; the tested recipe adds `build-test`.
    let recipe = if verification.tests {
        "build-tested-recipe"
    } else {
        "build-recipe"
    };
    let receipt = day2::automation::run(runner, &[recipe], |request| {
        let parameters: BTreeMap<String, Value> = request.decode()?;
        ensure!(
            parameters.is_empty(),
            "compiler capabilities accept no recipe overrides"
        );
        ensure!(!done.contains(&request.action), "duplicate compiler effect");
        if request.action == "build-stage" {
            let mut input = prepare(root, app, overrides, import_context)?;
            if let Some(directory) = native_base {
                ensure!(
                    verification.tests && overrides.is_none() && import_context.is_none(),
                    "only a tested standalone CI build may reuse native outputs"
                );
                bound = reuse_native(&mut input, directory)?;
                reused_native = bound.is_some();
                if reused_native {
                    println!("Reusing the checked native worker for the updated UI");
                }
            }
            prepared = Some(input);
            done.insert(request.action);
            return Ok(json!({"reused_native": reused_native}));
        } else {
            let prepared = prepared
                .as_mut()
                .context("stage source before compilation")?;
            let stage = &prepared.stage;
            let roc = &prepared.roc;
            match request.action.as_str() {
                "build-schema" => run_build(
                    root,
                    day2::sandbox::glue_compiler(
                        root,
                        stage,
                        roc,
                        day2::sandbox::CompilerCache::SchemaGlue,
                    )?
                    .arg("glue")
                    .arg(root.join("tools/SchemaGlue.roc"))
                    .arg(stage)
                    .arg(stage.join("app/schema-platform.roc")),
                    budget,
                )?,
                "build-data" => {
                    ensure!(done.contains("build-schema"), "checked types required");
                    bound = Some(data(app, isolated_job, prepared)?);
                }
                "build-app-shape" | "build-app-types" | "build-app-check" => {
                    let prerequisite = match request.action.as_str() {
                        "build-app-shape" => "build-data",
                        "build-app-types" => "build-witnesses",
                        _ => "build-bind",
                    };
                    ensure!(
                        done.contains(prerequisite),
                        "missing app inference prerequisite: {prerequisite}"
                    );
                    run_build(
                        root,
                        day2::sandbox::glue_compiler(
                            root,
                            stage,
                            roc,
                            day2::sandbox::CompilerCache::SchemaGlue,
                        )?
                        .arg("glue")
                        .arg(root.join("tools/SchemaGlue.roc"))
                        .arg(stage)
                        .arg(stage.join("app/app-platform.roc")),
                        budget,
                    )?;
                    if request.action == "build-app-check" {
                        let bound = bound.as_mut().context("bound app required")?;
                        let (checked, catalog) = checked_app(prepared, bound)?;
                        ensure!(
                            catalog == bound.declarations,
                            "final handles changed the inferred catalog"
                        );
                        bound.checked_types = checked;
                    }
                }
                "build-witnesses" => {
                    ensure!(
                        done.contains("build-app-shape"),
                        "checked App.definition shape required"
                    );
                    let shape = day2::registry::AppShape::from_checked_types(&fs::read(
                        stage.join("checked-types.json"),
                    )?)?;
                    ensure!(
                        shape.unified,
                        "App.definition requires unified Api.command/Api.query definitions"
                    );
                    fs::write(
                        stage.join("app/app-platform.roc"),
                        day2::registry::app_platform_for(Some(&shape), prepared.projection),
                    )?;
                    prepared.shape = Some(shape);
                }
                "build-bind" => {
                    ensure!(
                        done.contains("build-connection-contract")
                            && done.contains("build-credential-contract"),
                        "checked connection and credential metadata required"
                    );
                    bind(
                        root,
                        prepared,
                        bound.as_mut().context("bound data required")?,
                    )?;
                }
                "build-connection-contract" => {
                    ensure!(
                        done.contains("build-app-types") && done.contains("build-host"),
                        "checked registration inventory and pure host required"
                    );
                    let bound = bound.as_mut().context("bound data required")?;
                    let (_, catalog) = checked_app(prepared, bound)?;
                    if !catalog.connections.is_empty() {
                        let source = stage.join("app/connection-probe.roc");
                        let executable = stage.join("connection-probe");
                        fs::write(&source, day2::connection_codegen::probe(&catalog))?;
                        run_build(
                            root,
                            day2::sandbox::compiler(root, stage, roc)?
                                .arg("build")
                                .arg(&source)
                                .arg(format!("--output={}", executable.display())),
                            budget,
                        )?;
                        // This worker can only evaluate the pure projection.
                        // No runtime, authority provider or effect dispatcher
                        // participates in declaration discovery.
                        let raw = Worker::start(&executable)?.exchange(b"connection-contract")?;
                        bound.connections =
                            day2::connection_declaration::decode_catalog(&raw, &catalog)?;
                        fs::remove_file(source)?;
                        fs::remove_file(executable)?;
                    }
                    day2::connection_declaration::validate_catalog(&bound.connections, &catalog)?;
                    fs::write(
                        stage.join("connections.json"),
                        serde_json::to_vec(&bound.connections)?,
                    )?;
                }
                "build-credential-contract" => {
                    ensure!(
                        done.contains("build-operation-handles"),
                        "checked operation handles required for credential target codecs"
                    );
                    let bound = bound.as_mut().context("bound data required")?;
                    let (_, catalog) = checked_app(prepared, bound)?;
                    if !catalog.credentials.is_empty() {
                        let source = stage.join("app/credential-probe.roc");
                        let executable = stage.join("credential-probe");
                        fs::write(&source, day2::credential_codegen::probe(&catalog))?;
                        run_build(
                            root,
                            day2::sandbox::compiler(root, stage, roc)?
                                .arg("build")
                                .arg(&source)
                                .arg(format!("--output={}", executable.display())),
                            budget,
                        )?;
                        let raw = Worker::start(&executable)?.exchange(b"credential-contract")?;
                        let discovery = day2::credential_declaration::decode_discovery(
                            &raw,
                            &catalog,
                            &prepared.namespace,
                        )?;
                        bound.credentials = discovery.families;
                        bound.credential_manifest =
                            day2::credential_authority::manifest_from_projection(
                                &bound.credentials,
                                &catalog.operation_inventory(&prepared.namespace)?,
                                &bound.schema,
                                &bound.outputs,
                                &discovery.operations,
                            )?;
                        fs::remove_file(source)?;
                        fs::remove_file(executable)?;
                    }
                    day2::credential_declaration::validate_catalog(&bound.credentials, &catalog)?;
                    fs::write(
                        stage.join("credential-manifest.json"),
                        serde_json::to_vec(&bound.credential_manifest)?,
                    )?;
                }
                "build-operation-handles" => {
                    ensure!(
                        done.contains("build-connection-contract"),
                        "checked connections and operation inventory required"
                    );
                    let bound = bound.as_mut().context("bound data required")?;
                    let catalog = bind_codecs(prepared, bound)?;
                    let modules =
                        catalog.operation_modules(&bound.schema, &bound.outputs, false)?;
                    for name in ["Commands.roc", "Reads.roc"] {
                        fs::write(stage.join("app").join(name), &modules[name])?;
                    }
                    fs::write(
                        stage.join("app/Credentials.roc"),
                        day2::credential_codegen::probe_module(&catalog)?,
                    )?;
                }
                "build-admission" => {
                    ensure!(
                        done.contains("build-app-check"),
                        "final app reflection required"
                    );
                    let admission = root.join("artifacts/admission");
                    run_build(
                        root,
                        day2::sandbox::compiler(root, &admission, roc)?
                            .args(["check", "--no-cache"])
                            .arg(admission.join("app/main.roc")),
                        budget,
                    )?;
                }
                "build-glue" => {
                    ensure!(
                        done.contains("build-app-types"),
                        "checked app types required before pure ABI generation"
                    );
                    // The pure ABI is always Str -> Str and does not import
                    // authored App code. Product linking still requires both
                    // final native admission profiles below.
                    fs::write(stage.join("sdk/main.roc"), day2::sdk::app_platform())?;
                    fs::create_dir_all(root.join("crates/worker/generated"))?;
                    let output = tempfile::tempdir_in(stage)?;
                    run_build(
                        root,
                        day2::sandbox::glue_compiler(
                            root,
                            stage,
                            roc,
                            day2::sandbox::CompilerCache::RustGlue,
                        )?
                        .arg("glue")
                        .arg(prepared.rust_glue)
                        .arg(output.path())
                        .arg("sdk/main.roc"),
                        budget,
                    )?;
                    let generated = output.path().join("roc_platform_abi.rs");
                    let metadata = fs::symlink_metadata(&generated)
                        .context("Rust glue did not emit the required worker ABI")?;
                    ensure!(
                        metadata.is_file() && metadata.len() <= 2 * 1024 * 1024,
                        "invalid generated worker ABI"
                    );
                    ensure!(
                        fs::read(root.join("crates/worker/generated/roc_platform_abi.rs"))?
                            == fs::read(generated)?,
                        "generated worker ABI differs from the reviewed Bazel source input"
                    );
                }
                "build-host" => {
                    ensure!(done.contains("build-glue"), "checked ABI required");
                    let archive =
                        crate::bazel::worker_archive(root, isolated_job, budget.duration())?;
                    prepared.hashes.extend(native_toolchain::stage_link_inputs(
                        prepared.target,
                        stage,
                        &archive,
                    )?);
                }
                "build-check" => {
                    ensure!(done.contains("build-admission"), "final admission required");
                    ensure!(bound.is_some(), "bound schema required");
                    run_build(
                        root,
                        day2::sandbox::compiler(root, stage, roc)?
                            .args(["check", "--no-cache"])
                            .arg(stage.join("app/main.roc")),
                        budget,
                    )?;
                }
                "build-test" => {
                    ensure!(
                        verification.tests && done.contains("build-check"),
                        "app tests run on the checked stage of a tested build"
                    );
                    // The top-level `expect`s of every captured app module, imported
                    // by the app or not, on the stage the build has just checked: a
                    // generated entry imports each one. It is removed again before
                    // anything else reads the stage.
                    let modules: BTreeMap<String, PathBuf> =
                        day2::json::decode(&fs::read(stage.join("app-modules.json"))?)?;
                    let entry = stage.join("app").join(TEST_ENTRY);
                    fs::write(
                        &entry,
                        day2::registry::test_entrypoint(modules.keys().map(String::as_str)),
                    )?;
                    let tested = day2::sandbox::compiler(root, stage, roc).and_then(|mut test| {
                        run_build(root, test.args(["test", "--no-cache"]).arg(&entry), budget)
                    });
                    fs::remove_file(&entry)?;
                    tested?;
                }
                "build-link" => {
                    ensure!(
                        done.contains("build-host")
                            && done.contains("build-check")
                            && done.contains("build-admission"),
                        "checked app and native host required"
                    );
                    ensure!(
                        !verification.tests || done.contains("build-test"),
                        "a tested build runs the app's tests before it links"
                    );
                    run_build(
                        root,
                        day2::sandbox::compiler(root, stage, roc)?
                            .arg("build")
                            .arg(stage.join("app/main.roc"))
                            .arg(format!("--output={}", stage.join("worker").display())),
                        budget,
                    )?;
                }
                "build-publish" => {
                    ensure!(
                        reused_native || done.contains("build-link"),
                        "linked worker required"
                    );
                    let artifact =
                        publish(root, prepared, bound.as_ref().context("checked schema")?)?;
                    published = Some(artifact.clone());
                }
                "build-verify" => {
                    ensure!(
                        done.contains("build-publish"),
                        "candidate contract admission required"
                    );
                    let artifact = published.as_ref().context("candidate required")?;
                    let evidence = day2::development::verify_with_runner_imports(
                        artifact,
                        &stage.join("verification"),
                        verification.seed,
                        verification.cases,
                        runner,
                        &prepared.import_fixtures,
                    )
                    .context("native build required application verification")?;
                    ensure!(
                        evidence.verification_complete,
                        "application verification obligations incomplete"
                    );
                    // Compact: indentation alone more than doubled Home's evidence
                    // (74 MB pretty, 34 MB compact), and the checked CI artifact
                    // that carries it has a 128 MiB budget.
                    fs::write(
                        artifact.join("verification.json"),
                        serde_json::to_vec(&evidence)?,
                    )?;
                    verified = Some(VerificationSummary::of(&evidence));
                }
                "build-select" => {
                    ensure!(
                        done.contains("build-verify"),
                        "verified application required before selection"
                    );
                    let artifact = published.as_ref().context("candidate required")?;
                    let loaded = day2::artifact::LoadedArtifact::load(artifact)
                        .context("native build candidate selection admission")?;
                    ensure!(
                        platform_sources(root)? == prepared.platform_hashes,
                        "platform inputs changed during verification"
                    );
                    let destination = root
                        .join("artifacts")
                        .join(loaded.id().trim_start_matches("sha256:"));
                    if destination.exists() {
                        let existing = day2::artifact::LoadedArtifact::load(&destination)
                            .context("native build existing selection admission")?;
                        ensure!(existing.id() == loaded.id(), "existing artifact differs");
                        fs::copy(
                            artifact.join("verification.json"),
                            destination.join("verification.json"),
                        )?;
                    } else {
                        fs::rename(artifact, &destination)?;
                    }
                    use std::io::Write;
                    let mut pointer = tempfile::NamedTempFile::new_in(root.join("artifacts"))?;
                    pointer.write_all(&serde_json::to_vec_pretty(
                        &json!({ "artifact": loaded.id() }),
                    )?)?;
                    pointer.as_file().sync_all()?;
                    pointer.persist(root.join("artifacts/current.json"))?;
                    println!("Built and verified artifact: {}", destination.display());
                    published = Some(destination.clone());
                    done.insert(request.action);
                    return Ok(json!({"artifact":destination}));
                }
                _ => bail!("unknown compiler capability: {}", request.action),
            }
        }
        done.insert(request.action);
        Ok(json!({}))
    })?;
    let artifact = published.context("workflow omitted artifact publication")?;
    ensure!(
        done.contains("build-select"),
        "workflow omitted required application verification and selection"
    );
    ensure!(
        receipt["artifact"].as_str() == artifact.to_str(),
        "workflow build receipt differs from published artifact"
    );
    // build-select requires build-verify, which records the summary.
    let summary = verified.context("workflow omitted required application verification")?;
    Ok(summary.selected(artifact, reused_native))
}

#[cfg(test)]
mod verification_profile_tests {
    use super::*;

    #[test]
    fn native_cache_ignores_only_browser_source_bytes() {
        let base = BTreeMap::from([
            ("app/App.roc".to_owned(), "roc".to_owned()),
            ("ui-provider/executable".to_owned(), "provider".to_owned()),
            ("app/ui/app.js".to_owned(), "old".to_owned()),
            (
                "ui-source/app/ui/pages/home.html".to_owned(),
                "old".to_owned(),
            ),
        ]);
        let mut updated = base.clone();
        updated.remove("app/ui/app.js");
        updated.insert("app/ui/app.css".to_owned(), "new".to_owned());
        updated.insert(
            "ui-source/app/ui/pages/home.html".to_owned(),
            "new".to_owned(),
        );
        assert!(native_sources_match(&updated, &base));
        updated.insert("ui-provider/executable".to_owned(), "foreign".to_owned());
        assert!(!native_sources_match(&updated, &base));

        assert!(!file_import("import pf.Api\nimport Models"));
        assert!(!file_import(
            r#"definition = Example.define("legacy_import", Ok(steps))"#
        ));
        assert!(file_import(
            "import \"../sources/app/ui/app.js\" as data : Str"
        ));
        assert!(file_import("import # data\n    \"file.txt\" as data : Str"));
    }

    #[test]
    fn requested_campaigns_keep_the_build_minimum_and_bounds() -> Result<()> {
        assert_eq!(
            VerificationProfile::default(),
            VerificationProfile {
                seed: day2::development::DEFAULT_SEED,
                cases: 2,
                tests: false,
            }
        );
        assert_eq!(
            VerificationProfile::requested(42, 4)?,
            VerificationProfile {
                seed: 42,
                cases: 4,
                tests: false,
            }
        );
        // A smaller check cannot lower the build's own required verification.
        assert_eq!(VerificationProfile::requested(42, 1)?.cases, 2);
        assert!(VerificationProfile::requested(42, 0).is_err());
        assert!(VerificationProfile::requested(42, 101).is_err());
        assert!(VerificationProfile::requested(42, 4)?.tested().tests);
        Ok(())
    }

    #[test]
    fn the_receipt_summarizes_evidence_over_the_evidence_read_budget() -> Result<()> {
        // A real trace's shape, with a result big enough that the evidence
        // exceeds the 4 MiB `decode_evidence` budget #492 read it back through.
        let trace: day2::protocol::Trace = serde_json::from_value(json!({
            "format": 2,
            "artifact": "sha256:artifact",
            "scope": "localdev/disposable/app",
            "request": {
                "operation": "home.current_identity",
                "input": "{}",
                "context": {
                    "invocation_id": "example-80",
                    "actor": "developer",
                    "now": 1_700_000_080,
                    "authentication": "request",
                    "caller": [],
                    "authenticated": "",
                    "delegation_rule": "",
                },
                "observations": [],
            },
            "outcome": {
                "status": "success",
                "result": { "trace-only": "x".repeat(3 << 20) },
                "error": "",
            },
        }))?;
        let evidence = day2::development::Evidence {
            format: 1,
            artifact: "sha256:artifact".into(),
            seed: "42".into(),
            requested_cases_per_generator: 4,
            examples: 3,
            generated: 136,
            checks: vec!["examples".into(), "generated".into()],
            traces: vec![trace.clone()],
            snapshot: json!({ "snapshot-only": true }),
            failure: None,
            obligations: BTreeMap::from([("create".into(), 4)]),
            setup_counts: BTreeMap::new(),
            verification_complete: true,
            error_traces: vec![trace],
        };
        ensure!(serde_json::to_vec(&evidence)?.len() > 4 << 20);
        let selected = VerificationSummary::of(&evidence)
            .selected(PathBuf::from("/platform/artifacts/0000"), false);
        let receipt = serde_json::to_vec(&selected)?;
        // The receipt fits the ordinary JSON budget that `build-source` decodes
        // it under. The day2-ops workflow tests feed this same type to
        // ops/Build.roc's `Receipt`.
        assert_eq!(
            day2::json::decode::<day2::development::BuildReceipt>(&receipt)?,
            selected
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&receipt)?,
            json!({
                "artifact": "/platform/artifacts/0000",
                "native_reused": false,
                "verification": {
                    "artifact": "sha256:artifact",
                    "seed": "42",
                    "examples": 3,
                    "generated": 136,
                    "checks": ["examples", "generated"],
                    "evidence": "/platform/artifacts/0000/verification.json",
                },
            })
        );
        Ok(())
    }
}

#[cfg(test)]
mod platform_input_tests {
    use super::*;

    #[test]
    fn architecture_policy_tampering_changes_native_build_identity() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        fs::create_dir(root.join("architecture"))?;
        fs::create_dir(root.join("build-dependencies"))?;
        for name in [
            "Cargo.toml",
            "Cargo.lock",
            ".bazelrc",
            ".bazelversion",
            "BUILD.bazel",
            "MODULE.bazel",
            "MODULE.bazel.lock",
            "architecture-rules.json",
            "architecture-boundaries.json",
            "architecture-proofs.json",
            "architecture/clippy.toml",
            "rust-toolchain.toml",
            "toolchain.json",
            ".dockerignore",
            "build-dependencies/clanker-ui.json",
        ] {
            fs::write(root.join(name), b"approved input")?;
        }
        for name in [
            "crates",
            "build/bazel",
            "tools",
            "vendor",
            "assets",
            "ops",
            "infra",
            "deploy",
            "toolchains",
        ] {
            fs::create_dir_all(root.join(name))?;
        }
        let approved = platform_sources(root)?;
        assert_eq!(approved, platform_sources(root)?);
        for policy in [
            "architecture-rules.json",
            "architecture-boundaries.json",
            "architecture-proofs.json",
            "architecture/clippy.toml",
            "build-dependencies/clanker-ui.json",
        ] {
            assert_eq!(approved[policy], digest(b"approved input"));
            fs::write(root.join(policy), b"weakened restrictions")?;
            let changed = platform_sources(root)?;
            assert_ne!(approved, changed);
            assert_ne!(approved[policy], changed[policy]);
            fs::remove_file(root.join(policy))?;
            assert!(platform_sources(root).is_err());
            fs::write(root.join(policy), b"approved input")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod fixture_cache_admission_tests {
    use super::*;

    #[test]
    fn cached_fixture_requires_exact_closed_source_set_and_native_output() -> Result<()> {
        let expected: BTreeMap<String, String> = [
            "app/App.roc",
            "app/ui/page.html",
            "app/model-identities.json",
            "sdk/contracts/Api.roc",
            "toolchain.json",
            "ui/package",
            "ui-provider/executable",
        ]
        .into_iter()
        .map(|name| (name.into(), digest(name.as_bytes())))
        .collect();
        let mut artifact = expected.clone();
        artifact.insert("native/arm64mac/libhost.a".into(), digest(b"host archive"));
        admit_fixture_sources(native_toolchain::Target::MacArm64, &expected, &artifact)?;
        for name in expected.keys() {
            let mut changed = artifact.clone();
            changed.insert(name.clone(), digest(b"changed input"));
            assert!(
                admit_fixture_sources(native_toolchain::Target::MacArm64, &expected, &changed)
                    .is_err(),
                "{name}"
            );
            let mut missing = artifact.clone();
            missing.remove(name);
            assert!(
                admit_fixture_sources(native_toolchain::Target::MacArm64, &expected, &missing)
                    .is_err(),
                "{name}"
            );
        }
        let mut extra = artifact.clone();
        extra.insert("app/deleted.roc".into(), digest(b"old input"));
        assert!(
            admit_fixture_sources(native_toolchain::Target::MacArm64, &expected, &extra).is_err()
        );
        let mut missing_host = artifact.clone();
        missing_host.remove("native/arm64mac/libhost.a");
        assert!(
            admit_fixture_sources(native_toolchain::Target::MacArm64, &expected, &missing_host)
                .is_err()
        );
        artifact.insert("native/arm64mac/libhost.a".into(), "not a digest".into());
        assert!(
            admit_fixture_sources(native_toolchain::Target::MacArm64, &expected, &artifact)
                .is_err()
        );
        Ok(())
    }
    #[test]
    fn cached_fixture_linker_inputs_and_native_archive_are_target_bound() -> Result<()> {
        for target in [
            native_toolchain::Target::LinuxX64,
            native_toolchain::Target::LinuxArm64,
        ] {
            let prefix = format!("native/{}", target.roc_target());
            let expected = BTreeMap::from([
                ("app/App.roc".into(), digest(b"app")),
                (
                    format!("{prefix}/libc.so.6"),
                    digest(b"current reviewed image libc"),
                ),
                (
                    format!("{prefix}/loader"),
                    digest(b"current reviewed image loader"),
                ),
            ]);
            let host = format!("{prefix}/libhost.a");
            let mut sources = expected.clone();
            sources.insert(host.clone(), digest(b"native output"));
            admit_fixture_sources(target, &expected, &sources)?;
            for name in expected.keys() {
                let mut changed = sources.clone();
                changed.insert(name.clone(), digest(b"foreign source or image"));
                assert!(admit_fixture_sources(target, &expected, &changed).is_err());
                let mut missing = sources.clone();
                missing.remove(name);
                assert!(admit_fixture_sources(target, &expected, &missing).is_err());
            }
            sources.remove(&host);
            sources.insert(
                "native/arm64mac/libhost.a".into(),
                digest(b"foreign host output"),
            );
            assert!(admit_fixture_sources(target, &expected, &sources).is_err());
        }
        Ok(())
    }
}
