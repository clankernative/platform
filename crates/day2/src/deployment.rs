//! Guarded Linux containers sharing a node-local SQLite app. This is development authentication,
//! not an enterprise identity adapter or a high-availability storage profile.

use crate::{artifact::Instance, store::Runtime, web::LocalServer};
use anyhow::{Context, Result, ensure};
use day2_capabilities::runtime::{Resources, RuntimeProfile};
use std::{
    fs::{self, File, OpenOptions},
    num::NonZeroU16,
    path::{Component, Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

mod terminal;
pub use terminal::NativeTerminalHold;
mod operation;
pub(crate) use operation::require_no_runtime_handoff;
pub use operation::{OperationLease, guard, ping};
/// Canonical filename DATA shared by ordinary and future native exclusion.
/// This string grants neither a lock, source permission nor a path alias.
pub(crate) fn operation_file_name_data(app: &str) -> Result<String> {
    day2_contracts::names::identifier(app)?;
    Ok(format!("{app}.operation.lock"))
}

/// Container-entrypoint cleanup, after its readiness runtime has stopped.
/// Success means every retained native HTTP owner has actually exited. The
/// result only reports whether one ran; it grants no native permission.
pub fn close_native_http_executors() -> Result<bool> {
    crate::oauth::native_http::close_owner_threads()
}

const PROC_BUDGET: u64 = 1_048_576;
// Fixed S3 volume ABI, also enforced by the native file/provider join. This
// pathname is selection DATA; it cannot supply a retained file or holder.
const NATIVE_STORAGE_MOUNT: &str = "/state";

/// Read-only desired metadata for the native OAuth runtime. This emits pins and
/// callback URLs, never readiness and never client or custody secret bytes.
pub fn oauth_setup(instance_path: &Path) -> Result<serde_json::Value> {
    crate::oauth::admission::live::setup(instance_path)
}

/// Full admitted framework/app SQLite schema DATA, derived in fresh memory.
/// This never loads a Runtime or creates/opens an installation database.
pub fn native_storage_metadata(instance: &Path, app: &str) -> Result<serde_json::Value> {
    crate::security_epoch::native_schema_metadata(instance, app)
}

/// Digest exact operator-reviewed static profile document bytes. This neither
/// validates/qualifies its claims nor turns historical evidence into authority.
pub fn native_profile_manifest(path: &Path) -> Result<serde_json::Value> {
    use std::{
        io::Read,
        os::unix::fs::{MetadataExt, OpenOptionsExt},
    };
    const MAX_BYTES: u64 = 1024 * 1024;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(i32::try_from(
            (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits(),
        )?)
        .open(path)?;
    let before = file.metadata()?;
    ensure!(
        before.is_file() && before.len() > 0 && before.len() <= MAX_BYTES,
        "profile_manifest_regular_bound"
    );
    let mut bytes = Vec::new();
    (&file).take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
    let after = file.metadata()?;
    let stamp = |m: &std::fs::Metadata| {
        (
            m.dev(),
            m.ino(),
            m.len(),
            m.mtime(),
            m.mtime_nsec(),
            m.ctime(),
            m.ctime_nsec(),
        )
    };
    ensure!(
        stamp(&before) == stamp(&after)
            && u64::try_from(bytes.len())? == before.len()
            && bytes.len() <= usize::try_from(MAX_BYTES)?,
        "profile_manifest_changed_or_bound"
    );
    ensure!(
        !std::str::from_utf8(&bytes)?.trim().is_empty(),
        "profile_manifest_text_required"
    );
    Ok(serde_json::json!({
        "mode":"operator_profile_document_digest_only",
        "digest_convention":"sha256_raw_file_bytes",
        "manifest_bytes":bytes.len(),
        "runtime_profile":{"manifest":day2_capabilities::Digest::new(&bytes)}
    }))
}

const SHELL_RUNNER: &str = "/usr/local/lib/day2/day2-workflows";

fn shell_layout(instance_path: &Path) -> Result<(PathBuf, Resources)> {
    ensure!(
        fs::symlink_metadata(instance_path)?.file_type().is_file(),
        "instance must be a regular file"
    );
    let instance_path = instance_path.canonicalize()?;
    let instance = Instance::load(&instance_path)?;
    instance.security_edge()?;
    crate::oauth::admission::live::validate(&instance)?;
    let resources = instance
        .oauth_runtime
        .as_ref()
        .context("OAuth runtime missing")?
        .shell_resources
        .clone()
        .context("security shell resources missing")?;
    resources.validate()?;
    instance
        .oauth_shell_transport
        .as_ref()
        .context("OAuth shell transport missing")?
        .validate()?;
    ensure!(
        instance
            .apps
            .values()
            .any(|app| !app.oauth_connections.is_empty()),
        "security shell has no selected connections"
    );
    let root = instance_path.parent().context("installation root")?;
    for app in instance
        .apps
        .values()
        .filter(|app| !app.oauth_connections.is_empty())
    {
        artifact_directory(root, &root.join(&app.artifact))?;
    }
    if let Ok(expected) = std::env::var("DAY2_EXPECTED_SHELL_INSTANCE") {
        ensure!(
            expected == crate::digest(&fs::read(&instance_path)?),
            "security shell instance changed"
        );
    }
    Ok((instance_path, resources))
}

fn shell_mount_guards(mounts: &str, instance_path: &Path, runner: &Path) -> Result<()> {
    let root = instance_path.parent().context("installation root")?;
    let runner_root = runner.parent().context("workflow runner directory")?;
    ensure!(
        read_only_tree(mounts, root)? && read_only_tree(mounts, runner_root)?,
        "security shell requires read-only installation and workflow mounts"
    );
    ensure!(
        fs::symlink_metadata(runner)?.file_type().is_file()
            && fs::symlink_metadata(runner.with_extension("json"))?
                .file_type()
                .is_file(),
        "security shell workflows must be regular files"
    );
    Ok(())
}

/// Dedicated stateless GKE shell. No app runtime, database, principal session,
/// custody provider or writable installation volume is mounted by this host.
pub async fn serve_security_shell(instance_path: &Path) -> Result<()> {
    let (instance_path, resources) = shell_layout(instance_path)?;
    ensure!(cfg!(target_os = "linux"), "security shell requires Linux");
    container_cgroup_preflight(&resources)?;
    shell_mount_guards(
        &bounded_text(Path::new("/proc/self/mountinfo"))?,
        &instance_path,
        Path::new(SHELL_RUNNER),
    )?;
    let shell = tokio::task::spawn_blocking(move || {
        crate::oauth::security_shell::SecurityShell::from_gke_runtime(
            &instance_path,
            Path::new(SHELL_RUNNER),
        )
    })
    .await
    .context("security shell startup failed")??
    .shell;
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::UNSPECIFIED, 8080)).await?;
    let admission = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let mut http = tokio::spawn(shell.serve_bounded(
        listener,
        usize::from(resources.http_concurrency()),
        admission.clone(),
        async {
            let _ = shutdown_rx.await;
        },
    ));
    println!(
        "{}",
        serde_json::json!({"mode":"security-shell", "replicas":1})
    );
    let mut finished = false;
    let cause = tokio::select! {
        signal = termination() => signal,
        result = &mut http => {
            finished = true;
            result.context("security shell HTTP supervisor failed").and_then(|result| result)
                .and_then(|()| anyhow::bail!("security shell HTTP server stopped unexpectedly"))
        },
    };
    admission.store(false, std::sync::atomic::Ordering::Release);
    let _ = shutdown_tx.send(());
    if !finished {
        tokio::time::timeout(
            Duration::from_secs(u64::from(resources.shutdown_seconds())),
            &mut http,
        )
        .await
        .context("security shell shutdown grace exceeded")?
        .context("security shell HTTP drain failed")??;
    }
    cause
}

fn bounded_text(path: &Path) -> Result<String> {
    use std::io::Read;
    let mut value = String::new();
    File::open(path)?
        .take(PROC_BUDGET + 1)
        .read_to_string(&mut value)?;
    ensure!(
        value.len() as u64 <= PROC_BUDGET,
        "kernel metadata byte budget"
    );
    Ok(value)
}

fn positive(value: &str) -> Result<u64> {
    ensure!(
        !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()),
        "finite numeric cgroup limit required"
    );
    let value = value.parse::<u64>()?;
    ensure!(value > 0, "positive cgroup limit required");
    Ok(value)
}

fn validate_cgroups(resources: &Resources, memory: &str, cpu: &str, pids: &str) -> Result<()> {
    ensure!(
        positive(memory.trim())? <= u64::from(resources.memory_mib()) * 1024 * 1024,
        "container memory exceeds admitted profile"
    );
    // By default the container's own bound is the one held to the profile.
    // When the operator has declared that the pod's orchestrator holds the
    // bound, the container's view is not the enforcing limit: the kubelet
    // bounds the pod cgroup above the container's cgroup namespace, and the
    // container runtime may still write its own looser value (containerd 2
    // on GKE writes a node-derived one). It must still read as a limit.
    let pids = pids.trim();
    if resources.process_limit_enforced_by()
        == day2_capabilities::runtime::ProcessLimitEnforcement::Pod
    {
        ensure!(
            pids == "max" || positive(pids).is_ok(),
            "invalid cgroup process limit"
        );
    } else {
        ensure!(
            positive(pids)? <= u64::from(resources.process_limit()),
            "container process limit exceeds admitted profile"
        );
    }
    let cpu: Vec<_> = cpu.split_whitespace().collect();
    ensure!(cpu.len() == 2, "invalid cgroup CPU limit");
    ensure!(
        u128::from(positive(cpu[0])?) * 1000
            <= u128::from(positive(cpu[1])?) * u128::from(resources.cpu_millis()),
        "container CPU exceeds admitted profile"
    );
    Ok(())
}

fn decode_mount_path(value: &str) -> Result<PathBuf> {
    let mut bytes = Vec::new();
    let mut input = value.as_bytes().iter().copied();
    while let Some(byte) = input.next() {
        if byte == b'\\' {
            let escape = [input.next(), input.next(), input.next()];
            bytes.push(match escape {
                [Some(b'0'), Some(b'4'), Some(b'0')] => b' ',
                [Some(b'0'), Some(b'1'), Some(b'1')] => b'\t',
                [Some(b'0'), Some(b'1'), Some(b'2')] => b'\n',
                [Some(b'1'), Some(b'3'), Some(b'4')] => b'\\',
                _ => anyhow::bail!("invalid mount path escape"),
            });
        } else {
            bytes.push(byte);
        }
    }
    Ok(PathBuf::from(String::from_utf8(bytes)?))
}

fn read_only_mount(mounts: &str, path: &Path) -> Result<bool> {
    let mut selected = None;
    for line in mounts.lines() {
        let (left, _) = line.split_once(" - ").context("invalid mount metadata")?;
        let fields: Vec<_> = left.split_whitespace().collect();
        ensure!(fields.len() >= 6, "invalid mount metadata fields");
        let mount = decode_mount_path(fields[4])?;
        ensure!(mount.is_absolute(), "invalid mount root");
        if path.starts_with(&mount) {
            let depth = mount.components().count();
            let options: Vec<_> = fields[5].split(',').collect();
            ensure!(
                options.contains(&"ro") != options.contains(&"rw"),
                "ambiguous mount access"
            );
            if selected
                .as_ref()
                .is_none_or(|(previous, _)| depth >= *previous)
            {
                selected = Some((depth, options.contains(&"ro")));
            }
        }
    }
    selected
        .map(|(_, read_only)| read_only)
        .context("path has no mount")
}

fn read_only_tree(mounts: &str, root: &Path) -> Result<bool> {
    if !read_only_mount(mounts, root)? {
        return Ok(false);
    }
    for line in mounts.lines() {
        let (left, _) = line.split_once(" - ").context("invalid mount metadata")?;
        let fields: Vec<_> = left.split_whitespace().collect();
        ensure!(fields.len() >= 6, "invalid mount metadata fields");
        let mount = decode_mount_path(fields[4])?;
        if mount.starts_with(root) && fields[5].split(',').any(|option| option == "rw") {
            return Ok(false);
        }
    }
    Ok(true)
}

fn regular_path(root: &Path, relative: &Path, directory: bool) -> Result<PathBuf> {
    let mut path = root.to_path_buf();
    let components: Vec<_> = relative.components().collect();
    ensure!(!components.is_empty(), "empty deployment path");
    for (index, component) in components.iter().enumerate() {
        let Component::Normal(component) = component else {
            anyhow::bail!("deployment paths must remain below the installation root");
        };
        path.push(component);
        let kind = fs::symlink_metadata(&path)?.file_type();
        ensure!(
            if index + 1 == components.len() && !directory {
                kind.is_file()
            } else {
                kind.is_dir()
            },
            "deployment path must not contain symlinks or special files"
        );
    }
    Ok(path)
}

fn artifact_directory(root: &Path, path: &Path) -> Result<PathBuf> {
    let relative = path
        .strip_prefix(root)
        .context("active deployment artifact must remain below installation root")?;
    let artifact_id = relative
        .to_str()
        .context("deployment artifact path encoding")?
        .strip_prefix("artifacts/")
        .context("deployment artifact path")?;
    ensure!(
        artifact_id.len() == 64
            && artifact_id
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "deployment artifact must be content-addressed beneath artifacts"
    );
    regular_path(root, relative, true)
}

fn layout(instance_path: &Path, app: &str) -> Result<(PathBuf, RuntimeProfile, PathBuf)> {
    ensure!(
        fs::symlink_metadata(instance_path)?.file_type().is_file(),
        "instance must be a regular file"
    );
    let instance_path = instance_path.canonicalize()?;
    let instance = Instance::load(&instance_path)?;
    let binding = instance.apps.get(app).context("app_not_installed")?;
    let profile = binding
        .runtime
        .clone()
        .context("deployment profile required")?;
    profile.validate()?;
    let root = instance_path.parent().context("installation root")?;
    let state = regular_path(root, Path::new(profile.state_directory()), true)?;
    let database = Path::new(profile.state_directory()).join(format!("{app}.sqlite"));
    let active = if root.join(&database).exists() {
        let database = regular_path(root, &database, false)?;
        let connection = rusqlite::Connection::open_with_flags(
            database,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        crate::authority_state::exists(&connection)?
            .then(|| crate::authority_state::current(&connection))
            .transpose()?
    } else {
        None
    };
    let desired = root.join(&binding.artifact);
    let artifact = active.as_ref().filter(|_| !profile.rolling()).map_or_else(
        || desired.clone(),
        |active| PathBuf::from(&active.artifact_path),
    );
    artifact_directory(root, &artifact).map_err(|error| match &active {
        Some(active) => crate::store::activated_artifact_unavailable(active, &desired, error),
        None => error,
    })?;
    if let Some(active) = active.filter(|_| !profile.rolling()) {
        ensure!(
            artifact.file_name().and_then(|name| name.to_str())
                == Some(day2_assets::hash_part(&active.artifact_id)?),
            "active deployment artifact address mismatch"
        );
    }
    if let Some(branding) = &instance.branding {
        regular_path(root, Path::new(branding), true)?;
    }
    Ok((instance_path, profile, state))
}

/// Desired deployment DATA only. Native bootstrap must not inspect a serving
/// pathname or open its active-authority rows before the final enrolled App
/// executor authenticates and retains the original file.
fn initial_layout(instance_path: &Path, app: &str) -> Result<(PathBuf, RuntimeProfile, PathBuf)> {
    ensure!(
        fs::symlink_metadata(instance_path)?.file_type().is_file(),
        "instance must be a regular file"
    );
    let instance_path = instance_path.canonicalize()?;
    let instance = Instance::load(&instance_path)?;
    let binding = instance.apps.get(app).context("app_not_installed")?;
    let profile = binding
        .runtime
        .clone()
        .context("deployment profile required")?;
    profile.validate()?;
    let root = instance_path.parent().context("installation root")?;
    artifact_directory(root, &root.join(&binding.artifact))?;
    if let Some(branding) = &instance.branding {
        regular_path(root, Path::new(branding), true)?;
    }
    let state = PathBuf::from(NATIVE_STORAGE_MOUNT);
    Ok((instance_path, profile, state))
}

#[cfg(test)]
fn replica_lock(state: &Path, app: &str) -> Result<File> {
    serving_lock(state, app, false)
}

fn serving_lock(state: &Path, app: &str, rolling: bool) -> Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    day2_contracts::names::identifier(app)?;
    let path = state.join(format!("{app}.serve.lock"));
    if let Ok(metadata) = fs::symlink_metadata(&path) {
        ensure!(metadata.is_file(), "invalid runtime lease file");
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(path)?;
    if rolling {
        file.try_lock_shared()
            .context("maintenance owns this SQLite app")?;
    } else {
        file.try_lock()
            .context("another server owns this SQLite app")?;
    }
    Ok(file)
}

/// The container's own cgroup, checked against the profile exactly as
/// `day2-serve` checks it before serving. Public so a probe on a real node can
/// run this code rather than a restatement of it.
pub fn container_cgroup_preflight(resources: &Resources) -> Result<()> {
    ensure!(
        bounded_text(Path::new("/proc/self/cgroup"))?.trim() == "0::/",
        "private cgroup v2 namespace required"
    );
    validate_cgroups(
        resources,
        &bounded_text(Path::new("/sys/fs/cgroup/memory.max"))?,
        &bounded_text(Path::new("/sys/fs/cgroup/cpu.max"))?,
        &bounded_text(Path::new("/sys/fs/cgroup/pids.max"))?,
    )
}

fn kernel_guards(instance_path: &Path, state: &Path, resources: &Resources) -> Result<()> {
    ensure!(
        cfg!(target_os = "linux"),
        "Linux runtime profile requires Linux"
    );
    container_cgroup_preflight(resources)?;
    let mounts = bounded_text(Path::new("/proc/self/mountinfo"))?;
    let root = instance_path.parent().context("installation root")?;
    ensure!(
        read_only_mount(&mounts, instance_path)?
            && read_only_tree(&mounts, &root.join("artifacts"))?
            && !read_only_mount(&mounts, state)?,
        "read-only instance/artifacts and writable state mounts required"
    );
    if let Some(branding) = Instance::load(instance_path)?.branding {
        ensure!(
            read_only_tree(&mounts, &root.join(branding))?,
            "read-only branding required"
        );
    }
    Ok(())
}

pub(crate) async fn termination() -> Result<()> {
    #[cfg(unix)]
    {
        let mut signal = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result?,
            _ = signal.recv() => {}
        }
        Ok(())
    }
    #[cfg(not(unix))]
    anyhow::bail!("Linux runtime profile requires Unix signals")
}

/// How requests to a served container come to be from someone.
pub enum Access<'a> {
    /// A one-use sign-in link for one actor, on a loopback-published port.
    Development {
        actor: &'a str,
        published_port: NonZeroU16,
    },
    /// Behind the installation's identity provider, at the app's edge address.
    Edge,
}

/// Same ordinary RWO kernel/serving exclusion for an isolated candidate or a
/// headless source executor. This supplies no maintenance/schema authority.
pub(crate) fn pair_executor_lease(instance: &Path, app: &str) -> Result<File> {
    ensure!(
        Instance::load(instance)?
            .native_bootstrap_for(app)?
            .is_none(),
        "ordinary_rolling_profile_required"
    );
    let (instance, profile, state) = layout(instance, app)?;
    ensure!(profile.rolling(), "ordinary_rolling_profile_required");
    kernel_guards(&instance, &state, profile.resources())?;
    crate::worker::qualify_sandbox()?;
    serving_lock(&state, app, true)
}

pub async fn serve(instance_path: &Path, app: &str, access: Access<'_>) -> Result<()> {
    serve_with_oauth(instance_path, app, access, None).await
}

/// Everything serving admits about an app's state store before it configures
/// adapters or accepts a request: `Runtime::initialize` (storage binding,
/// current authority, the platform upgrades and the private credential schema),
/// the active authority's security requirements against the selected artifact,
/// and, for an app with OAuth connections, its private OAuth schema. Serving
/// runs it on the live store. `day2 admit` runs the same code, so
/// `day2 platform maintain activate` can open a migrated and activated copy of
/// the store with the target build before its migration fence. Host evidence
/// (`Requirements::require_runtime`) stays with the caller that serves.
pub fn admit_store(runtime: &Runtime) -> Result<Option<crate::security_admission::Requirements>> {
    runtime.initialize()?;
    let db = crate::store::open(runtime.db())?;
    let authority = crate::rollout::authority_for(runtime, &db)?;
    if let Some(requirements) = &authority.document.security {
        requirements.validate(runtime.artifact())?;
    }
    let instance = Instance::load(runtime.instance_path())?;
    let binding = instance
        .apps
        .get(runtime.app())
        .context("app_not_installed")?;
    if !binding.oauth_connections.is_empty() {
        crate::oauth::schema::admit_with_runtime_hook(&db, crate::oauth::connect::install_schema)?;
    }
    Ok(authority.document.security)
}

/// Proof that no serving process holds this ordinary store. This lease cannot
/// be constructed outside the deployment boundary or used for another database.
pub(crate) struct StoreMaintenanceLease {
    database: PathBuf,
    _file: File,
    _operation: operation::OperationLease,
}

/// Physical exclusion for schema changes, without granting maintenance
/// initialization or authority. Readiness/replica observations alone cannot
/// prove that a draining server released its store.
pub(crate) struct MigrationExclusion {
    state: PathBuf,
    app: String,
    _operation: operation::OperationLease,
    _serving: File,
}

pub(crate) fn migration_exclusion(state: &Path, app: &str) -> Result<MigrationExclusion> {
    Ok(MigrationExclusion {
        state: state.to_path_buf(),
        app: app.to_owned(),
        _operation: operation::OperationLease::acquire(state, app)?,
        _serving: serving_lock(state, app, false)?,
    })
}

impl MigrationExclusion {
    /// Refuses a runtime whose store this exclusion does not hold.
    pub(crate) fn check(&self, runtime: &Runtime) -> Result<()> {
        ensure!(
            runtime.db().parent() == Some(self.state.as_path()) && runtime.app() == self.app,
            "migration_store_changed"
        );
        Ok(())
    }
}

impl StoreMaintenanceLease {
    pub(crate) fn check(&self, database: &Path) -> Result<()> {
        ensure!(self.database == database, "maintenance_store_changed");
        Ok(())
    }
}

/// Explicit offline admission for incompatible runtime/private-schema changes,
/// for an instance operator or a policy administrator: the operation lease and
/// the exclusive serving lock of an ordinary store. A shared serving lease, held
/// by every `day2-serve`, makes this fail before any initialization writes.
fn maintenance_lease(
    runtime: &Runtime,
    operator: &crate::authority_state::LocalOperator,
) -> Result<StoreMaintenanceLease> {
    let operation = operation::OperationLease::acquire(
        runtime.db().parent().context("store directory")?,
        runtime.app(),
    )?;
    ensure!(ordinary_store(runtime)?, "ordinary_store_required");
    if runtime.rolling() {
        require_no_runtime_handoff(runtime.instance_path(), runtime.app())?;
    }
    ensure!(
        runtime.operators()?.contains(operator.name())
            || runtime.sql_read(|db| Ok(crate::authority_state::current(db)?
                .policy()?
                .is_admin(operator.name())))?,
        "maintenance_operator_required"
    );
    Ok(StoreMaintenanceLease {
        database: runtime.db().to_path_buf(),
        _operation: operation,
        _file: serving_lock(
            runtime.db().parent().context("store directory")?,
            runtime.app(),
            false,
        )?,
    })
}

/// Whether the serving lock is what keeps servers off this store. Native storage
/// takes its holder and writer exclusivity from object storage instead, so its
/// serving lock proves nothing.
pub(crate) fn ordinary_store(runtime: &Runtime) -> Result<bool> {
    Ok(!runtime.uses_native_storage()
        && ordinary_instance(&Instance::load(runtime.instance_path())?, runtime.app())?)
}

/// Whether `instance` selects no native storage for `app`: the instance's
/// half of [`ordinary_store`], for a runtime that `Runtime::load` would open.
pub(crate) fn ordinary_instance(instance: &Instance, app: &str) -> Result<bool> {
    Ok(instance.native_bootstrap_for(app)?.is_none())
}

pub fn admit_maintenance_store(
    runtime: &Runtime,
    operator: &crate::authority_state::LocalOperator,
) -> Result<()> {
    let lease = maintenance_lease(runtime, operator)?;
    runtime.initialize_maintenance(&lease)?;
    admit_store(runtime)?;
    Ok(())
}

/// Activate desired target authority against the actual incumbent while holding
/// the exclusive store lease. The target instance cannot select serving code yet.
pub fn activate_maintenance(
    runtime: &Runtime,
    target: &crate::artifact::LoadedArtifact,
    desired: &Path,
    operator: &crate::authority_state::LocalOperator,
    expected: &crate::authority_state::AuthorityStamp,
    id: &str,
) -> Result<crate::authority_state::AuthorityReceipt> {
    let _lease = maintenance_lease(runtime, operator)?;
    crate::migration::activate_checked(runtime, target, operator, expected, id, desired)
}

/// The enforcing container lifecycle with host-owned adapter installation.
/// Configuration runs after the runtime and its active authority are checked,
/// before either HTTP admission or background execution starts.
pub async fn serve_with(
    instance_path: &Path,
    app: &str,
    access: Access<'_>,
    configure: impl FnOnce(Runtime) -> Result<Runtime> + Send + 'static,
) -> Result<()> {
    serve_configured(instance_path, app, access, None, None, configure).await
}

/// Native adapters are selected from the typed instance contract only after
/// kernel, artifact and current authority admission. Registration starts empty.
pub(crate) async fn serve_with_oauth(
    instance_path: &Path,
    app: &str,
    access: Access<'_>,
    providers: Option<crate::oauth::host::Providers>,
) -> Result<()> {
    serve_configured(instance_path, app, access, providers, None, Ok).await
}

pub(crate) async fn serve_runtime_pair(
    instance: &Path,
    app: &str,
    selection: crate::runtime_pair::Selection,
    access: Access<'_>,
) -> Result<()> {
    serve_configured(instance, app, access, None, Some(selection), Ok).await
}

/// Closed selected-App startup, consumed only on its final HTTP owner. Runtime
/// and instance selections are DATA until that owner enrolls; no initialized
/// storage owner or borrowed role crosses the launch boundary.
pub(crate) struct NativeAppStartup {
    runtime: AppStartupRuntime,
    declared: Instance,
    providers: Option<crate::oauth::host::Providers>,
    configure: Box<dyn FnOnce(Runtime) -> Result<Runtime> + Send>,
    listener: tokio::net::TcpListener,
    concurrency: usize,
    replicas: u8,
}

/// Fixed restored Host setup input. It holds no Runtime, native owner, original,
/// configure callback, initial-store source or positive readiness witness.
/// Only the genuine consuming native supplier can join it to the retained
/// restored Runtime and install the resulting Host on its actual executor.
/// Resource preparation runs only inside the native supplier's already
/// captured setup; the resource value itself is never native authority.
pub(crate) struct NativeRestoredHostInputs {
    listener: tokio::net::TcpListener,
    declared: Instance,
    providers: crate::oauth::host::Providers,
    concurrency: usize,
    admission: Arc<AtomicBool>,
}

/// Owned setup resources, not a native admission/readiness witness. In
/// particular the listener, verifier and receiver are real service resources;
/// the Weak Runtime join records identity only and grants no authority.
pub(crate) struct ConfiguredRestoredHost {
    runtime: std::sync::Weak<Runtime>,
    listener: tokio::net::TcpListener,
    declared: Instance,
    receiver: Arc<crate::oauth::shell_transport::AppApprovalReceiver>,
    verifier: crate::iap::Verifier,
    concurrency: usize,
    admission: Arc<AtomicBool>,
    local: std::marker::PhantomData<std::rc::Rc<()>>,
}

/// The fixed installer retains the actual listener and executor guard. No
/// DATA can create this value, and no method can expose a Runtime, native
/// owner or arbitrary callback.
pub(crate) struct RestoredHostInstallation {
    listener: crate::web::InstalledRestoredListener,
}

impl RestoredHostInstallation {
    pub(crate) fn from_listener(listener: crate::web::InstalledRestoredListener) -> Self {
        Self { listener }
    }

    pub(crate) async fn serve(self, shutdown: impl std::future::Future<Output = ()>) -> Result<()> {
        self.listener.serve(shutdown).await
    }
}

impl NativeRestoredHostInputs {
    /// Resource-only preparation, called inside the genuine captured native
    /// setup. The native supplier keeps its own owner and independent posts;
    /// neither this Runtime reference nor the returned resources grant Current.
    pub(crate) fn prepare(
        runtime: &Runtime,
        listener: tokio::net::TcpListener,
        concurrency: usize,
        admission: Arc<AtomicBool>,
    ) -> Result<Self> {
        ensure!(
            runtime.uses_native_storage(),
            "restored native Runtime required"
        );
        ensure!(
            admission.load(Ordering::Acquire),
            "restored host setup closed"
        );
        ensure!((1..=32).contains(&concurrency), "invalid HTTP concurrency");
        listener.local_addr()?;
        let declared = Instance::load(runtime.instance_path())?;
        declared.edge(runtime.app())?;
        let selected =
            crate::oauth::native_management::selected_profiles(&declared, Some(runtime.app()))?;
        ensure!(
            selected.len() == 1 && selected[0].scope().app.as_str() == runtime.app(),
            "restored native App selection required"
        );
        let providers = crate::oauth::host::Providers::from_gke_runtime(runtime)?;
        ensure!(
            crate::oauth::host::require_providers(
                &declared,
                runtime.app(),
                true,
                Some(&providers)
            )?,
            "restored OAuth host required"
        );
        ensure!(
            admission.load(Ordering::Acquire),
            "restored host setup closed"
        );
        Ok(Self {
            listener,
            declared,
            providers,
            concurrency,
            admission,
        })
    }

    /// Fixed setup only, under the native supplier's already captured request
    /// and negative guard. Reads the actual Instance but performs no serving
    /// SQL, native acquisition, owner publication or ready transition.
    pub(crate) fn configure(self, runtime: &mut Arc<Runtime>) -> Result<ConfiguredRestoredHost> {
        ensure!(
            self.admission.load(Ordering::Acquire),
            "restored host setup closed"
        );
        let pointer = Arc::as_ptr(runtime);
        let actual =
            Arc::get_mut(runtime).context("restored Runtime escaped before configuration")?;
        ensure!(
            actual.uses_native_storage(),
            "restored native Runtime required"
        );
        let desired = day2_capabilities::Digest::of(&self.declared)?;
        let current = Instance::load(actual.instance_path())?;
        ensure!(
            day2_capabilities::Digest::of(&current)? == desired,
            "restored host Instance changed before configuration"
        );
        let receiver = crate::oauth::host::app_receiver(runtime, &self.providers)?;
        ensure!(
            std::ptr::eq(pointer, Arc::as_ptr(runtime)),
            "restored Runtime allocation changed"
        );
        let (identity, edge) = self.declared.edge(runtime.app())?;
        let verifier = crate::iap::Verifier::new(
            &edge.iap_audience,
            &identity.hosted_domain,
            Box::new(crate::iap::GoogleKeys),
        )?;
        let current = Instance::load(runtime.instance_path())?;
        ensure!(
            day2_capabilities::Digest::of(&current)? == desired,
            "restored host Instance changed during configuration"
        );
        ensure!(
            self.admission.load(Ordering::Acquire),
            "restored host setup closed"
        );
        Ok(ConfiguredRestoredHost {
            runtime: Arc::downgrade(runtime),
            listener: self.listener,
            declared: self.declared,
            receiver,
            verifier,
            concurrency: self.concurrency,
            admission: self.admission,
            local: std::marker::PhantomData,
        })
    }
}

impl ConfiguredRestoredHost {
    /// Build the concrete listener under the genuine startup SQL borrow. The
    /// shared allocation is identity only; it cannot supply that borrow. This
    /// neither installs an executor nor publishes ready/OWNERS/LIVE state.
    pub(crate) fn bind_listener(
        self,
        runtime: Arc<Runtime>,
        current: &mut crate::oauth::native_management::RuntimeConsumer<'_, '_>,
    ) -> Result<(
        crate::web::BoundRestoredListener,
        crate::oauth::native_management::NativeSelection,
    )> {
        ensure!(
            self.runtime
                .upgrade()
                .is_some_and(|actual| Arc::ptr_eq(&actual, &runtime)),
            "restored configured Runtime changed"
        );
        current.require_restored_startup_sql(&runtime)?;
        // Selection remains desired DATA, parsed by the same existing catalog.
        // The genuine native parent and exact Runtime still supply authority.
        let mut selections = crate::oauth::native_management::selected_profiles(
            &self.declared,
            Some(runtime.app()),
        )?;
        ensure!(
            selections.len() == 1,
            "restored Host requires its one selected native App"
        );
        let selection = selections.pop().expect("one selected native App");
        current.require_restored_startup_selection(&runtime, &selection)?;
        ensure!(
            self.admission.load(Ordering::Acquire),
            "restored host setup closed"
        );
        let (_, edge) = self.declared.edge(runtime.app())?;
        let server = LocalServer::bind_restored_edge_listener(
            runtime,
            self.listener,
            edge,
            self.verifier,
            self.receiver,
            crate::web::RestoredListenerOptions {
                concurrency: self.concurrency,
                admission: Arc::clone(&self.admission),
            },
            current,
        )?;
        ensure!(
            self.admission.load(Ordering::Acquire),
            "restored host setup closed"
        );
        Ok((server, selection))
    }

    /// Consume the same configured resources, retained native parent and
    /// preconfiguration request. Startup SQL and its distinct final request
    /// settle before the fixed installer can publish the whole executor.
    /// No initial-store admission, fresh enrollment or ordinary Host fallback.
    pub(crate) fn install(
        self,
        runtime: Arc<Runtime>,
        mut parent: crate::security_epoch::serving::RestoredAppServingOwner,
        mut captured: crate::security_epoch::serving::CapturedRestoredServingRequest,
    ) -> Result<RestoredHostInstallation> {
        let selected = self
            .runtime
            .upgrade()
            .is_some_and(|actual| Arc::ptr_eq(&actual, &runtime));
        if !selected {
            captured.refuse();
            parent.refuse();
            anyhow::bail!("restored configured Runtime changed");
        }
        let routing = crate::oauth::native_management::prepare_restored_listener(
            self, runtime, parent, captured,
        )?;
        crate::oauth::native_management::install_restored_host(routing)
    }
}

#[cfg(test)]
mod restored_host_setup_source_tests {
    use quote::ToTokens;
    use syn::{parse::Parser, visit::Visit};

    #[test]
    fn configured_listener_keeps_the_actual_runtime_and_owned_sql_before_mounting_receiver() {
        let actual = method("ConfiguredRestoredHost", "bind_listener");
        let expected: syn::Block = syn::parse_quote!({
            ensure!(
                self.runtime
                    .upgrade()
                    .is_some_and(|actual| Arc::ptr_eq(&actual, &runtime)),
                "restored configured Runtime changed"
            );
            current.require_restored_startup_sql(&runtime)?;
            let mut selections = crate::oauth::native_management::selected_profiles(
                &self.declared,
                Some(runtime.app()),
            )?;
            ensure!(
                selections.len() == 1,
                "restored Host requires its one selected native App"
            );
            let selection = selections.pop().expect("one selected native App");
            current.require_restored_startup_selection(&runtime, &selection)?;
            ensure!(
                self.admission.load(Ordering::Acquire),
                "restored host setup closed"
            );
            let (_, edge) = self.declared.edge(runtime.app())?;
            let server = LocalServer::bind_restored_edge_listener(
                runtime,
                self.listener,
                edge,
                self.verifier,
                self.receiver,
                crate::web::RestoredListenerOptions {
                    concurrency: self.concurrency,
                    admission: Arc::clone(&self.admission),
                },
                current,
            )?;
            ensure!(
                self.admission.load(Ordering::Acquire),
                "restored host setup closed"
            );
            Ok((server, selection))
        });
        fn normalized(stream: proc_macro2::TokenStream) -> String {
            let mut tokens = stream.into_iter().collect::<Vec<_>>();
            if matches!(tokens.last(), Some(proc_macro2::TokenTree::Punct(punct)) if punct.as_char() == ',')
            {
                tokens.pop();
            }
            tokens
                .into_iter()
                .map(|token| match token {
                    proc_macro2::TokenTree::Group(group) => {
                        format!("{:?}[{}]", group.delimiter(), normalized(group.stream()))
                    }
                    token => token.to_string(),
                })
                .collect::<Vec<_>>()
                .join(" ")
        }
        let normalize = |block: &syn::Block| normalized(block.to_token_stream());
        let guarded = |block: &syn::Block| normalize(block) == normalize(&expected);
        assert!(guarded(&actual.block));
        for cut in 0..expected.stmts.len() - 1 {
            let mut changed = actual.block.clone();
            changed.stmts.remove(cut);
            assert!(!guarded(&changed), "configured listener step {cut}");
        }
        let mut ordinary = actual.block.clone();
        let server = ordinary.stmts.iter().position(|statement| matches!(statement,
            syn::Stmt::Local(local) if matches!(&local.pat, syn::Pat::Ident(pattern) if pattern.ident == "server"))).unwrap();
        ordinary.stmts[server] = syn::parse_quote!(let mut server = LocalServer::bind_edge_listener(runtime, self.listener, edge, self.verifier, self.concurrency)?;);
        assert!(!guarded(&ordinary));
        let mut early = actual.block.clone();
        let last = early.stmts.len() - 1;
        early.stmts.swap(last - 1, last);
        assert!(!guarded(&early));
        let mut foreign_catalog = actual.block.clone();
        foreign_catalog.stmts[2] = syn::parse_quote!(let mut selections = crate::oauth::native_management::selected_profiles(&self.declared, None)?;);
        assert!(!guarded(&foreign_catalog));
    }

    fn method(owner: &str, name: &str) -> syn::ImplItemFn {
        syn::parse_file(include_str!("deployment.rs"))
            .unwrap()
            .items
            .into_iter()
            .find_map(|item| {
                let syn::Item::Impl(item) = item else {
                    return None;
                };
                if !matches!(&*item.self_ty, syn::Type::Path(path) if path.path.is_ident(owner)) {
                    return None;
                }
                item.items.into_iter().find_map(|item| match item {
                    syn::ImplItem::Fn(item) if item.sig.ident == name => Some(item),
                    _ => None,
                })
            })
            .unwrap()
    }

    fn configured_in_place(body: &syn::Block) -> bool {
        configured_with_order(body, true)
    }

    fn configured_with_order(body: &syn::Block, check_order: bool) -> bool {
        #[derive(Default)]
        struct Calls {
            calls: Vec<String>,
            forbidden: bool,
        }
        impl<'ast> Visit<'ast> for Calls {
            fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
                self.calls
                    .push(call.func.to_token_stream().to_string().replace(' ', ""));
                syn::visit::visit_expr_call(self, call);
            }
            fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
                self.forbidden |= matches!(
                    call.method.to_string().as_str(),
                    "clone"
                        | "initialize"
                        | "sql_read"
                        | "sql_write"
                        | "begin_current_stage"
                        | "begin_current_request"
                        | "into_native_parts"
                );
                syn::visit::visit_expr_method_call(self, call);
            }
            fn visit_macro(&mut self, mac: &'ast syn::Macro) {
                if let Ok(args) =
                    syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated
                        .parse2(mac.tokens.clone())
                {
                    for arg in &args {
                        self.visit_expr(arg);
                    }
                } else {
                    self.forbidden = true;
                }
            }
        }
        let mut actual = Calls::default();
        actual.visit_block(body);
        let positions = |name: &str| {
            actual
                .calls
                .iter()
                .enumerate()
                .filter_map(|(i, call)| (call == name).then_some(i))
                .collect::<Vec<_>>()
        };
        let unique = positions("Arc::get_mut");
        let reads = positions("Instance::load");
        let receiver = positions("crate::oauth::host::app_receiver");
        let weak = positions("Arc::downgrade");
        !actual.forbidden
            && unique.len() == 1
            && reads.len() == 2
            && receiver.len() == 1
            && weak.len() == 1
            && (!check_order
                || (unique[0] < reads[0]
                    && reads[0] < receiver[0]
                    && receiver[0] < reads[1]
                    && reads[1] < weak[0]))
            && !actual
                .calls
                .iter()
                .any(|call| matches!(call.as_str(), "Arc::make_mut" | "Arc::new" | "Arc::clone"))
    }

    #[test]
    fn actual_setup_refuses_aliases_before_instance_io_and_creates_no_early_shared_runtime() {
        fn has_call(statement: &syn::Stmt, name: &str) -> bool {
            struct Find<'name> {
                name: &'name str,
                found: bool,
            }
            impl<'ast> Visit<'ast> for Find<'_> {
                fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
                    self.found |=
                        call.func.to_token_stream().to_string().replace(' ', "") == self.name;
                    syn::visit::visit_expr_call(self, call);
                }
            }
            let mut find = Find { name, found: false };
            find.visit_stmt(statement);
            find.found
        }
        let actual = method("NativeRestoredHostInputs", "configure");
        assert!(configured_in_place(&actual.block));
        let mut read_before_unique = actual.block.clone();
        let read = read_before_unique
            .stmts
            .iter()
            .position(|stmt| has_call(stmt, "Instance::load"))
            .unwrap();
        let unique = read_before_unique
            .stmts
            .iter()
            .position(|stmt| has_call(stmt, "Arc::get_mut"))
            .unwrap();
        let first_read = read_before_unique.stmts.remove(read);
        read_before_unique.stmts.insert(unique, first_read);
        assert!(!configured_in_place(&read_before_unique));
        assert!(
            configured_with_order(&read_before_unique, false),
            "only the ordering guard rejects this same-count mutation"
        );
        let mut clone_fallback = actual.block.clone();
        clone_fallback
            .stmts
            .insert(0, syn::parse_quote!(Arc::make_mut(runtime);));
        assert!(!configured_in_place(&clone_fallback));
        let mut early_weak = actual.block.clone();
        let syn::Stmt::Expr(syn::Expr::Call(returned), _) = early_weak.stmts.last_mut().unwrap()
        else {
            panic!("actual returned setup");
        };
        let syn::Expr::Struct(configured) = &mut returned.args[0] else {
            panic!("actual configured resources");
        };
        let field = configured
            .fields
            .iter_mut()
            .find(|field| matches!(&field.member, syn::Member::Named(name) if name == "runtime"))
            .unwrap();
        let actual_weak = std::mem::replace(&mut field.expr, syn::parse_quote!(early_weak));
        early_weak
            .stmts
            .insert(0, syn::parse_quote!(let early_weak = #actual_weak;));
        assert!(!configured_in_place(&early_weak));
        assert!(
            configured_with_order(&early_weak, false),
            "only the ordering guard rejects the relocated sole weak reference"
        );
    }

    #[test]
    fn restored_resource_preparation_uses_only_the_actual_runtime_and_fixed_resources() {
        let actual = method("NativeRestoredHostInputs", "prepare");
        assert!(actual.sig.generics.params.is_empty());
        assert_eq!(actual.sig.inputs.len(), 4);
        let expected: syn::Block = syn::parse_quote!({
            ensure!(
                runtime.uses_native_storage(),
                "restored native Runtime required"
            );
            ensure!(
                admission.load(Ordering::Acquire),
                "restored host setup closed"
            );
            ensure!((1..=32).contains(&concurrency), "invalid HTTP concurrency");
            listener.local_addr()?;
            let declared = Instance::load(runtime.instance_path())?;
            declared.edge(runtime.app())?;
            let selected =
                crate::oauth::native_management::selected_profiles(&declared, Some(runtime.app()))?;
            ensure!(
                selected.len() == 1 && selected[0].scope().app.as_str() == runtime.app(),
                "restored native App selection required"
            );
            let providers = crate::oauth::host::Providers::from_gke_runtime(runtime)?;
            ensure!(
                crate::oauth::host::require_providers(
                    &declared,
                    runtime.app(),
                    true,
                    Some(&providers)
                )?,
                "restored OAuth host required"
            );
            ensure!(
                admission.load(Ordering::Acquire),
                "restored host setup closed"
            );
            Ok(Self {
                listener,
                declared,
                providers,
                concurrency,
                admission,
            })
        });
        fn canonical(mut body: syn::Block) -> Option<String> {
            use syn::parse::Parser;
            for statement in &mut body.stmts {
                if let syn::Stmt::Macro(statement) = statement
                    && statement.mac.path.is_ident("ensure")
                {
                    let arguments =
                        syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated
                            .parse2(statement.mac.tokens.clone())
                            .ok()?;
                    statement.mac.tokens = arguments.to_token_stream();
                }
            }
            Some(body.to_token_stream().to_string())
        }
        let expected = canonical(expected).expect("fixed preparation syntax");
        let guarded = |body: &syn::Block| {
            // Parse only these actual top-level ensure arguments before
            // rendering. Typed operators retain jointness; no token is dropped.
            canonical(body.clone()).as_ref() == Some(&expected)
        };
        let logical: syn::Block = syn::parse_quote!({
            ensure!(true && true, "closed");
        });
        let borrowed: syn::Block = syn::parse_quote!({
            ensure!(true & &true, "closed");
        });
        assert_ne!(canonical(logical), canonical(borrowed));
        assert!(guarded(&actual.block));
        for index in 0..actual.block.stmts.len() {
            let mut changed = actual.block.clone();
            changed.stmts.remove(index);
            assert!(!guarded(&changed));
        }
        let providers = actual.block.stmts.iter().position(|stmt| matches!(stmt,
            syn::Stmt::Local(local) if matches!(&local.pat,syn::Pat::Ident(name) if name.ident == "providers")
        )).expect("actual fixed provider preparation");
        let mut early = actual.block.clone();
        early.stmts.swap(0, providers);
        assert!(!guarded(&early));
        let mut foreign = actual.block.clone();
        foreign.stmts[providers] = syn::parse_quote!(let providers = crate::oauth::host::Providers::from_gke_runtime(other_runtime)?;);
        assert!(!guarded(&foreign));
        let mut widened = actual.block.clone();
        widened.stmts[2] = syn::parse_quote!(ensure!((1..=256).contains(&concurrency), "invalid HTTP concurrency"););
        assert!(!guarded(&widened));
    }

    #[test]
    fn startup_installation_retains_both_actual_owners_through_the_fixed_current_and_executor() {
        let actual = method("ConfiguredRestoredHost", "install");
        let expected: syn::Block = syn::parse_quote!({
            let selected = self
                .runtime
                .upgrade()
                .is_some_and(|actual| Arc::ptr_eq(&actual, &runtime));
            if !selected {
                captured.refuse();
                parent.refuse();
                anyhow::bail!("restored configured Runtime changed");
            }
            let routing = crate::oauth::native_management::prepare_restored_listener(
                self, runtime, parent, captured,
            )?;
            crate::oauth::native_management::install_restored_host(routing)
        });
        let guarded = |body: &syn::Block| {
            body.to_token_stream().to_string() == expected.to_token_stream().to_string()
        };
        assert!(guarded(&actual.block));
        for index in 0..actual.block.stmts.len() {
            let mut missing = actual.block.clone();
            missing.stmts.remove(index);
            assert!(!guarded(&missing));
        }
        let mut reset = actual.block.clone();
        reset.stmts[2] = syn::parse_quote!(let routing = crate::oauth::native_management::prepare_restored_listener(self, runtime, parent, recaptured)?;);
        assert!(!guarded(&reset));
        let mut early_publication = actual.block.clone();
        early_publication.stmts.swap(2, 3);
        assert!(!guarded(&early_publication));
        let mut fallback = actual.block.clone();
        *fallback.stmts.last_mut().unwrap() = syn::Stmt::Expr(syn::parse_quote!(Ok(())), None);
        assert!(!guarded(&fallback));
    }
}

enum AppStartupRuntime {
    Ordinary(Box<Runtime>),
    Initial(Box<crate::store::InitialStoreMetadata>),
}

impl AppStartupRuntime {
    fn app(&self) -> &str {
        match self {
            Self::Ordinary(runtime) => runtime.app(),
            Self::Initial(metadata) => metadata.app(),
        }
    }

    fn artifact(&self) -> &crate::artifact::LoadedArtifact {
        match self {
            Self::Ordinary(runtime) => runtime.artifact(),
            Self::Initial(metadata) => metadata.artifact(),
        }
    }
}

impl NativeAppStartup {
    pub(crate) fn selections(
        &self,
    ) -> Result<Vec<crate::oauth::native_management::NativeSelection>> {
        crate::oauth::native_management::selected_profiles(&self.declared, Some(self.runtime.app()))
    }

    pub(crate) fn scopes(&self) -> Result<Vec<day2_capabilities::security_epoch::AuthorityScope>> {
        crate::oauth::native_management::selected_scopes(&self.declared, Some(self.runtime.app()))
    }

    pub(crate) fn prepare(
        self,
        admission: Arc<AtomicBool>,
    ) -> Result<(Arc<crate::web::Host>, tokio::net::TcpListener)> {
        use crate::web::{NativeStartupObservation, NativeStartupStep};
        let mut observed = NativeStartupObservation::new(true, NativeStartupStep::Selection);
        ensure!(
            admission.load(Ordering::Acquire),
            "native App startup admission closed"
        );
        let scopes = self.scopes()?;
        let native_initial = matches!(&self.runtime, AppStartupRuntime::Initial(_));
        let runtime = match self.runtime {
            AppStartupRuntime::Ordinary(runtime) => {
                observed.enter(NativeStartupStep::RuntimeAdmission);
                for scope in &scopes {
                    crate::oauth::native_management::with_current_app_role(
                        scope,
                        crate::oauth::native_management::RuntimePhase::InitialStorage,
                        |stage| stage.check(),
                    )?;
                }
                *runtime
            }
            AppStartupRuntime::Initial(metadata) => {
                let [scope] = scopes.as_slice() else {
                    anyhow::bail!("native App startup scope required")
                };
                observed.enter(NativeStartupStep::InitialStorage);
                crate::oauth::native_management::prepare_initial_app_storage(
                    &metadata,
                    &self.declared,
                )?;
                observed.enter(NativeStartupStep::RuntimeAdmission);
                crate::oauth::native_management::load_initial_app_runtime(scope, *metadata)?
            }
        };
        // The initial Runtime admission has settled its own fixed operation.
        // Host configuration and its read/write units share one new original;
        // no SQL callback may create or renew that operation context.
        let prepare_host = || {
            // Native admission already checked the existing store while its actual
            // participant and stage were held. It must never run an initializer or
            // open ordinary serving SQL again outside that native scope.
            observed.enter(NativeStartupStep::RuntimePostcheck);
            let security = if native_initial {
                None
            } else {
                admit_store(&runtime)?
            };
            ensure!(
                admission.load(Ordering::Acquire),
                "native App startup admission closed"
            );
            if let Some(requirements) = &security {
                requirements.require_runtime()?;
            }
            observed.enter(NativeStartupStep::Configuration);
            let runtime = (self.configure)(runtime)?;
            observed.enter(NativeStartupStep::Providers);
            let providers = match self.providers {
                Some(providers) => providers,
                None => crate::oauth::host::Providers::from_gke_runtime(&runtime)?,
            };
            observed.enter(NativeStartupStep::Receiver);
            let mut runtime = Arc::new(runtime);
            let receiver = crate::oauth::host::app_receiver(&mut runtime, &providers)?;
            ensure!(
                admission.load(Ordering::Acquire),
                "native App startup admission closed"
            );
            observed.enter(NativeStartupStep::Edge);
            let (identity, edge) = self.declared.edge(runtime.app())?;
            observed.enter(NativeStartupStep::Verifier);
            let verifier = crate::iap::Verifier::new(
                &edge.iap_audience,
                &identity.hosted_domain,
                Box::new(crate::iap::GoogleKeys),
            )?;
            if native_initial {
                // app_receiver's Arc::get_mut has already completed. A Weak
                // before it would break configuration; this identity is fixed
                // before Host publication and is never bound by a backup call.
                crate::oauth::native_management::bind_initial_backup_runtime(&runtime)?;
            }
            observed.enter(NativeStartupStep::Host);
            let mut server = LocalServer::bind_edge_listener(
                runtime,
                self.listener,
                edge,
                verifier,
                self.concurrency,
            )?;
            observed.enter(NativeStartupStep::Mount);
            server.mount_oauth(receiver)?;
            println!(
                "{}",
                serde_json::json!({
                    "mode":"edge", "scheme":identity.scheme,
                    "origin":server.origin, "replicas":self.replicas
                })
            );
            observed.enter(NativeStartupStep::HostParts);
            server.into_native_parts(admission)
        };
        let parts = if native_initial {
            let [scope] = scopes.as_slice() else {
                anyhow::bail!("native App startup scope required")
            };
            crate::oauth::native_management::with_app_request(scope, prepare_host)
        } else {
            prepare_host()
        }?;
        observed.complete();
        Ok(parts)
    }
}

async fn serve_configured(
    instance_path: &Path,
    app: &str,
    access: Access<'_>,
    providers: Option<crate::oauth::host::Providers>,
    pair: Option<crate::runtime_pair::Selection>,
    configure: impl FnOnce(Runtime) -> Result<Runtime> + Send + 'static,
) -> Result<()> {
    let published_instance_path = instance_path;
    // Decided from the instance before anything else. An installation that
    // declares an identity provider has no development mode: if it did, the
    // provider would be one flag away from optional.
    let declared = Instance::load(instance_path)?;
    let oauth = crate::oauth::host::require_providers(
        &declared,
        app,
        matches!(access, Access::Edge),
        providers.as_ref(),
    )?;
    match access {
        Access::Development { .. } => ensure!(
            declared.identity.is_none(),
            "development_auth_refused_with_identity"
        ),
        Access::Edge => {
            declared.edge(app)?;
        }
    }
    let initial_storage = oauth && declared.native_bootstrap_for(app)?.is_some();
    let (instance_path, profile, state) = if initial_storage {
        initial_layout(instance_path, app)?
    } else {
        layout(instance_path, app)?
    };
    kernel_guards(&instance_path, &state, profile.resources())?;
    crate::worker::qualify_sandbox()?;
    // Native storage gets its actual holder/writer exclusivity from S3. Do not
    // create an ordinary state lock before that file has been authenticated.
    let _lease = if initial_storage {
        None
    } else {
        Some(serving_lock(&state, app, profile.rolling())?)
    };
    let runtime = if initial_storage {
        let metadata = crate::store::InitialStoreMetadata::load(published_instance_path, app)?;
        metadata.require_input_path(&instance_path)?;
        AppStartupRuntime::Initial(Box::new(metadata))
    } else {
        AppStartupRuntime::Ordinary(Box::new(Runtime::load(&instance_path, app)?))
    };
    if let Some(selection) = &pair {
        let AppStartupRuntime::Ordinary(runtime) = &runtime else {
            anyhow::bail!("ordinary_rolling_profile_required")
        };
        ensure!(
            profile.rolling() && !oauth,
            "ordinary_rolling_profile_required"
        );
        crate::runtime_pair::bind_serving_process(runtime, selection)?;
    }
    if let Ok(expected) = std::env::var("DAY2_EXPECTED_ROLLOUT") {
        let AppStartupRuntime::Ordinary(runtime) = &runtime else {
            anyhow::bail!("ordinary_rolling_profile_required")
        };
        ensure!(profile.rolling(), "ordinary_rolling_profile_required");
        crate::rollout::require_expected_release(runtime, &expected)?;
    }
    // Runtime loading samples the active database binding independently. Check
    // the actual selected code too, so activation between layout and load cannot
    // select a writable artifact outside the kernel-guarded read-only tree.
    let root = instance_path.parent().context("installation root")?;
    artifact_directory(root, runtime.artifact().directory())?;
    ensure!(
        runtime
            .artifact()
            .directory()
            .file_name()
            .and_then(|name| name.to_str())
            == Some(day2_assets::hash_part(runtime.artifact().id())?),
        "active deployment artifact address mismatch"
    );
    let security = match &runtime {
        AppStartupRuntime::Ordinary(runtime) if !oauth => admit_store(runtime)?,
        _ => None,
    };
    if let Ok(expected) = std::env::var("DAY2_EXPECTED_ARTIFACT") {
        ensure!(
            expected == runtime.artifact().id(),
            "deployment_artifact_changed"
        );
    }
    if oauth {
        let concurrency = usize::from(profile.resources().http_concurrency());
        let startup = NativeAppStartup {
            runtime,
            declared,
            providers,
            configure: Box::new(configure),
            listener: tokio::net::TcpListener::bind((std::net::Ipv4Addr::UNSPECIFIED, 8080))
                .await?,
            concurrency,
            replicas: profile.replicas(),
        };
        let admission = Arc::new(AtomicBool::new(true));
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let mut http = tokio::spawn(crate::oauth::native_http::serve_app(
            startup,
            admission.clone(),
            async {
                let _ = shutdown_rx.await;
            },
        ));
        let mut http_finished = false;
        let cause = tokio::select! {
            signal = termination() => signal,
            result = &mut http => {
                http_finished = true;
                result.context("HTTP supervisor failed").and_then(|result| result)
                    .and_then(|()| anyhow::bail!("HTTP server stopped unexpectedly"))
            },
        };
        admission.store(false, Ordering::Release);
        let _ = shutdown_tx.send(());
        let drain = async {
            if !http_finished {
                (&mut http).await.context("HTTP drain failed")?
            } else {
                Ok(())
            }
        };
        tokio::time::timeout(
            Duration::from_secs(u64::from(profile.resources().shutdown_seconds())),
            drain,
        )
        .await
        .context("shutdown grace exceeded; pending work remains recoverable")??;
        return cause;
    }
    let AppStartupRuntime::Ordinary(runtime) = runtime else {
        anyhow::bail!("native storage requires its owning OAuth executor")
    };
    let runtime = *runtime;
    if let Some(requirements) = &security {
        runtime.sql_read(|db| {
            crate::runtime_generation::require_execution(&runtime, db, requirements)
        })?;
    }
    crate::runtime_generation::register_active(&runtime)?;
    if runtime.rolling()
        && runtime.sql_read(|db| crate::runtime_pair::source_quiesced(&runtime, db))?
    {
        return Ok(());
    }
    let runtime = tokio::task::spawn_blocking(move || configure(runtime)).await??;
    let concurrency = usize::from(profile.resources().http_concurrency());
    let server = match access {
        Access::Development {
            actor,
            published_port,
        } => {
            let server =
                LocalServer::bind_container(runtime, actor, published_port, concurrency).await?;
            println!(
                "{}",
                serde_json::json!({
                    "mode":"container-development-auth", "login_url":server.login_url,
                    "origin":server.origin, "replicas":profile.replicas()
                })
            );
            server
        }
        Access::Edge => {
            let (identity, edge) = declared.edge(app)?;
            let server = LocalServer::bind_edge(runtime, identity, edge, concurrency).await?;
            println!(
                "{}",
                serde_json::json!({
                    "mode":"edge", "scheme":identity.scheme,
                    "origin":server.origin, "replicas":profile.replicas()
                })
            );
            server
        }
    };
    let admission = server.admission();
    let serving_health = server.serving_health();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let mut http = tokio::spawn(server.serve(async {
        let _ = shutdown_rx.await;
    }));
    let mut http_finished = false;
    let cause = tokio::select! {
        signal = termination() => signal,
        result = &mut http => {
            http_finished = true;
            result.context("HTTP supervisor failed").and_then(|result| result)
                .and_then(|()| if serving_health.as_ref().is_some_and(|health| health.source_stopped()) {
                    Ok(())
                } else { anyhow::bail!("HTTP server stopped unexpectedly") })
        },
    };
    // Stop admission and new claims first. Existing requests/work may finish;
    // pending intents remain in SQLite and are picked up after the next start.
    admission.stop();
    let _ = shutdown_tx.send(());
    let drain = async {
        if !http_finished {
            (&mut http)
                .await
                .context("HTTP drain failed")
                .and_then(|result| result)
        } else {
            Ok(())
        }
    };
    tokio::time::timeout(
        Duration::from_secs(u64::from(profile.resources().shutdown_seconds())),
        drain,
    )
    .await
    .context("shutdown grace exceeded; pending work remains recoverable")??;
    cause
}

/// Closed native enrollment service entrypoint. Operator-selected boot/profile
/// configuration is read by the service; applications cannot choose a signer,
/// runtime endpoint or process to enroll.
pub fn run_native_enrollment(issuer: bool) -> anyhow::Result<()> {
    crate::security_epoch::native_enrollment::run(issuer)
}

/// Dedicated Controller on its final owning OS thread. No caller PID, URL,
/// signing key, database path or callback selects operational authority.
pub fn run_epoch_controller(instance: &Path, app: &str) -> Result<()> {
    crate::security_epoch::controller::run(instance, app)
}

pub fn qualify_native_enrollment(role: &str) -> anyhow::Result<serde_json::Value> {
    crate::security_epoch::native_enrollment::qualify(role)
}

/// One read-only actual-Controller observation, with no original creation.
pub fn observe_epoch_controller_preparation(instance: &Path, app: &str) -> Result<()> {
    crate::security_epoch::controller::observe_preparation(instance, app)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rolling_serving_leases_exclude_offline_maintenance() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let incumbent = serving_lock(directory.path(), "app", true)?;
        let candidate = serving_lock(directory.path(), "app", true)?;
        assert!(serving_lock(directory.path(), "app", false).is_err());
        drop(incumbent);
        assert!(serving_lock(directory.path(), "app", false).is_err());
        drop(candidate);
        let maintenance = serving_lock(directory.path(), "app", false)?;
        assert!(serving_lock(directory.path(), "app", true).is_err());
        drop(maintenance);
        serving_lock(directory.path(), "app", true)?;
        Ok(())
    }

    #[test]
    fn profile_manifest_digest_uses_exact_reviewed_bytes_without_qualification() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("reviewed-profile.txt");
        let bytes = b"Static supported profile selections, reviewed separately.\n";
        fs::write(&path, bytes)?;
        let result = native_profile_manifest(&path)?;
        ensure!(
            result["runtime_profile"]["manifest"] == day2_capabilities::Digest::new(bytes).as_str()
        );
        ensure!(result["mode"] == "operator_profile_document_digest_only");
        ensure!(result["digest_convention"] == "sha256_raw_file_bytes");
        ensure!(result.get("qualified").is_none() && result.get("authority").is_none());
        let changed = [bytes.as_slice(), b"\n"].concat();
        fs::write(&path, &changed)?;
        ensure!(
            native_profile_manifest(&path)?["runtime_profile"]["manifest"]
                != result["runtime_profile"]["manifest"]
        );
        ensure!(fs::read(&path)? == changed);
        Ok(())
    }

    #[test]
    fn profile_manifest_refuses_nonregular_empty_nontext_and_oversized_inputs() -> Result<()> {
        use std::os::unix::fs::symlink;
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("profile.txt");
        for bytes in [b"".as_slice(), b" \n\t", &[0xff, 0xfe]] {
            fs::write(&path, bytes)?;
            ensure!(native_profile_manifest(&path).is_err());
        }
        fs::write(&path, b"actual retained static document")?;
        let link = directory.path().join("link");
        symlink(&path, &link)?;
        ensure!(native_profile_manifest(&link).is_err());
        ensure!(native_profile_manifest(directory.path()).is_err());
        File::options()
            .write(true)
            .open(&path)?
            .set_len(1024 * 1024 + 1)?;
        ensure!(native_profile_manifest(&path).is_err());
        Ok(())
    }

    #[test]
    fn native_metadata_refuses_unadmitted_artifact_without_creating_state() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let instance = directory.path().join("instance.json");
        fs::write(
            &instance,
            serde_json::to_vec(&json!({
                "installation":"company", "environment":"canary",
                "apps":{"calendar":{"artifact":"missing-artifact","readers":[],"writers":[]}}
            }))?,
        )?;
        ensure!(native_storage_metadata(&instance, "calendar").is_err());
        ensure!(!directory.path().join(".state").exists());
        ensure!(fs::read_dir(directory.path())?.count() == 1);
        Ok(())
    }

    #[test]
    fn shell_layout_and_mount_guards_refuse_writable_app_storage_and_missing_bounds() -> Result<()>
    {
        let selected = crate::oauth::admission::live::tests::selected()?;
        let mut instance = selected.instance().clone();
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let artifact = format!("artifacts/{}", "a".repeat(64));
        fs::create_dir_all(root.join(&artifact))?;
        instance.apps.get_mut("workspace").unwrap().artifact = artifact;
        let path = root.join("instance.json");
        fs::write(&path, serde_json::to_vec(&instance)?)?;
        assert!(shell_layout(&path).is_err());
        instance.oauth_runtime.as_mut().unwrap().shell_resources =
            Some(profile().resources().clone());
        fs::write(&path, serde_json::to_vec(&instance)?)?;
        assert_eq!(shell_layout(&path)?.1.http_concurrency(), 4);
        let runner_dir = root.join("workflow");
        fs::create_dir(&runner_dir)?;
        let runner = runner_dir.join("day2-workflows");
        fs::write(&runner, b"private runner fixture")?;
        fs::write(runner.with_extension("json"), b"{}")?;
        let mounts = "1 0 0:1 / / ro - rootfs rootfs ro\n";
        shell_mount_guards(mounts, &path, &runner)?;
        for writable in [
            root.to_path_buf(),
            root.join(".state"),
            root.join("artifacts"),
            runner_dir,
        ] {
            let mounts = format!(
                "{mounts}2 1 0:2 / {} rw - tmpfs tmpfs rw\n",
                writable.display()
            );
            assert!(shell_mount_guards(&mounts, &path, &runner).is_err());
        }
        instance.apps.get_mut("workspace").unwrap().artifact = "../outside".into();
        fs::write(&path, serde_json::to_vec(&instance)?)?;
        assert!(shell_layout(&path).is_err());
        Ok(())
    }

    fn profile() -> RuntimeProfile {
        serde_json::from_value(json!({"kind":"linux_sqlite_single_v1","resources":{
            "memory_mib":512,"cpu_millis":1000,"process_limit":64,
            "http_concurrency":4,"shutdown_seconds":30
        }}))
        .unwrap()
    }

    #[test]
    fn cgroup_limits_must_be_finite_and_no_weaker_than_profile() -> Result<()> {
        let profile = profile();
        validate_cgroups(
            profile.resources(),
            "536870912\n",
            "100000 100000\n",
            "64\n",
        )?;
        for (memory, cpu, pids) in [
            ("max", "100000 100000", "64"),
            ("536870913", "100000 100000", "64"),
            ("536870912", "max 100000", "64"),
            ("536870912", "100001 100000", "64"),
            ("536870912", "100000 0", "64"),
            ("536870912", "100000 100000 extra", "64"),
            ("536870912", "100000 100000", "65"),
            ("536870912", "100000 100000", "max"),
        ] {
            assert!(validate_cgroups(profile.resources(), memory, cpu, pids).is_err());
        }
        Ok(())
    }

    #[test]
    fn a_pod_enforced_process_limit_does_not_hold_the_container_view_to_the_profile() -> Result<()>
    {
        let pod: RuntimeProfile = serde_json::from_value(
            json!({"kind":"linux_sqlite_single_v1","resources":{
                "memory_mib":512,"cpu_millis":1000,"process_limit":64,"process_limit_enforced_by":"pod",
                "http_concurrency":4,"shutdown_seconds":30
            }}),
        )?;
        let (memory, cpu) = ("536870912", "100000 100000");
        // Kubernetes bounds the pod above the container's cgroup namespace.
        validate_cgroups(pod.resources(), memory, cpu, "max\n")?;
        // The container runtime's own value is not the enforcing bound.
        validate_cgroups(pod.resources(), memory, cpu, "64")?;
        validate_cgroups(pod.resources(), memory, cpu, "629145\n")?;
        assert!(validate_cgroups(pod.resources(), memory, cpu, "0").is_err());
        assert!(validate_cgroups(pod.resources(), memory, cpu, "").is_err());
        assert!(validate_cgroups(pod.resources(), memory, cpu, "-1").is_err());
        // The declaration covers processes only: memory and CPU stay observed.
        assert!(validate_cgroups(pod.resources(), "max", cpu, "max").is_err());
        assert!(validate_cgroups(pod.resources(), memory, "max 100000", "max").is_err());
        // Without the declaration, the container's bound is held to the profile.
        assert!(validate_cgroups(profile().resources(), memory, cpu, "max").is_err());
        assert!(validate_cgroups(profile().resources(), memory, cpu, "629145").is_err());
        Ok(())
    }

    #[test]
    fn longest_mount_controls_access_and_paths_decode_without_traversal() -> Result<()> {
        let mounts = "1 0 0:1 / / ro - overlay overlay ro\n2 1 0:2 / /srv/app/.state rw - ext4 volume rw\n3 1 0:3 / /srv/with\\040space ro - ext4 source ro\n";
        assert!(read_only_mount(
            mounts,
            Path::new("/srv/app/instance.json")
        )?);
        assert!(!read_only_mount(
            mounts,
            Path::new("/srv/app/.state/app.sqlite")
        )?);
        assert!(read_only_mount(mounts, Path::new("/srv/with space/data"))?);
        assert!(!read_only_tree(mounts, Path::new("/srv/app"))?);
        assert!(read_only_tree(mounts, Path::new("/srv/app/artifacts"))?);
        assert!(decode_mount_path("/bad\\099escape").is_err());
        assert!(read_only_mount("invalid", Path::new("/")).is_err());
        let root = tempfile::tempdir()?;
        fs::create_dir(root.path().join(".state"))?;
        assert!(regular_path(root.path(), Path::new("../escape"), true).is_err());
        assert!(regular_path(root.path(), Path::new("/absolute"), true).is_err());
        Ok(())
    }

    #[test]
    fn a_second_replica_cannot_open_the_same_state_volume() -> Result<()> {
        // A concurrently spawned process in the broad harness can inherit
        // the lock until exec, even though this thread dropped its File.
        // Exercise the real lock in an exec'd singleton, not amid other tests'
        // forks. This is isolation, not a retry of a refused reacquisition.
        struct ChildOwner(Option<std::process::Child>);
        impl Drop for ChildOwner {
            fn drop(&mut self) {
                if let Some(child) = &mut self.0 {
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
        }
        let child_case = "deployment::tests::replica_lock_singleton_child";
        let mut child = ChildOwner(Some(
            std::process::Command::new(std::env::current_exe()?)
                .args(["--exact", child_case, "--ignored", "--nocapture"])
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()?,
        ));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            if child
                .0
                .as_mut()
                .context("replica_lock_singleton_missing")?
                .try_wait()?
                .is_some()
            {
                break;
            }
            if std::time::Instant::now() >= deadline {
                anyhow::bail!("replica_lock_singleton_deadline");
            }
            std::thread::yield_now();
        }
        let output = child
            .0
            .take()
            .context("replica_lock_singleton_missing")?
            .wait_with_output()?;
        let stdout = std::str::from_utf8(&output.stdout)?;
        ensure!(
            output.status.success()
                && stdout
                    .lines()
                    .filter(|line| *line == format!("test {child_case} ... ok"))
                    .count()
                    == 1
                && stdout
                    .lines()
                    .filter(
                        |line| line.starts_with("test result: ok. 1 passed; 0 failed; 0 ignored;")
                    )
                    .count()
                    == 1,
            "replica_lock_singleton_failed"
        );
        Ok(())
    }

    #[test]
    #[ignore = "exec'd singleton for actual replica-lock exclusion"]
    fn replica_lock_singleton_child() -> Result<()> {
        let root = tempfile::tempdir()?;
        let first = replica_lock(root.path(), "reports")?;
        assert!(replica_lock(root.path(), "reports").is_err());
        let last = first.try_clone()?;
        drop(first);
        assert!(replica_lock(root.path(), "reports").is_err());
        drop(last);
        replica_lock(root.path(), "reports")?;
        assert!(replica_lock(root.path(), "../escape").is_err());
        Ok(())
    }

    #[test]
    fn installation_layout_is_instance_bound_without_path_or_backend_overrides() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let root = temporary.path();
        let id = "a".repeat(64);
        fs::create_dir_all(root.join("artifacts").join(&id))?;
        fs::create_dir(root.join(".state"))?;
        let instance = root.join("instance.json");
        let approved = json!({
            "installation":"example", "environment":"development",
            "apps":{"reports":{
                "artifact":format!("artifacts/{id}"),"readers":["demo"],"writers":["demo"],
        "runtime":profile()
            }}
        });
        fs::write(&instance, serde_json::to_vec(&approved)?)?;
        let (actual, selected, state) = layout(&instance, "reports")?;
        assert_eq!(actual, instance.canonicalize()?);
        assert_eq!(selected, profile());
        assert_eq!(state, root.canonicalize()?.join(".state"));
        assert!(layout(&instance, "other_app").is_err());
        for path in [
            "../artifacts/escape",
            "/absolute",
            "artifacts/../escape",
            "artifacts/unpinned",
        ] {
            let mut invalid = approved.clone();
            invalid["apps"]["reports"]["artifact"] = path.into();
            fs::write(&instance, serde_json::to_vec(&invalid)?)?;
            assert!(layout(&instance, "reports").is_err());
        }
        let mut missing = approved.clone();
        missing["apps"]["reports"]
            .as_object_mut()
            .context("app binding")?
            .remove("runtime");
        fs::write(&instance, serde_json::to_vec(&missing)?)?;
        assert!(layout(&instance, "reports").is_err());
        let mut temporal = approved.clone();
        temporal["apps"]["reports"]["background"] = json!({
            "kind":"temporal","endpoint":"http://127.0.0.1:7233",
            "namespace":"default","task_queue":"reports"
        });
        fs::write(&instance, serde_json::to_vec(&temporal)?)?;
        assert!(layout(&instance, "reports").is_err());
        fs::write(&instance, serde_json::to_vec(&approved)?)?;
        fs::remove_dir(root.join(".state"))?;
        assert!(layout(&instance, "reports").is_err());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(root.join("artifacts"), root.join(".state"))?;
            assert!(layout(&instance, "reports").is_err());
        }
        Ok(())
    }

    #[test]
    fn initial_layout_uses_desired_code_without_reading_or_creating_serving_state() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let root = temporary.path().canonicalize()?;
        let id = "b".repeat(64);
        fs::create_dir_all(root.join("artifacts").join(&id))?;
        let instance = root.join("instance.json");
        fs::write(
            &instance,
            serde_json::to_vec(&json!({
                "installation":"example", "environment":"development",
                "apps":{"reports":{
                    "artifact":format!("artifacts/{id}"), "readers":["demo"], "writers":["demo"],
                    "runtime":profile()
                }}
            }))?,
        )?;
        let state = root.join(".state");
        assert_eq!(
            initial_layout(&instance, "reports")?.2,
            Path::new(NATIVE_STORAGE_MOUNT)
        );
        assert!(!state.exists(), "desired metadata created serving state");
        fs::write(&state, b"must not inspect this as a directory")?;
        initial_layout(&instance, "reports")?;
        assert_eq!(fs::read(&state)?, b"must not inspect this as a directory");
        assert!(layout(&instance, "reports").is_err());
        fs::remove_file(&state)?;
        fs::create_dir(&state)?;
        let database = state.join("reports.sqlite");
        fs::write(&database, b"not an authority database")?;
        initial_layout(&instance, "reports")?;
        assert_eq!(fs::read(&database)?, b"not an authority database");
        assert!(layout(&instance, "reports").is_err());
        fs::remove_dir_all(&state)?;
        #[cfg(unix)]
        {
            let outside = temporary.path().join("unselected-state");
            fs::create_dir(&outside)?;
            fs::write(outside.join("reports.sqlite"), b"unselected state")?;
            std::os::unix::fs::symlink(&outside, &state)?;
            initial_layout(&instance, "reports")?;
            assert_eq!(
                fs::read(outside.join("reports.sqlite"))?,
                b"unselected state"
            );
            assert!(layout(&instance, "reports").is_err());
        }
        assert!(initial_layout(&instance, "other_app").is_err());
        Ok(())
    }

    #[test]
    fn deployed_active_artifact_uses_database_binding_and_stays_in_read_only_tree() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let root = temporary.path().canonicalize()?;
        let hash = "a".repeat(64);
        let active = root.join("artifacts").join(&hash);
        fs::create_dir_all(&active)?;
        fs::create_dir(root.join(".state"))?;
        let instance = root.join("instance.json");
        fs::write(
            &instance,
            serde_json::to_vec(&json!({
                "installation":"example", "environment":"development",
                "apps":{"reports":{
                    "artifact":"not-yet-activated", "readers":[], "writers":[], "runtime":profile()
                }}
            }))?,
        )?;
        let mut db = rusqlite::Connection::open(root.join(".state/reports.sqlite"))?;
        let tx = db.transaction()?;
        crate::authority_state::upgrade(&tx)?;
        tx.execute(
            "INSERT INTO day2_authority VALUES(1,?1,1,?2,?3,?4)",
            rusqlite::params![
                crate::digest(b"layout-test"),
                json!({"enabled":false,"readers":[],"writers":[],"policy":null}).to_string(),
                format!("sha256:{hash}"),
                active.to_string_lossy()
            ],
        )?;
        tx.commit()?;
        layout(&instance, "reports")?;
        // A content-addressed directory in writable state is still inadmissible.
        let writable = root.join(".state").join(&hash);
        fs::create_dir(&writable)?;
        db.execute(
            "UPDATE day2_authority SET artifact_path=?1",
            [writable.to_string_lossy()],
        )?;
        assert!(layout(&instance, "reports").is_err());
        // A directory name that disagrees with the admitted ID is also rejected.
        db.execute(
            "UPDATE day2_authority SET artifact_path=?1,artifact_id=?2",
            rusqlite::params![
                active.to_string_lossy(),
                format!("sha256:{}", "b".repeat(64))
            ],
        )?;
        assert!(layout(&instance, "reports").is_err());
        Ok(())
    }

    #[test]
    fn activated_artifact_missing_from_the_tree_requires_activation_and_names_both_ids()
    -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let root = temporary.path().canonicalize()?;
        let (activated, desired) = ("a".repeat(64), "b".repeat(64));
        // A release image carries only its own artifact, not the activated one.
        fs::create_dir_all(root.join("artifacts").join(&desired))?;
        fs::create_dir(root.join(".state"))?;
        let instance = root.join("instance.json");
        fs::write(
            &instance,
            serde_json::to_vec(&json!({
                "installation":"example", "environment":"development",
                "apps":{"reports":{
                    "artifact":format!("artifacts/{desired}"), "readers":[], "writers":[],
                    "runtime":profile()
                }}
            }))?,
        )?;
        let missing = root.join("artifacts").join(&activated);
        let mut db = rusqlite::Connection::open(root.join(".state/reports.sqlite"))?;
        let tx = db.transaction()?;
        crate::authority_state::upgrade(&tx)?;
        tx.execute(
            "INSERT INTO day2_authority VALUES(1,?1,1,?2,?3,?4)",
            rusqlite::params![
                crate::digest(b"layout-test"),
                json!({"enabled":false,"readers":[],"writers":[],"policy":null}).to_string(),
                format!("sha256:{activated}"),
                missing.to_string_lossy()
            ],
        )?;
        tx.commit()?;
        let expected = format!(
            "active_artifact_unavailable: the database's activated artifact sha256:{activated} is not present at {}. The instance requests sha256:{desired}, which is not activated. Activate the new artifact with the maintenance workflow before deploying it",
            missing.display()
        );
        let error = layout(&instance, "reports")
            .err()
            .context("layout must refuse")?;
        assert_eq!(format!("{error:#}"), expected);
        // The non-deployment runtime selects code from the same binding.
        let error = Runtime::load(&instance, "reports")
            .err()
            .context("runtime must refuse")?;
        assert_eq!(format!("{error:#}"), expected);
        // When the instance already requests the activated artifact, only the
        // absence is reported. Nothing falls back to another artifact.
        db.execute(
            "UPDATE day2_authority SET artifact_id=?1",
            [format!("sha256:{desired}")],
        )?;
        db.execute(
            "UPDATE day2_authority SET artifact_path=?1",
            [root
                .join("artifacts")
                .join("c".repeat(64))
                .to_string_lossy()],
        )?;
        let error = layout(&instance, "reports")
            .err()
            .context("layout must refuse")?;
        let message = format!("{error:#}");
        assert!(message.starts_with(&format!(
            "active_artifact_unavailable: the database's activated artifact sha256:{desired} is not present at"
        )));
        assert!(!message.contains("The instance requests"));
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn non_linux_cannot_run_the_deployment_profile() {
        assert!(
            kernel_guards(
                Path::new("/instance.json"),
                Path::new("/.state"),
                profile().resources()
            )
            .is_err()
        );
    }
}
