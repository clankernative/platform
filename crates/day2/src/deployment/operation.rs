//! One native exclusion domain for scheduled snapshots and release operations.
//! A helper retains the lock between operator RPCs and lends the actual locked
//! file description to its children. A child therefore retains exclusion even
//! if the helper dies. Socket responses and environment strings grant no
//! business authority; callers still perform ordinary store/operator admission.
use crate::deployment::operation_file_name_data;
use anyhow::{Context, Result, bail, ensure};
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, recvmsg, sendmsg,
};
use std::{
    fs::{self, File, OpenOptions},
    io::{IoSlice, IoSliceMut, Read, Write},
    mem::MaybeUninit,
    os::{
        fd::AsFd,
        unix::{
            fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const SOCKET_ENV: &str = "DAY2_OPERATION_SOCKET";
const STATE_ENV: &str = "DAY2_OPERATION_STATE";
const IO_TIMEOUT: Duration = Duration::from_secs(2);

/// Owned kernel exclusion, never an assertion that a snapshot is current or
/// that a runtime/authority transition is admitted. Never unlink its lock file.
pub struct OperationLease {
    file: File,
    path: PathBuf,
}

fn lock_file(state: &Path, app: &str) -> Result<(File, PathBuf)> {
    let name = operation_file_name_data(app)?;
    ensure!(
        fs::symlink_metadata(state)?.is_dir(),
        "operation_state_directory_required"
    );
    let path = state.canonicalize()?.join(name);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(&path)?;
    ensure!(
        file.metadata()?.is_file(),
        "operation_regular_lock_required"
    );
    Ok((file, path))
}

impl OperationLease {
    pub fn acquire(state: &Path, app: &str) -> Result<Self> {
        let (expected, path) = lock_file(state, app)?;
        let file = match (std::env::var_os(STATE_ENV), std::env::var_os(SOCKET_ENV)) {
            (Some(guard_state), Some(socket))
                if Path::new(&guard_state).canonicalize()? == state.canonicalize()? =>
            {
                let stream = UnixStream::connect(socket).context("operation_guard_unavailable")?;
                loan(&stream)?
            }
            (None, None) | (Some(_), Some(_)) => expected.try_clone()?,
            _ => bail!("incomplete_operation_guard_binding"),
        };
        let lease = Self { file, path };
        lease.check(state, app)?;
        // The loan shares the guard's open file description. A forged or stale
        // independent descriptor cannot acquire a lock held by another owner.
        lease
            .file
            .try_lock()
            .context("another_backup_or_release_owns_this_app")?;
        Ok(lease)
    }

    pub fn for_instance(instance: &Path, app: &str) -> Result<Self> {
        let instance = instance.canonicalize()?;
        let selection = crate::artifact::Instance::load(&instance)?;
        ensure!(
            selection.apps.contains_key(app),
            "operation_app_not_installed"
        );
        // This operator-only path has no genuine native parent or physical
        // alias proof. Refuse BEFORE creating/acquiring a different .state
        // lock; native actions must retain their actual admitted domain.
        ensure!(
            selection.native_bootstrap_for(app)?.is_none(),
            "native_operation_exclusion_owner_required"
        );
        let lease = Self::acquire(
            &instance
                .parent()
                .context("instance directory")?
                .join(".state"),
            app,
        )?;
        // This inspection remains the ordinary RWO path only. Native selection
        // was already refused before any operation-file acquisition.
        if selection.apps[app]
            .runtime
            .as_ref()
            .is_some_and(|profile| profile.rolling())
        {
            require_no_runtime_handoff(&instance, app)?;
        }
        Ok(lease)
    }

    pub fn check(&self, state: &Path, app: &str) -> Result<()> {
        let name = operation_file_name_data(app)?;
        let path = state.canonicalize()?.join(name);
        let current = fs::symlink_metadata(&path)?;
        let owned = self.file.metadata()?;
        ensure!(
            self.path == path
                && current.is_file()
                && current.dev() == owned.dev()
                && current.ino() == owned.ino(),
            "operation_lease_identity_changed"
        );
        Ok(())
    }
}

pub(crate) fn require_no_runtime_handoff(instance: &Path, app: &str) -> Result<()> {
    let release = crate::rollout::inspect_file(instance, app)?;
    ensure!(
        release.is_none_or(|release| !matches!(
            release.kind,
            crate::rollout::ReleaseKind::RuntimePair { .. }
        ) || matches!(
            release.phase,
            crate::rollout::Phase::Complete | crate::rollout::Phase::Aborted
        )),
        "runtime_pair_recovery_required"
    );
    Ok(())
}

fn loan(stream: &UnixStream) -> Result<File> {
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    (&*stream).write_all(b"L")?;
    let mut byte = [0; 1];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut ancillary = RecvAncillaryBuffer::new(&mut space);
    #[cfg(target_os = "linux")]
    let flags = RecvFlags::CMSG_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let flags = RecvFlags::empty();
    let received = recvmsg(
        stream,
        &mut [IoSliceMut::new(&mut byte)],
        &mut ancillary,
        flags,
    )?;
    #[cfg(target_os = "linux")]
    let returned = received.flags & !rustix::net::ReturnFlags::CMSG_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let returned = received.flags;
    ensure!(byte != *b"B", "another_backup_or_release_owns_this_app");
    ensure!(
        received.bytes == 1 && byte == *b"L" && returned.is_empty(),
        "operation_guard_invalid_reply"
    );
    let mut files = Vec::new();
    for message in ancillary.drain() {
        match message {
            RecvAncillaryMessage::ScmRights(descriptors) => files.extend(descriptors),
            _ => bail!("operation_guard_unknown_ancillary"),
        }
    }
    ensure!(files.len() == 1, "operation_guard_one_descriptor_required");
    let file = File::from(files.pop().context("operation descriptor")?);
    rustix::io::fcntl_setfd(&file, rustix::io::FdFlags::CLOEXEC)?;
    Ok(file)
}

fn lend(stream: &UnixStream, lease: &OperationLease) -> Result<()> {
    let descriptors = [lease.file.as_fd()];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut ancillary = SendAncillaryBuffer::new(&mut space);
    ensure!(
        ancillary.push(SendAncillaryMessage::ScmRights(&descriptors)),
        "operation_descriptor_buffer"
    );
    ensure!(
        sendmsg(
            stream,
            &[IoSlice::new(b"L")],
            &mut ancillary,
            SendFlags::empty()
        )? == 1,
        "operation_descriptor_send"
    );
    Ok(())
}

/// Fixed helper supervision, not a workflow runner. Pings never claim the
/// lock, allowing a source-image offsite backup before a rolling release claims
/// exclusion. The first loan claims it nonblockingly; refusal leaves no lease.
pub fn guard(state: &Path, app: &str, socket: &Path, seconds: u64) -> Result<()> {
    ensure!(
        (1..=86_400).contains(&seconds),
        "operation_guard_deadline_bound"
    );
    let (file, path) = lock_file(state, app)?;
    let listener = UnixListener::bind(socket)?;
    fs::set_permissions(socket, fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;
    // PID 1 must handle TERM explicitly so ordinary Pod deletion can close the
    // helper promptly. No operation is detached or force-unlocked on shutdown.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let _entered = runtime.enter();
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    let started = Instant::now();
    let mut claimed = false;
    let lease = OperationLease { file, path };
    while started.elapsed() < Duration::from_secs(seconds) {
        if runtime.block_on(async {
            tokio::select! {
                _ = terminate.recv() => true,
                _ = interrupt.recv() => true,
                _ = tokio::time::sleep(Duration::from_millis(25)) => false,
            }
        }) {
            break;
        }
        let (mut stream, _) = match listener.accept() {
            Ok(connection) => connection,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        stream.set_read_timeout(Some(IO_TIMEOUT))?;
        stream.set_write_timeout(Some(IO_TIMEOUT))?;
        let mut command = [0; 1];
        if stream.read_exact(&mut command).is_err() {
            continue;
        }
        match command[0] {
            b'P' => {
                let _ = stream.write_all(b"P");
            }
            b'L' => {
                lease.check(state, app)?;
                if !claimed {
                    if lease.file.try_lock().is_err() {
                        let _ = stream.write_all(b"B");
                        continue;
                    }
                    claimed = true;
                }
                // A disconnected client does not release the retained owner.
                let _ = lend(&stream, &lease);
            }
            _ => {}
        }
    }
    Ok(())
}

/// Readiness of the helper supervisor only; this never claims exclusion or
/// opens a database. The operator explicitly requests a loan before stopping.
pub fn ping(socket: &Path) -> Result<()> {
    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    stream.write_all(b"P")?;
    let mut reply = [0; 1];
    stream.read_exact(&mut reply)?;
    ensure!(reply == *b"P", "operation_guard_ping_refused");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migration_excludes_even_a_draining_server_and_blocks_new_serving() -> Result<()> {
        run_lock_lifetime_child("deployment::operation::tests::migration_lock_singleton_child")
    }

    #[test]
    #[ignore = "exec'd singleton for original operation-lock assertions"]
    fn migration_lock_singleton_child() -> Result<()> {
        let state = tempfile::tempdir()?;
        let serving = super::super::serving_lock(state.path(), "reports", true)?;
        assert!(super::super::migration_exclusion(state.path(), "reports").is_err());
        drop(serving);
        let migration = super::super::migration_exclusion(state.path(), "reports")?;
        assert!(super::super::serving_lock(state.path(), "reports", true).is_err());
        assert!(OperationLease::acquire(state.path(), "reports").is_err());
        drop(migration);
        drop(super::super::serving_lock(state.path(), "reports", true)?);
        Ok(())
    }

    #[test]
    fn guard_child() -> Result<()> {
        let Some(state) = std::env::var_os("DAY2_TEST_OPERATION_CHILD_STATE") else {
            return Ok(());
        };
        let socket =
            std::env::var_os("DAY2_TEST_OPERATION_CHILD_SOCKET").context("child socket")?;
        guard(Path::new(&state), "reports", Path::new(&socket), 60)
    }

    #[test]
    fn a_real_guard_death_cannot_release_a_borrowing_childs_exclusion() -> Result<()> {
        // Only the exec'd singleton and guard can open this lock. Concurrent
        // forks in this broad harness therefore cannot inherit either OFD.
        // The harness directly owns BOTH children so every failure can kill
        // and reap both, without grandchildren or recycled group/PID authority.
        struct ChildOwner(Option<std::process::Child>);
        impl Drop for ChildOwner {
            fn drop(&mut self) {
                if let Some(child) = &mut self.0 {
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
        }
        let state = tempfile::tempdir()?;
        let socket = state.path().join("op.sock");
        let control_path = state.path().join("stop.sock");
        let control = UnixListener::bind(&control_path)?;
        fs::set_permissions(&control_path, fs::Permissions::from_mode(0o600))?;
        control.set_nonblocking(true)?;
        let mut guard = ChildOwner(Some(
            std::process::Command::new(std::env::current_exe()?)
                .args(["--exact", "deployment::operation::tests::guard_child"])
                .env("DAY2_TEST_OPERATION_CHILD_STATE", state.path())
                .env("DAY2_TEST_OPERATION_CHILD_SOCKET", &socket)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()?,
        ));
        let case = "deployment::operation::tests::guard_death_singleton_child";
        let mut child = ChildOwner(Some(
            std::process::Command::new(std::env::current_exe()?)
                .args(["--exact", case, "--ignored", "--nocapture"])
                .env("DAY2_TEST_OPERATION_CHILD_STATE", state.path())
                .env("DAY2_TEST_OPERATION_CHILD_SOCKET", &socket)
                .env("DAY2_TEST_OPERATION_CONTROL", &control_path)
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()?,
        ));
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut stopped = false;
        loop {
            match control.accept() {
                Ok((mut stream, _)) => {
                    // Darwin can inherit the listener's NONBLOCK flag. This
                    // private one-byte test IPC uses its explicit IO timeout.
                    stream.set_nonblocking(false)?;
                    stream.set_read_timeout(Some(IO_TIMEOUT))?;
                    stream.set_write_timeout(Some(IO_TIMEOUT))?;
                    let mut request = [0; 1];
                    stream
                        .read_exact(&mut request)
                        .context("guard singleton stop request read")?;
                    ensure!(request == *b"K" && !stopped, "guard_singleton_stop_request");
                    let helper = guard.0.as_mut().context("guard_helper_missing")?;
                    helper.kill()?;
                    helper.wait()?;
                    guard.0 = None;
                    // The child proceeds only AFTER the actual helper reaped.
                    stream.write_all(b"D")?;
                    stopped = true;
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(error.into()),
            }
            if child
                .0
                .as_mut()
                .context("guard_singleton_missing")?
                .try_wait()?
                .is_some()
            {
                break;
            }
            ensure!(Instant::now() < deadline, "guard_singleton_deadline");
            std::thread::yield_now();
        }
        ensure!(stopped, "guard_singleton_did_not_stop_helper");
        let output = child
            .0
            .take()
            .context("guard_singleton_missing")?
            .wait_with_output()?;
        let stdout = std::str::from_utf8(&output.stdout)?;
        ensure!(
            output.status.success()
                && stdout
                    .lines()
                    .filter(|line| *line == format!("test {case} ... ok"))
                    .count()
                    == 1
                && stdout
                    .lines()
                    .filter(
                        |line| line.starts_with("test result: ok. 1 passed; 0 failed; 0 ignored;")
                    )
                    .count()
                    == 1,
            "guard_singleton_failed"
        );
        Ok(())
    }

    #[test]
    #[ignore = "exec'd singleton for actual borrowed operation-lock exclusion"]
    fn guard_death_singleton_child() -> Result<()> {
        let state = PathBuf::from(
            std::env::var_os("DAY2_TEST_OPERATION_CHILD_STATE").context("child state")?,
        );
        let socket = PathBuf::from(
            std::env::var_os("DAY2_TEST_OPERATION_CHILD_SOCKET").context("child socket")?,
        );
        let control = std::env::var_os("DAY2_TEST_OPERATION_CONTROL").context("child control")?;
        let started = Instant::now();
        while ping(&socket).is_err() {
            ensure!(
                started.elapsed() < Duration::from_secs(5),
                "guard child did not start"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        // Readiness itself does not reserve the operation domain.
        drop(
            OperationLease::acquire(&state, "reports")
                .context("readiness does not claim exclusion")?,
        );
        let borrower = OperationLease {
            file: loan(&UnixStream::connect(&socket)?)?,
            path: state.canonicalize()?.join("reports.operation.lock"),
        };
        assert!(rustix::io::fcntl_getfd(&borrower.file)?.contains(rustix::io::FdFlags::CLOEXEC));
        let mut stream = UnixStream::connect(control)?;
        stream.set_read_timeout(Some(IO_TIMEOUT))?;
        stream.set_write_timeout(Some(IO_TIMEOUT))?;
        stream.write_all(b"K")?;
        let mut reply = [0; 1];
        stream.read_exact(&mut reply)?;
        ensure!(reply == *b"D", "guard_helper_not_reaped");
        assert!(OperationLease::acquire(&state, "reports").is_err());
        borrower.check(&state, "reports")?;
        drop(borrower);
        drop(
            OperationLease::acquire(&state, "reports")
                .context("last borrower releases exclusion")?,
        );
        Ok(())
    }

    fn singleton_cleanup_contract(source: &str) -> bool {
        use quote::ToTokens;
        let file = syn::parse_file(source).unwrap();
        let items = file
            .items
            .into_iter()
            .find_map(|item| match item {
                syn::Item::Mod(m) if m.ident == "tests" => m.content.map(|(_, items)| items),
                _ => None,
            })
            .unwrap();
        let actual = items
            .into_iter()
            .filter_map(|item| match item {
                syn::Item::Fn(f)
                    if f.sig.ident
                        == "a_real_guard_death_cannot_release_a_borrowing_childs_exclusion" =>
                {
                    Some(f)
                }
                _ => None,
            })
            .collect::<Vec<_>>();
        let [f] = actual.as_slice() else { return false };
        let b = f.block.to_token_stream().to_string();
        let mut rest = b.as_str();
        for expected in [
            "struct ChildOwner (Option < std :: process :: Child >)",
            "impl Drop for ChildOwner",
            "child . kill ()",
            "child . wait ()",
            "let mut guard = ChildOwner (Some",
            "let mut child = ChildOwner (Some",
            "control . accept ()",
            "helper . kill () ?",
            "helper . wait () ?",
            "guard . 0 = None",
            "stream . write_all (b\"D\") ?",
            "guard_singleton_deadline",
            ". take ()",
            ". wait_with_output ()",
        ] {
            let Some((_, tail)) = rest.split_once(expected) else {
                return false;
            };
            rest = tail;
        }
        b.matches(". spawn ()").count() == 2
            && !b.contains("process_group")
            && !b.contains("waitid")
            && !b.contains(". id ()")
    }

    #[test]
    fn singleton_timeout_and_abnormal_exit_keep_both_direct_children_owned_until_cleanup() {
        let prefix = include_str!("operation.rs")
            .split("    fn singleton_cleanup_contract")
            .next()
            .unwrap();
        let source = format!("{prefix}\n}}");
        assert!(singleton_cleanup_contract(&source));
        for (old, new) in [
            (
                "let mut guard = ChildOwner(Some(",
                "let mut guard = unrelated(Some(",
            ),
            (
                "let mut child = ChildOwner(Some(",
                "let mut child = unrelated(Some(",
            ),
            (
                "let _ = child.kill();",
                "let _ = Ok::<(), anyhow::Error>(());",
            ),
            (
                "let _ = child.wait();",
                "let _ = Ok::<(), anyhow::Error>(());",
            ),
            ("helper.wait()?;", "Ok::<(), anyhow::Error>(())?;"),
        ] {
            assert_eq!(
                source.matches(old).count(),
                1,
                "actual cleanup target {old}"
            );
            assert!(
                !singleton_cleanup_contract(&source.replacen(old, new, 1)),
                "removed {old}"
            );
        }
    }

    // These three fixed child cases contain no process spawning. Only their
    // exec'd processes open locks, so unrelated broad-harness forks cannot
    // inherit the descriptions whose last-close semantics they assert.
    fn run_lock_lifetime_child(case: &str) -> Result<()> {
        struct ChildOwner(Option<std::process::Child>);
        impl Drop for ChildOwner {
            fn drop(&mut self) {
                if let Some(child) = &mut self.0 {
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
        }
        let mut child = ChildOwner(Some(
            std::process::Command::new(std::env::current_exe()?)
                .args(["--exact", case, "--ignored", "--nocapture"])
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()?,
        ));
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if child
                .0
                .as_mut()
                .context("operation_singleton_missing")?
                .try_wait()?
                .is_some()
            {
                break;
            }
            ensure!(Instant::now() < deadline, "operation_singleton_deadline");
            std::thread::yield_now();
        }
        let output = child
            .0
            .take()
            .context("operation_singleton_missing")?
            .wait_with_output()?;
        let stdout = std::str::from_utf8(&output.stdout)?;
        ensure!(
            output.status.success()
                && stdout
                    .lines()
                    .filter(|line| *line == format!("test {case} ... ok"))
                    .count()
                    == 1
                && stdout
                    .lines()
                    .filter(
                        |line| line.starts_with("test result: ok. 1 passed; 0 failed; 0 ignored;")
                    )
                    .count()
                    == 1,
            "operation_singleton_failed"
        );
        Ok(())
    }

    #[test]
    fn exclusion_is_per_app_and_releases_only_after_the_last_native_owner() -> Result<()> {
        run_lock_lifetime_child("deployment::operation::tests::last_owner_singleton_child")
    }

    #[test]
    #[ignore = "exec'd singleton for original operation-lock assertions"]
    fn last_owner_singleton_child() -> Result<()> {
        let state = tempfile::tempdir()?;
        let first = OperationLease::acquire(state.path(), "reports")?;
        assert!(OperationLease::acquire(state.path(), "reports").is_err());
        let another_root = tempfile::tempdir()?;
        let _foreign = OperationLease::acquire(another_root.path(), "reports")?;
        assert!(first.check(another_root.path(), "reports").is_err());
        let other = OperationLease::acquire(state.path(), "other")?;
        let (sender, receiver) = UnixStream::pair()?;
        let worker = std::thread::spawn(move || -> Result<()> {
            let mut request = [0; 1];
            (&sender).read_exact(&mut request)?;
            ensure!(request == *b"L", "loan request");
            lend(&sender, &first)
        });
        let lent = OperationLease {
            file: loan(&receiver)?,
            path: state.path().canonicalize()?.join("reports.operation.lock"),
        };
        worker.join().unwrap()?; // The supervisor's own file is now closed.
        lent.check(state.path(), "reports")?;
        assert!(lent.check(state.path(), "other").is_err());
        assert!(OperationLease::acquire(state.path(), "reports").is_err());
        drop(lent);
        let _again = OperationLease::acquire(state.path(), "reports")?;
        drop(other);
        Ok(())
    }

    #[test]
    fn replaced_lock_symlink_and_malformed_loan_refuse() -> Result<()> {
        run_lock_lifetime_child("deployment::operation::tests::invalid_loan_singleton_child")
    }

    #[test]
    #[ignore = "exec'd singleton for original operation-lock assertions"]
    fn invalid_loan_singleton_child() -> Result<()> {
        let state = tempfile::tempdir()?;
        let lease = OperationLease::acquire(state.path(), "reports")?;
        let lock = state.path().join("reports.operation.lock");
        fs::rename(&lock, state.path().join("retained.lock"))?;
        fs::write(&lock, [])?;
        assert!(lease.check(state.path(), "reports").is_err());
        fs::remove_file(&lock)?;
        std::os::unix::fs::symlink("retained.lock", &lock)?;
        assert!(OperationLease::acquire(state.path(), "reports").is_err());
        assert!(OperationLease::acquire(state.path(), "../escape").is_err());
        let (mut sender, receiver) = UnixStream::pair()?;
        let worker = std::thread::spawn(move || {
            let mut request = [0; 1];
            sender.read_exact(&mut request).unwrap();
            sender.write_all(b"L").unwrap(); // An assertion is not a locked FD.
        });
        assert!(loan(&receiver).is_err());
        worker.join().unwrap();
        Ok(())
    }
}

#[cfg(test)]
mod native_operation_domain_tests {
    use super::{OperationLease, operation_file_name_data};
    use anyhow::{Result, ensure};

    #[test]
    fn native_operator_selection_refuses_before_any_separate_state_lock_is_created() -> Result<()> {
        // Reuse the existing complete, strictly decoded native configuration
        // DATA fixture. It constructs no role, process, grant or native owner.
        let selection =
            crate::security_epoch::serving::native_admission_tests::selected_profile_instance()?;
        let app = "workspace";
        let bytes = serde_json::to_vec(&selection)?;
        ensure!(
            selection.native_bootstrap_for(app)?.is_some(),
            "fixture must select a validated native profile"
        );
        let root = tempfile::tempdir()?;
        let instance = root.path().join("instance.json");
        std::fs::write(&instance, &bytes)?;
        let state = root.path().join(".state");
        std::fs::create_dir(&state)?;
        let error = OperationLease::for_instance(&instance, app)
            .err()
            .expect("operator metadata cannot acquire native exclusion");
        assert_eq!(
            error.to_string(),
            "native_operation_exclusion_owner_required"
        );
        assert_eq!(std::fs::read_dir(&state)?.count(), 0);
        Ok(())
    }

    #[test]
    fn one_canonical_operation_name_keeps_app_identity_and_rejects_path_selection() -> Result<()> {
        for app in ["reports", "oauthcalendar", "example_app"] {
            assert_eq!(
                operation_file_name_data(app)?,
                format!("{app}.operation.lock")
            );
        }
        for app in [
            "",
            ".",
            "..",
            "reports/other",
            "../reports",
            "reports.operation.lock",
            "/reports",
            "reports\\other",
        ] {
            assert!(
                operation_file_name_data(app).is_err(),
                "invalid app identity"
            );
        }
        Ok(())
    }
}
