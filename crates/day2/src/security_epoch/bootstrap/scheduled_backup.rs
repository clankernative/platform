// Fixed native root preparation retains the genuine whole parent through
// immutable external birth and all final posts. Drop before Known is refusal.
use super::{
    ActiveControllerStorageContinuity, ActiveLineage, ActiveObservation, CounterRequest,
    EnrolledRoleStage, EpochStore, NativeRole,
};
use crate::security_epoch::{CurrentControllerStoragePhase, storage_authority::PendingBackupRoot};
use anyhow::{Result, ensure};

mod post;
pub(in crate::security_epoch) use post::{
    ScheduledBackupSourcePostLoan, ScheduledBackupSourcePrepareLoan,
};
mod retained_reads;
mod source;
pub(in crate::security_epoch) use source::settle_source_result;
pub(in crate::security_epoch) use source::{
    AppBackupSourceObservation, ControllerBackupSourceLoan, ScheduledBackupSourceGuards,
};

/// Owns the actual same-stage, same-owner interval. This is deliberately not
/// a prepared/active backup root and exposes no SQL, stage, FD or callback.
/// Its sole Known path requires immutable birth and all actual final posts.
pub(in crate::security_epoch) struct PendingScheduledRootBirth<'storage, 'role> {
    physical: Option<CurrentControllerStoragePhase<'storage, 'role>>,
    reads: CounterRequest<'storage>,
    observed: ActiveObservation,
    lineage: &'storage ActiveLineage,
    selection: &'storage EpochStore,
    continuation: &'storage mut bool,
    pending: Option<PendingBackupRoot>,
    known: bool,
    write_identity: RootBirthWriteIdentity,
}

impl ActiveControllerStorageContinuity {
    pub(in crate::security_epoch) fn begin_scheduled_root_birth<'storage, 'role>(
        &'storage mut self,
        mut stage: EnrolledRoleStage<'role>,
    ) -> Result<PendingScheduledRootBirth<'storage, 'role>> {
        ensure!(self.valid, "active_controller_storage_refused");
        // Close the actual continuation BEFORE any authentication, path or IO.
        // Every early failure leaves it closed; no reconstructed owner/retry.
        self.valid = false;
        stage.storage()?.scheduled_backup_root_selection()?;
        let mut reads = self.counter.request(
            &mut stage,
            &self.policy,
            &self.store,
            NativeRole::EpochController,
        )?;
        let mut physical = self
            .storage
            .begin_pending_current_controller()?
            .acquire(stage)?;
        let observed = self
            .lineage
            .read(&self.store, &mut reads, physical.controller_stage()?)?;
        let mut birth = PendingScheduledRootBirth {
            physical: Some(physical),
            reads,
            observed,
            lineage: &self.lineage,
            selection: &self.store,
            continuation: &mut self.valid,
            pending: None,
            known: false,
            write_identity: RootBirthWriteIdentity,
        };
        birth.check()?;
        let requested = birth
            .physical
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("backup_root_phase_missing"))?
            .prepare_scheduled_backup_root();
        // Mandatory independent post even if creation failed; first error wins.
        let checked = birth.check();
        if requested.is_err() || checked.is_err() {
            birth.refuse();
        }
        let pending = requested?;
        checked?;
        birth.pending = Some(pending);
        birth.check()?;
        Ok(birth)
    }
}

impl PendingScheduledRootBirth<'_, '_> {
    pub(in crate::security_epoch) fn create_known(mut self) -> Result<KnownScheduledBackupRoot> {
        self.check()?;
        let physical = self
            .physical
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("backup_root_phase_missing"))?;
        let pending = self
            .pending
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("backup_root_files_missing"))?;
        let stage = physical.controller_stage()?;
        // Private lexical seal from THIS retained whole parent. Pointer values
        // only compare the actual inputs; possession/knowledge of an address
        // cannot construct this borrowed material or grant dispatch authority.
        let permit = RootBirthWritePermit {
            _identity: &self.write_identity,
            reads: std::ptr::from_ref(&self.reads),
            stage: std::ptr::from_ref(stage),
            pending: std::ptr::from_ref(pending),
        };
        let requested = self
            .reads
            .create_scheduled_backup_root(stage, pending, permit);
        let checked = self.check();
        if requested.is_err() || checked.is_err() {
            self.refuse();
        }
        requested?;
        checked?;
        self.confirm_birth()?;
        // Check the OLD observation before the fresh strong read; no refreshed
        // read can repair expired/refused native/observation state.
        let physical = self
            .physical
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("backup_root_phase_missing"))?;
        self.observed = self.lineage.read(
            self.selection,
            &mut self.reads,
            physical.controller_stage()?,
        )?;
        self.check()?;
        self.pending
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("backup_root_files_missing"))?
            .require_confirmed_data()?;
        let pending = self
            .pending
            .take()
            .ok_or_else(|| anyhow::anyhow!("backup_root_files_missing"))?;
        let mut physical = self
            .physical
            .take()
            .ok_or_else(|| anyhow::anyhow!("backup_root_phase_missing"))?;
        self.reads.finish(physical.controller_stage()?)?;
        physical.finish_controller_known()?;
        // Infallible moves only after the consuming actual final native post.
        *self.continuation = true;
        self.known = true;
        Ok(KnownScheduledBackupRoot { pending })
    }

    fn confirm_birth(&mut self) -> Result<()> {
        let confirmation =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<()> {
                self.check()?;
                let physical = self
                    .physical
                    .as_mut()
                    .ok_or_else(|| anyhow::anyhow!("backup_root_phase_missing"))?;
                let pending = self
                    .pending
                    .as_mut()
                    .ok_or_else(|| anyhow::anyhow!("backup_root_files_missing"))?;
                let stage = physical.controller_stage()?;
                // A second one-use lexical permit from the SAME actual creator,
                // never a returned/public token or a reconstructed native parent.
                let permit = RootBirthWritePermit {
                    _identity: &self.write_identity,
                    reads: std::ptr::from_ref(&self.reads),
                    stage: std::ptr::from_ref(stage),
                    pending: std::ptr::from_ref(pending),
                };
                self.reads
                    .confirm_scheduled_backup_root_creation(stage, pending, permit)
            }));
        let confirmation_post =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check()));
        if !matches!(&confirmation, Ok(Ok(()))) || !matches!(&confirmation_post, Ok(Ok(()))) {
            self.refuse();
        }
        match confirmation {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(Err(error)) => Err(error),
            Ok(Ok(())) => match confirmation_post {
                Err(panic) => std::panic::resume_unwind(panic),
                Ok(result) => result,
            },
        }
    }

    fn check(&mut self) -> Result<()> {
        let requested = (|| {
            ensure!(!*self.continuation, "backup_root_parent_released");
            let physical = self
                .physical
                .as_mut()
                .ok_or_else(|| anyhow::anyhow!("backup_root_phase_missing"))?;
            physical.check()?;
            self.lineage.check(
                self.selection,
                &mut self.reads,
                physical.controller_stage()?,
                &mut self.observed,
            )?;
            if let Some(pending) = &mut self.pending {
                physical.check_scheduled_backup_root(pending)?;
            }
            physical.check()
        })();
        if requested.is_err() {
            self.refuse();
        }
        requested
    }

    fn refuse(&mut self) {
        *self.continuation = false;
        self.observed.refuse();
        self.reads.refuse();
        if let Some(physical) = &mut self.physical {
            physical.refuse();
        }
        if let Some(pending) = &mut self.pending {
            pending.refuse();
        }
    }
}

impl Drop for PendingScheduledRootBirth<'_, '_> {
    fn drop(&mut self) {
        // No IO/check/clock/signing in Drop; an unfinished parent is negative.
        // A later row or file cannot reconstitute this actual borrowed parent.
        if !self.known {
            self.refuse();
        }
    }
}

/// Continuity of this successful actual creator only, not a source/capture
/// grant. No constructor from rows/files/markers, positive reboot or getter.
pub(in crate::security_epoch) struct KnownScheduledBackupRoot {
    pending: PendingBackupRoot,
}

// The only initializer is the genuine whole-parent factory above. No Clone,
// serialization, independent factory or value/boolean can supply this borrow.
struct RootBirthWriteIdentity;

pub(in crate::security_epoch) struct RootBirthWritePermit<'parent, 'connection, 'role> {
    _identity: &'parent RootBirthWriteIdentity,
    reads: *const CounterRequest<'connection>,
    stage: *const EnrolledRoleStage<'role>,
    pending: *const PendingBackupRoot,
}

impl RootBirthWritePermit<'_, '_, '_> {
    pub(in crate::security_epoch) fn require_actual(
        &self,
        reads: &CounterRequest<'_>,
        stage: &EnrolledRoleStage<'_>,
        pending: &PendingBackupRoot,
    ) -> Result<()> {
        ensure!(
            std::ptr::addr_eq(self.reads, std::ptr::from_ref(reads))
                && std::ptr::addr_eq(self.stage, std::ptr::from_ref(stage))
                && std::ptr::addr_eq(self.pending, std::ptr::from_ref(pending)),
            "backup_root_creator_inputs_changed"
        );
        Ok(())
    }
}

// Concrete owner compiler controls, in this isolated owning child.
const _: () = {
    macro_rules! assert_not_impl {
        ($type:ty, $bound:path) => {{
            trait Ambiguous<T> {
                fn check() {}
            }
            impl<T: ?Sized> Ambiguous<()> for T {}
            impl<T: ?Sized + $bound> Ambiguous<u8> for T {}
            let _ = <$type as Ambiguous<_>>::check;
        }};
    }
    assert_not_impl!(PendingScheduledRootBirth<'static, 'static>, Clone);
    assert_not_impl!(PendingScheduledRootBirth<'static, 'static>, Copy);
    assert_not_impl!(PendingScheduledRootBirth<'static, 'static>, Default);
    assert_not_impl!(PendingScheduledRootBirth<'static, 'static>, std::fmt::Debug);
    assert_not_impl!(PendingScheduledRootBirth<'static, 'static>, Send);
    assert_not_impl!(PendingScheduledRootBirth<'static, 'static>, Sync);
    assert_not_impl!(
        PendingScheduledRootBirth<'static, 'static>,
        serde::Serialize
    );
    assert_not_impl!(
        PendingScheduledRootBirth<'static, 'static>,
        serde::Deserialize<'static>
    );
    assert_not_impl!(
        PendingScheduledRootBirth<'static, 'static>,
        std::os::fd::AsFd
    );
    assert_not_impl!(
        PendingScheduledRootBirth<'static, 'static>,
        std::os::fd::AsRawFd
    );
    assert_not_impl!(
        PendingScheduledRootBirth<'static, 'static>,
        std::os::fd::IntoRawFd
    );
    assert_not_impl!(PendingScheduledRootBirth<'static, 'static>, std::ops::Deref);
    assert_not_impl!(
        PendingScheduledRootBirth<'static, 'static>,
        AsRef<std::fs::File>
    );
    assert_not_impl!(
        PendingScheduledRootBirth<'static, 'static>,
        std::borrow::Borrow<std::fs::File>
    );
    assert_not_impl!(RootBirthWritePermit<'static, 'static, 'static>, Clone);
    assert_not_impl!(RootBirthWritePermit<'static, 'static, 'static>, Copy);
    assert_not_impl!(RootBirthWritePermit<'static, 'static, 'static>, Default);
    assert_not_impl!(
        RootBirthWritePermit<'static, 'static, 'static>,
        std::fmt::Debug
    );
    assert_not_impl!(RootBirthWritePermit<'static, 'static, 'static>, Send);
    assert_not_impl!(RootBirthWritePermit<'static, 'static, 'static>, Sync);
    assert_not_impl!(
        RootBirthWritePermit<'static, 'static, 'static>,
        serde::Serialize
    );
    assert_not_impl!(
        RootBirthWritePermit<'static, 'static, 'static>,
        serde::Deserialize<'static>
    );
    assert_not_impl!(KnownScheduledBackupRoot, Clone);
    assert_not_impl!(KnownScheduledBackupRoot, Copy);
    assert_not_impl!(KnownScheduledBackupRoot, Default);
    assert_not_impl!(KnownScheduledBackupRoot, std::fmt::Debug);
    assert_not_impl!(KnownScheduledBackupRoot, Send);
    assert_not_impl!(KnownScheduledBackupRoot, Sync);
    assert_not_impl!(KnownScheduledBackupRoot, serde::Serialize);
    assert_not_impl!(KnownScheduledBackupRoot, serde::Deserialize<'static>);
    assert_not_impl!(KnownScheduledBackupRoot, std::os::fd::AsFd);
    assert_not_impl!(KnownScheduledBackupRoot, std::os::fd::AsRawFd);
    assert_not_impl!(KnownScheduledBackupRoot, std::os::fd::IntoRawFd);
    assert_not_impl!(KnownScheduledBackupRoot, std::ops::Deref);
    assert_not_impl!(KnownScheduledBackupRoot, AsRef<std::fs::File>);
    assert_not_impl!(KnownScheduledBackupRoot, std::borrow::Borrow<std::fs::File>);
    #[cfg(target_os = "linux")]
    {
        assert_not_impl!(
            PendingScheduledBackupCapture<'static, 'static, 'static, 'static, 'static, 'static>,
            Clone
        );
        assert_not_impl!(
            PendingScheduledBackupCapture<'static, 'static, 'static, 'static, 'static, 'static>,
            Copy
        );
        assert_not_impl!(
            PendingScheduledBackupCapture<'static, 'static, 'static, 'static, 'static, 'static>,
            Default
        );
        assert_not_impl!(
            PendingScheduledBackupCapture<'static, 'static, 'static, 'static, 'static, 'static>,
            std::fmt::Debug
        );
        assert_not_impl!(
            PendingScheduledBackupCapture<'static, 'static, 'static, 'static, 'static, 'static>,
            Send
        );
        assert_not_impl!(
            PendingScheduledBackupCapture<'static, 'static, 'static, 'static, 'static, 'static>,
            Sync
        );
        assert_not_impl!(
            PendingScheduledBackupCapture<'static, 'static, 'static, 'static, 'static, 'static>,
            serde::Serialize
        );
        assert_not_impl!(
            PendingScheduledBackupCapture<'static, 'static, 'static, 'static, 'static, 'static>,
            serde::Deserialize<'static>
        );
        assert_not_impl!(
            PendingScheduledBackupCapture<'static, 'static, 'static, 'static, 'static, 'static>,
            std::os::fd::AsFd
        );
        assert_not_impl!(
            PendingScheduledBackupCapture<'static, 'static, 'static, 'static, 'static, 'static>,
            std::os::fd::AsRawFd
        );
        assert_not_impl!(
            PendingScheduledBackupCapture<'static, 'static, 'static, 'static, 'static, 'static>,
            std::os::fd::IntoRawFd
        );
        assert_not_impl!(
            PendingScheduledBackupCapture<'static, 'static, 'static, 'static, 'static, 'static>,
            std::ops::Deref
        );
        assert_not_impl!(
            PendingScheduledBackupCapture<'static, 'static, 'static, 'static, 'static, 'static>,
            AsRef<std::fs::File>
        );
        assert_not_impl!(
            PendingScheduledBackupCapture<'static, 'static, 'static, 'static, 'static, 'static>,
            std::borrow::Borrow<std::fs::File>
        );
        assert_not_impl!(RootAttemptWritePermit<'static, 'static, 'static>, Clone);
        assert_not_impl!(RootAttemptWritePermit<'static, 'static, 'static>, Copy);
        assert_not_impl!(RootAttemptWritePermit<'static, 'static, 'static>, Default);
        assert_not_impl!(
            RootAttemptWritePermit<'static, 'static, 'static>,
            std::fmt::Debug
        );
        assert_not_impl!(RootAttemptWritePermit<'static, 'static, 'static>, Send);
        assert_not_impl!(RootAttemptWritePermit<'static, 'static, 'static>, Sync);
        assert_not_impl!(
            RootAttemptWritePermit<'static, 'static, 'static>,
            serde::Serialize
        );
        assert_not_impl!(
            RootAttemptWritePermit<'static, 'static, 'static>,
            serde::Deserialize<'static>
        );
        assert_not_impl!(
            RootAttemptWritePermit<'static, 'static, 'static>,
            std::os::fd::AsFd
        );
        assert_not_impl!(
            RootAttemptWritePermit<'static, 'static, 'static>,
            std::os::fd::AsRawFd
        );
        assert_not_impl!(
            RootAttemptWritePermit<'static, 'static, 'static>,
            std::ops::Deref
        );
    }
};

#[cfg(test)]
mod tests {
    use quote::ToTokens;

    fn is_root_birth_drop(item: &syn::ItemImpl) -> bool {
        matches!(&*item.self_ty, syn::Type::Path(path) if path.qself.is_none() && path.path.segments.last().is_some_and(|segment| segment.ident == "PendingScheduledRootBirth"))
            && item
                .trait_
                .as_ref()
                .is_some_and(|(_, path, _)| path.is_ident("Drop"))
    }

    #[test]
    fn root_birth_cleanup_selector_rejects_a_prefix_impostor_and_an_inherent_drop() {
        let parsed = syn::parse_file(include_str!("scheduled_backup.rs")).unwrap();
        let actual = parsed
            .items
            .into_iter()
            .filter_map(|item| match item {
                syn::Item::Impl(item) if is_root_birth_drop(&item) => Some(item),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(actual.len(), 1);
        let mut prefix = actual[0].clone();
        let syn::Type::Path(path) = &mut *prefix.self_ty else {
            unreachable!()
        };
        path.path.segments.last_mut().unwrap().ident =
            syn::parse_quote!(PendingScheduledRootBirthPretend);
        assert!(!is_root_birth_drop(&prefix));
        let mut inherent = actual[0].clone();
        inherent.trait_ = None;
        assert!(!is_root_birth_drop(&inherent));
    }

    fn method(source: &str, name: &str) -> String {
        let parsed = syn::parse_file(source).unwrap();
        let mut found = Vec::new();
        for item in parsed.items {
            if let syn::Item::Impl(item) = item {
                if name == "check_durability_profile"
                    && !item
                        .self_ty
                        .to_token_stream()
                        .to_string()
                        .starts_with("CurrentVolumePhase")
                {
                    continue;
                }
                if name == "drop" && !is_root_birth_drop(&item) {
                    continue;
                }
                for member in item.items {
                    if let syn::ImplItem::Fn(f) = member
                        && f.sig.ident == name
                    {
                        found.push(f.block.to_token_stream().to_string());
                    }
                }
            }
        }
        assert_eq!(found.len(), 1, "actual method {name}");
        found.pop().unwrap()
    }
    fn ordered(code: &str, sequence: &[&str]) -> bool {
        let mut tail = code;
        for target in sequence {
            let Some((_, rest)) = tail.split_once(target) else {
                return false;
            };
            tail = rest;
        }
        true
    }
    fn creator_guard(source: &str) -> bool {
        let begin = method(source, "begin_scheduled_root_birth");
        let finish = method(source, "create_known");
        ordered(
            &begin,
            &[
                "self . valid = false",
                "scheduled_backup_root_selection",
                "counter . request",
                "begin_pending_current_controller",
                "lineage . read",
                "birth . check",
                "prepare_scheduled_backup_root",
                "let checked = birth . check",
                "requested ?",
                "checked ?",
                "birth . pending = Some",
                "birth . check",
            ],
        ) && !begin.contains("finish_controller_known")
            && ordered(
                &finish,
                &[
                    "self . check",
                    "create_scheduled_backup_root",
                    "let checked = self . check",
                    "requested ?",
                    "checked ?",
                    "self . confirm_birth () ?",
                    "self . lineage . read",
                    "self . check",
                    "require_confirmed_data",
                    "self . pending . take",
                    "self . reads . finish",
                    "physical . finish_controller_known",
                    "self . continuation = true",
                    "self . known = true",
                    "KnownScheduledBackupRoot",
                ],
            )
            && !finish.contains("NativeAcquisition")
            && !finish.contains("begin_current_stage")
            && method(source, "drop").contains("if ! self . known { self . refuse")
    }
    #[test]
    fn actual_creator_keeps_whole_parent_until_external_known_and_all_final_posts() {
        let source = include_str!("scheduled_backup.rs")
            .split("#[cfg(test)]")
            .next()
            .unwrap();
        assert!(creator_guard(source));
        for (old, new) in [
            ("self.valid = false;", "self.valid = true;"),
            (
                "stage.storage()?.scheduled_backup_root_selection()?;",
                "stage.require_current_role()?;",
            ),
            ("let checked = self.check();", "let checked = Ok(());"),
            (
                "self.reads.finish(physical.controller_stage()?)?;",
                "Ok::<(), anyhow::Error>(())?;",
            ),
            (
                "physical.finish_controller_known()?;",
                "Ok::<(), anyhow::Error>(())?;",
            ),
            ("if !self.known", "if self.known"),
        ] {
            assert_eq!(
                source.matches(old).count(),
                1,
                "actual mutation target {old}"
            );
            assert!(
                !creator_guard(&source.replacen(old, new, 1)),
                "removed {old}"
            );
        }
    }

    fn native_guard(source: &str) -> bool {
        let prepare = method(source, "prepare_scheduled_backup_root");
        ordered(
            &prepare,
            &[
                "VolumeAdmission :: Admitted",
                "ProviderAuthentication :: ConnectionRequest",
                "check_directory",
                "scheduled_backup_root_selection",
                "capture_same_owner",
                "profile . digest",
                "getrandom :: fill",
                "check_directory",
                "PendingRootFiles :: create_pending",
                "check_directory",
                "let checked = self . resources . check_current",
                "requested ?",
                "checked ?",
            ],
        ) && !prepare.contains("check_durability_profile")
            && !prepare.contains("acquire_material")
            && !prepare.contains("StorageBootstrap")
            && !prepare.contains("restore")
    }
    #[test]
    fn actual_native_creator_requires_admitted_volume_and_does_not_relabel_warm_durability() {
        let source = include_str!("../storage_authority/native_volume/scheduled_backup.rs");
        assert!(native_guard(source));
        let actual = method(source, "prepare_scheduled_backup_root");
        for (old, new) in [
            ("VolumeAdmission::Admitted", "VolumeAdmission::Observed"),
            (
                "ProviderAuthentication::ConnectionRequest",
                "ProviderAuthentication::StorageBootstrap",
            ),
            (
                "scheduled_backup_root_selection()?",
                "capture_same_owner()?",
            ),
            (
                "self.check_directory(directory, anchor)?;",
                "self.check_durability_profile()?;",
            ),
        ] {
            let syntax = |text: &str| {
                if let Ok(expression) = syn::parse_str::<syn::Expr>(text) {
                    expression.to_token_stream().to_string()
                } else {
                    syn::parse_str::<syn::Stmt>(text)
                        .unwrap()
                        .to_token_stream()
                        .to_string()
                }
            };
            let expected = if old.starts_with("self.check_directory") {
                3
            } else {
                1
            };
            let old = syntax(old);
            let new = syntax(new);
            assert_eq!(
                actual.matches(&old).count(),
                expected,
                "actual creator targets {old}"
            );
            for ordinal in 0..expected {
                let position = actual.match_indices(&old).nth(ordinal).unwrap().0;
                let mut changed = actual.clone();
                changed.replace_range(position..position + old.len(), &new);
                let fixture = format!(
                    "impl CurrentVolumePhase {{ fn prepare_scheduled_backup_root() {changed} }}"
                );
                assert!(
                    !native_guard(&fixture),
                    "actual native mutant {old}, boundary {ordinal}"
                );
            }
        }
        let volume = include_str!("../storage_authority/native_volume.rs");
        let warm = method(volume, "check_durability_profile");
        assert!(ordered(
            &warm,
            &[
                "ProviderAuthentication :: ConnectionRequest",
                "VolumeAdmission :: Refused",
                "acquisition . refuse",
                "storage_durability_requires_initial_admission"
            ]
        ));
    }

    fn caught_post(body: &str, name: &str, expected: &syn::Expr) -> bool {
        let body: syn::Block = syn::parse_str(body).unwrap();
        let Some(init) = body.stmts.iter().find_map(|stmt| match stmt {
            syn::Stmt::Local(local) if matches!(&local.pat, syn::Pat::Ident(p) if p.ident == name) => local.init.as_ref(),
            _ => None,
        }) else { return false; };
        let syn::Expr::Call(catch) = init.expr.as_ref() else {
            return false;
        };
        if catch.func.to_token_stream().to_string() != "std :: panic :: catch_unwind"
            || catch.args.len() != 1
        {
            return false;
        }
        let Some(syn::Expr::Call(safe)) = catch.args.first() else {
            return false;
        };
        if safe.func.to_token_stream().to_string() != "std :: panic :: AssertUnwindSafe"
            || safe.args.len() != 1
        {
            return false;
        }
        let Some(syn::Expr::Closure(closure)) = safe.args.first() else {
            return false;
        };
        if !closure.inputs.is_empty() {
            return false;
        }
        let mut actual = closure.body.as_ref();
        while let syn::Expr::Block(block) = actual {
            if !block.attrs.is_empty() || block.label.is_some() {
                return false;
            }
            let [syn::Stmt::Expr(inner, None)] = block.block.stmts.as_slice() else {
                return false;
            };
            actual = inner;
        }
        actual.to_token_stream().to_string() == expected.to_token_stream().to_string()
    }

    fn confirmation_guard(creator: &str, counter: &str) -> bool {
        let confirm = method(creator, "confirm_birth");
        let read = method(counter, "confirm_scheduled_backup_root_creation");
        ordered(
            &confirm,
            &[
                "self . check",
                "physical . controller_stage",
                "RootBirthWritePermit",
                "self . reads . confirm_scheduled_backup_root_creation",
                "let confirmation_post",
                "self . refuse",
                "match confirmation",
                "match confirmation_post",
            ],
        ) && caught_post(
            &confirm,
            "confirmation_post",
            &syn::parse_quote!(self.check()),
        ) && ordered(
            &read,
            &[
                "permit . require_actual (self , stage , pending)",
                "self . connection . purpose == NativeRole :: EpochController",
                "self . check",
                "scheduled_backup_root_selection",
                "pending . begin_confirmation_data (& self . connection . store)",
                "self . check",
                "self . connection . credential . authorization",
                "acquisition . remaining",
                "http . request_with_ceiling",
                "Route :: ScheduledBackupRootRead",
                "pending . observe_confirmation_data",
                "let checked",
                "pending . refuse",
                "self . refuse",
                "stage . refuse_serving",
                "match requested",
                "match checked",
            ],
        ) && caught_post(&read, "checked", &syn::parse_quote!(self.check(stage)))
            && !confirm.contains("finish_controller_known")
            && !confirm.contains("NativeAcquisition :: begin")
            && !read.contains("finish_controller_known")
            && !read.contains("NativeAcquisition :: begin")
    }

    #[test]
    fn actual_confirmation_keeps_creator_inputs_and_real_counter_and_parent_posts_on_error_and_panic()
     {
        let creator = include_str!("scheduled_backup.rs")
            .split("#[cfg(test)]")
            .next()
            .unwrap();
        let counter = include_str!("../authenticated_reads/connection.rs")
            .split("#[cfg(test)]")
            .next()
            .unwrap();
        assert!(creator_guard(creator));
        assert!(confirmation_guard(creator, counter));
        // Replace the ACTUAL named local initializer through the AST. Native
        // formatting may use a transparent closure block, not a second call.
        for (source, name, post, is_creator) in [
            (creator, "confirm_birth", "confirmation_post", true),
            (
                counter,
                "confirm_scheduled_backup_root_creation",
                "checked",
                false,
            ),
        ] {
            let mut parsed = syn::parse_file(source).unwrap();
            let mut changed = 0;
            for item in &mut parsed.items {
                if let syn::Item::Impl(item) = item {
                    for member in &mut item.items {
                        if let syn::ImplItem::Fn(f) = member
                            && f.sig.ident == name
                        {
                            for stmt in &mut f.block.stmts {
                                if let syn::Stmt::Local(local) = stmt
                                    && matches!(&local.pat, syn::Pat::Ident(p) if p.ident == post)
                                {
                                    *local.init.as_mut().unwrap().expr =
                                        syn::parse_quote!(Ok(Ok(())));
                                    changed += 1;
                                }
                            }
                        }
                    }
                }
            }
            assert_eq!(changed, 1);
            let mutated = parsed.to_token_stream().to_string();
            assert!(!if is_creator {
                confirmation_guard(&mutated, counter)
            } else {
                confirmation_guard(creator, &mutated)
            });
        }
        for (old, replacement) in [
            ("self.confirm_birth()?;", "Ok::<(), anyhow::Error>(())?;"),
            (".require_confirmed_data()?;", ";"),
        ] {
            assert_eq!(creator.matches(old).count(), 1);
            assert!(!creator_guard(&creator.replacen(old, replacement, 1)));
        }
    }
}

#[cfg(test)]
mod writer_tests {
    use quote::ToTokens;
    fn guarded(source: &str) -> bool {
        let file = syn::parse_file(source).unwrap();
        let mut methods = Vec::new();
        for item in file.items {
            if let syn::Item::Impl(item) = item {
                for member in item.items {
                    if let syn::ImplItem::Fn(f) = member
                        && f.sig.ident == "create_scheduled_backup_root"
                    {
                        methods.push(f);
                    }
                }
            }
        }
        if methods.len() != 1 {
            return false;
        }
        let method = &methods[0];
        let signature = method.sig.to_token_stream().to_string();
        let body = method.block.to_token_stream().to_string();
        let Some((before, after)) = body.split_once("http . request_with_ceiling") else {
            return false;
        };
        signature.contains("RootBirthWritePermit")
            && before.contains("permit . require_actual (self , stage , pending)")
            && before.contains("self . connection . purpose == NativeRole :: EpochController")
            && before.contains("pending . submit_birth_data (& self . connection . store)")
            && after.contains("Route :: ScheduledBackupRootCommit")
            && after.contains("pending . observe_birth_data")
            && after.contains("let checked = self . check (stage)")
            && after.contains("pending . refuse")
            && after.contains("requested ? ; checked")
    }
    #[test]
    fn actual_fixed_write_requires_whole_parent_seal_and_keeps_generic_reads_write_refusing() {
        let source = include_str!("../authenticated_reads/connection.rs");
        assert!(guarded(source));
        let parsed = syn::parse_file(source).unwrap();
        let mut selected = None;
        for item in &parsed.items {
            if let syn::Item::Impl(item) = item {
                for member in &item.items {
                    if let syn::ImplItem::Fn(f) = member
                        && f.sig.ident == "create_scheduled_backup_root"
                    {
                        assert!(selected.is_none());
                        selected = Some(f.to_token_stream().to_string());
                    }
                }
            }
        }
        let selected = format!("impl CounterRequest<'_> {{ {} }}", selected.unwrap());
        for (old, new) in [
            (
                "permit . require_actual (self , stage , pending) ? ;",
                "Ok (()) ? ;",
            ),
            (
                "self . connection . purpose == NativeRole :: EpochController",
                "self . connection . purpose == NativeRole :: AppHost",
            ),
            ("pending . observe_birth_data (& bytes)", "Ok (())"),
            ("Route :: ScheduledBackupRootCommit", "Route :: EpochCommit"),
        ] {
            assert_eq!(
                selected.matches(old).count(),
                1,
                "actual write target {old}"
            );
            assert!(
                !guarded(&selected.replacen(old, new, 1)),
                "write guard mutant {old}"
            );
        }
        let source = parsed;
        let route = source
            .items
            .iter()
            .find_map(|i| match i {
                syn::Item::Fn(f) if f.sig.ident == "counter_read_route" => {
                    Some(f.block.to_token_stream().to_string())
                }
                _ => None,
            })
            .unwrap();
        assert!(!route.contains("EpochCommit"));
        assert!(route.contains("epoch_counter_request_write_or_route_refused"));
    }
}

#[cfg(test)]
mod seal_tests {
    use quote::ToTokens;
    use syn::visit::Visit;
    fn guarded(source: &str) -> bool {
        let parsed = syn::parse_file(source).unwrap();
        struct Constructions {
            owner: Option<String>,
            method: Option<String>,
            all: Vec<(Option<String>, Option<String>, String)>,
        }
        impl<'a> Visit<'a> for Constructions {
            fn visit_item_impl(&mut self, item: &'a syn::ItemImpl) {
                let before = self.owner.take();
                self.owner = match item.self_ty.as_ref() {
                    syn::Type::Path(t) => t.path.segments.last().map(|s| s.ident.to_string()),
                    _ => None,
                };
                syn::visit::visit_item_impl(self, item);
                self.owner = before;
            }
            fn visit_impl_item_fn(&mut self, item: &'a syn::ImplItemFn) {
                let before = self.method.replace(item.sig.ident.to_string());
                syn::visit::visit_impl_item_fn(self, item);
                self.method = before;
            }
            fn visit_expr_struct(&mut self, value: &'a syn::ExprStruct) {
                if value
                    .path
                    .segments
                    .last()
                    .is_some_and(|p| p.ident == "RootBirthWritePermit")
                {
                    self.all.push((
                        self.owner.clone(),
                        self.method.clone(),
                        value.to_token_stream().to_string(),
                    ));
                }
                syn::visit::visit_expr_struct(self, value);
            }
        }
        let mut found = Constructions {
            owner: None,
            method: None,
            all: Vec::new(),
        };
        found.visit_file(&parsed);
        let expected: syn::Expr = syn::parse_quote!(RootBirthWritePermit {
            _identity: &self.write_identity,
            reads: std::ptr::from_ref(&self.reads),
            stage: std::ptr::from_ref(stage),
            pending: std::ptr::from_ref(pending),
        });
        let expected = expected.to_token_stream().to_string();
        if found.all.len() != 2
            || found.all.iter().any(|(owner, _, value)| {
                owner.as_deref() != Some("PendingScheduledRootBirth") || *value != expected
            })
        {
            return false;
        }
        let names = found
            .all
            .iter()
            .map(|(_, name, _)| name.as_deref())
            .collect::<std::collections::BTreeSet<_>>();
        if names
            != [Some("create_known"), Some("confirm_birth")]
                .into_iter()
                .collect()
        {
            return false;
        }
        let mut create = None;
        let mut confirm = None;
        let mut binding = None;
        for item in parsed.items {
            if let syn::Item::Impl(item) = item {
                for item in item.items {
                    if let syn::ImplItem::Fn(f) = item {
                        let text = f.block.to_token_stream().to_string();
                        match f.sig.ident.to_string().as_str() {
                            "create_known" => create = Some(text),
                            "confirm_birth" => confirm = Some(text),
                            "require_actual" => binding = Some(text),
                            _ => (),
                        }
                    }
                }
            }
        }
        let (Some(create), Some(confirm), Some(bound)) = (create, confirm, binding) else {
            return false;
        };
        let expected_binding: syn::Block = syn::parse_quote!({
            ensure!(
                std::ptr::addr_eq(self.reads, std::ptr::from_ref(reads))
                    && std::ptr::addr_eq(self.stage, std::ptr::from_ref(stage))
                    && std::ptr::addr_eq(self.pending, std::ptr::from_ref(pending)),
                "backup_root_creator_inputs_changed"
            );
            Ok(())
        });
        bound == expected_binding.to_token_stream().to_string()
            && create.contains(&expected)
            && confirm.contains(&expected)
            && create.contains("create_scheduled_backup_root (stage , pending , permit)")
            && confirm.contains("confirm_scheduled_backup_root_creation (stage , pending , permit)")
    }
    #[test]
    fn actual_lexical_seal_has_only_write_and_confirmation_in_the_same_whole_parent() {
        let source = include_str!("scheduled_backup.rs")
            .split("#[cfg(test)]")
            .next()
            .unwrap();
        assert!(guarded(source));
        for (old, new) in [
            (
                "reads: std::ptr::from_ref(&self.reads)",
                "reads: std::ptr::from_ref(&other.reads)",
            ),
            (
                "stage: std::ptr::from_ref(stage)",
                "stage: std::ptr::from_ref(other_stage)",
            ),
            (
                "pending: std::ptr::from_ref(pending)",
                "pending: std::ptr::from_ref(other_pending)",
            ),
            (
                "std::ptr::addr_eq(self.reads, std::ptr::from_ref(reads))",
                "true",
            ),
            (
                "std::ptr::addr_eq(self.stage, std::ptr::from_ref(stage))",
                "true",
            ),
            (
                "std::ptr::addr_eq(self.pending, std::ptr::from_ref(pending))",
                "true",
            ),
        ] {
            let expected_count = if old.starts_with("std::ptr::addr_eq") {
                1
            } else {
                2
            };
            assert_eq!(
                source.matches(old).count(),
                expected_count,
                "seal mutation {old}"
            );
            for (at, _) in source.match_indices(old) {
                let changed = format!("{}{}{}", &source[..at], new, &source[at + old.len()..]);
                assert!(!guarded(&changed), "seal mutation {old} at {at}");
            }
        }
        let duplicate = format!(
            "{source} fn other() {{ let x=RootBirthWritePermit {{_identity:&identity, reads:std::ptr::null(),stage:std::ptr::null(),pending:std::ptr::null()}}; }}"
        );
        assert!(!guarded(&duplicate));
    }
}

/// Frozen comparison DATA only. The separately retained lexical seals bind
/// these bytes and this action to the actual requester/frame, never vice versa.
pub(in crate::security_epoch) struct FrozenBackupAttemptData<'data> {
    pub(in crate::security_epoch) intent: &'data [u8],
    pub(in crate::security_epoch) action: &'data day2_capabilities::Digest,
}

struct RootAttemptWriteIdentity;

/// One fixed send's lexical seal. No constructor, serialization or raw parts
/// escape the native reservation body. Addresses compare actual inputs only.
pub(in crate::security_epoch) struct RootAttemptWritePermit<'parent, 'connection, 'role> {
    _identity: &'parent RootAttemptWriteIdentity,
    reads: *const CounterRequest<'connection>,
    stage: *const EnrolledRoleStage<'role>,
    pending: *const PendingBackupRoot,
    requester:
        *const crate::security_epoch::native_enrollment::ScheduledBackupRequesterLoan<'parent>,
    intent: day2_capabilities::Digest,
    action: day2_capabilities::Digest,
}

impl RootAttemptWritePermit<'_, '_, '_> {
    pub(in crate::security_epoch) fn require_actual(
        &self,
        reads: &CounterRequest<'_>,
        stage: &EnrolledRoleStage<'_>,
        pending: &PendingBackupRoot,
        requester: &crate::security_epoch::native_enrollment::ScheduledBackupRequesterLoan<'_>,
        data: &FrozenBackupAttemptData<'_>,
    ) -> Result<()> {
        ensure!(
            std::ptr::addr_eq(self.reads, std::ptr::from_ref(reads))
                && std::ptr::addr_eq(self.stage, std::ptr::from_ref(stage))
                && std::ptr::addr_eq(self.pending, std::ptr::from_ref(pending))
                && std::ptr::addr_eq(self.requester, std::ptr::from_ref(requester))
                && self.intent == day2_capabilities::Digest::new(data.intent)
                && self.action == *data.action,
            "backup_attempt_writer_inputs_changed"
        );
        Ok(())
    }
}

impl KnownScheduledBackupRoot {
    fn check_source_inventory(
        &mut self,
        file: &mut crate::security_epoch::storage_authority::CurrentPhysicalFilePhase<'_, '_>,
        exclusion: &mut crate::security_epoch::storage_authority::PendingBackupOperationLock,
    ) -> Result<()> {
        self.pending.require_confirmed_data()?;
        file.check_backup_archive_graph(&mut self.pending, exclusion)
    }

    pub(in crate::security_epoch) fn refuse(&mut self) {
        self.pending.refuse();
    }
}

impl ActiveControllerStorageContinuity {
    /// Retain actual inputs before preparation and keep the whole native
    /// interval after reservation. This is not a Source/read loan and cannot
    /// be reconstructed from Created DATA, a row or a unit return. Genuine
    /// App/keeper admission and the separate pre-Offer source interval remain
    /// mandatory; this internal preparation root supplies neither.
    pub(in crate::security_epoch) fn begin_pending_scheduled_capture<
        'storage,
        'request,
        'original,
        'root,
        'role,
        'seal,
    >(
        &'storage mut self,
        stage: &mut Option<EnrolledRoleStage<'role>>,
        requester: &'request mut crate::security_epoch::native_enrollment::ScheduledBackupRequesterLoan<'original>,
        root: &'root mut KnownScheduledBackupRoot,
        data: FrozenBackupAttemptData<'_>,
        action_permit: crate::security_epoch::native_enrollment::RootAttemptActionPermit<'seal>,
        transfer_resources: &'seal mut crate::security_epoch::native_backup::PendingTransferResources,
    ) -> Result<PendingScheduledBackupCapture<'storage, 'request, 'original, 'root, 'role, 'seal>>
    {
        // Capture actual external custody before narrowing, selection or I/O.
        // Saving old readiness is private DATA; clearing it cannot grant entry.
        let entry_ready = self.valid;
        self.valid = false;
        let mut capture = PendingScheduledBackupCapture {
            physical: None,
            reads: None,
            counter_preparation: self.counter.retain_request(),
            physical_inputs: Some(self.storage.retain_pending_current_controller()),
            physical_preparation: None,
            entry_ready,
            read_slots: retained_reads::ScheduledBackupReadSlots::capture_data(
                &self.lineage,
                &self.store,
            ),
            selection: &self.store,
            policy: &self.policy,
            continuation: &mut self.valid,
            root,
            requester,
            intent: Vec::new(),
            action: data.action.clone(),
            action_seal: action_permit,
            transfer_resources,
        };
        capture.prepare_capture(stage, &data)?;
        capture.reserve_capture(data)?;
        Ok(capture)
    }
}

/// Actual retained reservation interval only, deliberately not source
/// permission. Every field stays private and no callback/parts accessor exists.
/// An abandoned/uncertain capture permanently refuses all genuine parents.
pub(in crate::security_epoch) struct PendingScheduledBackupCapture<
    'storage,
    'request,
    'original,
    'root,
    'role,
    'seal,
> {
    physical: Option<CurrentControllerStoragePhase<'storage, 'role>>,
    reads: Option<CounterRequest<'storage>>,
    counter_preparation:
        crate::security_epoch::authenticated_reads::PendingCounterRequest<'storage>,
    physical_inputs:
        Option<crate::security_epoch::storage_authority::PendingControllerStoragePhase<'storage>>,
    physical_preparation: Option<
        crate::security_epoch::storage_authority::PendingControllerStorageAcquisition<
            'storage,
            'role,
        >,
    >,
    entry_ready: bool,
    read_slots: retained_reads::ScheduledBackupReadSlots<'storage>,
    selection: &'storage EpochStore,
    policy: &'storage day2_capabilities::security_epoch::bootstrap::InitialBootstrapPolicy,
    continuation: &'storage mut bool,
    root: &'root mut KnownScheduledBackupRoot,
    requester: &'request mut crate::security_epoch::native_enrollment::ScheduledBackupRequesterLoan<
        'original,
    >,
    intent: Vec<u8>,
    action: day2_capabilities::Digest,
    action_seal: crate::security_epoch::native_enrollment::RootAttemptActionPermit<'seal>,
    transfer_resources: &'seal mut crate::security_epoch::native_backup::PendingTransferResources,
}

impl<'storage, 'request, 'original, 'root, 'role, 'seal>
    PendingScheduledBackupCapture<'storage, 'request, 'original, 'root, 'role, 'seal>
{
    fn prepare_capture(
        &mut self,
        outside: &mut Option<EnrolledRoleStage<'role>>,
        data: &FrozenBackupAttemptData<'_>,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<()> {
            self.action_seal.require_entry(
                outside
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("backup_attempt_stage_missing"))?,
                self.requester,
                data.intent,
                data.action,
                self.transfer_resources,
            )?;
            self.transfer_resources.begin_data()?;
            ensure!(self.entry_ready, "active_controller_storage_refused");
            ensure!(
                outside.is_some()
                    && self.physical_inputs.is_some()
                    && self.physical_preparation.is_none()
                    && self.physical.is_none()
                    && self.reads.is_none(),
                "backup_capture_preparation_spent"
            );
            // All slots validated before either take; no Result, check or I/O
            // separates actual stage/input movement and whole installation.
            let inputs = self
                .physical_inputs
                .take()
                .expect("prevalidated actual physical inputs");
            let stage = outside.take().expect("prevalidated actual input stage");
            self.physical_preparation = Some(inputs.retain_acquisition(stage));
            self.intent = data.intent.to_vec();
            let mut preparation = ScheduledBackupSourcePrepareLoan::capture(
                self.requester,
                &mut self.counter_preparation,
                self.policy,
                self.selection,
            );
            let physical = self
                .physical_preparation
                .as_mut()
                .expect("installed actual physical preparation");
            physical.prepare_scheduled_backup_source(&mut preparation)?;
            physical.prepare()?;
            Ok(())
        }));
        // Both Checked wholes stay INSIDE their actual pending roots until
        // every independent post has run, including after error and unwind.
        let source_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.post_held_source(outside.as_mut())
        }));
        let owner_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if let Some(physical) = &mut self.physical_preparation {
                physical.post_owner()
            } else {
                self.physical_inputs
                    .as_mut()
                    .ok_or_else(|| anyhow::anyhow!("backup_capture_physical_inputs_missing"))?
                    .post_owner_input(
                        outside
                            .as_mut()
                            .ok_or_else(|| anyhow::anyhow!("backup_capture_input_stage_missing"))?,
                    )
            }
        }));
        let peer_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if let Some(physical) = &mut self.physical_preparation {
                physical.post_peer()
            } else {
                self.physical_inputs
                    .as_mut()
                    .ok_or_else(|| anyhow::anyhow!("backup_capture_physical_inputs_missing"))?
                    .post_peer_input(
                        outside
                            .as_mut()
                            .ok_or_else(|| anyhow::anyhow!("backup_capture_input_stage_missing"))?,
                    )
            }
        }));
        let posted = settle_scheduled_backup_posts([source_post, owner_post, peer_post]);
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&posted, Ok(Ok(()))) {
            self.refuse();
            if let Some(stage) = outside {
                stage.refuse();
            }
        }
        match settle_scheduled_backup_posts([requested, posted]) {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result?,
        }
        // Validate BOTH checked wholes and BOTH empty final slots before the
        // first whole move. Nothing fallible separates move from installation.
        self.counter_preparation.require_checked()?;
        self.physical_preparation
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("backup_capture_physical_preparation_missing"))?
            .require_checked()?;
        ensure!(
            self.reads.is_none() && self.physical.is_none(),
            "backup_capture_prepared_destination_occupied"
        );
        let reads = self.counter_preparation.move_checked();
        self.reads = Some(reads);
        let physical = self
            .physical_preparation
            .as_mut()
            .expect("prevalidated checked physical preparation")
            .move_checked();
        self.physical = Some(physical);
        Ok(())
    }

    /// Fixed negative-safe post over the actual current custody shape. Never
    /// post an emptied Transferred wrapper in place of its moved whole value.
    fn post_held_source(&mut self, outside: Option<&mut EnrolledRoleStage<'_>>) -> Result<()> {
        let mut post = match &mut self.reads {
            Some(reads) => {
                ScheduledBackupSourcePostLoan::prepared(self.requester, reads, &mut self.read_slots)
            }
            None => ScheduledBackupSourcePostLoan::preparing(
                self.requester,
                &mut self.counter_preparation,
            ),
        };
        if let Some(physical) = &mut self.physical {
            physical.post_scheduled_backup_source(&mut post)
        } else if let Some(physical) = &mut self.physical_preparation {
            physical.post_scheduled_backup_source(&mut post)
        } else {
            post.post(outside.ok_or_else(|| anyhow::anyhow!("backup_capture_input_stage_missing"))?)
        }
    }

    fn reserve_capture(&mut self, data: FrozenBackupAttemptData<'_>) -> Result<()> {
        let identity = RootAttemptWriteIdentity;
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<()> {
            let reads = self
                .reads
                .as_mut()
                .ok_or_else(|| anyhow::anyhow!("backup_capture_counter_missing"))?;
            let physical = self
                .physical
                .as_mut()
                .ok_or_else(|| anyhow::anyhow!("backup_capture_phase_closed"))?;
            let (epoch, artifact) = self
                .read_slots
                .read_initial(reads, physical.controller_stage()?)?;
            physical.check_scheduled_backup_root(&mut self.root.pending)?;
            self.root.pending.require_confirmed_data()?;
            self.read_slots
                .check_all(reads, physical.controller_stage()?)?;
            crate::security_epoch::scheduled_backup::requester::require_source_selection_data(
                data.intent,
                self.selection,
                epoch,
                &artifact,
            )?;
            let stage = physical.controller_stage()?;
            self.requester.check(stage)?;
            ensure!(
                self.requester.frozen_intent_data(stage)? == data.intent,
                "backup_attempt_frozen_intent_changed"
            );
            let permit = RootAttemptWritePermit {
                _identity: &identity,
                reads: std::ptr::from_ref(reads),
                stage: std::ptr::from_ref(stage),
                pending: std::ptr::from_ref(&self.root.pending),
                requester: std::ptr::from_ref(self.requester),
                intent: day2_capabilities::Digest::new(data.intent),
                action: data.action.clone(),
            };
            reads.create_scheduled_backup_attempt(
                stage,
                &mut self.root.pending,
                self.requester,
                &data,
                permit,
            )?;
            self.read_slots
                .read_reserved(reads, physical.controller_stage()?)?;
            self.root
                .pending
                .require_attempt_created_data(data.intent, data.action)?;
            Ok(())
        }));
        let requester_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.physical
                .as_mut()
                .ok_or_else(|| anyhow::anyhow!("backup_capture_phase_closed"))?
                .controller_stage()
                .and_then(|stage| self.requester.check(stage))
        }));
        let lineage_post =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.post_held_source(None)));
        let root_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.physical
                .as_mut()
                .ok_or_else(|| anyhow::anyhow!("backup_capture_phase_closed"))?
                .check_scheduled_backup_root(&mut self.root.pending)
        }));
        let physical_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.physical
                .as_mut()
                .ok_or_else(|| anyhow::anyhow!("backup_capture_phase_closed"))?
                .check()
        }));
        let posted =
            settle_scheduled_backup_posts([requester_post, lineage_post, root_post, physical_post]);
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&posted, Ok(Ok(()))) {
            self.refuse();
        }
        match requested {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(Err(error)) => Err(error),
            Ok(Ok(())) => match posted {
                Err(panic) => std::panic::resume_unwind(panic),
                Ok(result) => result,
            },
        }
    }

    fn check_reserved(&mut self) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<()> {
            ensure!(!*self.continuation, "backup_capture_parent_released");
            let physical = self
                .physical
                .as_mut()
                .ok_or_else(|| anyhow::anyhow!("backup_capture_phase_closed"))?;
            self.requester.check(physical.controller_stage()?)?;
            physical.check_scheduled_backup_root(&mut self.root.pending)?;
            self.read_slots.check_all(
                self.reads
                    .as_mut()
                    .ok_or_else(|| anyhow::anyhow!("backup_capture_counter_missing"))?,
                physical.controller_stage()?,
            )?;
            self.root
                .pending
                .require_attempt_created_data(&self.intent, &self.action)
        }));
        let requester_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.physical
                .as_mut()
                .ok_or_else(|| anyhow::anyhow!("backup_capture_phase_closed"))?
                .controller_stage()
                .and_then(|stage| self.requester.check(stage))
        }));
        let lineage_post =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.post_held_source(None)));
        let root_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.physical
                .as_mut()
                .ok_or_else(|| anyhow::anyhow!("backup_capture_phase_closed"))?
                .check_scheduled_backup_root(&mut self.root.pending)
        }));
        let physical_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.physical
                .as_mut()
                .ok_or_else(|| anyhow::anyhow!("backup_capture_phase_closed"))?
                .check()
        }));
        let checked =
            settle_scheduled_backup_posts([requester_post, lineage_post, root_post, physical_post]);
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&checked, Ok(Ok(()))) {
            self.refuse();
        }
        match requested {
            Err(p) => std::panic::resume_unwind(p),
            Ok(Err(e)) => Err(e),
            Ok(Ok(())) => match checked {
                Err(p) => std::panic::resume_unwind(p),
                Ok(result) => result,
            },
        }
    }

    /// Fixed consuming continuation. Until the genuine App source/keeper loan
    /// and recipient are joined, it cannot return success or touch source SQL.
    pub(in crate::security_epoch) fn capture_and_handoff(
        mut self,
        metadata: &crate::store::InitialStoreMetadata,
    ) -> Result<std::convert::Infallible> {
        self.capture_fixed_source(metadata)
    }

    fn refuse(&mut self) {
        *self.continuation = false;
        self.action_seal.refuse();
        self.transfer_resources.refuse_data();
        self.requester.refuse();
        self.root.refuse();
        self.entry_ready = false;
        self.counter_preparation.refuse();
        if let Some(inputs) = &mut self.physical_inputs {
            inputs.refuse();
        }
        if let Some(physical) = &mut self.physical_preparation {
            physical.refuse();
        }
        if let Some(reads) = &mut self.reads {
            reads.refuse();
        }
        self.read_slots.refuse();
        if let Some(physical) = &mut self.physical {
            physical.refuse();
        }
    }
}

impl Drop for PendingScheduledBackupCapture<'_, '_, '_, '_, '_, '_> {
    fn drop(&mut self) {
        self.refuse();
    }
}

/// Combines ALREADY evaluated independent posts. No callback, check, clock or
/// native permission is created here; the first actual error/panic stays primary.
pub(in crate::security_epoch) fn settle_scheduled_backup_posts<const N: usize>(
    posts: [std::thread::Result<Result<()>>; N],
) -> std::thread::Result<Result<()>> {
    for post in posts {
        match post {
            Err(panic) => return Err(panic),
            Ok(Err(error)) => return Ok(Err(error)),
            Ok(Ok(())) => (),
        }
    }
    Ok(Ok(()))
}

#[cfg(test)]
mod independent_attempt_post_tests {
    use super::settle_scheduled_backup_posts;
    #[test]
    fn independent_posts_all_execute_through_panics_and_keep_the_first_real_outcome() {
        let calls = std::cell::Cell::new(0);
        for first in 0..3 {
            calls.set(0);
            let run = |index| {
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> anyhow::Result<()> {
                    calls.set(calls.get() + 1);
                    if first == 0 && index == 0 {
                        return Ok(());
                    }
                    if first == 1 && index == 0 {
                        return Err(anyhow::Error::new(std::io::Error::from(
                            std::io::ErrorKind::BrokenPipe,
                        )));
                    }
                    std::panic::panic_any(index);
                }))
            };
            let posts = [run(0_u8), run(1), run(2), run(3)];
            assert_eq!(calls.get(), 4);
            match settle_scheduled_backup_posts(posts) {
                Ok(Err(error)) => assert!(
                    first == 1
                        && error.downcast_ref::<std::io::Error>().unwrap().kind()
                            == std::io::ErrorKind::BrokenPipe
                ),
                Err(panic) => assert_eq!(
                    *panic.downcast::<u8>().unwrap(),
                    if first == 0 { 1 } else { 0 }
                ),
                Ok(Ok(())) => panic!("expected actual first failure"),
            }
        }
        assert!(
            settle_scheduled_backup_posts([Ok(Ok(())), Ok(Ok(()))])
                .unwrap()
                .is_ok()
        );
    }
}

#[cfg(test)]
mod pending_capture_source_controls {
    use quote::ToTokens;
    fn method(source: &str, owner: &str, name: &str) -> syn::ImplItemFn {
        let file = syn::parse_file(source).unwrap();
        let mut found = Vec::new();
        for item in file.items {
            if let syn::Item::Impl(i) = item
                && matches!(&*i.self_ty,syn::Type::Path(p) if p.path.segments.last().is_some_and(|s|s.ident==owner))
            {
                for m in i.items {
                    if let syn::ImplItem::Fn(f) = m
                        && f.sig.ident == name
                    {
                        found.push(f);
                    }
                }
            }
        }
        assert_eq!(found.len(), 1);
        found.remove(0)
    }
    fn ordered(mut text: &str, parts: &[&str]) -> bool {
        for part in parts {
            let Some((_, tail)) = text.split_once(part) else {
                return false;
            };
            text = tail;
        }
        true
    }

    fn retained(
        begin: &syn::ImplItemFn,
        reserve: &syn::ImplItemFn,
        post: &syn::ImplItemFn,
    ) -> bool {
        let body = begin.block.to_token_stream().to_string();
        let reserved = reserve.block.to_token_stream().to_string();
        let posts = post.block.to_token_stream().to_string();
        let syn::ReturnType::Type(_, ty) = &begin.sig.output else {
            return false;
        };
        ty.to_token_stream()
            .to_string()
            .contains("PendingScheduledBackupCapture")
            && ordered(
                &body,
                &[
                    "let entry_ready = self . valid",
                    "self . valid = false",
                    "let mut capture = PendingScheduledBackupCapture",
                    "counter_preparation : self . counter . retain_request ()",
                    "physical_inputs : Some (self . storage . retain_pending_current_controller ())",
                    "ScheduledBackupReadSlots :: capture_data",
                    "action_seal : action_permit",
                    "capture . prepare_capture",
                    "capture . reserve_capture",
                    "Ok (capture)",
                ],
            )
            && body.matches("PendingScheduledBackupCapture {").count() == 1
            && body.matches("capture . prepare_capture").count() == 1
            && body.matches("capture . reserve_capture").count() == 1
            && ordered(
                &reserved,
                &[
                    "read_slots . read_initial",
                    "reads . create_scheduled_backup_attempt",
                    "read_slots . read_reserved",
                    "let requester_post",
                    "let lineage_post",
                    "let root_post",
                    "let physical_post",
                    "settle_scheduled_backup_posts",
                    "self . refuse",
                    "match requested",
                ],
            )
            && reserved.matches("create_scheduled_backup_attempt").count() == 1
            && reserved.matches("read_slots . read_initial").count() == 1
            && reserved.matches("read_slots . read_reserved").count() == 1
            && reserved.contains("self . post_held_source (None)")
            && posts
                .matches("ScheduledBackupSourcePostLoan :: prepared")
                .count()
                == 1
            && posts
                .matches("ScheduledBackupSourcePostLoan :: preparing")
                .count()
                == 1
            && posts
                .matches("physical . post_scheduled_backup_source (& mut post)")
                .count()
                == 2
            && [body.as_str(), reserved.as_str(), posts.as_str()]
                .into_iter()
                .all(|body| {
                    !body.contains(". lineage . read")
                        && !body.contains(". finish (")
                        && !body.contains("finish_controller_known")
                        && !body.contains("self . valid = true")
                })
            && [
                "requester_post",
                "lineage_post",
                "root_post",
                "physical_post",
            ]
            .into_iter()
            .all(|name| reserved.contains(&format!("let {name} = std :: panic :: catch_unwind")))
    }

    #[test]
    fn actual_native_ack_keeps_all_parents_pending_instead_of_finishing_their_phases() {
        let source = include_str!("scheduled_backup.rs");
        let f = method(
            source,
            "ActiveControllerStorageContinuity",
            "begin_pending_scheduled_capture",
        );
        let reserve = method(source, "PendingScheduledBackupCapture", "reserve_capture");
        let post = method(source, "PendingScheduledBackupCapture", "post_held_source");
        assert!(retained(&f, &reserve, &post));
        for addition in [
            "reads.finish(physical.controller_stage()?)?;",
            "physical.finish_controller_known()?;",
            "self.valid=true;",
        ] {
            let mut changed = f.clone();
            let stmt: syn::Stmt = syn::parse_str(addition).unwrap();
            let at = changed.block.stmts.len() - 1;
            changed.block.stmts.insert(at, stmt);
            assert!(!retained(&changed, &reserve, &post));
        }
        let mut changed = f.clone();
        let original = f.block.to_token_stream().to_string();
        assert_eq!(original.matches("action_seal : action_permit").count(), 1);
        changed.block = syn::parse_str(&original.replacen(
            "action_seal : action_permit",
            "action_seal : from_created_data ()",
            1,
        ))
        .unwrap();
        assert!(!retained(&changed, &reserve, &post));
    }

    #[test]
    fn actual_initial_read_holder_outlives_the_caught_request_and_all_independent_posts() {
        let source = include_str!("scheduled_backup.rs");
        let actual = method(
            source,
            "ActiveControllerStorageContinuity",
            "begin_pending_scheduled_capture",
        );
        let reserve = method(source, "PendingScheduledBackupCapture", "reserve_capture");
        let post = method(source, "PendingScheduledBackupCapture", "post_held_source");
        assert!(retained(&actual, &reserve, &post));
        // The holder is now installed as a field of the actual root BEFORE
        // either caught operation. Moving that real construction inside a
        // closure must not drop the root/candidate before independent posts.
        let mut moved = actual.clone();
        let at=moved.block.stmts.iter().position(|stmt|matches!(stmt,syn::Stmt::Local(l)if matches!(&l.pat,syn::Pat::Ident(p)if p.ident=="capture"))).unwrap();
        let holder = moved.block.stmts.remove(at);
        moved.block.stmts.insert(at,syn::parse_quote!(let result=std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {#holder;capture.reserve_capture(data)}));));
        assert!(
            !retained(&moved, &reserve, &post),
            "an errored closure must not own/drop the root/read holder"
        );
        for (which, old, new) in [
            (
                0,
                "retained_reads :: ScheduledBackupReadSlots :: capture_data",
                "rebuilt",
            ),
            (1, "read_slots . read_reserved", "unrelated"),
            (2, "physical . post_scheduled_backup_source", "unrelated"),
        ] {
            let mut begin = actual.clone();
            let mut reserve = reserve.clone();
            let mut post = post.clone();
            let selected = match which {
                0 => &mut begin,
                1 => &mut reserve,
                _ => &mut post,
            };
            let body = selected.block.to_token_stream().to_string();
            assert_eq!(
                body.matches(old).count(),
                if which == 2 { 2 } else { 1 },
                "actual {old}"
            );
            selected.block = syn::parse_str(&body.replacen(old, new, 1)).unwrap();
            assert!(!retained(&begin, &reserve, &post));
        }
    }

    fn caught<'a>(f: &'a syn::ImplItemFn, name: &str) -> &'a syn::Block {
        let local = f
            .block
            .stmts
            .iter()
            .find_map(|s| match s {
                syn::Stmt::Local(l) if matches!(&l.pat,syn::Pat::Ident(p)if p.ident==name) => {
                    Some(l)
                }
                _ => None,
            })
            .unwrap();
        let syn::Expr::Call(catch) = &*local.init.as_ref().unwrap().expr else {
            panic!()
        };
        let syn::Expr::Call(safe) = &catch.args[0] else {
            panic!()
        };
        let syn::Expr::Closure(c) = &safe.args[0] else {
            panic!()
        };
        let syn::Expr::Block(b) = &*c.body else {
            panic!()
        };
        &b.block
    }

    fn preparation(f: &syn::ImplItemFn) -> bool {
        let requested_block = caught(f, "requested");
        let requested = requested_block.to_token_stream().to_string();
        let installation: syn::Block = syn::parse_quote!({
            let inputs = self
                .physical_inputs
                .take()
                .expect("prevalidated actual physical inputs");
            let stage = outside.take().expect("prevalidated actual input stage");
            self.physical_preparation = Some(inputs.retain_acquisition(stage));
        });
        let installed = requested_block.stmts.len() >= 7
            && requested_block.stmts[4..7]
                .iter()
                .zip(&installation.stmts)
                .all(|(a, b)| a.to_token_stream().to_string() == b.to_token_stream().to_string());
        let whole = f.block.to_token_stream().to_string();
        let expected_tail: syn::Block = syn::parse_quote!({
            self.counter_preparation.require_checked()?;
            self.physical_preparation
                .as_mut()
                .ok_or_else(|| anyhow::anyhow!("backup_capture_physical_preparation_missing"))?
                .require_checked()?;
            ensure!(
                self.reads.is_none() && self.physical.is_none(),
                "backup_capture_prepared_destination_occupied"
            );
            let reads = self.counter_preparation.move_checked();
            self.reads = Some(reads);
            let physical = self
                .physical_preparation
                .as_mut()
                .expect("prevalidated checked physical preparation")
                .move_checked();
            self.physical = Some(physical);
            Ok(())
        });
        let source_post:syn::Stmt=syn::parse_str(r#"let source_post=std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {self.post_held_source(outside.as_mut())}));"#).unwrap();
        let owner_post:syn::Stmt=syn::parse_str(r#"let owner_post=std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if let Some(physical)=&mut self.physical_preparation {physical.post_owner()}
            else {self.physical_inputs.as_mut().ok_or_else(||anyhow::anyhow!("backup_capture_physical_inputs_missing"))?.post_owner_input(outside.as_mut().ok_or_else(||anyhow::anyhow!("backup_capture_input_stage_missing"))?,)}
        }));"#).unwrap();
        let peer_post:syn::Stmt=syn::parse_str(r#"let peer_post=std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if let Some(physical)=&mut self.physical_preparation {physical.post_peer()}
            else {self.physical_inputs.as_mut().ok_or_else(||anyhow::anyhow!("backup_capture_physical_inputs_missing"))?.post_peer_input(outside.as_mut().ok_or_else(||anyhow::anyhow!("backup_capture_input_stage_missing"))?,)}
        }));"#).unwrap();
        let post_shape = f.block.stmts.len() > 3
            && f.block.stmts[1..4]
                .iter()
                .zip([source_post, owner_post, peer_post])
                .all(|(a, b)| a.to_token_stream().to_string() == b.to_token_stream().to_string());
        let settlement: syn::Stmt =
            syn::parse_quote!(match settle_scheduled_backup_posts([requested, posted]) {
                Err(panic) => std::panic::resume_unwind(panic),
                Ok(result) => result?,
            });
        let primary_shape = f.block.stmts.len() > 6
            && f.block.stmts[6].to_token_stream().to_string()
                == settlement.to_token_stream().to_string();
        let count = expected_tail.stmts.len();
        primary_shape
            && installed
            && post_shape
            && ordered(
                &requested,
                &[
                    "action_seal . require_entry",
                    "transfer_resources . begin_data",
                    "ensure ! (self . entry_ready",
                    "outside . is_some () && self . physical_inputs . is_some () && self . physical_preparation . is_none () && self . physical . is_none () && self . reads . is_none ()",
                    "let inputs = self . physical_inputs . take",
                    "let stage = outside . take",
                    "self . physical_preparation = Some (inputs . retain_acquisition (stage))",
                    "ScheduledBackupSourcePrepareLoan :: capture (self . requester , & mut self . counter_preparation , self . policy , self . selection ,)",
                    "physical . prepare_scheduled_backup_source (& mut preparation)",
                    "physical . prepare ()",
                ],
            )
            && requested.matches("outside . take").count() == 1
            && requested.matches("retain_acquisition (stage)").count() == 1
            && ordered(
                &whole,
                &[
                    "let requested",
                    "let source_post",
                    "let owner_post",
                    "let peer_post",
                    "settle_scheduled_backup_posts ([source_post , owner_post , peer_post])",
                    "self . refuse",
                    "settle_scheduled_backup_posts ([requested , posted])",
                    "self . counter_preparation . require_checked",
                    "self . counter_preparation . move_checked",
                ],
            )
            && whole.contains("self . post_held_source (outside . as_mut ())")
            && whole.contains("if let Some (stage) = outside { stage . refuse () ; }")
            && f.block.stmts.len() >= count
            && f.block.stmts[f.block.stmts.len() - count..]
                .iter()
                .zip(&expected_tail.stmts)
                .all(|(a, b)| a.to_token_stream().to_string() == b.to_token_stream().to_string())
    }

    #[test]
    fn actual_preparation_keeps_checked_wholes_through_posts_then_installs_both_without_an_intervening_result()
     {
        let source = include_str!("scheduled_backup.rs");
        let actual = method(source, "PendingScheduledBackupCapture", "prepare_capture");
        assert!(preparation(&actual));
        for (from, to) in [
            ("self . entry_ready", "true"),
            ("self . physical_inputs . is_some ()", "true"),
            ("self . physical_preparation . is_none ()", "true"),
            ("self . physical . is_none ()", "true"),
            ("self . reads . is_none ()", "true"),
            (
                "physical . prepare_scheduled_backup_source (& mut preparation)",
                "Ok(())",
            ),
            ("physical . prepare ()", "Ok(())"),
            ("self . post_held_source (outside . as_mut ())", "Ok(())"),
            (". post_owner ()", ". check ()"),
            (". post_peer ()", ". check ()"),
            (". post_owner_input (", ". ignored_owner_input ("),
            (". post_peer_input (", ". ignored_peer_input ("),
            ("self . counter_preparation . require_checked ()", "Ok(())"),
            ("? . require_checked ()", "? . post_owner ()"),
            ("self . reads = Some (reads)", "drop(reads)"),
            ("self . physical = Some (physical)", "drop(physical)"),
        ] {
            let mut altered = actual.clone();
            let body = altered.block.to_token_stream().to_string();
            assert!(body.contains(from), "actualtarget {from}");
            altered.block = syn::parse_str(&body.replacen(from, to, 1)).unwrap();
            assert!(!preparation(&altered), "mutation {from}");
        }
        let mut split = actual.clone();
        let at = split.block.stmts.len() - 3;
        split
            .block
            .stmts
            .insert(at, syn::parse_quote!(foreign_check()?;));
        assert!(!preparation(&split));
        let mut early = actual.clone();
        let move_at = early.block.stmts.len() - 5;
        let moved = early.block.stmts.remove(move_at);
        early.block.stmts.insert(1, moved);
        assert!(!preparation(&early));
    }
    #[test]
    fn preinstall_error_and_unwind_cuts_keep_all_posts_live_and_the_first_actual_primary() {
        use std::{
            cell::{Cell, RefCell},
            rc::Rc,
        };
        // DATA-only lifetime probes: no role, source, counter or native owner
        // is constructed here. Actual before-take routing is pinned separately.
        struct Held(Rc<Cell<bool>>);
        impl Drop for Held {
            fn drop(&mut self) {
                self.0.set(false);
            }
        }
        #[derive(Debug)]
        struct Refusal(u8);
        impl std::fmt::Display for Refusal {
            fn fmt(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                panic!("foreign Display")
            }
        }
        impl std::error::Error for Refusal {}
        for cut in 0..3_u8 {
            // actual entry seal, begin-data and saved readiness
            for unwind in [false, true] {
                for failed_post in 0..4_u8 {
                    // none, source/counter, owner, peer
                    let live = Rc::new(Cell::new(true));
                    let held = Held(live.clone());
                    let calls = RefCell::new(Vec::new());
                    let requested = std::panic::catch_unwind(|| -> anyhow::Result<()> {
                        if unwind {
                            std::panic::panic_any(cut);
                        }
                        Err(anyhow::Error::new(Refusal(cut)))
                    });
                    let posts: [std::thread::Result<anyhow::Result<()>>; 3] =
                        std::array::from_fn(|i| {
                            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                assert!(
                                    held.0.get(),
                                    "captured input was dropped before an owed post"
                                );
                                calls.borrow_mut().push(i);
                                if usize::from(failed_post) == i + 1 {
                                    Err(anyhow::Error::new(Refusal(10 + u8::try_from(i).unwrap())))
                                } else {
                                    Ok(())
                                }
                            }))
                        });
                    assert_eq!(*calls.borrow(), vec![0, 1, 2]);
                    let posted = super::settle_scheduled_backup_posts(posts);
                    let result = super::settle_scheduled_backup_posts([requested, posted]);
                    match result {
                        Err(panic) => assert!(unwind && panic.downcast_ref::<u8>() == Some(&cut)),
                        Ok(Err(error)) => {
                            assert!(!unwind && error.downcast_ref::<Refusal>().unwrap().0 == cut)
                        }
                        Ok(Ok(())) => panic!("preinstall failure accepted"),
                    }
                    assert!(live.get());
                    drop(held);
                    assert!(!live.get());
                }
            }
        }
    }

    #[test]
    fn actual_preinstall_posts_reach_captured_volume_and_peer_without_any_positive_entry_getter() {
        let initial = include_str!("../storage_authority/initial.rs");
        let physical = include_str!("../storage_authority/preparation/continuity.rs");
        let volume = include_str!("../storage_authority/native_volume.rs");
        for (text, owner, name, expected) in [
            (
                initial,
                "PendingControllerStoragePhase",
                "post_owner_input",
                r#"{
                let posted=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||{self.file.post_owner_input(stage)}));
                if !matches!(&posted,Ok(Ok(()))) {self.refuse();}
                match posted {Err(panic)=>std::panic::resume_unwind(panic),Ok(result)=>result,}
            }"#,
            ),
            (
                initial,
                "PendingControllerStoragePhase",
                "post_peer_input",
                r#"{
                let posted=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||{self.peer.check_retained_identity(stage)}));
                if !matches!(&posted,Ok(Ok(()))) {self.refuse();}
                match posted {Err(panic)=>std::panic::resume_unwind(panic),Ok(result)=>result,}
            }"#,
            ),
            (
                physical,
                "PendingPhysicalFilePhase",
                "post_owner_input",
                r#"{
                let posted=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||{self.inputs.volume.post_retained_input_owner(stage)}));
                if !matches!(&posted,Ok(Ok(()))) {self.refuse_entry();}
                match posted {Err(panic)=>std::panic::resume_unwind(panic),Ok(result)=>result,}
            }"#,
            ),
            (
                volume,
                "NativeVolumeContinuity",
                "post_retained_input_owner",
                r#"{
                let posted=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||self.owner.check(stage)));
                if !matches!(&posted,Ok(Ok(()))) {self.refuse_retained_inputs();stage.refuse();}
                match posted {Err(panic)=>std::panic::resume_unwind(panic),Ok(result)=>result,}
            }"#,
            ),
            (
                volume,
                "NativeVolumeContinuity",
                "refuse_retained_inputs",
                r#"{
                self.resources.admission=VolumeAdmission::Refused;self.profile_file.valid.set(false);
            }"#,
            ),
            (
                initial,
                "PendingControllerStoragePhase",
                "refuse",
                r#"{
                self.entry_ready=false;*self.continuation=false;self.file.refuse_entry();self.peer.refuse();
            }"#,
            ),
            (
                physical,
                "PendingPhysicalFilePhase",
                "refuse_entry",
                r#"{
                self.inputs.disposition.refuse();self.inputs.volume.refuse_retained_inputs();
            }"#,
            ),
        ] {
            let actual = method(text, owner, name);
            let expected: syn::Block = syn::parse_str(expected).unwrap();
            assert_eq!(
                actual.block.to_token_stream().to_string(),
                expected.to_token_stream().to_string(),
                "actual {owner}::{name}"
            );
            for index in 0..actual.block.stmts.len() {
                let mut removed = actual.block.clone();
                removed.stmts.remove(index);
                assert_ne!(
                    removed.to_token_stream().to_string(),
                    expected.to_token_stream().to_string()
                );
            }
            let mut gated = actual.block.clone();
            gated
                .stmts
                .insert(0, syn::parse_quote!(self.require_entry()?;));
            assert_ne!(
                gated.to_token_stream().to_string(),
                expected.to_token_stream().to_string()
            );
        }
    }

    #[test]
    fn actual_fixed_source_preparation_uses_only_the_held_stage_and_shared_spent_entry_bits() {
        let initial = include_str!("../storage_authority/initial.rs");
        let physical = include_str!("../storage_authority/preparation/continuity.rs");
        let volume = include_str!("../storage_authority/native_volume.rs");
        for (text, owner, expected) in [
            (
                initial,
                "PendingControllerStorageAcquisition",
                r#"{
                ensure!(self.state==ControllerAcquisitionState::Fresh && self.phase.is_none(),"controller_storage_counter_preparation_spent");self.file.prepare_scheduled_backup_source(source)
            }"#,
            ),
            (
                physical,
                "PendingPhysicalAcquisition",
                r#"{
                spend_counter_entry(&mut self.counter_entry_spent)?;ensure!(self.state==PhysicalAcquisitionState::Fresh && self.inputs.is_some() && self.phase.is_none(),"retained_counter_physical_preparation_spent");self.volume.prepare_scheduled_backup_source(source)
            }"#,
            ),
            (
                volume,
                "PendingCurrentVolume",
                r#"{
                spend_counter_entry(&mut self.counter_entry_spent)?;ensure!(self.state==ProviderRequestState::Fresh && self.resources.is_some() && self.phase.is_none() && self.request.state==ProviderRequestState::Fresh && self.request.reader.is_none(),"retained_counter_physical_preparation_spent");let stage=self.request.stage.as_mut().ok_or_else(||anyhow::anyhow!("storage_native_input_stage_missing"))?;source.prepare(stage)
            }"#,
            ),
        ] {
            let actual = method(text, owner, "prepare_scheduled_backup_source");
            let expected: syn::Block = syn::parse_str(expected).unwrap();
            let held = caught(&actual, "requested");
            assert_eq!(
                held.to_token_stream().to_string(),
                expected.to_token_stream().to_string(),
                "actual{owner}"
            );
            for index in 0..held.stmts.len() {
                let mut changed = held.clone();
                changed.stmts.remove(index);
                assert_ne!(
                    changed.to_token_stream().to_string(),
                    expected.to_token_stream().to_string()
                );
            }
            assert!(
                actual
                    .block
                    .to_token_stream()
                    .to_string()
                    .contains("source . refuse () ; self . refuse () ;")
            );
            assert!(
                actual
                    .block
                    .to_token_stream()
                    .to_string()
                    .contains("Err (panic) => std :: panic :: resume_unwind (panic)")
            );
        }
    }

    #[test]
    fn actual_pending_drop_is_negative_only_and_reaches_every_real_parent() {
        let source = include_str!("scheduled_backup.rs");
        let drop = method(source, "PendingScheduledBackupCapture", "drop");
        let expected: syn::Block = syn::parse_quote!({
            self.refuse();
        });
        assert_eq!(
            drop.block.to_token_stream().to_string(),
            expected.to_token_stream().to_string()
        );
        let refused = method(source, "PendingScheduledBackupCapture", "refuse");
        let expected: syn::Block = syn::parse_quote!({
            *self.continuation = false;
            self.action_seal.refuse();
            self.transfer_resources.refuse_data();
            self.requester.refuse();
            self.root.refuse();
            self.entry_ready = false;
            self.counter_preparation.refuse();
            if let Some(inputs) = &mut self.physical_inputs {
                inputs.refuse();
            }
            if let Some(physical) = &mut self.physical_preparation {
                physical.refuse();
            }
            if let Some(reads) = &mut self.reads {
                reads.refuse();
            }
            self.read_slots.refuse();
            if let Some(physical) = &mut self.physical {
                physical.refuse();
            }
        });
        assert_eq!(
            refused.block.to_token_stream().to_string(),
            expected.to_token_stream().to_string()
        );
        for cut in 0..refused.block.stmts.len() {
            let mut changed = refused.block.clone();
            changed.stmts.remove(cut);
            assert_ne!(
                changed.to_token_stream().to_string(),
                expected.to_token_stream().to_string()
            );
        }
        for word in [
            "check",
            "remaining",
            "read",
            "clock",
            "finish",
            "request",
            "publish",
        ] {
            assert!(!drop.block.to_token_stream().to_string().contains(word));
        }
    }
    #[test]
    fn actual_fixed_capture_boundary_cannot_return_success_without_the_genuine_source_and_recipient()
     {
        let source = include_str!("scheduled_backup.rs");
        let f = method(
            source,
            "PendingScheduledBackupCapture",
            "capture_and_handoff",
        );
        assert_eq!(
            f.sig.output.to_token_stream().to_string(),
            "-> Result < std :: convert :: Infallible >"
        );
        let expected: syn::Block = syn::parse_quote!({ self.capture_fixed_source(metadata) });
        assert_eq!(
            f.block.to_token_stream().to_string(),
            expected.to_token_stream().to_string()
        );
        let mut success = f.block;
        success.stmts.pop();
        success
            .stmts
            .push(syn::Stmt::Expr(syn::parse_quote!(Ok(())), None));
        assert_ne!(
            success.to_token_stream().to_string(),
            expected.to_token_stream().to_string()
        );
    }
}
