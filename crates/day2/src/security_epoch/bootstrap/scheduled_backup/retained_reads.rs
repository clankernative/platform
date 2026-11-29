//! Fixed custody for the four real coherent reads in one Source action.
//! This stores no native role and grants no Source or completion permission.
use super::super::{ActiveLineage, LineageKind, request_names};
use crate::security_epoch::{
    authenticated_reads::{CounterRequest, PendingCounterRead},
    native_enrollment::EnrolledRoleStage,
};
use anyhow::{Result, ensure};
use day2_capabilities::{
    Digest,
    security_epoch::{EpochStore, SecurityEpoch},
};
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};

type SelectionData = (SecurityEpoch, Digest);

pub(super) struct ScheduledBackupReadSlots<'lineage> {
    lineage: &'lineage ActiveLineage,
    selection: &'lineage EpochStore,
    initial: Option<PendingCounterRead>,
    reserved: Option<PendingCounterRead>,
    before_source: Option<PendingCounterRead>,
    after_close: Option<PendingCounterRead>,
    selected: Option<SelectionData>,
    progress: ReadProgress,
    refused: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReadProgress {
    Fresh,
    InitialEntered,
    InitialChecked,
    ReservedEntered,
    ReservedChecked,
    BeforeSourceEntered,
    BeforeSourceChecked,
    AfterCloseEntered,
    AfterCloseChecked,
}

impl ReadProgress {
    fn initial_entered(self) -> bool {
        matches!(
            self,
            ReadProgress::InitialEntered
                | ReadProgress::InitialChecked
                | ReadProgress::ReservedEntered
                | ReadProgress::ReservedChecked
                | ReadProgress::BeforeSourceEntered
                | ReadProgress::BeforeSourceChecked
                | ReadProgress::AfterCloseEntered
                | ReadProgress::AfterCloseChecked
        )
    }
    fn reserved_entered(self) -> bool {
        matches!(
            self,
            ReadProgress::ReservedEntered
                | ReadProgress::ReservedChecked
                | ReadProgress::BeforeSourceEntered
                | ReadProgress::BeforeSourceChecked
                | ReadProgress::AfterCloseEntered
                | ReadProgress::AfterCloseChecked
        )
    }
    fn before_source_entered(self) -> bool {
        matches!(
            self,
            ReadProgress::BeforeSourceEntered
                | ReadProgress::BeforeSourceChecked
                | ReadProgress::AfterCloseEntered
                | ReadProgress::AfterCloseChecked
        )
    }
    fn after_close_entered(self) -> bool {
        matches!(
            self,
            ReadProgress::AfterCloseEntered | ReadProgress::AfterCloseChecked
        )
    }
}

impl<'lineage> ScheduledBackupReadSlots<'lineage> {
    /// Empty custody only, not a reader, stage, proof or reconstituted parent.
    pub(super) fn capture_data(
        lineage: &'lineage ActiveLineage,
        selection: &'lineage EpochStore,
    ) -> Self {
        ScheduledBackupReadSlots {
            lineage,
            selection,
            initial: None,
            reserved: None,
            before_source: None,
            after_close: None,
            selected: None,
            progress: ReadProgress::Fresh,
            refused: false,
        }
    }

    pub(super) fn read_initial(
        &mut self,
        reads: &mut CounterRequest<'_>,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<SelectionData> {
        let requested = catch_unwind(AssertUnwindSafe(|| {
            ensure!(
                !self.refused && self.progress == ReadProgress::Fresh && self.initial.is_none(),
                "backup_source_read_opportunity_spent"
            );
            self.progress = ReadProgress::InitialEntered;
            self.initial = Some(PendingCounterRead::empty());

            let names = initial_names(self.lineage, self.selection)?;
            reads.read_retained(
                stage,
                self.selection,
                &names,
                self.initial.as_mut().expect("installed actual read slot"),
            )?;
            let choice = checked_selection(
                self.lineage,
                self.selection,
                reads,
                stage,
                self.initial.as_mut().expect("installed actual read slot"),
            )?;
            self.selected = Some(choice.clone());
            Ok(choice)
        }));
        let posted = catch_unwind(AssertUnwindSafe(|| self.post_all(reads, stage)));
        if !matches!(&requested, Ok(Ok(_))) || !matches!(&posted, Ok(Ok(()))) {
            self.refuse();
            reads.refuse();
        }
        let result = settle(requested, posted)?;
        self.progress = ReadProgress::InitialChecked;
        Ok(result)
    }

    pub(super) fn read_reserved(
        &mut self,
        reads: &mut CounterRequest<'_>,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<()> {
        let requested = catch_unwind(AssertUnwindSafe(|| {
            ensure!(
                !self.refused
                    && self.progress == ReadProgress::InitialChecked
                    && self.reserved.is_none(),
                "backup_source_read_opportunity_spent"
            );
            self.progress = ReadProgress::ReservedEntered;
            self.reserved = Some(PendingCounterRead::empty());
            self.validate_initial(reads, stage)?;
            let names = initial_names(self.lineage, self.selection)?;
            reads.read_retained(
                stage,
                self.selection,
                &names,
                self.reserved.as_mut().expect("installed actual read slot"),
            )?;
            let choice = checked_selection(
                self.lineage,
                self.selection,
                reads,
                stage,
                self.reserved.as_mut().expect("installed actual read slot"),
            )?;
            ensure!(
                self.selected.as_ref() == Some(&choice),
                "backup_source_selection_changed"
            );
            Ok(())
        }));
        let posted = catch_unwind(AssertUnwindSafe(|| self.post_all(reads, stage)));
        if !matches!(&requested, Ok(Ok(_))) || !matches!(&posted, Ok(Ok(()))) {
            self.refuse();
            reads.refuse();
        }
        settle(requested, posted)?;
        self.progress = ReadProgress::ReservedChecked;
        Ok(())
    }

    pub(super) fn read_before_source(
        &mut self,
        reads: &mut CounterRequest<'_>,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<()> {
        let requested = catch_unwind(AssertUnwindSafe(|| {
            ensure!(
                !self.refused
                    && self.progress == ReadProgress::ReservedChecked
                    && self.before_source.is_none(),
                "backup_source_read_opportunity_spent"
            );
            self.progress = ReadProgress::BeforeSourceEntered;
            self.before_source = Some(PendingCounterRead::empty());
            self.validate_initial(reads, stage)?;
            self.validate_reserved(reads, stage)?;
            let names = initial_names(self.lineage, self.selection)?;
            reads.read_retained(
                stage,
                self.selection,
                &names,
                self.before_source
                    .as_mut()
                    .expect("installed actual read slot"),
            )?;
            let choice = checked_selection(
                self.lineage,
                self.selection,
                reads,
                stage,
                self.before_source
                    .as_mut()
                    .expect("installed actual read slot"),
            )?;
            ensure!(
                self.selected.as_ref() == Some(&choice),
                "backup_source_selection_changed"
            );
            Ok(())
        }));
        let posted = catch_unwind(AssertUnwindSafe(|| self.post_all(reads, stage)));
        if !matches!(&requested, Ok(Ok(_))) || !matches!(&posted, Ok(Ok(()))) {
            self.refuse();
            reads.refuse();
        }
        settle(requested, posted)?;
        self.progress = ReadProgress::BeforeSourceChecked;
        Ok(())
    }

    pub(super) fn read_after_close(
        &mut self,
        reads: &mut CounterRequest<'_>,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<()> {
        let requested = catch_unwind(AssertUnwindSafe(|| {
            ensure!(
                !self.refused
                    && self.progress == ReadProgress::BeforeSourceChecked
                    && self.after_close.is_none(),
                "backup_source_read_opportunity_spent"
            );
            self.progress = ReadProgress::AfterCloseEntered;
            self.after_close = Some(PendingCounterRead::empty());
            self.validate_initial(reads, stage)?;
            self.validate_reserved(reads, stage)?;
            self.validate_before_source(reads, stage)?;
            let names = initial_names(self.lineage, self.selection)?;
            reads.read_retained(
                stage,
                self.selection,
                &names,
                self.after_close
                    .as_mut()
                    .expect("installed actual read slot"),
            )?;
            let choice = checked_selection(
                self.lineage,
                self.selection,
                reads,
                stage,
                self.after_close
                    .as_mut()
                    .expect("installed actual read slot"),
            )?;
            ensure!(
                self.selected.as_ref() == Some(&choice),
                "backup_source_selection_changed"
            );
            Ok(())
        }));
        let posted = catch_unwind(AssertUnwindSafe(|| self.post_all(reads, stage)));
        if !matches!(&requested, Ok(Ok(_))) || !matches!(&posted, Ok(Ok(()))) {
            self.refuse();
            reads.refuse();
        }
        settle(requested, posted)?;
        self.progress = ReadProgress::AfterCloseChecked;
        Ok(())
    }

    /// Revalidate every entered observation against its SAME candidate and
    /// old budget. The final posts are independent even if validation failed
    /// early or unwound; this never obtains another observation.
    pub(super) fn check_all(
        &mut self,
        reads: &mut CounterRequest<'_>,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<()> {
        let requested = catch_unwind(AssertUnwindSafe(|| {
            ensure!(
                !self.refused
                    && !matches!(
                        self.progress,
                        ReadProgress::Fresh | ReadProgress::InitialEntered
                    ),
                "backup_source_initial_read_unchecked"
            );
            self.validate_initial(reads, stage)?;
            if self.progress.reserved_entered() {
                self.validate_reserved(reads, stage)?;
            }
            if self.progress.before_source_entered() {
                self.validate_before_source(reads, stage)?;
            }
            if self.progress.after_close_entered() {
                self.validate_after_close(reads, stage)?;
            }
            Ok(())
        }));
        let posted = catch_unwind(AssertUnwindSafe(|| self.post_all(reads, stage)));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&posted, Ok(Ok(()))) {
            self.refuse();
            reads.refuse();
        }
        settle(requested, posted)
    }

    /// Frozen comparison DATA only. Every use by the Source caller remains
    /// bracketed by check_all on the actual retained owners; these values grant
    /// no reader, role, archive permission or replacement authority.
    pub(super) fn selected_data(&self) -> Result<SelectionData> {
        ensure!(
            !self.refused
                && !matches!(
                    self.progress,
                    ReadProgress::Fresh | ReadProgress::InitialEntered
                ),
            "backup_source_initial_read_unchecked"
        );
        self.selected
            .clone()
            .ok_or_else(|| anyhow::anyhow!("backup_source_selection_missing"))
    }

    fn validate_initial(
        &mut self,
        reads: &mut CounterRequest<'_>,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<()> {
        let pending = self
            .initial
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("backup_source_entered_read_missing"))?;
        let choice = checked_selection(self.lineage, self.selection, reads, stage, pending)?;
        ensure!(
            self.selected.as_ref() == Some(&choice),
            "backup_source_selection_changed"
        );
        Ok(())
    }

    fn validate_reserved(
        &mut self,
        reads: &mut CounterRequest<'_>,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<()> {
        let pending = self
            .reserved
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("backup_source_entered_read_missing"))?;
        let choice = checked_selection(self.lineage, self.selection, reads, stage, pending)?;
        ensure!(
            self.selected.as_ref() == Some(&choice),
            "backup_source_selection_changed"
        );
        Ok(())
    }

    fn validate_before_source(
        &mut self,
        reads: &mut CounterRequest<'_>,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<()> {
        let pending = self
            .before_source
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("backup_source_entered_read_missing"))?;
        let choice = checked_selection(self.lineage, self.selection, reads, stage, pending)?;
        ensure!(
            self.selected.as_ref() == Some(&choice),
            "backup_source_selection_changed"
        );
        Ok(())
    }

    fn validate_after_close(
        &mut self,
        reads: &mut CounterRequest<'_>,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<()> {
        let pending = self
            .after_close
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("backup_source_entered_read_missing"))?;
        let choice = checked_selection(self.lineage, self.selection, reads, stage, pending)?;
        ensure!(
            self.selected.as_ref() == Some(&choice),
            "backup_source_selection_changed"
        );
        Ok(())
    }

    /// Every actually entered slot owes its SAME request/binding/old-budget
    /// post, independently of earlier failure. Missing entered state is refusal.
    pub(super) fn post_all(
        &mut self,
        reads: &mut CounterRequest<'_>,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<()> {
        let counter = catch_unwind(AssertUnwindSafe(|| reads.check(stage)));
        let initial = catch_unwind(AssertUnwindSafe(|| match &mut self.initial {
            Some(pending) => reads.post_retained_read(stage, pending),
            None if self.progress.initial_entered() => {
                Err(anyhow::anyhow!("backup_source_entered_read_missing"))
            }
            None => Ok(()),
        }));
        let reserved = catch_unwind(AssertUnwindSafe(|| match &mut self.reserved {
            Some(pending) => reads.post_retained_read(stage, pending),
            None if self.progress.reserved_entered() => {
                Err(anyhow::anyhow!("backup_source_entered_read_missing"))
            }
            None => Ok(()),
        }));
        let before_source = catch_unwind(AssertUnwindSafe(|| match &mut self.before_source {
            Some(pending) => reads.post_retained_read(stage, pending),
            None if self.progress.before_source_entered() => {
                Err(anyhow::anyhow!("backup_source_entered_read_missing"))
            }
            None => Ok(()),
        }));
        let after_close = catch_unwind(AssertUnwindSafe(|| match &mut self.after_close {
            Some(pending) => reads.post_retained_read(stage, pending),
            None if self.progress.after_close_entered() => {
                Err(anyhow::anyhow!("backup_source_entered_read_missing"))
            }
            None => Ok(()),
        }));
        let posts = [counter, initial, reserved, before_source, after_close];
        if posts.iter().any(|post| !matches!(post, Ok(Ok(())))) {
            self.refuse();
            reads.refuse();
        }
        for post in posts {
            match post {
                Err(panic) => resume_unwind(panic),
                Ok(result) => result?,
            }
        }
        Ok(())
    }

    pub(super) fn refuse(&mut self) {
        self.refused = true;
        if let Some(pending) = &mut self.initial {
            pending.refuse();
        }
        if let Some(pending) = &mut self.reserved {
            pending.refuse();
        }
        if let Some(pending) = &mut self.before_source {
            pending.refuse();
        }
        if let Some(pending) = &mut self.after_close {
            pending.refuse();
        }
    }
}

impl Drop for ScheduledBackupReadSlots<'_> {
    fn drop(&mut self) {
        self.refuse();
    }
}

fn initial_names(
    lineage: &ActiveLineage,
    selection: &EpochStore,
) -> Result<crate::security_epoch::firestore::Names> {
    lineage.require_selection_data(selection)?;
    let LineageKind::Initial(initial) = &lineage.kind else {
        anyhow::bail!("backup_initial_source_lineage_required");
    };
    request_names(selection, &initial.completion)
}

fn checked_selection(
    lineage: &ActiveLineage,
    selection: &EpochStore,
    reads: &mut CounterRequest<'_>,
    stage: &mut EnrolledRoleStage<'_>,
    pending: &mut PendingCounterRead,
) -> Result<SelectionData> {
    lineage.require_selection_data(selection)?;
    let LineageKind::Initial(initial) = &lineage.kind else {
        anyhow::bail!("backup_initial_source_lineage_required");
    };
    reads.retained_initial_source_selection_data(
        stage,
        pending,
        selection,
        &initial.completion,
        &initial.activation,
    )
}

fn settle<T>(
    requested: std::thread::Result<Result<T>>,
    posted: std::thread::Result<Result<()>>,
) -> Result<T> {
    let value = match requested {
        Err(panic) => resume_unwind(panic),
        Ok(result) => result?,
    };
    match posted {
        Err(panic) => resume_unwind(panic),
        Ok(result) => result?,
    }
    Ok(value)
}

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
    assert_not_impl!(ScheduledBackupReadSlots<'static>, Clone);
    assert_not_impl!(ScheduledBackupReadSlots<'static>, Copy);
    assert_not_impl!(ScheduledBackupReadSlots<'static>, Default);
    assert_not_impl!(ScheduledBackupReadSlots<'static>, std::fmt::Debug);
    assert_not_impl!(ScheduledBackupReadSlots<'static>, Send);
    assert_not_impl!(ScheduledBackupReadSlots<'static>, Sync);
    assert_not_impl!(ScheduledBackupReadSlots<'static>, serde::Serialize);
    assert_not_impl!(
        ScheduledBackupReadSlots<'static>,
        serde::Deserialize<'static>
    );
};

#[cfg(test)]
mod tests {
    use quote::ToTokens as _;

    fn method(source: &str, name: &str) -> syn::ImplItemFn {
        let mut selected = Vec::new();
        for item in syn::parse_file(source).unwrap().items {
            let syn::Item::Impl(item) = item else {
                continue;
            };
            if !matches!(&*item.self_ty,syn::Type::Path(p) if p.path.segments.last().is_some_and(|s|s.ident=="ScheduledBackupReadSlots"))
            {
                continue;
            }
            for member in item.items {
                if let syn::ImplItem::Fn(f) = member
                    && f.sig.ident == name
                {
                    selected.push(f);
                }
            }
        }
        assert_eq!(selected.len(), 1, "actual {name} target");
        selected.pop().unwrap()
    }

    fn read_shape(method: &syn::ImplItemFn, slot: &str, entered: &str, checked: &str) -> bool {
        let body = method.block.to_token_stream().to_string();
        let needles = [
            format!("self . progress = ReadProgress :: {entered}"),
            format!("self . {slot} = Some (PendingCounterRead :: empty ())"),
            "reads . read_retained".into(),
            "checked_selection".into(),
            "let posted = catch_unwind".into(),
            "self . post_all (reads , stage)".into(),
            "self . refuse ()".into(),
            "reads . refuse ()".into(),
            "settle (requested , posted) ?".into(),
            format!("self . progress = ReadProgress :: {checked}"),
        ];
        let mut previous = 0;
        for needle in needles {
            let Some(at) = body[previous..].find(&needle) else {
                return false;
            };
            previous += at + needle.len();
        }
        let previous = match entered {
            "InitialEntered" => "Fresh",
            "ReservedEntered" => "InitialChecked",
            "BeforeSourceEntered" => "ReservedChecked",
            "AfterCloseEntered" => "BeforeSourceChecked",
            _ => return false,
        };
        struct Entry {
            first: Option<syn::Expr>,
        }
        impl<'ast> syn::visit::Visit<'ast> for Entry {
            fn visit_macro(&mut self, m: &'ast syn::Macro) {
                if self.first.is_none() && m.path.is_ident("ensure") {
                    use syn::parse::Parser;
                    let args =
                        syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated
                            .parse2(m.tokens.clone())
                            .unwrap();
                    self.first = args.first().cloned();
                }
                syn::visit::visit_macro(self, m);
            }
        }
        let mut entry = Entry { first: None };
        syn::visit::Visit::visit_block(&mut entry, &method.block);
        let expected = syn::parse_str::<syn::Expr>(&format!(
            "!self.refused && self.progress == ReadProgress::{previous} && self.{slot}.is_none()"
        ))
        .unwrap();
        if entry
            .first
            .as_ref()
            .map(|e| e.to_token_stream().to_string())
            != Some(expected.to_token_stream().to_string())
        {
            return false;
        }
        struct Reads {
            calls: Vec<syn::ExprMethodCall>,
        }
        impl<'ast> syn::visit::Visit<'ast> for Reads {
            fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
                if call.method == "read_retained" {
                    self.calls.push(call.clone());
                }
                syn::visit::visit_expr_method_call(self, call);
            }
        }
        let mut reads = Reads { calls: Vec::new() };
        syn::visit::Visit::visit_block(&mut reads, &method.block);
        let [call] = reads.calls.as_slice() else {
            return false;
        };
        call.receiver.to_token_stream().to_string() == "reads"
            && call.args.len() == 4
            && call.args[0].to_token_stream().to_string() == "stage"
            && call.args[1].to_token_stream().to_string() == "self . selection"
            && call.args[2].to_token_stream().to_string() == "& names"
            && call.args[3]
                .to_token_stream()
                .to_string()
                .starts_with(&format!("self . {slot} . as_mut ()"))
    }

    #[test]
    fn four_named_reads_keep_each_actual_slot_before_io_and_all_posts_before_completion() {
        let source = include_str!("retained_reads.rs");
        for (name, slot, entered, checked) in [
            (
                "read_initial",
                "initial",
                "InitialEntered",
                "InitialChecked",
            ),
            (
                "read_reserved",
                "reserved",
                "ReservedEntered",
                "ReservedChecked",
            ),
            (
                "read_before_source",
                "before_source",
                "BeforeSourceEntered",
                "BeforeSourceChecked",
            ),
            (
                "read_after_close",
                "after_close",
                "AfterCloseEntered",
                "AfterCloseChecked",
            ),
        ] {
            let actual = method(source, name);
            assert!(read_shape(&actual, slot, entered, checked));
            for condition in ["refusal", "predecessor", "empty"] {
                let previous = match entered {
                    "InitialEntered" => "Fresh",
                    "ReservedEntered" => "InitialChecked",
                    "BeforeSourceEntered" => "ReservedChecked",
                    "AfterCloseEntered" => "BeforeSourceChecked",
                    _ => unreachable!(),
                };
                struct Guard(Option<syn::Macro>);
                impl<'ast> syn::visit::Visit<'ast> for Guard {
                    fn visit_macro(&mut self, m: &'ast syn::Macro) {
                        if self.0.is_none() && m.path.is_ident("ensure") {
                            self.0 = Some(m.clone());
                        }
                        syn::visit::visit_macro(self, m);
                    }
                }
                let condition = match condition {
                    "refusal" => format!(
                        "true && self.progress == ReadProgress::{previous} && self.{slot}.is_none()"
                    ),
                    "predecessor" => format!("!self.refused && true && self.{slot}.is_none()"),
                    _ => format!(
                        "!self.refused && self.progress == ReadProgress::{previous} && true"
                    ),
                };
                let mut guard = Guard(None);
                syn::visit::Visit::visit_block(&mut guard, &actual.block);
                let original = guard.0.expect("actual first ensure condition");
                let mut changed = original.clone();
                use syn::parse::Parser;
                let mut args =
                    syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated
                        .parse2(changed.tokens.clone())
                        .unwrap();
                *args.first_mut().unwrap() = syn::parse_str(&condition).unwrap();
                changed.tokens = quote::quote!(#args);
                let body = actual.block.to_token_stream().to_string();
                let target = original.to_token_stream().to_string();
                assert_eq!(body.matches(&target).count(), 1);
                let mut mutated = actual.clone();
                mutated.block = syn::parse_str(&body.replacen(
                    &target,
                    &changed.to_token_stream().to_string(),
                    1,
                ))
                .unwrap();
                assert!(!read_shape(&mutated, slot, entered, checked));
            }

            struct Reads(Vec<syn::ExprMethodCall>);
            impl<'ast> syn::visit::Visit<'ast> for Reads {
                fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
                    if call.method == "read_retained" {
                        self.0.push(call.clone());
                    }
                    syn::visit::visit_expr_method_call(self, call);
                }
            }
            let mut mutation = Reads(Vec::new());
            syn::visit::Visit::visit_block(&mut mutation, &actual.block);
            assert_eq!(mutation.0.len(), 1);
            let target = mutation.0[0].to_token_stream().to_string();
            let body = actual.block.to_token_stream().to_string();
            assert_eq!(body.matches(&target).count(), 1);
            let mut removed = actual.clone();
            removed.block = syn::parse_str(&body.replacen(&target, "Ok(())", 1)).unwrap();
            assert!(!read_shape(&removed, slot, entered, checked));
            for (from, to) in [
                (
                    format!("self . {slot} = Some (PendingCounterRead :: empty ())"),
                    format!("self . {slot} = None"),
                ),
                ("self . post_all (reads , stage)".into(), "Ok(())".into()),
                ("self . refuse ()".into(), "unrelated()".into()),
                ("reads . refuse ()".into(), "unrelated()".into()),
            ] {
                let text = actual.block.to_token_stream().to_string();
                assert_eq!(text.matches(&from).count(), 1);
                let mut mutated = actual.clone();
                mutated.block = syn::parse_str(&text.replacen(&from, &to, 1)).unwrap();
                assert!(!read_shape(&mutated, slot, entered, checked));
            }
        }
        let parsed = syn::parse_file(source).unwrap();
        let mut names = Vec::new();
        for item in &parsed.items {
            if let syn::Item::Impl(i) = item
                && matches!(&*i.self_ty,syn::Type::Path(p) if p.path.segments.last().is_some_and(|s|s.ident=="ScheduledBackupReadSlots"))
            {
                for member in &i.items {
                    if let syn::ImplItem::Fn(f) = member
                        && !matches!(f.vis, syn::Visibility::Inherited)
                    {
                        names.push(f.sig.ident.to_string());
                    }
                }
            }
        }
        assert_eq!(
            names,
            [
                "capture_data",
                "read_initial",
                "read_reserved",
                "read_before_source",
                "read_after_close",
                "check_all",
                "selected_data",
                "post_all",
                "refuse"
            ]
        );
        assert!(
            !source
                .split("#[cfg(test)]")
                .next()
                .unwrap()
                .contains("move_checked")
        );
        assert!(
            !source
                .split("#[cfg(test)]")
                .next()
                .unwrap()
                .contains("move_ready")
        );
    }

    fn all_checked(method: &syn::ImplItemFn) -> bool {
        let expected: syn::Block = syn::parse_quote!({
            let requested = catch_unwind(AssertUnwindSafe(|| {
                ensure!(
                    !self.refused
                        && !matches!(
                            self.progress,
                            ReadProgress::Fresh | ReadProgress::InitialEntered
                        ),
                    "backup_source_initial_read_unchecked"
                );
                self.validate_initial(reads, stage)?;
                if self.progress.reserved_entered() {
                    self.validate_reserved(reads, stage)?;
                }
                if self.progress.before_source_entered() {
                    self.validate_before_source(reads, stage)?;
                }
                if self.progress.after_close_entered() {
                    self.validate_after_close(reads, stage)?;
                }
                Ok(())
            }));
            let posted = catch_unwind(AssertUnwindSafe(|| self.post_all(reads, stage)));
            if !matches!(&requested, Ok(Ok(()))) || !matches!(&posted, Ok(Ok(()))) {
                self.refuse();
                reads.refuse();
            }
            settle(requested, posted)
        });
        method.block.to_token_stream().to_string() == expected.to_token_stream().to_string()
    }

    #[test]
    fn source_revalidation_checks_each_entered_candidate_and_always_posts_its_old_budget() {
        let source = include_str!("retained_reads.rs");
        let actual = method(source, "check_all");
        assert!(all_checked(&actual));
        let body = actual.block.to_token_stream().to_string();
        for (old, new) in [
            ("self.validate_initial(reads,stage)?;", ""),
            ("self.validate_reserved(reads,stage)?;", ""),
            ("self.validate_before_source(reads,stage)?;", ""),
            ("self.validate_after_close(reads,stage)?;", ""),
            ("self.progress.reserved_entered()", "false"),
            ("self.progress.before_source_entered()", "false"),
            ("self.progress.after_close_entered()", "false"),
            ("self.post_all(reads,stage)", "Ok(())"),
            ("self.refuse();", ""),
            ("reads.refuse();", ""),
            ("settle(requested,posted)", "requested.unwrap()"),
        ] {
            let tokens = |text: &str| {
                if text.ends_with(';') {
                    syn::parse_str::<syn::Stmt>(text)
                        .unwrap()
                        .to_token_stream()
                        .to_string()
                } else {
                    text.parse::<proc_macro2::TokenStream>()
                        .unwrap()
                        .to_string()
                }
            };
            let old = tokens(old);
            let new = if new.is_empty() {
                String::new()
            } else {
                tokens(new)
            };
            assert_eq!(body.matches(&old).count(), 1, "actual target {old}");
            let mut mutated = actual.clone();
            mutated.block = syn::parse_str(&body.replacen(&old, &new, 1)).unwrap();
            assert!(!all_checked(&mutated), "mutation {old}");
        }
        // Comparison data cannot expose a budget, snapshot, stage or role.
        let data = method(source, "selected_data");
        assert_eq!(
            data.sig.output.to_token_stream().to_string(),
            "-> Result < SelectionData >"
        );
        assert!(
            data.block
                .to_token_stream()
                .to_string()
                .contains("! self . refused")
        );
        assert!(
            data.block
                .to_token_stream()
                .to_string()
                .contains("self . selected . clone ()")
        );
        assert!(
            !data
                .block
                .to_token_stream()
                .to_string()
                .contains("read_retained")
        );
    }

    fn posts_shape(method: &syn::ImplItemFn) -> bool {
        let body = method.block.to_token_stream().to_string();
        let mut previous = 0;
        for needle in [
            "let counter = catch_unwind",
            "let initial = catch_unwind",
            "let reserved = catch_unwind",
            "let before_source = catch_unwind",
            "let after_close = catch_unwind",
            "let posts = [counter , initial , reserved , before_source , after_close]",
            "self . refuse ()",
            "reads . refuse ()",
            "for post in posts",
        ] {
            let Some(at) = body[previous..].find(needle) else {
                return false;
            };
            previous += at + needle.len();
        }
        body.matches("reads . post_retained_read (stage , pending)")
            .count()
            == 4
            && body.matches("backup_source_entered_read_missing").count() == 4
            && body.matches("None => Ok (())").count() == 4
            && ["initial", "reserved", "before_source", "after_close"]
                .iter()
                .all(|field| {
                    body.matches(&format!("None if self . progress . {field}_entered ()"))
                        .count()
                        == 1
                })
    }

    #[test]
    fn every_entered_budget_is_posted_even_when_an_older_post_refuses_or_panics() {
        let source = include_str!("retained_reads.rs");
        let actual = method(source, "post_all");
        assert!(posts_shape(&actual));
        let body = actual.block.to_token_stream().to_string();
        for local in [
            "counter",
            "initial",
            "reserved",
            "before_source",
            "after_close",
        ] {
            let from = format!("let {local} = catch_unwind");
            assert_eq!(body.matches(&from).count(), 1);
            let mut altered = actual.clone();
            altered.block =
                syn::parse_str(&body.replacen(&from, &format!("let {local} = unchecked"), 1))
                    .unwrap();
            assert!(!posts_shape(&altered));
        }
        for field in ["initial", "reserved", "before_source", "after_close"] {
            let from = format!("self . progress . {field}_entered ()");
            assert_eq!(body.matches(&from).count(), 1);
            let mut altered = actual.clone();
            altered.block = syn::parse_str(&body.replacen(&from, "false", 1)).unwrap();
            assert!(!posts_shape(&altered));
        }
        let missing = body.replacen(
            "backup_source_entered_read_missing",
            "accepted_missing_entered",
            1,
        );
        let mut altered = actual;
        altered.block = syn::parse_str(&missing).unwrap();
        assert!(!posts_shape(&altered));
    }

    #[test]
    fn entered_slot_requirements_match_an_independent_prefix_for_every_progress_state() {
        use super::ReadProgress;
        // Independent required-prefix lengths, including entered-but-unchecked
        // work. A refusal bit cannot erase an already entered obligation.
        for (progress, count) in [
            (ReadProgress::Fresh, 0),
            (ReadProgress::InitialEntered, 1),
            (ReadProgress::InitialChecked, 1),
            (ReadProgress::ReservedEntered, 2),
            (ReadProgress::ReservedChecked, 2),
            (ReadProgress::BeforeSourceEntered, 3),
            (ReadProgress::BeforeSourceChecked, 3),
            (ReadProgress::AfterCloseEntered, 4),
            (ReadProgress::AfterCloseChecked, 4),
        ] {
            let actual = [
                progress.initial_entered(),
                progress.reserved_entered(),
                progress.before_source_entered(),
                progress.after_close_entered(),
            ];
            let mut expected = [false; 4];
            for required in expected.iter_mut().take(count) {
                *required = true;
            }
            assert_eq!(actual, expected);
            for present in 0_u8..16 {
                let required_missing = actual
                    .iter()
                    .enumerate()
                    .any(|(i, required)| *required && present & (1 << i) == 0);
                let independent_missing = (0..count).any(|i| present & (1 << i) == 0);
                assert_eq!(required_missing, independent_missing);
            }
        }
    }

    #[test]
    fn first_aggregate_result_keeps_the_actual_typed_error_or_panic_identity() {
        use std::{
            cell::RefCell,
            panic::{AssertUnwindSafe, catch_unwind},
            sync::Arc,
        };
        #[derive(Debug)]
        struct Primary(Arc<()>);
        impl std::fmt::Display for Primary {
            fn fmt(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                panic!("foreign display");
            }
        }
        impl std::error::Error for Primary {}
        #[derive(Debug)]
        struct Post(Arc<()>);
        impl std::fmt::Display for Post {
            fn fmt(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                panic!("foreign display");
            }
        }
        impl std::error::Error for Post {}
        #[derive(Debug)]
        struct PanicIdentity(Arc<()>);
        // This executes the actual primary-result selector with one synthetic
        // aggregate post. The separate actual-source controls bind all four
        // real budget posts; this is not a native-owner execution fixture.
        for primary in 0..3 {
            for post in 0..3 {
                let primary_identity = Arc::new(());
                let post_identity = Arc::new(());
                let trace = RefCell::new(Vec::new());
                let requested = catch_unwind(AssertUnwindSafe(|| -> anyhow::Result<()> {
                    trace.borrow_mut().push("requested");
                    match primary {
                        0 => Ok(()),
                        1 => Err(Primary(Arc::clone(&primary_identity)).into()),
                        _ => std::panic::panic_any(PanicIdentity(Arc::clone(&primary_identity))),
                    }
                }));
                let posted = catch_unwind(AssertUnwindSafe(|| -> anyhow::Result<()> {
                    trace.borrow_mut().push("synthetic_aggregate_post");
                    match post {
                        0 => Ok(()),
                        1 => Err(Post(Arc::clone(&post_identity)).into()),
                        _ => std::panic::panic_any(PanicIdentity(Arc::clone(&post_identity))),
                    }
                }));
                let settled = catch_unwind(AssertUnwindSafe(|| super::settle(requested, posted)));
                assert_eq!(&*trace.borrow(), &["requested", "synthetic_aggregate_post"]);
                match primary {
                    2 => assert!(Arc::ptr_eq(
                        &settled
                            .unwrap_err()
                            .downcast_ref::<PanicIdentity>()
                            .unwrap()
                            .0,
                        &primary_identity
                    )),
                    1 => assert!(Arc::ptr_eq(
                        &settled
                            .unwrap()
                            .unwrap_err()
                            .downcast_ref::<Primary>()
                            .unwrap()
                            .0,
                        &primary_identity
                    )),
                    _ => match post {
                        2 => assert!(Arc::ptr_eq(
                            &settled
                                .unwrap_err()
                                .downcast_ref::<PanicIdentity>()
                                .unwrap()
                                .0,
                            &post_identity
                        )),
                        1 => assert!(Arc::ptr_eq(
                            &settled
                                .unwrap()
                                .unwrap_err()
                                .downcast_ref::<Post>()
                                .unwrap()
                                .0,
                            &post_identity
                        )),
                        _ => assert!(settled.unwrap().is_ok()),
                    },
                }
            }
        }
    }
}
