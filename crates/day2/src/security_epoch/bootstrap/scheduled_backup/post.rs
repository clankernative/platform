//! Nonescaping fixed Source preparation and cleanup. No stage or owner is
//! returned. Private constructors borrow only the actual root's retained inputs
//! or checked whole values; ending a loan grants no permission or completion.
use super::retained_reads::ScheduledBackupReadSlots;
use crate::security_epoch::{
    authenticated_reads::{CounterRequest, PendingCounterRequest},
    native_enrollment::{EnrolledRoleStage, ScheduledBackupRequesterLoan},
};
use anyhow::Result;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};

pub(in crate::security_epoch) struct ScheduledBackupSourcePostLoan<
    'post,
    'connection,
    'original,
    'lineage,
> {
    requester: &'post mut ScheduledBackupRequesterLoan<'original>,
    counter: SourceCounterPost<'post, 'connection, 'lineage>,
}
/// A fixed, nonescaping preparation on the SAME actual held Controller stage.
/// The enclosing root owns these inputs before this borrow and through posts.
/// This loan cannot supply a stage, source, caller callback or completion.
pub(in crate::security_epoch) struct ScheduledBackupSourcePrepareLoan<
    'prepare,
    'connection,
    'original,
> {
    requester: &'prepare mut ScheduledBackupRequesterLoan<'original>,
    counter: &'prepare mut PendingCounterRequest<'connection>,
    policy: &'prepare day2_capabilities::security_epoch::bootstrap::InitialBootstrapPolicy,
    selection: &'prepare super::EpochStore,
    entered: bool,
}

impl<'prepare, 'connection, 'original>
    ScheduledBackupSourcePrepareLoan<'prepare, 'connection, 'original>
{
    pub(super) fn capture(
        requester: &'prepare mut ScheduledBackupRequesterLoan<'original>,
        counter: &'prepare mut PendingCounterRequest<'connection>,
        policy: &'prepare day2_capabilities::security_epoch::bootstrap::InitialBootstrapPolicy,
        selection: &'prepare super::EpochStore,
    ) -> Self {
        Self {
            requester,
            counter,
            policy,
            selection,
            entered: false,
        }
    }

    pub(in crate::security_epoch) fn prepare(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<()> {
        let requested = catch_unwind(AssertUnwindSafe(|| {
            anyhow::ensure!(
                !std::mem::replace(&mut self.entered, true),
                "backup_source_preparation_spent"
            );
            stage.storage()?.scheduled_backup_root_selection()?;
            self.requester.check(stage)?;
            self.counter.prepare(
                stage,
                self.policy,
                self.selection,
                super::NativeRole::EpochController,
            )
        }));
        if !matches!(&requested, Ok(Ok(()))) {
            self.refuse();
        }
        match requested {
            Err(panic) => resume_unwind(panic),
            Ok(result) => result,
        }
    }

    pub(in crate::security_epoch) fn refuse(&mut self) {
        self.requester.refuse();
        self.counter.refuse();
    }
}

enum SourceCounterPost<'post, 'connection, 'lineage> {
    Preparing(&'post mut PendingCounterRequest<'connection>),
    Prepared {
        counter: &'post mut CounterRequest<'connection>,
        slots: &'post mut ScheduledBackupReadSlots<'lineage>,
    },
}

impl<'post, 'connection, 'original, 'lineage>
    ScheduledBackupSourcePostLoan<'post, 'connection, 'original, 'lineage>
{
    pub(super) fn preparing(
        requester: &'post mut ScheduledBackupRequesterLoan<'original>,
        counter: &'post mut PendingCounterRequest<'connection>,
    ) -> Self {
        Self {
            requester,
            counter: SourceCounterPost::Preparing(counter),
        }
    }

    /// Module-private reborrow of the actual prepared root. It only supplies
    /// owed negative-safe checks, never Source/dispatch or a stage accessor.
    /// Once the counter moved, the empty preparation wrapper is not authority.
    pub(super) fn prepared(
        requester: &'post mut ScheduledBackupRequesterLoan<'original>,
        counter: &'post mut CounterRequest<'connection>,
        slots: &'post mut ScheduledBackupReadSlots<'lineage>,
    ) -> Self {
        ScheduledBackupSourcePostLoan {
            requester,
            counter: SourceCounterPost::Prepared { counter, slots },
        }
    }

    /// Only fixed checks on the actual borrowed inputs. The actual root must
    /// select Prepared after transfer; an empty pending wrapper is no stand-in
    /// for the moved counter. No source permission or completion is returned.
    pub(in crate::security_epoch) fn post(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<()> {
        let requester = catch_unwind(AssertUnwindSafe(|| self.requester.check(stage)));
        // Independent even after requester error/unwind; Prepared itself
        // eagerly attempts the actual counter and EACH entered old budget.
        let counter = catch_unwind(AssertUnwindSafe(|| match &mut self.counter {
            SourceCounterPost::Preparing(counter) => counter.post_retained(stage),
            SourceCounterPost::Prepared { counter, slots } => slots.post_all(counter, stage),
        }));
        if !matches!(&requester, Ok(Ok(()))) || !matches!(&counter, Ok(Ok(()))) {
            self.refuse();
        }
        match super::settle_scheduled_backup_posts([requester, counter]) {
            Err(panic) => resume_unwind(panic),
            Ok(result) => result,
        }
    }

    pub(in crate::security_epoch) fn refuse(&mut self) {
        self.requester.refuse();
        match &mut self.counter {
            SourceCounterPost::Preparing(counter) => counter.refuse(),
            SourceCounterPost::Prepared { counter, slots } => {
                counter.refuse();
                slots.refuse();
            }
        }
    }
}

// This short borrow owns no independently acquired field and grants nothing
// when it ends. The enclosing actual root retains all fields, negative Drop
// and permanent refusal. There is deliberately no new/parts/finish/retire API.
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
    assert_not_impl!(
        ScheduledBackupSourcePrepareLoan<'static, 'static, 'static>,
        Clone
    );
    assert_not_impl!(
        ScheduledBackupSourcePrepareLoan<'static, 'static, 'static>,
        Copy
    );
    assert_not_impl!(
        ScheduledBackupSourcePrepareLoan<'static, 'static, 'static>,
        Default
    );
    assert_not_impl!(
        ScheduledBackupSourcePrepareLoan<'static, 'static, 'static>,
        std::fmt::Debug
    );
    assert_not_impl!(
        ScheduledBackupSourcePrepareLoan<'static, 'static, 'static>,
        Send
    );
    assert_not_impl!(
        ScheduledBackupSourcePrepareLoan<'static, 'static, 'static>,
        Sync
    );
    assert_not_impl!(
        ScheduledBackupSourcePrepareLoan<'static, 'static, 'static>,
        serde::Serialize
    );
    assert_not_impl!(
        ScheduledBackupSourcePrepareLoan<'static, 'static, 'static>,
        serde::Deserialize<'static>
    );
    assert_not_impl!(
        ScheduledBackupSourcePostLoan<'static, 'static, 'static, 'static>,
        Clone
    );
    assert_not_impl!(
        ScheduledBackupSourcePostLoan<'static, 'static, 'static, 'static>,
        Copy
    );
    assert_not_impl!(
        ScheduledBackupSourcePostLoan<'static, 'static, 'static, 'static>,
        Default
    );
    assert_not_impl!(
        ScheduledBackupSourcePostLoan<'static, 'static, 'static, 'static>,
        std::fmt::Debug
    );
    assert_not_impl!(
        ScheduledBackupSourcePostLoan<'static, 'static, 'static, 'static>,
        Send
    );
    assert_not_impl!(
        ScheduledBackupSourcePostLoan<'static, 'static, 'static, 'static>,
        Sync
    );
    assert_not_impl!(
        ScheduledBackupSourcePostLoan<'static, 'static, 'static, 'static>,
        serde::Serialize
    );
    assert_not_impl!(
        ScheduledBackupSourcePostLoan<'static, 'static, 'static, 'static>,
        serde::Deserialize<'static>
    );
};

#[cfg(test)]
mod tests {
    use quote::ToTokens as _;

    fn function(source: &str, name: &str) -> syn::ImplItemFn {
        owned_function(source, "ScheduledBackupSourcePostLoan", name)
    }

    fn owned_function(source: &str, owner: &str, name: &str) -> syn::ImplItemFn {
        let mut found = Vec::new();
        for item in syn::parse_file(source).unwrap().items {
            let syn::Item::Impl(i) = item else {
                continue;
            };
            if !matches!(&*i.self_ty,syn::Type::Path(p) if p.path.segments.last().is_some_and(|s|s.ident==owner))
            {
                continue;
            }
            for item in i.items {
                if let syn::ImplItem::Fn(f) = item
                    && f.sig.ident == name
                {
                    found.push(f);
                }
            }
        }
        assert_eq!(found.len(), 1);
        found.pop().unwrap()
    }

    fn transparent(mut e: &syn::Expr) -> &syn::Expr {
        while let syn::Expr::Block(b) = e {
            if !b.attrs.is_empty() || b.label.is_some() {
                break;
            }
            let [syn::Stmt::Expr(inner, None)] = b.block.stmts.as_slice() else {
                break;
            };
            e = inner;
        }
        e
    }

    fn caught<'a>(s: &'a syn::Stmt, name: &str) -> Option<&'a syn::Expr> {
        let syn::Stmt::Local(l) = s else {
            return None;
        };
        if !matches!(&l.pat,syn::Pat::Ident(i)if i.ident==name) {
            return None;
        }
        let syn::Expr::Call(c) = &*l.init.as_ref()?.expr else {
            return None;
        };
        if c.func.to_token_stream().to_string() != "catch_unwind" || c.args.len() != 1 {
            return None;
        }
        let syn::Expr::Call(a) = c.args.first()? else {
            return None;
        };
        if a.func.to_token_stream().to_string() != "AssertUnwindSafe" || a.args.len() != 1 {
            return None;
        }
        let syn::Expr::Closure(c) = a.args.first()? else {
            return None;
        };
        if !c.inputs.is_empty() || c.asyncness.is_some() {
            return None;
        }
        Some(transparent(&c.body))
    }

    fn shape(f: &syn::ImplItemFn) -> bool {
        let [requester, counter, refusal, settled] = f.block.stmts.as_slice() else {
            return false;
        };
        let Some(requester) = caught(requester, "requester") else {
            return false;
        };
        if requester.to_token_stream().to_string()
            != syn::parse_str::<syn::Expr>("self.requester.check(stage)")
                .unwrap()
                .to_token_stream()
                .to_string()
        {
            return false;
        }
        let Some(counter) = caught(counter, "counter") else {
            return false;
        };
        let expected: syn::Expr = syn::parse_quote!(match &mut self.counter {
            SourceCounterPost::Preparing(counter) => counter.post_retained(stage),
            SourceCounterPost::Prepared { counter, slots } => slots.post_all(counter, stage),
        });
        if counter.to_token_stream().to_string() != expected.to_token_stream().to_string() {
            return false;
        }
        fn failed(e: &syn::Expr, name: &str) -> bool {
            use syn::parse::Parser;
            let syn::Expr::Unary(n) = e else {
                return false;
            };
            if !matches!(n.op, syn::UnOp::Not(_)) {
                return false;
            }
            let syn::Expr::Macro(m) = &*n.expr else {
                return false;
            };
            if !m.mac.path.is_ident("matches") {
                return false;
            }
            let Ok(args) =
                syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated
                    .parse2(m.mac.tokens.clone())
            else {
                return false;
            };
            args.len() == 2
                && args[0].to_token_stream().to_string() == format!("& {name}")
                && args[1].to_token_stream().to_string() == "Ok (Ok (()))"
        }
        let syn::Stmt::Expr(syn::Expr::If(i), None) = refusal else {
            return false;
        };
        let syn::Expr::Binary(condition) = &*i.cond else {
            return false;
        };
        if !matches!(condition.op, syn::BinOp::Or(_))
            || !failed(&condition.left, "requester")
            || !failed(&condition.right, "counter")
            || i.else_branch.is_some()
        {
            return false;
        }
        let expected_refusal: syn::Block = syn::parse_quote!({
            self.refuse();
        });
        if i.then_branch.to_token_stream().to_string()
            != expected_refusal.to_token_stream().to_string()
        {
            return false;
        }
        let expected: syn::Expr =
            syn::parse_quote!(
                match super::settle_scheduled_backup_posts([requester, counter]) {
                    Err(panic) => resume_unwind(panic),
                    Ok(result) => result,
                }
            );
        matches!(settled,syn::Stmt::Expr(e,None) if e.to_token_stream().to_string()==expected.to_token_stream().to_string())
    }

    #[test]
    fn opaque_source_post_attempts_actual_requester_and_counter_before_selecting_primary() {
        let source = include_str!("post.rs");
        let f = function(source, "post");
        assert!(shape(&f));
        for index in 0..4 {
            let mut altered = f.clone();
            altered.block.stmts.remove(index);
            assert!(!shape(&altered));
        }
        let mut uncaught = f.clone();
        let syn::Stmt::Local(l) = &mut uncaught.block.stmts[0] else {
            unreachable!()
        };
        l.init.as_mut().unwrap().expr = syn::parse_quote!(self.requester.check(stage));
        assert!(!shape(&uncaught));
        let mut bypass = f.clone();
        let syn::Stmt::Local(l) = &mut bypass.block.stmts[1] else {
            unreachable!()
        };
        l.init.as_mut().unwrap().expr =
            syn::parse_quote!(catch_unwind(AssertUnwindSafe(|| Ok(()))));
        assert!(!shape(&bypass));
        let mut skip = f.clone();
        skip.block.stmts[2] = syn::parse_quote!(if false {
            self.refuse();
        });
        assert!(!shape(&skip));
    }

    fn closed(source: &str) -> bool {
        let file = syn::parse_file(source).unwrap();
        let mut methods = Vec::new();
        let mut fields = 0;
        let mut private_shape = false;
        for item in file.items {
            match item {
                syn::Item::Struct(s) if s.ident == "ScheduledBackupSourcePostLoan" => {
                    if !s
                        .fields
                        .iter()
                        .all(|f| matches!(f.vis, syn::Visibility::Inherited))
                    {
                        return false;
                    }
                    fields = s.fields.len();
                }
                syn::Item::Enum(e) if e.ident == "SourceCounterPost" => {
                    private_shape = matches!(e.vis, syn::Visibility::Inherited)
                        && e.variants
                            .iter()
                            .map(|v| v.ident.to_string())
                            .collect::<Vec<_>>()
                            == ["Preparing", "Prepared"];
                }
                syn::Item::Impl(i) if matches!(&*i.self_ty,syn::Type::Path(p)if p.path.segments.last().is_some_and(|s|s.ident=="ScheduledBackupSourcePostLoan")) => {
                    for item in i.items {
                        if let syn::ImplItem::Fn(f) = item {
                            methods.push(f.sig.ident.to_string());
                        }
                    }
                }
                _ => {}
            }
        }
        let factory = function(source, "prepared");
        let visibility: syn::Visibility = syn::parse_quote!(pub(super));
        let inputs: syn::Signature = syn::parse_quote!(fn prepared(
            requester: &'post mut ScheduledBackupRequesterLoan<'original>,
            counter: &'post mut CounterRequest<'connection>,
            slots: &'post mut ScheduledBackupReadSlots<'lineage>,
        ) -> Self);
        let body: syn::Block = syn::parse_quote!({
            ScheduledBackupSourcePostLoan {
                requester,
                counter: SourceCounterPost::Prepared { counter, slots },
            }
        });
        let preparing = function(source, "preparing");
        let pending_inputs: syn::Signature = syn::parse_quote!(fn preparing(requester:&'post mut ScheduledBackupRequesterLoan<'original>,counter:&'post mut PendingCounterRequest<'connection>,)->Self);
        let pending_body: syn::Block = syn::parse_quote!({
            Self {
                requester,
                counter: SourceCounterPost::Preparing(counter),
            }
        });
        fields == 2
            && preparing.vis.to_token_stream().to_string()
                == visibility.to_token_stream().to_string()
            && preparing.sig.to_token_stream().to_string()
                == pending_inputs.to_token_stream().to_string()
            && preparing.block.to_token_stream().to_string()
                == pending_body.to_token_stream().to_string()
            && private_shape
            && methods == ["preparing", "prepared", "post", "refuse"]
            && factory.vis.to_token_stream().to_string() == visibility.to_token_stream().to_string()
            && factory.sig.to_token_stream().to_string() == inputs.to_token_stream().to_string()
            && factory.block.to_token_stream().to_string() == body.to_token_stream().to_string()
    }

    #[test]
    fn post_loan_only_reborrows_actual_prepared_fields_without_public_mode_or_owner_getter() {
        let source = include_str!("post.rs");
        assert!(closed(source));
        let appended = format!(
            "{source} impl ScheduledBackupSourcePostLoan<'_,'_,'_,'_> {{pub fn new()->Self {{unreachable!()}}}}"
        );
        assert!(!closed(&appended));
        let widened = source.replacen("enum SourceCounterPost", "pub enum SourceCounterPost", 1);
        assert_ne!(source, widened);
        assert!(!closed(&widened));
        let getter = format!(
            "{source} impl ScheduledBackupSourcePostLoan<'_,'_,'_,'_> {{pub fn raw_stage(&mut self) {{}}}}"
        );
        assert!(!closed(&getter));
        let actual = function(source, "prepared").to_token_stream().to_string();
        let normal = syn::parse_file(source)
            .unwrap()
            .to_token_stream()
            .to_string();
        assert_eq!(normal.matches(&actual).count(), 1);
        for (old, new) in [
            ("pub(super) fn prepared", "pub(crate) fn prepared"),
            (
                "SourceCounterPost::Prepared {counter, slots}",
                "SourceCounterPost::Preparing(counter)",
            ),
            ("requester,", "requester: foreign,"),
        ] {
            let old = old.parse::<proc_macro2::TokenStream>().unwrap().to_string();
            let new = new.parse::<proc_macro2::TokenStream>().unwrap().to_string();
            assert_eq!(
                actual.matches(&old).count(),
                1,
                "actual constructor mutation {old}"
            );
            assert!(!closed(&normal.replacen(
                &actual,
                &actual.replacen(&old, &new, 1),
                1
            )));
        }
    }

    fn actual_method(source: &str, owner: &str, name: &str) -> syn::ImplItemFn {
        let mut found = Vec::new();
        for item in syn::parse_file(source).unwrap().items {
            if let syn::Item::Impl(i) = item
                && matches!(&*i.self_ty,syn::Type::Path(p)if p.path.segments.last().is_some_and(|s|s.ident==owner))
            {
                for member in i.items {
                    if let syn::ImplItem::Fn(f) = member
                        && f.sig.ident == name
                    {
                        found.push(f);
                    }
                }
            }
        }
        assert_eq!(found.len(), 1);
        found.pop().unwrap()
    }

    fn actual_post(f: &syn::ImplItemFn, expected: &syn::Stmt) -> bool {
        let selected=f.block.stmts.iter().filter(|s|
            matches!(s,syn::Stmt::Local(l) if matches!(&l.pat,syn::Pat::Ident(p)if p.ident=="lineage_post"))
        ).collect::<Vec<_>>();
        matches!(selected.as_slice(),[actual] if actual.to_token_stream().to_string()==expected.to_token_stream().to_string())
    }

    #[test]
    fn actual_capture_posts_use_only_the_same_prepared_fields_and_fixed_negative_safe_stage_bridge()
    {
        let capture = include_str!("../scheduled_backup.rs");
        let source = include_str!("source.rs");
        let expected_initial: syn::Stmt = syn::parse_quote!(let lineage_post=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||self.post_held_source(None))););
        let expected_reserved = expected_initial.clone();
        let expected_source: syn::Stmt = syn::parse_quote!(
            let lineage_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let mut post = super::ScheduledBackupSourcePostLoan::prepared(
                    &mut *self.requester, &mut *self.reads, &mut *self.read_slots,
                );
                file.post_scheduled_backup_source(&mut post)
            }));
        );
        for (text, owner, name, expected) in [
            (
                capture,
                "PendingScheduledBackupCapture",
                "reserve_capture",
                expected_initial,
            ),
            (
                capture,
                "PendingScheduledBackupCapture",
                "check_reserved",
                expected_reserved,
            ),
            (
                source,
                "ScheduledBackupSourceGuards",
                "check",
                expected_source,
            ),
        ] {
            let actual = actual_method(text, owner, name);
            assert!(actual_post(&actual, &expected), "actual {owner} owed post");
            let mut removed = actual.clone();
            let at=removed.block.stmts.iter().position(|s|
                matches!(s,syn::Stmt::Local(l) if matches!(&l.pat,syn::Pat::Ident(p)if p.ident=="lineage_post"))
            ).unwrap();
            removed.block.stmts[at] = syn::parse_quote!(let lineage_post=Ok(Ok(())););
            assert!(!actual_post(&removed, &expected));
            let original = expected.to_token_stream().to_string();
            let target = if owner == "ScheduledBackupSourceGuards" {
                "file . post_scheduled_backup_source"
            } else {
                "self . post_held_source"
            };
            assert_eq!(original.matches(target).count(), 1);
            let changed = original.replacen(target, "positive_stage_getter_then_post", 1);
            removed.block.stmts[at] = syn::parse_str(&changed).unwrap();
            assert!(!actual_post(&removed, &expected));
        }
        // Pin the shared route itself: a moved whole always selects Prepared,
        // never an empty Transferred counter wrapper; actual partial or whole
        // physical custody selects the corresponding fixed stage adapter.
        let routing = actual_method(capture, "PendingScheduledBackupCapture", "post_held_source");
        let expected:syn::Block=syn::parse_str(r#"{
            let mut post=match &mut self.reads {
                Some(reads)=>{ScheduledBackupSourcePostLoan::prepared(self.requester,reads,&mut self.read_slots)}
                None=>ScheduledBackupSourcePostLoan::preparing(self.requester,&mut self.counter_preparation,),
            };
            if let Some(physical)=&mut self.physical {physical.post_scheduled_backup_source(&mut post)}
            else if let Some(physical)=&mut self.physical_preparation {physical.post_scheduled_backup_source(&mut post)}
            else {post.post(outside.ok_or_else(||anyhow::anyhow!("backup_capture_input_stage_missing"))?)}
        }"#).unwrap();
        assert_eq!(
            routing.block.to_token_stream().to_string(),
            expected.to_token_stream().to_string()
        );
        let original = routing.block.to_token_stream().to_string();
        for (from, to) in [
            (
                "ScheduledBackupSourcePostLoan :: prepared (self . requester , reads , & mut self . read_slots)",
                "ScheduledBackupSourcePostLoan::preparing(self.requester,&mut self.counter_preparation)",
            ),
            (
                "physical . post_scheduled_backup_source (& mut post)",
                "Ok(())",
            ),
            ("post . post (outside . ok_or_else", "Ok(outside.ok_or_else"),
        ] {
            assert!(original.contains(from));
            let changed = original.replacen(from, to, 1);
            assert_ne!(changed, expected.to_token_stream().to_string());
        }
        let phase = include_str!("../../storage_authority/initial.rs");
        let f = actual_method(
            phase,
            "CurrentControllerStoragePhase",
            "post_scheduled_backup_source",
        );
        let expected: syn::Block = syn::parse_quote!({
            let posted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.file.post_scheduled_backup_source(source_post)
            }));
            if !matches!(&posted, Ok(Ok(()))) {
                source_post.refuse();
                self.refuse();
            }
            match posted {
                Err(panic) => std::panic::resume_unwind(panic),
                Ok(result) => result,
            }
        });
        assert_eq!(
            f.block.to_token_stream().to_string(),
            expected.to_token_stream().to_string()
        );
        let mut guarded = f.block;
        guarded.stmts.insert(0, syn::parse_quote!(self.check()?;));
        assert_ne!(
            guarded.to_token_stream().to_string(),
            expected.to_token_stream().to_string()
        );
    }
    fn preparation_shape(source: &str) -> bool {
        let actual = owned_function(source, "ScheduledBackupSourcePrepareLoan", "prepare");
        let expected: syn::Block = syn::parse_quote!({
            let requested = catch_unwind(AssertUnwindSafe(|| {
                anyhow::ensure!(
                    !std::mem::replace(&mut self.entered, true),
                    "backup_source_preparation_spent"
                );
                stage.storage()?.scheduled_backup_root_selection()?;
                self.requester.check(stage)?;
                self.counter.prepare(
                    stage,
                    self.policy,
                    self.selection,
                    super::NativeRole::EpochController,
                )
            }));
            if !matches!(&requested, Ok(Ok(()))) {
                self.refuse();
            }
            match requested {
                Err(panic) => resume_unwind(panic),
                Ok(result) => result,
            }
        });
        let factory = owned_function(source, "ScheduledBackupSourcePrepareLoan", "capture");
        let signature: syn::Signature = syn::parse_quote!(fn capture(requester:&'prepare mut ScheduledBackupRequesterLoan<'original>,counter:&'prepare mut PendingCounterRequest<'connection>,policy:&'prepare day2_capabilities::security_epoch::bootstrap::InitialBootstrapPolicy,selection:&'prepare super::EpochStore,)->Self);
        let factory_body: syn::Block = syn::parse_quote!({
            Self {
                requester,
                counter,
                policy,
                selection,
                entered: false,
            }
        });
        let visibility: syn::Visibility = syn::parse_quote!(pub(super));
        let file = syn::parse_file(source).unwrap();
        let mut methods = Vec::new();
        let mut fields = None;
        for item in file.items {
            match item {
                syn::Item::Struct(item) if item.ident == "ScheduledBackupSourcePrepareLoan" => {
                    if !item
                        .fields
                        .iter()
                        .all(|f| matches!(f.vis, syn::Visibility::Inherited))
                    {
                        return false;
                    }
                    fields = Some(item.fields.len());
                }
                syn::Item::Impl(item) if matches!(&*item.self_ty,syn::Type::Path(p)if p.path.segments.last().is_some_and(|s|s.ident=="ScheduledBackupSourcePrepareLoan")) =>
                {
                    if item.trait_.is_some() {
                        return false;
                    }
                    for member in item.items {
                        if let syn::ImplItem::Fn(f) = member {
                            methods.push(f.sig.ident.to_string());
                        }
                    }
                }
                _ => {}
            }
        }
        actual.block.to_token_stream().to_string() == expected.to_token_stream().to_string()
            && factory.sig.to_token_stream().to_string() == signature.to_token_stream().to_string()
            && factory.vis.to_token_stream().to_string() == visibility.to_token_stream().to_string()
            && factory.block.to_token_stream().to_string()
                == factory_body.to_token_stream().to_string()
            && fields == Some(5)
            && methods == ["capture", "prepare", "refuse"]
    }

    #[test]
    fn actual_source_preparation_is_one_fixed_same_stage_selection_requester_counter_sequence() {
        let source = include_str!("post.rs");
        assert!(preparation_shape(source));
        let actual = owned_function(source, "ScheduledBackupSourcePrepareLoan", "prepare");
        let body = actual.to_token_stream().to_string();
        let normal = syn::parse_file(source)
            .unwrap()
            .to_token_stream()
            .to_string();
        assert_eq!(normal.matches(&body).count(), 1);
        for (from, to) in [
            (
                "! std :: mem :: replace (& mut self . entered , true)",
                "true",
            ),
            (
                "stage . storage () ? . scheduled_backup_root_selection () ? ;",
                "",
            ),
            ("self . requester . check (stage) ? ;", ""),
            (
                "self . counter . prepare (stage , self . policy , self . selection , super :: NativeRole :: EpochController ,)",
                "Ok(())",
            ),
            (
                "super :: NativeRole :: EpochController",
                "super::NativeRole::App",
            ),
            ("self . refuse () ;", ""),
            ("Err (panic) => resume_unwind (panic)", "Err(panic)=>Ok(())"),
        ] {
            assert_eq!(body.matches(from).count(), 1, "actualtarget {from}");
            let changed = body.replacen(from, to, 1);
            assert!(!preparation_shape(&normal.replacen(&body, &changed, 1)));
        }
        let mut reordered = actual.clone();
        let syn::Stmt::Local(l) = &mut reordered.block.stmts[0] else {
            panic!()
        };
        let syn::Expr::Call(c) = &mut *l.init.as_mut().unwrap().expr else {
            panic!()
        };
        let syn::Expr::Call(a) = &mut c.args[0] else {
            panic!()
        };
        let syn::Expr::Closure(c) = &mut a.args[0] else {
            panic!()
        };
        let syn::Expr::Block(b) = &mut *c.body else {
            panic!()
        };
        b.block.stmts.swap(1, 2);
        assert!(!preparation_shape(&normal.replacen(
            &body,
            &reordered.to_token_stream().to_string(),
            1
        )));
        let getter = format!(
            "{source} impl ScheduledBackupSourcePrepareLoan<'_,'_,'_>{{pub fn stage(&mut self){{}}}}"
        );
        assert!(!preparation_shape(&getter));
    }
}
