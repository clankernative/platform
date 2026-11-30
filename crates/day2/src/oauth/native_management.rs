//! Owner-executor composition. Routing IDs, View and SQLite records remain
//! DATA; only this executor's live registry can resolve an original. No lookup
//! restores it after restart or transfers it to a different thread.

use super::{
    fresh_auth::FreshIntent,
    native_original::{Clock, Original},
};
use crate::security_epoch::native_enrollment::{
    AppBackupCarrierTail, AppBackupSourceAttempt, AppBackupTerminalCommit,
};
use crate::security_epoch::native_enrollment::{
    EnrolledOriginalClock, EnrolledProcessRoleOwner, EnrolledRoleStage, NativeRole,
    RestoredAppRefusal,
};
use crate::security_epoch::serving::{
    CurrentServingPhase, NativeProviderUse, NativeSqlUse, ResponseIdentity, RestoredHumanCurrent,
    RestoredRuntimeCurrent, RestoredServingScope, RestoredSqlCurrent, ServingParticipant,
    ServingUse,
};
use anyhow::{Context, Result, ensure};
use day2_capabilities::security_epoch::AuthorityScope;
use std::{
    cell::RefCell,
    collections::BTreeMap,
    future::Future,
    pin::Pin,
    rc::Rc,
    task::{Context as TaskContext, Poll},
    time::Duration,
};

mod consumer_context;
mod protected_restore;
mod request;
mod response;
mod response_tickets;
pub(crate) use consumer_context::{
    NativeConsumerAffinity, NativeConsumerContext, NativeRequestFinalContext,
};
use response::RuntimeRequest;
pub(crate) use response_tickets::AppBackupTerminalSlot;
pub(crate) use response_tickets::{AppAuthorityStop, AppBackupExclusion};

/// Presentation/correlation DATA from the same installed Shell selection.
/// This cannot lend a stage, admit an administrator or reconstruct a command.
pub(in crate::oauth) fn protected_restore_command_data(
    scope: &AuthorityScope,
    bytes: &[u8],
) -> Result<crate::security_epoch::ProtectedRestoreCommandData> {
    protected_restore::command_data(scope, bytes)
}

/// Fixed protected-restore DATA exchange under the actual saved Shell HTTP
/// original. No CLI assertion, prompt or response creates native authority.
pub(crate) fn protected_restore_request(
    scope: &AuthorityScope,
    data: crate::security_epoch::native_enrollment::ProtectedRestoreRequest,
) -> Result<crate::security_epoch::native_enrollment::ProtectedRestoreReply> {
    protected_restore::request(scope, data)
}

/// Dedicated terminal exchange on the SAME admitted Shell connection. The
/// returned allowlisted DATA does not construct an owner or promise delivery.
pub(crate) fn protected_restore_authenticate(
    scope: &AuthorityScope,
    id: &day2_capabilities::Digest,
    assertion: &[u8],
) -> Result<crate::security_epoch::native_enrollment::RestoreInstalledOutputData> {
    protected_restore::authenticate(scope, id, assertion)
}

type Role = response::Role<EnrolledProcessRoleOwner>;

/// Fixed check on the actual already-bound Shell request after protected DATA
/// returns. No courier, stage, original or renewed grant is exposed.
pub(in crate::oauth) fn check_protected_restore_reply(scope: &AuthorityScope) -> Result<()> {
    let sink = current_sink()?;
    let checked = sink.request.check_shell_reply(scope);
    if checked.is_err() {
        sink.abort();
    }
    checked
}

/// Terminal negative duty only, including while unwinding a browser phase.
pub(in crate::oauth) fn refuse_protected_restore_reply() {
    if let Ok(sink) = current_sink() {
        sink.abort();
    }
}

/// Checked desired selection DATA. This cannot enroll, open storage, create a
/// serving participant or replace any missing native supplier.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct NativeSelection {
    policy: day2_capabilities::security_epoch::bootstrap::InitialBootstrapPolicy,
    store: day2_capabilities::security_epoch::EpochStore,
}

impl NativeSelection {
    pub(crate) fn scope(&self) -> &AuthorityScope {
        &self.policy.scope
    }
}

struct EnrolledClock {
    clock: EnrolledOriginalClock,
    source: EnrolledClockSource,
    selection: NativeSelection,
    kind: NativeRole,
}

enum EnrolledClockSource {
    Initial(Role),
    Restored(response::Role<RestoredHostRouting>),
}

impl Clock for EnrolledClock {
    fn origin(&self) -> Duration {
        self.clock.origin()
    }
    fn sample(&mut self) -> Result<Duration> {
        let sink = current_sink()?;
        match &self.source {
            EnrolledClockSource::Initial(role) => {
                let mut role = role
                    .try_borrow_mut()
                    .context("native role already borrowed")?;
                sink.request
                    .with_stage(&mut role, &self.selection, self.kind, |mut stage| {
                        self.clock.sample(&mut stage)
                    })
            }
            EnrolledClockSource::Restored(routing) => sink.request_owner.sample_human_clock(
                &sink,
                routing,
                &self.selection,
                &mut self.clock,
            ),
        }
    }
}

struct Owners {
    source: OwnerSource,
    kind: NativeRole,
    selection: NativeSelection,
    originals: BTreeMap<String, StoredOriginal<EnrolledClock>>,
    response_rights: response_tickets::ResponseRights,
}

struct InitialOwner {
    backup_runtime: std::cell::OnceCell<std::sync::Weak<crate::store::Runtime>>,
    role: Role,
    storage: AppStorage,
    // Across a human wait only the admitted DATA courier and native peer
    // handles remain, never a stage, Current, SQL loan or executor grant.
    protected_restore: std::cell::OnceCell<
        std::cell::RefCell<
            Option<Box<crate::security_epoch::native_enrollment::ProtectedRestoreShell>>,
        >,
    >,
}

enum OwnerSource {
    Initial(InitialOwner),
    Restored {
        routing: response::Role<RestoredHostRouting>,
        refusal: Rc<RestoredAppRefusal>,
    },
}

impl Owners {
    fn refuse(&mut self) {
        match &mut self.source {
            OwnerSource::Initial(initial) => initial.storage.refuse(),
            OwnerSource::Restored { refusal, .. } => refusal.refuse(),
        }
    }

    /// Only a real prepared graph may enter this source. Ticket bookkeeping
    /// never proves native authority; any prior same-scope issuance entry
    /// (including dead/sealed/unknown) makes this first-install profile refuse.
    fn from_restored(routing: RestoredHostRouting) -> Result<Self> {
        let selection = routing.selection.clone();
        let refusal = Rc::clone(&routing.refusal);
        let owners = Self {
            source: OwnerSource::Restored {
                routing: response::Role::new(routing),
                refusal,
            },
            kind: NativeRole::AppHost,
            selection,
            originals: BTreeMap::new(),
            response_rights: response_tickets::ResponseRights::new(),
        };
        owners
            .response_rights
            .install_issuance(owners.selection.scope())?;
        Ok(owners)
    }
}

impl Drop for Owners {
    fn drop(&mut self) {
        self.refuse();
        for stored in self.originals.values_mut() {
            stored.original.refuse();
        }
    }
}

/// Produced only by the actual response loop after its Complete operation
/// and mandatory native/original posts. It is not a delivery receipt: final
/// request settlement and result publication are still owed by the same driver.
/// The private refusal identity ties it to that exact live response lease.
struct CompletedResponse {
    sequence: u64,
    refused: Rc<std::cell::Cell<bool>>,
    published: bool,
}

impl Drop for CompletedResponse {
    fn drop(&mut self) {
        if !self.published {
            self.refused.set(true);
        }
    }
}

struct StoredOriginal<C: Clock> {
    original: Original<C>,
    response: ResponseBinding,
}

impl<C: Clock> StoredOriginal<C> {
    fn new(original: Original<C>, intent: &FreshIntent) -> Self {
        Self {
            original,
            response: ResponseBinding {
                intent: intent.clone(),
                connection: None,
            },
        }
    }
}

// Connection matching DATA only. Current authority always comes from the
// original, enrolled role and genuine serving participant, never this record.
struct ResponseBinding {
    intent: FreshIntent,
    connection: Option<ResponseIdentity>,
}

impl ResponseBinding {
    fn require(&self, intent: &FreshIntent, identity: &ResponseIdentity) -> Result<()> {
        ensure!(self.intent == *intent, "native response original changed");
        ensure!(
            self.connection
                .as_ref()
                .is_none_or(|current| current.same(identity)),
            "native original belongs to another response"
        );
        Ok(())
    }

    fn require_bound(&self, intent: &FreshIntent, identity: &ResponseIdentity) -> Result<()> {
        self.require(intent, identity)?;
        ensure!(
            self.connection.is_some(),
            "native response original not bound"
        );
        Ok(())
    }
}

// Neither absence nor a refusal is a storage witness. Live variants consume
// the actual App first holder on THIS executor. Refused variants retain that
// same owner but cannot enter another bootstrap or consumer callback.
enum AppStorage {
    Connected(Box<crate::security_epoch::native_enrollment::InitialHolderConnection>),
    ShellConnected(Box<crate::security_epoch::native_enrollment::ShellServingConnection>),
    Refused,
    Bootstrapping(Box<crate::security_epoch::AppStorageBootstrap>),
    Participant(Box<ServingParticipant>),
    RefusedBootstrap(Box<crate::security_epoch::AppStorageBootstrap>),
    RefusedParticipant(Box<ServingParticipant>),
}

impl AppStorage {
    fn refuse(&mut self) {
        *self = match std::mem::replace(self, Self::Refused) {
            Self::Bootstrapping(mut storage) | Self::RefusedBootstrap(mut storage) => {
                storage.refuse();
                Self::RefusedBootstrap(storage)
            }
            Self::Participant(mut storage) | Self::RefusedParticipant(mut storage) => {
                storage.refuse();
                Self::RefusedParticipant(storage)
            }
            Self::Connected(_) | Self::ShellConnected(_) | Self::Refused => Self::Refused,
        };
    }
}

thread_local! {
    static OWNERS: Rc<RefCell<response::Registry<Owners>>> = Rc::new(RefCell::new(response::Registry::default()));
    static ACTIVE_REQUEST: RefCell<Option<ActiveRequest>> = const { RefCell::new(None) };
}

#[derive(Clone)]
enum ActiveRequest {
    Http(Sink),
    Runtime(Rc<RuntimeRequest>),
}

pub(super) fn require_new_runtime_frame() -> Result<()> {
    ACTIVE_REQUEST.with(|slot| {
        ensure!(
            slot.try_borrow()?.is_none(),
            "native operation already active"
        );
        Ok(())
    })
}

fn with_runtime_frame<T>(
    frame: Rc<RuntimeRequest>,
    operation: impl FnOnce() -> Result<T>,
) -> Result<T> {
    require_new_runtime_frame()?;
    let previous =
        ACTIVE_REQUEST.with(|slot| slot.replace(Some(ActiveRequest::Runtime(Rc::clone(&frame)))));
    let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(operation));
    let restored = ACTIVE_REQUEST.with(|slot| {
        *slot.try_borrow_mut()? = previous;
        Ok::<_, anyhow::Error>(())
    });
    if restored.is_err() {
        frame.refuse();
    }
    match requested {
        Ok(result) => {
            let value = result?;
            restored?;
            Ok(value)
        }
        Err(payload) => {
            frame.refuse();
            std::panic::resume_unwind(payload)
        }
    }
}

/// Install only on the final HTTP executor; each explicitly selected scope
/// requires the real native exchange. Empty selection installs no owner and
/// cannot capture/consume an original. Errors never become empty selection.
/// No role, origin, FD or clock comes from the HTTP request.
pub(super) fn install(selections: &[NativeSelection], kind: NativeRole) -> Result<()> {
    ensure!(
        response::is_empty(),
        "native executor has a retained response"
    );
    ensure!(selections.len() <= 128, "native enrollment scope capacity");
    let mut selected = BTreeMap::new();
    for selection in selections {
        let mut role = EnrolledProcessRoleOwner::enroll_current_thread(selection.scope(), kind)?;
        let storage = {
            let mut stage = role.begin_current_stage()?;
            stage.check_selection(&selection.policy, &selection.store, kind)?;
            let storage = match kind {
                NativeRole::AppHost => AppStorage::Connected(Box::new(
                    crate::security_epoch::native_enrollment::InitialHolderConnection::connect(
                        &mut stage,
                    )?,
                )),
                NativeRole::SecurityShell => {
                    let connection =
                        crate::security_epoch::native_enrollment::ShellServingConnection::connect(
                            &mut stage,
                        )?;
                    stage.check_selection(&selection.policy, &selection.store, kind)?;
                    AppStorage::ShellConnected(Box::new(connection))
                }
                NativeRole::EpochController => {
                    anyhow::bail!("native HTTP controller role refused")
                }
            };
            crate::security_epoch::serving::record_executor_enrollment(
                &mut stage,
                &selection.policy,
                &selection.store,
                kind,
            )?;
            storage
        };
        let storage = match storage {
            AppStorage::ShellConnected(mut connection) => {
                connection.wait_ready()?;
                let mut stage = role.begin_current_stage()?;
                stage.check_selection(&selection.policy, &selection.store, kind)?;
                let peer = connection.receive(&mut stage)?;
                stage.check_selection(&selection.policy, &selection.store, kind)?;
                AppStorage::Participant(Box::new(ServingParticipant::shell(peer)))
            }
            storage => storage,
        };
        // Bind the actual cohort before its first business grant. The index
        // retains only a Weak denial link, never a replacement native owner.
        let response_rights = response_tickets::ResponseRights::new();
        response_rights.install_issuance(selection.scope())?;
        ensure!(
            selected
                .insert(
                    selection.scope().app.as_str().into(),
                    Owners {
                        source: OwnerSource::Initial(InitialOwner {
                            backup_runtime: std::cell::OnceCell::new(),
                            role: Role::new(role),
                            storage,
                            protected_restore: std::cell::OnceCell::new(),
                        }),
                        kind,
                        selection: selection.clone(),
                        originals: BTreeMap::new(),
                        response_rights,
                    }
                )
                .is_none(),
            "native executor scope repeated"
        );
    }
    OWNERS.with(|owners| {
        let mut owners = owners.try_borrow_mut()?;
        ensure!(owners.is_empty(), "native executor already enrolled");
        owners.extend(selected);
        Ok(())
    })
}

pub(super) fn clear() {
    OWNERS.with(|owners| owners.borrow_mut().clear());
}

/// Called on the final enrolled App executor, before any Runtime or serving
/// database open. Selection and metadata are DATA; the real channel, first
/// holder and original file are supplied only by the native S1/S3 exchange.
pub(crate) fn prepare_initial_app_storage(
    metadata: &crate::store::InitialStoreMetadata,
    instance: &crate::artifact::Instance,
) -> Result<()> {
    use crate::security_epoch::{
        AppInitialStorageContinuity, AppPreparedFile, AppStorageBootstrap,
        native_enrollment::AuthenticatedInitialHolderOffer,
    };
    let control = instance
        .control
        .as_ref()
        .context("native App control missing")?;
    let policy = instance
        .native_bootstrap_for(metadata.app())?
        .context("native App bootstrap missing")?;
    let store = control
        .security_epochs
        .get(&policy.epoch_store.id)
        .context("native App epoch selection missing")?;
    OWNERS.with(|owners| {
        let mut owners = owners.try_borrow_mut()?;
        let owners = owners
            .get_mut(metadata.app())
            .context("native App executor missing")?;
        ensure!(
            owners.kind == NativeRole::AppHost,
            "native initial storage requires App owner"
        );
        ensure!(
            owners.selection.policy == *policy && owners.selection.store == *store,
            "native App selected policy changed"
        );
        let OwnerSource::Initial(initial) = &mut owners.source else {
            owners.refuse();
            anyhow::bail!("initial native owner required; restored source cannot fall back");
        };
        // Consume the completed connector before waiting or acquiring a new
        // stage. A failed/unknown attempt cannot reconnect or adopt from DATA.
        let AppStorage::Connected(mut connection) =
            std::mem::replace(&mut initial.storage, AppStorage::Refused)
        else {
            anyhow::bail!("native App storage attempt already spent");
        };
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            {
                connection.wait_ready()?;
                let mut role = initial.role.try_borrow_mut()?;
                let mut stage = role.begin_initial_first_holder_stage()?;
                stage.check_selection(policy, store, NativeRole::AppHost)?;
                let mut offer = AuthenticatedInitialHolderOffer::receive(*connection, &mut stage)?;
                let file = AppPreparedFile::observe_existing(
                    &mut stage, metadata, policy, store, &mut offer,
                )?;
                let holder = offer.finish(file)?;
                let storage = AppInitialStorageContinuity::retain(holder)?;
                initial.storage = AppStorage::Bootstrapping(Box::new(AppStorageBootstrap::retain(
                    storage, policy, store,
                )?));
                stage.check_selection(policy, store, NativeRole::AppHost)?;
            }
            // S3 owns the fixed Reserve/Dispatch/Settle pair. Each of its six
            // steps receives its storage-bootstrap stage from this SAME
            // enrollment and trusted local Bootstrapping state. Ordinary
            // serving never selects this purpose. A failed or incomplete step
            // cannot restart this once-only startup attempt.
            for _ in 0..6 {
                let AppStorage::Bootstrapping(storage) = &mut initial.storage else {
                    anyhow::bail!("native App bootstrap owner unavailable")
                };
                storage.prepare_current()?;
                let mut role = initial.role.try_borrow_mut()?;
                let mut stage = role.begin_storage_bootstrap_stage()?;
                stage.check_selection(policy, store, NativeRole::AppHost)?;
                storage.advance(&mut stage)?;
                stage.check_selection(policy, store, NativeRole::AppHost)?;
            }
            let storage = std::mem::replace(&mut initial.storage, AppStorage::Refused);
            let AppStorage::Bootstrapping(storage) = storage else {
                initial.storage = storage;
                anyhow::bail!("native App bootstrap owner unavailable")
            };
            match storage.into_active() {
                Ok(storage) => {
                    // Connection admission completes before any HTTP original
                    // can borrow this participant. Warm requests cannot mint
                    // provider credentials or enter this cold constructor.
                    let mut role = initial.role.try_borrow_mut()?;
                    let mut stage = role.begin_current_stage()?;
                    let participant = ServingParticipant::app(storage, &mut stage)?;
                    initial.storage = AppStorage::Participant(Box::new(participant));
                    Ok(())
                }
                Err(storage) => {
                    initial.storage = AppStorage::Bootstrapping(storage);
                    anyhow::bail!("native App activation incomplete")
                }
            }
        }));
        match result {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => {
                initial.storage.refuse();
                Err(error)
            }
            Err(panic) => {
                initial.storage.refuse();
                std::panic::resume_unwind(panic)
            }
        }
    })
}

/// Lend the original activated App file/peer and a fresh stage from the SAME
/// executor. This is still not current serving authority: S3's consuming
/// Runtime/serving constructor must check the actual owner inside the callback.
/// No lookup can construct a holder or return its ownership.
fn with_app_participant<T>(
    scope: &AuthorityScope,
    operation: impl FnOnce(&mut ServingParticipant, &mut EnrolledRoleStage<'_>) -> Result<T>,
) -> Result<T> {
    OWNERS.with(|owners| {
        let mut owners = owners.try_borrow_mut()?;
        let owners = owners
            .get_mut(scope.app.as_str())
            .context("native App executor missing")?;
        ensure!(
            owners.kind == NativeRole::AppHost,
            "native storage requires App owner"
        );
        let OwnerSource::Initial(initial) = &mut owners.source else {
            owners.refuse();
            anyhow::bail!("initial native owner required; restored source cannot fall back");
        };
        let AppStorage::Participant(storage) = &mut initial.storage else {
            anyhow::bail!("native active App holder unavailable")
        };
        let request = current_sink()?.request;
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut role = initial.role.try_borrow_mut()?;
            request.with_stage(&mut role, &owners.selection, owners.kind, |mut stage| {
                storage.prepare_current()?;
                let value = operation(storage, &mut stage)?;
                stage.check_for(scope, NativeRole::AppHost)?;
                Ok(value)
            })
        }));
        match result {
            Ok(Ok(value)) => Ok(value),
            Ok(Err(error)) => {
                initial.storage.refuse();
                Err(error)
            }
            Err(panic) => {
                initial.storage.refuse();
                std::panic::resume_unwind(panic)
            }
        }
    })
}

/// Fixed operation-entry context. Nested consumers only reborrow its actual
/// original; SQL adapters never enter this constructor themselves.
pub(crate) fn with_app_request<T>(
    scope: &AuthorityScope,
    operation: impl FnOnce() -> Result<T>,
) -> Result<T> {
    if let Some(active) =
        ACTIVE_REQUEST.with(|slot| Ok::<_, anyhow::Error>(slot.try_borrow()?.clone()))?
    {
        match active {
            ActiveRequest::Http(_) => return operation(),
            ActiveRequest::Runtime(frame) => {
                frame.require_scope(scope)?;
                return operation();
            }
        }
    }
    response::require_autonomous_source(scope)?;
    let sink = Sink::new();
    sink.capture_app_request(scope)?;
    let result =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| sink.scope_sync(operation)));
    match result {
        Ok(Ok(value)) => {
            ensure!(
                sink.bindings.try_borrow()?.is_empty() && sink.runtime.try_borrow()?.is_none(),
                "autonomous request cannot retain HTTP response ownership"
            );
            let terminal = sink.response_tickets.prepare(&sink.identity)?;
            sink.request.finish()?;
            sink.state.set(SinkState::Complete);
            terminal.complete();
            Ok(value)
        }
        Ok(Err(error)) => {
            sink.abort();
            Err(error)
        }
        Err(panic) => {
            sink.abort();
            std::panic::resume_unwind(panic)
        }
    }
}

/// A timer wake while a real response owns the participant is excluded BEFORE
/// request admission. It is neither a failed request nor cached permission.
/// A refused/lost reservation is an error, never a retryable busy condition.
pub(crate) fn with_runtime_operation<T>(
    runtime: &crate::store::Runtime,
    operation: impl FnOnce() -> Result<T>,
) -> Result<Option<T>> {
    if let Some(active) =
        ACTIVE_REQUEST.with(|slot| Ok::<_, anyhow::Error>(slot.try_borrow()?.clone()))?
    {
        match active {
            ActiveRequest::Runtime(frame) => {
                frame.require_runtime(runtime)?;
                return operation().map(Some);
            }
            ActiveRequest::Http(sink) if sink.request_owner.uses_restored()? => return Ok(None),
            ActiveRequest::Http(_) => {}
        }
    }
    if !runtime.uses_native_storage() {
        return operation().map(Some);
    }
    let selected = OWNERS.with(|owners| {
        let owners = owners.try_borrow()?;
        // The leased owner is deliberately absent from the available map.
        // Exclude this unstarted wakeup before trying to resolve that value.
        if owners.excludes_unstarted_operation(runtime.app())? {
            return Ok::<_, anyhow::Error>(None);
        }
        let owner = owners
            .get(runtime.app())
            .context("native operation owner missing")?;
        ensure!(
            owner.kind == NativeRole::AppHost
                && owner.selection.scope().app.as_str() == runtime.app(),
            "native operation owner changed"
        );
        Ok(Some((
            owner.selection.scope().clone(),
            matches!(&owner.source, OwnerSource::Restored { .. }),
        )))
    })?;
    let Some((scope, restored)) = selected else {
        return Ok(None);
    };
    if restored {
        return response::RuntimeRequest::run(runtime, operation).map(Some);
    }
    with_app_request(&scope, operation).map(Some)
}

pub(crate) fn load_initial_app_runtime(
    scope: &AuthorityScope,
    metadata: crate::store::InitialStoreMetadata,
) -> Result<crate::store::Runtime> {
    with_app_request(scope, || {
        with_app_participant(scope, |participant, stage| {
            crate::security_epoch::serving::load_native_runtime(participant, stage, metadata)
        })
    })
}

// Retained selection DATA only. Resolve it before any SQL, clock or current
// acquisition so an unknown/foreign caller cannot touch the rightful original.
fn selected_pending_intent(
    intent: &FreshIntent,
    app: &str,
    attempt: &str,
    identity: &crate::iap::Verified,
) -> Result<FreshIntent> {
    ensure!(
        intent.app() == app && intent.attempt() == attempt,
        "native Pending original selection changed"
    );
    intent.require_identity(identity)?;
    intent.require_oauth_management()?;
    Ok(intent.clone())
}

pub(super) fn pending_intent(
    app: &str,
    attempt: &str,
    identity: &crate::iap::Verified,
) -> Result<FreshIntent> {
    #[cfg(test)]
    if fixtures::active() {
        return fixtures::pending_intent(app, attempt, identity);
    }
    OWNERS.with(|owners| {
        let owners = owners.try_borrow()?;
        let owner = owners.get(app).context("native App executor missing")?;
        ensure!(
            owner.kind == NativeRole::AppHost,
            "native Pending requires App owner"
        );
        let original = owner
            .originals
            .get(attempt)
            .context("native Pending original absent; rows cannot restore it")?;
        selected_pending_intent(&original.response.intent, app, attempt, identity)
    })
}

#[cfg(test)]
pub(super) fn simulation_installed() -> bool {
    fixtures::active()
}

pub(crate) fn selected_scopes(
    instance: &crate::artifact::Instance,
    only_app: Option<&str>,
) -> Result<Vec<AuthorityScope>> {
    Ok(selected_profiles(instance, only_app)?
        .into_iter()
        .map(|selection| selection.policy.scope)
        .collect())
}

pub(crate) fn selected_profiles(
    instance: &crate::artifact::Instance,
    only_app: Option<&str>,
) -> Result<Vec<NativeSelection>> {
    let mut scopes = Vec::new();
    for (app, binding) in &instance.apps {
        if binding.oauth_connections.is_empty() || only_app.is_some_and(|selected| selected != app)
        {
            continue;
        }
        let Some(policy) = instance.native_bootstrap_for(app)? else {
            // A configured OAuth integration/epoch is metadata, not selection
            // of the native owner profile. HTTP may serve prerequisites, but
            // the empty native registry cannot capture or consume an original.
            continue;
        };
        let store = instance
            .control
            .as_ref()
            .context("native bootstrap control missing")?
            .security_epochs
            .get(&policy.epoch_store.id)
            .context("native bootstrap epoch missing")?;
        scopes.push(NativeSelection {
            policy: policy.clone(),
            store: store.clone(),
        });
    }
    ensure!(scopes.len() <= 128, "native enrollment scope capacity");
    Ok(scopes)
}

/// Not a Send handle. Capture is the FIRST operation in Manager::capture.
pub(crate) struct AppCreator<'a> {
    original: CapturedOriginal,
    app: String,
    start: &'a super::management::app::CaptureStart,
    pending: PendingCaptureState,
}

#[derive(PartialEq, Eq)]
enum PendingCaptureState {
    Captured,
    Attempted,
    Committed,
}

enum CapturedOriginal {
    Native(Box<Original<EnrolledClock>>),
    #[cfg(test)]
    Simulated(Box<Original<fixtures::SimulationClock>>),
}

/// Borrow of the original creator and its current storage scope before an
/// immutable Pending exists. It cannot sign, authenticate or bind an intent.
pub(crate) struct PendingWriter<'a, 'role> {
    source: PendingSource<'a, 'role>,
    committed: bool,
}

enum PendingSource<'a, 'role> {
    Native {
        original: &'a mut Original<EnrolledClock>,
        current: &'a mut dyn CurrentServingPhase,
        stage: &'a mut EnrolledRoleStage<'role>,
    },
    Restored {
        current: &'a mut dyn RestoredSqlCurrent,
        runtime: &'a crate::store::Runtime,
    },
    #[cfg(test)]
    Simulated {
        original: &'a mut Original<fixtures::SimulationClock>,
        stage: fixtures::SimulationStage,
    },
}

impl<'a, 'role> PendingWriter<'a, 'role> {
    fn from_restored<'scope, 'request, 'original>(
        runtime: &'a crate::store::Runtime,
        scope: &'a mut RestoredServingScope<'scope, 'request, 'original>,
    ) -> Result<Self> {
        let current = scope.borrow_pending(runtime)?;
        Ok(Self {
            source: PendingSource::Restored { current, runtime },
            committed: false,
        })
    }
}

impl PendingWriter<'_, '_> {
    pub(crate) fn sql_read<T>(
        &mut self,
        runtime: &crate::store::Runtime,
        operation: impl for<'db> FnOnce(&'db rusqlite::Connection) -> Result<T>,
    ) -> Result<T> {
        crate::store::RuntimeSql::with_owner(
            runtime,
            SqlOwner::pending(self, SqlCommit::Intermediate),
            |sql| sql.read(operation),
        )
    }

    pub(crate) fn sql_write<T>(
        &mut self,
        runtime: &crate::store::Runtime,
        operation: impl for<'db> FnOnce(
            &'db rusqlite::Transaction<'_>,
        ) -> Result<crate::store::SqlDecision<T>>,
    ) -> Result<T> {
        crate::store::RuntimeSql::with_owner(
            runtime,
            SqlOwner::pending(self, SqlCommit::Intermediate),
            |sql| sql.write(operation),
        )
    }

    pub(crate) fn sql_commit<T>(
        &mut self,
        runtime: &crate::store::Runtime,
        operation: impl for<'db> FnOnce(&'db rusqlite::Transaction<'_>) -> Result<T>,
    ) -> Result<T> {
        crate::store::RuntimeSql::with_owner(
            runtime,
            SqlOwner::pending(self, SqlCommit::Final),
            |sql| sql.write(|tx| operation(tx).map(crate::store::SqlDecision::Commit)),
        )
    }

    fn prepare_sql_commit(&mut self) -> Result<()> {
        ensure!(!self.committed, "native Pending commit already attempted");
        self.check()?;
        self.committed = true;
        Ok(())
    }

    pub(super) fn check(&mut self) -> Result<()> {
        match &mut self.source {
            PendingSource::Native {
                original,
                current,
                stage,
            } => {
                current.check(stage)?;
                let sample = original.clock.clock.sample(stage);
                original.check_capture_sample(sample)
            }
            PendingSource::Restored { current, .. } => current.check(),
            #[cfg(test)]
            PendingSource::Simulated { original, stage } => {
                stage.check()?;
                let sample = original.clock.sample();
                original.check_capture_sample(sample)
            }
        }
    }

    pub(super) fn commit(&mut self, tx: rusqlite::Transaction<'_>) -> Result<()> {
        let result = (|| {
            self.prepare_sql_commit()?;
            tx.commit()?;
            self.check()
        })();
        if result.is_err() {
            self.refuse();
        }
        result
    }

    fn run<T>(&mut self, operation: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check()?;
            match &mut self.source {
                PendingSource::Native { current, stage, .. } => current.arm(stage)?,
                PendingSource::Restored { current, .. } => current.arm()?,
                #[cfg(test)]
                PendingSource::Simulated { .. } => {}
            }
            let value = operation(self)?;
            ensure!(self.committed, "native Pending commit missing");
            self.check()?;
            match &mut self.source {
                PendingSource::Native { current, stage, .. } => current.finish_known(stage)?,
                PendingSource::Restored { current, .. } => current.finish_known()?,
                #[cfg(test)]
                PendingSource::Simulated { .. } => {}
            }
            self.check()?;
            Ok(value)
        }));
        match result {
            Ok(result) => {
                if result.is_err() {
                    self.refuse();
                }
                result
            }
            Err(panic) => {
                self.refuse();
                std::panic::resume_unwind(panic)
            }
        }
    }

    pub(super) fn refuse(&mut self) {
        match &mut self.source {
            PendingSource::Native {
                original, current, ..
            } => {
                original.refuse();
                current.refuse();
            }
            PendingSource::Restored { current, .. } => current.refuse(),
            #[cfg(test)]
            PendingSource::Simulated { original, .. } => original.refuse(),
        }
    }
}

fn capture(owners: &mut Owners, expected: NativeRole) -> Result<Original<EnrolledClock>> {
    ensure!(owners.kind == expected, "native original role changed");
    let OwnerSource::Initial(initial) = &mut owners.source else {
        owners.refuse();
        anyhow::bail!("initial native owner required; restored source cannot fall back");
    };
    // Human originals can mint reveal, exchange and signature rights which
    // outlive their SQL/response. This first restore profile cannot fence them.
    // Mark BEFORE capture, never clear the debt after a local completion.
    owners.response_rights.mark_unfenced()?;
    let clock = initial
        .role
        .try_borrow_mut()?
        .capture_original_clock(expected)?;
    Original::capture(EnrolledClock {
        clock,
        source: EnrolledClockSource::Initial(initial.role.clone()),
        selection: owners.selection.clone(),
        kind: owners.kind,
    })
}

pub(super) fn capture_app<'a>(
    start: &'a super::management::app::CaptureStart,
    app: &str,
) -> Result<AppCreator<'a>> {
    #[cfg(test)]
    let _ = model_request_origin()?;
    #[cfg(test)]
    if let Some(captured) = fixtures::capture_app(start, app)? {
        return Ok(captured);
    }
    let sink = current_sink()?;
    if sink.request_owner.uses_restored()? {
        let clock = sink.request_owner.capture_human_clock(&sink, app)?;
        return Ok(AppCreator {
            original: CapturedOriginal::Native(Box::new(Original::capture(clock)?)),
            app: app.into(),
            start,
            pending: PendingCaptureState::Captured,
        });
    }
    OWNERS.with(|owners| {
        let mut owners = owners.try_borrow_mut()?;
        let owners = owners.get_mut(app).context("native App executor missing")?;
        ensure!(owners.originals.len() < 1024, "native original capacity");
        Ok(AppCreator {
            original: CapturedOriginal::Native(Box::new(capture(owners, NativeRole::AppHost)?)),
            app: app.into(),
            start,
            pending: PendingCaptureState::Captured,
        })
    })
}

impl AppCreator<'_> {
    /// The fixed Pending creation stays under the actual App participant and
    /// SAME enrolled stage. Capture precedes every DB/entropy operation; only
    /// the successful committed result can subsequently bind this original.
    pub(super) fn with_pending<T>(
        &mut self,
        operation: impl FnOnce(&mut PendingWriter<'_, '_>) -> Result<T>,
    ) -> Result<T> {
        ensure!(
            self.pending == PendingCaptureState::Captured,
            "native Pending capture already attempted"
        );
        self.pending = PendingCaptureState::Attempted;
        let result = match &mut self.original {
            CapturedOriginal::Native(original) => {
                let sink = current_sink()?;
                if sink.request_owner.uses_restored()? {
                    sink.request_owner
                        .with_pending(&sink, &self.app, original, operation)
                } else {
                    let scope = OWNERS.with(|owners| {
                        let owners = owners.try_borrow()?;
                        Ok::<_, anyhow::Error>(
                            owners
                                .get(&self.app)
                                .context("native Pending executor missing")?
                                .selection
                                .scope()
                                .clone(),
                        )
                    })?;
                    with_app_participant(&scope, |participant, stage| {
                        crate::security_epoch::serving::with_current_runtime_serving(
                            participant,
                            stage,
                            crate::security_epoch::serving::RuntimeServingUse::PendingCapture,
                            |current, same| {
                                PendingWriter {
                                    source: PendingSource::Native {
                                        original,
                                        current,
                                        stage: same,
                                    },
                                    committed: false,
                                }
                                .run(operation)
                            },
                        )
                    })
                }
            }
            #[cfg(test)]
            CapturedOriginal::Simulated(original) => fixtures::with_pending(original, operation),
        };
        if result.is_ok() {
            self.pending = PendingCaptureState::Committed;
        }
        result
    }

    /// Called once AFTER the actual Pending transaction commits.
    pub(super) fn bind(
        self,
        committed: super::management::app::CommittedCapture<'_>,
        wall: i64,
    ) -> Result<()> {
        ensure!(
            std::ptr::eq(self.start, committed.start()),
            "native App creator changed before commit"
        );
        ensure!(
            self.pending == PendingCaptureState::Committed,
            "native Pending commit not settled"
        );
        let intent = committed.intent();
        ensure!(
            self.app == intent.app(),
            "native App original target changed"
        );
        #[cfg(not(test))]
        let CapturedOriginal::Native(original) = self.original;
        #[cfg(test)]
        let original = match self.original {
            CapturedOriginal::Native(original) => original,
            #[cfg(test)]
            CapturedOriginal::Simulated(mut original) => {
                original.bind(intent, wall)?;
                return fixtures::bind_app(intent, *original);
            }
        };
        let mut original = *original;
        let current_wall = super::effects::wall_time()?;
        ensure!(
            current_wall >= wall,
            "native original wall clock moved backwards"
        );
        original.bind(intent, current_wall)?;
        let sink = current_sink()?;
        if sink.request_owner.uses_restored()? {
            return sink.request_owner.bind_human(&sink, intent, original);
        }
        OWNERS.with(|owners| {
            let mut owners = owners.try_borrow_mut()?;
            let owners = owners
                .get_mut(intent.app())
                .context("native App executor lost")?;
            ensure!(
                owners.kind == NativeRole::AppHost
                    && !owners.originals.contains_key(intent.attempt()),
                "native App original cannot be replaced"
            );
            let OwnerSource::Initial(initial) = &mut owners.source else {
                owners.refuse();
                anyhow::bail!("restored App binding route not installed");
            };
            owners.originals.insert(
                intent.attempt().into(),
                StoredOriginal::new(original, intent),
            );
            enlist(
                NativeRole::AppHost,
                intent,
                &mut owners.originals.get_mut(intent.attempt()).unwrap().response,
                Some(&mut initial.storage),
            )?;
            Ok(())
        })
    }
}

/// Called at first Begins::reserve, before naming entropy or Claim. Reopening
/// can only check the SAME original; lost replies cannot create a replacement.
pub(super) fn reserve_shell(intent: &FreshIntent, wall: i64) -> Result<()> {
    #[cfg(test)]
    let _ = model_request_origin()?;
    #[cfg(test)]
    if fixtures::reserve_shell(intent, wall)? {
        return Ok(());
    }
    OWNERS.with(|owners| {
        let mut owners = owners.try_borrow_mut()?;
        let owners = owners
            .get_mut(intent.app())
            .context("native Shell executor missing")?;
        ensure!(
            owners.kind == NativeRole::SecurityShell,
            "native Shell role changed"
        );
        if let Some(original) = owners.originals.get_mut(intent.attempt()) {
            validate_enlist(NativeRole::SecurityShell, intent, &original.response)?;
            original.original.check(intent, wall)?;
            let OwnerSource::Initial(initial) = &mut owners.source else {
                owners.refuse();
                anyhow::bail!("restored App cannot supply a Shell original");
            };
            enlist(
                NativeRole::SecurityShell,
                intent,
                &mut original.response,
                Some(&mut initial.storage),
            )?;
            return Ok(());
        }
        ensure!(owners.originals.len() < 1024, "native original capacity");
        let mut original = capture(owners, NativeRole::SecurityShell)?;
        let current_wall = super::effects::wall_time()?;
        ensure!(
            current_wall >= wall,
            "native original wall clock moved backwards"
        );
        original.bind(intent, current_wall)?;
        owners.originals.insert(
            intent.attempt().into(),
            StoredOriginal::new(original, intent),
        );
        let OwnerSource::Initial(initial) = &mut owners.source else {
            owners.refuse();
            anyhow::bail!("restored App cannot supply a Shell original");
        };
        enlist(
            NativeRole::SecurityShell,
            intent,
            &mut owners.originals.get_mut(intent.attempt()).unwrap().response,
            Some(&mut initial.storage),
        )?;
        Ok(())
    })
}

/// These select consumers, never grants. Each invocation borrows the live
/// original and a newly acquired <=5s enrolled role stage on this executor.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Phase {
    Pending,
    Claim,
    Publication,
    Callback,
    StartCommit,
    DispatchCommit,
    ProviderSend,
    FinishCommit,
    DisconnectCommit,
    Session,
    Signature,
    ShellAuthentication,
    Verification,
    Response,
    ResponseComplete,
    ShellFlow,
}

pub(crate) struct RoleStage<'a> {
    source: RoleSource<'a>,
}

enum RoleSource<'a> {
    Native(Box<EnrolledRoleStage<'a>>),
    #[cfg(test)]
    Simulated(fixtures::SimulationStage),
}

// A closed borrow of the existing stage, never a new acquisition or owner.
// The scripted variant cannot be converted to the native variant.
enum BorrowedRoleStage<'stage, 'role> {
    Native(&'stage mut EnrolledRoleStage<'role>),
    #[cfg(test)]
    Simulated(&'stage mut fixtures::SimulationStage),
}

impl BorrowedRoleStage<'_, '_> {
    fn check(&mut self) -> Result<()> {
        match self {
            Self::Native(stage) => stage.require_current_role(),
            #[cfg(test)]
            Self::Simulated(stage) => stage.check(),
        }
    }
}

impl<'role> RoleStage<'role> {
    fn borrowed(&mut self) -> BorrowedRoleStage<'_, 'role> {
        match &mut self.source {
            RoleSource::Native(stage) => BorrowedRoleStage::Native(stage),
            #[cfg(test)]
            RoleSource::Simulated(stage) => BorrowedRoleStage::Simulated(stage),
        }
    }

    pub(crate) fn check(&mut self) -> Result<()> {
        match &mut self.source {
            RoleSource::Native(stage) => stage.require_current_role(),
            #[cfg(test)]
            RoleSource::Simulated(stage) => stage.check(),
        }
    }

    pub(crate) fn check_for(&mut self, scope: &AuthorityScope, role: NativeRole) -> Result<()> {
        match &mut self.source {
            RoleSource::Native(stage) => {
                stage.require_current_role()?;
                stage.check_for(scope, role)
            }
            #[cfg(test)]
            RoleSource::Simulated(stage) => stage.check_for(scope, role),
        }
    }

    /// S3 may borrow the real stage for native authenticated reads. A scripted
    /// role never constructs or substitutes a native enrolled stage. A storage
    /// bootstrap or metadata-observation stage cannot become ordinary serving
    /// authority, even if its remaining interval is shorter than five seconds.
    pub(crate) fn with_native<T>(
        &mut self,
        use_native: impl FnOnce(&mut EnrolledRoleStage<'_>) -> Result<T>,
    ) -> Result<T> {
        match &mut self.source {
            RoleSource::Native(stage) => {
                stage.require_current_role()?;
                use_native(stage)
            }
            #[cfg(test)]
            RoleSource::Simulated(_) => {
                anyhow::bail!("real native enrolled stage unavailable in simulation")
            }
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum RuntimePhase {
    InitialStorage,
    Registration,
    Read,
    Refresh,
    SqlRead,
    SqlWrite,
}

/// Autonomous operation borrow. It has no human original, signature factory or
/// conversion into Consumer. Native construction always borrows the real App
/// participant and SAME stage; ordinary/test Runtime data cannot supply those.
pub(crate) struct RuntimeConsumer<'a, 'role> {
    source: RuntimeSource<'a, 'role>,
    runtime: Option<&'a crate::store::Runtime>,
    phase: Option<RuntimePhase>,
}

enum RuntimeSource<'a, 'role> {
    Native {
        current: &'a mut dyn CurrentServingPhase,
        stage: &'a mut EnrolledRoleStage<'role>,
    },
    Restored(&'a mut dyn RestoredRuntimeCurrent),
    Ordinary,
    #[cfg(test)]
    Simulated(&'a mut RoleStage<'role>),
}

impl<'a, 'role> RuntimeConsumer<'a, 'role> {
    // Only the actual fixed driver can call this, with an already borrowed
    // genuine scope. Sealing alone is insufficient: the native scope must
    // require this exact Runtime and an actual matching Runtime context,
    // never a Human/Captured/response context relabelled by the caller.
    fn from_restored<'scope, 'request, 'original>(
        runtime: &'a crate::store::Runtime,
        phase: RuntimePhase,
        current: &'a mut crate::security_epoch::serving::RestoredServingScope<
            'scope,
            'request,
            'original,
        >,
    ) -> Result<Self> {
        let purpose = runtime_serving_use(phase)?;
        let current = current.borrow_runtime(runtime, purpose)?;
        Ok(Self {
            source: RuntimeSource::Restored(current),
            runtime: Some(runtime),
            phase: Some(phase),
        })
    }
}

/// The routing source retains the actual prepared listener, the SAME Runtime
/// allocation and the whole restored parent. Preparation does not publish an
/// Endpoint, registry owner or LIVE state; the fixed final installer owns publication.
pub(crate) struct RestoredHostRouting {
    server: Option<crate::web::BoundRestoredListener>,
    parent: crate::security_epoch::serving::RestoredAppServingOwner,
    runtime: std::sync::Arc<crate::store::Runtime>,
    refusal: Rc<RestoredAppRefusal>,
    selection: NativeSelection,
}

struct RestoredRoutingAttempt<'owner, 'sink> {
    owner: &'owner mut RestoredHostRouting,
    sink: &'sink Sink,
    completed: bool,
}

impl Drop for RestoredRoutingAttempt<'_, '_> {
    fn drop(&mut self) {
        if !self.completed {
            self.sink.abort();
            self.owner.parent.refuse();
        }
    }
}

impl Drop for RestoredHostRouting {
    fn drop(&mut self) {
        self.refusal.refuse();
        self.parent.refuse();
    }
}

impl RestoredHostRouting {
    fn require_runtime(&mut self, runtime: &crate::store::Runtime) -> Result<AuthorityScope> {
        let selected = (|| {
            ensure!(
                std::ptr::eq(std::sync::Arc::as_ptr(&self.runtime), runtime),
                "restored routing Runtime changed"
            );
            let scope = sql_runtime_scope(runtime)?;
            ensure!(
                self.selection.scope() == &scope,
                "restored routing selection changed"
            );
            Ok(scope)
        })();
        if selected.is_err() {
            self.parent.refuse();
        }
        selected
    }

    /// Before queueing, capture the real request from the whole retained
    /// parent. A routing Sink or Runtime Arc cannot manufacture its owner.
    fn capture_request(&mut self, runtime: &crate::store::Runtime, sink: &Sink) -> Result<()> {
        let mut attempt = RestoredRoutingAttempt {
            owner: self,
            sink,
            completed: false,
        };
        let scope = attempt.owner.require_runtime(runtime)?;
        ensure!(attempt.sink.is_open(), "native response sink closed");
        attempt
            .sink
            .request
            .capture_restored_app(&scope, &mut attempt.owner.parent)?;
        attempt.completed = true;
        Ok(())
    }

    fn capture_human_clock(
        &mut self,
        runtime: &crate::store::Runtime,
        sink: &Sink,
    ) -> Result<EnrolledOriginalClock> {
        let mut attempt = RestoredRoutingAttempt {
            owner: self,
            sink,
            completed: false,
        };
        let scope = attempt.owner.require_runtime(runtime)?;
        ensure!(attempt.sink.is_open(), "native response sink closed");
        let clock = attempt
            .sink
            .request
            .capture_restored_human_clock(&scope, &mut attempt.owner.parent)?;
        attempt.completed = true;
        Ok(clock)
    }

    fn sample_human_clock(
        &mut self,
        runtime: &crate::store::Runtime,
        sink: &Sink,
        clock: &mut EnrolledOriginalClock,
    ) -> Result<Duration> {
        let mut attempt = RestoredRoutingAttempt {
            owner: self,
            sink,
            completed: false,
        };
        let scope = attempt.owner.require_runtime(runtime)?;
        ensure!(attempt.sink.is_open(), "native response sink closed");
        let now = attempt.sink.request.sample_restored_human_clock(
            &scope,
            &mut attempt.owner.parent,
            clock,
        )?;
        attempt.completed = true;
        Ok(now)
    }
}

const _: () = {
    macro_rules! assert_not_impl {
        ($bound:path) => {{
            trait Ambiguous<T> {
                fn check() {}
            }
            impl<T: ?Sized> Ambiguous<()> for T {}
            impl<T: ?Sized + $bound> Ambiguous<u8> for T {}
            let _ = <RestoredHostRouting as Ambiguous<_>>::check;
            let _ = <RestoredRoutingAttempt<'static, 'static> as Ambiguous<_>>::check;
            let _ = <CompletedResponse as Ambiguous<_>>::check;
            let _ = <AppBackupSourceAttempt<'static, 'static> as Ambiguous<_>>::check;
        }};
    }
    assert_not_impl!(Clone);
    assert_not_impl!(Copy);
    assert_not_impl!(Default);
    assert_not_impl!(std::fmt::Debug);
    assert_not_impl!(Send);
    assert_not_impl!(Sync);
    assert_not_impl!(serde::Serialize);
    assert_not_impl!(serde::Deserialize<'static>);
};

/// Exact lifetime of one installed restored executor. This contains only
/// direct refusal/cleanup roots; the whole positive parent stays in OWNERS.
pub(crate) struct RestoredExecutorGuard {
    registry: Rc<RefCell<response::Registry<Owners>>>,
    app: String,
    refusal: Rc<RestoredAppRefusal>,
    executor: super::native_original::ExecutorThread,
}

impl RestoredExecutorGuard {
    pub(crate) fn retire(&self) {
        self.refusal.refuse();
        if let Ok(mut entries) = self.registry.try_borrow_mut() {
            entries.retire_parent(&self.app, &self.refusal);
        }
    }

    pub(crate) fn require_executor(&self) -> Result<()> {
        if let Err(error) = self.executor.check() {
            self.refusal.refuse();
            return Err(error);
        }
        Ok(())
    }
}

impl Drop for RestoredExecutorGuard {
    fn drop(&mut self) {
        // Never wait for a registry/role loan to release before refusal.
        self.retire();
    }
}

/// Fixed whole-carrier installation: the only resource extraction is into
/// the private listener factory, after BOTH startup settlements succeeded.
pub(crate) fn install_restored_host(
    mut routing: RestoredHostRouting,
) -> Result<crate::deployment::RestoredHostInstallation> {
    let server = routing
        .server
        .take()
        .context("restored listener already consumed")?;
    let installed = crate::web::install_restored_listener(server, routing)?;
    Ok(crate::deployment::RestoredHostInstallation::from_listener(
        installed,
    ))
}

/// No enrollment, clock, I/O or rebinding follows startup completion here.
/// First installation requires both registry collections and the immutable
/// same-scope issuance index to be empty; neither can be reset or replaced.
pub(crate) fn install_restored_owner(
    mut routing: RestoredHostRouting,
    runtime: &crate::store::Runtime,
) -> Result<RestoredExecutorGuard> {
    let scope = routing.require_runtime(runtime)?;
    ensure!(
        routing.server.is_none(),
        "restored resources not retained by installer"
    );
    let app = scope.app.as_str().to_owned();
    let refusal = Rc::clone(&routing.refusal);
    let registry = OWNERS.with(Rc::clone);
    {
        let mut entries = registry.try_borrow_mut()?;
        entries.require_unleased()?;
        ensure!(entries.is_empty(), "restored executor already installed");
        let owner = Owners::from_restored(routing)?;
        entries.insert(app.clone(), owner);
    }
    Ok(RestoredExecutorGuard {
        registry,
        app,
        refusal,
        executor: super::native_original::ExecutorThread::here(),
    })
}

#[cfg(test)]
mod restored_executor_install_source_tests {
    use super::{Owners, RestoredExecutorGuard, response};
    use quote::ToTokens;
    use std::{cell::RefCell, rc::Rc};

    fn method(name: &str) -> syn::ImplItemFn {
        syn::parse_file(include_str!("native_management.rs")).unwrap().items.into_iter().find_map(|item| {
            let syn::Item::Impl(item) = item else { return None; };
            if !matches!(&*item.self_ty, syn::Type::Path(path) if path.path.is_ident("RestoredExecutorGuard")) { return None; }
            item.items.into_iter().find_map(|item| match item { syn::ImplItem::Fn(item) if item.sig.ident == name => Some(item), _ => None })
        }).unwrap()
    }

    #[test]
    fn actual_executor_disposal_refuses_before_borrow_and_only_retires_its_exact_parent() {
        let actual = method("retire");
        let expected: syn::Block = syn::parse_quote!({
            self.refusal.refuse();
            if let Ok(mut entries) = self.registry.try_borrow_mut() {
                entries.retire_parent(&self.app, &self.refusal);
            }
        });
        let guarded = |body: &syn::Block| {
            body.to_token_stream().to_string() == expected.to_token_stream().to_string()
        };
        assert!(guarded(&actual.block));
        let mut late = actual.block.clone();
        late.stmts.swap(0, 1);
        assert!(!guarded(&late));
        let mut global = actual.block.clone();
        global.stmts[1] = syn::parse_quote!(clear(););
        assert!(!guarded(&global));
        let mut missing = actual.block.clone();
        missing.stmts.remove(0);
        assert!(!guarded(&missing));
        let expected: syn::Block = syn::parse_quote!({
            self.retire();
        });
        assert_eq!(
            method("drop").block.to_token_stream().to_string(),
            expected.to_token_stream().to_string()
        );
    }

    #[test]
    fn actual_executor_check_uses_its_saved_binding_and_refuses_before_forwarding_error() {
        let actual = method("require_executor");
        let expected: syn::Block = syn::parse_quote!({
            if let Err(error) = self.executor.check() {
                self.refusal.refuse();
                return Err(error);
            }
            Ok(())
        });
        let guarded = |body: &syn::Block| {
            body.to_token_stream().to_string() == expected.to_token_stream().to_string()
        };
        assert!(guarded(&actual.block));
        let mut omitted = actual.block.clone();
        omitted.stmts.remove(0);
        assert!(!guarded(&omitted));
        let mut recaptured = actual.block.clone();
        recaptured.stmts[0] = syn::parse_quote!(if let Err(error) =
            super::native_original::ExecutorThread::here().check()
        {
            self.refusal.refuse();
            return Err(error);
        });
        assert!(!guarded(&recaptured));
        let mut swallowed = actual.block.clone();
        swallowed.stmts[0] = syn::parse_quote!(if let Err(_error) = self.executor.check() {
            self.refusal.refuse();
            return Ok(());
        });
        assert!(!guarded(&swallowed));
        let mut late = actual.block.clone();
        let syn::Stmt::Expr(syn::Expr::If(branch), _) = &mut late.stmts[0] else {
            panic!("actual checked refusal branch");
        };
        branch.then_branch.stmts.swap(0, 1);
        assert!(!guarded(&late));
        let mut replaced = actual.block.clone();
        replaced.stmts.insert(
            0,
            syn::parse_quote!(let executor = super::native_original::ExecutorThread::here();),
        );
        assert!(!guarded(&replaced));
    }

    #[test]
    fn actual_wrong_executor_check_refuses_both_existing_native_negative_roots() {
        use crate::security_epoch::native_enrollment::{
            negative_parent_refusal_roots, new_negative_parent_refusal_fixture,
        };
        let refusal = Rc::new(new_negative_parent_refusal_fixture());
        assert_eq!(negative_parent_refusal_roots(&refusal), [false, false]);
        // Empty registry and real denial cells only: no enrolled parent,
        // owner, original, installation or successful permission is fabricated.
        let guard = RestoredExecutorGuard {
            registry: Rc::new(RefCell::new(response::Registry::<Owners>::default())),
            app: "no-positive-parent".into(),
            refusal: Rc::clone(&refusal),
            executor: super::super::native_original::foreign_executor_thread_data_fixture(),
        };
        assert_eq!(
            guard.require_executor().unwrap_err().to_string(),
            "restored executor thread changed"
        );
        assert_eq!(negative_parent_refusal_roots(&refusal), [true, true]);
        drop(guard);
        assert_eq!(negative_parent_refusal_roots(&refusal), [true, true]);
    }

    #[test]
    fn actual_first_install_consumes_the_whole_parent_after_exact_runtime_and_empty_registry() {
        let file = syn::parse_file(include_str!("native_management.rs")).unwrap();
        let actual = file
            .items
            .iter()
            .find_map(|item| match item {
                syn::Item::Fn(item) if item.sig.ident == "install_restored_owner" => Some(item),
                _ => None,
            })
            .unwrap();
        let expected: syn::Block = syn::parse_quote!({
            let scope = routing.require_runtime(runtime)?;
            ensure!(
                routing.server.is_none(),
                "restored resources not retained by installer"
            );
            let app = scope.app.as_str().to_owned();
            let refusal = Rc::clone(&routing.refusal);
            let registry = OWNERS.with(Rc::clone);
            {
                let mut entries = registry.try_borrow_mut()?;
                entries.require_unleased()?;
                ensure!(entries.is_empty(), "restored executor already installed");
                let owner = Owners::from_restored(routing)?;
                entries.insert(app.clone(), owner);
            }
            Ok(RestoredExecutorGuard {
                registry,
                app,
                refusal,
                executor: super::native_original::ExecutorThread::here(),
            })
        });
        let guarded = |body: &syn::Block| {
            body.to_token_stream().to_string() == expected.to_token_stream().to_string()
        };
        assert!(guarded(&actual.block));
        let mut no_runtime = actual.block.clone();
        no_runtime.stmts.remove(0);
        assert!(!guarded(&no_runtime));
        let mut occupied = actual.block.clone();
        let syn::Stmt::Expr(syn::Expr::Block(block), _) = &mut occupied.stmts[5] else {
            panic!("actual registration block");
        };
        block.block.stmts.remove(1);
        assert!(!guarded(&occupied));
    }
}

/// Fixed startup operation, not a callback port or an executor installation.
/// The genuine capture predates configuration. Both its borrowed SQL unit and
/// its distinct enclosing native request settle before the server can escape.
/// The returned opaque resource owns the whole parent; this publishes no owners.
pub(crate) fn prepare_restored_listener(
    configured: crate::deployment::ConfiguredRestoredHost,
    runtime: std::sync::Arc<crate::store::Runtime>,
    mut parent: crate::security_epoch::serving::RestoredAppServingOwner,
    captured: crate::security_epoch::serving::CapturedRestoredServingRequest,
) -> Result<RestoredHostRouting> {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let request =
            request::StartupRequest::from_capture(sql_runtime_scope(&runtime)?, captured)?;
        // Resolve the actual captured origin while it is still in the slot;
        // taking the lease moves that same capture rather than recapturing it.
        let (context, refusal) = (
            NativeConsumerContext::startup_sql(&runtime, &request)?,
            Rc::new(parent.retained_refusal()?),
        );
        let mut lease = request.take()?;
        let (server, selection) = {
            let mut scope = lease.begin_current(&mut parent, context)?;
            let requested =
                RuntimeConsumer::from_restored(&runtime, RuntimePhase::SqlWrite, &mut scope)
                    .and_then(|mut current| {
                        current.run(|current| {
                            configured.bind_listener(std::sync::Arc::clone(&runtime), current)
                        })
                    });
            let finished = scope.finish();
            let built = requested?;
            finished?;
            built
        };
        let context = NativeRequestFinalContext::startup(&runtime, &lease)?;
        lease.finish(&mut parent, context)?;
        Ok((server, refusal, selection))
    }));
    match result {
        Ok(Ok((server, refusal, selection))) => Ok(RestoredHostRouting {
            server: Some(server),
            parent,
            runtime,
            refusal,
            selection,
        }),
        Ok(Err(error)) => {
            parent.refuse();
            Err(error)
        }
        Err(payload) => {
            parent.refuse();
            std::panic::resume_unwind(payload)
        }
    }
}

#[derive(Clone, Copy)]
enum SqlCommit {
    Intermediate,
    Final,
}

// The adapter is closed here to the three existing owning borrows. It cannot
// be built from Runtime metadata, a Boolean, a receipt or a serialized value.
pub(crate) struct SqlOwner<'owner, 'stage, 'role, 'original> {
    source: SqlOwnerSource<'owner, 'stage, 'role, 'original>,
    commit: SqlCommit,
}

enum SqlOwnerSource<'owner, 'stage, 'role, 'original> {
    Pending(&'owner mut PendingWriter<'stage, 'role>),
    Human(&'owner mut Consumer<'stage, 'role, 'original>),
    Runtime(&'owner mut RuntimeConsumer<'stage, 'role>),
}

impl<'owner, 'stage, 'role, 'original> SqlOwner<'owner, 'stage, 'role, 'original> {
    fn runtime(owner: &'owner mut RuntimeConsumer<'stage, 'role>) -> Self {
        Self {
            source: SqlOwnerSource::Runtime(owner),
            commit: SqlCommit::Intermediate,
        }
    }

    fn pending(owner: &'owner mut PendingWriter<'stage, 'role>, commit: SqlCommit) -> Self {
        Self {
            source: SqlOwnerSource::Pending(owner),
            commit,
        }
    }

    fn human(owner: &'owner mut Consumer<'stage, 'role, 'original>, commit: SqlCommit) -> Self {
        Self {
            source: SqlOwnerSource::Human(owner),
            commit,
        }
    }

    pub(crate) fn prepare(&mut self, runtime: &crate::store::Runtime) -> Result<()> {
        match &mut self.source {
            SqlOwnerSource::Pending(owner) => owner.prepare_sql(runtime),
            SqlOwnerSource::Human(owner) => owner.prepare_sql(runtime),
            SqlOwnerSource::Runtime(owner) => owner.prepare_sql(runtime),
        }
    }

    pub(crate) fn check(&mut self) -> Result<()> {
        match &mut self.source {
            SqlOwnerSource::Pending(owner) => owner.check(),
            SqlOwnerSource::Human(owner) => owner.check(),
            SqlOwnerSource::Runtime(owner) => owner.check(),
        }
    }

    pub(crate) fn require_write(&mut self) -> Result<()> {
        match &mut self.source {
            SqlOwnerSource::Pending(owner) => owner.require_sql_write(),
            SqlOwnerSource::Human(owner) => owner.require_sql_write(),
            SqlOwnerSource::Runtime(owner) => owner.require_sql_write(),
        }
    }

    /// A registry key is read only under the real autonomous native App owner.
    /// Runtime metadata, an OAuth human original and scripted fixtures cannot
    /// become this source. This does not grant restore approval or maintenance.
    pub(crate) fn require_native_registry_read(
        &mut self,
        runtime: &crate::store::Runtime,
    ) -> Result<()> {
        let SqlOwnerSource::Runtime(owner) = &mut self.source else {
            anyhow::bail!("restore_registry_native_runtime_required")
        };
        owner.require_runtime(runtime)?;
        ensure!(
            matches!(&owner.source, RuntimeSource::Native { .. })
                && matches!(
                    owner.phase,
                    Some(RuntimePhase::SqlRead | RuntimePhase::SqlWrite)
                ),
            "restore_registry_native_runtime_required"
        );
        owner.check()
    }

    pub(crate) fn commit_read(&mut self, tx: rusqlite::Transaction<'_>) -> Result<()> {
        self.check()?;
        tx.commit()?;
        self.check()
    }

    pub(crate) fn commit_write(
        &mut self,
        tx: crate::write_queue::WriteTransaction<'_>,
    ) -> Result<()> {
        self.check()?;
        if matches!(self.commit, SqlCommit::Final) {
            match &mut self.source {
                SqlOwnerSource::Pending(owner) => owner.prepare_sql_commit()?,
                SqlOwnerSource::Human(owner) => owner.prepare_finalization()?,
                SqlOwnerSource::Runtime(_) => {
                    anyhow::bail!("runtime SQL cannot finalize a human or Pending original")
                }
            }
        }
        tx.commit()?;
        self.check()
    }

    pub(crate) fn rollback_write(
        &mut self,
        tx: crate::write_queue::WriteTransaction<'_>,
    ) -> Result<()> {
        self.check()?;
        tx.rollback()?;
        self.check()
    }

    pub(crate) fn refuse(&mut self) {
        match &mut self.source {
            SqlOwnerSource::Pending(owner) => owner.refuse(),
            SqlOwnerSource::Human(owner) => owner.refuse(),
            SqlOwnerSource::Runtime(owner) => owner.refuse(),
        }
    }
}

// Selection DATA is compared with an actual enrolled App stage below. Parsing
// it supplies no native owner, file, clock or current epoch authority.
fn sql_runtime_scope(runtime: &crate::store::Runtime) -> Result<AuthorityScope> {
    let mut parts = runtime.scope().split('/');
    let installation = parts.next().context("native SQL installation missing")?;
    let environment = parts.next().context("native SQL environment missing")?;
    let app = parts.next().context("native SQL app missing")?;
    ensure!(
        app == runtime.app() && parts.next().is_none(),
        "native SQL runtime selection changed"
    );
    Ok(AuthorityScope {
        installation: installation.to_owned().try_into()?,
        environment: environment.to_owned().try_into()?,
        app: app.to_owned().try_into()?,
    })
}

impl RuntimeConsumer<'_, '_> {
    fn prepare_sql(&mut self, runtime: &crate::store::Runtime) -> Result<()> {
        self.require_runtime(runtime)?;
        ensure!(self.phase.is_some(), "native SQL runtime phase absent");
        match &mut self.source {
            RuntimeSource::Native { stage, .. } => {
                ensure!(runtime.uses_native_storage(), "native SQL file changed");
                stage.check_for(&sql_runtime_scope(runtime)?, NativeRole::AppHost)?;
            }
            RuntimeSource::Restored(current) => current.prepare_sql(runtime, NativeSqlUse::Read)?,
            RuntimeSource::Ordinary => {
                ensure!(!runtime.uses_native_storage(), "native SQL owner missing");
            }
            #[cfg(test)]
            RuntimeSource::Simulated(_) => {
                ensure!(!runtime.uses_native_storage(), "scripted SQL owner refused");
            }
        }
        // run() already armed this SAME scope before entering its callback.
        // Calling Current.arm again would permanently refuse the real owner.
        self.check()
    }

    fn require_sql_write(&mut self) -> Result<()> {
        ensure!(
            matches!(
                self.phase,
                Some(
                    RuntimePhase::Registration
                        | RuntimePhase::Read
                        | RuntimePhase::Refresh
                        | RuntimePhase::SqlWrite
                )
            ),
            "native SQL write purpose refused"
        );
        if let RuntimeSource::Restored(current) = &mut self.source {
            current.prepare_sql(
                self.runtime.context("native_authority_runtime_missing")?,
                NativeSqlUse::Write,
            )?;
        }
        Ok(())
    }
}

impl PendingWriter<'_, '_> {
    fn prepare_sql(&mut self, runtime: &crate::store::Runtime) -> Result<()> {
        ensure!(!self.committed, "native Pending commit already attempted");
        match &mut self.source {
            PendingSource::Native { stage, .. } => {
                ensure!(
                    runtime.uses_native_storage(),
                    "native Pending SQL file changed"
                );
                stage.check_for(&sql_runtime_scope(runtime)?, NativeRole::AppHost)?;
            }
            PendingSource::Restored { current, .. } => {
                current.require_runtime(runtime)?;
                current.prepare_sql(runtime, NativeSqlUse::Read)?;
            }
            #[cfg(test)]
            PendingSource::Simulated { .. } => {
                ensure!(
                    !runtime.uses_native_storage(),
                    "scripted Pending SQL owner refused"
                );
            }
        }
        // PendingWriter::run armed the genuine scope before this callback.
        self.check()
    }

    fn require_sql_write(&mut self) -> Result<()> {
        ensure!(!self.committed, "native Pending commit already attempted");
        if let PendingSource::Restored { current, runtime } = &mut self.source {
            current.prepare_sql(runtime, NativeSqlUse::Write)?;
        }
        self.check()
    }
}

impl Consumer<'_, '_, '_> {
    fn prepare_sql(&mut self, runtime: &crate::store::Runtime) -> Result<()> {
        ensure!(
            !self.finalized,
            "native consumer finalization already attempted"
        );
        match &mut self.source {
            ConsumerSource::Native {
                stage, original, ..
            } => {
                ensure!(
                    original.intent.app() == runtime.app(),
                    "native human SQL app changed"
                );
                ensure!(
                    runtime.uses_native_storage(),
                    "native human SQL file changed"
                );
                stage.check_for(&sql_runtime_scope(runtime)?, NativeRole::AppHost)?;
            }
            ConsumerSource::Restored { current, .. } => current.require_runtime(runtime)?,
            #[cfg(test)]
            ConsumerSource::Simulated { original, .. } => {
                ensure!(
                    original.intent.app() == runtime.app(),
                    "native human SQL app changed"
                );
                ensure!(
                    !runtime.uses_native_storage(),
                    "scripted human SQL owner refused"
                );
            }
        }
        if self.armed.get() {
            self.check()?;
        } else {
            // Consumer::run only prechecks. Its FIRST actual SQL access arms
            // once; subsequent units borrow/check that same armed original.
            self.arm()?;
        }
        if let ConsumerSource::Restored { current, .. } = &mut self.source {
            current.prepare_sql(runtime, NativeSqlUse::Read)?;
        }
        Ok(())
    }

    fn require_sql_write(&mut self) -> Result<()> {
        ensure!(
            !self.finalized,
            "native consumer finalization already attempted"
        );
        if let ConsumerSource::Restored { current, runtime } = &mut self.source {
            current.prepare_sql(runtime, NativeSqlUse::Write)?;
        }
        self.check()
    }
}

pub(crate) fn with_runtime_sql<T>(
    runtime: &crate::store::Runtime,
    phase: RuntimePhase,
    operation: impl for<'sql, 'stage, 'role, 'original> FnOnce(
        &mut crate::store::RuntimeSql<'sql, 'stage, 'role, 'original>,
    ) -> Result<T>,
) -> Result<T> {
    ensure!(
        matches!(phase, RuntimePhase::SqlRead | RuntimePhase::SqlWrite),
        "explicit runtime SQL purpose required"
    );
    with_runtime_consumer(runtime, phase, |current| {
        crate::store::RuntimeSql::with_owner(runtime, SqlOwner::runtime(current), operation)
    })
}

impl RuntimeConsumer<'_, '_> {
    /// Only the fixed startup SQL consumer can compare desired DATA to its
    /// genuine native profile; the operation exposes no saved stage or owner.
    pub(crate) fn require_restored_startup_selection(
        &mut self,
        runtime: &crate::store::Runtime,
        selection: &NativeSelection,
    ) -> Result<()> {
        self.require_restored_startup_sql(runtime)?;
        let RuntimeSource::Restored(current) = &mut self.source else {
            self.refuse();
            anyhow::bail!("restored startup selection source required");
        };
        current.require_app_selection(runtime, &selection.policy, &selection.store)
    }

    /// Fixed restored startup only. Native/ordinary metadata or an initial
    /// owner cannot choose this source, and no human/provider purpose is lent.
    pub(crate) fn require_restored_startup_sql(
        &mut self,
        runtime: &crate::store::Runtime,
    ) -> Result<()> {
        self.require_runtime(runtime)?;
        if !matches!(&self.source, RuntimeSource::Restored(_))
            || !matches!(self.phase, Some(RuntimePhase::SqlWrite))
        {
            self.refuse();
            anyhow::bail!("restored startup SQL owner required");
        }
        let requested = match &mut self.source {
            RuntimeSource::Restored(current) => current.require_startup_sql(runtime),
            _ => Err(anyhow::anyhow!("restored startup SQL owner required")),
        };
        let checked = self.check();
        if requested.is_err() || checked.is_err() {
            self.refuse();
        }
        requested?;
        checked
    }

    pub(crate) fn sql_read<T>(
        &mut self,
        runtime: &crate::store::Runtime,
        operation: impl for<'db> FnOnce(&'db rusqlite::Connection) -> Result<T>,
    ) -> Result<T> {
        crate::store::RuntimeSql::with_owner(runtime, SqlOwner::runtime(self), |sql| {
            sql.read(operation)
        })
    }

    pub(crate) fn sql_write<T>(
        &mut self,
        runtime: &crate::store::Runtime,
        operation: impl for<'db> FnOnce(
            &'db rusqlite::Transaction<'_>,
        ) -> Result<crate::store::SqlDecision<T>>,
    ) -> Result<T> {
        crate::store::RuntimeSql::with_owner(runtime, SqlOwner::runtime(self), |sql| {
            sql.write(operation)
        })
    }

    pub(super) fn require_runtime(&mut self, runtime: &crate::store::Runtime) -> Result<()> {
        if !self
            .runtime
            .is_some_and(|selected| std::ptr::eq(selected, runtime))
        {
            if matches!(
                &self.source,
                RuntimeSource::Native { .. } | RuntimeSource::Restored(_)
            ) {
                self.refuse();
            }
            anyhow::bail!("native runtime consumer selection changed");
        }
        if let RuntimeSource::Restored(current) = &mut self.source {
            current.require_runtime(runtime)?;
        }
        Ok(())
    }
    pub(super) fn check(&mut self) -> Result<()> {
        match &mut self.source {
            RuntimeSource::Native { current, stage } => current.check(stage),
            RuntimeSource::Restored(current) => current.check(),
            RuntimeSource::Ordinary => Ok(()),
            #[cfg(test)]
            RuntimeSource::Simulated(stage) => stage.check(),
        }
    }

    /// This does not mint a dispatch or publication permit. Existing durable
    /// CAS/selection/slot checks still own each transaction's actual authority.
    pub(super) fn commit(&mut self, tx: rusqlite::Transaction<'_>) -> Result<()> {
        let result = (|| {
            self.check()?;
            tx.commit()?;
            self.check()
        })();
        if result.is_err() {
            self.refuse();
        }
        result
    }

    pub(super) fn commit_write(
        &mut self,
        tx: crate::write_queue::WriteTransaction<'_>,
    ) -> Result<()> {
        let result = (|| {
            self.check()?;
            tx.commit()?;
            self.check()
        })();
        if result.is_err() {
            self.refuse();
        }
        result
    }

    pub(super) fn send<T>(&mut self, operation: impl FnOnce() -> Result<T>) -> Result<T> {
        let result = (|| {
            self.check()?;
            if let RuntimeSource::Native { .. } = &self.source {
                let runtime = self.runtime.context("native_authority_runtime_missing")?;
                record_unfenced_runtime(runtime)?;
            }
            if let RuntimeSource::Restored(current) = &mut self.source {
                let runtime = self.runtime.context("native_authority_runtime_missing")?;
                let purpose = runtime_provider_use(self.phase)?;
                current.prepare_provider(runtime, purpose)?;
                record_unfenced_runtime(runtime)?;
            }
            let value = operation()?;
            self.check()?;
            Ok(value)
        })();
        if result.is_err() {
            self.refuse();
        }
        result
    }

    pub(super) fn refuse(&mut self) {
        #[cfg(test)]
        if let RuntimeSource::Simulated(stage) = &mut self.source
            && let RoleSource::Simulated(stage) = &mut stage.source
        {
            stage.refuse();
        }
        if let RuntimeSource::Native { current, .. } = &mut self.source {
            current.refuse();
        }
        if let RuntimeSource::Restored(current) = &mut self.source {
            current.refuse();
        }
    }

    fn run<T>(&mut self, operation: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        self.check()?;
        if let RuntimeSource::Native { current, stage } = &mut self.source {
            // SQLite open/recovery is an attempted effect too. No native file
            // access occurs before this real scope is armed.
            current.arm(stage)?;
        }
        if let RuntimeSource::Restored(current) = &mut self.source {
            current.arm()?;
        }
        let result = (|| {
            if matches!(&self.source, RuntimeSource::Restored(_))
                && !matches!(
                    self.phase,
                    Some(RuntimePhase::SqlRead | RuntimePhase::SqlWrite)
                )
            {
                record_unfenced_runtime(self.runtime.context("native_authority_runtime_missing")?)?;
            }
            let value = operation(self)?;
            self.check()?;
            if let RuntimeSource::Native { current, stage } = &mut self.source {
                current.finish_known(stage)?;
            }
            if let RuntimeSource::Restored(current) = &mut self.source {
                current.finish_known()?;
            }
            self.check()?;
            Ok(value)
        })();
        if result.is_err() {
            self.refuse();
        }
        result
    }
}

/// Sticky refusal accounting, not native authority. Unsupported detached
/// provider/observation/delegation/reveal rights keep restore closed even after
/// a locally known response. The actual original guards still authorize work.
pub(crate) fn record_unfenced_runtime(runtime: &crate::store::Runtime) -> Result<()> {
    if runtime.uses_native_storage() {
        response_tickets::record_unfenced(&sql_runtime_scope(runtime)?)?;
    }
    Ok(())
}

/// Identity constraint only: install() precedes Runtime birth. Bind after the
/// final app_receiver mutation, before Host publication, on the actual native
/// initial startup path. A missing/dead binding is never repaired at backup.
pub(crate) fn bind_initial_backup_runtime(
    runtime: &std::sync::Arc<crate::store::Runtime>,
) -> Result<()> {
    ensure!(
        runtime.uses_native_storage(),
        "native_backup_runtime_required"
    );
    let scope = sql_runtime_scope(runtime)?;
    OWNERS.with(|owners| {
        let mut owners = owners.try_borrow_mut()?;
        let owners = owners
            .get_mut(scope.app.as_str())
            .context("native App executor missing")?;
        let selected = owners.kind == NativeRole::AppHost && owners.selection.scope() == &scope;
        if !selected {
            owners.refuse();
            anyhow::bail!("native_backup_runtime_selection_changed");
        }
        let OwnerSource::Initial(initial) = &mut owners.source else {
            owners.refuse();
            anyhow::bail!("native_backup_initial_owner_required");
        };
        let checked = (|| {
            ensure!(
                matches!(initial.storage, AppStorage::Participant(_)),
                "native_backup_active_app_required"
            );
            bind_backup_runtime_identity(&initial.backup_runtime, runtime)
        })();
        if checked.is_err() {
            initial.storage.refuse();
        }
        checked
    })
}

fn bind_backup_runtime_identity(
    saved: &std::cell::OnceCell<std::sync::Weak<crate::store::Runtime>>,
    runtime: &std::sync::Arc<crate::store::Runtime>,
) -> Result<()> {
    saved
        .set(std::sync::Arc::downgrade(runtime))
        .map_err(|_| anyhow::anyhow!("native_backup_runtime_already_bound"))
}

fn check_backup_runtime_identity(
    saved: &std::cell::OnceCell<std::sync::Weak<crate::store::Runtime>>,
    runtime: &crate::store::Runtime,
) -> Result<()> {
    let saved = saved
        .get()
        .and_then(std::sync::Weak::upgrade)
        .context("native_backup_runtime_binding_missing_or_dead")?;
    ensure!(
        std::ptr::eq(std::sync::Arc::as_ptr(&saved), runtime),
        "native_backup_runtime_substituted"
    );
    Ok(())
}

/// Only a nonconsuming hint at the verified final owner-loop safepoint. A
/// parked registry borrow is not quiescence and cannot be stolen or renewed.
pub(crate) fn backup_source_pending(runtime: &crate::store::Runtime) -> Result<bool> {
    if !runtime.uses_native_storage() {
        return Ok(false);
    }
    if !ACTIVE_REQUEST.with(|slot| slot.try_borrow().map(|slot| slot.is_none()))? {
        return Ok(false);
    }
    let scope = sql_runtime_scope(runtime)?;
    OWNERS.with(|owners| {
        let Ok(mut owners) = owners.try_borrow_mut() else {
            return Ok(false);
        };
        let owners = owners
            .get_mut(scope.app.as_str())
            .context("native App executor missing")?;
        if owners.kind != NativeRole::AppHost || owners.selection.scope() != &scope {
            return Ok(false);
        }
        let OwnerSource::Initial(initial) = &mut owners.source else {
            return Ok(false);
        };
        check_backup_runtime_identity(&initial.backup_runtime, runtime)?;
        let AppStorage::Participant(storage) = &mut initial.storage else {
            return Ok(false);
        };
        storage.backup_source_pending()
    })
}

/// Fixed source endpoint. No human/response context, callback or caller-chosen
/// request can turn this negative App hold into native backup authorization.
/// The accepting Source and source-stop suppliers remain explicitly closed.
pub(crate) fn await_controller_backup_source(runtime: &crate::store::Runtime) -> Result<()> {
    ensure!(
        runtime.uses_native_storage(),
        "native_backup_runtime_required"
    );
    ensure!(
        ACTIVE_REQUEST.with(|slot| slot.try_borrow().map(|slot| slot.is_none()))?,
        "native_backup_source_standalone_required"
    );
    let scope = sql_runtime_scope(runtime)?;
    OWNERS.with(|owners| {
        let mut owners = owners.try_borrow_mut()?;
        let owners = owners
            .get_mut(scope.app.as_str())
            .context("native App executor missing")?;
        ensure!(
            owners.kind == NativeRole::AppHost && owners.selection.scope() == &scope,
            "native_backup_source_selection_changed"
        );
        let OwnerSource::Initial(initial) = &mut owners.source else {
            anyhow::bail!("native_backup_initial_owner_required");
        };
        // Foreign identity is rejected before mutating the rightful installed
        // owner. Missing/dead bindings stay closed and are never repaired.
        check_backup_runtime_identity(&initial.backup_runtime, runtime)?;
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let AppStorage::Participant(storage) = &mut initial.storage else {
                anyhow::bail!("native_backup_active_app_required");
            };
            let mut role = initial.role.try_borrow_mut()?;
            // Capture BEFORE any peer readiness wait; it never renews the
            // independent Controller or scheduled requester's original.
            let stage = role.begin_current_stage()?;
            // Retain the actual stage BEFORE its first fallible check or hold
            // birth. An early error/unwind cannot drop an unguarded original.
            let mut source = AppBackupSourceAttempt::capture(storage, stage, &scope);
            source.check_entry()?;
            let mut hold = owners.response_rights.borrow_backup_exclusion(&scope)?;
            // The installed denial precedes notification/wait and all cohort
            // observations. It has no disposal API; failures stay denied.
            source.run(&mut hold)
        }));
        if !matches!(&requested, Ok(Ok(()))) {
            initial.storage.refuse();
        }
        match requested {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    })
}

/// Actual App stage/storage custody through the fixed source action and every
/// independent outer post. No stage getter, callback or successful-disposal
/// constructor exists. Infallible success remains closed in the real source.
// Every actual post has already executed before selection. This closed DATA
// leaf retains the first actual panic/error without formatting foreign data.
fn backup_source_posts<const N: usize>(
    posts: [std::thread::Result<Result<()>>; N],
) -> std::thread::Result<Result<()>> {
    let mut primary = Ok(Ok(()));
    for post in posts {
        if matches!(&primary, Ok(Ok(()))) {
            primary = post;
        }
    }
    primary
}

/// Closed App endpoint for the corresponding Controller admin loan. No
/// business callback or ordinary SQL facade is lent while OWNERS is borrowed.
pub(crate) fn await_controller_admin_read(
    runtime: &crate::store::Runtime,
    operation: &crate::security_epoch::native_enrollment::AdminReadAction,
) -> Result<()> {
    ensure!(
        runtime.uses_native_storage(),
        "native_admin_read_storage_required"
    );
    // A response-owned invocation cannot relabel itself administrative or wait
    // for its own still-live response ticket to drain. This fixed control action
    // produces no response/body/consumer callback and owns its own App original.
    ensure!(
        ACTIVE_REQUEST.with(|slot| slot.try_borrow().map(|slot| slot.is_none()))?,
        "native_admin_read_standalone_required"
    );
    let scope = sql_runtime_scope(runtime)?;
    OWNERS.with(|owners| {
        let mut owners = owners.try_borrow_mut()?;
        let owners = owners
            .get_mut(scope.app.as_str())
            .context("native App executor missing")?;
        ensure!(
            owners.kind == NativeRole::AppHost && owners.selection.scope() == &scope,
            "native_admin_read_app_selection_changed"
        );
        let OwnerSource::Initial(initial) = &mut owners.source else {
            owners.refuse();
            anyhow::bail!("restored source cannot use the initial owner route");
        };
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut role = initial.role.try_borrow_mut()?;
            // Capture BEFORE any storage/peer wait. It does not replace or
            // reset the Controller's independently retained accepting original.
            let mut stage = role.begin_current_stage()?;
            stage.check_for(&scope, NativeRole::AppHost)?;
            let AppStorage::Participant(storage) = &mut initial.storage else {
                anyhow::bail!("native active App holder unavailable");
            };
            storage.prepare_current()?;
            let mut cohort = owners.response_rights.borrow_stop(&scope)?;
            let requested = storage.admin_read(&mut stage, operation, &mut cohort);
            let checked = stage.check_for(&scope, NativeRole::AppHost);
            requested?;
            checked
        }));
        match result {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => {
                initial.storage.refuse();
                Err(error)
            }
            Err(panic) => {
                initial.storage.refuse();
                std::panic::resume_unwind(panic)
            }
        }
    })
}

fn runtime_provider_use(phase: Option<RuntimePhase>) -> Result<NativeProviderUse> {
    match phase {
        Some(RuntimePhase::Read) => Ok(NativeProviderUse::Read),
        Some(RuntimePhase::Refresh) => Ok(NativeProviderUse::Refresh),
        _ => anyhow::bail!("native restored provider purpose refused"),
    }
}

#[cfg(test)]
mod restored_runtime_source_tests {
    use super::*;
    use quote::ToTokens;
    use syn::visit::Visit;

    #[test]
    fn captured_pending_factory_borrows_only_its_genuine_selected_sql_scope() {
        let file = syn::parse_file(include_str!("native_management.rs")).unwrap();
        let actual = file.items.iter().find_map(|item| {
            let syn::Item::Impl(item) = item else { return None; };
            if !matches!(&*item.self_ty, syn::Type::Path(path) if path.path.segments.last().unwrap().ident == "PendingWriter") { return None; }
            item.items.iter().find_map(|item| match item {
                syn::ImplItem::Fn(item) if item.sig.ident == "from_restored" => Some(item.clone()),
                _ => None,
            })
        }).unwrap();
        let expected: syn::Block = syn::parse_quote!({
            let current = scope.borrow_pending(runtime)?;
            Ok(Self {
                source: PendingSource::Restored { current, runtime },
                committed: false,
            })
        });
        let guarded = |method: &syn::ImplItemFn| {
            method.block.to_token_stream().to_string() == expected.to_token_stream().to_string()
                && method.sig.inputs.len() == 2
                && matches!(&method.sig.inputs[1], syn::FnArg::Typed(input) if matches!(&*input.ty,
                    syn::Type::Reference(reference) if reference.mutability.is_some() && matches!(&*reference.elem,
                        syn::Type::Path(path) if path.path.segments.last().unwrap().ident == "RestoredServingScope")))
        };
        assert!(guarded(&actual));
        for statement in [
            syn::parse_quote!(let current = scope.borrow_runtime(runtime, RuntimeServingUse::SqlWrite)?;),
            syn::parse_quote!(let current = replacement;),
        ] {
            let mut changed = actual.clone();
            changed.block.stmts[0] = statement;
            assert!(!guarded(&changed));
        }
        let mut no_scope = actual.clone();
        no_scope.sig.inputs.pop();
        assert!(!guarded(&no_scope));
    }

    #[test]
    fn restored_human_factory_borrows_the_actual_bound_original_without_a_second_original_reference()
     {
        let file = syn::parse_file(include_str!("native_management.rs")).unwrap();
        let actual = file.items.iter().find_map(|item| {
            let syn::Item::Impl(item) = item else { return None; };
            if !matches!(&*item.self_ty, syn::Type::Path(path) if path.path.segments.last().unwrap().ident == "Consumer") { return None; }
            item.items.iter().find_map(|item| match item { syn::ImplItem::Fn(item) if item.sig.ident == "from_restored" => Some(item.clone()), _ => None })
        }).unwrap();
        let expected: syn::Block = syn::parse_quote!({
            let current = scope.borrow_human(runtime, intent, phase)?;
            if guard.intent != *intent
                || guard.role != NativeRole::AppHost
                || guard.settled
                || guard.armed.get()
            {
                current.refuse();
                anyhow::bail!("restored human attempt changed");
            }
            Ok(Self {
                source: ConsumerSource::Restored { current, runtime },
                armed: &guard.armed,
                finalized: false,
            })
        });
        let guarded = |body: &syn::Block| {
            body.to_token_stream().to_string() == expected.to_token_stream().to_string()
        };
        assert!(guarded(&actual.block));
        let mut changed = actual.block.clone();
        changed.stmts[0] = syn::parse_quote!(let current = scope.borrow_runtime(runtime, RuntimeServingUse::SqlWrite)?;);
        assert!(!guarded(&changed));
        let mut changed = actual.block.clone();
        changed.stmts[0] =
            syn::parse_quote!(let current = scope.borrow_human(runtime, foreign_intent, phase)?;);
        assert!(!guarded(&changed));
        let mut changed = actual.block.clone();
        changed.stmts.remove(1);
        assert!(!guarded(&changed));
        let mut changed = actual.block.clone();
        changed.stmts[2] = syn::Stmt::Expr(
            syn::parse_quote!(Ok(Self {
                source: ConsumerSource::Restored { current, runtime },
                armed: detached,
                finalized: false,
            })),
            None,
        );
        assert!(!guarded(&changed));
        assert_eq!(actual.sig.inputs.len(), 5);
        assert!(matches!(&actual.sig.inputs[4], syn::FnArg::Typed(argument)
            if matches!(&*argument.ty, syn::Type::Reference(reference)
                if reference.mutability.is_none() && matches!(&*reference.elem,
                    syn::Type::Path(path) if path.path.is_ident("ConsumerGuard")))));
        let consumer = file
            .items
            .iter()
            .find_map(|item| match item {
                syn::Item::Struct(item) if item.ident == "Consumer" => Some(item),
                _ => None,
            })
            .unwrap();
        assert_eq!(consumer.fields.len(), 3);
        assert!(
            consumer
                .fields
                .iter()
                .all(|field| field.ident.as_ref().is_none_or(|name| name != "original"))
        );
        let source = file
            .items
            .iter()
            .find_map(|item| match item {
                syn::Item::Enum(item) if item.ident == "ConsumerSource" => Some(item),
                _ => None,
            })
            .unwrap();
        let restored = source
            .variants
            .iter()
            .find(|variant| variant.ident == "Restored")
            .unwrap();
        assert_eq!(restored.fields.len(), 2);
        assert!(restored.fields.iter().all(|field| {
            field
                .ident
                .as_ref()
                .is_some_and(|name| name == "current" || name == "runtime")
        }));
        let native = source
            .variants
            .iter()
            .find(|variant| variant.ident == "Native")
            .unwrap();
        let original = native
            .fields
            .iter()
            .find(|field| field.ident.as_ref().is_some_and(|name| name == "original"))
            .unwrap();
        assert!(
            matches!(&original.ty, syn::Type::Reference(reference) if reference.mutability.is_some() && matches!(&*reference.elem, syn::Type::Path(path) if path.path.segments.last().unwrap().ident == "OriginalPhase"))
        );
    }

    #[test]
    fn fixed_startup_listener_settles_the_same_scope_and_final_request_before_return() {
        let file = syn::parse_file(include_str!("native_management.rs")).unwrap();
        let actual = file
            .items
            .into_iter()
            .find_map(|item| match item {
                syn::Item::Fn(item) if item.sig.ident == "prepare_restored_listener" => Some(item),
                _ => None,
            })
            .unwrap();
        assert!(actual.sig.generics.params.is_empty());
        fn attempt(block: &mut syn::Block) -> &mut syn::Block {
            let syn::Stmt::Local(result) = &mut block.stmts[0] else {
                panic!("actual result");
            };
            let syn::Expr::Call(catch) = result.init.as_mut().unwrap().expr.as_mut() else {
                panic!("actual unwind boundary");
            };
            let syn::Expr::Call(safe) = &mut catch.args[0] else {
                panic!("actual same-owner closure");
            };
            let syn::Expr::Closure(operation) = &mut safe.args[0] else {
                panic!("actual fixed operation");
            };
            let syn::Expr::Block(operation) = operation.body.as_mut() else {
                panic!("actual fixed body");
            };
            &mut operation.block
        }
        let expected: syn::Block = syn::parse_quote!({
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let request =
                    request::StartupRequest::from_capture(sql_runtime_scope(&runtime)?, captured)?;
                let (context, refusal) = (
                    NativeConsumerContext::startup_sql(&runtime, &request)?,
                    Rc::new(parent.retained_refusal()?),
                );
                let mut lease = request.take()?;
                let (server, selection) = {
                    let mut scope = lease.begin_current(&mut parent, context)?;
                    let requested = RuntimeConsumer::from_restored(
                        &runtime,
                        RuntimePhase::SqlWrite,
                        &mut scope,
                    )
                    .and_then(|mut current| {
                        current.run(|current| {
                            configured.bind_listener(std::sync::Arc::clone(&runtime), current)
                        })
                    });
                    let finished = scope.finish();
                    let built = requested?;
                    finished?;
                    built
                };
                let context = NativeRequestFinalContext::startup(&runtime, &lease)?;
                lease.finish(&mut parent, context)?;
                Ok((server, refusal, selection))
            }));
            match result {
                Ok(Ok((server, refusal, selection))) => Ok(RestoredHostRouting {
                    server: Some(server),
                    parent,
                    runtime,
                    refusal,
                    selection,
                }),
                Ok(Err(error)) => {
                    parent.refuse();
                    Err(error)
                }
                Err(payload) => {
                    parent.refuse();
                    std::panic::resume_unwind(payload)
                }
            }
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
        fn startup_callback(body: &mut syn::Block) -> Option<&mut syn::ExprClosure> {
            let syn::Stmt::Local(result) = body.stmts.first_mut()? else {
                return None;
            };
            let syn::Expr::Call(catch) = result.init.as_mut()?.expr.as_mut() else {
                return None;
            };
            let syn::Expr::Call(safe) = catch.args.first_mut()? else {
                return None;
            };
            let syn::Expr::Closure(operation) = safe.args.first_mut()? else {
                return None;
            };
            let syn::Expr::Block(operation) = operation.body.as_mut() else {
                return None;
            };
            let syn::Stmt::Local(server) = operation.block.stmts.get_mut(3)? else {
                return None;
            };
            let syn::Expr::Block(scope) = server.init.as_mut()?.expr.as_mut() else {
                return None;
            };
            let syn::Stmt::Local(server) = scope.block.stmts.get_mut(1)? else {
                return None;
            };
            let syn::Expr::MethodCall(binding) = server.init.as_mut()?.expr.as_mut() else {
                return None;
            };
            if binding.method != "and_then" || binding.args.len() != 1 {
                return None;
            }
            let syn::Expr::Closure(binding) = binding.args.first_mut()? else {
                return None;
            };
            // Normalize only this actual factory-result callback's sole
            // expression. Extra work/labels/attributes/semicolons still refuse.
            if let syn::Expr::Block(block) = &*binding.body
                && block.attrs.is_empty()
                && block.label.is_none()
                && block.block.stmts.len() == 1
                && let syn::Stmt::Expr(expression, None) = &block.block.stmts[0]
            {
                *binding.body = expression.clone();
            }
            let syn::Expr::MethodCall(run) = binding.body.as_mut() else {
                return None;
            };
            if run.method != "run" || run.args.len() != 1 {
                return None;
            }
            let syn::Expr::Closure(callback) = run.args.first_mut()? else {
                return None;
            };
            Some(callback)
        }
        fn canonical(mut body: syn::Block) -> Option<String> {
            let callback = startup_callback(&mut body)?;
            // Only the actual fixed run callback's empty-attribute, unlabelled
            // one-expression block is equivalent to its expression body. Never
            // discard a statement, semicolon, call, argument or other block.
            if let syn::Expr::Block(block) = &*callback.body
                && block.attrs.is_empty()
                && block.label.is_none()
                && block.block.stmts.len() == 1
                && let syn::Stmt::Expr(expression, None) = &block.block.stmts[0]
            {
                *callback.body = expression.clone();
            }
            Some(normalized(body.to_token_stream()))
        }
        let expected = canonical(expected).expect("actual expected callback");
        let guarded = |body: &syn::Block| canonical(body.clone()).as_ref() == Some(&expected);
        assert!(guarded(&actual.block));
        let mut with_block = (*actual.block).clone();
        let callback = startup_callback(&mut with_block).unwrap();
        let expression = match &*callback.body {
            syn::Expr::Block(block) => {
                let [syn::Stmt::Expr(expression, None)] = block.block.stmts.as_slice() else {
                    panic!("actual expression-only callback");
                };
                expression.clone()
            }
            expression => expression.clone(),
        };
        *callback.body = expression.clone();
        assert!(guarded(&with_block));
        let callback = startup_callback(&mut with_block).unwrap();
        *callback.body = syn::parse_quote!({ #expression });
        assert!(
            guarded(&with_block),
            "only an expression-only callback block is equivalent"
        );
        let mut extra_work = with_block.clone();
        let syn::Expr::Block(block) = startup_callback(&mut extra_work).unwrap().body.as_mut()
        else {
            panic!("actual callback block");
        };
        block.block.stmts.insert(0, syn::parse_quote!(unrelated();));
        assert!(!guarded(&extra_work));
        let mut discarded_result = with_block;
        let syn::Expr::Block(block) = startup_callback(&mut discarded_result)
            .unwrap()
            .body
            .as_mut()
        else {
            panic!("actual callback block");
        };
        let syn::Stmt::Expr(_, semicolon) = &mut block.block.stmts[0] else {
            panic!("actual expression");
        };
        *semicolon = Some(Default::default());
        assert!(!guarded(&discarded_result));
        for cut in 0..attempt(&mut actual.block.clone()).stmts.len() {
            let mut changed = (*actual.block).clone();
            attempt(&mut changed).stmts.remove(cut);
            assert!(!guarded(&changed), "startup step {cut}");
        }
        let mut before_capture = (*actual.block).clone();
        attempt(&mut before_capture).stmts.swap(1, 2);
        assert!(!guarded(&before_capture));
        let mut no_scope = (*actual.block).clone();
        let syn::Stmt::Local(server) = &mut attempt(&mut no_scope).stmts[3] else {
            panic!("actual server");
        };
        let syn::Expr::Block(scope) = server.init.as_mut().unwrap().expr.as_mut() else {
            panic!("actual native scope");
        };
        scope.block.stmts.remove(2);
        assert!(!guarded(&no_scope));
        let mut reclassified = (*actual.block).clone();
        attempt(&mut reclassified).stmts[1] = syn::parse_quote!(let context = NativeConsumerContext::startup_sql(&other_runtime, &request)?;);
        assert!(!guarded(&reclassified));
    }

    #[test]
    fn actual_startup_sql_guard_requires_pointer_restored_source_and_exact_sql_write_before_use() {
        let actual = method("require_restored_startup_sql");
        let expected: syn::Block = syn::parse_quote!({
            self.require_runtime(runtime)?;
            if !matches!(&self.source, RuntimeSource::Restored(_))
                || !matches!(self.phase, Some(RuntimePhase::SqlWrite))
            {
                self.refuse();
                anyhow::bail!("restored startup SQL owner required");
            }
            let requested = match &mut self.source {
                RuntimeSource::Restored(current) => current.require_startup_sql(runtime),
                _ => Err(anyhow::anyhow!("restored startup SQL owner required")),
            };
            let checked = self.check();
            if requested.is_err() || checked.is_err() {
                self.refuse();
            }
            requested?;
            checked
        });
        let guarded = |body: &syn::Block| {
            body.to_token_stream().to_string() == expected.to_token_stream().to_string()
        };
        assert!(guarded(&actual.block));
        let mut no_pointer = actual.block.clone();
        no_pointer.stmts.remove(0);
        assert!(!guarded(&no_pointer));
        let mut no_source = actual.block.clone();
        let syn::Stmt::Expr(syn::Expr::If(selected), _) = &mut no_source.stmts[1] else {
            panic!("actual source");
        };
        *selected.cond = syn::parse_quote!(!matches!(self.phase, Some(RuntimePhase::SqlWrite)));
        assert!(!guarded(&no_source));
        let mut no_phase = actual.block.clone();
        let syn::Stmt::Expr(syn::Expr::If(selected), _) = &mut no_phase.stmts[1] else {
            panic!("actual phase");
        };
        *selected.cond = syn::parse_quote!(!matches!(&self.source, RuntimeSource::Restored(_)));
        assert!(!guarded(&no_phase));
        let source = actual.block.to_token_stream().to_string();
        for (before, after) in [
            (
                quote::quote!(current.require_startup_sql(runtime)),
                quote::quote!(current.require_runtime(runtime)),
            ),
            (
                quote::quote!(let checked = self.check();),
                quote::quote!(let checked = Ok(());),
            ),
        ] {
            let before = before.to_string();
            assert_eq!(source.matches(&before).count(), 1);
            let changed: syn::Block =
                syn::parse_str(&source.replacen(&before, &after.to_string(), 1)).unwrap();
            assert!(!guarded(&changed));
        }
    }

    #[test]
    fn startup_selection_checks_require_the_actual_restored_sql_write_source() {
        let actual = method("require_restored_startup_selection");
        let expected: syn::Block = syn::parse_quote!({
            self.require_restored_startup_sql(runtime)?;
            let RuntimeSource::Restored(current) = &mut self.source else {
                self.refuse();
                anyhow::bail!("restored startup selection source required");
            };
            current.require_app_selection(runtime, &selection.policy, &selection.store)
        });
        let guarded = |body: &syn::Block| {
            body.to_token_stream().to_string() == expected.to_token_stream().to_string()
        };
        assert!(guarded(&actual.block));
        let mut omitted = actual.block.clone();
        omitted.stmts.remove(0);
        assert!(!guarded(&omitted));
        let mut foreign = actual.block.clone();
        foreign.stmts[2] = syn::Stmt::Expr(
            syn::parse_quote!(current.require_app_selection(
                runtime,
                &other.policy,
                &selection.store
            )),
            None,
        );
        assert!(!guarded(&foreign));
        let mut data_only = actual.block.clone();
        data_only.stmts[2] = syn::Stmt::Expr(syn::parse_quote!(Ok(())), None);
        assert!(!guarded(&data_only));
    }

    fn method(name: &str) -> syn::ImplItemFn {
        let file = syn::parse_file(include_str!("native_management.rs")).unwrap();
        let methods = file
            .items
            .into_iter()
            .filter_map(|item| match item {
                syn::Item::Impl(item)
                    if matches!(&*item.self_ty, syn::Type::Path(path)
                if path.path.segments.len() == 1 && path.path.segments[0].ident == "RuntimeConsumer") =>
                {
                    Some(item)
                }
                _ => None,
            })
            .flat_map(|item| item.items)
            .filter_map(|item| match item {
                syn::ImplItem::Fn(item) if item.sig.ident == name => Some(item),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(methods.len(), 1);
        methods.into_iter().next().unwrap()
    }

    #[test]
    fn actual_restored_runtime_constructor_requires_matching_context_before_constructing_a_borrow()
    {
        let actual = method("from_restored");
        let expected: syn::Block = syn::parse_quote!({
            let purpose = runtime_serving_use(phase)?;
            let current = current.borrow_runtime(runtime, purpose)?;
            Ok(Self {
                source: RuntimeSource::Restored(current),
                runtime: Some(runtime),
                phase: Some(phase),
            })
        });
        let guarded = |block: &syn::Block| {
            block.to_token_stream().to_string() == expected.to_token_stream().to_string()
        };
        assert!(guarded(&actual.block));
        let syn::FnArg::Typed(current) = &actual.sig.inputs[2] else {
            panic!("actual concrete scope");
        };
        assert!(matches!(&*current.ty, syn::Type::Reference(reference)
            if matches!(&*reference.elem, syn::Type::Path(path)
                if path.path.segments.last().unwrap().ident == "RestoredServingScope")));
        let mut bypass = actual.block.clone();
        bypass.stmts.remove(1);
        assert!(!guarded(&bypass));
        let mut ordinary = actual.block.clone();
        ordinary.stmts[1] = syn::parse_quote!(current.check()?;);
        assert!(!guarded(&ordinary));
        assert!(matches!(actual.vis, syn::Visibility::Inherited));
    }

    #[test]
    fn restored_provider_selection_is_closed_to_the_exact_actual_runtime_phase() {
        for (phase, expected) in [
            (RuntimePhase::InitialStorage, None),
            (RuntimePhase::Registration, None),
            (RuntimePhase::Read, Some(NativeProviderUse::Read)),
            (RuntimePhase::Refresh, Some(NativeProviderUse::Refresh)),
            (RuntimePhase::SqlRead, None),
            (RuntimePhase::SqlWrite, None),
        ] {
            assert!(runtime_provider_use(Some(phase)).ok() == expected);
        }
        assert!(runtime_provider_use(None).is_err());
    }

    fn provider_guard(method: &syn::ImplItemFn) -> bool {
        struct Guard {
            selected: usize,
            valid: bool,
        }
        impl<'ast> Visit<'ast> for Guard {
            fn visit_expr_if(&mut self, selected: &'ast syn::ExprIf) {
                let pat = selected.cond.to_token_stream().to_string();
                let expected_pat: syn::Expr =
                    syn::parse_quote!(let RuntimeSource::Restored(current) = &mut self.source);
                if pat == expected_pat.to_token_stream().to_string() {
                    self.selected += 1;
                    let expected: syn::Block = syn::parse_quote!({
                        let runtime = self.runtime.context("native_authority_runtime_missing")?;
                        let purpose = runtime_provider_use(self.phase)?;
                        current.prepare_provider(runtime, purpose)?;
                        record_unfenced_runtime(runtime)?;
                    });
                    self.valid &= selected.then_branch.to_token_stream().to_string()
                        == expected.to_token_stream().to_string();
                }
                syn::visit::visit_expr_if(self, selected);
            }
        }
        let mut guarded = Guard {
            selected: 0,
            valid: true,
        };
        guarded.visit_block(&method.block);
        guarded.selected == 1 && guarded.valid
    }

    #[test]
    fn actual_provider_send_requires_the_retained_scope_and_debt_before_external_work() {
        let actual = method("send");
        assert!(provider_guard(&actual));
        let mut bypass = actual.clone();
        let syn::Stmt::Local(result) = &mut bypass.block.stmts[0] else {
            panic!("actual result");
        };
        let syn::Expr::Call(call) = &mut *result.init.as_mut().unwrap().expr else {
            panic!("result call");
        };
        let syn::Expr::Paren(group) = &mut *call.func else {
            panic!("result group");
        };
        let syn::Expr::Closure(closure) = &mut *group.expr else {
            panic!("result closure");
        };
        let syn::Expr::Block(body) = &mut *closure.body else {
            panic!("result body");
        };
        let expected_pat: syn::Expr =
            syn::parse_quote!(let RuntimeSource::Restored(current) = &mut self.source);
        let mut changed = 0;
        for statement in &mut body.block.stmts {
            if let syn::Stmt::Expr(syn::Expr::If(selected), _) = statement
                && selected.cond.to_token_stream().to_string()
                    == expected_pat.to_token_stream().to_string()
            {
                selected.then_branch.stmts.remove(2);
                changed += 1;
            }
        }
        assert_eq!(changed, 1, "one actual provider preparation mutation");
        assert!(!provider_guard(&bypass));
        // The existing callback/debt source guard additionally pins the whole
        // production closure, including this branch before operation().
    }
}

#[cfg(test)]
mod restored_routing_source_tests {
    use quote::ToTokens;

    #[test]
    fn first_install_bookkeeping_requires_the_whole_parent_and_never_replaces_an_issuance_entry() {
        let actual = method("Owners", "from_restored");
        let expected: syn::Block = syn::parse_quote!({
            let selection = routing.selection.clone();
            let refusal = Rc::clone(&routing.refusal);
            let owners = Self {
                source: OwnerSource::Restored {
                    routing: response::Role::new(routing),
                    refusal,
                },
                kind: NativeRole::AppHost,
                selection,
                originals: BTreeMap::new(),
                response_rights: response_tickets::ResponseRights::new(),
            };
            owners
                .response_rights
                .install_issuance(owners.selection.scope())?;
            Ok(owners)
        });
        let guarded = |body: &syn::Block| {
            body.to_token_stream().to_string() == expected.to_token_stream().to_string()
        };
        assert!(guarded(&actual.block));
        let mut no_index = actual.block.clone();
        no_index.stmts.remove(3);
        assert!(!guarded(&no_index));
        let mut ignored = actual.block.clone();
        ignored.stmts[3] = syn::parse_quote!(let _ = owners.response_rights.install_issuance(owners.selection.scope()););
        assert!(!guarded(&ignored));
        let mut foreign = actual.block.clone();
        foreign.stmts[1] = syn::parse_quote!(let refusal = Rc::clone(&other.refusal););
        assert!(!guarded(&foreign));
        assert_eq!(actual.sig.inputs.len(), 1);
        let syn::FnArg::Typed(input) = &actual.sig.inputs[0] else {
            panic!("actual consumed input");
        };
        assert!(
            matches!(&*input.ty, syn::Type::Path(path) if path.path.is_ident("RestoredHostRouting"))
        );
        let destructor = method("Owners", "drop");
        let expected: syn::Block = syn::parse_quote!({
            self.refuse();
            for stored in self.originals.values_mut() {
                stored.original.refuse();
            }
        });
        assert_eq!(
            destructor.block.to_token_stream().to_string(),
            expected.to_token_stream().to_string()
        );
    }

    fn method(owner: &str, name: &str) -> syn::ImplItemFn {
        let file = syn::parse_file(include_str!("native_management.rs")).unwrap();
        let mut methods = file.items.into_iter().filter_map(|item| {
            let syn::Item::Impl(item) = item else {
                return None;
            };
            if !matches!(&*item.self_ty, syn::Type::Path(path) if path.path.is_ident(owner)) {
                return None;
            }
            item.items.into_iter().find_map(|item| match item {
                syn::ImplItem::Fn(method) if method.sig.ident == name => Some(method),
                _ => None,
            })
        });
        let result = methods.next().unwrap();
        assert!(methods.next().is_none());
        result
    }

    fn canonical(stream: proc_macro2::TokenStream) -> String {
        stream
            .into_iter()
            .filter_map(|token| match token {
                proc_macro2::TokenTree::Punct(punctuation) if punctuation.as_char() == ',' => None,
                proc_macro2::TokenTree::Group(group) => {
                    Some(proc_macro2::TokenTree::Group(proc_macro2::Group::new(
                        group.delimiter(),
                        canonical(group.stream()).parse().unwrap(),
                    )))
                }
                other => Some(other),
            })
            .collect::<proc_macro2::TokenStream>()
            .to_string()
    }

    fn capture_is_owned(method: &syn::ImplItemFn) -> bool {
        let expected: syn::Block = syn::parse_quote!({
            let mut attempt = RestoredRoutingAttempt {
                owner: self,
                sink,
                completed: false,
            };
            let scope = attempt.owner.require_runtime(runtime)?;
            ensure!(attempt.sink.is_open(), "native response sink closed");
            attempt
                .sink
                .request
                .capture_restored_app(&scope, &mut attempt.owner.parent)?;
            attempt.completed = true;
            Ok(())
        });
        canonical(method.block.to_token_stream()) == canonical(expected.to_token_stream())
    }

    #[test]
    fn routing_capture_is_runtime_first_armed_and_uses_the_actual_whole_parent() {
        let actual = method("RestoredHostRouting", "capture_request");
        assert!(capture_is_owned(&actual));
        for cut in 0..5 {
            let mut changed = actual.clone();
            match cut {
                0 => {
                    changed.block.stmts[0] = syn::parse_quote!(let mut attempt = RestoredRoutingAttempt {
                    owner: self, sink, completed: true,
                };)
                }
                1 => changed.block.stmts.swap(1, 3),
                2 => {
                    changed.block.stmts[3] =
                        syn::parse_quote!(attempt.sink.request.capture_app(&scope)?;)
                }
                3 => {
                    changed.block.stmts[3] = syn::parse_quote!(attempt.sink.request.capture_restored_app(&scope, &mut other.parent)?;)
                }
                _ => {
                    changed.block.stmts.remove(3);
                }
            }
            assert!(!capture_is_owned(&changed), "actual routing cut {cut}");
        }
    }

    #[test]
    fn prepared_routing_moves_all_resources_and_exposes_no_parts_or_live_publication() {
        // One opaque whole carrier is returned directly by the actual fixed
        // startup driver; no intermediate wrapper or resource extractor exists.
        struct Factories(usize);
        impl<'ast> syn::visit::Visit<'ast> for Factories {
            fn visit_expr_struct(&mut self, value: &'ast syn::ExprStruct) {
                if value.path.is_ident("RestoredHostRouting") {
                    self.0 += 1;
                    assert!(value.rest.is_none());
                    let fields = value
                        .fields
                        .iter()
                        .map(|field| {
                            (
                                field.member.to_token_stream().to_string(),
                                field.expr.to_token_stream().to_string(),
                            )
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(
                        fields,
                        [
                            ("server".into(), "Some (server)".into()),
                            ("parent".into(), "parent".into()),
                            ("runtime".into(), "runtime".into()),
                            ("refusal".into(), "refusal".into()),
                            ("selection".into(), "selection".into())
                        ]
                    );
                }
                syn::visit::visit_expr_struct(self, value);
            }
        }
        let file = syn::parse_file(include_str!("native_management.rs")).unwrap();
        let factory = file
            .items
            .iter()
            .find_map(|item| match item {
                syn::Item::Fn(item) if item.sig.ident == "prepare_restored_listener" => Some(item),
                _ => None,
            })
            .unwrap();
        let mut actual = Factories(0);
        syn::visit::Visit::visit_item_fn(&mut actual, factory);
        assert_eq!(actual.0, 1);
        let expected: syn::ReturnType = syn::parse_quote!(-> Result<RestoredHostRouting>);
        assert_eq!(
            factory.sig.output.to_token_stream().to_string(),
            expected.to_token_stream().to_string()
        );
        let actual = method("RestoredHostRouting", "drop");
        let expected: syn::Block = syn::parse_quote!({
            self.refusal.refuse();
            self.parent.refuse();
        });
        assert_eq!(
            canonical(actual.block.to_token_stream()),
            canonical(expected.to_token_stream())
        );
        for index in 0..2 {
            let mut omitted = actual.block.clone();
            omitted.stmts.remove(index);
            assert_ne!(
                canonical(omitted.to_token_stream()),
                canonical(expected.to_token_stream())
            );
        }
        let file = syn::parse_file(include_str!("native_management.rs")).unwrap();
        let fields = file
            .items
            .iter()
            .find_map(|item| match item {
                syn::Item::Struct(owner) if owner.ident == "RestoredHostRouting" => {
                    Some(&owner.fields)
                }
                _ => None,
            })
            .unwrap();
        assert_eq!(fields.len(), 5);
        let refusal = fields
            .iter()
            .find(|field| field.ident.as_ref().is_some_and(|name| name == "refusal"))
            .unwrap();
        let expected: syn::Type = syn::parse_quote!(Rc<RestoredAppRefusal>);
        assert_eq!(
            refusal.ty.to_token_stream().to_string(),
            expected.to_token_stream().to_string()
        );
        assert!(
            fields
                .iter()
                .all(|field| matches!(field.vis, syn::Visibility::Inherited))
        );
    }

    #[test]
    fn routing_scope_data_cannot_replace_exact_runtime_identity() {
        let actual = method("RestoredHostRouting", "require_runtime");
        let source = canonical(actual.block.to_token_stream());
        let pointer = canonical(quote::quote!(std::ptr::eq(
            std::sync::Arc::as_ptr(&self.runtime),
            runtime
        )));
        let scope = canonical(quote::quote!(sql_runtime_scope(runtime)));
        let selected = canonical(quote::quote!(self.selection.scope() == &scope));
        let refusal = canonical(quote::quote!(self.parent.refuse()));
        let predicate = |text: &str| {
            text.matches(&pointer).count() == 1
                && text.matches(&scope).count() == 1
                && text.matches(&selected).count() == 1
                && text.matches(&refusal).count() == 1
                && text.find(&pointer) < text.find(&scope)
                && text.find(&scope) < text.find(&selected)
        };
        assert!(predicate(&source));
        assert!(!predicate(&source.replacen(&pointer, "true", 1)));
        assert!(!predicate(&source.replacen(&selected, "true", 1)));
        assert!(!predicate(&source.replacen(&refusal, "unrelated ()", 1)));
    }
}

fn runtime_serving_use(
    phase: RuntimePhase,
) -> Result<crate::security_epoch::serving::RuntimeServingUse> {
    Ok(match phase {
        RuntimePhase::Registration => {
            crate::security_epoch::serving::RuntimeServingUse::Registration
        }
        RuntimePhase::Read => crate::security_epoch::serving::RuntimeServingUse::Read,
        RuntimePhase::Refresh => crate::security_epoch::serving::RuntimeServingUse::Refresh,
        RuntimePhase::SqlRead => crate::security_epoch::serving::RuntimeServingUse::SqlRead,
        RuntimePhase::SqlWrite => crate::security_epoch::serving::RuntimeServingUse::SqlWrite,
        RuntimePhase::InitialStorage => {
            anyhow::bail!("native initial admission requires its dedicated factory")
        }
    })
}

pub(super) fn with_runtime_consumer<T>(
    runtime: &crate::store::Runtime,
    phase: RuntimePhase,
    operation: impl FnOnce(&mut RuntimeConsumer<'_, '_>) -> Result<T>,
) -> Result<T> {
    let purpose = runtime_serving_use(phase)?;
    let captured =
        ACTIVE_REQUEST.with(|slot| Ok::<_, anyhow::Error>(slot.try_borrow()?.clone()))?;
    match captured {
        Some(ActiveRequest::Runtime(frame)) => {
            return frame.with_consumer(runtime, phase, operation);
        }
        Some(ActiveRequest::Http(sink)) if sink.request_owner.uses_restored()? => {
            return sink
                .request_owner
                .with_runtime_consumer(&sink, runtime, phase, operation);
        }
        Some(ActiveRequest::Http(_)) | None => {}
    }
    if !runtime.uses_native_storage() {
        #[cfg(test)]
        if let Some(scope) = fixtures::runtime_scope(runtime)? {
            return fixtures::with_app_role(&scope, phase, |stage| {
                RuntimeConsumer {
                    source: RuntimeSource::Simulated(stage),
                    runtime: Some(runtime),
                    phase: Some(phase),
                }
                .run(operation)
            });
        }
        return RuntimeConsumer {
            source: RuntimeSource::Ordinary,
            runtime: Some(runtime),
            phase: Some(phase),
        }
        .run(operation);
    }
    let scope = OWNERS.with(|owners| {
        let owners = owners.try_borrow()?;
        Ok::<_, anyhow::Error>(
            owners
                .get(runtime.app())
                .context("native runtime executor missing")?
                .selection
                .scope()
                .clone(),
        )
    })?;
    with_app_participant(&scope, |participant, stage| {
        crate::security_epoch::serving::with_current_runtime_serving(
            participant,
            stage,
            purpose,
            |current, same| {
                RuntimeConsumer {
                    source: RuntimeSource::Native {
                        current,
                        stage: same,
                    },
                    runtime: Some(runtime),
                    phase: Some(phase),
                }
                .run(|current| {
                    // Actual admission/check precedes this mark. Material may
                    // escape the callback before a provider send permit exists.
                    if !matches!(phase, RuntimePhase::SqlRead | RuntimePhase::SqlWrite) {
                        record_unfenced_runtime(runtime)?;
                    }
                    operation(current)
                })
            },
        )
    })
}

/// Immutable Runtime/registry selection DATA, not current permission. A native
/// Runtime cannot downgrade to an unowned response when its supplier is absent.
pub(crate) fn runtime_response_scope(
    runtime: &crate::store::Runtime,
) -> Result<Option<AuthorityScope>> {
    if !runtime.uses_native_storage() {
        return Ok(None);
    }
    OWNERS.with(|owners| {
        let owners = owners.try_borrow()?;
        let owner = owners
            .get(runtime.app())
            .context("native runtime response executor missing")?;
        ensure!(
            owner.kind == NativeRole::AppHost,
            "native runtime response requires App owner"
        );
        Ok(Some(owner.selection.scope().clone()))
    })
}

/// After capture, selection comes from this exact Sink's retained owner, not
/// from whichever owner may later be available under the same app name. DATA
/// only: actual selection/current/transport checks remain in their scopes.
pub(crate) fn captured_runtime_response_scope(
    runtime: &crate::store::Runtime,
    sink: &Sink,
) -> Result<Option<AuthorityScope>> {
    sink.request_owner.response_scope(sink, runtime)
}

fn with_runtime_response<T>(
    scope: &AuthorityScope,
    identity: &ResponseIdentity,
    complete: bool,
    operation: impl FnOnce() -> Result<T>,
) -> Result<T> {
    OWNERS.with(|owners| {
        let mut owners = owners.try_borrow_mut()?;
        let owner = owners
            .get_mut(scope.app.as_str())
            .context("native runtime response executor missing")?;
        ensure!(
            owner.kind == NativeRole::AppHost,
            "native runtime response requires App owner"
        );
        let OwnerSource::Initial(initial) = &mut owner.source else {
            owner.refuse();
            anyhow::bail!("restored source cannot use the initial owner route");
        };
        let AppStorage::Participant(participant) = &mut initial.storage else {
            anyhow::bail!("native runtime response participant unavailable")
        };
        // Pure exact-holder exclusion BEFORE touching the winner's role/clock.
        crate::security_epoch::serving::require_runtime_response(participant, scope, identity)?;
        let mut role = initial.role.try_borrow_mut()?;
        current_sink()?
            .request
            .with_stage(&mut role, &owner.selection, owner.kind, |mut stage| {
                participant.prepare_current()?;
                let purpose = if complete {
                    crate::security_epoch::serving::RuntimeServingUse::ResponseComplete
                } else {
                    crate::security_epoch::serving::RuntimeServingUse::Response
                };
                crate::security_epoch::serving::with_current_runtime_response(
                    participant,
                    &mut stage,
                    scope,
                    purpose,
                    identity,
                    |current, same| {
                        let mut consumer = RuntimeConsumer {
                            source: RuntimeSource::Native {
                                current,
                                stage: same,
                            },
                            runtime: None,
                            phase: None,
                        };
                        consumer.run(|_| operation())
                    },
                )
            })
    })
}

/// Autonomous read/refresh has a current role phase, never a human original.
/// The callback retains the actual native borrow through read/admission/result.
pub(crate) fn with_current_app_role<T>(
    scope: &AuthorityScope,
    phase: RuntimePhase,
    use_current: impl FnOnce(&mut RoleStage<'_>) -> Result<T>,
) -> Result<T> {
    #[cfg(test)]
    if fixtures::active() {
        return fixtures::with_app_role(scope, phase, use_current);
    }
    with_app_request(scope, || {
        OWNERS.with(|owners| {
            let mut owners = owners.try_borrow_mut()?;
            let owners = owners
                .get_mut(scope.app.as_str())
                .context("native App role executor missing")?;
            ensure!(
                owners.kind == NativeRole::AppHost,
                "autonomous runtime requires App owner"
            );
            let OwnerSource::Initial(initial) = &mut owners.source else {
                owners.refuse();
                anyhow::bail!("restored source cannot use the initial owner route");
            };
            let mut role = initial.role.try_borrow_mut()?;
            current_sink()?
                .request
                .with_stage(&mut role, &owners.selection, owners.kind, |stage| {
                    let mut stage = RoleStage {
                        source: RoleSource::Native(Box::new(stage)),
                    };
                    stage.check_for(scope, NativeRole::AppHost)?;
                    let _ = phase;
                    use_current(&mut stage)
                })
        })
    })
}

pub(crate) struct OriginalPhase<'a> {
    original: PhaseOriginal<'a>,
    intent: &'a FreshIntent,
    wall: i64,
    phase: Phase,
}

enum PhaseOriginal<'a> {
    Native(&'a mut Original<EnrolledClock>),
    #[cfg(test)]
    Simulated(&'a mut Original<fixtures::SimulationClock>),
}

/* The two borrows remain inside the callback; neither is a response DTO. */
impl OriginalPhase<'_> {
    fn refuse(&mut self) {
        match &mut self.original {
            PhaseOriginal::Native(original) => original.refuse(),
            #[cfg(test)]
            PhaseOriginal::Simulated(original) => original.refuse(),
        }
    }

    pub(crate) fn require_signature(
        &mut self,
        role: &mut RoleStage<'_>,
        expected: &FreshIntent,
    ) -> Result<()> {
        self.require_signature_intent(expected)?;
        self.check(role)
    }

    fn require_signature_intent(&self, expected: &FreshIntent) -> Result<()> {
        ensure!(
            self.phase == Phase::Signature && self.intent == expected,
            "native signature phase required"
        );
        Ok(())
    }

    pub(crate) fn check(&mut self, stage: &mut RoleStage<'_>) -> Result<()> {
        self.check_at(stage.borrowed(), self.wall)
    }

    /// Check the SAME retained original against a native stage already held by
    /// the consumer. `entry_wall` is only a floor: obtain current wall time and
    /// sample the original enrolled clock through this exact stage. No new
    /// acquisition, clock, owner, continuation or operation permission is made.
    pub(crate) fn check_with_native(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        entry_wall: i64,
    ) -> Result<()> {
        self.check_at(BorrowedRoleStage::Native(stage), entry_wall)
    }

    fn check_at(&mut self, mut stage: BorrowedRoleStage<'_, '_>, entry_wall: i64) -> Result<()> {
        let result = (|| {
            let wall = super::effects::wall_time()?;
            ensure!(
                wall >= self.wall && wall >= entry_wall,
                "native original wall clock moved backwards"
            );
            self.wall = wall;
            stage.check()?;
            match (&mut self.original, stage) {
                (PhaseOriginal::Native(original), BorrowedRoleStage::Native(stage)) => {
                    let now = original.clock.clock.sample(stage);
                    original.check_sample(self.intent, self.wall, now)
                }
                #[cfg(test)]
                (PhaseOriginal::Simulated(original), BorrowedRoleStage::Simulated(_)) => {
                    original.check(self.intent, self.wall)
                }
                #[cfg(test)]
                _ => anyhow::bail!("native original role supplier changed"),
            }
        })();
        if result.is_err() {
            self.refuse();
        }
        result
    }
}

/// A borrow through an actual consumer operation, including its commit/result.
/// Dropping an armed borrow (error, panic or ambiguous result) closes the retained
/// original permanently. SQL readback, elapsed time and a later request cannot
/// turn an unknown result into a new permission. This supplies original/role
/// settlement. Native construction additionally requires the sealed S3 serving
/// phase; the simulator can never construct that variant.
pub(crate) struct Consumer<'a, 'role, 'original> {
    source: ConsumerSource<'a, 'role, 'original>,
    armed: &'a std::cell::Cell<bool>,
    finalized: bool,
}

enum ConsumerSource<'stage, 'role, 'original> {
    Native {
        stage: &'stage mut EnrolledRoleStage<'role>,
        current: &'stage mut dyn CurrentServingPhase,
        original: &'stage mut OriginalPhase<'original>,
    },
    Restored {
        current: &'stage mut dyn RestoredHumanCurrent,
        runtime: &'stage crate::store::Runtime,
    },
    #[cfg(test)]
    Simulated {
        stage: &'stage mut fixtures::SimulationStage,
        original: &'stage mut OriginalPhase<'original>,
    },
}

impl<'a, 'role, 'original> Consumer<'a, 'role, 'original> {
    fn from_restored<'scope, 'request, 'native_original>(
        runtime: &'a crate::store::Runtime,
        scope: &'a mut RestoredServingScope<'scope, 'request, 'native_original>,
        intent: &FreshIntent,
        phase: Phase,
        guard: &'a ConsumerGuard,
    ) -> Result<Self> {
        let current = scope.borrow_human(runtime, intent, phase)?;
        if guard.intent != *intent
            || guard.role != NativeRole::AppHost
            || guard.settled
            || guard.armed.get()
        {
            current.refuse();
            anyhow::bail!("restored human attempt changed");
        }
        Ok(Self {
            source: ConsumerSource::Restored { current, runtime },
            armed: &guard.armed,
            finalized: false,
        })
    }
}

impl Consumer<'_, '_, '_> {
    pub(crate) fn sql_read<T>(
        &mut self,
        runtime: &crate::store::Runtime,
        operation: impl for<'db> FnOnce(&'db rusqlite::Connection) -> Result<T>,
    ) -> Result<T> {
        crate::store::RuntimeSql::with_owner(
            runtime,
            SqlOwner::human(self, SqlCommit::Intermediate),
            |sql| sql.read(operation),
        )
    }

    pub(crate) fn sql_write<T>(
        &mut self,
        runtime: &crate::store::Runtime,
        operation: impl for<'db> FnOnce(
            &'db rusqlite::Transaction<'_>,
        ) -> Result<crate::store::SqlDecision<T>>,
    ) -> Result<T> {
        crate::store::RuntimeSql::with_owner(
            runtime,
            SqlOwner::human(self, SqlCommit::Intermediate),
            |sql| sql.write(operation),
        )
    }

    pub(crate) fn sql_commit<T>(
        &mut self,
        runtime: &crate::store::Runtime,
        operation: impl for<'db> FnOnce(&'db rusqlite::Transaction<'_>) -> Result<T>,
    ) -> Result<T> {
        crate::store::RuntimeSql::with_owner(
            runtime,
            SqlOwner::human(self, SqlCommit::Final),
            |sql| sql.write(|tx| operation(tx).map(crate::store::SqlDecision::Commit)),
        )
    }

    /// A provider observation is consumed only inside the genuine Shell
    /// session/signature phase for this exact retained original. No simulator,
    /// serialized observation or registry DATA can supply native permission.
    pub(super) fn require_management_producer(&mut self, intent: &FreshIntent) -> Result<()> {
        intent.require_oauth_management()?;
        match &mut self.source {
            ConsumerSource::Native { original, .. } => {
                ensure!(
                    original.intent == intent
                        && matches!(original.phase, Phase::Session | Phase::Signature),
                    "management producer original or consumer changed"
                );
            }
            ConsumerSource::Restored { current, .. } => {
                current.refuse();
                anyhow::bail!("restored App cannot supply a Shell management producer");
            }
            #[cfg(test)]
            ConsumerSource::Simulated { original, .. } => {
                ensure!(
                    original.intent == intent
                        && matches!(original.phase, Phase::Session | Phase::Signature),
                    "management producer original or consumer changed"
                );
                anyhow::bail!("native management producer supplier unavailable");
            }
        }
        self.check()
    }

    pub(crate) fn check(&mut self) -> Result<()> {
        let result = match &mut self.source {
            ConsumerSource::Native {
                stage,
                current,
                original,
            } => current
                .check(stage)
                .and_then(|()| original.check_with_native(stage, original.wall)),
            ConsumerSource::Restored { current, .. } => current.check(),
            #[cfg(test)]
            ConsumerSource::Simulated { stage, original } => {
                original.check_at(BorrowedRoleStage::Simulated(stage), original.wall)
            }
        };
        if result.is_err() {
            self.refuse();
        }
        result
    }

    pub(crate) fn require_signature(&mut self, expected: &FreshIntent) -> Result<()> {
        match &mut self.source {
            ConsumerSource::Native { original, .. } => {
                original.require_signature_intent(expected)?
            }
            ConsumerSource::Restored { current, .. } => {
                current.refuse();
                anyhow::bail!("restored App cannot supply a Shell signature");
            }
            #[cfg(test)]
            ConsumerSource::Simulated { original, .. } => {
                original.require_signature_intent(expected)?
            }
        }
        let result = self.prepare_finalization();
        if result.is_err() {
            self.refuse();
        }
        result
    }

    /// Enter only immediately before the actual mutation/disclosure. Pure
    /// input refusals remain known exclusions and cannot burn another human's
    /// valid original. Once armed, error/unwind is permanently unresolved.
    pub(crate) fn arm(&mut self) -> Result<()> {
        self.check()?;
        if self.armed.replace(true) {
            self.refuse();
            anyhow::bail!("native consumer attempt already armed");
        }
        let result = match &mut self.source {
            ConsumerSource::Native { stage, current, .. } => current.arm(stage),
            ConsumerSource::Restored { current, .. } => current.arm(),
            #[cfg(test)]
            ConsumerSource::Simulated { .. } => Ok(()),
        };
        if result.is_err() {
            self.refuse();
        }
        result?;
        self.check()
    }

    /// Hold the same borrow before COMMIT, through the actual SQLite result,
    /// and afterwards. An error (even after a possibly successful commit) never
    /// returns a dispatch permit or rearms the original.
    pub(crate) fn commit(&mut self, tx: rusqlite::Transaction<'_>) -> Result<()> {
        let result = (|| {
            self.prepare_finalization()?;
            tx.commit()?;
            self.check()
        })();
        if result.is_err() {
            self.refuse();
        }
        result
    }

    pub(crate) fn commit_write(
        &mut self,
        tx: crate::write_queue::WriteTransaction<'_>,
    ) -> Result<()> {
        let result = (|| {
            self.prepare_finalization()?;
            tx.commit()?;
            self.check()
        })();
        if result.is_err() {
            self.refuse();
        }
        result
    }

    fn prepare_finalization(&mut self) -> Result<()> {
        ensure!(
            !self.finalized,
            "native consumer finalization already attempted"
        );
        if self.armed.get() {
            self.check()?;
        } else {
            self.arm()?;
        }
        // Close before the actual COMMIT/signature, including a lost result.
        self.finalized = true;
        Ok(())
    }

    pub(super) fn require_context(&mut self, intent: &FreshIntent, phase: Phase) -> Result<()> {
        match &mut self.source {
            ConsumerSource::Native { original, .. } => ensure!(
                original.intent == intent && original.phase == phase,
                "native consumer original or phase changed"
            ),
            ConsumerSource::Restored { current, .. } => current.require_human(intent, phase)?,
            #[cfg(test)]
            ConsumerSource::Simulated { original, .. } => ensure!(
                original.intent == intent && original.phase == phase,
                "native consumer original or phase changed"
            ),
        }
        self.check()
    }

    pub(super) fn refuse(&mut self) {
        match &mut self.source {
            ConsumerSource::Native {
                current, original, ..
            } => {
                original.refuse();
                current.refuse();
            }
            ConsumerSource::Restored { current, .. } => current.refuse(),
            #[cfg(test)]
            ConsumerSource::Simulated { original, .. } => original.refuse(),
        }
    }

    fn run<T>(&mut self, operation: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        let mut excluded = false;
        // Catch only to record terminal disposition while the genuine S3
        // borrow is still held, then resume the ORIGINAL unwind. Never retry
        // or convert a panic into a success or a new native acquisition.
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check()?;
            let output = operation(self);
            let checked = self.check();
            match output {
                Ok(output) => {
                    checked?;
                    match &mut self.source {
                        ConsumerSource::Native {
                            current,
                            stage,
                            original,
                        } => {
                            current.finish_known(stage)?;
                            // finish_known has not released the owner scope. A
                            // later original failure still refuses that owner.
                            original.check_with_native(stage, original.wall)?;
                        }
                        ConsumerSource::Restored { current, .. } => {
                            current.finish_known()?;
                            current.check()?;
                        }
                        #[cfg(test)]
                        ConsumerSource::Simulated { .. } => {}
                    }
                    Ok(output)
                }
                Err(error) => {
                    if checked.is_err() {
                        // Preserve the original commit/send cause. The failed
                        // check has already refused both retained owners.
                        return Err(error
                            .context("consumer current check also refused after the operation"));
                    }
                    if !self.armed.get() {
                        match &mut self.source {
                            ConsumerSource::Native { current, .. } => current.finish_excluded()?,
                            ConsumerSource::Restored { current, .. } => {
                                current.finish_excluded()?
                            }
                            #[cfg(test)]
                            ConsumerSource::Simulated { .. } => {}
                        }
                        excluded = true;
                    }
                    Err(error)
                }
            }
        }));
        match result {
            Ok(result) => {
                if result.is_err() && !excluded {
                    self.refuse();
                }
                result
            }
            Err(payload) => {
                self.refuse();
                std::panic::resume_unwind(payload)
            }
        }
    }
}

// Terminal DATA lookup only: this can refuse an existing owner, never construct
// one or authorize an action. Kept OUTSIDE its registry borrow so unwinding can
// release the borrow before this guard records the unknown outcome.
struct ConsumerGuard {
    intent: FreshIntent,
    role: NativeRole,
    armed: std::cell::Cell<bool>,
    settled: bool,
    local: std::marker::PhantomData<Rc<()>>,
}

impl Drop for ConsumerGuard {
    fn drop(&mut self) {
        if self.armed.get() && !self.settled {
            let _ = refuse_original(&self.intent, self.role);
        }
    }
}

pub(crate) fn with_consumer<T>(
    intent: &FreshIntent,
    phase: Phase,
    wall: i64,
    operation: impl FnOnce(&mut Consumer<'_, '_, '_>) -> Result<T>,
) -> Result<T> {
    let role = match phase {
        Phase::Session | Phase::Signature | Phase::ShellAuthentication => NativeRole::SecurityShell,
        Phase::Pending
        | Phase::StartCommit
        | Phase::DispatchCommit
        | Phase::ProviderSend
        | Phase::FinishCommit
        | Phase::DisconnectCommit
        | Phase::Verification
        | Phase::Callback
        | Phase::Claim
        | Phase::Publication => NativeRole::AppHost,
        _ => anyhow::bail!("native consumer purpose unsupported"),
    };
    with_consumer_for_role(intent, phase, wall, role, None, operation)
}

fn serving_use(phase: Phase, role: NativeRole) -> Result<ServingUse> {
    Ok(match phase {
        Phase::Pending => ServingUse::Pending,
        Phase::Claim => ServingUse::Claim,
        Phase::Publication => ServingUse::Publication,
        Phase::StartCommit => ServingUse::StartCommit,
        Phase::DispatchCommit => ServingUse::DispatchCommit,
        Phase::ProviderSend => ServingUse::ProviderSend,
        Phase::FinishCommit => ServingUse::FinishCommit,
        Phase::DisconnectCommit => ServingUse::DisconnectCommit,
        Phase::Session => ServingUse::Session,
        Phase::Signature => ServingUse::Signature,
        Phase::ShellAuthentication => ServingUse::Authentication,
        Phase::Verification => ServingUse::Verification,
        Phase::Callback => ServingUse::Callback,
        Phase::Response => ServingUse::Response,
        Phase::ResponseComplete => match role {
            NativeRole::AppHost => ServingUse::AppResponseComplete,
            NativeRole::SecurityShell => ServingUse::ShellResponseComplete,
            _ => anyhow::bail!("native response completion role refused"),
        },
        _ => anyhow::bail!("native serving consumer purpose unsupported"),
    })
}

fn with_consumer_for_role<T>(
    intent: &FreshIntent,
    phase: Phase,
    wall: i64,
    role: NativeRole,
    response: Option<&ResponseIdentity>,
    operation: impl FnOnce(&mut Consumer<'_, '_, '_>) -> Result<T>,
) -> Result<T> {
    let purpose = serving_use(phase, role)?;
    let mut guard = ConsumerGuard {
        intent: intent.clone(),
        role,
        armed: std::cell::Cell::new(false),
        settled: false,
        local: std::marker::PhantomData,
    };
    let active = ACTIVE_REQUEST.with(|slot| Ok::<_, anyhow::Error>(slot.try_borrow()?.clone()))?;
    if let Some(ActiveRequest::Runtime(frame)) = &active {
        frame.refuse();
        anyhow::bail!("autonomous operation cannot borrow a human original");
    }
    if let Some(ActiveRequest::Http(sink)) = active
        && sink.request_owner.uses_restored()?
    {
        ensure!(
            role == NativeRole::AppHost && response.is_none(),
            "restored App human purpose changed"
        );
        let result = sink
            .request_owner
            .with_human_consumer(&sink, intent, phase, wall, &guard, operation);
        guard.settled = result.is_ok();
        return result;
    }
    let result = with_current_for_role(
        intent,
        phase,
        wall,
        Some(role),
        response,
        |role, original, participant| match &mut role.source {
            RoleSource::Native(stage) => crate::security_epoch::serving::with_current_serving(
                participant.context("native serving participant unavailable")?,
                stage,
                intent,
                purpose,
                response,
                |current, same_stage| {
                    Consumer {
                        source: ConsumerSource::Native {
                            stage: same_stage,
                            current,
                            original,
                        },
                        armed: &guard.armed,
                        finalized: false,
                    }
                    .run(operation)
                },
            ),
            #[cfg(test)]
            RoleSource::Simulated(stage) => Consumer {
                source: ConsumerSource::Simulated { stage, original },
                armed: &guard.armed,
                finalized: false,
            }
            .run(operation),
        },
    );
    guard.settled = result.is_ok();
    result
}

/// This callback cannot escape the local borrow or return a transferable
/// permit. S3 performs its known commit/result inside it and rechecks both
/// borrowed stages at the actual cutoff. Unknown results remain owned by S3.
pub(crate) fn with_current_original<T>(
    intent: &FreshIntent,
    phase: Phase,
    wall: i64,
    use_current: impl FnOnce(&mut RoleStage<'_>, &mut OriginalPhase<'_>) -> Result<T>,
) -> Result<T> {
    with_current_for_role(intent, phase, wall, None, None, |role, original, _| {
        use_current(role, original)
    })
}

fn with_current_for_role<T>(
    intent: &FreshIntent,
    phase: Phase,
    wall: i64,
    expected: Option<NativeRole>,
    response: Option<&ResponseIdentity>,
    use_current: impl FnOnce(
        &mut RoleStage<'_>,
        &mut OriginalPhase<'_>,
        Option<&mut ServingParticipant>,
    ) -> Result<T>,
) -> Result<T> {
    #[cfg(test)]
    if fixtures::active() {
        return fixtures::with_current(
            intent,
            phase,
            wall,
            expected,
            response,
            |role, original| use_current(role, original, None),
        );
    }
    OWNERS.with(|owners| {
        let mut owners = owners.try_borrow_mut()?;
        let owners = owners
            .get_mut(intent.app())
            .context("native original executor missing")?;
        ensure!(
            expected.is_none_or(|expected| expected == owners.kind),
            "native response role changed"
        );
        match phase {
            Phase::Pending
            | Phase::StartCommit
            | Phase::DispatchCommit
            | Phase::ProviderSend
            | Phase::FinishCommit
            | Phase::DisconnectCommit
            | Phase::Verification
            | Phase::Claim
            | Phase::Publication => ensure!(
                owners.kind == NativeRole::AppHost,
                "native phase requires App owner"
            ),
            Phase::Session | Phase::Signature | Phase::ShellFlow | Phase::ShellAuthentication => {
                ensure!(
                    owners.kind == NativeRole::SecurityShell,
                    "native phase requires Shell owner"
                )
            }
            _ => {}
        }
        let OwnerSource::Initial(initial) = &mut owners.source else {
            owners.refuse();
            anyhow::bail!("restored consumers require their actual saved scope");
        };
        let stored = owners
            .originals
            .get_mut(intent.attempt())
            .context("native original absent; rows cannot restore it")?;
        if let Some(identity) = response {
            stored.response.require_bound(intent, identity)?;
        } else {
            validate_enlist(owners.kind, intent, &stored.response)?;
        }
        let EnrolledClockSource::Initial(role) = &stored.original.clock.source else {
            stored.original.refuse();
            anyhow::bail!("restored original cannot enter an initial role");
        };
        let role = role.clone();
        let mut role = role.try_borrow_mut()?;
        current_sink()?
            .request
            .with_stage(&mut role, &owners.selection, owners.kind, |enrolled| {
                let mut stage = RoleStage {
                    source: RoleSource::Native(Box::new(enrolled)),
                };
                let mut original = OriginalPhase {
                    original: PhaseOriginal::Native(&mut stored.original),
                    intent,
                    wall,
                    phase,
                };
                original.check(&mut stage)?;
                if expected.is_some() {
                    let AppStorage::Participant(participant) = &mut initial.storage else {
                        anyhow::bail!("native serving participant unavailable");
                    };
                    participant.prepare_current()?;
                }
                if response.is_none() {
                    enlist(
                        owners.kind,
                        intent,
                        &mut stored.response,
                        Some(&mut initial.storage),
                    )?;
                }
                let participant = match &mut initial.storage {
                    AppStorage::Participant(participant) => Some(participant.as_mut()),
                    _ => None,
                };
                let value = use_current(&mut stage, &mut original, participant)?;
                let checked = stage.with_native(|enrolled| {
                    enrolled.check_selection(
                        &owners.selection.policy,
                        &owners.selection.store,
                        owners.kind,
                    )
                });
                if let Err(error) = checked {
                    original.refuse();
                    initial.storage.refuse();
                    return Err(error);
                }
                Ok(value)
            })
    })
}

/// Connection-local routing and the one accepted request's shared holder. A
/// routing clone cannot clone or replace its native original. Socket delivery
/// reborrows the actual executor owners; cancellation refuses that same request.
#[derive(Clone)]
pub(crate) struct Sink {
    identity: ResponseIdentity,
    bindings: Rc<RefCell<BTreeMap<(NativeRole, String), SinkBinding>>>,
    state: Rc<std::cell::Cell<SinkState>>,
    runtime: Rc<RefCell<Option<RuntimeBinding>>>,
    prepared: Rc<std::cell::Cell<bool>>,
    finite_app_io: Rc<std::cell::Cell<bool>>,
    request: request::Request,
    request_owner: response::RequestOwner,
    response_tickets: Rc<response_tickets::ResponseTickets>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SinkState {
    Open,
    Complete,
    Refused,
}

pub(super) fn current_sink() -> Result<Sink> {
    ACTIVE_REQUEST.with(|slot| match slot.try_borrow()?.as_ref() {
        Some(ActiveRequest::Http(sink)) => Ok(sink.clone()),
        Some(ActiveRequest::Runtime(frame)) => {
            frame.refuse();
            anyhow::bail!("autonomous operation cannot become HTTP");
        }
        None => anyhow::bail!("native response scope missing"),
    })
}

#[cfg(test)]
fn model_request_origin() -> Result<Option<Duration>> {
    ACTIVE_REQUEST.with(|slot| {
        let slot = slot.try_borrow()?;
        match slot.as_ref() {
            Some(ActiveRequest::Http(sink)) => {
                ensure!(sink.is_open(), "scripted response closed");
                sink.request.model_origin()
            }
            Some(ActiveRequest::Runtime(frame)) => {
                frame.refuse();
                anyhow::bail!("autonomous operation has no HTTP model original");
            }
            None => Ok(None),
        }
    })
}

#[derive(Clone)]
struct SinkBinding {
    intent: FreshIntent,
    effects: crate::managed_credentials::effects::Captured,
}

#[derive(Clone)]
struct RuntimeBinding {
    scope: AuthorityScope,
    effects: crate::managed_credentials::effects::Captured,
}

impl Sink {
    pub(super) fn new() -> Self {
        Self {
            identity: ResponseIdentity::new(),
            bindings: Rc::new(RefCell::new(BTreeMap::new())),
            state: Rc::new(std::cell::Cell::new(SinkState::Open)),
            runtime: Rc::new(RefCell::new(None)),
            prepared: Rc::new(std::cell::Cell::new(false)),
            finite_app_io: Rc::new(std::cell::Cell::new(false)),
            request: request::Request::new(),
            request_owner: response::RequestOwner::new(),
            response_tickets: Rc::new(response_tickets::ResponseTickets::new()),
        }
    }

    pub(super) fn capture_app_request(&self, scope: &AuthorityScope) -> Result<()> {
        self.request_owner.capture_app(self, scope)
    }

    pub(super) fn capture_shell_request(&self) -> Result<()> {
        self.response_tickets.capture_shell(&self.identity)?;
        self.request.capture_shell()
    }

    pub(super) fn capture_non_native_request(&self) -> Result<()> {
        self.request_owner.capture_non_native(self)
    }

    pub(super) fn capture_literal_health(
        &self,
        response: &crate::web::NativeResponse,
    ) -> Result<()> {
        self.request.capture_literal_health(response)
    }

    #[cfg(test)]
    pub(super) fn capture_model_request(&self) -> Result<()> {
        self.request_owner.capture_model(self)
    }

    /// Called at response creation before Hyper can poll its headers/body.
    /// Human precedence selects the ACTUAL human helper, never an early bypass.
    pub(super) fn prepare_response(
        &self,
        scope: Option<AuthorityScope>,
        finite_app_candidate: bool,
    ) -> Result<()> {
        let result = self.prepare_response_inner(scope, finite_app_candidate);
        if result.is_ok() {
            self.prepared.set(true);
        }
        result
    }

    fn prepare_response_inner(
        &self,
        scope: Option<AuthorityScope>,
        finite_app_candidate: bool,
    ) -> Result<()> {
        ensure!(
            self.state.get() == SinkState::Open,
            "native response sink closed"
        );
        if !self.bindings.try_borrow()?.is_empty() {
            ensure!(
                self.runtime.try_borrow()?.is_none(),
                "native response ownership cannot be reclassified"
            );
            if finite_app_candidate
                && self
                    .bindings
                    .try_borrow()?
                    .keys()
                    .all(|(role, _)| *role == NativeRole::AppHost)
            {
                // Classification/binding only. Fully preparing this bounded
                // body performs no transport I/O; the actual native scope is
                // acquired once by the driver immediately before disclosure.
                return response::require_finite_binding(self);
            }
            return self.with_current_result(Phase::Response, || Ok(()));
        }
        let Some(scope) = scope else { return Ok(()) };
        let mut binding = self.runtime.try_borrow_mut()?;
        if let Some(current) = binding.as_ref() {
            ensure!(
                current.scope == scope,
                "native runtime response scope changed"
            );
        }
        if self.request_owner.prepare_runtime(self, &scope)? {
            // DATA classification of this Sink's already captured owner only.
            // The same lease must enter the actual native response driver.
            if binding.is_none() {
                *binding = Some(RuntimeBinding {
                    scope,
                    effects: crate::managed_credentials::effects::capture(),
                });
            }
            return Ok(());
        }
        OWNERS.with(|owners| {
            let mut owners = owners.try_borrow_mut()?;
            let owner = owners
                .get_mut(scope.app.as_str())
                .context("native runtime response executor missing")?;
            ensure!(
                owner.kind == NativeRole::AppHost,
                "native runtime response requires App owner"
            );
            match &mut owner.source {
                OwnerSource::Initial(initial) => {
                    let AppStorage::Participant(participant) = &mut initial.storage else {
                        anyhow::bail!("native runtime response participant unavailable");
                    };
                    crate::security_epoch::serving::bind_runtime_response(
                        participant,
                        &scope,
                        &self.identity,
                    )
                }
                OwnerSource::Restored { .. } => {
                    ensure!(
                        owner.selection.scope() == &scope,
                        "restored runtime response selection changed"
                    );
                    Ok(())
                }
            }
        })?;
        if binding.is_none() {
            *binding = Some(RuntimeBinding {
                scope,
                effects: crate::managed_credentials::effects::capture(),
            });
        }
        Ok(())
    }

    pub(super) fn is_open(&self) -> bool {
        self.state.get() == SinkState::Open
    }

    pub(super) fn is_complete(&self) -> bool {
        self.state.get() == SinkState::Complete
    }

    /// Classification DATA only. Acquisition still resolves the same actual
    /// owner and exact response hold before any buffered byte reaches a socket.
    pub(super) fn can_retain_app_response(&self) -> Result<bool> {
        ensure!(
            self.is_open() && self.prepared.get(),
            "native response not prepared"
        );
        // Binding preparation above remains pure, including foreign-identity
        // refusal before touching the winner's clock. Scripted originals are
        // DATA: only delivery selection keeps their guarded model poll path.
        #[cfg(test)]
        if fixtures::active() {
            return Ok(false);
        }
        let bindings = self.bindings.try_borrow()?;
        ensure!(
            bindings.is_empty() || self.runtime.try_borrow()?.is_none(),
            "native response ownership conflict"
        );
        Ok(match bindings.keys().next() {
            Some((role, _)) => bindings.len() == 1 && *role == NativeRole::AppHost,
            None => self.runtime.try_borrow()?.is_some(),
        })
    }

    pub(super) fn retain_finite_app_io(&self) -> Result<()> {
        ensure!(
            self.can_retain_app_response()?,
            "native finite response requires App owner"
        );
        self.finite_app_io.set(true);
        Ok(())
    }

    pub(super) fn uses_retained_app_io(&self) -> bool {
        self.finite_app_io.get()
    }

    /// Metadata fixture only. There is NO native registry owner or response
    /// hold behind this value; the actual driver must refuse before socket I/O.
    #[cfg(test)]
    pub(super) fn fixture_unowned_app_response(scope: AuthorityScope) -> Self {
        let sink = Self::new();
        *sink.runtime.borrow_mut() = Some(RuntimeBinding {
            scope,
            effects: crate::managed_credentials::effects::capture(),
        });
        sink.prepared.set(true);
        sink
    }

    fn scope_sync<T>(&self, operation: impl FnOnce() -> T) -> T {
        struct Restore(Option<ActiveRequest>);
        impl Drop for Restore {
            fn drop(&mut self) {
                ACTIVE_REQUEST.with(|slot| slot.replace(self.0.take()));
            }
        }
        let _restore = Restore(
            ACTIVE_REQUEST.with(|slot| slot.replace(Some(ActiveRequest::Http(self.clone())))),
        );
        operation()
    }

    /// A synchronous fixture RPC still has its own response scope. It must not
    /// enter another executor while the actual owner is already being polled.
    #[cfg(test)]
    pub(super) fn run<T>(&self, operation: impl FnOnce() -> T) -> T {
        self.scope_sync(operation)
    }

    pub(super) fn with_current<T>(&self, operation: impl FnOnce() -> T) -> Result<T> {
        self.with_current_result(Phase::Response, || Ok(operation()))
    }

    /// Only the actual successful HTTP connection completion calls this. Poll
    /// completion/partial progress never takes this terminal branch.
    pub(super) fn finish(&self) -> Result<()> {
        self.with_current_result(Phase::ResponseComplete, || Ok(()))?;
        for ((role, _), binding) in self.bindings.try_borrow()?.iter() {
            complete_response(&binding.intent, *role, &self.identity)?;
        }
        let terminal = self.response_tickets.prepare(&self.identity)?;
        #[cfg(test)]
        if !fixtures::active() || self.request.has_started()? {
            self.request.finish()?;
        }
        #[cfg(not(test))]
        self.request.finish()?;
        self.state.set(SinkState::Complete);
        terminal.complete();
        Ok(())
    }

    fn with_current_result<T>(
        &self,
        phase: Phase,
        operation: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        self.scope_sync(|| self.with_current_result_inner(phase, operation))
    }

    fn with_current_result_inner<T>(
        &self,
        phase: Phase,
        operation: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        ensure!(
            self.state.get() == SinkState::Open,
            "native response outcome unknown or excluded"
        );
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.request.check_bound_shell()?;
            let intents: Vec<_> = self
                .bindings
                .try_borrow()?
                .iter()
                .map(|((role, _), binding)| (*role, binding.clone()))
                .collect();
            match intents.as_slice() {
                [] => match self.runtime.try_borrow()?.clone() {
                    Some(binding) => binding.effects.run(|| {
                        with_runtime_response(
                            &binding.scope,
                            &self.identity,
                            phase == Phase::ResponseComplete,
                            operation,
                        )
                    }),
                    None => operation(),
                },
                [(role, binding)] => binding.effects.clone().run(|| {
                    ensure!(
                        self.runtime.try_borrow()?.is_none(),
                        "native response ownership conflict"
                    );
                    with_consumer_for_role(
                        &binding.intent,
                        phase,
                        super::effects::wall_time()?,
                        *role,
                        Some(&self.identity),
                        |consumer| {
                            consumer.arm()?;
                            operation()
                        },
                    )
                }),
                _ => anyhow::bail!("native response must have exactly one original"),
            }
        }));
        // A real poll may return Pending, an IO error or unwind after partial
        // progress. Observe the SAME saved request independently before choosing
        // its original result; no role borrow survives a Pending return.
        let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.request.check_bound_shell()
        }));
        if !matches!(&requested, Ok(Ok(_))) || !matches!(&checked, Ok(Ok(()))) {
            self.abort();
        }
        match requested {
            Err(payload) => std::panic::resume_unwind(payload),
            Ok(Err(error)) => Err(error),
            Ok(Ok(value)) => match checked {
                Err(payload) => std::panic::resume_unwind(payload),
                Ok(result) => {
                    result?;
                    Ok(value)
                }
            },
        }
    }

    /// Retain uncertainty in each ORIGINAL owner, independently for App and
    /// Shell. Neither a handler/RPC success nor a later socket can erase it.
    pub(super) fn abort(&self) {
        if self.state.get() == SinkState::Complete {
            return;
        }
        self.state.set(SinkState::Refused);
        self.request_owner.refuse();
        self.response_tickets.refuse();
        self.request.refuse();
        response::refuse_leased(self);
        let Ok(bindings) = self.bindings.try_borrow() else {
            return;
        };
        for ((role, _), binding) in bindings.iter() {
            // Terminal exclusion is not a new action. It must not depend on
            // acquiring a still-current stage or a successful clock read.
            let _ = binding
                .effects
                .clone()
                .run(|| -> Result<()> { refuse_response(&binding.intent, *role, &self.identity) });
        }
        if let Ok(binding) = self.runtime.try_borrow()
            && let Some(binding) = binding.as_ref()
        {
            let _ = binding.effects.clone().run(|| {
                OWNERS.with(|owners| {
                    let mut owners = owners.try_borrow_mut()?;
                    let owner = owners
                        .get_mut(binding.scope.app.as_str())
                        .context("native runtime terminal executor missing")?;
                    ensure!(
                        owner.kind == NativeRole::AppHost,
                        "native runtime terminal role changed"
                    );
                    let OwnerSource::Initial(initial) = &mut owner.source else {
                        // Restored abort must select its actual retained lease,
                        // never a later available owner with the same app DATA.
                        anyhow::bail!("restored terminal requires the actual captured lease");
                    };
                    let AppStorage::Participant(participant) = &mut initial.storage else {
                        anyhow::bail!("native runtime terminal participant unavailable")
                    };
                    crate::security_epoch::serving::refuse_runtime_response(
                        participant,
                        &binding.scope,
                        &self.identity,
                    )
                })
            });
        }
    }

    pub(super) fn poll_io<T>(
        &self,
        operation: impl FnOnce() -> Poll<std::io::Result<T>>,
    ) -> Poll<std::io::Result<T>> {
        match self.with_current_result(Phase::Response, || match operation() {
            Poll::Ready(Err(error)) => Err(error.into()),
            output => Ok(output),
        }) {
            Ok(output) => output,
            Err(_) => {
                self.abort();
                Poll::Ready(Err(std::io::Error::other(
                    "native response authority or delivery unavailable",
                )))
            }
        }
    }

    pub(super) fn scope<F: Future>(&self, future: F) -> impl Future<Output = F::Output> {
        struct Scoped<F> {
            sink: Sink,
            future: Pin<Box<F>>,
        }
        impl<F: Future> Future for Scoped<F> {
            type Output = F::Output;
            fn poll(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
                struct Restore(Option<ActiveRequest>);
                impl Drop for Restore {
                    fn drop(&mut self) {
                        ACTIVE_REQUEST.with(|slot| slot.replace(self.0.take()));
                    }
                }
                let _restore = Restore(
                    ACTIVE_REQUEST
                        .with(|slot| slot.replace(Some(ActiveRequest::Http(self.sink.clone())))),
                );
                self.future.as_mut().poll(cx)
            }
        }
        Scoped {
            sink: self.clone(),
            future: Box::pin(future),
        }
    }
}

fn refuse_original(intent: &FreshIntent, kind: NativeRole) -> Result<()> {
    #[cfg(test)]
    if fixtures::active() {
        return fixtures::refuse_original(intent, kind);
    }
    OWNERS.with(|owners| {
        let mut owners = owners.try_borrow_mut()?;
        let owners = owners
            .get_mut(intent.app())
            .context("native original executor missing")?;
        ensure!(owners.kind == kind, "native terminal owner changed");
        owners
            .originals
            .get_mut(intent.attempt())
            .context("native terminal original missing")?
            .original
            .refuse();
        Ok(())
    })
}

fn complete_response(
    intent: &FreshIntent,
    kind: NativeRole,
    identity: &ResponseIdentity,
) -> Result<()> {
    #[cfg(test)]
    if fixtures::active() {
        return fixtures::complete_response(intent, kind, identity);
    }
    OWNERS.with(|owners| {
        let mut owners = owners.try_borrow_mut()?;
        let owners = owners
            .get_mut(intent.app())
            .context("native response executor missing")?;
        ensure!(owners.kind == kind, "native response owner changed");
        let original = owners
            .originals
            .get_mut(intent.attempt())
            .context("native response original missing")?;
        original.response.require_bound(intent, identity)?;
        original.response.connection = None;
        Ok(())
    })
}

fn refuse_response(
    intent: &FreshIntent,
    kind: NativeRole,
    identity: &ResponseIdentity,
) -> Result<()> {
    #[cfg(test)]
    if fixtures::active() {
        return fixtures::refuse_response(intent, kind, identity);
    }
    OWNERS.with(|owners| {
        let mut owners = owners.try_borrow_mut()?;
        let owners = owners
            .get_mut(intent.app())
            .context("native response executor missing")?;
        ensure!(owners.kind == kind, "native response owner changed");
        let original = owners
            .originals
            .get_mut(intent.attempt())
            .context("native response original missing")?;
        original.response.require_bound(intent, identity)?;
        let OwnerSource::Initial(initial) = &mut owners.source else {
            // The exact bound original/connection has already been selected.
            // This is only refusal of that holder, never authority for a new one.
            original.original.refuse();
            owners.refuse();
            return Ok(());
        };
        let AppStorage::Participant(participant) = &mut initial.storage else {
            anyhow::bail!("native response participant unavailable")
        };
        // Exact S3 hold first: a retired/losing sink cannot burn an original
        // after a different connection acquired this participant.
        crate::security_epoch::serving::refuse_current_serving(
            participant,
            intent,
            ServingUse::Response,
            identity,
        )?;
        original.original.refuse();
        Ok(())
    })
}

/// Reject a different connection before touching the paused owner's clock or
/// role. This only validates DATA; creation of an actual hold waits for the
/// current original check, before the protected callback or first I/O poll.
fn validate_enlist(
    role: NativeRole,
    intent: &FreshIntent,
    response: &ResponseBinding,
) -> Result<()> {
    ACTIVE_REQUEST.with(|slot| {
        let active = slot.try_borrow()?;
        if let Some(ActiveRequest::Runtime(frame)) = active.as_ref() {
            frame.refuse();
            anyhow::bail!("autonomous operation cannot bind a human response");
        }
        if let Some(ActiveRequest::Http(sink)) = active.as_ref() {
            ensure!(
                sink.state.get() == SinkState::Open,
                "native response sink closed"
            );
            let indexes = sink.bindings.try_borrow()?;
            let key = (role, intent.attempt().into());
            ensure!(
                indexes.is_empty() || indexes.contains_key(&key),
                "native response scope capacity"
            );
            if let Some(existing) = indexes.get(&key) {
                ensure!(
                    existing.intent == *intent,
                    "native response original changed"
                );
            }
            response.require(intent, &sink.identity)?;
        }
        Ok(())
    })
}

fn enlist(
    role: NativeRole,
    intent: &FreshIntent,
    response: &mut ResponseBinding,
    storage: Option<&mut AppStorage>,
) -> Result<()> {
    ACTIVE_REQUEST.with(|slot| {
        let active = slot.try_borrow()?;
        if let Some(ActiveRequest::Runtime(frame)) = active.as_ref() {
            frame.refuse();
            anyhow::bail!("autonomous operation cannot bind a human response");
        }
        if let Some(ActiveRequest::Http(sink)) = active.as_ref() {
            ensure!(
                sink.state.get() == SinkState::Open,
                "native response sink closed"
            );
            let mut indexes = sink.bindings.try_borrow_mut()?;
            let key = (role, intent.attempt().into());
            ensure!(
                indexes.is_empty() || indexes.contains_key(&key),
                "native response scope capacity"
            );
            if let Some(existing) = indexes.get(&key) {
                ensure!(
                    existing.intent == *intent,
                    "native response original changed"
                );
            }
            response.require(intent, &sink.identity)?;
            if let Some(storage) = storage {
                let AppStorage::Participant(participant) = storage else {
                    anyhow::bail!("native response participant unavailable")
                };
                crate::security_epoch::serving::bind_response(participant, intent, &sink.identity)?;
            }
            response.connection = Some(sink.identity.clone());
            indexes.entry(key).or_insert_with(|| SinkBinding {
                intent: intent.clone(),
                effects: crate::managed_credentials::effects::capture(),
            });
        }
        Ok(())
    })
}

pub(super) fn check(intent: &FreshIntent, phase: Phase, wall: i64) -> Result<()> {
    if let Some(ActiveRequest::Http(sink)) =
        ACTIVE_REQUEST.with(|slot| Ok::<_, anyhow::Error>(slot.try_borrow()?.clone()))?
        && sink.request_owner.uses_restored()?
    {
        return with_consumer(intent, phase, wall, |current| current.check());
    }
    with_current_original(intent, phase, wall, |stage, original| original.check(stage))
}

#[cfg(test)]
mod tests {

    #[test]
    fn restored_listener_sql_never_accepts_an_ordinary_or_metadata_only_runtime_owner() -> Result<()>
    {
        let directory = tempfile::tempdir()?;
        let (runtime, _, _) = super::super::admission::tests::management_fixture(directory.path())?;
        let metadata = crate::store::Runtime::from_native_metadata_for_tests(
            runtime.instance_path().to_owned(),
            runtime.app().into(),
            std::path::PathBuf::from("/state/day2-native/closed-startup-adapter/app.sqlite"),
            runtime.artifact().clone(),
        )?;
        with_runtime_consumer(&runtime, RuntimePhase::SqlWrite, |current| {
            crate::web::assert_restored_listener_refusals_for_tests(&runtime, &metadata, current);
            Ok(())
        })
    }
    use super::*;

    #[test]
    fn prerequisite_only_selection_cannot_capture_or_consume_an_original() -> Result<()> {
        let instance = super::super::clients::tests::security_instance("workspace", true)?;
        assert!(
            instance
                .apps
                .values()
                .any(|app| !app.oauth_connections.is_empty())
        );
        assert!(
            !instance
                .control
                .as_ref()
                .unwrap()
                .security_epochs
                .is_empty()
        );
        assert!(instance.native_bootstrap_for("workspace")?.is_none());
        assert!(selected_scopes(&instance, None)?.is_empty());
        assert!(selected_scopes(&instance, Some("workspace"))?.is_empty());
        assert!(instance.native_bootstrap_for("unknown").is_err());

        // Desired OAuth/epoch metadata is not a live native supplier. This
        // control deliberately installs no simulated or native role/owner.
        assert!(!simulation_installed());
        install(
            &selected_profiles(&instance, None)?,
            NativeRole::SecurityShell,
        )?;
        let intent = original_intent("prerequisite-only", 305)?;
        assert!(reserve_shell(&intent, 5).is_err());
        let entered = std::cell::Cell::new(false);
        assert!(
            with_consumer(&intent, Phase::Session, 5, |_| {
                entered.set(true);
                Ok(())
            })
            .is_err()
        );
        assert!(!entered.get());
        Ok(())
    }

    #[test]
    fn active_app_storage_cannot_resolve_a_native_holder_from_simulated_roles() -> Result<()> {
        let world = super::super::simulation::World::new(451);
        super::super::effects::scope(world, || -> Result<()> {
            let scope = AuthorityScope {
                installation: "example".to_owned().try_into()?,
                environment: "development".to_owned().try_into()?,
                app: "reports".to_owned().try_into()?,
            };
            let entered = std::cell::Cell::new(false);
            let result = with_app_participant(&scope, |_, _| {
                entered.set(true);
                Ok(())
            });
            assert_eq!(
                result.unwrap_err().to_string(),
                "native App executor missing"
            );
            assert!(!entered.get());
            Ok(())
        })
    }

    #[test]
    fn restored_database_selection_metadata_cannot_supply_a_current_sql_owner() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let (ordinary, _, _) =
            super::super::admission::tests::management_fixture(directory.path())?;
        let path = std::path::PathBuf::from("/state/day2-native/restored-component/app.sqlite");
        let selected = crate::store::Runtime::from_native_metadata_for_tests(
            ordinary.instance_path().to_owned(),
            ordinary.app().into(),
            path.clone(),
            ordinary.artifact().clone(),
        )?;
        assert!(selected.uses_native_storage());
        let entered = std::cell::Cell::new(false);
        let result = selected.sql_read(|_| {
            entered.set(true);
            Ok(())
        });
        assert_eq!(
            result.unwrap_err().to_string(),
            "native runtime executor missing"
        );
        assert!(!entered.get());
        // The ordinary test factory selects no native branch from a pathname;
        // the raw opener independently refuses that reserved tree before SQL.
        let unselected = crate::store::Runtime::from_artifact_for_tests(
            ordinary.instance_path().to_owned(),
            ordinary.app().into(),
            path,
            ordinary.artifact().clone(),
        )?;
        assert!(!unselected.uses_native_storage());
        let result = unselected.sql_read(|_| {
            entered.set(true);
            Ok(())
        });
        assert_eq!(
            result.unwrap_err().to_string(),
            "native_runtime_sql_owner_required"
        );
        assert!(!entered.get());
        Ok(())
    }

    #[test]
    fn native_runtime_metadata_and_scripted_role_cannot_supply_runtime_or_response_permission()
    -> Result<()> {
        let directory = tempfile::tempdir()?;
        let (ordinary, _, _) =
            super::super::admission::tests::management_fixture(directory.path())?;
        let metadata_only = crate::store::Runtime::from_native_metadata_for_tests(
            ordinary.instance_path().to_owned(),
            ordinary.app().into(),
            std::path::PathBuf::from("/state/day2-native/day2-initial.sqlite"),
            ordinary.artifact().clone(),
        )?;
        assert!(metadata_only.uses_native_storage());
        assert!(!ordinary.uses_native_storage());
        crate::web::admit_listener_storage(&ordinary)?;
        let instance = crate::artifact::Instance::load(ordinary.instance_path())?;
        let scope = AuthorityScope {
            installation: instance.installation.try_into()?,
            environment: instance.environment.try_into()?,
            app: ordinary.app().to_owned().try_into()?,
        };
        let world = super::super::simulation::World::new(458);
        super::super::effects::scope(world, || -> Result<()> {
            fixtures::select_app_scope(&scope)?;
            let error = crate::web::admit_listener_storage(&metadata_only).unwrap_err();
            assert_eq!(error.to_string(), "native runtime executor missing");
            let entered = std::cell::Cell::new(false);
            let error = with_app_request(&scope, || {
                entered.set(true);
                Ok(())
            })
            .unwrap_err();
            assert_eq!(error.to_string(), "native autonomous owner missing");
            assert!(!entered.get());
            for phase in [
                RuntimePhase::Registration,
                RuntimePhase::Read,
                RuntimePhase::Refresh,
                RuntimePhase::SqlRead,
                RuntimePhase::SqlWrite,
            ] {
                let entered = std::cell::Cell::new(false);
                let error = with_runtime_consumer(&metadata_only, phase, |_| {
                    entered.set(true);
                    Ok(())
                })
                .unwrap_err();
                assert_eq!(error.to_string(), "native runtime executor missing");
                assert!(!entered.get());
            }
            assert!(runtime_response_scope(&metadata_only).is_err());
            let sink = Sink::new();
            assert!(sink.prepare_response(Some(scope.clone()), false).is_err());
            assert!(sink.runtime.borrow().is_none());
            assert!(sink.bindings.borrow().is_empty());
            with_runtime_consumer(&ordinary, RuntimePhase::Read, |current| {
                current.require_runtime(&ordinary)?;
                let other = ordinary.clone();
                assert!(current.require_runtime(&other).is_err());
                let mut db = rusqlite::Connection::open_in_memory()?;
                db.execute_batch("CREATE TABLE runtime_probe(value INTEGER)")?;
                let tx = db.transaction()?;
                tx.execute("INSERT INTO runtime_probe VALUES(1)", [])?;
                current.commit(tx)?;
                assert_eq!(
                    db.query_row("SELECT count(*) FROM runtime_probe", [], |r| r
                        .get::<_, i64>(0))?,
                    1
                );
                Ok(())
            })
        })
    }

    #[tokio::test(flavor = "current_thread")]
    async fn ordinary_or_closed_restored_resources_refuse_before_reading_instance_or_provider_inputs()
    -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let (ordinary, _, _) =
            crate::oauth::admission::tests::management_fixture(directory.path())?;
        let native = crate::store::Runtime::from_native_metadata_for_tests(
            ordinary.instance_path().to_owned(),
            ordinary.app().into(),
            directory.path().join("missing-native.sqlite"),
            ordinary.artifact().clone(),
        )?;
        std::fs::remove_file(ordinary.instance_path())?;
        for (runtime, admission, concurrency, expected) in [
            (&ordinary, true, 1, "restored native Runtime required"),
            (&native, false, 1, "restored host setup closed"),
            (&native, true, 0, "invalid HTTP concurrency"),
            (&native, true, 33, "invalid HTTP concurrency"),
        ] {
            let listener =
                tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
            let result = crate::deployment::NativeRestoredHostInputs::prepare(
                runtime,
                listener,
                concurrency,
                std::sync::Arc::new(std::sync::atomic::AtomicBool::new(admission)),
            );
            let error = match result {
                Ok(_) => anyhow::bail!("unexpected resource admission"),
                Err(error) => error,
            };
            assert_eq!(error.to_string(), expected);
        }
        Ok(())
    }

    #[test]
    fn native_listener_snapshot_predicates_refuse_changed_binding_schema_artifact_and_security_without_repair()
    -> Result<()> {
        for (statement, expected) in [
            (
                "UPDATE day2_meta SET value='foreign' WHERE key='scope'",
                "database_scope_mismatch",
            ),
            (
                "UPDATE day2_meta SET value='foreign' WHERE key='schema'",
                "schema_migration_required",
            ),
            (
                "UPDATE day2_meta SET value='7' WHERE key='host_schema'",
                "unsupported_host_schema",
            ),
            (
                "DROP TRIGGER day2_audit_no_update",
                "audit_guard_missing_or_changed",
            ),
            (
                "UPDATE day2_authority SET artifact_id='foreign' WHERE singleton=1",
                "artifact_binding_changed",
            ),
        ] {
            let directory = tempfile::tempdir()?;
            let (runtime, _, _) =
                super::super::admission::tests::management_fixture(directory.path())?;
            let db = crate::store::open(runtime.db())?;
            crate::web::validate_listener_snapshot(&runtime, &db)?;
            assert!(db.is_autocommit());
            db.execute_batch(statement)?;
            let changed = db.total_changes();
            let schema: i64 = db.pragma_query_value(None, "schema_version", |row| row.get(0))?;
            let error = crate::web::validate_listener_snapshot(&runtime, &db).unwrap_err();
            assert!(error.to_string().contains(expected), "{statement}: {error}");
            assert_eq!(db.total_changes(), changed);
            assert_eq!(
                db.pragma_query_value(None, "schema_version", |row| row.get::<_, i64>(0))?,
                schema
            );
        }
        let directory = tempfile::tempdir()?;
        let (runtime, _, _) = super::super::admission::tests::management_fixture(directory.path())?;
        let db = crate::store::open(runtime.db())?;
        let mut active = crate::authority_state::current(&db)?;
        active.document.security = Some(crate::security_admission::Requirements {
            version: 2,
            artifact: runtime.artifact().id().into(),
            platform_inventory: crate::digest(b"invalid fixture security"),
            roc_version: runtime.artifact().contract().roc_version.clone(),
            containment: crate::security_admission::Containment::MacosSandboxV1 {
                supervisor: crate::digest(b"not this runtime"),
            },
        });
        db.execute(
            "UPDATE day2_authority SET document=?1 WHERE singleton=1",
            [serde_json::to_string(&active.document)?],
        )?;
        let changed = db.total_changes();
        let error = crate::web::validate_listener_snapshot(&runtime, &db).unwrap_err();
        assert_eq!(error.to_string(), "unsupported_security_requirements");
        assert_eq!(db.total_changes(), changed);

        // Valid operator requirement DATA still cannot claim this process is
        // its approved runtime. No native role or serving proof is constructed.
        let mut contract = runtime.artifact().contract().clone();
        for key in [
            "compiler/roc",
            "crates/day2/src/admission.rs",
            "sdk/main.roc",
            "sdk/contracts/Resource.roc",
        ] {
            contract
                .sources
                .insert(key.into(), crate::digest(key.as_bytes()));
        }
        let artifact = crate::artifact::LoadedArtifact::from_contract_for_tests(
            runtime.artifact().id().into(),
            runtime.artifact().directory().into(),
            contract,
        );
        let selected = crate::store::Runtime::from_artifact_for_tests(
            runtime.instance_path().into(),
            runtime.app().into(),
            runtime.db().into(),
            artifact,
        )?;
        let requirements = crate::security_admission::Requirements {
            version: 1,
            artifact: selected.artifact().id().into(),
            platform_inventory: crate::security_admission::platform_inventory_digest(
                selected.artifact(),
            )?,
            roc_version: selected.artifact().contract().roc_version.clone(),
            containment: crate::security_admission::Containment::MacosSandboxV1 {
                supervisor: crate::digest(b"different approved runtime"),
            },
        };
        requirements.validate(selected.artifact())?;
        assert!(requirements.require_runtime().is_err());
        active.document.security = Some(requirements);
        db.execute(
            "UPDATE day2_authority SET document=?1 WHERE singleton=1",
            [serde_json::to_string(&active.document)?],
        )?;
        let changed = db.total_changes();
        let error = crate::web::validate_listener_snapshot(&selected, &db).unwrap_err();
        assert!(matches!(
            error.to_string().as_str(),
            "security_runtime_mismatch" | "security_host_evidence_unavailable"
        ));
        assert_eq!(db.total_changes(), changed);
        Ok(())
    }

    fn sql_fixture() -> Result<(tempfile::TempDir, crate::store::Runtime)> {
        let directory = tempfile::tempdir()?;
        let (runtime, _, _) = super::super::admission::tests::management_fixture(directory.path())?;
        let db = crate::store::open(runtime.db())?;
        db.pragma_update(None, "journal_mode", "WAL")?;
        db.execute_batch("CREATE TABLE sql_guard_probe(value INTEGER PRIMARY KEY)")?;
        drop(db);
        Ok((directory, runtime))
    }

    #[test]
    fn restore_registry_refuses_ordinary_sql_and_substitution_before_any_caller_work() -> Result<()>
    {
        for substitute in [false, true] {
            let (_directory, runtime) = sql_fixture()?;
            assert!(runtime.restore_registry_path().is_err());
            let other = runtime.clone();
            let entered = std::cell::Cell::new(false);
            let result = with_runtime_sql(&runtime, RuntimePhase::SqlRead, |sql| {
                let selected = if substitute { &other } else { &runtime };
                assert!(sql.require_native_registry_read(selected).is_err());
                assert!(
                    sql.read(|_| {
                        entered.set(true);
                        Ok(())
                    })
                    .is_err()
                );
                Ok(())
            });
            assert!(result.is_err());
            assert!(!entered.get());
        }
        Ok(())
    }

    #[test]
    fn runtime_sql_snapshot_commit_and_deliberate_rollback_use_real_sqlite() -> Result<()> {
        use crate::store::SqlDecision::{Commit, Rollback};
        let (_directory, runtime) = sql_fixture()?;
        with_runtime_sql(&runtime, RuntimePhase::SqlWrite, |sql| {
            sql.write(|tx| {
                tx.execute("INSERT INTO sql_guard_probe VALUES(1)", [])?;
                Ok(Commit(()))
            })?;
            let other = crate::store::open(runtime.db())?;
            sql.read(|db| {
                assert!(
                    !db.is_autocommit(),
                    "the facade owns one consistent snapshot"
                );
                let before: i64 =
                    db.query_row("SELECT count(*) FROM sql_guard_probe", [], |r| r.get(0))?;
                other.execute("INSERT INTO sql_guard_probe VALUES(2)", [])?;
                let after: i64 =
                    db.query_row("SELECT count(*) FROM sql_guard_probe", [], |r| r.get(0))?;
                assert_eq!((before, after), (1, 1));
                let foreign_keys: Vec<_> = db
                    .prepare("PRAGMA foreign_key_check")?
                    .query_map([], |_| Ok(()))?
                    .collect::<rusqlite::Result<_>>()?;
                assert!(foreign_keys.is_empty());
                Ok(())
            })?;
            assert_eq!(
                sql.write(|tx| {
                    tx.execute("INSERT INTO sql_guard_probe VALUES(3)", [])?;
                    Ok(Rollback("deliberate exclusion"))
                })?,
                "deliberate exclusion"
            );
            sql.read(|db| {
                assert_eq!(
                    db.query_row("SELECT count(*) FROM sql_guard_probe", [], |r| r
                        .get::<_, i64>(0))?,
                    2
                );
                Ok(())
            })
        })?;
        let db = crate::store::open(runtime.db())?;
        db.execute("INSERT INTO sql_guard_probe VALUES(4)", [])?;
        Ok(())
    }

    #[test]
    fn runtime_sql_swallowed_control_denial_cannot_return_commit_or_known_data() -> Result<()> {
        use crate::store::SqlDecision::Commit;
        for statement in [
            "BEGIN",
            "COMMIT",
            "ROLLBACK",
            "SAVEPOINT escaped",
            "RELEASE escaped",
            "ATTACH DATABASE ':memory:' AS escaped",
            "DETACH DATABASE main",
            "PRAGMA query_only=OFF",
            "PRAGMA writable_schema=ON",
            "CREATE TABLE escaped(value INTEGER)",
        ] {
            let (_directory, runtime) = sql_fixture()?;
            let outcome = with_runtime_sql(&runtime, RuntimePhase::SqlWrite, |sql| {
                let failed = sql.write(|tx| {
                    tx.execute("INSERT INTO sql_guard_probe VALUES(1)", [])?;
                    assert!(tx.execute_batch(statement).is_err(), "{statement}");
                    Ok(Commit(()))
                });
                assert!(failed.is_err(), "a swallowed control denial cannot commit");
                assert!(
                    sql.read(|_| Ok(())).is_err(),
                    "this actual facade stays refused"
                );
                Ok(())
            });
            assert!(outcome.is_err(), "{statement}");
            let db = crate::store::open(runtime.db())?;
            assert_eq!(
                db.query_row("SELECT count(*) FROM sql_guard_probe", [], |r| r
                    .get::<_, i64>(0))?,
                0
            );
        }
        Ok(())
    }

    #[test]
    fn runtime_sql_prepared_before_denial_cannot_commit_or_return_known_data() -> Result<()> {
        use crate::store::SqlDecision::Commit;
        let (_directory, runtime) = sql_fixture()?;
        let outcome = with_runtime_sql(&runtime, RuntimePhase::SqlWrite, |sql| {
            let failed = sql.write(|tx| {
                let mut write = tx.prepare("INSERT INTO sql_guard_probe VALUES(1)")?;
                let mut read = tx.prepare("SELECT 37")?;
                assert!(tx.execute_batch("COMMIT").is_err());
                // The authorizer gates preparation, not ordinary VM stepping.
                // The mandatory whole-unit barrier must discard even these
                // already-prepared effects and this caught-denial result.
                assert_eq!(write.execute([])?, 1);
                assert_eq!(read.query_row([], |row| row.get::<_, i64>(0))?, 37);
                Ok(Commit("poisoned prepared result"))
            });
            assert!(failed.is_err());
            assert!(sql.read(|_| Ok("later unit")).is_err());
            Ok(())
        });
        assert!(outcome.is_err());
        let db = crate::store::open(runtime.db())?;
        assert_eq!(
            db.query_row("SELECT count(*) FROM sql_guard_probe", [], |row| row
                .get::<_, i64>(0))?,
            0
        );
        Ok(())
    }

    #[test]
    fn runtime_sql_read_denies_dml_and_sql_read_purpose_cannot_write() -> Result<()> {
        use crate::store::SqlDecision::Commit;
        for statement in [
            "INSERT INTO sql_guard_probe VALUES(1)",
            "UPDATE sql_guard_probe SET value=2",
            "DELETE FROM sql_guard_probe",
        ] {
            let (_directory, runtime) = sql_fixture()?;
            assert!(
                with_runtime_sql(&runtime, RuntimePhase::SqlRead, |sql| {
                    sql.read(|db| {
                        assert!(db.execute_batch(statement).is_err());
                        Ok(())
                    })
                })
                .is_err(),
                "{statement}"
            );
        }
        let (_directory, runtime) = sql_fixture()?;
        assert!(
            with_runtime_sql(&runtime, RuntimePhase::SqlRead, |sql| {
                sql.write(|_| Ok(Commit(())))
            })
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn runtime_sql_raw_schema_refusal_preserves_the_lifetime_progress_hook() -> Result<()> {
        let (_directory, runtime) = sql_fixture()?;
        let result = with_runtime_sql(&runtime, RuntimePhase::SqlRead, |sql| {
            sql.read(|db| {
                // Raw admission must fail at its first foreign_keys update,
                // before entering nested admission or touching its raw hook.
                assert!(crate::oauth::schema::admit(db, |_| Ok(())).is_err());
                // Catching a control denial cannot prepare any further SQL,
                // including reads. Separate ordinary-adapter conformance below
                // verifies the permanent hook without continuing this owner.
                let error = db
                    .query_row("SELECT 1", [], |row| row.get::<_, i64>(0))
                    .unwrap_err();
                assert_eq!(
                    error.sqlite_error_code(),
                    Some(rusqlite::ErrorCode::AuthorizationForStatementDenied)
                );
                Ok(())
            })
        });
        assert!(
            result.is_err(),
            "swallowing both errors must still refuse the owner"
        );
        Ok(())
    }

    #[test]
    fn runtime_sql_error_and_caught_panic_rollback_and_latch_the_same_facade() -> Result<()> {
        use crate::store::SqlDecision::Commit;
        let (_directory, runtime) = sql_fixture()?;
        let error = with_runtime_sql(&runtime, RuntimePhase::SqlWrite, |sql| {
            sql.write::<()>(|tx| {
                tx.execute("INSERT INTO sql_guard_probe VALUES(1)", [])?;
                anyhow::bail!("actual callback failure")
            })
        })
        .unwrap_err();
        assert_eq!(error.to_string(), "actual callback failure");
        let error = with_runtime_sql(&runtime, RuntimePhase::SqlRead, |sql| {
            sql.read::<()>(|_| anyhow::bail!("actual read refusal"))
        })
        .unwrap_err();
        assert_eq!(error.to_string(), "actual read refusal");
        assert!(
            with_runtime_sql(&runtime, RuntimePhase::SqlWrite, |sql| {
                let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    sql.write::<()>(|tx| {
                        tx.execute("INSERT INTO sql_guard_probe VALUES(2)", [])?;
                        panic!("actual callback panic")
                    })
                }));
                assert!(panic.is_err());
                assert!(sql.write(|_| Ok(Commit(()))).is_err());
                Ok(())
            })
            .is_err()
        );
        let db = crate::store::open(runtime.db())?;
        assert_eq!(
            db.query_row("SELECT count(*) FROM sql_guard_probe", [], |r| r
                .get::<_, i64>(0))?,
            0
        );
        Ok(())
    }

    fn original_intent(attempt: &str, deadline: i64) -> Result<FreshIntent> {
        FreshIntent::fixture_oauth(
            &crate::iap::Verified {
                email: "alice@example.com".into(),
                subject: "alice".into(),
            },
            attempt,
            &day2_capabilities::Digest::new(b"same-stage original"),
            "https://security.example.com",
            5,
            deadline,
        )
    }

    fn committed_management_intent() -> Result<(tempfile::TempDir, FreshIntent)> {
        use super::super::management::app::{Call, Manager, Reply};
        let directory = tempfile::tempdir()?;
        let (runtime, authority, _) =
            super::super::admission::tests::management_fixture(directory.path())?;
        let identity = crate::iap::Verified {
            email: "alice@example.com".into(),
            subject: "accounts.google.com:alice".into(),
        };
        let Reply::Pending { view } = Manager::new(std::sync::Arc::new(runtime), authority)
            .dispatch(
                Call::Capture {
                    registration: "calendar".into(),
                    operation: super::super::management::Action::Connect,
                },
                &identity,
                100,
            )?
        else {
            anyhow::bail!("management fixture did not commit Pending")
        };
        Ok((directory, FreshIntent::management(&view, &identity)?))
    }

    #[test]
    fn finite_human_app_preparation_is_pure_and_foreign_sink_cannot_burn_its_original() -> Result<()>
    {
        for finite in [false, true] {
            let world = super::super::simulation::World::new(if finite { 490 } else { 491 });
            world.advance(95);
            super::super::effects::scope(world, || -> Result<()> {
                let winner = Sink::new();
                let (_directory, intent) = winner.run(committed_management_intent)?;
                let before = fixtures::stage_entries();
                winner.prepare_response(None, finite)?;
                assert_eq!(
                    fixtures::stage_entries() - before,
                    u64::from(!finite),
                    "finite preparation does not create a second serving stage"
                );
                let loser = Sink::new();
                *loser.bindings.borrow_mut() = winner.bindings.borrow().clone();
                let before = fixtures::stage_entries();
                assert!(loser.prepare_response(None, true).is_err());
                assert_eq!(
                    fixtures::stage_entries(),
                    before,
                    "foreign identity fails before touching the winner's clock"
                );
                loser.abort();
                with_consumer_for_role(
                    &intent,
                    Phase::Response,
                    100,
                    NativeRole::AppHost,
                    Some(&winner.identity),
                    |consumer| consumer.arm(),
                )?;
                Ok(())
            })?;
        }
        Ok(())
    }

    #[test]
    fn consumer_cannot_commit_a_second_mutation_with_the_same_phase() -> Result<()> {
        let world = super::super::simulation::World::new(398);
        super::super::effects::scope(world, || -> Result<()> {
            let intent = original_intent("consumer-single-commit", 305)?;
            reserve_shell(&intent, 5)?;
            let mut db = rusqlite::Connection::open_in_memory()?;
            db.execute_batch("CREATE TABLE receipt(value INTEGER)")?;
            let result = with_consumer(&intent, Phase::Session, 5, |current| {
                current.arm()?;
                let first = db.transaction()?;
                first.execute("INSERT INTO receipt VALUES(1)", [])?;
                current.commit(first)?;
                let second = db.transaction()?;
                second.execute("INSERT INTO receipt VALUES(2)", [])?;
                assert!(current.commit(second).is_err());
                Ok(()) // Swallowing the refusal still cannot report success.
            });
            assert!(result.is_err());
            assert_eq!(
                db.query_row("SELECT sum(value) FROM receipt", [], |row| row
                    .get::<_, i64>(0))?,
                1
            );
            assert!(with_consumer(&intent, Phase::Session, 5, |_| Ok(())).is_err());
            Ok(())
        })
    }

    #[test]
    fn consumer_pure_refusal_is_excluded_and_cannot_burn_a_valid_original() -> Result<()> {
        let world = super::super::simulation::World::new(399);
        super::super::effects::scope(world, || -> Result<()> {
            let intent = original_intent("consumer-input-exclusion", 305)?;
            reserve_shell(&intent, 5)?;
            let mut db = rusqlite::Connection::open_in_memory()?;
            db.execute_batch("CREATE TABLE receipt(value INTEGER)")?;
            let refused = with_consumer(&intent, Phase::Session, 5, |_| -> Result<()> {
                let tx = db.transaction()?;
                tx.execute("INSERT INTO receipt VALUES(1)", [])?;
                anyhow::bail!("controlled input refusal BEFORE COMMIT")
            });
            assert!(refused.is_err());
            assert_eq!(
                db.query_row("SELECT count(*) FROM receipt", [], |row| row
                    .get::<_, i64>(0))?,
                0
            );
            reserve_shell(&intent, 5)?;
            with_consumer(&intent, Phase::Session, 5, |current| {
                let tx = db.transaction()?;
                tx.execute("INSERT INTO receipt VALUES(1)", [])?;
                current.commit(tx)
            })?;
            assert_eq!(
                db.query_row("SELECT count(*) FROM receipt", [], |row| row
                    .get::<_, i64>(0))?,
                1
            );
            Ok(())
        })
    }

    #[test]
    fn common_consumer_keeps_only_checked_unarmed_exclusions_and_refuses_uncertain_attempts()
    -> Result<()> {
        #[derive(Debug)]
        struct ActualCause(std::sync::Arc<()>);
        impl std::fmt::Display for ActualCause {
            fn fmt(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                panic!("foreign cause must not be formatted")
            }
        }
        impl std::error::Error for ActualCause {}
        for (seed, armed, failed_post, panic) in [
            (701, false, false, false),
            (702, false, true, false),
            (703, true, false, false),
            (704, false, false, true),
        ] {
            let world = super::super::simulation::World::new(seed);
            super::super::effects::scope(world.clone(), || -> Result<()> {
                let intent = original_intent("common-checked-exclusion", 305)?;
                reserve_shell(&intent, 5)?;
                let cause = std::sync::Arc::new(());
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    with_consumer(&intent, Phase::Session, 5, |current| -> Result<()> {
                        if armed {
                            current.arm()?;
                        }
                        if failed_post {
                            world.advance(5);
                        }
                        if panic {
                            std::panic::panic_any(19u8);
                        }
                        Err(anyhow::Error::new(ActualCause(std::sync::Arc::clone(
                            &cause,
                        ))))
                    })
                }));
                if panic {
                    assert_eq!(*result.unwrap_err().downcast::<u8>().unwrap(), 19);
                } else {
                    let error = result.unwrap().unwrap_err();
                    assert!(std::sync::Arc::ptr_eq(
                        &error.downcast_ref::<ActualCause>().unwrap().0,
                        &cause
                    ));
                }
                let mut entered = false;
                let later = with_consumer(&intent, Phase::Session, 5, |_| {
                    entered = true;
                    Ok(())
                });
                let known_exclusion = !armed && !failed_post && !panic;
                assert_eq!(later.is_ok(), known_exclusion);
                assert_eq!(entered, known_exclusion);
                Ok(())
            })?;
        }
        Ok(())
    }

    #[test]
    fn retained_pending_selection_cannot_sign_or_replace_a_current_original() -> Result<()> {
        let world = super::super::simulation::World::new(459);
        world.advance(95);
        super::super::effects::scope(world.clone(), || -> Result<()> {
            let (_directory, intent) = committed_management_intent()?;
            let identity = crate::iap::Verified {
                email: "alice@example.com".into(),
                subject: "accounts.google.com:alice".into(),
            };
            let foreign = crate::iap::Verified {
                email: identity.email.clone(),
                subject: "accounts.google.com:other".into(),
            };
            assert!(pending_intent(intent.app(), intent.attempt(), &foreign).is_err());
            assert!(pending_intent("other_app", intent.attempt(), &identity).is_err());
            assert!(pending_intent(intent.app(), "unknown", &identity).is_err());
            assert!(pending_intent(intent.app(), intent.attempt(), &identity)? == intent);
            with_consumer(&intent, Phase::Pending, 100, |current| {
                assert!(current.require_signature(&intent).is_err());
                assert!(current.require_management_producer(&intent).is_err());
                current.arm()?;
                current.check()
            })?;
            world.advance(301);
            // A retained DATA selection still exists, but cannot renew time or
            // turn an expired original into a currently authorized read.
            let retained = pending_intent(intent.app(), intent.attempt(), &identity)?;
            let entered = std::cell::Cell::new(false);
            assert!(
                with_consumer(&retained, Phase::Pending, 100, |_| {
                    entered.set(true);
                    Ok(())
                })
                .is_err()
            );
            assert!(!entered.get());
            Ok(())
        })
    }

    #[test]
    fn prearmed_signature_can_finalize_once_and_duplicate_refusal_cannot_be_swallowed() -> Result<()>
    {
        let world = super::super::simulation::World::new(462);
        world.advance(95);
        super::super::effects::scope(world, || -> Result<()> {
            let (_directory, intent) = committed_management_intent()?;
            reserve_shell(&intent, 100)?;
            let result = with_consumer(&intent, Phase::Signature, 100, |current| {
                current.arm()?;
                current.require_signature(&intent)?;
                assert!(current.require_signature(&intent).is_err());
                Ok(())
            });
            assert!(result.is_err());
            let entered = std::cell::Cell::new(false);
            assert!(
                with_consumer(&intent, Phase::Signature, 100, |_| {
                    entered.set(true);
                    Ok(())
                })
                .is_err()
            );
            assert!(!entered.get());
            Ok(())
        })
    }

    #[test]
    fn simulated_original_and_serving_phase_cannot_supply_the_native_management_producer()
    -> Result<()> {
        let world = super::super::simulation::World::new(454);
        world.advance(95);
        super::super::effects::scope(world, || -> Result<()> {
            let (_directory, intent) = committed_management_intent()?;
            reserve_shell(&intent, 100)?;
            let error = with_consumer(&intent, Phase::Session, 100, |current| {
                current.require_management_producer(&intent)
            })
            .unwrap_err();
            assert_eq!(
                error.to_string(),
                "native management producer supplier unavailable"
            );
            // This known exclusion made no native action and cannot burn an
            // unrelated valid simulated operation or turn into native material.
            with_consumer(&intent, Phase::Session, 100, |current| current.check())
        })
    }

    #[test]
    fn shell_original_cannot_claim_or_publish_an_app_original() -> Result<()> {
        let world = super::super::simulation::World::new(455);
        super::super::effects::scope(world, || -> Result<()> {
            let intent = original_intent("wrong-role-app-original", 305)?;
            reserve_shell(&intent, 5)?;
            for phase in [Phase::Pending, Phase::Claim, Phase::Publication] {
                let entered = std::cell::Cell::new(false);
                assert!(
                    with_consumer(&intent, phase, 5, |_| {
                        entered.set(true);
                        Ok(())
                    })
                    .is_err()
                );
                assert!(!entered.get());
            }
            with_consumer(&intent, Phase::Session, 5, |_| Ok(()))
        })
    }

    #[test]
    fn provider_authentication_scope_cannot_become_a_session_or_signature() -> Result<()> {
        let world = super::super::simulation::World::new(457);
        world.advance(95);
        super::super::effects::scope(world, || -> Result<()> {
            let (_directory, intent) = committed_management_intent()?;
            reserve_shell(&intent, 100)?;
            assert!(
                with_consumer(&intent, Phase::ShellAuthentication, 100, |current| {
                    current.require_management_producer(&intent)
                })
                .is_err()
            );
            assert!(
                with_consumer(&intent, Phase::ShellAuthentication, 100, |current| {
                    current.require_signature(&intent)
                })
                .is_err()
            );
            with_consumer(&intent, Phase::ShellAuthentication, 100, |current| {
                current.check()
            })
        })
    }

    #[test]
    fn consumer_retains_known_commit_and_excludes_expiry_before_commit() -> Result<()> {
        for elapsed in [0, 5] {
            let world = super::super::simulation::World::new(400 + elapsed);
            super::super::effects::scope(world.clone(), || -> Result<()> {
                let intent = original_intent("consumer-known-commit", 305)?;
                reserve_shell(&intent, 5)?;
                let mut db = rusqlite::Connection::open_in_memory()?;
                db.execute_batch("CREATE TABLE receipt(value INTEGER NOT NULL)")?;
                let result = with_consumer(&intent, Phase::Session, 5, |current| {
                    let tx = db.transaction()?;
                    tx.execute("INSERT INTO receipt VALUES(1)", [])?;
                    world.advance(elapsed);
                    current.commit(tx)
                });
                assert_eq!(result.is_ok(), elapsed == 0);
                assert_eq!(
                    db.query_row("SELECT count(*) FROM receipt", [], |row| row
                        .get::<_, i64>(0))?,
                    i64::from(elapsed == 0)
                );
                assert_eq!(
                    with_consumer(&intent, Phase::Session, 5, |_| Ok(())).is_ok(),
                    elapsed == 0
                );
                Ok(())
            })?;
        }
        Ok(())
    }

    #[test]
    fn consumer_sqlite_commit_failure_and_lost_reply_never_rearm() -> Result<()> {
        for (seed, lost_reply) in [(410, false), (411, true)] {
            let world = super::super::simulation::World::new(seed);
            super::super::effects::scope(world, || -> Result<()> {
                let intent = original_intent("consumer-unknown-commit", 305)?;
                reserve_shell(&intent, 5)?;
                let mut db = rusqlite::Connection::open_in_memory()?;
                db.execute_batch("PRAGMA foreign_keys=ON; CREATE TABLE parent(id INTEGER PRIMARY KEY); CREATE TABLE receipt(id INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED)")?;
                if lost_reply {
                    db.execute("INSERT INTO parent VALUES(1)", [])?;
                }
                let result = with_consumer(&intent, Phase::Session, 5, |current| -> Result<()> {
                    let tx = db.transaction()?;
                    tx.execute("INSERT INTO receipt VALUES(1)", [])?;
                    if !lost_reply {
                        assert!(current.commit(tx).is_err());
                        // Even swallowing a native commit error cannot make
                        // the outer operation or a later phase succeed.
                        return Ok(());
                    }
                    current.commit(tx)?;
                    anyhow::bail!("controlled reply loss AFTER actual commit")
                });
                assert!(result.is_err());
                assert_eq!(
                    db.query_row("SELECT count(*) FROM receipt", [], |row| row
                        .get::<_, i64>(0))?,
                    i64::from(lost_reply)
                );
                let mut entered = false;
                assert!(
                    with_consumer(&intent, Phase::Session, 5, |_| {
                        entered = true;
                        Ok(())
                    })
                    .is_err()
                );
                assert!(!entered);
                assert!(reserve_shell(&intent, 5).is_err());
                Ok(())
            })?;
        }
        Ok(())
    }

    #[test]
    fn consumer_expiry_after_commit_and_unwind_preserve_refused_original() -> Result<()> {
        for panic in [false, true] {
            let world = super::super::simulation::World::new(if panic { 421 } else { 420 });
            super::super::effects::scope(world.clone(), || -> Result<()> {
                let intent = original_intent("consumer-postcommit-cutoff", 305)?;
                reserve_shell(&intent, 5)?;
                let mut db = rusqlite::Connection::open_in_memory()?;
                db.execute_batch("CREATE TABLE receipt(value INTEGER)")?;
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    with_consumer(&intent, Phase::Session, 5, |current| {
                        let tx = db.transaction()?;
                        tx.execute("INSERT INTO receipt VALUES(1)", [])?;
                        current.commit(tx)?;
                        if panic {
                            panic!("controlled cancellation after known SQL commit");
                        }
                        world.advance(5);
                        Ok(())
                    })
                }));
                if panic {
                    assert!(result.is_err());
                } else {
                    assert!(result.unwrap().is_err());
                }
                assert_eq!(
                    db.query_row("SELECT count(*) FROM receipt", [], |row| row
                        .get::<_, i64>(0))?,
                    1
                );
                assert!(with_consumer(&intent, Phase::Session, 5, |_| Ok(())).is_err());
                Ok(())
            })?;
        }
        Ok(())
    }

    #[test]
    fn consumer_completed_socket_cannot_send_or_complete_again() -> Result<()> {
        let world = super::super::simulation::World::new(431);
        super::super::effects::scope(world, || -> Result<()> {
            let intent = original_intent("consumer-body-completed", 305)?;
            let sink = Sink::new();
            sink.run(|| reserve_shell(&intent, 5))?;
            assert!(matches!(
                sink.poll_io(|| Poll::Ready(Ok(3))),
                Poll::Ready(Ok(3))
            ));
            sink.finish()?;
            let mut wrote_again = false;
            assert!(matches!(
                sink.poll_io(|| {
                    wrote_again = true;
                    Poll::Ready(Ok(1))
                }),
                Poll::Ready(Err(_))
            ));
            assert!(!wrote_again);
            assert!(sink.finish().is_err());
            sink.abort(); // Late cleanup cannot turn known completion into a regrant.
            with_consumer(&intent, Phase::Session, 5, |_| Ok(()))?;
            Ok(())
        })
    }

    #[test]
    fn response_loser_and_retired_identity_cannot_refuse_a_paused_winner() -> Result<()> {
        let world = super::super::simulation::World::new(452);
        super::super::effects::scope(world, || -> Result<()> {
            let intent = original_intent("response-paused-winner", 305)?;
            let winner = Sink::new();
            winner.run(|| reserve_shell(&intent, 5))?;
            let loser = Sink::new();
            assert!(loser.run(|| reserve_shell(&intent, 5)).is_err());
            let entered = std::cell::Cell::new(false);
            assert!(
                with_consumer_for_role(
                    &intent,
                    Phase::ResponseComplete,
                    5,
                    NativeRole::SecurityShell,
                    Some(&loser.identity),
                    |_| {
                        entered.set(true);
                        Ok(())
                    }
                )
                .is_err()
            );
            assert!(!entered.get());
            assert!(refuse_response(&intent, NativeRole::SecurityShell, &loser.identity).is_err());
            loser.abort();
            assert!(
                winner
                    .clone()
                    .poll_io::<usize>(|| Poll::Pending)
                    .is_pending()
            );
            winner.finish()?;
            let replacement = Sink::new();
            replacement.run(|| reserve_shell(&intent, 5))?;
            assert!(refuse_response(&intent, NativeRole::SecurityShell, &winner.identity).is_err());
            winner.abort();
            assert!(matches!(
                replacement.poll_io(|| Poll::Ready(Ok(7))),
                Poll::Ready(Ok(7))
            ));
            replacement.finish()?;
            with_consumer(&intent, Phase::Session, 5, |_| Ok(()))
        })
    }

    #[test]
    fn pre_poll_owner_abort_is_terminal_without_a_clock_or_new_native_stage() -> Result<()> {
        let world = super::super::simulation::World::new(453);
        super::super::effects::scope(world.clone(), || -> Result<()> {
            let intent = original_intent("response-before-poll-abort", 305)?;
            let winner = Sink::new();
            winner.run(|| reserve_shell(&intent, 5))?;
            world.advance(301);
            refuse_response(&intent, NativeRole::SecurityShell, &winner.identity)?;
            winner.abort();
            let replacement = Sink::new();
            assert!(replacement.run(|| reserve_shell(&intent, 306)).is_err());
            let entered = std::cell::Cell::new(false);
            assert!(
                with_consumer(&intent, Phase::Session, 306, |_| {
                    entered.set(true);
                    Ok(())
                })
                .is_err()
            );
            assert!(!entered.get());
            Ok(())
        })
    }

    #[test]
    fn expired_unbound_request_cannot_acquire_a_response_hold() -> Result<()> {
        let world = super::super::simulation::World::new(456);
        super::super::effects::scope(world.clone(), || -> Result<()> {
            let intent = original_intent("expired-before-response-bind", 6)?;
            reserve_shell(&intent, 5)?;
            world.advance(1);
            let sink = Sink::new();
            assert!(sink.run(|| reserve_shell(&intent, 6)).is_err());
            assert!(sink.bindings.borrow().is_empty());
            // A literal empty refusal may complete; it neither carries the
            // expired original nor restores a protected consumer permission.
            sink.with_current(|| ())?;
            sink.finish()?;
            assert!(with_consumer(&intent, Phase::Session, 6, |_| Ok(())).is_err());
            Ok(())
        })
    }

    #[test]
    fn consumer_socket_pending_and_partial_write_do_not_settle_a_failed_delivery() -> Result<()> {
        let world = super::super::simulation::World::new(430);
        super::super::effects::scope(world, || -> Result<()> {
            let intent = original_intent("consumer-body-unknown", 305)?;
            let sink = Sink::new();
            sink.run(|| reserve_shell(&intent, 5))?;
            assert!(sink.poll_io::<usize>(|| Poll::Pending).is_pending());
            assert!(matches!(
                sink.poll_io(|| Poll::Ready(Ok(3))),
                Poll::Ready(Ok(3))
            ));
            assert!(matches!(
                sink.poll_io::<usize>(|| Poll::Ready(Err(std::io::Error::other(
                    "controlled disconnect"
                )))),
                Poll::Ready(Err(_))
            ));
            let mut retried = false;
            assert!(matches!(
                sink.poll_io(|| {
                    retried = true;
                    Poll::Ready(Ok(2))
                }),
                Poll::Ready(Err(_))
            ));
            assert!(!retried);
            // A different response/socket cannot erase the same owner's unknown
            // disposition. App and Shell registries remain independent.
            assert!(with_consumer(&intent, Phase::Session, 5, |_| Ok(())).is_err());
            Ok(())
        })
    }

    #[test]
    fn borrowed_stage_wall_floor_cannot_replace_current_time_or_clear_refusal() -> Result<()> {
        let world = super::super::simulation::World::new(90);
        super::super::effects::scope(world.clone(), || -> Result<()> {
            let intent = original_intent("borrowed-wall-floor", 305)?;
            reserve_shell(&intent, 5)?;
            with_current_original(&intent, Phase::ShellFlow, 5, |role, original| {
                original.check_at(role.borrowed(), 0)?;
                assert_eq!(original.wall, 5);
                // A supplied future floor is not a replacement clock sample.
                assert!(original.check_at(role.borrowed(), 7).is_err());
                world.advance(2);
                // Current time now meets both floors and this stage is still
                // under five seconds; the failed original remains refused.
                role.check()?;
                assert!(original.check(role).is_err());
                Ok(())
            })?;
            let mut entered = false;
            assert!(
                with_current_original(&intent, Phase::ShellFlow, 7, |_, _| {
                    entered = true;
                    Ok(())
                })
                .is_err()
            );
            assert!(!entered);
            Ok(())
        })
    }

    #[test]
    fn borrowed_stage_stale_entry_cannot_hide_stage_or_original_expiry() -> Result<()> {
        for (seed, elapsed, deadline) in [(91, 5, 305), (92, 2, 7)] {
            let world = super::super::simulation::World::new(seed);
            super::super::effects::scope(world.clone(), || -> Result<()> {
                let intent = original_intent("borrowed-expiry", deadline)?;
                reserve_shell(&intent, 5)?;
                with_current_original(&intent, Phase::ShellFlow, 5, |role, original| {
                    world.advance(elapsed);
                    assert!(original.check_at(role.borrowed(), 5).is_err());
                    assert!(original.check(role).is_err());
                    Ok(())
                })?;
                assert!(
                    with_current_original(&intent, Phase::ShellFlow, 5, |_, _| Ok(())).is_err()
                );
                Ok(())
            })?;
        }
        Ok(())
    }

    #[test]
    fn scripted_original_cannot_enter_the_native_stage_consumer() -> Result<()> {
        let world = super::super::simulation::World::new(93);
        super::super::effects::scope(world, || -> Result<()> {
            let intent = original_intent("native-borrow-required", 305)?;
            reserve_shell(&intent, 5)?;
            with_current_original(&intent, Phase::ShellFlow, 5, |role, original| {
                let mut entered = false;
                assert!(
                    role.with_native(|native| {
                        entered = true;
                        original.check_with_native(native, 5)
                    })
                    .is_err()
                );
                assert!(!entered);
                original.check(role)
            })
        })
    }

    #[test]
    fn signature_borrow_cannot_substitute_another_phase_or_original() -> Result<()> {
        let world = super::super::simulation::World::new(89);
        super::super::effects::scope(world, || -> Result<()> {
            let identity = crate::iap::Verified {
                email: "alice@example.com".into(),
                subject: "alice".into(),
            };
            let intent = FreshIntent::fixture_oauth(
                &identity,
                "original",
                &day2_capabilities::Digest::new(b"challenge"),
                "https://security.example.com",
                5,
                305,
            )?;
            let changed = FreshIntent::fixture_oauth(
                &identity,
                "original",
                &day2_capabilities::Digest::new(b"different challenge"),
                "https://security.example.com",
                5,
                305,
            )?;
            reserve_shell(&intent, 5)?;
            with_current_original(&intent, Phase::ShellFlow, 5, |role, original| {
                assert!(original.require_signature(role, &intent).is_err());
                Ok(())
            })?;
            with_current_original(&intent, Phase::Signature, 5, |role, original| {
                assert!(original.require_signature(role, &changed).is_err());
                original.require_signature(role, &intent)
            })
        })
    }

    #[test]
    fn autonomous_role_is_scope_bound_and_cannot_supply_a_native_stage() -> Result<()> {
        let scope = AuthorityScope {
            installation: "testco".to_owned().try_into()?,
            environment: "test".to_owned().try_into()?,
            app: "calendar".to_owned().try_into()?,
        };
        assert!(with_current_app_role(&scope, RuntimePhase::Read, |_| Ok(())).is_err());
        let world = super::super::simulation::World::new(88);
        super::super::effects::scope(world.clone(), || -> Result<()> {
            assert!(with_current_app_role(&scope, RuntimePhase::Read, |_| Ok(())).is_err());
            fixtures::select_app_scope(&scope)?;
            with_current_app_role(&scope, RuntimePhase::InitialStorage, |stage| {
                stage.check_for(&scope, NativeRole::AppHost)?;
                assert!(stage.with_native(|_| Ok(())).is_err());
                Ok(())
            })?;
            with_current_app_role(&scope, RuntimePhase::Read, |stage| {
                stage.check_for(&scope, NativeRole::AppHost)?;
                assert!(stage.with_native(|_| Ok(())).is_err());
                let mut wrong = scope.clone();
                wrong.environment = "different".to_owned().try_into()?;
                assert!(stage.check_for(&wrong, NativeRole::AppHost).is_err());
                Ok(())
            })?;
            let failed: Result<()> =
                with_current_app_role(&scope, RuntimePhase::Refresh, |stage| {
                    world.advance(5);
                    stage.check()
                });
            assert!(failed.is_err());
            assert!(with_current_app_role(&scope, RuntimePhase::Read, |_| Ok(())).is_err());
            Ok(())
        })
    }
}

#[cfg(test)]
pub(crate) mod fixtures {
    use super::*;
    use crate::oauth::effects::Hooks;
    use std::cell::Cell;

    thread_local! {
        static STAGE_ENTRIES: Cell<u64> = const { Cell::new(0) };
        static FIXTURE: RefCell<Option<Fixture>> = const { RefCell::new(None) };
        // Scope switches/polls do not recreate a simulated process. Retained
        // entries use weak suppliers, are pruned when a world ends, and cannot
        // move across OS threads. Explicit restart discards native ownership.
        static RETAINED: RefCell<BTreeMap<u64, Fixture>> = const { RefCell::new(BTreeMap::new()) };
    }

    pub(super) fn stage_entries() -> u64 {
        STAGE_ENTRIES.with(Cell::get)
    }

    /// Exact response matching DATA only; never a native/current-stage factory.
    pub(super) fn require_response(
        intent: &FreshIntent,
        role: NativeRole,
        identity: &ResponseIdentity,
    ) -> Result<()> {
        FIXTURE.with(|slot| {
            let slot = slot.try_borrow()?;
            let fixture = slot
                .as_ref()
                .context("native simulation supplier missing")?;
            fixture
                .originals
                .get(&(role, intent.attempt().into()))
                .context("fixture original absent")?
                .response
                .require_bound(intent, identity)
        })
    }
    struct Fixture {
        hooks: std::sync::Weak<dyn Hooks>,
        domain: u64,
        originals: BTreeMap<(NativeRole, String), StoredOriginal<SimulationClock>>,
        scopes: BTreeMap<String, AuthorityScope>,
        roles: BTreeMap<(NativeRole, String), Rc<Cell<bool>>>,
    }
    pub(super) struct SimulationClock {
        hooks: std::sync::Weak<dyn Hooks>,
        origin: Duration,
        latest: Duration,
        owner_refused: Rc<Cell<bool>>,
        role: NativeRole,
        scope: Option<AuthorityScope>,
    }
    pub(crate) struct SimulationStage {
        hooks: std::sync::Arc<dyn Hooks>,
        origin: Duration,
        latest: Duration,
        thread: std::thread::ThreadId,
        refused: bool,
        role: NativeRole,
        scope: Option<AuthorityScope>,
        owner_refused: Rc<Cell<bool>>,
    }
    impl SimulationStage {
        pub(super) fn refuse(&mut self) {
            self.refused = true;
            self.owner_refused.set(true);
        }

        pub(super) fn check_for(&mut self, scope: &AuthorityScope, role: NativeRole) -> Result<()> {
            self.check()?;
            ensure!(
                self.scope.as_ref() == Some(scope) && self.role == role,
                "simulated native role selection changed"
            );
            Ok(())
        }
        pub(super) fn check(&mut self) -> Result<()> {
            let result = (|| {
                ensure!(
                    !self.refused
                        && !self.owner_refused.get()
                        && super::super::effects::current_domain() == Some(self.hooks.domain())
                        && self.thread == std::thread::current().id(),
                    "simulated native owner or executor changed"
                );
                self.hooks.native_check(self.role, self.scope.as_ref())?;
                let now = self.hooks.monotonic();
                ensure!(
                    !self.refused
                        && !self.owner_refused.get()
                        && super::super::effects::current_domain() == Some(self.hooks.domain())
                        && self.thread == std::thread::current().id()
                        && now >= self.origin
                        && now >= self.latest
                        && now - self.origin < Duration::from_secs(5),
                    "simulated native stage expired or executor changed"
                );
                self.latest = now;
                Ok(())
            })();
            if result.is_err() {
                self.refused = true;
                self.owner_refused.set(true);
            }
            result
        }
    }
    impl Clock for SimulationClock {
        fn origin(&self) -> Duration {
            self.origin
        }
        fn sample(&mut self) -> Result<Duration> {
            let Some(hooks) = self.hooks.upgrade() else {
                self.owner_refused.set(true);
                anyhow::bail!("native simulation supplier ended");
            };
            if self.owner_refused.get()
                || super::super::effects::current_domain() != Some(hooks.domain())
            {
                self.owner_refused.set(true);
                anyhow::bail!("native simulation role or clock domain refused");
            }
            if let Err(error) = hooks.native_check(self.role, self.scope.as_ref()) {
                self.owner_refused.set(true);
                return Err(error);
            }
            let now = hooks.monotonic();
            if now < self.origin || now < self.latest {
                self.owner_refused.set(true);
                anyhow::bail!("native simulation clock moved backwards");
            }
            self.latest = now;
            Ok(now)
        }
    }
    fn capture(
        fixture: &mut Fixture,
        role: NativeRole,
        app: &str,
    ) -> Result<Original<SimulationClock>> {
        let hooks = fixture
            .hooks
            .upgrade()
            .context("native simulation supplier ended")?;
        let origin = super::model_request_origin()?.unwrap_or_else(|| hooks.monotonic());
        let owner_refused = fixture
            .roles
            .entry((role, app.into()))
            .or_insert_with(|| Rc::new(Cell::new(false)))
            .clone();
        let mut clock = SimulationClock {
            hooks: std::sync::Arc::downgrade(&hooks),
            origin,
            latest: origin,
            owner_refused,
            role,
            scope: fixture.scopes.get(app).cloned(),
        };
        clock.sample()?;
        Original::capture(clock)
    }
    pub(crate) struct Guard {
        previous: Option<Fixture>,
        changed: bool,
    }
    impl Drop for Guard {
        fn drop(&mut self) {
            if self.changed {
                let current = FIXTURE.with(|slot| slot.replace(self.previous.take()));
                if let Some(current) = current {
                    RETAINED.with(|retained| retained.borrow_mut().insert(current.domain, current));
                }
            }
        }
    }
    /// Explicit simulator supplier, scoped with the existing complete ambient
    /// effect fixture. It never constructs a real enrolled stage or removes a
    /// production proof refusal. Only test binaries contain this supplier.
    pub(crate) fn scope(hooks: std::sync::Arc<dyn Hooks>) -> Guard {
        FIXTURE.with(|slot| {
            let Ok(mut slot) = slot.try_borrow_mut() else {
                // A changed nested simulator domain cannot replace borrowed
                // originals. Current-domain checks below refuse that use.
                return Guard {
                    previous: None,
                    changed: false,
                };
            };
            if slot
                .as_ref()
                .is_some_and(|fixture| fixture.domain == hooks.domain())
            {
                return Guard {
                    previous: None,
                    changed: false,
                };
            }
            let retained = RETAINED.with(|retained| {
                let mut retained = retained.borrow_mut();
                retained.retain(|_, fixture| fixture.hooks.strong_count() != 0);
                retained.remove(&hooks.domain())
            });
            Guard {
                previous: slot.replace(retained.unwrap_or_else(|| Fixture {
                    domain: hooks.domain(),
                    hooks: std::sync::Arc::downgrade(&hooks),
                    originals: BTreeMap::new(),
                    scopes: BTreeMap::new(),
                    roles: BTreeMap::new(),
                })),
                changed: true,
            }
        })
    }
    pub(super) fn capture_app<'a>(
        start: &'a super::super::management::app::CaptureStart,
        app: &str,
    ) -> Result<Option<AppCreator<'a>>> {
        FIXTURE.with(|slot| {
            let mut slot = slot.try_borrow_mut()?;
            let Some(fixture) = slot.as_mut() else {
                return Ok(None);
            };
            ensure!(
                fixture.originals.len() < 1024,
                "fixture native original capacity"
            );
            Ok(Some(AppCreator {
                original: CapturedOriginal::Simulated(Box::new(capture(
                    fixture,
                    NativeRole::AppHost,
                    app,
                )?)),
                app: app.into(),
                start,
                pending: PendingCaptureState::Captured,
            }))
        })
    }

    pub(super) fn with_pending<T>(
        original: &mut Original<SimulationClock>,
        operation: impl FnOnce(&mut PendingWriter<'_, '_>) -> Result<T>,
    ) -> Result<T> {
        let hooks = original
            .clock
            .hooks
            .upgrade()
            .context("fixture Pending supplier ended")?;
        let origin = super::model_request_origin()?.unwrap_or_else(|| hooks.monotonic());
        let stage = SimulationStage {
            hooks,
            origin,
            latest: origin,
            thread: std::thread::current().id(),
            refused: false,
            role: NativeRole::AppHost,
            scope: original.clock.scope.clone(),
            owner_refused: original.clock.owner_refused.clone(),
        };
        PendingWriter {
            source: PendingSource::Simulated { original, stage },
            committed: false,
        }
        .run(operation)
    }
    pub(super) fn bind_app(
        intent: &FreshIntent,
        original: Original<SimulationClock>,
    ) -> Result<()> {
        FIXTURE.with(|slot| {
            let mut slot = slot.try_borrow_mut()?;
            let fixture = slot.as_mut().context("fixture executor missing")?;
            let key = (NativeRole::AppHost, intent.attempt().into());
            ensure!(
                !fixture.originals.contains_key(&key),
                "fixture original replaced"
            );
            fixture
                .originals
                .insert(key, StoredOriginal::new(original, intent));
            enlist(
                NativeRole::AppHost,
                intent,
                &mut fixture
                    .originals
                    .get_mut(&(NativeRole::AppHost, intent.attempt().into()))
                    .unwrap()
                    .response,
                None,
            )
        })
    }
    pub(super) fn reserve_shell(intent: &FreshIntent, wall: i64) -> Result<bool> {
        FIXTURE.with(|slot| {
            let mut slot = slot.try_borrow_mut()?;
            let Some(fixture) = slot.as_mut() else {
                return Ok(false);
            };
            let key = (NativeRole::SecurityShell, intent.attempt().into());
            if let Some(original) = fixture.originals.get_mut(&key) {
                validate_enlist(NativeRole::SecurityShell, intent, &original.response)?;
                original.original.check(intent, wall)?;
                enlist(
                    NativeRole::SecurityShell,
                    intent,
                    &mut original.response,
                    None,
                )?;
            } else {
                ensure!(
                    fixture.originals.len() < 1024,
                    "fixture native original capacity"
                );
                let mut original = capture(fixture, NativeRole::SecurityShell, intent.app())?;
                original.bind(intent, wall)?;
                fixture
                    .originals
                    .insert(key.clone(), StoredOriginal::new(original, intent));
                enlist(
                    NativeRole::SecurityShell,
                    intent,
                    &mut fixture.originals.get_mut(&key).unwrap().response,
                    None,
                )?;
            }
            Ok(true)
        })
    }
    pub(super) fn active() -> bool {
        FIXTURE.with(|slot| slot.try_borrow().map_or(true, |fixture| fixture.is_some()))
    }

    // A positive model classification needs the actual unborrowed fixture,
    // not active()'s deliberately conservative treatment of a busy slot.
    pub(super) fn require_model_domain(expected: u64) -> Result<()> {
        FIXTURE.with(|slot| {
            let fixture = slot.try_borrow()?;
            let fixture = fixture.as_ref().context("scripted fixture missing")?;
            ensure!(
                fixture.domain == expected,
                "scripted fixture domain changed"
            );
            Ok(())
        })
    }

    #[test]
    fn strict_model_domain_refuses_busy_and_divergent_actual_fixtures() -> Result<()> {
        let outer = super::super::simulation::World::new(917_330);
        let outer_domain = super::super::effects::Hooks::domain(&*outer);
        let inner = super::super::simulation::World::new(917_331);
        let inner_domain = super::super::effects::Hooks::domain(&*inner);
        super::super::effects::scope(outer, || -> Result<()> {
            require_model_domain(outer_domain)?;
            FIXTURE.with(|slot| -> Result<()> {
                let held = slot.borrow_mut();
                assert!(active());
                assert!(require_model_domain(outer_domain).is_err());
                super::super::effects::scope(inner, || -> Result<()> {
                    drop(held);
                    assert_eq!(super::super::effects::current_domain(), Some(inner_domain));
                    assert!(require_model_domain(inner_domain).is_err());
                    let sink = super::Sink::new();
                    assert!(sink.capture_model_request().is_err());
                    assert!(!sink.is_open());
                    Ok(())
                })
            })
        })?;
        assert!(require_model_domain(outer_domain).is_err());
        Ok(())
    }

    pub(super) fn pending_intent(
        app: &str,
        attempt: &str,
        identity: &crate::iap::Verified,
    ) -> Result<FreshIntent> {
        FIXTURE.with(|slot| {
            let slot = slot.try_borrow()?;
            let original = slot
                .as_ref()
                .context("native simulation supplier missing")?
                .originals
                .get(&(NativeRole::AppHost, attempt.into()))
                .context("native Pending original absent; rows cannot restore it")?;
            selected_pending_intent(&original.response.intent, app, attempt, identity)
        })
    }

    pub(super) fn refuse_original(intent: &FreshIntent, kind: NativeRole) -> Result<()> {
        FIXTURE.with(|slot| {
            let mut slot = slot.try_borrow_mut()?;
            slot.as_mut()
                .context("fixture executor missing")?
                .originals
                .get_mut(&(kind, intent.attempt().into()))
                .context("fixture original missing")?
                .original
                .refuse();
            Ok(())
        })
    }

    pub(super) fn complete_response(
        intent: &FreshIntent,
        kind: NativeRole,
        identity: &ResponseIdentity,
    ) -> Result<()> {
        FIXTURE.with(|slot| {
            let mut slot = slot.try_borrow_mut()?;
            let original = slot
                .as_mut()
                .context("fixture executor missing")?
                .originals
                .get_mut(&(kind, intent.attempt().into()))
                .context("fixture original missing")?;
            original.response.require_bound(intent, identity)?;
            original.response.connection = None;
            Ok(())
        })
    }

    pub(super) fn refuse_response(
        intent: &FreshIntent,
        kind: NativeRole,
        identity: &ResponseIdentity,
    ) -> Result<()> {
        FIXTURE.with(|slot| {
            let mut slot = slot.try_borrow_mut()?;
            let original = slot
                .as_mut()
                .context("fixture executor missing")?
                .originals
                .get_mut(&(kind, intent.attempt().into()))
                .context("fixture original missing")?;
            original.response.require_bound(intent, identity)?;
            original.original.refuse();
            Ok(())
        })
    }

    pub(crate) fn restart(domain: u64) {
        FIXTURE.with(|slot| {
            assert!(
                slot.borrow()
                    .as_ref()
                    .is_none_or(|fixture| fixture.domain != domain),
                "cannot restart a borrowed fixture executor"
            )
        });
        RETAINED.with(|retained| retained.borrow_mut().remove(&domain));
    }

    pub(crate) fn select_app_scope(scope: &AuthorityScope) -> Result<()> {
        FIXTURE.with(|slot| {
            let mut slot = slot.try_borrow_mut()?;
            let fixture = slot
                .as_mut()
                .context("native simulation supplier missing")?;
            if let Some(selected) = fixture.scopes.get(scope.app.as_str()) {
                ensure!(selected == scope, "native simulation scope cannot change");
            } else {
                fixture
                    .scopes
                    .insert(scope.app.as_str().into(), scope.clone());
            }
            fixture
                .roles
                .entry((NativeRole::AppHost, scope.app.as_str().into()))
                .or_insert_with(|| Rc::new(Cell::new(false)));
            Ok(())
        })
    }

    /// Complete allowlisted simulator owner DATA, never a native owner factory.
    pub(crate) fn observation() -> Result<serde_json::Value> {
        FIXTURE.with(|slot| {
            let slot = slot.try_borrow()?;
            let fixture = slot.as_ref().context("native fixture observation absent")?;
            let originals = fixture.originals.iter().map(|((role, attempt), stored)| {
                Ok::<_, anyhow::Error>(serde_json::json!({"role":role,"attempt":attempt,
                    "intent":stored.response.intent.commitment()?,"scope":stored.original.clock.scope,
                    "clock":{"origin":stored.original.clock.origin,"latest":stored.original.clock.latest,
                        "supplier_alive":stored.original.clock.hooks.strong_count() > 0},
                    "original":stored.original.observation(),"role_refused":stored.original.clock.owner_refused.get(),
                    "response_bound":stored.response.connection.is_some()}))
            }).collect::<Result<Vec<_>>>()?;
            let roles = fixture.roles.iter().map(|((role, app), refused)| {
                serde_json::json!({"role":role,"app":app,"refused":refused.get()})
            }).collect::<Vec<_>>();
            Ok(serde_json::json!({"scopes":fixture.scopes,"roles":roles,"originals":originals,
                "selected_domain":super::super::effects::current_domain() == Some(fixture.domain)}))
        })
    }

    pub(super) fn runtime_scope(runtime: &crate::store::Runtime) -> Result<Option<AuthorityScope>> {
        FIXTURE.with(|slot| {
            let slot = slot.try_borrow()?;
            let Some(fixture) = slot.as_ref() else {
                return Ok(None);
            };
            let hooks = fixture
                .hooks
                .upgrade()
                .context("native simulation supplier ended")?;
            if !hooks.simulate_runtime_owner() {
                return Ok(None);
            }
            let selected = fixture
                .scopes
                .get(runtime.app())
                .context("simulated runtime scope missing")?;
            ensure!(
                runtime.scope()
                    == format!(
                        "{}/{}/{}",
                        selected.installation.as_str(),
                        selected.environment.as_str(),
                        selected.app.as_str()
                    ),
                "simulated runtime namespace changed"
            );
            Ok(Some(selected.clone()))
        })
    }

    pub(super) fn with_app_role<T>(
        scope: &AuthorityScope,
        _phase: RuntimePhase,
        use_current: impl FnOnce(&mut RoleStage<'_>) -> Result<T>,
    ) -> Result<T> {
        FIXTURE.with(|slot| {
            let slot = slot.try_borrow()?;
            let fixture = slot
                .as_ref()
                .context("native simulation supplier missing")?;
            ensure!(
                fixture.scopes.get(scope.app.as_str()) == Some(scope),
                "native simulation App scope missing"
            );
            let hooks = fixture
                .hooks
                .upgrade()
                .context("native simulation supplier ended")?;
            let origin = super::model_request_origin()?.unwrap_or_else(|| hooks.monotonic());
            let mut stage = RoleStage {
                source: RoleSource::Simulated(SimulationStage {
                    hooks,
                    origin,
                    latest: origin,
                    thread: std::thread::current().id(),
                    refused: false,
                    role: NativeRole::AppHost,
                    scope: Some(scope.clone()),
                    owner_refused: fixture
                        .roles
                        .get(&(NativeRole::AppHost, scope.app.as_str().into()))
                        .context("native simulation role missing")?
                        .clone(),
                }),
            };
            stage.check_for(scope, NativeRole::AppHost)?;
            use_current(&mut stage)
        })
    }

    pub(super) fn with_current<T>(
        intent: &FreshIntent,
        phase: Phase,
        wall: i64,
        expected: Option<NativeRole>,
        response: Option<&ResponseIdentity>,
        use_current: impl FnOnce(&mut RoleStage<'_>, &mut OriginalPhase<'_>) -> Result<T>,
    ) -> Result<T> {
        STAGE_ENTRIES.with(|entries| {
            entries.set(
                entries
                    .get()
                    .checked_add(1)
                    .expect("fixture stage counter overflow"),
            )
        });
        FIXTURE.with(|slot| {
            let mut slot = slot.try_borrow_mut()?;
            let fixture = slot
                .as_mut()
                .context("native simulation supplier missing")?;
            let kind = expected.unwrap_or_else(|| match phase {
                Phase::ShellFlow
                | Phase::Session
                | Phase::Signature
                | Phase::ShellAuthentication => NativeRole::SecurityShell,
                Phase::Response => {
                    if fixture
                        .originals
                        .contains_key(&(NativeRole::AppHost, intent.attempt().into()))
                    {
                        NativeRole::AppHost
                    } else {
                        NativeRole::SecurityShell
                    }
                }
                _ => NativeRole::AppHost,
            });
            let owner_refused = fixture
                .originals
                .get(&(kind, intent.attempt().into()))
                .context("fixture original absent; SQL cannot restore it")?
                .original
                .clock
                .owner_refused
                .clone();
            let hooks = fixture
                .hooks
                .upgrade()
                .context("native simulation supplier ended")?;
            let origin = super::model_request_origin()?.unwrap_or_else(|| hooks.monotonic());
            let mut stage = RoleStage {
                source: RoleSource::Simulated(SimulationStage {
                    hooks,
                    origin,
                    latest: origin,
                    thread: std::thread::current().id(),
                    refused: false,
                    role: kind,
                    scope: fixture.scopes.get(intent.app()).cloned(),
                    owner_refused,
                }),
            };
            let stored = fixture
                .originals
                .get_mut(&(kind, intent.attempt().into()))
                .context("fixture original absent; SQL cannot restore it")?;
            if let Some(identity) = response {
                stored.response.require_bound(intent, identity)?;
            } else {
                validate_enlist(kind, intent, &stored.response)?;
            }
            let mut original = OriginalPhase {
                original: PhaseOriginal::Simulated(&mut stored.original),
                intent,
                wall,
                phase,
            };
            original.check(&mut stage)?;
            if response.is_none() {
                enlist(kind, intent, &mut stored.response, None)?;
            }
            use_current(&mut stage, &mut original)
        })
    }

    mod sql_terminal_tests {
        use super::*;

        fn database() -> Result<(tempfile::TempDir, crate::store::Runtime)> {
            let directory = tempfile::tempdir()?;
            let (runtime, _, _) =
                super::super::super::admission::tests::management_fixture(directory.path())?;
            let db = crate::store::open(runtime.db())?;
            db.execute_batch("CREATE TABLE terminal_sql_probe(value INTEGER)")?;
            drop(db);
            Ok((directory, runtime))
        }

        // Rename the actual closed database after COMMIT. A wrongly admitted
        // new ordinary open would create a replacement even before binding
        // validation or the callback. A callback-only assertion misses that.
        fn remove_selection(runtime: &crate::store::Runtime) -> Result<std::path::PathBuf> {
            let preserved = runtime.db().with_extension("committed.sqlite");
            std::fs::rename(runtime.db(), &preserved)?;
            assert!(!runtime.db().exists());
            Ok(preserved)
        }

        fn committed_once(
            runtime: &crate::store::Runtime,
            preserved: &std::path::Path,
        ) -> Result<()> {
            assert!(
                !runtime.db().exists(),
                "a consumed SQL owner must refuse BEFORE open"
            );
            let db = rusqlite::Connection::open_with_flags(
                preserved,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )?;
            assert_eq!(
                db.query_row("SELECT sum(value) FROM terminal_sql_probe", [], |row| row
                    .get::<_, i64>(
                    0
                ))?,
                1
            );
            db.close().map_err(|(_, error)| error)?;
            Ok(())
        }

        #[test]
        fn runtime_sql_final_commit_closes_pending_before_new_read_or_write_open() -> Result<()> {
            for write in [false, true] {
                let (_directory, runtime) = database()?;
                let world =
                    super::super::super::simulation::World::new(if write { 619 } else { 618 });
                super::super::super::effects::scope(world, || -> Result<()> {
                    select_app_scope(&sql_runtime_scope(&runtime)?)?;
                    let mut original = FIXTURE.with(|slot| {
                        capture(
                            slot.borrow_mut().as_mut().context("SQL fixture missing")?,
                            NativeRole::AppHost,
                            runtime.app(),
                        )
                    })?;
                    let mut preserved = None;
                    let entered = Cell::new(false);
                    let result = with_pending(&mut original, |current| {
                        current.sql_commit(&runtime, |tx| {
                            tx.execute("INSERT INTO terminal_sql_probe VALUES(1)", [])?;
                            Ok(())
                        })?;
                        preserved = Some(remove_selection(&runtime)?);
                        let refused = if write {
                            current.sql_write(&runtime, |_| {
                                entered.set(true);
                                Ok(crate::store::SqlDecision::Commit(()))
                            })
                        } else {
                            current.sql_read(&runtime, |_| {
                                entered.set(true);
                                Ok(())
                            })
                        };
                        assert!(
                            refused
                                .unwrap_err()
                                .to_string()
                                .contains("commit already attempted")
                        );
                        Ok(()) // Swallowing the refused unit cannot settle it.
                    });
                    assert!(result.is_err());
                    assert!(!entered.get());
                    let sample = original.clock.sample();
                    assert!(
                        original.check_capture_sample(sample).is_err(),
                        "the same original stays refused"
                    );
                    committed_once(&runtime, preserved.as_ref().unwrap())
                })?;
            }
            Ok(())
        }

        #[test]
        fn runtime_sql_final_commit_closes_human_before_new_read_or_write_open() -> Result<()> {
            use super::super::super::management::app::{Call, Manager, Reply};
            for write in [false, true] {
                let directory = tempfile::tempdir()?;
                let (runtime, authority, _) =
                    super::super::super::admission::tests::management_fixture(directory.path())?;
                let db = crate::store::open(runtime.db())?;
                db.execute_batch("CREATE TABLE terminal_sql_probe(value INTEGER)")?;
                drop(db);
                let world =
                    super::super::super::simulation::World::new(if write { 621 } else { 620 });
                world.advance(95);
                super::super::super::effects::scope(world, || -> Result<()> {
                    select_app_scope(&sql_runtime_scope(&runtime)?)?;
                    let identity = crate::iap::Verified {
                        email: "alice@example.com".into(),
                        subject: "accounts.google.com:alice".into(),
                    };
                    let Reply::Pending { view } =
                        Manager::new(std::sync::Arc::new(runtime.clone()), authority).dispatch(
                            Call::Capture {
                                registration: "calendar".into(),
                                operation: super::super::super::management::Action::Connect,
                            },
                            &identity,
                            100,
                        )?
                    else {
                        anyhow::bail!("SQL fixture capture missing");
                    };
                    let intent = FreshIntent::management(&view, &identity)?;
                    let mut preserved = None;
                    let entered = Cell::new(false);
                    let result =
                        super::super::with_consumer(&intent, Phase::Pending, 100, |current| {
                            current.sql_commit(&runtime, |tx| {
                                tx.execute("INSERT INTO terminal_sql_probe VALUES(1)", [])?;
                                Ok(())
                            })?;
                            preserved = Some(remove_selection(&runtime)?);
                            let refused = if write {
                                current.sql_write(&runtime, |_| {
                                    entered.set(true);
                                    Ok(crate::store::SqlDecision::Commit(()))
                                })
                            } else {
                                current.sql_read(&runtime, |_| {
                                    entered.set(true);
                                    Ok(())
                                })
                            };
                            assert!(
                                refused
                                    .unwrap_err()
                                    .to_string()
                                    .contains("finalization already attempted")
                            );
                            Ok(())
                        });
                    assert!(result.is_err());
                    assert!(!entered.get());
                    assert!(
                        super::super::with_consumer(&intent, Phase::Pending, 100, |_| Ok(()))
                            .is_err()
                    );
                    committed_once(&runtime, preserved.as_ref().unwrap())
                })?;
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod backup_runtime_identity_tests {
    use super::*;
    use quote::ToTokens;

    #[test]
    fn actual_runtime_binding_refuses_missing_dead_substituted_and_rebound_identity() -> Result<()>
    {
        let directory = tempfile::tempdir()?;
        let (runtime, _, _) = crate::oauth::admission::tests::management_fixture(directory.path())?;
        let distinct = std::sync::Arc::new(runtime.clone());
        let runtime = std::sync::Arc::new(runtime);
        assert_eq!(runtime.scope(), distinct.scope());
        assert_eq!(runtime.db(), distinct.db());
        let saved = std::cell::OnceCell::new();
        assert!(check_backup_runtime_identity(&saved, &runtime).is_err());
        bind_backup_runtime_identity(&saved, &runtime)?;
        check_backup_runtime_identity(&saved, &runtime)?;
        let same = std::sync::Arc::clone(&runtime);
        check_backup_runtime_identity(&saved, &same)?;
        assert!(check_backup_runtime_identity(&saved, &distinct).is_err());
        assert!(bind_backup_runtime_identity(&saved, &distinct).is_err());
        check_backup_runtime_identity(&saved, &runtime)?;
        assert!(check_backup_runtime_identity(&saved, &distinct).is_err());
        drop(same);
        drop(runtime);
        assert!(saved.get().unwrap().upgrade().is_none());
        assert!(check_backup_runtime_identity(&saved, &distinct).is_err());
        assert!(bind_backup_runtime_identity(&saved, &distinct).is_err());
        Ok(())
    }

    fn method(source: &str, owner: &str, name: &str) -> syn::ImplItemFn {
        let parsed = syn::parse_file(source).unwrap();
        let selected = parsed
            .items
            .iter()
            .filter_map(|item| match item {
                syn::Item::Impl(item)
                    if matches!(&*item.self_ty,syn::Type::Path(p)
                if p.path.segments.last().is_some_and(|part| part.ident==owner)) =>
                {
                    Some(item)
                }
                _ => None,
            })
            .flat_map(|item| &item.items)
            .filter_map(|item| match item {
                syn::ImplItem::Fn(item) if item.sig.ident == name => Some(item.clone()),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(selected.len(), 1);
        selected[0].clone()
    }

    fn startup_binding(source: &str) -> bool {
        let actual = method(source, "NativeAppStartup", "prepare");
        let normalized = actual.block.to_token_stream().to_string();
        let bound: syn::Stmt = syn::parse_quote!(if native_initial {
            crate::oauth::native_management::bind_initial_backup_runtime(&runtime)?;
        });
        let bound = bound.to_token_stream().to_string();
        let Some(bind) = normalized.find(&bound) else {
            return false;
        };
        let Some(receiver) = normalized.find("app_receiver (& mut runtime , & providers)") else {
            return false;
        };
        let Some(host) = normalized.find("LocalServer :: bind_edge_listener") else {
            return false;
        };
        receiver < bind
            && bind < host
            && normalized.matches("bind_initial_backup_runtime").count() == 1
    }

    #[test]
    fn actual_final_startup_binds_only_after_receiver_before_host_and_cannot_first_use_bind() {
        let source = include_str!("../deployment.rs");
        assert!(startup_binding(source));
        for (old, new) in [
            (
                "bind_initial_backup_runtime(&runtime)?;",
                "Ok::<(),anyhow::Error>(())?;",
            ),
            (
                "if native_initial {\n                // app_receiver",
                "if false {\n                // app_receiver",
            ),
        ] {
            assert_eq!(source.matches(old).count(), 1);
            assert!(!startup_binding(&source.replacen(old, new, 1)));
        }
        let earlier = source.replacen("            if native_initial {\n                // app_receiver", "            if false {\n                // app_receiver",1)
            .replacen("            observed.enter(NativeStartupStep::Receiver);", "            crate::oauth::native_management::bind_initial_backup_runtime(&runtime)?;\n            observed.enter(NativeStartupStep::Receiver);",1);
        assert!(!startup_binding(&earlier));
        let endpoint = syn::parse_file(include_str!("native_management.rs"))
            .unwrap()
            .items
            .into_iter()
            .find_map(|item| match item {
                syn::Item::Fn(item) if item.sig.ident == "await_controller_backup_source" => {
                    Some(item)
                }
                _ => None,
            })
            .unwrap()
            .block
            .to_token_stream()
            .to_string();
        assert!(!endpoint.contains("bind_backup_runtime_identity"));
        assert!(!endpoint.contains("owners . refuse"));
        assert!(
            endpoint.find("check_backup_runtime_identity").unwrap()
                < endpoint.find("let requested").unwrap()
        );
        let first = endpoint.find("check_backup_runtime_identity").unwrap();
        assert!(first < endpoint.find("begin_current_stage").unwrap());
        assert!(
            endpoint.find("begin_current_stage").unwrap()
                < endpoint.find("borrow_backup_exclusion").unwrap()
        );
        assert!(
            endpoint.find("borrow_backup_exclusion").unwrap()
                < endpoint.find("source . run").unwrap()
        );
        let root = endpoint.find("AppBackupSourceAttempt").unwrap();
        assert!(endpoint.find("begin_current_stage").unwrap() < root);
        assert!(root < endpoint.find("source . check_entry").unwrap());
        assert!(root < endpoint.find("borrow_backup_exclusion").unwrap());
    }
}

#[cfg(test)]
mod backup_source_carrier_tests {
    use quote::ToTokens;

    fn normalized(value: &impl ToTokens) -> String {
        fn trim(stream: proc_macro2::TokenStream) -> proc_macro2::TokenStream {
            stream.into_iter().map(|token|match token {
                proc_macro2::TokenTree::Group(group)=>{
                    let mut inner=trim(group.stream()).into_iter().collect::<Vec<_>>();
                    if group.delimiter()!=proc_macro2::Delimiter::Parenthesis
                        && matches!(inner.last(),Some(proc_macro2::TokenTree::Punct(p)) if p.as_char()==',') {inner.pop();}
                    proc_macro2::TokenTree::Group(proc_macro2::Group::new(group.delimiter(),inner.into_iter().collect()))
                },other=>other,
            }).collect()
        }
        trim(value.to_token_stream()).to_string()
    }

    fn method(source: &str, name: &str) -> syn::ImplItemFn {
        let found=syn::parse_file(source).unwrap().items.into_iter().filter_map(|item|match item {
            syn::Item::Impl(item) if matches!(&*item.self_ty,syn::Type::Path(path) if path.path.segments.last().is_some_and(|part|part.ident=="AppBackupSourceAttempt"))=>Some(item),_=>None,
        }).flat_map(|item|item.items).filter_map(|item|match item {
            syn::ImplItem::Fn(item) if item.sig.ident==name=>Some(item),_=>None,
        }).collect::<Vec<_>>();
        assert_eq!(found.len(), 1);
        found.into_iter().next().unwrap()
    }

    fn run_guard(source: &str) -> bool {
        let actual = method(source, "run");
        let signature: syn::Signature =
            syn::parse_quote!(fn run(mut self,hold:&mut AppBackupExclusion<'_>)->Result<()>);
        let expected: syn::Block = syn::parse_quote!({
            self.stage.check_for(self.scope, NativeRole::AppHost)?;
            let Self {
                storage,
                stage,
                completed,
                ..
            } = &mut self;
            let carrier = AppBackupCarrierTail {
                completed,
                local: std::marker::PhantomData,
            };
            storage.backup_source(stage, hold, carrier)
        });
        normalized(&actual.sig) == normalized(&signature)
            && normalized(&actual.block) == normalized(&expected)
    }

    fn rewrite(source: &str, name: &str, block: syn::Block) -> String {
        let mut file = syn::parse_file(source).unwrap();
        let mut changed = 0;
        for item in &mut file.items {
            if let syn::Item::Impl(item) = item
                && matches!(&*item.self_ty,syn::Type::Path(path) if path.path.segments.last().is_some_and(|part|part.ident=="AppBackupSourceAttempt"))
            {
                for part in &mut item.items {
                    if let syn::ImplItem::Fn(part) = part
                        && part.sig.ident == name
                    {
                        part.block = block.clone();
                        changed += 1;
                    }
                }
            }
        }
        assert_eq!(changed, 1);
        file.to_token_stream().to_string()
    }

    fn entry_guard(source: &str) -> bool {
        struct Requested(Vec<syn::Expr>);
        impl<'ast> syn::visit::Visit<'ast> for Requested {
            fn visit_local(&mut self, local: &'ast syn::Local) {
                if matches!(&local.pat,syn::Pat::Ident(name) if name.ident=="requested")
                    && let Some(initial) = &local.init
                {
                    self.0.push((*initial.expr).clone());
                }
                syn::visit::visit_local(self, local);
            }
        }
        let function = syn::parse_file(source)
            .unwrap()
            .items
            .into_iter()
            .find_map(|item| match item {
                syn::Item::Fn(item) if item.sig.ident == "await_controller_backup_source" => {
                    Some(item)
                }
                _ => None,
            })
            .unwrap();
        let mut found = Requested(Vec::new());
        syn::visit::Visit::visit_block(&mut found, &function.block);
        if found.0.len() != 1 {
            return false;
        }
        let expected: syn::Expr = syn::parse_quote!(std::panic::catch_unwind(
            std::panic::AssertUnwindSafe(|| {
                let AppStorage::Participant(storage) = &mut initial.storage else {
                    anyhow::bail!("native_backup_active_app_required");
                };
                let mut role = initial.role.try_borrow_mut()?;
                let stage = role.begin_current_stage()?;
                let mut source = AppBackupSourceAttempt::capture(storage, stage, &scope);
                source.check_entry()?;
                let mut hold = owners.response_rights.borrow_backup_exclusion(&scope)?;
                source.run(&mut hold)
            })
        ));
        normalized(&found.0[0]) == normalized(&expected)
    }

    #[test]
    fn actual_app_source_carrier_is_born_before_checks_hold_birth_or_unwind_can_drop_stage() {
        let source = include_str!("native_management.rs");
        assert!(entry_guard(source));
        let file = syn::parse_file(source).unwrap();
        let function = file
            .items
            .iter()
            .find_map(|item| match item {
                syn::Item::Fn(item) if item.sig.ident == "await_controller_backup_source" => {
                    Some(item)
                }
                _ => None,
            })
            .unwrap();
        let body = normalized(&function.block);
        for (target, replacement) in [
            (
                "AppBackupSourceAttempt :: capture (storage , stage , & scope)",
                "AppBackupSourceAttempt :: capture (other , stage , & scope)",
            ),
            (
                "AppBackupSourceAttempt :: capture (storage , stage , & scope)",
                "AppBackupSourceAttempt :: capture (storage , replacement , & scope)",
            ),
            ("source . check_entry () ? ;", ""),
            ("source . run (& mut hold)", "Ok (impossible)"),
            (
                "let mut source = AppBackupSourceAttempt :: capture (storage , stage , & scope) ;",
                "",
            ),
        ] {
            assert_eq!(body.matches(target).count(), 1, "{target}");
            let replacement: syn::Block =
                syn::parse_str(&body.replacen(target, replacement, 1)).unwrap();
            let mut changed = file.clone();
            for item in &mut changed.items {
                if let syn::Item::Fn(item) = item
                    && item.sig.ident == "await_controller_backup_source"
                {
                    *item.block = replacement.clone();
                }
            }
            assert!(
                !entry_guard(&changed.to_token_stream().to_string()),
                "{target}"
            );
        }
        let root =
            "let mut source = AppBackupSourceAttempt :: capture (storage , stage , & scope) ;";
        let hold =
            "let mut hold = owners . response_rights . borrow_backup_exclusion (& scope) ? ;";
        let changed = body
            .replacen(root, "", 1)
            .replacen(hold, &format!("{hold} {root}"), 1);
        let mut changed_file = file;
        for item in &mut changed_file.items {
            if let syn::Item::Fn(item) = item
                && item.sig.ident == "await_controller_backup_source"
            {
                *item.block = syn::parse_str(&changed).unwrap();
            }
        }
        assert!(!entry_guard(&changed_file.to_token_stream().to_string()));
    }

    #[test]
    fn actual_app_source_carrier_lends_only_its_actual_stage_storage_and_completion_duty() {
        let source = include_str!("../security_epoch/native_enrollment/owner.rs");
        assert!(run_guard(source));
        let actual = normalized(&method(source, "run").block);
        for (target, replacement) in [
            (
                "self . stage . check_for (self . scope , NativeRole :: AppHost) ? ;",
                "",
            ),
            (
                "AppBackupCarrierTail { completed , local : std :: marker :: PhantomData }",
                "AppBackupCarrierTail { completed : unrelated , local : std :: marker :: PhantomData }",
            ),
            (
                "storage . backup_source (stage , hold , carrier)",
                "unrelated ()",
            ),
            (
                "storage . backup_source (stage , hold , carrier)",
                "storage . backup_source (other , hold , carrier)",
            ),
        ] {
            assert_eq!(actual.matches(target).count(), 1, "{target}");
            let block = syn::parse_str(&actual.replacen(target, replacement, 1)).unwrap();
            assert!(!run_guard(&rewrite(source, "run", block)), "{target}");
        }
        // A stale live post after the consuming root could check a completed
        // counter/original. It cannot be restored as an outer success path.
        let mut body = method(source, "run").block;
        body.stmts
            .insert(3, syn::parse_quote!(hold.check_drained()?;));
        assert!(!run_guard(&rewrite(source, "run", body)));
    }

    #[test]
    fn actual_app_source_carrier_drop_is_only_actual_stage_and_storage_poison() {
        let source = include_str!("../security_epoch/native_enrollment/owner.rs");
        let actual = method(source, "drop").block;
        let expected: syn::Block = syn::parse_quote!({
            if !self.completed {
                self.stage.refuse();
                self.storage.refuse();
            }
        });
        assert_eq!(normalized(&actual), normalized(&expected));
        let body = normalized(&actual);
        for target in ["self . stage . refuse () ;", "self . storage . refuse () ;"] {
            assert_eq!(body.matches(target).count(), 1);
            let changed: syn::Block = syn::parse_str(&body.replacen(target, "", 1)).unwrap();
            assert_ne!(normalized(&changed), normalized(&expected));
        }
    }
}

const _: () = {
    macro_rules! assert_not_impl {
        ($owner:ty,$bound:path) => {{
            trait Ambiguous<T> {
                fn check() {}
            }
            impl<T: ?Sized> Ambiguous<()> for T {}
            impl<T: ?Sized + $bound> Ambiguous<u8> for T {}
            let _ = <$owner as Ambiguous<_>>::check;
        }};
    }
    assert_not_impl!(AppBackupCarrierTail<'static>, Clone);
    assert_not_impl!(AppBackupCarrierTail<'static>, Copy);
    assert_not_impl!(AppBackupCarrierTail<'static>, Default);
    assert_not_impl!(AppBackupCarrierTail<'static>, std::fmt::Debug);
    assert_not_impl!(AppBackupCarrierTail<'static>, Send);
    assert_not_impl!(AppBackupCarrierTail<'static>, Sync);
    assert_not_impl!(AppBackupCarrierTail<'static>, std::ops::Deref);
    assert_not_impl!(AppBackupCarrierTail<'static>, std::os::fd::AsFd);
    assert_not_impl!(AppBackupCarrierTail<'static>, std::os::fd::AsRawFd);
    assert_not_impl!(AppBackupCarrierTail<'static>, std::os::fd::IntoRawFd);
    assert_not_impl!(AppBackupCarrierTail<'static>, AsRef<std::fs::File>);
    assert_not_impl!(AppBackupCarrierTail<'static>, serde::Serialize);
    assert_not_impl!(AppBackupCarrierTail<'static>, serde::Deserialize<'static>);
    assert_not_impl!(
        AppBackupTerminalCommit<
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
        >,
        Clone
    );
    assert_not_impl!(
        AppBackupTerminalCommit<
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
        >,
        Copy
    );
    assert_not_impl!(
        AppBackupTerminalCommit<
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
        >,
        Default
    );
    assert_not_impl!(
        AppBackupTerminalCommit<
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
        >,
        std::fmt::Debug
    );
    assert_not_impl!(
        AppBackupTerminalCommit<
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
        >,
        Send
    );
    assert_not_impl!(
        AppBackupTerminalCommit<
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
        >,
        Sync
    );
    assert_not_impl!(
        AppBackupTerminalCommit<
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
        >,
        std::ops::Deref
    );
    assert_not_impl!(
        AppBackupTerminalCommit<
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
        >,
        std::os::fd::AsFd
    );
    assert_not_impl!(
        AppBackupTerminalCommit<
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
        >,
        std::os::fd::AsRawFd
    );
    assert_not_impl!(
        AppBackupTerminalCommit<
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
        >,
        std::os::fd::IntoRawFd
    );
    assert_not_impl!(
        AppBackupTerminalCommit<
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
        >,
        AsRef<std::fs::File>
    );
    assert_not_impl!(
        AppBackupTerminalCommit<
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
        >,
        serde::Serialize
    );
    assert_not_impl!(
        AppBackupTerminalCommit<
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
            'static,
        >,
        serde::Deserialize<'static>
    );
};
