//! Retain actual counter authentication in its admitted connection. Each
//! request borrows that owner with its own existing original interval; no
//! admission clock, historical counter or parsed identity becomes permission.

use super::{AuthenticatedReads, ReadScope};
use crate::security_epoch::{
    credential_material::CounterMaterial,
    firestore::{self, Budget, EpochObservation, EpochReply, Names, Port, Sample},
    native_clock::{NativeAcquisition, NativeOriginalRefusal, PendingNativeNarrow},
    native_enrollment::{EnrolledRoleStage, SameEnrolledOwner},
    transport::{NativeHttp, Route},
};
use anyhow::{Result, ensure};
use day2_capabilities::{
    Digest,
    security_epoch::{
        EpochStore,
        bootstrap::{InitialBootstrapPolicy, NativeRole},
    },
};
use std::{cell::Cell, rc::Rc, time::Duration};

// This state belongs only to the genuine activated storage owner. Failed or
// interrupted cold admission cannot return to Vacant or silently reauthenticate.
pub(in crate::security_epoch) struct CounterConnectionSlot {
    state: CounterConnectionState,
}

enum CounterConnectionState {
    Vacant,
    Admitted(Box<CounterConnection>),
    Refused,
}

pub(in crate::security_epoch) struct CounterConnection {
    owner: SameEnrolledOwner,
    policy: InitialBootstrapPolicy,
    purpose: NativeRole,
    store: EpochStore,
    selection: Digest,
    http: NativeHttp,
    credential: CounterMaterial,
    valid: Rc<Cell<bool>>,
}

pub(in crate::security_epoch) struct CounterRequest<'connection> {
    connection: &'connection mut CounterConnection,
    request: CounterUseGuard,
    sample_attempt: Option<CounterSampleAttempt>,
}

struct CounterSampleAttempt {
    narrow: PendingNativeNarrow,
    child: Option<NativeAcquisition>,
    checked: bool,
}

impl CounterSampleAttempt {
    fn empty() -> Self {
        Self {
            narrow: PendingNativeNarrow::empty(),
            child: None,
            checked: false,
        }
    }
    fn refuse(&mut self) {
        self.checked = false;
        self.narrow.refuse();
        if let Some(child) = &mut self.child {
            child.refuse();
        }
    }
}

impl Drop for CounterSampleAttempt {
    fn drop(&mut self) {
        if !self.checked {
            self.refuse();
        }
    }
}

/// Negative binding plus the actual coherent-read state. This never replaces
/// the genuine CounterRequest that the fixed Source root continues to own.
pub(in crate::security_epoch) struct PendingCounterRead {
    valid: Option<Rc<Cell<bool>>>,
    original: Option<NativeOriginalRefusal>,
    read: Option<firestore::PendingEpochRead>,
    state: CounterReadState,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CounterReadState {
    Fresh,
    Entered,
    Checked,
    Transferred,
    Refused,
}

impl PendingCounterRead {
    pub(in crate::security_epoch) fn empty() -> Self {
        Self {
            valid: None,
            original: None,
            read: None,
            state: CounterReadState::Fresh,
        }
    }

    fn enter(&mut self, request: &CounterRequest<'_>) -> Result<()> {
        if self.state != CounterReadState::Fresh
            || self.valid.is_some()
            || self.original.is_some()
            || self.read.is_some()
        {
            self.refuse();
            anyhow::bail!("epoch_counter_read_attempt_spent");
        }
        self.state = CounterReadState::Entered;
        self.valid = Some(Rc::clone(&request.connection.valid));
        self.original = Some(request.request.acquisition.retained_refusal());
        Ok(())
    }

    fn require_binding(
        &mut self,
        valid: &Rc<Cell<bool>>,
        original: &NativeOriginalRefusal,
    ) -> Result<()> {
        let result = (|| {
            let captured = self
                .valid
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("epoch_counter_read_binding_missing"))?;
            ensure!(
                Rc::ptr_eq(captured, valid) && captured.get(),
                "epoch_counter_read_connection_changed_or_refused"
            );
            self.original
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("epoch_counter_read_original_missing"))?
                .require_same(original)
        })();
        if result.is_err() {
            self.refuse();
            valid.set(false);
            original.refuse();
        }
        result
    }

    fn require_request(&mut self, request: &mut CounterRequest<'_>) -> Result<()> {
        let result = self.require_binding(
            &request.connection.valid,
            &request.request.acquisition.retained_refusal(),
        );
        if result.is_err() {
            request.refuse();
        }
        result
    }

    pub(in crate::security_epoch) fn refuse(&mut self) {
        self.state = CounterReadState::Refused;
        if let Some(valid) = &self.valid {
            valid.set(false);
        }
        if let Some(original) = &self.original {
            original.refuse();
        }
        if let Some(read) = &mut self.read {
            read.refuse();
        }
    }

    pub(in crate::security_epoch) fn move_checked(&mut self) -> Result<EpochObservation> {
        if self.state != CounterReadState::Checked || self.read.is_none() {
            self.refuse();
            anyhow::bail!("epoch_counter_read_not_checked");
        }
        let result = self
            .read
            .as_mut()
            .expect("prevalidated actual retained read")
            .move_ready();
        if result.is_err() {
            self.refuse();
        }
        let observed = result?;
        self.state = CounterReadState::Transferred;
        Ok(observed)
    }
}

impl Drop for PendingCounterRead {
    fn drop(&mut self) {
        if self.state != CounterReadState::Transferred {
            self.refuse();
        }
    }
}

fn settle_counter_read_result<T>(
    requested: std::thread::Result<Result<T>>,
    posted: std::thread::Result<Result<()>>,
) -> Result<T> {
    let value = match requested {
        Err(panic) => std::panic::resume_unwind(panic),
        Ok(result) => result?,
    };
    match posted {
        Err(panic) => std::panic::resume_unwind(panic),
        Ok(result) => result?,
    };
    Ok(value)
}

/// Caller-owned partial warm request. No field reborrows another field of
/// this root, and no connection/stage/credential getter is exposed.
pub(in crate::security_epoch) struct PendingCounterRequest<'connection> {
    kind: PendingCounterRequestKind<'connection>,
}

enum PendingCounterRequestKind<'connection> {
    Admitted(Box<PendingAdmittedCounterRequest<'connection>>),
    Unavailable(Box<PendingUnavailableCounterRequest<'connection>>),
}

struct PendingAdmittedCounterRequest<'connection> {
    connection: Option<&'connection mut CounterConnection>,
    narrow: PendingNativeNarrow,
    acquisition: Option<NativeAcquisition>,
    request: Option<CounterRequest<'connection>>,
    state: CounterPreparationState,
}

struct PendingUnavailableCounterRequest<'connection> {
    slot: &'connection mut CounterConnectionState,
    narrow: PendingNativeNarrow,
    acquisition: Option<NativeAcquisition>,
    state: CounterPreparationState,
}

#[derive(PartialEq, Eq)]
enum CounterPreparationState {
    Fresh,
    Entered,
    Checked,
    Transferred,
    Refused,
}

fn settle_counter_preparation_posts(
    requested: std::thread::Result<Result<()>>,
    owner_post: std::thread::Result<Result<()>>,
    clock_post: std::thread::Result<Result<()>>,
) -> Result<()> {
    // All three have already executed while the caller still owns the fields.
    for result in [requested, owner_post, clock_post] {
        match result {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result?,
        }
    }
    Ok(())
}

impl<'connection> PendingAdmittedCounterRequest<'connection> {
    fn prepare_fields(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        policy: &InitialBootstrapPolicy,
        store: &EpochStore,
        purpose: NativeRole,
    ) -> Result<()> {
        ensure!(
            self.state == CounterPreparationState::Fresh
                && self.connection.is_some()
                && self.acquisition.is_none()
                && self.request.is_none(),
            "epoch_counter_preparation_spent"
        );
        self.state = CounterPreparationState::Entered;
        self.acquisition =
            Some(stage.narrow_io_acquisition_retained(store.max_lease_seconds, &mut self.narrow)?);
        let connection = self
            .connection
            .as_mut()
            .expect("actual admitted counter connection");
        let acquisition = self
            .acquisition
            .as_mut()
            .expect("installed actual counter child");
        ensure!(
            connection.valid.get()
                && connection.policy == *policy
                && connection.store == *store
                && connection.purpose == purpose
                && connection.selection == Digest::of(store)?,
            "epoch_counter_connection_selection_changed"
        );
        connection.owner.check(stage)?;
        stage.check_current_selection(policy, store, purpose)?;
        connection
            .credential
            .check(acquisition, store.max_lease_seconds)?;
        connection.owner.meet_current_read_view(stage, acquisition)
    }

    fn assemble_checked(&mut self) -> Result<()> {
        let assembled = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ensure!(
                self.state == CounterPreparationState::Entered
                    && self.connection.is_some()
                    && self.acquisition.is_some()
                    && self.request.is_none(),
                "epoch_counter_preparation_inputs_missing"
            );
            let valid = Rc::clone(
                &self
                    .connection
                    .as_ref()
                    .expect("prevalidated counter connection")
                    .valid,
            );
            // Match the enclosing admitted branch and validate/clone everything
            // BEFORE the first take. Only whole external-owner moves follow.
            let connection = self
                .connection
                .take()
                .expect("prevalidated actual counter connection");
            let acquisition = self
                .acquisition
                .take()
                .expect("prevalidated actual counter child");
            self.request = Some(CounterRequest {
                connection,
                request: CounterUseGuard {
                    acquisition,
                    valid,
                    completed: false,
                },
                sample_attempt: None,
            });
            self.state = CounterPreparationState::Checked;
            Ok(())
        }));
        if !matches!(&assembled, Ok(Ok(()))) {
            self.refuse();
        }
        match assembled {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }

    fn post_owner(&mut self, stage: &mut EnrolledRoleStage<'_>) -> Result<()> {
        if let Some(request) = &mut self.request {
            request.connection.owner.check(stage)
        } else {
            self.connection
                .as_mut()
                .ok_or_else(|| anyhow::anyhow!("epoch_counter_preparation_connection_missing"))?
                .owner
                .check(stage)
        }
    }

    fn post_clock(&mut self) -> Result<()> {
        if let Some(request) = &mut self.request {
            request.request.acquisition.remaining().map(|_| ())
        } else {
            self.acquisition
                .as_mut()
                .ok_or_else(|| anyhow::anyhow!("epoch_counter_preparation_child_missing"))?
                .remaining()
                .map(|_| ())
        }
    }

    fn require_checked(&mut self) -> Result<()> {
        if self.state != CounterPreparationState::Checked || self.request.is_none() {
            self.refuse();
            anyhow::bail!("epoch_counter_preparation_not_checked");
        }
        Ok(())
    }

    fn move_checked(&mut self) -> CounterRequest<'connection> {
        if self.state != CounterPreparationState::Checked || self.request.is_none() {
            self.refuse();
            panic!("prevalidated whole counter request required");
        }
        let request = self
            .request
            .take()
            .expect("prevalidated whole counter request");
        self.state = CounterPreparationState::Transferred;
        request
    }

    fn refuse(&mut self) {
        self.state = CounterPreparationState::Refused;
        self.narrow.refuse();
        if let Some(connection) = &mut self.connection {
            connection.valid.set(false);
        }
        if let Some(acquisition) = &mut self.acquisition {
            acquisition.refuse();
        }
        if let Some(request) = &mut self.request {
            request.refuse();
        }
    }
}

impl PendingUnavailableCounterRequest<'_> {
    fn prepare_fields(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        store: &EpochStore,
    ) -> Result<()> {
        ensure!(
            self.state == CounterPreparationState::Fresh && self.acquisition.is_none(),
            "epoch_counter_preparation_spent"
        );
        self.state = CounterPreparationState::Entered;
        // Preserve the original narrow-before-unavailable error order.
        self.acquisition =
            Some(stage.narrow_io_acquisition_retained(store.max_lease_seconds, &mut self.narrow)?);
        *self.slot = CounterConnectionState::Refused;
        anyhow::bail!("epoch_counter_connection_refused")
    }

    fn refuse(&mut self) {
        self.state = CounterPreparationState::Refused;
        *self.slot = CounterConnectionState::Refused;
        self.narrow.refuse();
        if let Some(acquisition) = &mut self.acquisition {
            acquisition.refuse();
        }
    }
}

impl<'connection> PendingCounterRequest<'connection> {
    pub(in crate::security_epoch) fn prepare(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        policy: &InitialBootstrapPolicy,
        store: &EpochStore,
        purpose: NativeRole,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match &mut self
            .kind
        {
            PendingCounterRequestKind::Admitted(request) => {
                request.prepare_fields(stage, policy, store, purpose)
            }
            PendingCounterRequestKind::Unavailable(request) => request.prepare_fields(stage, store),
        }));
        // The old final owner/clock checks, independently attempted after an
        // earlier refusal/unwind too. Never skip an unavailable post as Known.
        let owner_post =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.post_owner(stage)));
        let clock_post =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.post_clock()));
        if !matches!(&requested, Ok(Ok(())))
            || !matches!(&owner_post, Ok(Ok(())))
            || !matches!(&clock_post, Ok(Ok(())))
        {
            self.refuse();
        }
        settle_counter_preparation_posts(requested, owner_post, clock_post)?;
        match &mut self.kind {
            PendingCounterRequestKind::Admitted(request) => request.assemble_checked(),
            PendingCounterRequestKind::Unavailable(request) => {
                request.refuse();
                anyhow::bail!("epoch_counter_connection_refused")
            }
        }
    }

    /// Owed-post operation, never readiness or a new read grant. A whole
    /// checked request is still whole BEFORE transfer and retains its full
    /// ordinary freshness check. Both independent native posts follow even
    /// after a primary failure/unwind; the caller settles its earlier primary.
    pub(in crate::security_epoch) fn post_retained(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<()> {
        let whole =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match &mut self.kind {
                PendingCounterRequestKind::Admitted(request) => match &mut request.request {
                    Some(request) => request.check(stage),
                    None => Ok(()),
                },
                PendingCounterRequestKind::Unavailable(_) => {
                    anyhow::bail!("epoch_counter_connection_refused")
                }
            }));
        let owner_post =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.post_owner(stage)));
        let clock_post =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.post_clock()));
        if !matches!(&whole, Ok(Ok(())))
            || !matches!(&owner_post, Ok(Ok(())))
            || !matches!(&clock_post, Ok(Ok(())))
        {
            self.refuse();
        }
        settle_counter_preparation_posts(whole, owner_post, clock_post)
    }

    fn post_clock(&mut self) -> Result<()> {
        match &mut self.kind {
            PendingCounterRequestKind::Admitted(request) => request.post_clock(),
            PendingCounterRequestKind::Unavailable(request) => request
                .acquisition
                .as_mut()
                .ok_or_else(|| anyhow::anyhow!("epoch_counter_preparation_child_missing"))?
                .remaining()
                .map(|_| ()),
        }
    }

    fn post_owner(&mut self, stage: &mut EnrolledRoleStage<'_>) -> Result<()> {
        match &mut self.kind {
            PendingCounterRequestKind::Admitted(request) => request.post_owner(stage),
            PendingCounterRequestKind::Unavailable(_) => {
                anyhow::bail!("epoch_counter_connection_refused")
            }
        }
    }

    pub(in crate::security_epoch) fn require_checked(&mut self) -> Result<()> {
        match &mut self.kind {
            PendingCounterRequestKind::Admitted(request) => request.require_checked(),
            PendingCounterRequestKind::Unavailable(request) => {
                request.refuse();
                anyhow::bail!("epoch_counter_connection_refused")
            }
        }
    }

    pub(in crate::security_epoch) fn move_checked(&mut self) -> CounterRequest<'connection> {
        match &mut self.kind {
            PendingCounterRequestKind::Admitted(request) => request.move_checked(),
            PendingCounterRequestKind::Unavailable(request) => {
                request.refuse();
                panic!("unavailable counter cannot transfer");
            }
        }
    }

    pub(in crate::security_epoch) fn refuse(&mut self) {
        match &mut self.kind {
            PendingCounterRequestKind::Admitted(request) => request.refuse(),
            PendingCounterRequestKind::Unavailable(request) => request.refuse(),
        }
    }
}

impl Drop for PendingCounterRequest<'_> {
    fn drop(&mut self) {
        match &mut self.kind {
            PendingCounterRequestKind::Admitted(request)
                if request.state == CounterPreparationState::Transferred => {}
            _ => self.refuse(),
        }
    }
}

/// Negative continuation of the ACTUAL finished restored read. It owns the
/// same before-I/O acquisition and observation, never a Connection borrow,
/// copied deadline or replacement read. Only finish_restored constructs it.
/// There is no Current, credential, transport, stage or snapshot getter.
pub(in crate::security_epoch) struct CompletedRestoredCounterRead {
    request: CounterUseGuard,
    observation: RestoredEpochObservation,
    selection: Digest,
    reader: Digest,
    original: NativeOriginalRefusal,
    state: CompletedReadState,
}

#[derive(PartialEq, Eq)]
enum CompletedReadState {
    PendingFinal,
    Checking,
    FinalChecked,
    Released,
    Refused,
}

impl CompletedReadState {
    fn refuse(&mut self) {
        *self = Self::Refused;
    }

    fn begin_final(&mut self) -> Result<()> {
        if *self != Self::PendingFinal {
            self.refuse();
            anyhow::bail!("epoch_completed_counter_final_spent");
        }
        *self = Self::Checking;
        Ok(())
    }

    fn finish_final(&mut self) -> Result<()> {
        if *self != Self::Checking {
            self.refuse();
            anyhow::bail!("epoch_completed_counter_final_refused");
        }
        *self = Self::FinalChecked;
        Ok(())
    }

    fn require_release(&mut self) -> Result<()> {
        if *self != Self::FinalChecked {
            self.refuse();
            anyhow::bail!("epoch_completed_counter_final_required");
        }
        Ok(())
    }

    fn release(&mut self) -> Result<()> {
        self.require_release()?;
        *self = Self::Released;
        Ok(())
    }
}

impl CompletedRestoredCounterRead {
    pub(in crate::security_epoch) fn refuse(&mut self) {
        self.state.refuse();
        self.request.refuse();
        self.observation.refuse();
    }

    fn remaining_original(&mut self) -> Result<()> {
        let result = self.observation.remaining_completed_original(
            &self.selection,
            &self.reader,
            &mut self.request.acquisition,
        );
        if result.is_err() {
            self.refuse();
        }
        result
    }
}

impl Drop for CompletedRestoredCounterRead {
    fn drop(&mut self) {
        if self.state != CompletedReadState::Released {
            self.refuse();
        }
    }
}

struct CompletedCounterCheck<'slot, 'tail, 'stage, 'role> {
    slot: &'slot mut CounterConnectionSlot,
    tail: &'tail mut CompletedRestoredCounterRead,
    stage: &'stage mut EnrolledRoleStage<'role>,
    done: bool,
}

impl Drop for CompletedCounterCheck<'_, '_, '_, '_> {
    fn drop(&mut self) {
        if !self.done {
            self.stage.refuse_serving();
            self.tail.refuse();
            self.slot.refuse();
        }
    }
}

// Comparison/refusal of actual connection roots only. This pure leaf supplies
// no slot, native request or completion tail and has no public constructor.
fn require_completed_connection(
    completed: bool,
    retained: &Rc<Cell<bool>>,
    actual: &Rc<Cell<bool>>,
    expected_selection: &Digest,
    actual_selection: &Digest,
) -> Result<()> {
    let matches = completed
        && retained.get()
        && actual.get()
        && Rc::ptr_eq(retained, actual)
        && expected_selection == actual_selection;
    if !matches {
        retained.set(false);
        actual.set(false);
    }
    ensure!(
        matches,
        "epoch_completed_counter_connection_changed_or_refused"
    );
    Ok(())
}

/// A restored ten-record observation retains the actual request's BEFORE-IO
/// budget. Its commitment is comparison DATA; neither parsed bytes nor that
/// digest can construct a Current, native role, physical owner or new clock.
pub(in crate::security_epoch) struct RestoredEpochObservation {
    selection: Digest,
    reader: Digest,
    snapshot: Digest,
    budget: Budget,
    valid: bool,
    local: std::marker::PhantomData<Rc<()>>,
}

impl RestoredEpochObservation {
    pub(in crate::security_epoch) fn refuse(&mut self) {
        self.valid = false;
    }

    pub(in crate::security_epoch) fn snapshot_data(&self) -> &Digest {
        &self.snapshot
    }

    fn remaining_completed_original(
        &mut self,
        selection: &Digest,
        reader: &Digest,
        original: &mut NativeAcquisition,
    ) -> Result<()> {
        let result: Result<()> = (|| {
            self.require_binding(selection, reader)?;
            self.budget.remaining_native(original)?;
            Ok(())
        })();
        if result.is_err() {
            self.refuse();
        }
        result
    }

    fn remaining(
        &mut self,
        selection: &EpochStore,
        names: &firestore::RestoreWriterPeerRead,
        port: &mut impl Port,
    ) -> Result<()> {
        let result =
            (|| self.remaining_bound(&Digest::of(selection)?, &names.binding_data()?, port))();
        if result.is_err() {
            self.refuse();
        }
        result
    }

    fn remaining_bound(
        &mut self,
        selection: &Digest,
        reader: &Digest,
        port: &mut impl Port,
    ) -> Result<()> {
        let result = (|| {
            self.require_binding(selection, reader)?;
            self.budget.remaining(port)?;
            Ok(())
        })();
        if result.is_err() {
            self.refuse();
        }
        result
    }

    fn require_binding(&mut self, selection: &Digest, reader: &Digest) -> Result<()> {
        let result = (|| {
            ensure!(self.valid, "restored_epoch_observation_refused");
            ensure!(
                self.selection == *selection && self.reader == *reader,
                "restored_epoch_observation_binding_changed"
            );
            Ok(())
        })();
        if result.is_err() {
            self.refuse();
        }
        result
    }
}

// Own the actual request acquisition independently of the lexical connection
// borrow. Unfinished Drop refuses both its real original and connection gate.
struct CounterUseGuard {
    acquisition: NativeAcquisition,
    valid: Rc<Cell<bool>>,
    completed: bool,
}

impl AuthenticatedReads<'_, '_> {
    fn into_counter_connection(mut self) -> Result<CounterConnection> {
        ensure!(
            self.scope == ReadScope::Current,
            "epoch_counter_connection_purpose"
        );
        self.sample()?;
        let owner = self.stage.capture_same_owner()?;
        let selected = super::reader_selection(&self.policy, self.purpose)?;
        let credential = self.credential.admit_counter(
            &selected.workload.google_service_account,
            &mut self.acquisition,
        )?;
        // The full caller still owns the same actual role/process and its
        // admission interval. Do not publish on a tokeninfo-only success.
        self.process.check(&mut self.acquisition)?;
        self.scope
            .check_selection(self.stage, &self.policy, &self.store, self.purpose)?;
        Ok(CounterConnection {
            owner,
            policy: self.policy,
            purpose: self.purpose,
            store: self.store,
            selection: self.selection,
            http: self.http,
            credential,
            valid: Rc::new(Cell::new(true)),
        })
        // The short-lived source/Kubernetes projections and old admission
        // acquisition/process observation are dropped, not kept as warm grants.
    }
}

impl CounterConnectionSlot {
    pub(in crate::security_epoch) fn new() -> Self {
        Self {
            state: CounterConnectionState::Vacant,
        }
    }

    /// Cold setup only, before this participant enters its request loop. A
    /// missing, failed or expired connection is never admitted by `request`.
    pub(in crate::security_epoch) fn admit(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        policy: &InitialBootstrapPolicy,
        store: &EpochStore,
        purpose: NativeRole,
    ) -> Result<()> {
        // Close the slot before the first fallible stage operation, including
        // early refusal or unwind before an admission acquisition exists.
        if !matches!(&self.state, CounterConnectionState::Vacant) {
            self.refuse();
            stage.refuse_serving();
            anyhow::bail!("epoch_counter_connection_admission_already_attempted");
        }
        self.refuse();
        let mut original = stage.narrow_io_acquisition(store.max_lease_seconds)?;
        let result = (|| {
            let connection = AuthenticatedReads::acquire(policy, store, purpose, stage)?
                .into_counter_connection()?;
            stage.check_current_selection(policy, store, purpose)?;
            original.remaining()?;
            Ok(connection)
        })();
        match result {
            Ok(connection) => {
                self.state = CounterConnectionState::Admitted(Box::new(connection));
                Ok(())
            }
            Err(error) => {
                original.refuse();
                Err(error)
            }
        }
    }

    pub(in crate::security_epoch) fn request<'connection>(
        &'connection mut self,
        stage: &mut EnrolledRoleStage<'_>,
        policy: &InitialBootstrapPolicy,
        store: &EpochStore,
        purpose: NativeRole,
    ) -> Result<CounterRequest<'connection>> {
        let mut pending = self.retain_request();
        pending.prepare(stage, policy, store, purpose)?;
        pending.require_checked()?;
        Ok(pending.move_checked())
    }

    /// Capture only actual external custody before any narrowing/check. The
    /// unavailable branch owns no connection and can never authenticate one.
    pub(in crate::security_epoch) fn retain_request(&mut self) -> PendingCounterRequest<'_> {
        let kind = match &mut self.state {
            CounterConnectionState::Admitted(connection) => {
                PendingCounterRequestKind::Admitted(Box::new(PendingAdmittedCounterRequest {
                    connection: Some(connection.as_mut()),
                    narrow: PendingNativeNarrow::empty(),
                    acquisition: None,
                    request: None,
                    state: CounterPreparationState::Fresh,
                }))
            }
            slot => {
                PendingCounterRequestKind::Unavailable(Box::new(PendingUnavailableCounterRequest {
                    slot,
                    narrow: PendingNativeNarrow::empty(),
                    acquisition: None,
                    state: CounterPreparationState::Fresh,
                }))
            }
        };
        PendingCounterRequest { kind }
    }

    /// Fixed restored Controller entry. Only the actual never-attempted slot
    /// may authenticate; every warm request borrows its same admitted owner.
    /// Refused or uncertain admission is terminal, never another cold attempt.
    pub(in crate::security_epoch) fn restored_controller_request<'connection>(
        &'connection mut self,
        stage: &mut EnrolledRoleStage<'_>,
        policy: &InitialBootstrapPolicy,
        store: &EpochStore,
    ) -> Result<CounterRequest<'connection>> {
        if matches!(&self.state, CounterConnectionState::Vacant) {
            self.admit(stage, policy, store, NativeRole::EpochController)?;
        }
        self.request(stage, policy, store, NativeRole::EpochController)
    }

    pub(in crate::security_epoch) fn refuse(&mut self) {
        // Preserve the actual admitted transport/credential owner through its
        // caller's final posts and cleanup. Refusal is not client disposal.
        // The same invalid state already follows a failed CounterRequest;
        // no entry can use enum membership alone as current permission.
        match &mut self.state {
            CounterConnectionState::Admitted(connection) => connection.valid.set(false),
            CounterConnectionState::Vacant | CounterConnectionState::Refused => {
                self.state = CounterConnectionState::Refused;
            }
        }
    }

    /// Final read-only post AFTER native peer return, without re-opening a
    /// counter request or replacing its old observation. This returns no grant.
    pub(in crate::security_epoch) fn check_completed_restored(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        tail: &mut CompletedRestoredCounterRead,
    ) -> Result<()> {
        let mut attempt = CompletedCounterCheck {
            slot: self,
            tail,
            stage,
            done: false,
        };
        let requested: Result<()> = (|| {
            attempt.tail.state.begin_final()?;
            attempt
                .slot
                .completed_current(attempt.stage, attempt.tail)?;
            attempt.tail.remaining_original()
        })();
        // Both posts execute even after a binding/budget/native failure. A
        // fresh sample cannot repair the old observation's high-water/expiry.
        let checked = attempt.slot.completed_current(attempt.stage, attempt.tail);
        let budget_post = attempt.tail.remaining_original();
        requested?;
        checked?;
        budget_post?;
        attempt.tail.state.finish_final()?;
        attempt.done = true;
        Ok(())
    }

    /// Consume the negative duty only AFTER the sole genuine lexical driver
    /// has received actual native completion for this same snapshot. This is
    /// pure identity/refusal validation: no clock, I/O, reauthentication, slot
    /// promotion or permission is produced. Source controls at that driver
    /// must bind this consuming call after the actual native Result succeeds.
    pub(in crate::security_epoch) fn release_completed_restored(
        &mut self,
        mut tail: CompletedRestoredCounterRead,
        snapshot: &Digest,
    ) -> Result<()> {
        let requested: Result<()> = (|| {
            tail.state.require_release()?;
            let CounterConnectionState::Admitted(connection) = &self.state else {
                anyhow::bail!("epoch_completed_counter_slot_refused");
            };
            require_completed_connection(
                tail.request.completed,
                &tail.request.valid,
                &connection.valid,
                &tail.selection,
                &connection.selection,
            )?;
            tail.original
                .require_same(&tail.request.acquisition.retained_refusal())?;
            ensure!(
                connection.purpose == NativeRole::EpochController
                    && tail.observation.snapshot == *snapshot,
                "epoch_completed_counter_snapshot_changed"
            );
            tail.observation
                .require_binding(&tail.selection, &tail.reader)?;
            tail.state.release()?;
            Ok(())
        })();
        if requested.is_err() {
            tail.refuse();
            self.refuse();
        }
        requested
    }

    fn completed_current(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        tail: &mut CompletedRestoredCounterRead,
    ) -> Result<()> {
        let CounterConnectionState::Admitted(connection) = &mut self.state else {
            anyhow::bail!("epoch_completed_counter_slot_refused");
        };
        require_completed_connection(
            tail.request.completed,
            &tail.request.valid,
            &connection.valid,
            &tail.selection,
            &connection.selection,
        )?;
        ensure!(
            connection.purpose == NativeRole::EpochController
                && connection.selection == Digest::of(&connection.store)?,
            "epoch_completed_counter_selection_changed"
        );
        tail.original
            .require_same(&tail.request.acquisition.retained_refusal())?;
        connection.owner.check(stage)?;
        stage.check_current_selection(&connection.policy, &connection.store, connection.purpose)?;
        // Bind to the SAME actual saved original before using the retained
        // credential ceiling, then meet its shorter bound back into that stage.
        connection
            .owner
            .meet_current_read_view(stage, &mut tail.request.acquisition)?;
        connection.credential.check(
            &mut tail.request.acquisition,
            connection.store.max_lease_seconds,
        )?;
        connection
            .owner
            .meet_current_read_view(stage, &mut tail.request.acquisition)?;
        connection.owner.check(stage)?;
        tail.request.acquisition.remaining()?;
        Ok(())
    }
}

impl CounterRequest<'_> {
    fn sample(&mut self, stage: &mut EnrolledRoleStage<'_>) -> Result<Sample> {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ensure!(
                self.connection.valid.get() && !self.request.completed,
                "epoch_counter_request_refused"
            );
            self.connection.owner.check(stage)?;
            stage.check_current_selection(
                &self.connection.policy,
                &self.connection.store,
                self.connection.purpose,
            )?;
            ensure!(
                self.sample_attempt
                    .as_ref()
                    .is_none_or(|attempt| attempt.checked),
                "epoch_counter_sample_attempt_refused"
            );
            // A previous successful attempt may retire only after its whole
            // old local body succeeded. No failed/uncertain slot is cleared.
            self.sample_attempt = Some(CounterSampleAttempt::empty());
            let attempt = self
                .sample_attempt
                .as_mut()
                .expect("installed actual sample attempt");
            attempt.child = Some(stage.narrow_io_acquisition_retained(
                self.connection.store.max_lease_seconds,
                &mut attempt.narrow,
            )?);
            self.request.acquisition.join_current_view_retained(
                attempt
                    .child
                    .as_mut()
                    .expect("installed actual sample child"),
            )?;
            self.connection.credential.check(
                &mut self.request.acquisition,
                self.connection.store.max_lease_seconds,
            )?;
            self.connection
                .owner
                .meet_current_read_view(stage, &mut self.request.acquisition)?;
            self.request.acquisition.sample()?;
            self.connection.owner.check(stage)?;
            let sample = self.request.acquisition.sample()?;
            self.sample_attempt
                .as_mut()
                .expect("actual completed sample attempt")
                .checked = true;
            Ok(sample)
        }));
        if !matches!(&result, Ok(Ok(_))) {
            self.refuse();
        }
        match result {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }

    pub(in crate::security_epoch) fn check(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<()> {
        self.sample(stage).map(|_| ())
    }

    pub(in crate::security_epoch) fn read(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        selection: &EpochStore,
        names: &Names,
    ) -> Result<EpochObservation> {
        let mut pending = PendingCounterRead::empty();
        self.read_retained(stage, selection, names, &mut pending)?;
        pending.move_checked()
    }

    /// The fixed Source caller keeps this exact pending holder and actual
    /// request through its own remaining parent posts, including Err/unwind.
    pub(in crate::security_epoch) fn read_retained(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        selection: &EpochStore,
        names: &Names,
        pending: &mut PendingCounterRead,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            pending.enter(self)?;
            ensure!(
                self.connection.selection == Digest::of(selection)?
                    && names.matches_selection(selection),
                "epoch_counter_request_selection_changed"
            );
            self.check(stage)?;
            let budget = self.request.acquisition.budget()?;
            pending.read = Some(firestore::PendingEpochRead::new(budget));
            firestore::read_with_budget_retained(
                &mut CounterReadPort {
                    request: self,
                    stage,
                },
                names,
                pending
                    .read
                    .as_mut()
                    .expect("installed actual coherent read"),
            )
        }));
        let posted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.post_retained_read(stage, pending)
        }));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&posted, Ok(Ok(()))) {
            self.refuse();
            pending.refuse();
        }
        settle_counter_read_result(requested, posted)?;
        // Local completion only. It is not SourceReady, and does not bypass
        // the fixed Source root's remaining physical/frame/selection posts.
        pending.state = CounterReadState::Checked;
        Ok(())
    }

    /// The fixed initial Source selection validates the existing candidate
    /// before moving it out of its retained budget holder. Every failure,
    /// including panic, still owes the actual request/binding/old-budget post.
    pub(in crate::security_epoch) fn check_retained_initial_snapshot(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        pending: &mut PendingCounterRead,
        selection: &EpochStore,
        completion: &super::super::kernel::Request,
        activation: &Digest,
    ) -> Result<()> {
        self.retained_initial_source_selection_data(
            stage, pending, selection, completion, activation,
        )
        .map(|_| ())
    }

    /// Exactly the two public selector fields for the fixed Source Offer.
    /// They are DATA, never a Source, CREATE, reader or counter permission.
    pub(in crate::security_epoch) fn retained_initial_source_selection_data(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        pending: &mut PendingCounterRead,
        selection: &EpochStore,
        completion: &super::super::kernel::Request,
        activation: &Digest,
    ) -> Result<(day2_capabilities::security_epoch::SecurityEpoch, Digest)> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            pending.require_request(self)?;
            ensure!(
                pending.state == CounterReadState::Checked,
                "epoch_counter_read_not_checked"
            );
            self.check(stage)?;
            pending
                .read
                .as_mut()
                .ok_or_else(|| anyhow::anyhow!("epoch_counter_read_budget_missing"))?
                .check_initial_snapshot_data(selection, completion, activation)?;
            pending
                .read
                .as_mut()
                .expect("validated retained initial candidate")
                .initial_source_selection_data()
        }));
        let posted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.post_retained_read(stage, pending)
        }));
        if !matches!(&requested, Ok(Ok(_))) || !matches!(&posted, Ok(Ok(()))) {
            self.refuse();
            pending.refuse();
        }
        settle_counter_read_result(requested, posted)
    }

    pub(in crate::security_epoch) fn post_retained_read(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        pending: &mut PendingCounterRead,
    ) -> Result<()> {
        let actual = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check(stage)));
        let binding = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            pending.require_request(self)
        }));
        // Neither a refused holder nor a failed binding can skip this owed
        // sample of the SAME old budget inside the actual request envelope.
        let budget = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            pending
                .read
                .as_mut()
                .ok_or_else(|| anyhow::anyhow!("epoch_counter_read_budget_missing"))?
                .remaining_native(&mut self.request.acquisition)
                .map(|_| ())
        }));
        if !matches!(&actual, Ok(Ok(())))
            || !matches!(&binding, Ok(Ok(())))
            || !matches!(&budget, Ok(Ok(())))
        {
            self.refuse();
            pending.refuse();
        }
        settle_counter_preparation_posts(actual, binding, budget)
    }

    pub(in crate::security_epoch) fn check_observation(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        observation: &mut EpochObservation,
    ) -> Result<()> {
        let result = (|| {
            self.check(stage)?;
            let selection = self.connection.store.clone();
            observation.remaining(
                &selection,
                &mut CounterReadPort {
                    request: self,
                    stage,
                },
            )?;
            self.check(stage)
        })();
        if result.is_err() {
            self.refuse();
        }
        result
    }

    /// Read the complete restored-writer lineage on this actual admitted
    /// connection and original. No initial bootstrap request or observation is
    /// manufactured. The independent post runs even on transport/codec error.
    pub(in crate::security_epoch) fn read_restored(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        selection: &EpochStore,
        names: &firestore::RestoreWriterPeerRead,
    ) -> Result<RestoredEpochObservation> {
        let requested: Result<RestoredEpochObservation> = (|| {
            ensure!(
                self.connection.store == *selection && names.matches_selection_data(selection),
                "epoch_counter_restored_selection_changed"
            );
            self.check(stage)?;
            let mut budget = self.request.acquisition.budget()?;
            let mut port = CounterReadPort {
                request: self,
                stage,
            };
            let bytes = budget.call(
                &mut port,
                &names.endpoint_data(),
                &names.strong_body_data()?,
            )?;
            let snapshot = names.response_commitment_data(&bytes)?;
            budget.remaining_decoding(&mut port)?;
            Ok(RestoredEpochObservation {
                selection: Digest::of(selection)?,
                reader: names.binding_data()?,
                snapshot,
                budget,
                valid: true,
                local: std::marker::PhantomData,
            })
        })();
        let checked = self.check(stage);
        if requested.is_err() || checked.is_err() {
            self.refuse();
        }
        let observed = requested?;
        checked?;
        Ok(observed)
    }

    /// The caller checks its OLD observation before replacing it with a fresh
    /// read. A fresh response can never repair this original or refusal latch.
    pub(in crate::security_epoch) fn check_restored_observation(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        names: &firestore::RestoreWriterPeerRead,
        observation: &mut RestoredEpochObservation,
    ) -> Result<()> {
        let requested = (|| {
            self.check(stage)?;
            let selection = self.connection.store.clone();
            observation.remaining(
                &selection,
                names,
                &mut CounterReadPort {
                    request: self,
                    stage,
                },
            )
        })();
        let checked = self.check(stage);
        if requested.is_err() || checked.is_err() {
            observation.refuse();
            self.refuse();
        }
        requested?;
        checked
    }

    /// One fixed read-only confirmation on THIS retained request and original.
    /// It supplies no write port or owner reconstructed from reservation DATA.
    pub(in crate::security_epoch) fn confirm_restore_reservation(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        selection: &EpochStore,
        names: &firestore::RestoreConfirmationNames,
    ) -> Result<crate::security_epoch::kernel::Snapshot> {
        let requested = (|| {
            ensure!(
                self.connection.store == *selection && names.matches_selection(selection),
                "epoch_counter_restore_selection_changed"
            );
            self.check(stage)?;
            let mut budget = self.request.acquisition.budget()?;
            let mut port = CounterReadPort {
                request: self,
                stage,
            };
            let bytes = budget.call(&mut port, &names.endpoint(), &names.body()?)?;
            let observed = names.confirm(&bytes)?;
            budget.remaining_decoding(&mut port)?;
            Ok(observed.snapshot)
        })();
        // Evaluate the real postcheck even if the read, decoding or equality
        // check failed. Preserve that first failure and permanently refuse.
        let checked = self.check(stage);
        if requested.is_err() || checked.is_err() {
            self.refuse();
        }
        let snapshot = requested?;
        checked?;
        Ok(snapshot)
    }

    /// One fixed create-only root record on the genuine Controller connection.
    /// The outer fixed creator retains actual physical/lineage fencing and the
    /// SAME original; generic counter read ports still refuse every write.
    pub(in crate::security_epoch) fn create_scheduled_backup_root(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        pending: &mut crate::security_epoch::storage_authority::PendingBackupRoot,
        permit: crate::security_epoch::bootstrap::RootBirthWritePermit<'_, '_, '_>,
    ) -> Result<()> {
        let requested: Result<()> = (|| {
            permit.require_actual(self, stage, pending)?;
            ensure!(
                self.connection.purpose == NativeRole::EpochController,
                "backup_root_writer_controller_required"
            );
            self.check(stage)?;
            stage.storage()?.scheduled_backup_root_selection()?;
            let body = serde_json::to_vec(&pending.submit_birth_data(&self.connection.store)?)?;
            ensure!(body.len() <= 65_536, "backup_root_write_bound");
            self.check(stage)?;
            let authorization = self.connection.credential.authorization(
                &mut self.request.acquisition,
                self.connection.store.max_lease_seconds,
            )?;
            let timeout = self
                .request
                .acquisition
                .remaining()?
                .min(Duration::from_secs(5));
            let bytes = self.connection.http.request_with_ceiling(
                Route::ScheduledBackupRootCommit,
                &authorization,
                Some(&body),
                &mut self.request.acquisition,
                timeout,
            )?;
            pending.observe_birth_data(&bytes)
        })();
        // A real independent post is required even on request/codec error.
        // Never replace an earlier primary or infer an unapplied write.
        let checked = self.check(stage);
        if requested.is_err() || checked.is_err() {
            pending.refuse();
            self.refuse();
        }
        requested?;
        checked
    }

    /// One sealed create-only reservation on THIS native Controller connection.
    /// Local durability precedes the send; ACK and native posts are mandatory.
    /// No generic Firestore writer, retry, stored-row adoption or source grant.
    pub(in crate::security_epoch) fn create_scheduled_backup_attempt(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        pending: &mut crate::security_epoch::storage_authority::PendingBackupRoot,
        requester: &mut crate::security_epoch::native_enrollment::ScheduledBackupRequesterLoan<'_>,
        data: &crate::security_epoch::bootstrap::FrozenBackupAttemptData<'_>,
        permit: crate::security_epoch::bootstrap::RootAttemptWritePermit<'_, '_, '_>,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<()> {
            permit.require_actual(self, stage, pending, requester, data)?;
            ensure!(
                self.connection.purpose == NativeRole::EpochController,
                "backup_attempt_writer_controller_required"
            );
            self.check(stage)?;
            requester.check(stage)?;
            stage.storage()?.scheduled_backup_root_selection()?;
            let body = serde_json::to_vec(&pending.submit_attempt_data(
                &self.connection.store,
                data.intent,
                data.action,
            )?)?;
            ensure!(body.len() <= 65_536, "backup_attempt_write_bound");
            self.check(stage)?;
            requester.check(stage)?;
            let authorization = self.connection.credential.authorization(
                &mut self.request.acquisition,
                self.connection.store.max_lease_seconds,
            )?;
            let timeout = self
                .request
                .acquisition
                .remaining()?
                .min(Duration::from_secs(5));
            let bytes = self.connection.http.request_with_ceiling(
                Route::ScheduledBackupAttemptCommit,
                &authorization,
                Some(&body),
                &mut self.request.acquisition,
                timeout,
            )?;
            pending.observe_attempt_data(data.intent, data.action, &bytes)
        }));
        let counter_post =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check(stage)));
        let requester_post =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| requester.check(stage)));
        let checked = crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
            counter_post,
            requester_post,
        ]);
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&checked, Ok(Ok(()))) {
            pending.refuse();
            self.refuse();
            requester.refuse();
            stage.refuse_serving();
        }
        match requested {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(Err(error)) => Err(error),
            Ok(Ok(())) => match checked {
                Err(panic) => std::panic::resume_unwind(panic),
                Ok(result) => result,
            },
        }
    }

    /// Confirmation is part of THIS creator's one immutable root write, not a
    /// generic metadata query, source grant or recovery operation.
    pub(in crate::security_epoch) fn confirm_scheduled_backup_root_creation(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        pending: &mut crate::security_epoch::storage_authority::PendingBackupRoot,
        permit: crate::security_epoch::bootstrap::RootBirthWritePermit<'_, '_, '_>,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<()> {
            permit.require_actual(self, stage, pending)?;
            ensure!(
                self.connection.purpose == NativeRole::EpochController,
                "backup_root_reader_controller_required"
            );
            self.check(stage)?;
            stage.storage()?.scheduled_backup_root_selection()?;
            let body =
                serde_json::to_vec(&pending.begin_confirmation_data(&self.connection.store)?)?;
            ensure!(body.len() <= 65_536, "backup_root_read_bound");
            self.check(stage)?;
            let authorization = self.connection.credential.authorization(
                &mut self.request.acquisition,
                self.connection.store.max_lease_seconds,
            )?;
            let timeout = self
                .request
                .acquisition
                .remaining()?
                .min(Duration::from_secs(5));
            let bytes = self.connection.http.request_with_ceiling(
                Route::ScheduledBackupRootRead,
                &authorization,
                Some(&body),
                &mut self.request.acquisition,
                timeout,
            )?;
            pending.observe_confirmation_data(&self.connection.store, &bytes)
        }));
        let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check(stage)));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&checked, Ok(Ok(()))) {
            pending.refuse();
            self.refuse();
            stage.refuse_serving();
        }
        match requested {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(Err(error)) => Err(error),
            Ok(Ok(())) => match checked {
                Err(panic) => std::panic::resume_unwind(panic),
                Ok(result) => result,
            },
        }
    }

    pub(in crate::security_epoch) fn finish(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<()> {
        self.check(stage)?;
        self.request.completed = true;
        Ok(())
    }

    /// End the real counter borrow BEFORE peer release while retaining its
    /// actual original and OLD ten-record budget for the later final post.
    /// Moving the whole guard avoids a self-reference to the admitted slot.
    pub(in crate::security_epoch) fn finish_restored(
        mut self,
        stage: &mut EnrolledRoleStage<'_>,
        names: &firestore::RestoreWriterPeerRead,
        mut observation: RestoredEpochObservation,
    ) -> Result<CompletedRestoredCounterRead> {
        let requested: Result<(Digest, Digest, NativeOriginalRefusal)> = (|| {
            ensure!(
                self.connection.purpose == NativeRole::EpochController,
                "epoch_completed_counter_controller_required"
            );
            self.check_restored_observation(stage, names, &mut observation)?;
            let selection = self.connection.selection.clone();
            let reader = names.binding_data()?;
            let original = self.request.acquisition.retained_refusal();
            self.finish(stage)?;
            Ok((selection, reader, original))
        })();
        if requested.is_err() {
            observation.refuse();
            self.refuse();
        }
        let (selection, reader, original) = requested?;
        // No fallible operation, clock, I/O or callback after finish and before
        // moving this exact guard; no scalar reconstructs its acquisition.
        Ok(CompletedRestoredCounterRead {
            request: self.request,
            observation,
            selection,
            reader,
            original,
            state: CompletedReadState::PendingFinal,
        })
    }

    pub(in crate::security_epoch) fn refuse(&mut self) {
        self.request.refuse();
        if let Some(attempt) = &mut self.sample_attempt {
            attempt.refuse();
        }
    }

    fn post(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
        url: &str,
        body: &[u8],
        budget: &mut Budget,
        max_bytes: usize,
    ) -> Result<EpochReply> {
        let result = (|| {
            self.check(stage)?;
            ensure!(
                max_bytes == 65_536 && body.len() <= 65_536,
                "epoch_counter_request_budget"
            );
            let route = counter_read_route(url)?;
            ensure!(
                self.connection.http.matches(&route, url)?,
                "epoch_counter_request_recipient_changed"
            );
            let authorization = self.connection.credential.authorization(
                &mut self.request.acquisition,
                self.connection.store.max_lease_seconds,
            )?;
            let timeout = budget
                .remaining_native(&mut self.request.acquisition)?
                .min(Duration::from_secs(5));
            let bytes = self.connection.http.request_with_ceiling(
                route,
                &authorization,
                Some(body),
                &mut self.request.acquisition,
                timeout,
            )?;
            self.check(stage)?;
            budget.remaining_native(&mut self.request.acquisition)?;
            Ok(EpochReply {
                status: 200,
                body: bytes,
            })
        })();
        if result.is_err() {
            self.refuse();
        }
        result
    }
}

impl CounterUseGuard {
    fn refuse(&mut self) {
        self.valid.set(false);
        self.acquisition.refuse();
    }
}

impl Drop for CounterUseGuard {
    fn drop(&mut self) {
        if !self.completed {
            self.refuse();
        }
    }
}

// Route selection alone grants nothing: the caller must also match the exact
// provider/database URL owned by the genuinely admitted connection.
fn counter_read_route(url: &str) -> Result<Route<'static>> {
    if url.ends_with("/documents:batchGet") {
        Ok(Route::EpochRead)
    } else if url.ends_with("/documents:rollback") {
        Ok(Route::EpochRollback)
    } else {
        anyhow::bail!("epoch_counter_request_write_or_route_refused")
    }
}

struct CounterReadPort<'io, 'connection, 'stage, 'role> {
    request: &'io mut CounterRequest<'connection>,
    stage: &'stage mut EnrolledRoleStage<'role>,
}

// These owners cannot be reconstructed, copied, serialized, formatted or moved
// to another executor. CounterRequest additionally borrows its actual owner.
const _: () = {
    macro_rules! assert_not_impl {
        ($type:ty, $trait:path) => {{
            trait AmbiguousIfImpl<A> {
                fn check() {}
            }
            impl<T: ?Sized> AmbiguousIfImpl<()> for T {}
            impl<T: ?Sized + $trait> AmbiguousIfImpl<u8> for T {}
            let _ = <$type as AmbiguousIfImpl<_>>::check;
        }};
    }
    macro_rules! local_owner {
        ($type:ty) => {
            assert_not_impl!($type, Clone);
            assert_not_impl!($type, Copy);
            assert_not_impl!($type, Default);
            assert_not_impl!($type, std::fmt::Debug);
            assert_not_impl!($type, serde::Serialize);
            assert_not_impl!($type, serde::Deserialize<'static>);
            assert_not_impl!($type, Send);
            assert_not_impl!($type, Sync);
        };
    }
    local_owner!(CounterConnectionSlot);
    local_owner!(CounterConnection);
    local_owner!(CounterRequest<'static>);
    local_owner!(PendingCounterRead);
    local_owner!(CounterSampleAttempt);
    assert_not_impl!(CounterSampleAttempt, AsRef<NativeAcquisition>);
    assert_not_impl!(CounterSampleAttempt, std::borrow::Borrow<NativeAcquisition>);
    local_owner!(PendingCounterRequest<'static>);
    local_owner!(PendingAdmittedCounterRequest<'static>);
    local_owner!(PendingUnavailableCounterRequest<'static>);
    local_owner!(CounterUseGuard);
    local_owner!(RestoredEpochObservation);
    local_owner!(CompletedRestoredCounterRead);
    local_owner!(CompletedCounterCheck<'static, 'static, 'static, 'static>);
};

impl Port for CounterReadPort<'_, '_, '_, '_> {
    fn sample(&mut self) -> Result<Sample> {
        self.request.sample(self.stage)
    }

    fn post(
        &mut self,
        url: &str,
        body: &[u8],
        budget: &mut Budget,
        max_bytes: usize,
    ) -> Result<EpochReply> {
        let result = (|| {
            budget.remaining(self)?;
            self.request.post(self.stage, url, body, budget, max_bytes)
        })();
        if result.is_err() {
            self.refuse();
        }
        result
    }

    fn refuse(&mut self) {
        self.request.refuse();
    }
}

#[cfg(test)]
mod tests {
    use super::{CounterUseGuard, Route, counter_read_route};
    use crate::security_epoch::native_clock::NativeAcquisition;
    use day2_capabilities::Digest;
    use std::{cell::Cell, rc::Rc, time::Duration};
    use syn::parse::Parser;
    use syn::visit::Visit;

    // Clock/binding adapter tests only: these construct no native role,
    // enrolled CounterConnection, real read receipt, physical owner or Current.
    struct ObservationClock {
        domain: Digest,
        now: Duration,
    }

    impl crate::security_epoch::firestore::Port for ObservationClock {
        fn sample(&mut self) -> anyhow::Result<crate::security_epoch::firestore::Sample> {
            Ok(crate::security_epoch::firestore::Sample {
                domain: self.domain.clone(),
                elapsed: self.now,
            })
        }

        fn post(
            &mut self,
            _: &str,
            _: &[u8],
            _: &mut crate::security_epoch::firestore::Budget,
            _: usize,
        ) -> anyhow::Result<crate::security_epoch::firestore::EpochReply> {
            anyhow::bail!("observation_clock_has_no_transport")
        }

        fn refuse(&mut self) {}
    }

    fn observation_clock_fixture() -> (super::RestoredEpochObservation, ObservationClock) {
        use crate::security_epoch::firestore::{Budget, Sample};
        let domain = Digest::new(b"actual-lower-original");
        let budget = Budget::from_native_origin(
            Sample {
                domain: domain.clone(),
                elapsed: Duration::from_secs(10),
            },
            Duration::from_secs(10),
            Duration::from_secs(15),
        )
        .unwrap();
        (
            super::RestoredEpochObservation {
                selection: Digest::new(b"selected-store"),
                reader: Digest::new(b"complete-restored-reader"),
                snapshot: Digest::new(b"complete-ten-record-commitment"),
                budget,
                valid: true,
                local: std::marker::PhantomData,
            },
            ObservationClock {
                domain,
                now: Duration::from_secs(10),
            },
        )
    }

    #[test]
    fn restored_observation_keeps_before_io_origin_and_permanent_clock_refusal() {
        let (mut observed, mut port) = observation_clock_fixture();
        let selection = observed.selection.clone();
        let reader = observed.reader.clone();
        port.now = Duration::from_secs(14); // Delivery consumed four seconds.
        observed
            .remaining_bound(&selection, &reader, &mut port)
            .unwrap();
        assert_eq!(
            observed.snapshot_data(),
            &Digest::new(b"complete-ten-record-commitment")
        );
        port.now = Duration::from_secs(15); // Equality is refusal, not a new lease.
        assert!(
            observed
                .remaining_bound(&selection, &reader, &mut port)
                .is_err()
        );
        port.now = Duration::from_secs(14);
        assert!(
            observed
                .remaining_bound(&selection, &reader, &mut port)
                .is_err()
        );
    }

    #[test]
    fn restored_observation_replay_matches_independent_binding_clock_model() {
        // Independent model retains its own scalar original/deadline/highwater
        // and latch. It never reads the production Budget or validity fields.
        for seed in 0..32_u64 {
            let (mut observed, mut port) = observation_clock_fixture();
            let selection = Digest::new(b"selected-store");
            let reader = Digest::new(b"complete-restored-reader");
            let mut valid = true;
            let mut highwater = 10_u64;
            for step in 0..12_u64 {
                let event = (seed.wrapping_mul(7) + step.wrapping_mul(11)) % 9;
                let time = match event {
                    0 => 9,
                    1 => 15,
                    2 => 16,
                    _ => 10 + step % 5,
                };
                let selected = if event == 3 {
                    Digest::new(b"foreign-store")
                } else {
                    selection.clone()
                };
                let names = if event == 4 {
                    Digest::new(b"same-selectors-different-activation")
                } else {
                    reader.clone()
                };
                let domain = if event == 5 {
                    Digest::new(b"foreign-original")
                } else {
                    Digest::new(b"actual-lower-original")
                };
                let expected = valid
                    && event != 3
                    && event != 4
                    && event != 5
                    && time >= highwater
                    && time < 15;
                if expected {
                    highwater = time;
                } else {
                    valid = false;
                }
                port.now = Duration::from_secs(time);
                port.domain = domain;
                let actual = observed
                    .remaining_bound(&selected, &names, &mut port)
                    .is_ok();
                assert_eq!(actual, expected, "seed={seed}, step={step}, event={event}");
            }
        }
    }

    #[test]
    fn completed_connection_comparison_twice_replays_independent_negative_root_histories() {
        // Pure comparison/latch leaf only. No admitted connection, genuine
        // completion tail, enrolled role, physical owner or Current exists.
        for seed in 0..32_u64 {
            let mut replays = Vec::new();
            for _ in 0..2 {
                let roots = [Rc::new(Cell::new(true)), Rc::new(Cell::new(true))];
                let selection = Digest::new(b"actual-completed-selection");
                let mut model = [true, true];
                let mut trace = Vec::new();
                for step in 0..12_u64 {
                    let event = (seed.wrapping_mul(5) + step.wrapping_mul(11)) % 7;
                    let selected = usize::from(event == 2);
                    let completed = event != 0;
                    let selected_digest = if event == 1 {
                        Digest::new(b"foreign-selection")
                    } else {
                        selection.clone()
                    };
                    if event == 3 {
                        roots[0].set(false);
                        model[0] = false;
                    }
                    if event == 4 {
                        roots[selected].set(false);
                        model[selected] = false;
                    }
                    let expected =
                        completed && model[0] && model[selected] && selected == 0 && event != 1;
                    if !expected {
                        model[0] = false;
                        model[selected] = false;
                    }
                    let actual = super::require_completed_connection(
                        completed,
                        &roots[0],
                        &roots[selected],
                        &selection,
                        &selected_digest,
                    )
                    .is_ok();
                    assert_eq!(actual, expected, "seed={seed}, step={step}, event={event}");
                    assert_eq!([roots[0].get(), roots[1].get()], model);
                    trace.push((actual, [roots[0].get(), roots[1].get()]));
                }
                replays.push(trace);
            }
            assert_eq!(replays[0], replays[1]);
        }
    }

    #[test]
    fn completed_observation_retains_its_old_budget_despite_replacement_clock_attempts() {
        // Real lower native-clock/Budget adapters, not a completed owner or
        // stage. Fresh fixture clocks deliberately cannot renew the OLD read.
        for seed in 0..32_u64 {
            let mut replays = Vec::new();
            for _ in 0..2 {
                let (mut observed, _) = observation_clock_fixture();
                let selected = Digest::new(b"selected-store");
                let reader = Digest::new(b"complete-restored-reader");
                let mut valid = true;
                let mut latest = 10_u64;
                let mut trace = Vec::new();
                for step in 0..12_u64 {
                    let event = (seed.wrapping_mul(7) + step.wrapping_mul(11)) % 9;
                    let now = match event {
                        0 => 9,
                        1 => 15,
                        2 => 16,
                        _ => 10 + step % 5,
                    };
                    let selection = if event == 3 {
                        Digest::new(b"foreign-store")
                    } else {
                        selected.clone()
                    };
                    let names = if event == 4 {
                        Digest::new(b"foreign-reader")
                    } else {
                        reader.clone()
                    };
                    let domain = if event == 5 {
                        Digest::new(b"foreign-original")
                    } else {
                        Digest::new(b"actual-lower-original")
                    };
                    // A new test clock would otherwise have its own five
                    // seconds from now. Only the retained observation's old
                    // domain/high-water/15s deadline is the model's oracle.
                    let mut clock = NativeAcquisition::fixture(
                        domain,
                        std::process::id(),
                        Duration::from_secs(now),
                        Duration::from_secs(5),
                    );
                    if event == 6 {
                        clock.refuse();
                    }
                    let expected = valid
                        && event != 3
                        && event != 4
                        && event != 5
                        && event != 6
                        && now >= latest
                        && now < 15;
                    if expected {
                        latest = now;
                    } else {
                        valid = false;
                    }
                    let actual = observed
                        .remaining_completed_original(&selection, &names, &mut clock)
                        .is_ok();
                    assert_eq!(actual, expected, "seed={seed}, step={step}, event={event}");
                    trace.push(actual);
                }
                replays.push(trace);
            }
            assert_eq!(replays[0], replays[1]);
        }
    }

    #[test]
    fn completed_read_lifecycle_twice_replays_an_independent_one_way_model() {
        use super::CompletedReadState as State;
        for seed in 0..32_u64 {
            let mut replays = Vec::new();
            for _ in 0..2 {
                let mut state = State::PendingFinal;
                let mut model = 0_u8; // pending, checking, checked, released, refused
                let mut trace = Vec::new();
                for step in 0..12_u64 {
                    let action = if seed % 2 == 0 && step < 3 {
                        step
                    } else {
                        (seed * 3 + step * 7) % 5
                    };
                    let expected = match action {
                        0 if model == 0 => {
                            model = 1;
                            true
                        }
                        1 if model == 1 => {
                            model = 2;
                            true
                        }
                        2 if model == 2 => {
                            model = 3;
                            true
                        }
                        3 if model == 2 => true,
                        4 => {
                            model = 4;
                            true
                        }
                        _ => {
                            model = 4;
                            false
                        }
                    };
                    let actual = match action {
                        0 => state.begin_final().is_ok(),
                        1 => state.finish_final().is_ok(),
                        2 => state.release().is_ok(),
                        3 => state.require_release().is_ok(),
                        _ => {
                            state.refuse();
                            true
                        }
                    };
                    assert_eq!(
                        actual, expected,
                        "seed={seed}, step={step}, action={action}"
                    );
                    let observed = match state {
                        State::PendingFinal => 0,
                        State::Checking => 1,
                        State::FinalChecked => 2,
                        State::Released => 3,
                        State::Refused => 4,
                    };
                    assert_eq!(observed, model);
                    trace.push((actual, observed));
                }
                replays.push(trace);
            }
            assert_eq!(replays[0], replays[1]);
        }
    }

    // Finite source comparison for these closed bodies, not a macro resolver.
    // Preserve tuple grouping/commas; ignore only formatter-optional commas in
    // call/macro/struct lists and punctuation's token-string spacing.
    fn completed_tokens(stream: proc_macro2::TokenStream) -> String {
        fn normalize_punctuation(tokens: Vec<proc_macro2::TokenTree>) -> proc_macro2::TokenStream {
            use proc_macro2::{Punct, Spacing, TokenTree};
            // Preserve actual compound operators. Only an operator's boundary
            // spacing may differ between source macro tokens and typed syn:
            // `==&value` is `==` then `&`, but `&&` is NEVER two references.
            const OPERATORS: &[&str] = &[
                "<<=", ">>=", "...", "..=", "::", "->", "=>", "==", "!=", ">=", "<=", "&&", "||",
                "<<", ">>", "+=", "-=", "*=", "/=", "%=", "^=", "&=", "|=", "..",
            ];
            let mut output = Vec::new();
            let mut index = 0;
            while index < tokens.len() {
                let TokenTree::Punct(first) = &tokens[index] else {
                    output.push(tokens[index].clone());
                    index += 1;
                    continue;
                };
                let mut end = index + 1;
                let mut previous = first;
                while previous.spacing() == Spacing::Joint {
                    let Some(TokenTree::Punct(next)) = tokens.get(end) else {
                        break;
                    };
                    previous = next;
                    end += 1;
                }
                let mut at = index;
                while at < end {
                    let available: String = tokens[at..end]
                        .iter()
                        .map(|token| {
                            let TokenTree::Punct(p) = token else {
                                unreachable!();
                            };
                            p.as_char()
                        })
                        .collect();
                    let length = OPERATORS
                        .iter()
                        .find(|op| available.starts_with(**op))
                        .map_or(1, |op| op.len());
                    for offset in 0..length {
                        let TokenTree::Punct(p) = &tokens[at + offset] else {
                            unreachable!();
                        };
                        let spacing = if offset + 1 < length {
                            Spacing::Joint
                        } else if at + offset + 1 == end {
                            p.spacing()
                        } else {
                            Spacing::Alone
                        };
                        output.push(TokenTree::Punct(Punct::new(p.as_char(), spacing)));
                    }
                    at += length;
                }
                index = end;
            }
            output.into_iter().collect()
        }
        fn normalize(stream: proc_macro2::TokenStream) -> proc_macro2::TokenStream {
            use proc_macro2::{Delimiter, Group, TokenTree};
            let mut output = Vec::new();
            for token in stream {
                match token {
                    TokenTree::Group(group) => {
                        let optional = matches!(output.last(),Some(TokenTree::Ident(name))
                            if !["let","return","if","else","while","for","match"].contains(&name.to_string().as_str()))
                            || matches!(output.last(),Some(TokenTree::Punct(p)) if matches!(p.as_char(),'!'|'>'));
                        let mut inner: Vec<_> = normalize(group.stream()).into_iter().collect();
                        if optional
                            && matches!(
                                group.delimiter(),
                                Delimiter::Parenthesis | Delimiter::Brace
                            )
                            && matches!(inner.last(),Some(TokenTree::Punct(p)) if p.as_char()==',')
                        {
                            inner.pop();
                        }
                        output.push(TokenTree::Group(Group::new(
                            group.delimiter(),
                            inner.into_iter().collect(),
                        )));
                    }
                    other => output.push(other),
                }
            }
            normalize_punctuation(output)
        }
        normalize(stream).to_string()
    }

    fn parsed_completed_body(source: &str, owner: &str, name: &str) -> syn::Block {
        let file = syn::parse_file(source).unwrap();
        let mut bodies=file.items.into_iter().filter_map(|item| {
            let syn::Item::Impl(item)=item else {return None;};
            if !matches!(&*item.self_ty,syn::Type::Path(path) if path.path.segments.len()==1 && path.path.segments[0].ident==owner) {return None;}
            item.items.into_iter().find_map(|item|match item {
                syn::ImplItem::Fn(method) if method.sig.ident==name=>Some(method.block),_=>None,
            })
        });
        let result = bodies.next().expect("actual unique closed method");
        assert!(bodies.next().is_none());
        result
    }

    fn completed_body(owner: &str, name: &str) -> syn::Block {
        parsed_completed_body(include_str!("connection.rs"), owner, name)
    }

    fn same_completed_body(actual: &syn::Block, expected: &str) -> bool {
        use quote::ToTokens as _;
        let expected: syn::Block = syn::parse_str(expected).unwrap();
        completed_tokens(actual.to_token_stream()) == completed_tokens(expected.to_token_stream())
    }

    #[test]
    fn completed_body_comparison_keeps_tuple_arguments_and_arity() {
        let normal = |s: &str| completed_tokens(s.parse().unwrap());
        assert_eq!(normal("call(stage,)"), normal("call(stage)"));
        assert_ne!(normal("(stage,)"), normal("(stage)"));
        assert_ne!(normal("let (stage,)=value;"), normal("let (stage)=value;"));
        assert_ne!(normal("return (stage,);"), normal("return (stage);"));
        assert_ne!(normal("call(stage,reader)"), normal("call((stage,reader))"));
        assert_ne!(normal("call(actual)"), normal("call(foreign)"));
        assert_ne!(normal("a && b"), normal("a & &b"));
        assert_ne!(normal("a || b"), normal("a | |x| b"));
        assert_eq!(
            normal("ensure!(actual==&value)"),
            normal("ensure!(actual == &value)")
        );
    }

    #[test]
    fn restored_counter_factory_authenticates_only_the_real_never_attempted_slot() {
        let actual = completed_body("CounterConnectionSlot", "restored_controller_request");
        let expected = r#"{
            if matches!(&self.state,CounterConnectionState::Vacant) {
                self.admit(stage,policy,store,NativeRole::EpochController)?;
            }
            self.request(stage,policy,store,NativeRole::EpochController)
        }"#;
        assert!(same_completed_body(&actual, expected));
        use quote::ToTokens as _;
        let rendered = actual.to_token_stream().to_string();
        for (from, to) in [
            (
                "CounterConnectionState :: Vacant",
                "CounterConnectionState::Refused",
            ),
            (
                "self . admit (stage , policy , store , NativeRole :: EpochController)",
                "unrelated()",
            ),
            (
                "self . request (stage , policy , store , NativeRole :: EpochController)",
                "Ok(forged)",
            ),
        ] {
            assert_eq!(rendered.matches(from).count(), 1);
            let changed: syn::Block = syn::parse_str(&rendered.replacen(from, to, 1)).unwrap();
            assert!(
                !same_completed_body(&changed, expected),
                "fixed cold/warm cut {from}"
            );
        }
        let changed: syn::Block = syn::parse_quote!({
            if !matches!(&self.state, CounterConnectionState::Admitted(_)) {
                self.admit(stage, policy, store, NativeRole::EpochController)?;
            }
            self.request(stage, policy, store, NativeRole::EpochController)
        });
        assert!(
            !same_completed_body(&changed, expected),
            "no failed-admission fallback"
        );
    }

    #[test]
    fn actual_restored_finish_moves_the_same_guard_and_old_observation_without_a_new_clock() {
        let actual = completed_body("CounterRequest", "finish_restored");
        let expected = r#"{
            let requested:Result<(Digest,Digest,NativeOriginalRefusal)>=(|| {
                ensure!(self.connection.purpose==NativeRole::EpochController,"epoch_completed_counter_controller_required");
                self.check_restored_observation(stage,names,&mut observation)?;
                let selection=self.connection.selection.clone();
                let reader=names.binding_data()?;
                let original=self.request.acquisition.retained_refusal();
                self.finish(stage)?;
                Ok((selection,reader,original))
            })();
            if requested.is_err() {observation.refuse();self.refuse();}
            let (selection,reader,original)=requested?;
            Ok(CompletedRestoredCounterRead {request:self.request,observation,selection,reader,original,state:CompletedReadState::PendingFinal})
        }"#;
        assert!(same_completed_body(&actual, expected));
        use quote::ToTokens as _;
        let rendered = actual.to_token_stream().to_string();
        for (from, to) in [
            (
                "self . check_restored_observation (stage , names , & mut observation)",
                "self.check(stage)",
            ),
            ("self . finish (stage)", "unrelated()"),
            ("request : self . request", "request:forged"),
            (
                "CompletedReadState :: PendingFinal",
                "CompletedReadState::Released",
            ),
            ("observation . refuse () ; self . refuse ()", "unrelated()"),
        ] {
            assert_eq!(rendered.matches(from).count(), 1);
            let changed: syn::Block = syn::parse_str(&rendered.replacen(from, to, 1)).unwrap();
            assert!(
                !same_completed_body(&changed, expected),
                "closed finish cut {from}"
            );
        }
    }

    #[test]
    fn actual_completed_post_arms_before_work_keeps_both_independent_posts_and_error_priority() {
        let actual = completed_body("CounterConnectionSlot", "check_completed_restored");
        let expected = r#"{
            let mut attempt=CompletedCounterCheck {slot:self,tail,stage,done:false};
            let requested:Result<()>=(|| {
                attempt.tail.state.begin_final()?;
                attempt.slot.completed_current(attempt.stage,attempt.tail)?;
                attempt.tail.remaining_original()
            })();
            let checked=attempt.slot.completed_current(attempt.stage,attempt.tail);
            let budget_post=attempt.tail.remaining_original();
            requested?;
            checked?;
            budget_post?;
            attempt.tail.state.finish_final()?;
            attempt.done=true;
            Ok(())
        }"#;
        assert!(same_completed_body(&actual, expected));
        for cut in 0..actual.stmts.len() - 1 {
            let mut omitted = actual.clone();
            omitted.stmts.remove(cut);
            assert!(!same_completed_body(&omitted, expected), "post cut {cut}");
        }
        let mut conditional = actual.clone();
        conditional.stmts[2] = syn::parse_quote!(let checked=if requested.is_ok() {attempt.slot.completed_current(attempt.stage,attempt.tail)} else {Ok(())};);
        assert!(!same_completed_body(&conditional, expected));
        let mut priority = actual.clone();
        priority.stmts.swap(4, 5);
        assert!(!same_completed_body(&priority, expected));
        let mut premature = actual.clone();
        premature.stmts.swap(7, 4);
        assert!(!same_completed_body(&premature, expected));
    }

    #[test]
    fn actual_completed_owner_guard_meets_only_the_old_acquisition_and_rechecks_credential_ceiling()
    {
        let actual = completed_body("CounterConnectionSlot", "completed_current");
        let expected = r#"{
            let CounterConnectionState::Admitted(connection)=&mut self.state else {anyhow::bail!("epoch_completed_counter_slot_refused");};
            require_completed_connection(tail.request.completed,&tail.request.valid,&connection.valid,&tail.selection,&connection.selection)?;
            ensure!(connection.purpose==NativeRole::EpochController && connection.selection==Digest::of(&connection.store)?,"epoch_completed_counter_selection_changed");
            tail.original.require_same(&tail.request.acquisition.retained_refusal())?;
            connection.owner.check(stage)?;
            stage.check_current_selection(&connection.policy,&connection.store,connection.purpose)?;
            connection.owner.meet_current_read_view(stage,&mut tail.request.acquisition)?;
            connection.credential.check(&mut tail.request.acquisition,connection.store.max_lease_seconds)?;
            connection.owner.meet_current_read_view(stage,&mut tail.request.acquisition)?;
            connection.owner.check(stage)?;
            tail.request.acquisition.remaining()?;
            Ok(())
        }"#;
        assert!(same_completed_body(&actual, expected));
        for cut in 0..actual.stmts.len() - 1 {
            let mut omitted = actual.clone();
            omitted.stmts.remove(cut);
            assert!(
                !same_completed_body(&omitted, expected),
                "old-acquisition cut {cut}"
            );
        }
        let mut wrong_stage = actual.clone();
        wrong_stage.stmts[6] = syn::parse_quote!(connection.owner.meet_current_read_view(foreign,&mut tail.request.acquisition)?;);
        assert!(!same_completed_body(&wrong_stage, expected));
        let mut swapped = actual.clone();
        swapped.stmts.swap(7, 8);
        assert!(!same_completed_body(&swapped, expected));
        let calls = method_calls(
            include_str!("connection.rs"),
            "CounterConnectionSlot",
            "completed_current",
        );
        for denied in [
            "request",
            "read",
            "read_restored",
            "admit",
            "acquire",
            "narrow_io_acquisition",
            "begin",
            "budget",
            "post",
            "authorization",
        ] {
            assert!(
                !calls.iter().any(|call| call == denied),
                "no new authority: {denied}"
            );
        }
    }

    #[test]
    fn actual_completed_disposal_consumes_only_final_checked_same_snapshot_without_any_clock() {
        let actual = completed_body("CounterConnectionSlot", "release_completed_restored");
        let expected = r#"{
            let requested:Result<()>=(|| {
                tail.state.require_release()?;
                let CounterConnectionState::Admitted(connection)=&self.state else {anyhow::bail!("epoch_completed_counter_slot_refused");};
                require_completed_connection(tail.request.completed,&tail.request.valid,&connection.valid,&tail.selection,&connection.selection)?;
                tail.original.require_same(&tail.request.acquisition.retained_refusal())?;
                ensure!(connection.purpose==NativeRole::EpochController && tail.observation.snapshot==*snapshot,"epoch_completed_counter_snapshot_changed");
                tail.observation.require_binding(&tail.selection,&tail.reader)?;
                tail.state.release()?;
                Ok(())
            })();
            if requested.is_err() {tail.refuse();self.refuse();}
            requested
        }"#;
        assert!(same_completed_body(&actual, expected));
        use quote::ToTokens as _;
        let rendered = actual.to_token_stream().to_string();
        for (from, to) in [
            ("tail . state . require_release ()", "unrelated()"),
            ("tail . observation . snapshot == * snapshot", "true"),
            (
                "tail . observation . require_binding (& tail . selection , & tail . reader)",
                "unrelated()",
            ),
            ("tail . state . release ()", "unrelated()"),
            ("tail . refuse () ; self . refuse ()", "unrelated()"),
        ] {
            assert_eq!(rendered.matches(from).count(), 1);
            let changed: syn::Block = syn::parse_str(&rendered.replacen(from, to, 1)).unwrap();
            assert!(
                !same_completed_body(&changed, expected),
                "disposal cut {from}"
            );
        }
        let calls = method_calls(
            include_str!("connection.rs"),
            "CounterConnectionSlot",
            "release_completed_restored",
        );
        for denied in [
            "sample",
            "check",
            "remaining",
            "remaining_native",
            "begin",
            "request",
            "admit",
            "read",
            "read_restored",
            "post",
            "authorization",
        ] {
            assert!(
                !calls.iter().any(|call| call == denied),
                "disposal is negative only: {denied}"
            );
        }
    }

    #[test]
    fn actual_completed_token_and_check_scope_keep_drop_refusal_until_consuming_release() {
        let actual = completed_body("CompletedRestoredCounterRead", "drop");
        assert!(same_completed_body(
            &actual,
            "{if self.state != CompletedReadState::Released {self.refuse();}}"
        ));
        let mut lost = actual.clone();
        lost.stmts.clear();
        assert!(!same_completed_body(
            &lost,
            "{if self.state != CompletedReadState::Released {self.refuse();}}"
        ));
        let actual = completed_body("CompletedCounterCheck", "drop");
        let expected =
            "{if !self.done {self.stage.refuse_serving();self.tail.refuse();self.slot.refuse();}}";
        assert!(same_completed_body(&actual, expected));
        let syn::Stmt::Expr(syn::Expr::If(branch), _) = &actual.stmts[0] else {
            panic!("actual armed drop");
        };
        for cut in 0..3 {
            let mut changed = actual.clone();
            let syn::Stmt::Expr(syn::Expr::If(changed_branch), _) = &mut changed.stmts[0] else {
                unreachable!();
            };
            changed_branch.then_branch.stmts.remove(cut);
            assert!(!same_completed_body(&changed, expected));
        }
        assert_eq!(branch.then_branch.stmts.len(), 3);
    }

    fn completed_factories(source: &str) -> Vec<(Option<String>, Option<String>)> {
        #[derive(Default)]
        struct Factories {
            owner: Option<String>,
            method: Option<String>,
            found: Vec<(Option<String>, Option<String>)>,
        }
        impl<'ast> Visit<'ast> for Factories {
            fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
                if item.attrs.iter().any(|a|matches!(&a.meta,syn::Meta::List(meta) if meta.path.is_ident("cfg") && meta.tokens.to_string()=="test")) {return;}
                syn::visit::visit_item_mod(self, item);
            }
            fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
                let old = self.owner.clone();
                self.owner = match &*item.self_ty {
                    syn::Type::Path(path) if path.path.segments.len() == 1 => {
                        Some(path.path.segments[0].ident.to_string())
                    }
                    _ => None,
                };
                syn::visit::visit_item_impl(self, item);
                self.owner = old;
            }
            fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
                let old = self.method.replace(item.sig.ident.to_string());
                syn::visit::visit_impl_item_fn(self, item);
                self.method = old;
            }
            fn visit_expr_struct(&mut self, item: &'ast syn::ExprStruct) {
                if item.path.segments.last().is_some_and(|part| {
                    part.ident == "CompletedRestoredCounterRead"
                        || part.ident == "Self"
                            && self.owner.as_deref() == Some("CompletedRestoredCounterRead")
                }) {
                    self.found.push((self.owner.clone(), self.method.clone()));
                }
                syn::visit::visit_expr_struct(self, item);
            }
        }
        let mut found = Factories::default();
        found.visit_file(&syn::parse_file(source).unwrap());
        found.found
    }

    #[test]
    fn completed_tail_has_only_the_actual_consuming_finish_factory_and_no_part_adoption() {
        let source = include_str!("connection.rs");
        let expected = vec![(
            Some("CounterRequest".to_owned()),
            Some("finish_restored".to_owned()),
        )];
        assert_eq!(completed_factories(source), expected);
        for counterfeit in [
            "fn counterfeit(request:Untrusted,observation:Untrusted,selection:Untrusted,reader:Untrusted)->Untrusted {CompletedRestoredCounterRead {request,observation,selection,reader,state:CompletedReadState::PendingFinal}}",
            "impl CompletedRestoredCounterRead {fn counterfeit(request:Untrusted,observation:Untrusted,selection:Untrusted,reader:Untrusted)->Self {Self {request,observation,selection,reader,state:CompletedReadState::PendingFinal}}}",
        ] {
            assert_ne!(
                completed_factories(&format!("{source}\n{counterfeit}")),
                expected
            );
        }
    }

    fn restored_read_post_order(source: &str) -> bool {
        fn is_error_call(value: &syn::Expr, name: &str) -> bool {
            matches!(value,syn::Expr::MethodCall(c) if c.method=="is_err" && c.args.is_empty()
                && matches!(&*c.receiver,syn::Expr::Path(p) if p.path.is_ident(name)))
        }
        let file = syn::parse_file(source).unwrap();
        let function = file.items.iter().find_map(|item| match item {
            syn::Item::Impl(item) if matches!(&*item.self_ty,syn::Type::Path(p) if p.path.segments.last().is_some_and(|s|s.ident=="CounterRequest")) => item.items.iter().find_map(|item| match item {
                syn::ImplItem::Fn(method) if method.sig.ident=="read_restored" => Some(method), _=>None,
            }), _=>None,
        }).unwrap();
        let statements = &function.block.stmts;
        matches!(statements.first(),Some(syn::Stmt::Local(local))
            if matches!(&local.pat,syn::Pat::Type(typed)
                if matches!(&*typed.pat,syn::Pat::Ident(p) if p.ident=="requested")))
            && matches!(statements.get(1),Some(syn::Stmt::Local(local)) if matches!(&local.pat,syn::Pat::Ident(p) if p.ident=="checked") && local.init.as_ref().is_some_and(|i|matches!(&*i.expr,syn::Expr::MethodCall(c) if c.method=="check")))
            && matches!(statements.get(2),Some(syn::Stmt::Expr(syn::Expr::If(branch),_))
                if matches!(&*branch.cond,syn::Expr::Binary(e) if matches!(e.op,syn::BinOp::Or(_))
                    && is_error_call(&e.left,"requested") && is_error_call(&e.right,"checked"))
                && branch.else_branch.is_none() && branch.then_branch.stmts.len()==1
                && matches!(branch.then_branch.stmts.first(),Some(syn::Stmt::Expr(syn::Expr::MethodCall(c),Some(_)))
                    if c.method=="refuse" && c.args.is_empty() && matches!(&*c.receiver,syn::Expr::Path(p) if p.path.is_ident("self"))))
            && matches!(statements.get(3),Some(syn::Stmt::Local(local)) if matches!(&local.pat,syn::Pat::Ident(p) if p.ident=="observed") && local.init.as_ref().is_some_and(|i|matches!(&*i.expr,syn::Expr::Try(t) if matches!(&*t.expr,syn::Expr::Path(p) if p.path.is_ident("requested")))))
            && matches!(statements.get(4),Some(syn::Stmt::Expr(syn::Expr::Try(t),Some(_))) if matches!(&*t.expr,syn::Expr::Path(p) if p.path.is_ident("checked")))
    }

    #[test]
    fn actual_restored_reader_captures_original_before_io_and_posts_even_after_error() {
        let source = include_str!("connection.rs");
        let calls = method_calls(source, "CounterRequest", "read_restored");
        for required in [
            "budget",
            "call",
            "response_commitment_data",
            "remaining_decoding",
            "binding_data",
        ] {
            assert_eq!(
                calls.iter().filter(|call| *call == required).count(),
                1,
                "{required}"
            );
        }
        assert_eq!(calls.iter().filter(|call| *call == "check").count(), 2);
        for denied in ["begin", "acquire", "finish", "read", "commit", "rollback"] {
            assert!(!calls.iter().any(|call| call == denied), "{denied}");
        }
        let position = |name: &str| calls.iter().position(|call| call == name).unwrap();
        assert!(position("budget") < position("call"));
        assert!(position("call") < position("response_commitment_data"));
        assert!(position("response_commitment_data") < position("remaining_decoding"));
        assert!(restored_read_post_order(source));
        // Exact production target, not a copy of the helper or a fixture string.
        let prefix = source
            .split_once("    pub(in crate::security_epoch) fn read_restored(")
            .unwrap()
            .0;
        let body = &source[prefix.len()..];
        let marker = "let checked = self.check(stage);";
        let changed = body.replacen(marker, "", 1);
        assert_ne!(body, changed);
        assert!(!restored_read_post_order(&format!("{prefix}{changed}")));
        let marker = "self.refuse();";
        let changed = body.replacen(marker, "", 1);
        assert_ne!(body, changed);
        assert!(!restored_read_post_order(&format!("{prefix}{changed}")));
        let marker = "let observed = requested?;";
        let changed = body.replacen(marker, "return requested;", 1);
        assert_ne!(body, changed);
        assert!(!restored_read_post_order(&format!("{prefix}{changed}")));
    }

    #[test]
    fn counter_request_drop_and_unwind_refuse_the_same_actual_clock_and_gate() {
        // A lower clock/refusal adapter fixture only. No enrolled connection,
        // counter observation, file, peer or serving owner is constructed.
        for unwind in [false, true] {
            let mut original = NativeAcquisition::fixture(
                Digest::new(b"counter-request-original"),
                std::process::id(),
                Duration::from_secs(10),
                Duration::from_secs(5),
            );
            let valid = Rc::new(Cell::new(true));
            let guard = CounterUseGuard {
                acquisition: original.narrow(5, Duration::from_secs(15)).unwrap(),
                valid: Rc::clone(&valid),
                completed: false,
            };
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _actual = guard;
                if unwind {
                    panic!("controlled counter cancellation");
                }
            }));
            assert_eq!(result.is_err(), unwind);
            assert!(!valid.get());
            assert!(original.sample().is_err());
        }
    }

    #[test]
    fn retained_counter_transport_has_no_commit_or_generic_provider_route() {
        for (suffix, rollback) in [("batchGet", false), ("rollback", true)] {
            let route = counter_read_route(&format!(
                "https://firestore.googleapis.com/v1/projects/p/databases/d/documents:{suffix}"
            ))
            .unwrap();
            assert!(matches!(route, Route::EpochRollback) == rollback);
            assert!(matches!(route, Route::EpochRead) != rollback);
        }
        for denied in [
            "https://firestore.googleapis.com/v1/projects/p/databases/d/documents:commit",
            "https://firestore.googleapis.com/v1/projects/p/databases/d/documents:beginTransaction",
            "https://firestore.googleapis.com/v1/projects/p/databases/d/documents:batchWrite",
            "https://firestore.googleapis.com/v1/projects/p/databases/d/documents:batchGet?replacement=true",
            "https://example.com/metadata",
        ] {
            assert!(counter_read_route(denied).is_err());
        }
    }

    #[test]
    fn restore_confirmation_keeps_the_actual_read_request_and_unconditional_postcheck() {
        let source = include_str!("connection.rs");
        let name = "confirm_restore_reservation";
        let calls = method_calls(source, "CounterRequest", name);
        assert_eq!(calls.iter().filter(|call| *call == "budget").count(), 1);
        assert_eq!(calls.iter().filter(|call| *call == "call").count(), 1);
        assert_eq!(calls.iter().filter(|call| *call == "confirm").count(), 1);
        assert_eq!(calls.iter().filter(|call| *call == "check").count(), 2);
        for denied in [
            "request",
            "acquire",
            "begin",
            "finish",
            "commit_and_readback",
            "post",
        ] {
            assert!(!calls.iter().any(|call| call == denied));
        }
        // The actual source keeps both Results alive until the permanent
        // refusal decision; `requested?` must not bypass the real postcheck.
        let parsed = syn::parse_file(source).unwrap();
        let method = parsed.items.iter().find_map(|item| match item {
            syn::Item::Impl(item) if matches!(&*item.self_ty,syn::Type::Path(p) if p.path.segments.last().is_some_and(|s|s.ident=="CounterRequest")) => item.items.iter().find_map(|item| match item {
                syn::ImplItem::Fn(method) if method.sig.ident==name => Some(method),
                _=>None,
            }),
            _=>None,
        }).unwrap();
        fn checked_before_try(body: &syn::Block) -> bool {
            let statements = &body.stmts;
            matches!(statements.get(1), Some(syn::Stmt::Local(local))
                if matches!(&local.pat,syn::Pat::Ident(p) if p.ident=="checked")
                && local.init.as_ref().is_some_and(|i|matches!(&*i.expr,syn::Expr::MethodCall(call) if call.method=="check")))
                && matches!(
                    statements.get(2),
                    Some(syn::Stmt::Expr(syn::Expr::If(_), _))
                )
                && matches!(statements.get(3), Some(syn::Stmt::Local(local))
                    if local.init.as_ref().is_some_and(|i|matches!(&*i.expr,syn::Expr::Try(_))))
        }
        assert!(checked_before_try(&method.block));
        let mut reordered = method.block.clone();
        reordered.stmts.swap(1, 3);
        assert!(!checked_before_try(&reordered));
        let mut missing = method.block.clone();
        missing.stmts.remove(1);
        assert!(!checked_before_try(&missing));
    }

    fn method_calls(source: &str, owner: &str, method: &str) -> Vec<String> {
        #[derive(Default)]
        struct Calls(Vec<String>);
        impl<'ast> Visit<'ast> for Calls {
            fn visit_local(&mut self, local: &'ast syn::Local) {
                if matches!(&local.pat, syn::Pat::TupleStruct(pattern)
                    if pattern.path.segments.iter().map(|s|s.ident.to_string()).collect::<Vec<_>>() == ["CounterConnectionState", "Admitted"])
                    && local.init.as_ref().is_some_and(|init| matches!(&*init.expr,
                        syn::Expr::Reference(reference) if matches!(&*reference.expr,
                            syn::Expr::Field(field) if field.member==syn::Member::Named(syn::Ident::new("state",proc_macro2::Span::call_site()))
                                && matches!(&*field.base,syn::Expr::Path(path) if path.path.is_ident("self")))))
                {
                    self.0.push("gate:Admitted".to_owned());
                }
                syn::visit::visit_local(self, local);
            }
            fn visit_macro(&mut self, mac: &'ast syn::Macro) {
                if mac.path.is_ident("matches")
                    && mac.tokens.to_string().replace(' ', "")
                        == "&self.state,CounterConnectionState::Vacant"
                {
                    self.0.push("gate:Vacant".to_owned());
                }
                if mac.path.is_ident("ensure") {
                    let arguments =
                        syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated
                            .parse2(mac.tokens.clone())
                            .unwrap();
                    // Parse only this actual guard's expression. It is a
                    // finite restoration check, not a macro/type resolver.
                    if let Some(condition) = arguments.first() {
                        let mut guard = Calls::default();
                        guard.visit_expr(condition);
                        self.0.extend(guard.0);
                    }
                }
                syn::visit::visit_macro(self, mac);
            }
            fn visit_expr_assign(&mut self, expression: &'ast syn::ExprAssign) {
                if matches!(&*expression.left,syn::Expr::Field(field)
                    if field.member==syn::Member::Named(syn::Ident::new("state",proc_macro2::Span::call_site()))
                        && matches!(&*field.base,syn::Expr::Path(path) if path.path.is_ident("self")))
                    && matches!(&*expression.right,syn::Expr::Path(path) if path.path.segments.iter().map(|s|s.ident.to_string()).collect::<Vec<_>>()==["CounterConnectionState","Refused"])
                {
                    self.0.push("gate:Refused".to_owned());
                }
                syn::visit::visit_expr_assign(self, expression);
            }
            fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
                if let syn::Expr::Path(path) = &*call.func {
                    self.0.push(
                        path.path
                            .segments
                            .iter()
                            .map(|s| s.ident.to_string())
                            .collect::<Vec<_>>()
                            .join("::"),
                    );
                }
                syn::visit::visit_expr_call(self, call);
            }
            fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
                self.0.push(call.method.to_string());
                syn::visit::visit_expr_method_call(self, call);
            }
        }
        let parsed = syn::parse_file(source).unwrap();
        let function = parsed.items.iter().find_map(|item| match item {
            syn::Item::Impl(item) if matches!(&*item.self_ty, syn::Type::Path(path) if path.path.segments.last().is_some_and(|s|s.ident==owner)) => item.items.iter().find_map(|item| match item {
                syn::ImplItem::Fn(function) if function.sig.ident==method => Some(function),
                _=>None,
            }),
            _=>None,
        }).unwrap();
        let mut calls = Calls::default();
        calls.visit_block(&function.block);
        calls.0
    }

    fn cold_counter_entry_shape(source: &str) -> bool {
        let body = parsed_completed_body(source, "CounterConnectionSlot", "admit");
        if body.stmts.len() < 3 {
            return false;
        }
        let mut prefix = body.clone();
        prefix.stmts.truncate(3);
        same_completed_body(
            &prefix,
            r#"{
            if !matches!(&self.state, CounterConnectionState::Vacant) {
                self.refuse();
                stage.refuse_serving();
                anyhow::bail!("epoch_counter_connection_admission_already_attempted");
            }
            self.refuse();
            let mut original = stage.narrow_io_acquisition(store.max_lease_seconds)?;
        }"#,
        )
    }

    #[test]
    fn cold_counter_admission_is_terminal_before_first_fallible_stage() {
        // Finite controls on the real native callers; no native stage or
        // admitted counter connection can be manufactured by this DATA test.
        let source = include_str!("connection.rs");
        assert!(cold_counter_entry_shape(source));
    }

    #[test]
    fn cold_counter_admission_guard_rejects_retryable_early_failure_paths() {
        let source = include_str!("connection.rs");
        let (prefix, body) = source
            .split_once("pub(in crate::security_epoch) fn admit(")
            .unwrap();
        for (before, after) in [
            ("self.refuse();", "if false { self.refuse(); }"),
            (
                "if !matches!(&self.state, CounterConnectionState::Vacant)",
                "if false",
            ),
            ("stage.refuse_serving();", ""),
            (
                "anyhow::bail!(\"epoch_counter_connection_admission_already_attempted\");",
                "let _ = anyhow::anyhow!(\"epoch_counter_connection_admission_already_attempted\");",
            ),
            (
                "anyhow::bail!(\"epoch_counter_connection_admission_already_attempted\");",
                "if false { anyhow::bail!(\"epoch_counter_connection_admission_already_attempted\"); }",
            ),
            (
                "stage.refuse_serving();\n            anyhow::bail!(\"epoch_counter_connection_admission_already_attempted\");",
                "",
            ),
        ] {
            let changed = body.replacen(before, after, 1);
            assert_ne!(body, changed);
            assert!(!cold_counter_entry_shape(&format!(
                "{prefix}pub(in crate::security_epoch) fn admit({changed}"
            )));
        }
        let actual = parsed_completed_body(source, "CounterConnectionSlot", "admit");
        // Reject both moving the nonvacant guard after narrowing and delaying
        // the cold seal past that FIRST fallible stage; every old ordering cut remains.
        for (a, b) in [(0, 2), (1, 2)] {
            let mut changed = actual.clone();
            changed.stmts.swap(a, b);
            use quote::ToTokens as _;
            let mut file = syn::parse_file(source).unwrap();
            for item in &mut file.items {
                if let syn::Item::Impl(item) = item
                    && matches!(&*item.self_ty,syn::Type::Path(path) if path.path.is_ident("CounterConnectionSlot"))
                {
                    for part in &mut item.items {
                        if let syn::ImplItem::Fn(part) = part
                            && part.sig.ident == "admit"
                        {
                            part.block = changed.clone();
                        }
                    }
                }
            }
            assert!(!cold_counter_entry_shape(
                &file.to_token_stream().to_string()
            ));
        }
    }

    fn retained_refusal_shape(source: &str) -> bool {
        let body = parsed_completed_body(source, "CounterConnectionSlot", "refuse");
        same_completed_body(
            &body,
            r#"{
            match &mut self.state {
                CounterConnectionState::Admitted(connection) => connection.valid.set(false),
                CounterConnectionState::Vacant | CounterConnectionState::Refused => {self.state=CounterConnectionState::Refused;}
            }
        }"#,
        )
    }

    #[test]
    fn actual_counter_refusal_retains_admitted_transport_and_credential_owners() {
        let source = include_str!("connection.rs");
        assert!(retained_refusal_shape(source));
        let body = completed_body("CounterConnectionSlot", "refuse");
        let expected = r#"{
            match &mut self.state {
                CounterConnectionState::Admitted(connection) => connection.valid.set(false),
                CounterConnectionState::Vacant | CounterConnectionState::Refused => {self.state=CounterConnectionState::Refused;}
            }
        }"#;
        use quote::ToTokens as _;
        let rendered = body.to_token_stream().to_string();
        for (old, new) in [
            ("connection . valid . set (false)", "drop (connection)"),
            (
                "connection . valid . set (false)",
                "connection . valid . set (true)",
            ),
            (
                "connection . valid . set (false)",
                "self . state = CounterConnectionState :: Refused",
            ),
        ] {
            assert_eq!(rendered.matches(old).count(), 1);
            let changed: syn::Block = syn::parse_str(&rendered.replacen(old, new, 1)).unwrap();
            assert!(!same_completed_body(&changed, expected));
        }
    }

    fn current_read_cap_shape(source: &str, request: bool) -> bool {
        if request {
            retained_counter_preparation_shape(source)
        } else {
            retained_sample_shape(source, include_str!("../native_clock.rs"))
        }
    }

    #[test]
    fn actual_counter_requests_propagate_narrowed_caps_before_release_postchecks() {
        use quote::ToTokens as _;
        // Actual retained request body/posts and actual sample, not the retired
        // wrapper. Every original ignore/conditional/foreign/order negative remains.
        let source = include_str!("connection.rs");
        let rewrite = |source: &str, request: bool, from: &str, to: &str| {
            let mut parsed = syn::parse_file(source).unwrap();
            let mut count = 0;
            let (owner, method) = if request {
                ("PendingAdmittedCounterRequest", "prepare_fields")
            } else {
                ("CounterRequest", "sample")
            };
            for item in &mut parsed.items {
                let syn::Item::Impl(item) = item else {
                    continue;
                };
                if !matches!(&*item.self_ty,syn::Type::Path(p) if p.path.segments.len()==1 && p.path.segments[0].ident==owner)
                {
                    continue;
                }
                for member in &mut item.items {
                    let syn::ImplItem::Fn(f) = member else {
                        continue;
                    };
                    if f.sig.ident != method {
                        continue;
                    }
                    count += 1;
                    let rendered = completed_tokens(f.block.to_token_stream());
                    assert_eq!(
                        rendered.matches(from).count(),
                        1,
                        "actual {owner}::{method} cap target"
                    );
                    f.block = syn::parse_str(&rendered.replacen(from, to, 1)).unwrap();
                }
            }
            assert_eq!(count, 1);
            parsed.to_token_stream().to_string()
        };
        for request in [true, false] {
            let (receiver, acquisition, credential) = if request {
                (
                    "connection.owner",
                    "acquisition",
                    "connection.credential.check(acquisition,store.max_lease_seconds)",
                )
            } else {
                (
                    "self.connection.owner",
                    "&mut self.request.acquisition",
                    "self.connection.credential.check(&mut self.request.acquisition,self.connection.store.max_lease_seconds)",
                )
            };
            assert!(current_read_cap_shape(source, request));
            let expr = format!("{receiver}.meet_current_read_view(stage,{acquisition})");
            let actual = completed_tokens(
                syn::parse_str::<syn::Expr>(&expr)
                    .unwrap()
                    .to_token_stream(),
            );
            let credential = completed_tokens(
                syn::parse_str::<syn::Expr>(credential)
                    .unwrap()
                    .to_token_stream(),
            );
            for replacement in [
                "Ok(())".to_owned(),
                format!("{{{expr};Ok(())}}"),
                format!("{{let _={expr};Ok(())}}"),
                format!("{{if false {{{expr}?;}} Ok(())}}"),
                expr.replace(receiver, "foreign.owner"),
                expr.replace("(stage,", "(unrelated_stage,"),
                expr.replace(acquisition, "&mut unrelated"),
            ] {
                let replacement = completed_tokens(
                    syn::parse_str::<syn::Expr>(&replacement)
                        .unwrap()
                        .to_token_stream(),
                );
                let changed = rewrite(source, request, &actual, &replacement);
                assert_ne!(source, changed);
                assert!(!current_read_cap_shape(&changed, request));
            }
            // Move the real meet BEFORE credential narrowing, retaining a
            // propagated Result at both original syntactic positions.
            let without = rewrite(source, request, &actual, "Ok(())");
            let reordered = rewrite(
                &without,
                request,
                &credential,
                &format!("{{{expr}?;{credential}}}"),
            );
            assert_ne!(source, reordered);
            assert!(!current_read_cap_shape(&reordered, request));
        }
    }

    fn retained_counter_preparation_shape(source: &str) -> bool {
        let bodies = [
            (
                "CounterConnectionSlot",
                "request",
                r#"{
                let mut pending = self.retain_request();
                pending.prepare(stage,policy,store,purpose)?;
                pending.require_checked()?;
                Ok(pending.move_checked())
            }"#,
            ),
            (
                "CounterConnectionSlot",
                "retain_request",
                r#"{
                let kind = match &mut self.state {
                    CounterConnectionState::Admitted(connection) => { PendingCounterRequestKind::Admitted(Box::new(PendingAdmittedCounterRequest {
                        connection:Some(connection.as_mut()), narrow:PendingNativeNarrow::empty(),
                        acquisition:None, request:None, state:CounterPreparationState::Fresh,
                    })) }
                    slot => { PendingCounterRequestKind::Unavailable(Box::new(PendingUnavailableCounterRequest {
                        slot,narrow:PendingNativeNarrow::empty(),acquisition:None,state:CounterPreparationState::Fresh,
                    })) }
                };
                PendingCounterRequest { kind }
            }"#,
            ),
            (
                "PendingAdmittedCounterRequest",
                "prepare_fields",
                r#"{
                ensure!(self.state == CounterPreparationState::Fresh && self.connection.is_some() && self.acquisition.is_none() && self.request.is_none(), "epoch_counter_preparation_spent");
                self.state = CounterPreparationState::Entered;
                self.acquisition = Some(stage.narrow_io_acquisition_retained(store.max_lease_seconds, &mut self.narrow)?);
                let connection = self.connection.as_mut().expect("actual admitted counter connection");
                let acquisition = self.acquisition.as_mut().expect("installed actual counter child");
                ensure!(connection.valid.get() && connection.policy == *policy && connection.store == *store
                    && connection.purpose == purpose && connection.selection == Digest::of(store)?, "epoch_counter_connection_selection_changed");
                connection.owner.check(stage)?;
                stage.check_current_selection(policy,store,purpose)?;
                connection.credential.check(acquisition,store.max_lease_seconds)?;
                connection.owner.meet_current_read_view(stage,acquisition)
            }"#,
            ),
            (
                "PendingAdmittedCounterRequest",
                "assemble_checked",
                r#"{
                let assembled = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    ensure!(self.state == CounterPreparationState::Entered && self.connection.is_some() && self.acquisition.is_some() && self.request.is_none(), "epoch_counter_preparation_inputs_missing");
                    let valid = Rc::clone(&self.connection.as_ref().expect("prevalidated counter connection").valid);
                    let connection = self.connection.take().expect("prevalidated actual counter connection");
                    let acquisition = self.acquisition.take().expect("prevalidated actual counter child");
                    self.request = Some(CounterRequest { connection, request:CounterUseGuard { acquisition, valid, completed:false }, sample_attempt:None });
                    self.state = CounterPreparationState::Checked;
                    Ok(())
                }));
                if !matches!(&assembled,Ok(Ok(()))) { self.refuse(); }
                match assembled { Err(panic)=>std::panic::resume_unwind(panic),Ok(result)=>result }
            }"#,
            ),
            (
                "PendingAdmittedCounterRequest",
                "post_owner",
                r#"{
                if let Some(request) = &mut self.request {
                    request.connection.owner.check(stage)
                } else {
                    self.connection.as_mut().ok_or_else(||anyhow::anyhow!("epoch_counter_preparation_connection_missing"))?.owner.check(stage)
                }
            }"#,
            ),
            (
                "PendingAdmittedCounterRequest",
                "post_clock",
                r#"{
                if let Some(request) = &mut self.request {
                    request.request.acquisition.remaining().map(|_|())
                } else {
                    self.acquisition.as_mut().ok_or_else(||anyhow::anyhow!("epoch_counter_preparation_child_missing"))?.remaining().map(|_|())
                }
            }"#,
            ),
            (
                "PendingCounterRequest",
                "prepare",
                r#"{
                let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match &mut self.kind {
                    PendingCounterRequestKind::Admitted(request)=>{ request.prepare_fields(stage,policy,store,purpose) }
                    PendingCounterRequestKind::Unavailable(request)=>request.prepare_fields(stage,store),
                }));
                let owner_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(||self.post_owner(stage)));
                let clock_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(||self.post_clock()));
                if !matches!(&requested,Ok(Ok(()))) || !matches!(&owner_post,Ok(Ok(()))) || !matches!(&clock_post,Ok(Ok(()))) {
                    self.refuse();
                }
                settle_counter_preparation_posts(requested,owner_post,clock_post)?;
                match &mut self.kind {
                    PendingCounterRequestKind::Admitted(request)=>request.assemble_checked(),
                    PendingCounterRequestKind::Unavailable(request)=>{ request.refuse(); anyhow::bail!("epoch_counter_connection_refused") }
                }
            }"#,
            ),
            (
                "PendingUnavailableCounterRequest",
                "prepare_fields",
                r#"{
                ensure!(self.state==CounterPreparationState::Fresh && self.acquisition.is_none(),"epoch_counter_preparation_spent");
                self.state=CounterPreparationState::Entered;
                self.acquisition=Some(stage.narrow_io_acquisition_retained(store.max_lease_seconds,&mut self.narrow)?);
                *self.slot=CounterConnectionState::Refused;
                anyhow::bail!("epoch_counter_connection_refused")
            }"#,
            ),
            (
                "PendingUnavailableCounterRequest",
                "refuse",
                r#"{
                self.state=CounterPreparationState::Refused;
                *self.slot=CounterConnectionState::Refused;
                self.narrow.refuse();
                if let Some(acquisition)=&mut self.acquisition {acquisition.refuse();}
            }"#,
            ),
            (
                "PendingAdmittedCounterRequest",
                "require_checked",
                r#"{
                if self.state!=CounterPreparationState::Checked || self.request.is_none() {
                    self.refuse(); anyhow::bail!("epoch_counter_preparation_not_checked");
                }
                Ok(())
            }"#,
            ),
            (
                "PendingAdmittedCounterRequest",
                "move_checked",
                r#"{
                if self.state!=CounterPreparationState::Checked || self.request.is_none() {
                    self.refuse(); panic!("prevalidated whole counter request required");
                }
                let request=self.request.take().expect("prevalidated whole counter request");
                self.state=CounterPreparationState::Transferred;
                request
            }"#,
            ),
            (
                "PendingAdmittedCounterRequest",
                "refuse",
                r#"{
                self.state=CounterPreparationState::Refused;
                self.narrow.refuse();
                if let Some(connection)=&mut self.connection {connection.valid.set(false);}
                if let Some(acquisition)=&mut self.acquisition {acquisition.refuse();}
                if let Some(request)=&mut self.request {request.refuse();}
            }"#,
            ),
            (
                "PendingCounterRequest",
                "post_retained",
                r#"{
                let whole=std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match &mut self.kind {
                    PendingCounterRequestKind::Admitted(request)=>match &mut request.request {
                        Some(request)=>request.check(stage),None=>Ok(()),
                    },
                    PendingCounterRequestKind::Unavailable(_)=>{anyhow::bail!("epoch_counter_connection_refused")}
                }));
                let owner_post=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||self.post_owner(stage)));
                let clock_post=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||self.post_clock()));
                if !matches!(&whole,Ok(Ok(()))) || !matches!(&owner_post,Ok(Ok(()))) || !matches!(&clock_post,Ok(Ok(()))) {self.refuse();}
                settle_counter_preparation_posts(whole,owner_post,clock_post)
            }"#,
            ),
            (
                "PendingCounterRequest",
                "post_owner",
                r#"{
                match &mut self.kind {
                    PendingCounterRequestKind::Admitted(request)=>request.post_owner(stage),
                    PendingCounterRequestKind::Unavailable(_)=>{anyhow::bail!("epoch_counter_connection_refused")}
                }
            }"#,
            ),
            (
                "PendingCounterRequest",
                "post_clock",
                r#"{
                match &mut self.kind {
                    PendingCounterRequestKind::Admitted(request)=>request.post_clock(),
                    PendingCounterRequestKind::Unavailable(request)=>request.acquisition.as_mut().ok_or_else(||anyhow::anyhow!("epoch_counter_preparation_child_missing"))?.remaining().map(|_|()),
                }
            }"#,
            ),
            (
                "PendingCounterRequest",
                "require_checked",
                r#"{
                match &mut self.kind {
                    PendingCounterRequestKind::Admitted(request)=>request.require_checked(),
                    PendingCounterRequestKind::Unavailable(request)=>{request.refuse();anyhow::bail!("epoch_counter_connection_refused")}
                }
            }"#,
            ),
            (
                "PendingCounterRequest",
                "move_checked",
                r#"{
                match &mut self.kind {
                    PendingCounterRequestKind::Admitted(request)=>request.move_checked(),
                    PendingCounterRequestKind::Unavailable(request)=>{request.refuse();panic!("unavailable counter cannot transfer");}
                }
            }"#,
            ),
            (
                "PendingCounterRequest",
                "refuse",
                r#"{
                match &mut self.kind {
                    PendingCounterRequestKind::Admitted(request)=>request.refuse(),
                    PendingCounterRequestKind::Unavailable(request)=>request.refuse(),
                }
            }"#,
            ),
            (
                "PendingCounterRequest",
                "drop",
                r#"{
                match &mut self.kind {
                    PendingCounterRequestKind::Admitted(request) if request.state==CounterPreparationState::Transferred=>{}
                    _=>self.refuse(),
                }
            }"#,
            ),
        ];
        bodies.into_iter().all(|(owner, name, expected)| {
            same_completed_body(&parsed_completed_body(source, owner, name), expected)
        })
    }

    #[test]
    fn retained_counter_preparation_keeps_all_real_fields_through_independent_posts_and_whole_move()
    {
        use quote::ToTokens as _;
        let source = include_str!("connection.rs");
        assert!(retained_counter_preparation_shape(source));
        for (owner, method, from, to) in [
            (
                "CounterConnectionSlot",
                "request",
                "pending . prepare (stage , policy , store , purpose)",
                "Ok(())",
            ),
            (
                "CounterConnectionSlot",
                "retain_request",
                "Some (connection . as_mut ())",
                "None",
            ),
            (
                "PendingAdmittedCounterRequest",
                "prepare_fields",
                "connection . owner . check (stage) ? ;",
                "",
            ),
            (
                "PendingAdmittedCounterRequest",
                "prepare_fields",
                "narrow_io_acquisition_retained",
                "narrow_io_acquisition",
            ),
            (
                "PendingAdmittedCounterRequest",
                "assemble_checked",
                "let valid = Rc :: clone (& self . connection . as_ref () . expect (\"prevalidated counter connection\") . valid) ;",
                "",
            ),
            (
                "PendingAdmittedCounterRequest",
                "assemble_checked",
                "self . state = CounterPreparationState :: Checked ;",
                "drop(self.request.take()); self.state=CounterPreparationState::Checked;",
            ),
            (
                "PendingAdmittedCounterRequest",
                "post_owner",
                "request . connection . owner . check (stage)",
                "Ok(())",
            ),
            (
                "PendingAdmittedCounterRequest",
                "post_clock",
                "request . request . acquisition . remaining ()",
                "Ok(())",
            ),
            (
                "PendingCounterRequest",
                "prepare",
                "self . post_owner (stage)",
                "Ok(())",
            ),
            (
                "PendingCounterRequest",
                "prepare",
                "self . post_clock ()",
                "Ok(())",
            ),
            (
                "PendingCounterRequest",
                "prepare",
                "settle_counter_preparation_posts (requested , owner_post , clock_post) ? ;",
                "",
            ),
            (
                "PendingCounterRequest",
                "post_retained",
                "WHOLE_BODY",
                "{Ok(())}",
            ),
            (
                "PendingCounterRequest",
                "post_retained",
                "request . check (stage)",
                "Ok(())",
            ),
            (
                "PendingCounterRequest",
                "post_retained",
                "self . post_owner (stage)",
                "Ok(())",
            ),
            (
                "PendingCounterRequest",
                "post_retained",
                "self . post_clock ()",
                "Ok(())",
            ),
            (
                "PendingCounterRequest",
                "post_owner",
                "WHOLE_BODY",
                "{Ok(())}",
            ),
            (
                "PendingCounterRequest",
                "post_clock",
                "WHOLE_BODY",
                "{Ok(())}",
            ),
            (
                "PendingCounterRequest",
                "require_checked",
                "WHOLE_BODY",
                "{Ok(())}",
            ),
            ("PendingCounterRequest", "refuse", "WHOLE_BODY", "{}"),
            ("PendingCounterRequest", "drop", "WHOLE_BODY", "{}"),
            (
                "PendingUnavailableCounterRequest",
                "prepare_fields",
                "WHOLE_BODY",
                "{Ok(())}",
            ),
            (
                "PendingUnavailableCounterRequest",
                "refuse",
                "WHOLE_BODY",
                "{}",
            ),
            (
                "PendingAdmittedCounterRequest",
                "require_checked",
                "WHOLE_BODY",
                "{Ok(())}",
            ),
            (
                "PendingAdmittedCounterRequest",
                "refuse",
                "WHOLE_BODY",
                "{}",
            ),
            (
                "PendingAdmittedCounterRequest",
                "move_checked",
                "self . state = CounterPreparationState :: Transferred ;",
                "self.state=CounterPreparationState::Checked;",
            ),
        ] {
            let mut parsed = syn::parse_file(source).unwrap();
            let mut selected = 0;
            for item in &mut parsed.items {
                let syn::Item::Impl(item) = item else {
                    continue;
                };
                if !matches!(&*item.self_ty,syn::Type::Path(path) if path.path.segments.len()==1 && path.path.segments[0].ident==owner)
                {
                    continue;
                }
                for item in &mut item.items {
                    let syn::ImplItem::Fn(item) = item else {
                        continue;
                    };
                    if item.sig.ident != method {
                        continue;
                    }
                    selected += 1;
                    let rendered = completed_tokens(item.block.to_token_stream());
                    item.block = if from == "WHOLE_BODY" {
                        syn::parse_str(to).unwrap()
                    } else {
                        assert_eq!(
                            rendered.matches(from).count(),
                            1,
                            "actual selected {owner}::{method} mutant target"
                        );
                        syn::parse_str(&rendered.replacen(from, to, 1)).unwrap()
                    };
                }
            }
            assert_eq!(selected, 1);
            assert!(
                !retained_counter_preparation_shape(&parsed.to_token_stream().to_string()),
                "actual {owner}::{method} bypass admitted"
            );
        }
    }

    #[test]
    fn retained_counter_unavailable_real_slot_is_terminal_without_a_native_owner() {
        use super::{
            CounterConnectionSlot, CounterConnectionState, CounterPreparationState,
            PendingCounterRequestKind,
        };
        for initially_refused in [false, true] {
            let mut slot = CounterConnectionSlot::new();
            if initially_refused {
                slot.refuse();
            }
            {
                let mut pending = slot.retain_request();
                assert!(matches!(
                    &pending.kind,
                    PendingCounterRequestKind::Unavailable(_)
                ));
                assert!(pending.require_checked().is_err());
                assert!(pending.require_checked().is_err());
                assert!(
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                        || pending.move_checked()
                    ))
                    .is_err()
                );
                assert!(
                    matches!(&pending.kind,PendingCounterRequestKind::Unavailable(input) if input.state==CounterPreparationState::Refused && input.acquisition.is_none())
                );
            }
            assert!(matches!(slot.state, CounterConnectionState::Refused));
        }
    }

    #[test]
    fn retained_counter_result_settlement_preserves_the_first_typed_error_or_panic_without_formatting()
     {
        #[derive(Debug)]
        struct Typed;
        impl std::fmt::Display for Typed {
            fn fmt(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                panic!("foreign error formatting forbidden")
            }
        }
        impl std::error::Error for Typed {}
        for first in 0..3 {
            for panic in [false, true] {
                let mut results: [std::thread::Result<anyhow::Result<()>>; 3] =
                    std::array::from_fn(|_| Ok(Ok(())));
                let error = anyhow::Error::new(Typed);
                let error_pointer = error.downcast_ref::<Typed>().unwrap() as *const Typed;
                let payload = Box::new(37u64);
                let panic_pointer = &*payload as *const u64;
                results[first] = if panic { Err(payload) } else { Ok(Err(error)) };
                for later in results.iter_mut().skip(first + 1) {
                    *later = Ok(Err(anyhow::anyhow!("later failure")));
                }
                let [requested, owner_post, clock_post] = results;
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    super::settle_counter_preparation_posts(requested, owner_post, clock_post)
                }));
                if panic {
                    let Err(payload) = result else {
                        panic!("actual first panic");
                    };
                    assert_eq!(
                        payload.downcast_ref::<u64>().unwrap() as *const u64,
                        panic_pointer
                    );
                } else {
                    let error = result
                        .expect("first typed error is returned")
                        .err()
                        .unwrap();
                    assert_eq!(
                        error.downcast_ref::<Typed>().unwrap() as *const Typed,
                        error_pointer
                    );
                }
            }
        }
        let primary = anyhow::Error::new(Typed);
        let pointer = primary.downcast_ref::<Typed>().unwrap() as *const Typed;
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            super::settle_counter_preparation_posts(
                Ok(Err(primary)),
                Err(Box::new(91u8)),
                Ok(Ok(())),
            )
        }));
        let error = result
            .expect("later panic cannot displace earlier typed error")
            .err()
            .unwrap();
        assert_eq!(
            error.downcast_ref::<Typed>().unwrap() as *const Typed,
            pointer
        );
        assert!(
            super::settle_counter_preparation_posts(Ok(Ok(())), Ok(Ok(())), Ok(Ok(()))).is_ok()
        );
    }

    fn retained_request_shape(source: &str) -> bool {
        let request = method_calls(source, "CounterConnectionSlot", "request");
        let prefix = method_calls(source, "PendingAdmittedCounterRequest", "prepare_fields");
        let cold = method_calls(source, "CounterConnectionSlot", "admit");
        let sample = method_calls(source, "CounterRequest", "sample");
        let admission = method_calls(source, "AuthenticatedReads", "into_counter_connection");
        cold.iter()
            .filter(|call| call.as_str() == "AuthenticatedReads::acquire")
            .count()
            == 1
            && cold
                .iter()
                .filter(|call| call.as_str() == "into_counter_connection")
                .count()
                == 1
            && request.iter().all(|call| {
                call != "AuthenticatedReads::acquire"
                    && call != "into_counter_connection"
                    && call != "admit"
            })
            && prefix.iter().any(|call| call == "check_current_selection")
            && prefix.iter().any(|call| call == "meet_current_read_view")
            && retained_counter_preparation_shape(source)
            && sample
                .iter()
                .filter(|call| call.as_str() == "check")
                .count()
                == 3
            && sample.iter().any(|call| call == "check_current_selection")
            && sample.iter().any(|call| call == "meet_current_read_view")
            && sample
                .iter()
                .any(|call| call == "join_current_view_retained")
            && sample
                .iter()
                .all(|call| !call.contains("acquire") && call != "read" && call != "request")
            && admission.iter().any(|call| call == "capture_same_owner")
            && admission.iter().any(|call| call == "admit_counter")
            && admission.iter().any(|call| call == "check_selection")
            && cold.iter().any(|call| call == "gate:Vacant")
            && cold_counter_entry_shape(source)
            && retained_refusal_shape(source)
    }

    #[test]
    fn retained_counter_requests_keep_the_actual_owner_and_cannot_enter_cold_admission() {
        // Finite source restoration controls, not a fake positive native owner
        // or a claim of general Rust control-flow/type-resolution soundness.
        let source = include_str!("connection.rs");
        assert!(retained_request_shape(source));
        for changed in [
            source.replacen("self.connection.owner.check(stage)?;", "", 1),
            source.replace("stage.check_current_selection(", "stage.check_selection("),
            source.replace(".meet_current_read_view(", ".unchecked_current_read_view("),
            source.replacen(".join_current_view_retained(", ".join_storage_bootstrap_view(", 1),
            source.replacen("self.stage.capture_same_owner()?", "unavailable_owner()", 1),
            source.replacen(".admit_counter(", ".unqualified_counter(", 1),
            source.replacen(
                "if !matches!(&self.state, CounterConnectionState::Vacant)",
                "if false",
                1,
            ),
            source.replacen(
                "connection: Some(connection.as_mut()),",
                "connection: None,",
                1,
            ),
            source.replacen(
                "let mut pending = self.retain_request();",
                "self.admit(stage, policy, store, purpose)?; let mut pending = self.retain_request();",
                1,
            ),
        ] {
            assert_ne!(changed, source);
            assert!(!retained_request_shape(&changed));
        }
    }

    #[test]
    fn serving_constructor_completes_counter_admission_before_publishing_the_app() {
        // This pins the actual production constructor, not a synthetic owner.
        // It complements the Linux admission/handle controls; it is not a
        // general control-flow or native deployment qualification claim.
        let source = include_str!("../serving.rs");
        let ordered = |source: &str| {
            let calls = method_calls(source, "ServingParticipant", "app");
            calls
                .iter()
                .filter(|call| call.as_str() == "admit_counter")
                .count()
                == 1
                && calls.iter().position(|call| call == "admit_counter")
                    < calls.iter().position(|call| call == "Box::new")
        };
        assert!(ordered(source));
        let missing = source.replacen("app.admit_counter(stage)?;", "", 1);
        assert_ne!(source, missing);
        assert!(!ordered(&missing));
    }

    #[test]
    fn cold_counter_admission_joins_the_actual_app_file_and_peer() {
        let source = include_str!("../storage_authority/initial.rs");
        let joined = |source: &str| {
            let calls = method_calls(
                source,
                "AppInitialStorageContinuity",
                "check_counter_admission",
            );
            calls
                .iter()
                .filter(|call| call.as_str() == "check_current")
                .count()
                == 2
                && calls
                    .iter()
                    .filter(|call| call.as_str() == "check_retained_identity")
                    .count()
                    == 1
        };
        assert!(joined(source));
        for changed in [
            source.replacen("self.peer.check_retained_identity(stage)?;", "", 1),
            source.replacen("self.file.check_current(stage)?;", "", 1),
        ] {
            assert_ne!(source, changed);
            assert!(!joined(&changed));
        }
    }

    #[test]
    fn counter_send_keeps_exact_recipient_expiry_timeout_and_postchecks() {
        let source = include_str!("connection.rs");
        let guarded = |source: &str| {
            let calls = method_calls(source, "CounterRequest", "post");
            let at = |name| calls.iter().position(|call| call == name);
            calls.iter().filter(|call| call.as_str() == "check").count() == 2
                && calls
                    .iter()
                    .filter(|call| call.as_str() == "matches")
                    .count()
                    == 1
                && calls
                    .iter()
                    .filter(|call| call.as_str() == "authorization")
                    .count()
                    == 1
                && at("matches").is_some()
                && at("matches") < at("authorization")
                && at("authorization") < at("request_with_ceiling")
                && at("remaining_native") < at("request_with_ceiling")
                && calls
                    .iter()
                    .filter(|call| call.as_str() == "request_with_ceiling")
                    .count()
                    == 1
                && calls.iter().rposition(|call| call == "check") > at("request_with_ceiling")
                && calls.iter().rposition(|call| call == "remaining_native")
                    > at("request_with_ceiling")
                && calls
                    .iter()
                    .filter(|call| call.as_str() == "remaining_native")
                    .count()
                    == 2
        };
        assert!(
            guarded(source),
            "actual calls: {:?}",
            method_calls(source, "CounterRequest", "post")
        );
        // Mutate the actual read-only post method, not the first matching
        // token elsewhere in the file (the separate root writer also matches
        // recipients). Keep all three original negative boundaries.
        for (method, occurrence) in [("matches", 1), ("authorization", 1), ("check", 2)] {
            use quote::ToTokens as _;
            let mut parsed = syn::parse_file(source).unwrap();
            let mut selected = parsed.items.iter_mut().filter_map(|item| match item {
                syn::Item::Impl(item) if matches!(&*item.self_ty, syn::Type::Path(path) if path.path.segments.last().is_some_and(|part|part.ident=="CounterRequest")) => Some(item),
                _ => None,
            }).flat_map(|item| &mut item.items).filter_map(|item| match item {
                syn::ImplItem::Fn(function) if function.sig.ident=="post" => Some(function),
                _ => None,
            });
            let function = selected.next().unwrap();
            assert!(selected.next().is_none(), "exact read-only method");
            // Scope token mutation to that parsed method; its unique call
            // counts bind each target, including matches inside ensure!.
            let mut body = function.to_token_stream().to_string();
            let needle = format!(". {method} (");
            let targets = body
                .match_indices(&needle)
                .map(|(index, _)| index)
                .collect::<Vec<_>>();
            assert_eq!(targets.len(), occurrence, "actual target count");
            let at = targets[occurrence - 1];
            body.replace_range(at..at + needle.len(), ". unchecked_guard (");
            *function = syn::parse_str(&body).unwrap();
            let changed = parsed.to_token_stream().to_string();
            assert!(
                !guarded(&changed),
                "selected {method} boundary bypass admitted"
            );
        }
    }
    fn retained_sample_shape(source: &str, clock: &str) -> bool {
        let expected = r#"{
            let result=std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                ensure!(self.connection.valid.get() && !self.request.completed,"epoch_counter_request_refused");
                self.connection.owner.check(stage)?;
                stage.check_current_selection(&self.connection.policy,&self.connection.store,self.connection.purpose)?;
                ensure!(self.sample_attempt.as_ref().is_none_or(|attempt|attempt.checked),"epoch_counter_sample_attempt_refused");
                self.sample_attempt=Some(CounterSampleAttempt::empty());
                let attempt=self.sample_attempt.as_mut().expect("installed actual sample attempt");
                attempt.child=Some(stage.narrow_io_acquisition_retained(self.connection.store.max_lease_seconds,&mut attempt.narrow)?);
                self.request.acquisition.join_current_view_retained(attempt.child.as_mut().expect("installed actual sample child"))?;
                self.connection.credential.check(&mut self.request.acquisition,self.connection.store.max_lease_seconds)?;
                self.connection.owner.meet_current_read_view(stage,&mut self.request.acquisition)?;
                self.request.acquisition.sample()?;
                self.connection.owner.check(stage)?;
                let sample=self.request.acquisition.sample()?;
                self.sample_attempt.as_mut().expect("actual completed sample attempt").checked=true;
                Ok(sample)
            }));
            if !matches!(&result,Ok(Ok(_))) {self.refuse();}
            match result {Err(panic)=>std::panic::resume_unwind(panic),Ok(result)=>result}
        }"#;
        let methods = [
            (source, "CounterRequest", "sample", expected),
            (
                source,
                "CounterRequest",
                "refuse",
                r#"{self.request.refuse();if let Some(attempt)=&mut self.sample_attempt {attempt.refuse();}}"#,
            ),
            (
                source,
                "CounterSampleAttempt",
                "empty",
                r#"{Self{narrow:PendingNativeNarrow::empty(),child:None,checked:false}}"#,
            ),
            (
                source,
                "CounterSampleAttempt",
                "refuse",
                r#"{self.checked=false;self.narrow.refuse();if let Some(child)=&mut self.child {child.refuse();}}"#,
            ),
            (
                source,
                "CounterSampleAttempt",
                "drop",
                r#"{if !self.checked {self.refuse();}}"#,
            ),
            (
                clock,
                "NativeAcquisition",
                "join_current_view_retained",
                r#"{self.join_view_retained(current,AcquisitionScope::Current)}"#,
            ),
            (
                clock,
                "NativeAcquisition",
                "join_view",
                r#"{self.join_view_retained(&mut current,scope)}"#,
            ),
            (
                clock,
                "NativeAcquisition",
                "join_view_retained",
                r#"{
                let result=(||{
                    ensure!(self.valid && current.valid && self.scope==scope && current.scope==scope && Rc::ptr_eq(&self.observation,&current.observation)
                        && self.domain==current.domain && self.process==current.process && self.origin==current.origin && self.deadline<=current.deadline
                        && self.deadline>self.origin && current.deadline>current.origin && current.deadline-current.origin<=scope.limit(),"epoch_native_current_read_clock_changed");
                    let sample=current.sample()?;
                    self.observe(sample.elapsed)?;
                    self.sample()?;
                    Ok(())
                })();
                if result.is_err(){current.refuse();self.refuse();}
                result
            }"#,
            ),
        ];
        methods.into_iter().all(|(text, owner, method, body)| {
            same_completed_body(&parsed_completed_body(text, owner, method), body)
        })
    }

    #[test]
    fn retained_sample_actual_body_keeps_the_child_until_every_old_check_and_final_real_sample() {
        use quote::ToTokens as _;
        let source = include_str!("connection.rs");
        let clock = include_str!("../native_clock.rs");
        assert!(retained_sample_shape(source, clock));
        for (in_clock, owner, method, from, to) in [
            (
                false,
                "CounterRequest",
                "refuse",
                "self . request . refuse () ;",
                "",
            ),
            (
                false,
                "CounterRequest",
                "refuse",
                "if let Some (attempt) = & mut self . sample_attempt { attempt . refuse () ; }",
                "",
            ),
            (
                false,
                "CounterRequest",
                "sample",
                "self . sample_attempt = Some (CounterSampleAttempt :: empty ()) ;",
                "",
            ),
            (
                false,
                "CounterRequest",
                "sample",
                "self . sample_attempt . as_ref () . is_none_or (| attempt | attempt . checked)",
                "true",
            ),
            (
                false,
                "CounterRequest",
                "sample",
                "narrow_io_acquisition_retained",
                "narrow_io_acquisition",
            ),
            (
                false,
                "CounterRequest",
                "sample",
                "self . sample_attempt . as_mut () . expect (\"actual completed sample attempt\") . checked = true ;",
                "",
            ),
            (
                false,
                "CounterSampleAttempt",
                "drop",
                "self . refuse () ;",
                "",
            ),
            (
                true,
                "NativeAcquisition",
                "join_view_retained",
                "self . deadline <= current . deadline",
                "true",
            ),
            (
                true,
                "NativeAcquisition",
                "join_view_retained",
                "Rc :: ptr_eq (& self . observation , & current . observation)",
                "true",
            ),
            (
                true,
                "NativeAcquisition",
                "join_view_retained",
                "current . sample () ?",
                "Ok::<_,anyhow::Error>(crate::security_epoch::firestore::Sample{domain:self.domain.clone(),elapsed:self.origin})?",
            ),
        ] {
            let mut parsed = syn::parse_file(if in_clock { clock } else { source }).unwrap();
            let mut selected = 0;
            for item in &mut parsed.items {
                let syn::Item::Impl(item) = item else {
                    continue;
                };
                if !matches!(&*item.self_ty,syn::Type::Path(p) if p.path.segments.len()==1 && p.path.segments[0].ident==owner)
                {
                    continue;
                }
                for member in &mut item.items {
                    let syn::ImplItem::Fn(f) = member else {
                        continue;
                    };
                    if f.sig.ident != method {
                        continue;
                    }
                    selected += 1;
                    let rendered = completed_tokens(f.block.to_token_stream());
                    assert_eq!(
                        rendered.matches(from).count(),
                        1,
                        "actual {owner}::{method} mutation target"
                    );
                    f.block = syn::parse_str(&rendered.replacen(from, to, 1)).unwrap();
                }
            }
            assert_eq!(selected, 1);
            let changed = parsed.to_token_stream().to_string();
            assert!(!retained_sample_shape(
                if in_clock { source } else { &changed },
                if in_clock { &changed } else { clock }
            ));
        }
    }

    #[test]
    fn retained_sample_negative_cleanup_and_successful_retirement_use_only_actual_clock_primitives()
    {
        use super::CounterSampleAttempt;
        // Lower clock/negative-resource model only. No CounterConnection,
        // EnrolledRoleStage, Current, native Source or issuer is constructed.
        for checked in [false, true] {
            let mut parent = NativeAcquisition::fixture(
                Digest::new(b"sample-model"),
                std::process::id(),
                Duration::from_secs(10),
                Duration::from_secs(5),
            );
            let child = parent.narrow(5, Duration::from_secs(15)).unwrap();
            let attempt = CounterSampleAttempt {
                narrow: super::PendingNativeNarrow::empty(),
                child: Some(child),
                checked,
            };
            drop(attempt);
            assert_eq!(parent.sample().is_ok(), checked);
        }
        let mut parent = NativeAcquisition::fixture(
            Digest::new(b"sample-explicit-negative"),
            std::process::id(),
            Duration::from_secs(10),
            Duration::from_secs(5),
        );
        let child = parent.narrow(5, Duration::from_secs(15)).unwrap();
        let mut attempt = CounterSampleAttempt {
            narrow: super::PendingNativeNarrow::empty(),
            child: Some(child),
            checked: true,
        };
        attempt.refuse();
        assert!(!attempt.checked);
        assert!(attempt.child.is_some());
        assert!(parent.sample().is_err());
        attempt.refuse();
        assert!(!attempt.checked && attempt.child.is_some());
    }
    #[test]
    fn retained_read_negative_binding_drop_and_unwind_refuse_even_before_budget_install() {
        // Real negative original/Rc primitives only; no enrolled owner, native
        // CounterConnection, CounterRequest, Source or provider is constructed.
        for (has_budget, unwind) in [(false, false), (false, true), (true, false), (true, true)] {
            let mut original = NativeAcquisition::fixture(
                Digest::new(b"retained-read-negative"),
                std::process::id(),
                Duration::from_secs(10),
                Duration::from_secs(5),
            );
            let valid = Rc::new(Cell::new(true));
            let read = if has_budget {
                Some(super::firestore::PendingEpochRead::new(
                    original.budget().unwrap(),
                ))
            } else {
                None
            };
            let pending = super::PendingCounterRead {
                valid: Some(Rc::clone(&valid)),
                original: Some(original.retained_refusal()),
                read,
                state: super::CounterReadState::Entered,
            };
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _actual = pending;
                if unwind {
                    std::panic::panic_any(23_u32);
                }
            }));
            assert_eq!(result.is_err(), unwind);
            assert!(!valid.get());
            assert!(original.sample().is_err());
        }
    }

    #[test]
    fn retained_read_binding_compares_actual_rc_and_original_and_never_repairs_refusal() {
        // Identity/negative primitives only, never a positive native request.
        for change in [0, 1, 2, 3] {
            let mut captured = NativeAcquisition::fixture(
                Digest::new(b"retained-read-binding"),
                std::process::id(),
                Duration::from_secs(10),
                Duration::from_secs(5),
            );
            let mut foreign = NativeAcquisition::fixture(
                Digest::new(b"retained-read-binding"),
                std::process::id(),
                Duration::from_secs(10),
                Duration::from_secs(5),
            );
            let valid = Rc::new(Cell::new(true));
            let other = Rc::new(Cell::new(true));
            let mut pending = super::PendingCounterRead {
                valid: Some(Rc::clone(&valid)),
                original: Some(captured.retained_refusal()),
                read: None,
                state: super::CounterReadState::Entered,
            };
            if change == 2 {
                pending.refuse();
            }
            let (selected, original) = match change {
                0 => (&valid, captured.retained_refusal()),
                1 => (&other, captured.retained_refusal()),
                2 => (&valid, captured.retained_refusal()),
                _ => (&valid, foreign.retained_refusal()),
            };
            assert_eq!(
                pending.require_binding(selected, &original).is_ok(),
                change == 0
            );
            if change != 0 {
                assert!(!valid.get());
                assert!(!selected.get());
                assert!(captured.sample().is_err());
                assert!(
                    pending
                        .require_binding(&valid, &captured.retained_refusal())
                        .is_err()
                );
                assert!(pending.state == super::CounterReadState::Refused);
                if change == 3 {
                    assert!(foreign.sample().is_err());
                }
            }
        }
    }

    #[test]
    fn retained_read_settlement_keeps_older_typed_error_and_unwind_after_actual_posts() {
        #[derive(Debug)]
        struct Primary(std::sync::Arc<()>);
        impl std::fmt::Display for Primary {
            fn fmt(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                panic!("foreign Display must not run")
            }
        }
        impl std::error::Error for Primary {}
        let identity = std::sync::Arc::new(());
        let old: anyhow::Error = Primary(identity.clone()).into();
        let out = super::settle_counter_read_result::<()>(
            Ok(Err(old)),
            Ok(Err(anyhow::anyhow!("post refused"))),
        )
        .unwrap_err();
        assert!(std::sync::Arc::ptr_eq(
            &out.downcast_ref::<Primary>().unwrap().0,
            &identity
        ));
        let raised = std::panic::catch_unwind(|| {
            super::settle_counter_read_result::<()>(Err(Box::new(79_u32)), Err(Box::new(81_u32)))
        });
        assert_eq!(*raised.unwrap_err().downcast::<u32>().unwrap(), 79);
        assert!(super::settle_counter_read_result(Ok(Ok(7_u32)), Ok(Ok(()))).unwrap() == 7);

        // Post-only refusal/unwind is independently terminal. Testing only
        // two failing inputs would allow a settler that ignores its post.
        for requested_kind in 0..3 {
            for posted_kind in 0..3 {
                let requested_identity = std::sync::Arc::new(());
                let posted_identity = std::sync::Arc::new(());
                let requested = match requested_kind {
                    0 => Ok(Ok(7_u32)),
                    1 => Ok(Err(Primary(requested_identity.clone()).into())),
                    _ => Err(Box::new(requested_identity.clone()) as Box<dyn std::any::Any + Send>),
                };
                let posted = match posted_kind {
                    0 => Ok(Ok(())),
                    1 => Ok(Err(Primary(posted_identity.clone()).into())),
                    _ => Err(Box::new(posted_identity.clone()) as Box<dyn std::any::Any + Send>),
                };
                let settled = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    super::settle_counter_read_result(requested, posted)
                }));
                let (first_kind, first_identity) = if requested_kind == 0 {
                    (posted_kind, &posted_identity)
                } else {
                    (requested_kind, &requested_identity)
                };
                match (first_kind, settled) {
                    (0, Ok(Ok(value))) => assert_eq!(value, 7),
                    (1, Ok(Err(error))) => assert!(std::sync::Arc::ptr_eq(
                        &error.downcast_ref::<Primary>().unwrap().0,
                        first_identity,
                    )),
                    (2, Err(payload)) => assert!(std::sync::Arc::ptr_eq(
                        &payload.downcast::<std::sync::Arc<()>>().unwrap(),
                        first_identity,
                    )),
                    _ => panic!("retained read primary or post was discarded"),
                }
            }
        }
    }

    fn retained_coherent_read_shape(source: &str, firestore: &str) -> bool {
        let expected = [
            (
                source,
                "PendingCounterRead",
                "empty",
                r#"{ Self { valid : None , original : None , read : None , state : CounterReadState :: Fresh } }"#,
            ),
            (
                source,
                "PendingCounterRead",
                "enter",
                r#"{ if self . state != CounterReadState :: Fresh || self . valid . is_some () || self . original . is_some () || self . read . is_some () { self . refuse () ; anyhow :: bail ! ("epoch_counter_read_attempt_spent") ; } self . state = CounterReadState :: Entered ; self . valid = Some (Rc :: clone (& request . connection . valid)) ; self . original = Some (request . request . acquisition . retained_refusal ()) ; Ok (()) }"#,
            ),
            (
                source,
                "PendingCounterRead",
                "require_binding",
                r#"{ let result = (| | { let captured = self . valid . as_ref () . ok_or_else (| | anyhow :: anyhow ! ("epoch_counter_read_binding_missing")) ? ; ensure ! (Rc :: ptr_eq (captured , valid) && captured . get () , "epoch_counter_read_connection_changed_or_refused") ; self . original . as_ref () . ok_or_else (| | anyhow :: anyhow ! ("epoch_counter_read_original_missing")) ? . require_same (original) }) () ; if result . is_err () { self . refuse () ; valid . set (false) ; original . refuse () ; } result }"#,
            ),
            (
                source,
                "PendingCounterRead",
                "require_request",
                r#"{ let result = self . require_binding (& request . connection . valid , & request . request . acquisition . retained_refusal ()) ; if result . is_err () { request . refuse () ; } result }"#,
            ),
            (
                source,
                "PendingCounterRead",
                "refuse",
                r#"{ self . state = CounterReadState :: Refused ; if let Some (valid) = & self . valid { valid . set (false) ; } if let Some (original) = & self . original { original . refuse () ; } if let Some (read) = & mut self . read { read . refuse () ; } }"#,
            ),
            (
                source,
                "PendingCounterRead",
                "move_checked",
                r#"{ if self . state != CounterReadState :: Checked || self . read . is_none () { self . refuse () ; anyhow :: bail ! ("epoch_counter_read_not_checked") ; } let result = self . read . as_mut () . expect ("prevalidated actual retained read") . move_ready () ; if result . is_err () { self . refuse () ; } let observed = result ? ; self . state = CounterReadState :: Transferred ; Ok (observed) }"#,
            ),
            (
                source,
                "PendingCounterRead",
                "drop",
                r#"{ if self . state != CounterReadState :: Transferred { self . refuse () ; } }"#,
            ),
            (
                source,
                "CounterRequest",
                "read",
                r#"{ let mut pending = PendingCounterRead :: empty () ; self . read_retained (stage , selection , names , & mut pending) ? ; pending . move_checked () }"#,
            ),
            (
                source,
                "CounterRequest",
                "read_retained",
                r#"{ let requested = std :: panic :: catch_unwind (std :: panic :: AssertUnwindSafe (| | { pending . enter (self) ? ; ensure ! (self . connection . selection == Digest :: of (selection) ? && names . matches_selection (selection) , "epoch_counter_request_selection_changed") ; self . check (stage) ? ; let budget = self . request . acquisition . budget () ? ; pending . read = Some (firestore :: PendingEpochRead :: new (budget)) ; firestore :: read_with_budget_retained (& mut CounterReadPort { request : self , stage } , names , pending . read . as_mut () . expect ("installed actual coherent read") ,) })) ; let posted = std :: panic :: catch_unwind (std :: panic :: AssertUnwindSafe (| | { self . post_retained_read (stage , pending) })) ; if ! matches ! (& requested , Ok (Ok (()))) || ! matches ! (& posted , Ok (Ok (()))) { self . refuse () ; pending . refuse () ; } settle_counter_read_result (requested , posted) ? ; pending . state = CounterReadState :: Checked ; Ok (()) }"#,
            ),
            (
                source,
                "CounterRequest",
                "post_retained_read",
                r#"{ let actual = std :: panic :: catch_unwind (std :: panic :: AssertUnwindSafe (| | self . check (stage))) ; let binding = std :: panic :: catch_unwind (std :: panic :: AssertUnwindSafe (| | { pending . require_request (self) })) ; let budget = std :: panic :: catch_unwind (std :: panic :: AssertUnwindSafe (| | { pending . read . as_mut () . ok_or_else (| | anyhow :: anyhow ! ("epoch_counter_read_budget_missing")) ? . remaining_native (& mut self . request . acquisition) . map (| _ | ()) })) ; if ! matches ! (& actual , Ok (Ok (()))) || ! matches ! (& binding , Ok (Ok (()))) || ! matches ! (& budget , Ok (Ok (()))) { self . refuse () ; pending . refuse () ; } settle_counter_preparation_posts (actual , binding , budget) }"#,
            ),
            (
                firestore,
                "PendingEpochRead",
                "new",
                r#"{ Self { budget : Some (budget) , observation : None , state : PendingEpochReadState :: Entered } }"#,
            ),
            (
                firestore,
                "PendingEpochRead",
                "remaining_native",
                r#"{ let result = if let Some (observed) = & mut self . observation { observed . budget . remaining_native (acquisition) } else if let Some (budget) = & mut self . budget { budget . remaining_native (acquisition) } else { Err (anyhow :: anyhow ! ("security_epoch_retained_read_budget_missing")) } ; if result . is_err () { self . refuse () ; } result }"#,
            ),
            (
                firestore,
                "PendingEpochRead",
                "refuse",
                r#"{ self . state = PendingEpochReadState :: Refused ; if let Some (observed) = & mut self . observation { observed . refuse () ; } }"#,
            ),
            (
                firestore,
                "PendingEpochRead",
                "move_ready",
                r#"{ if self . state != PendingEpochReadState :: Ready || self . observation . is_none () || self . budget . is_some () { self . refuse () ; anyhow :: bail ! ("security_epoch_retained_read_not_ready") ; } let observed = self . observation . take () . expect ("prevalidated whole read observation") ; self . state = PendingEpochReadState :: Transferred ; Ok (observed) }"#,
            ),
            (
                firestore,
                "PendingEpochRead",
                "drop",
                r#"{ if self . state != PendingEpochReadState :: Transferred { self . refuse () ; } }"#,
            ),
            (
                firestore,
                "TOP",
                "read_with_budget",
                r#"{ let mut pending = PendingEpochRead :: new (budget) ; read_with_budget_retained (port , names , & mut pending) ? ; pending . move_ready () }"#,
            ),
            (
                firestore,
                "TOP",
                "read_with_budget_retained",
                r#"{ let requested = std :: panic :: catch_unwind (std :: panic :: AssertUnwindSafe (| | { ensure ! (pending . state == PendingEpochReadState :: Entered && pending . budget . is_some () && pending . observation . is_none () , "security_epoch_read_attempt_spent") ; let budget = pending . budget . as_mut () . expect ("installed actual read budget") ; let mut snapshot = read_once (port , budget , names) ? ; if names . activate . is_none () && let Some (Versioned { value : AuthorityRecord { phase : Phase :: ActiveFirstHolder { completion } , .. } , .. }) = & snapshot . root { let operation = completion . operation . clone () ; let complete = Names :: new (& names . selection , & names . bootstrap , Some (& operation)) ? ; snapshot = read_once (port , budget , & complete) ? ; ensure ! (matches ! (& snapshot . root , Some (root) if matches ! (& root . value . phase , Phase :: ActiveFirstHolder { completion } if completion . operation == operation)) , "security_epoch_discovery_state_changed") ; } kernel :: reconcile (& names . selection , & Request :: CreateInitialAuthority { bootstrap : names . bootstrap . clone () , } , & snapshot ,) ? ; budget . remaining_decoding (port) ? ; let selection = Digest :: of (& names . selection) ? ; let budget = pending . budget . take () . expect ("prevalidated actual read budget") ; pending . observation = Some (EpochObservation { selection , snapshot , budget , valid : true , local : PhantomData , }) ; pending . state = PendingEpochReadState :: Ready ; Ok (()) })) ; if ! matches ! (& requested , Ok (Ok (()))) { pending . refuse () ; } match requested { Err (panic) => std :: panic :: resume_unwind (panic) , Ok (result) => result } }"#,
            ),
        ];
        expected.into_iter().all(|(text, owner, name, expected)| {
            let actual = if owner == "TOP" {
                let found: Vec<_> = syn::parse_file(text)
                    .unwrap()
                    .items
                    .into_iter()
                    .filter_map(|item| match item {
                        syn::Item::Fn(f) if f.sig.ident == name => Some(f.block),
                        _ => None,
                    })
                    .collect();
                if found.len() != 1 {
                    return false;
                }
                *found.into_iter().next().unwrap()
            } else {
                parsed_completed_body(text, owner, name)
            };
            same_completed_body(&actual, expected)
        })
    }

    #[test]
    fn retained_coherent_read_actual_dispatch_keeps_old_budget_candidate_and_every_independent_post()
     {
        use quote::ToTokens as _;
        let source = include_str!("connection.rs");
        let firestore = include_str!("../firestore.rs");
        assert!(retained_coherent_read_shape(source, firestore));
        for (in_firestore, owner, name, from, to) in [
            (
                false,
                "CounterRequest",
                "read_retained",
                "pending . enter (self)",
                "Ok(())",
            ),
            (
                false,
                "CounterRequest",
                "read_retained",
                "self . check (stage)",
                "Ok(())",
            ),
            (
                false,
                "CounterRequest",
                "read_retained",
                "self . request . acquisition . budget ()",
                "foreign.budget()",
            ),
            (
                false,
                "CounterRequest",
                "read_retained",
                "self . post_retained_read (stage , pending)",
                "Ok(())",
            ),
            (
                false,
                "CounterRequest",
                "read_retained",
                "pending . state = CounterReadState :: Checked ;",
                "",
            ),
            (
                false,
                "CounterRequest",
                "post_retained_read",
                "self . check (stage)",
                "Ok(())",
            ),
            (
                false,
                "CounterRequest",
                "post_retained_read",
                "pending . require_request (self)",
                "Ok(())",
            ),
            (
                false,
                "CounterRequest",
                "post_retained_read",
                "remaining_native",
                "remaining_replaced",
            ),
            (
                false,
                "PendingCounterRead",
                "refuse",
                "valid . set (false) ;",
                "",
            ),
            (
                false,
                "PendingCounterRead",
                "refuse",
                "original . refuse () ;",
                "",
            ),
            (
                false,
                "PendingCounterRead",
                "refuse",
                "read . refuse () ;",
                "",
            ),
            (
                false,
                "PendingCounterRead",
                "drop",
                "self . refuse () ;",
                "",
            ),
            (
                false,
                "PendingCounterRead",
                "require_binding",
                "Rc :: ptr_eq (captured , valid)",
                "true",
            ),
            (
                false,
                "PendingCounterRead",
                "require_binding",
                "require_same",
                "unchecked_same",
            ),
            (
                true,
                "PendingEpochRead",
                "remaining_native",
                "WHOLE_BODY",
                "{Ok(std::time::Duration::from_secs(1))}",
            ),
            (
                true,
                "PendingEpochRead",
                "refuse",
                "self . state = PendingEpochReadState :: Refused ;",
                "",
            ),
            (
                true,
                "PendingEpochRead",
                "move_ready",
                "self . state != PendingEpochReadState :: Ready",
                "false",
            ),
            (true, "PendingEpochRead", "drop", "self . refuse () ;", ""),
            (
                true,
                "TOP",
                "read_with_budget_retained",
                "kernel :: reconcile",
                "unchecked_reconcile",
            ),
            (
                true,
                "TOP",
                "read_with_budget_retained",
                "budget . remaining_decoding (port)",
                "Ok(())",
            ),
            (
                true,
                "TOP",
                "read_with_budget_retained",
                "Digest :: of (& names . selection)",
                "foreign_selection()",
            ),
            (
                true,
                "TOP",
                "read_with_budget_retained",
                "pending . refuse () ;",
                "",
            ),
            (
                true,
                "TOP",
                "read_with_budget",
                "pending . move_ready ()",
                "foreign_observation()",
            ),
        ] {
            let mut file = syn::parse_file(if in_firestore { firestore } else { source }).unwrap();
            let mut selected = 0;
            let rewrite = |body: &mut syn::Block| {
                let rendered = completed_tokens(body.to_token_stream());
                if from == "WHOLE_BODY" {
                    *body = syn::parse_str(to).unwrap();
                } else {
                    assert_eq!(
                        rendered.matches(from).count(),
                        1,
                        "actual {owner}::{name} mutation target"
                    );
                    *body = syn::parse_str(&rendered.replacen(from, to, 1)).unwrap();
                }
            };
            for item in &mut file.items {
                if owner == "TOP" {
                    if let syn::Item::Fn(f) = item
                        && f.sig.ident == name
                    {
                        selected += 1;
                        rewrite(&mut f.block);
                    }
                    continue;
                }
                let syn::Item::Impl(item) = item else {
                    continue;
                };
                if !matches!(&*item.self_ty,syn::Type::Path(p)if p.path.segments.len()==1 && p.path.segments[0].ident==owner)
                {
                    continue;
                }
                for member in &mut item.items {
                    if let syn::ImplItem::Fn(f) = member
                        && f.sig.ident == name
                    {
                        selected += 1;
                        rewrite(&mut f.block);
                    }
                }
            }
            assert_eq!(selected, 1);
            let changed = file.to_token_stream().to_string();
            assert!(
                !retained_coherent_read_shape(
                    if in_firestore { source } else { &changed },
                    if in_firestore { &changed } else { firestore }
                ),
                "bypass {owner}::{name}"
            );
        }
    }

    fn retained_initial_validation_shape(source: &str, firestore: &str) -> bool {
        let expected = [
            (
                source,
                "CounterRequest",
                "check_retained_initial_snapshot",
                r#"{
                self.retained_initial_source_selection_data(stage,pending,selection,completion,activation).map(|_|())
            }"#,
            ),
            (
                firestore,
                "PendingEpochRead",
                "initial_source_selection_data",
                r#"{
                let result=(|| {
                    ensure!(self.state==PendingEpochReadState::Ready && self.budget.is_none(),"security_epoch_retained_read_not_ready");
                    let observed=self.observation.as_ref().filter(|observed|observed.valid).ok_or_else(||anyhow::anyhow!("security_epoch_observation_refused"))?;
                    let root=observed.snapshot.root.as_ref().ok_or_else(||anyhow::anyhow!("backup_source_authority_missing"))?;
                    Ok((root.value.epoch,root.value.bootstrap.manifest.artifact.clone(),))
                })();
                if result.is_err() {self.refuse();}
                result
            }"#,
            ),
            (
                source,
                "CounterRequest",
                "retained_initial_source_selection_data",
                r#"{
                let requested=std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    pending.require_request(self)?;
                    ensure!(pending.state==CounterReadState::Checked,"epoch_counter_read_not_checked");
                    self.check(stage)?;
                    pending.read.as_mut().ok_or_else(||anyhow::anyhow!("epoch_counter_read_budget_missing"))?
                        .check_initial_snapshot_data(selection,completion,activation)?;
                    pending.read.as_mut().expect("validated retained initial candidate").initial_source_selection_data()
                }));
                let posted=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||{self.post_retained_read(stage,pending)}));
                if !matches!(&requested,Ok(Ok(_))) || !matches!(&posted,Ok(Ok(()))) {self.refuse();pending.refuse();}
                settle_counter_read_result(requested,posted)
            }"#,
            ),
            (
                firestore,
                "PendingEpochRead",
                "check_initial_snapshot_data",
                r#"{
                let requested=std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    ensure!(self.state==PendingEpochReadState::Ready && self.budget.is_none() && self.observation.is_some(),"security_epoch_retained_read_not_ready");
                    let observed=self.observation.as_mut().expect("retained whole candidate");
                    observed.check_binding(selection)?;
                    super::bootstrap::check_active_snapshot(selection,completion,activation,observed.snapshot(),)
                }));
                if !matches!(&requested,Ok(Ok(()))) {self.refuse();}
                match requested {Err(panic)=>std::panic::resume_unwind(panic),Ok(result)=>result}
            }"#,
            ),
        ];
        expected.into_iter().all(|(text, owner, name, expected)| {
            same_completed_body(&parsed_completed_body(text, owner, name), expected)
        })
    }

    #[test]
    fn retained_initial_validation_binds_the_actual_candidate_and_independently_posts_before_transfer()
     {
        use quote::ToTokens as _;
        let source = include_str!("connection.rs");
        let firestore = include_str!("../firestore.rs");
        assert!(retained_initial_validation_shape(source, firestore));
        for (lower, owner, name, from, to) in [
            (
                false,
                "CounterRequest",
                "check_retained_initial_snapshot",
                "self . retained_initial_source_selection_data (stage , pending , selection , completion , activation)",
                "Ok((foreign_epoch(),foreign_artifact()))",
            ),
            (
                false,
                "CounterRequest",
                "retained_initial_source_selection_data",
                ". initial_source_selection_data ()",
                ". substituted_selection ()",
            ),
            (
                true,
                "PendingEpochRead",
                "initial_source_selection_data",
                "self . state == PendingEpochReadState :: Ready",
                "true",
            ),
            (
                true,
                "PendingEpochRead",
                "initial_source_selection_data",
                "self . budget . is_none ()",
                "true",
            ),
            (
                true,
                "PendingEpochRead",
                "initial_source_selection_data",
                "observed . valid",
                "true",
            ),
            (
                true,
                "PendingEpochRead",
                "initial_source_selection_data",
                "root . value . epoch",
                "foreign_epoch()",
            ),
            (
                true,
                "PendingEpochRead",
                "initial_source_selection_data",
                "root . value . bootstrap . manifest . artifact . clone ()",
                "foreign_artifact()",
            ),
            (
                true,
                "PendingEpochRead",
                "initial_source_selection_data",
                "self . refuse () ;",
                "",
            ),
            (
                false,
                "CounterRequest",
                "retained_initial_source_selection_data",
                "pending . require_request (self)",
                "Ok(())",
            ),
            (
                false,
                "CounterRequest",
                "retained_initial_source_selection_data",
                "pending . state == CounterReadState :: Checked",
                "true",
            ),
            (
                false,
                "CounterRequest",
                "retained_initial_source_selection_data",
                "self . check (stage)",
                "Ok(())",
            ),
            (
                false,
                "CounterRequest",
                "retained_initial_source_selection_data",
                ". check_initial_snapshot_data (selection , completion , activation)",
                ". check_initial_snapshot_data (selection , completion , &foreign_activation())",
            ),
            (
                false,
                "CounterRequest",
                "retained_initial_source_selection_data",
                "self . post_retained_read (stage , pending)",
                "Ok(())",
            ),
            (
                false,
                "CounterRequest",
                "retained_initial_source_selection_data",
                "self . refuse () ;",
                "",
            ),
            (
                false,
                "CounterRequest",
                "retained_initial_source_selection_data",
                "pending . refuse () ;",
                "",
            ),
            (
                false,
                "CounterRequest",
                "retained_initial_source_selection_data",
                "settle_counter_read_result (requested , posted)",
                "Ok(())",
            ),
            (
                true,
                "PendingEpochRead",
                "check_initial_snapshot_data",
                "self . state == PendingEpochReadState :: Ready",
                "true",
            ),
            (
                true,
                "PendingEpochRead",
                "check_initial_snapshot_data",
                "self . budget . is_none ()",
                "true",
            ),
            (
                true,
                "PendingEpochRead",
                "check_initial_snapshot_data",
                "self . observation . is_some ()",
                "true",
            ),
            (
                true,
                "PendingEpochRead",
                "check_initial_snapshot_data",
                "observed . check_binding (selection)",
                "Ok(())",
            ),
            (
                true,
                "PendingEpochRead",
                "check_initial_snapshot_data",
                "super :: bootstrap :: check_active_snapshot (selection , completion , activation , observed . snapshot ())",
                "Ok(())",
            ),
            (
                true,
                "PendingEpochRead",
                "check_initial_snapshot_data",
                "self . refuse () ;",
                "",
            ),
            (
                true,
                "PendingEpochRead",
                "check_initial_snapshot_data",
                "std :: panic :: resume_unwind (panic)",
                "Ok(())",
            ),
        ] {
            let text = if lower { firestore } else { source };
            let mut parsed = syn::parse_file(text).unwrap();
            let mut targets = 0;
            for item in &mut parsed.items {
                let syn::Item::Impl(item) = item else {
                    continue;
                };
                if !matches!(&*item.self_ty,syn::Type::Path(p)if p.path.segments.len()==1 && p.path.segments[0].ident==owner)
                {
                    continue;
                }
                for member in &mut item.items {
                    let syn::ImplItem::Fn(method) = member else {
                        continue;
                    };
                    if method.sig.ident != name {
                        continue;
                    }
                    targets += 1;
                    let body = completed_tokens(method.block.to_token_stream());
                    assert_eq!(
                        body.matches(from).count(),
                        1,
                        "actual {owner}::{name} mutation target"
                    );
                    method.block = syn::parse_str(&body.replacen(from, to, 1)).unwrap();
                }
            }
            assert_eq!(targets, 1);
            let changed = parsed.to_token_stream().to_string();
            assert!(
                !retained_initial_validation_shape(
                    if lower { source } else { &changed },
                    if lower { &changed } else { firestore }
                ),
                "{owner}::{name} bypass"
            );
        }
    }
}
