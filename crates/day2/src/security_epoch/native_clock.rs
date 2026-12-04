//! Process-local acquisition origin. This observes an actual Linux continuous
//! clock; it does not qualify a runtime profile, workload, file or authority.
//! The serving bootstrap context factory remains unavailable.

use super::firestore::{Budget, Sample};
use anyhow::{Result, ensure};
use day2_capabilities::Digest;
use std::{cell::Cell, marker::PhantomData, rc::Rc, time::Duration};

const MAX_ACQUISITION: Duration = Duration::from_secs(5);

/// Only the initial first-holder rendezvous/exchange may spend this original
/// interval. The composed path estimate was about 6.3s; the actual former 5s run refused
/// at 5.001s: 2.003s role, 0.017s Ready, 0.985s file, 1.996s peer. The user
/// selected ten seconds without dropping fresh-content checks. Ordinary acquisitions,
/// including the role-authentication subphase, remain capped at five seconds.
pub(in crate::security_epoch) const INITIAL_FIRST_HOLDER_HANDSHAKE_LIMIT: Duration =
    Duration::from_secs(10);

/// User-approved ceiling for EACH original storage-bootstrap action only.
/// Temporary pending the kernel-integrity/Firestore redesign: the 2026-10-23
/// paired-read run completed reserve in 29.809998s, then its next dispatch
/// exhausted 30.001722s during announcement, before acknowledgement/release.
/// Sixty seconds permits measuring the complete path; it establishes no margin.
/// Role/provider authentication and ordinary serving remain five seconds, and
/// all freshness checks, shorter caps and exclusive deadlines remain unchanged.
pub(in crate::security_epoch) const STORAGE_BOOTSTRAP_LIMIT: Duration = Duration::from_secs(60);

/// Read-only metadata diagnostics retain their separate existing ten seconds.
/// They cannot create a file, join the bootstrap peer or install a writer.
pub(in crate::security_epoch) const STORAGE_METADATA_OBSERVATION_LIMIT: Duration =
    Duration::from_secs(10);

#[derive(Clone, Copy, PartialEq, Eq)]
enum AcquisitionScope {
    Current,
    InitialFirstHolder,
    StorageBootstrap,
    StorageMetadataObservation,
}

impl AcquisitionScope {
    fn limit(self) -> Duration {
        match self {
            Self::Current => MAX_ACQUISITION,
            Self::InitialFirstHolder => INITIAL_FIRST_HOLDER_HANDSHAKE_LIMIT,
            Self::StorageBootstrap => STORAGE_BOOTSTRAP_LIMIT,
            Self::StorageMetadataObservation => STORAGE_METADATA_OBSERVATION_LIMIT,
        }
    }
}

/// One original interval for code, identity, credentials, metadata and epoch I/O.
/// No production scalar/config constructor, clock replacement or renewal exists.
pub(crate) struct NativeAcquisition {
    scope: AcquisitionScope,
    domain: Digest,
    identity_domain: Digest,
    process: u32,
    origin: Duration,
    observation: Rc<Cell<OriginalObservation>>,
    connection_observation: Option<Rc<Cell<OriginalObservation>>>,
    deadline: Duration,
    valid: bool,
    local: PhantomData<Rc<()>>,
    #[cfg(test)]
    fixture_time: Option<Duration>,
}

/// Caller-owned custody for one actual narrowed child. Empty/spent state is
/// not a clock, stage, current observation or permission. A Source root must
/// retain this SAME attempt through its independent posts on Err or unwind.
pub(super) struct PendingNativeNarrow {
    child: Option<NativeAcquisition>,
    parent: Option<NativeNarrowParent>,
    state: Rc<Cell<NativeNarrowState>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum NativeNarrowState {
    Fresh,
    Entered,
    Sampled,
    Refused,
    Transferred,
}

struct NativeNarrowParent {
    // Comparison only, never dereferenced. These actual objects cannot move
    // during the fixed synchronous stage body that captures and checks them.
    parent: *const NativeAcquisition,
    stage: Option<*const ()>,
    refusal: NativeOriginalRefusal,
}

/// Negative unwind disposition, never a ready/take capability. The root's
/// actual child remains in its slot when this local guard refuses it.
pub(super) struct NativeNarrowFailure {
    state: Rc<Cell<NativeNarrowState>>,
    refusal: NativeOriginalRefusal,
}

impl PendingNativeNarrow {
    pub(super) fn empty() -> Self {
        Self {
            child: None,
            parent: None,
            state: Rc::new(Cell::new(NativeNarrowState::Fresh)),
        }
    }

    pub(super) fn enter(
        &mut self,
        parent: &mut NativeAcquisition,
        stage: Option<*const ()>,
    ) -> Result<NativeNarrowFailure> {
        let fresh = self.state.replace(NativeNarrowState::Entered) == NativeNarrowState::Fresh;
        if !fresh || self.child.is_some() || self.parent.is_some() {
            self.refuse();
            parent.refuse();
            anyhow::bail!("epoch_native_narrow_attempt_spent");
        }
        // Spend before purpose, clock or native checks. A failed empty attempt
        // cannot be re-entered with this or any other parent/stage.
        self.parent = Some(NativeNarrowParent {
            parent: std::ptr::from_ref(parent),
            stage,
            refusal: parent.retained_refusal(),
        });
        Ok(NativeNarrowFailure {
            state: Rc::clone(&self.state),
            refusal: parent.retained_refusal(),
        })
    }

    pub(super) fn require_context(
        &self,
        parent: &NativeAcquisition,
        stage: Option<*const ()>,
    ) -> Result<()> {
        let checked = (|| {
            let held = self
                .parent
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("epoch_native_narrow_parent_missing"))?;
            ensure!(
                matches!(
                    self.state.get(),
                    NativeNarrowState::Entered | NativeNarrowState::Sampled
                ) && held.parent == std::ptr::from_ref(parent)
                    && held.stage == stage,
                "epoch_native_narrow_parent_or_stage_changed"
            );
            // Identity only, not liveness or clock permission. The existing
            // parent.sample remains the FIRST refusal/time producer below;
            // require_same would replace its original refused error here.
            let connection_same = match (
                &held.refusal.connection_observation,
                &parent.connection_observation,
            ) {
                (None, None) => true,
                (Some(held), Some(actual)) => Rc::ptr_eq(held, actual),
                _ => false,
            };
            ensure!(
                Rc::ptr_eq(&held.refusal.observation, &parent.observation) && connection_same,
                "epoch_native_narrow_original_identity_changed"
            );
            Ok(())
        })();
        if checked.is_err() {
            self.refuse();
            parent.retained_refusal().refuse();
        }
        checked
    }

    pub(super) fn narrow_io(
        &mut self,
        stage: &mut super::native_enrollment::EnrolledRoleStage<'_>,
        max_lease_seconds: u32,
    ) -> Result<NativeAcquisition> {
        let _failure = stage.enter_pending_narrow(self)?;
        // Concrete owning-stage body only. It preserves purpose/check,
        // construction+sample, ONE final same-stage check, in that order.
        stage.construct_pending_narrow(self, max_lease_seconds)?;
        // No callback, I/O, wait, profile/reader work or renewed observation can
        // occur between that final stage post and moving this SAME child.
        self.take_sampled()
    }

    // No sibling can take a sampled child or bypass the concrete stage post.
    // Clock-only narrow also uses this private move after the SAME constructor.
    fn take_sampled(&mut self) -> Result<NativeAcquisition> {
        if self.state.get() != NativeNarrowState::Sampled || self.child.is_none() {
            self.refuse();
            anyhow::bail!("epoch_native_narrow_child_not_sampled");
        }
        self.state.set(NativeNarrowState::Transferred);
        Ok(self.child.take().expect("checked held native child"))
    }

    pub(super) fn refuse(&self) {
        self.state.set(NativeNarrowState::Refused);
        if let Some(parent) = &self.parent {
            parent.refusal.refuse();
        }
    }
}

impl Drop for PendingNativeNarrow {
    fn drop(&mut self) {
        if self.state.get() != NativeNarrowState::Transferred {
            self.refuse();
        }
    }
}

impl Drop for NativeNarrowFailure {
    fn drop(&mut self) {
        if self.state.get() != NativeNarrowState::Transferred {
            self.state.set(NativeNarrowState::Refused);
            self.refusal.refuse();
        }
    }
}

/// Negative capability for an actual retained original and its connection join.
/// It can only refuse; there is no sample, clock, deadline or permission output.
/// This is safe to invoke during unwind while a resource RefCell is borrowed.
pub(super) struct NativeOriginalRefusal {
    observation: Rc<Cell<OriginalObservation>>,
    connection_observation: Option<Rc<Cell<OriginalObservation>>>,
}

impl NativeOriginalRefusal {
    /// Identity and negative disposition only. In particular this never
    /// samples a completed original or proves that any clock is still live.
    pub(super) fn require_same(&self, other: &Self) -> Result<()> {
        let connection_same = match (&self.connection_observation, &other.connection_observation) {
            (Some(first), Some(second)) => Rc::ptr_eq(first, second),
            (None, None) => true,
            _ => false,
        };
        let refused = |original: &Self| {
            original.observation.get().refused
                || original
                    .connection_observation
                    .as_ref()
                    .is_some_and(|shared| shared.get().refused)
        };
        if !Rc::ptr_eq(&self.observation, &other.observation)
            || !connection_same
            || refused(self)
            || refused(other)
        {
            self.refuse();
            other.refuse();
            anyhow::bail!("epoch_native_original_identity_changed_or_refused");
        }
        Ok(())
    }

    pub(super) fn refuse(&self) {
        self.observation.set(OriginalObservation {
            refused: true,
            ..self.observation.get()
        });
        if let Some(shared) = &self.connection_observation {
            shared.set(OriginalObservation {
                refused: true,
                ..shared.get()
            });
        }
    }

    /// Fixed scheduled-backup abandonment cleanup, never a positive check or
    /// retirement witness. Only actual prior clock retirement makes disposal
    /// inert; an already refused original/connection can never be repaired.
    /// Explicit native refusal and every check/error path still use refuse().
    pub(super) fn refuse_abandoned_backup(&self) {
        let observed = self.observation.get();
        if observed.retired_at.is_none()
            || observed.refused
            || self
                .connection_observation
                .as_ref()
                .is_some_and(|shared| shared.get().refused)
        {
            self.refuse();
        }
    }
}

// Every actual narrowed view shares this original observation, including the
// enrolled role parent. A parent observation is visible BEFORE the next child
// sample/send, not imported only at a later handoff. Refusal cannot be repaired
// by discarding a child or by a later recovering clock. Deadlines remain per
// view and are never widened; this is not a grant or a scalar clock factory.
#[derive(Clone, Copy)]
struct OriginalObservation {
    latest: Duration,
    refused: bool,
    // Original permission ends without deleting the admitted clock history.
    retired_at: Option<Duration>,
}

/// The actual completed admission's clock continuity, never its permission or
/// deadline. Only consuming that live acquisition creates this connection
/// anchor. Each later request has a distinct domain and bounded interval while
/// retaining this private identity join and the same rewind/refusal latch.
pub(super) struct NativeConnectionClock {
    identity_domain: Digest,
    process: u32,
    observation: Rc<Cell<OriginalObservation>>,
}

const _: () = {
    macro_rules! assert_not_impl {
        ($bound:path) => {{
            trait Ambiguous<T> {
                fn check() {}
            }
            impl<T: ?Sized> Ambiguous<()> for T {}
            impl<T: ?Sized + $bound> Ambiguous<u8> for T {}
            let _ = <NativeConnectionClock as Ambiguous<_>>::check;
            let _ = <NativeOriginalRefusal as Ambiguous<_>>::check;
            let _ = <PendingNativeNarrow as Ambiguous<_>>::check;
            let _ = <NativeNarrowFailure as Ambiguous<_>>::check;
            let _ = <NativeNarrowParent as Ambiguous<_>>::check;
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

impl NativeConnectionClock {
    pub(super) fn refuse(&mut self) {
        self.observation.set(OriginalObservation {
            refused: true,
            ..self.observation.get()
        });
    }

    /// Bind the actual preselection original after its retained native task and
    /// namespace anchors join the selected owner. No scalar clock restoration,
    /// new origin, entropy or deadline widening is permitted at this handoff.
    pub(super) fn bind_captured_current(
        &mut self,
        mut original: NativeAcquisition,
    ) -> Result<NativeAcquisition> {
        if let Err(error) = original.require_scope(AcquisitionScope::Current) {
            self.observation.set(OriginalObservation {
                refused: true,
                ..self.observation.get()
            });
            return Err(error);
        }
        self.join_request(original)
    }

    /// Retire only the actual still-live original joined to this admitted
    /// connection. This grants nothing, captures no clock and settles no owner.
    /// The fixed restore finalizer still owes real ACK/posts and old closes.
    pub(super) fn retire_checked(&mut self, original: &mut NativeAcquisition) -> Result<()> {
        let requested = (|| {
            let same_anchor = match &original.connection_observation {
                Some(shared) => {
                    Rc::ptr_eq(shared, &self.observation)
                        && !Rc::ptr_eq(&original.observation, &self.observation)
                }
                None => Rc::ptr_eq(&original.observation, &self.observation),
            };
            ensure!(
                same_anchor
                    && !self.observation.get().refused
                    && original.identity_domain == self.identity_domain
                    && original.process == self.process,
                "epoch_native_retirement_connection_changed"
            );
            // The real final sample uses the SAME old interval. Expiry,
            // rewind and refusal remain terminal, never completion.
            original.require_scope(AcquisitionScope::Current)?;
            let observed = original.observation.get();
            original.observation.set(OriginalObservation {
                retired_at: Some(observed.latest),
                ..observed
            });
            original.valid = false;
            Ok(())
        })();
        if requested.is_err() {
            original.refuse();
            self.observation.set(OriginalObservation {
                refused: true,
                ..self.observation.get()
            });
        }
        requested
    }

    pub(super) fn begin_current(&mut self) -> Result<NativeAcquisition> {
        self.begin(AcquisitionScope::Current)
    }

    pub(super) fn begin_initial_first_holder(&mut self) -> Result<NativeAcquisition> {
        self.begin(AcquisitionScope::InitialFirstHolder)
    }

    pub(super) fn begin_storage_bootstrap(&mut self) -> Result<NativeAcquisition> {
        self.begin(AcquisitionScope::StorageBootstrap)
    }

    pub(super) fn begin_storage_metadata_observation(&mut self) -> Result<NativeAcquisition> {
        self.begin(AcquisitionScope::StorageMetadataObservation)
    }

    fn begin(&mut self, scope: AcquisitionScope) -> Result<NativeAcquisition> {
        let result = (|| {
            // Capture the new origin before entropy, owner checks or I/O.
            let request = NativeAcquisition::begin_bounded(scope, scope.limit())?;
            self.join_request(request)
        })();
        if result.is_err() {
            self.observation.set(OriginalObservation {
                refused: true,
                ..self.observation.get()
            });
        }
        result
    }

    fn join_request(&mut self, mut request: NativeAcquisition) -> Result<NativeAcquisition> {
        let result = (|| {
            request.sample()?;
            let prior = self.observation.get();
            ensure!(
                !prior.refused
                    && request.process == self.process
                    && request.origin >= prior.latest
                    && request.connection_observation.is_none(),
                "epoch_native_connection_clock_refused"
            );
            request.identity_domain = self.identity_domain.clone();
            request.connection_observation = Some(Rc::clone(&self.observation));
            request.sample()?;
            Ok(())
        })();
        if let Err(error) = result {
            request.refuse();
            self.observation.set(OriginalObservation {
                refused: true,
                ..self.observation.get()
            });
            return Err(error);
        }
        Ok(request)
    }
}

/// Read-only historical DATA from the same original's existing samples. This
/// cannot sample a clock, check validity, change a deadline or restore an owner.
/// It may outlive the refused owner solely so diagnostics can run after unwind.
pub(super) struct AcquisitionProgress {
    origin: Duration,
    observation: Rc<Cell<OriginalObservation>>,
    request_domain: Digest,
    enrolled_incarnation: Option<Digest>,
}

/// Redacted historical commitments, never a current permission or owner.
/// There is no inverse native constructor from either digest.
#[derive(Clone, serde::Serialize)]
pub(super) struct EnrolledRequestDiagnosticData {
    pub enrolled_incarnation: Digest,
    pub request_original: Digest,
}

impl AcquisitionProgress {
    pub(super) fn with_enrollment_data(mut self, incarnation: Digest) -> Self {
        self.enrolled_incarnation = Some(incarnation);
        self
    }

    pub(super) fn historical_request_binding_data(&self) -> Result<EnrolledRequestDiagnosticData> {
        let enrolled_incarnation = self
            .enrolled_incarnation
            .clone()
            .ok_or_else(|| anyhow::anyhow!("native_enrollment_diagnostic_binding_unavailable"))?;
        Ok(EnrolledRequestDiagnosticData {
            enrolled_incarnation,
            request_original: Digest::of(&(
                "day2-native-request-diagnostic-commitment-v1",
                &self.request_domain,
            ))?,
        })
    }

    pub(super) fn last_checked_elapsed_micros(&self) -> Option<u32> {
        let observed = self.observation.get();
        observed
            .retired_at
            .unwrap_or(observed.latest)
            .checked_sub(self.origin)
            .and_then(|elapsed| elapsed.as_micros().try_into().ok())
    }
}

impl NativeAcquisition {
    /// The first clock read precedes entropy and every subsequent observation.
    /// Linux qualification of the selected deployment profile is a separate gate.
    pub(super) fn begin(max_lease_seconds: u32) -> Result<Self> {
        ensure!(
            (1..=60).contains(&max_lease_seconds),
            "epoch_native_acquisition_bound"
        );
        Self::begin_bounded(
            AcquisitionScope::Current,
            MAX_ACQUISITION.min(Duration::from_secs(u64::from(max_lease_seconds))),
        )
    }

    pub(super) fn require_storage_bootstrap(&mut self) -> Result<()> {
        self.require_scope(AcquisitionScope::StorageBootstrap)
    }

    pub(super) fn require_storage_metadata_observation(&mut self) -> Result<()> {
        self.require_scope(AcquisitionScope::StorageMetadataObservation)
    }

    fn require_scope(&mut self, scope: AcquisitionScope) -> Result<()> {
        let result = (|| {
            ensure!(
                self.scope == scope,
                "epoch_native_acquisition_purpose_changed"
            );
            self.sample().map(|_| ())
        })();
        if result.is_err() {
            self.refuse();
        }
        result
    }

    fn begin_bounded(scope: AcquisitionScope, limit: Duration) -> Result<Self> {
        ensure!(limit <= scope.limit(), "epoch_native_acquisition_bound");
        let origin = boottime()?;
        let process = std::process::id();
        let mut nonce = [0_u8; 32];
        crate::host_inputs::Entropy::fill(&crate::host_inputs::SecureEntropy, &mut nonce)?;
        let domain = Digest::of(&("day2-native-epoch-acquisition-v1", process, nonce))?;
        let deadline = origin
            .checked_add(limit)
            .ok_or_else(|| anyhow::anyhow!("epoch_native_clock_overflow"))?;
        let mut acquisition = Self {
            scope,
            identity_domain: domain.clone(),
            domain,
            process,
            origin,
            observation: Rc::new(Cell::new(OriginalObservation {
                latest: origin,
                refused: false,
                retired_at: None,
            })),
            connection_observation: None,
            deadline,
            valid: true,
            local: PhantomData,
            #[cfg(test)]
            fixture_time: None,
        };
        acquisition.sample()?;
        Ok(acquisition)
    }

    pub(super) fn into_connection_clock(mut self) -> Result<NativeConnectionClock> {
        if self.connection_observation.is_some() {
            self.refuse();
            anyhow::bail!("epoch_native_connection_clock_already_attached");
        }
        self.sample()?;
        Ok(NativeConnectionClock {
            identity_domain: self.identity_domain,
            process: self.process,
            observation: self.observation,
        })
    }

    /// A private join to the actual admitted resources, distinct from this
    /// request's fresh domain. It cannot construct or refresh either owner.
    pub(super) fn identity_domain(&mut self) -> Result<Digest> {
        self.sample()?;
        Ok(self.identity_domain.clone())
    }

    pub(super) fn sample(&mut self) -> Result<Sample> {
        ensure!(
            self.valid
                && !self.observation.get().refused
                && self.observation.get().retired_at.is_none()
                && self
                    .connection_observation
                    .as_ref()
                    .is_none_or(|shared| !shared.get().refused),
            "epoch_native_acquisition_refused"
        );
        let result = (|| {
            ensure!(
                std::process::id() == self.process,
                "epoch_native_process_changed"
            );
            #[cfg(test)]
            let now = self.fixture_time.map_or_else(boottime, Ok)?;
            #[cfg(not(test))]
            let now = boottime()?;
            self.observe(now)
        })();
        if result.is_err() {
            self.refuse();
        }
        result
    }

    fn observe(&mut self, now: Duration) -> Result<Sample> {
        let original = self.observation.get();
        ensure!(
            self.valid
                && !original.refused
                && original.retired_at.is_none()
                && self
                    .connection_observation
                    .as_ref()
                    .is_none_or(|shared| !shared.get().refused),
            "epoch_native_acquisition_refused"
        );
        if now < original.latest
            || self
                .connection_observation
                .as_ref()
                .is_some_and(|shared| now < shared.get().latest)
            || now < self.origin
            || now >= self.deadline
        {
            self.refuse();
            anyhow::bail!("epoch_native_clock_rewind_or_expired");
        }
        self.observation.set(OriginalObservation {
            latest: now,
            ..original
        });
        if let Some(shared) = &self.connection_observation {
            shared.set(OriginalObservation {
                latest: now,
                ..shared.get()
            });
        }
        Ok(Sample {
            domain: self.domain.clone(),
            elapsed: now,
        })
    }

    pub(super) fn remaining(&mut self) -> Result<Duration> {
        let sample = self.sample()?;
        self.deadline
            .checked_sub(sample.elapsed)
            .ok_or_else(|| anyhow::anyhow!("epoch_native_acquisition_expired"))
    }

    /// Historical DATA from the last successful sample of this SAME original
    /// interval. Does not read a clock, check validity, issue permission or
    /// change refusal/deadline. An expired check may be later than this value.
    /// Another actual narrowed view may have observed it; it does not establish
    /// this handle's last successful I/O or this handle's current validity.
    pub(super) fn last_checked_elapsed_micros(&self) -> Option<u32> {
        let observed = self.observation.get();
        observed
            .retired_at
            .unwrap_or(observed.latest)
            .checked_sub(self.origin)
            .and_then(|elapsed| elapsed.as_micros().try_into().ok())
    }

    pub(super) fn diagnostic_progress(&self) -> AcquisitionProgress {
        AcquisitionProgress {
            origin: self.origin,
            observation: Rc::clone(&self.observation),
            request_domain: self.domain.clone(),
            enrolled_incarnation: None,
        }
    }

    /// Historical DATA only, for the packet decision reducer after actual
    /// native pre/postchecks. Never samples, renews or reconstructs this owner.
    pub(super) fn historical_interval_observation(&self) -> (Digest, Duration, Duration, Duration) {
        (
            self.domain.clone(),
            self.origin,
            self.deadline,
            self.observation
                .get()
                .retired_at
                .unwrap_or(self.observation.get().latest),
        )
    }

    /// Retain only the ability to refuse this actual original. Cloning these
    /// private cells performs no observation and cannot renew any bound.
    pub(super) fn retained_refusal(&self) -> NativeOriginalRefusal {
        NativeOriginalRefusal {
            observation: Rc::clone(&self.observation),
            connection_observation: self.connection_observation.as_ref().map(Rc::clone),
        }
    }

    pub(super) fn refuse(&mut self) {
        self.valid = false;
        self.observation.set(OriginalObservation {
            refused: true,
            ..self.observation.get()
        });
        if let Some(shared) = &self.connection_observation {
            shared.set(OriginalObservation {
                refused: true,
                ..shared.get()
            });
        }
    }

    pub(super) fn budget(&mut self) -> Result<Budget> {
        match self.scope {
            AcquisitionScope::StorageBootstrap => Budget::from_storage_bootstrap(self),
            AcquisitionScope::StorageMetadataObservation => {
                self.refuse();
                anyhow::bail!("epoch_native_metadata_budget_refused")
            }
            AcquisitionScope::Current | AcquisitionScope::InitialFirstHolder => {
                Budget::from_native_origin(self.sample()?, self.origin, self.deadline)
            }
        }
    }

    /// Budget/clock DATA for the closed Controller construction boundary.
    /// No role, file, provider or permission is created here. The caller must
    /// finish its full same-owner checks and DATA bindings before this leaf.
    pub(super) fn bootstrap_context_budget(&mut self) -> Result<(Sample, Budget, Duration)> {
        let result = (|| {
            self.require_storage_bootstrap()?;
            let mut budget = self.budget()?;
            let (_, deadline) = self.interval_data()?;
            // This fresh observation, not an earlier full-check timestamp,
            // charges all work before the context's original floor is set.
            let sample = self.sample()?;
            let budget = budget.narrow_for_context(
                Sample {
                    domain: sample.domain.clone(),
                    elapsed: sample.elapsed,
                },
                deadline,
            )?;
            Ok((sample, budget, deadline))
        })();
        if result.is_err() {
            self.refuse();
        }
        result
    }

    /// Interval DATA for a signature, never a constructor or renewal.
    pub(super) fn interval_data(&mut self) -> Result<(Duration, Duration)> {
        self.sample()?;
        Ok((self.origin, self.deadline))
    }

    /// Join an actual current-role view into retained read material before
    /// the fixed bootstrap writer consumes it. Both are the SAME original
    /// interval; the retained ceiling may only be shorter. Consume the actual
    /// current child and retain its latest sample, never a caller timestamp or
    /// max that could hide a rewind. This cannot extend a five-second stage.
    pub(super) fn join_current_view(&mut self, current: Self) -> Result<()> {
        self.join_view(current, AcquisitionScope::Current)
    }

    /// Borrow the actual held child through caller posts; same checks as the
    /// consuming wrapper, without extracting a clock or renewing its interval.
    pub(super) fn join_current_view_retained(&mut self, current: &mut Self) -> Result<()> {
        self.join_view_retained(current, AcquisitionScope::Current)
    }

    pub(super) fn join_storage_bootstrap_view(&mut self, current: Self) -> Result<()> {
        self.join_view(current, AcquisitionScope::StorageBootstrap)
    }

    pub(super) fn join_storage_metadata_observation_view(&mut self, current: Self) -> Result<()> {
        self.join_view(current, AcquisitionScope::StorageMetadataObservation)
    }

    fn join_view(&mut self, mut current: Self, scope: AcquisitionScope) -> Result<()> {
        self.join_view_retained(&mut current, scope)
    }

    fn join_view_retained(&mut self, current: &mut Self, scope: AcquisitionScope) -> Result<()> {
        let result = (|| {
            ensure!(
                self.valid
                    && current.valid
                    && self.scope == scope
                    && current.scope == scope
                    && Rc::ptr_eq(&self.observation, &current.observation)
                    && self.domain == current.domain
                    && self.process == current.process
                    && self.origin == current.origin
                    && self.deadline <= current.deadline
                    && self.deadline > self.origin
                    && current.deadline > current.origin
                    && current.deadline - current.origin <= scope.limit(),
                "epoch_native_current_read_clock_changed"
            );
            let sample = current.sample()?;
            self.observe(sample.elapsed)?;
            self.sample()?;
            Ok(())
        })();
        if result.is_err() {
            current.refuse();
            self.refuse();
        }
        result
    }

    /// Exchange the two ACTUAL current views. Both retain the shorter ceiling
    /// and the exact last observed sample, never a maximum of timestamp DATA.
    /// This permits a shorter legitimate lease without widening either side.
    pub(super) fn exchange_current_views(&mut self, other: &mut Self) -> Result<()> {
        self.exchange_views(other, AcquisitionScope::Current)
    }

    /// Negative join for the fixed installed-to-Current handoff. The actual
    /// retired predecessor is identity only: never sample, narrow or revive
    /// its old interval. The distinct request must belong to the SAME actual
    /// connection and pass its own fresh sample. This neither creates a
    /// request nor consumes the separate native socket/cursor transfer.
    pub(super) fn require_retired_predecessor(&mut self, fresh: &mut Self) -> Result<()> {
        let requested = (|| {
            let previous = self.observation.get();
            let retired = previous
                .retired_at
                .ok_or_else(|| anyhow::anyhow!("epoch_native_retired_predecessor_required"))?;
            let previous_connection = self
                .connection_observation
                .as_ref()
                .unwrap_or(&self.observation);
            let next_connection = fresh
                .connection_observation
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("epoch_native_current_connection_required"))?;
            ensure!(
                self.scope == AcquisitionScope::Current
                    && fresh.scope == AcquisitionScope::Current
                    && !previous.refused
                    && !previous_connection.get().refused
                    && Rc::ptr_eq(previous_connection, next_connection)
                    && !Rc::ptr_eq(&self.observation, &fresh.observation)
                    && !Rc::ptr_eq(&fresh.observation, next_connection)
                    && self.identity_domain == fresh.identity_domain
                    && self.process == fresh.process
                    && self.domain != fresh.domain
                    && fresh.origin > self.origin
                    && fresh.origin >= retired,
                "epoch_native_retired_current_connection_changed"
            );
            // Only the new actual request observes time. Its own deadline,
            // high-water mark and permanent refusal remain unchanged.
            fresh.sample().map(|_| ())
        })();
        if requested.is_err() {
            self.refuse();
            fresh.refuse();
        }
        requested
    }

    /// Bind two actual retired peer views before their native socket/cursor
    /// transfer. Equal DATA or two different requests on the same connection
    /// cannot stand in for the SAME original observation. Only fresh is sampled.
    pub(super) fn require_same_retired_peer(
        &mut self,
        peer: &mut Self,
        fresh: &mut Self,
    ) -> Result<()> {
        let requested = (|| {
            ensure!(
                Rc::ptr_eq(&self.observation, &peer.observation)
                    && self.domain == peer.domain
                    && self.origin == peer.origin,
                "epoch_native_retired_peer_original_changed"
            );
            self.require_retired_predecessor(fresh)?;
            peer.require_retired_predecessor(fresh)
        })();
        if requested.is_err() {
            self.refuse();
            peer.refuse();
            fresh.refuse();
        }
        requested
    }

    pub(super) fn exchange_storage_bootstrap_views(&mut self, other: &mut Self) -> Result<()> {
        self.exchange_views(other, AcquisitionScope::StorageBootstrap)
    }

    pub(super) fn exchange_storage_metadata_observation_views(
        &mut self,
        other: &mut Self,
    ) -> Result<()> {
        self.exchange_views(other, AcquisitionScope::StorageMetadataObservation)
    }

    fn exchange_views(&mut self, other: &mut Self, scope: AcquisitionScope) -> Result<()> {
        let result = (|| {
            ensure!(
                self.valid
                    && other.valid
                    && self.scope == scope
                    && other.scope == scope
                    && Rc::ptr_eq(&self.observation, &other.observation)
                    && self.domain == other.domain
                    && self.process == other.process
                    && self.origin == other.origin
                    && self.deadline > self.origin
                    && other.deadline > other.origin
                    && self.deadline - self.origin <= scope.limit()
                    && other.deadline - other.origin <= scope.limit(),
                "epoch_native_current_read_clock_changed"
            );
            let ceiling = self.deadline.min(other.deadline);
            self.deadline = ceiling;
            other.deadline = ceiling;
            let incoming = other.sample()?;
            self.observe(incoming.elapsed)?;
            let outgoing = self.sample()?;
            other.observe(outgoing.elapsed)?;
            let checked = other.sample()?;
            self.observe(checked.elapsed)?;
            Ok(())
        })();
        if result.is_err() {
            self.refuse();
            other.refuse();
        }
        result
    }

    /// Consume this actual successful authentication child, retaining its last
    /// observation before the parent can continue. No scalar DATA can advance
    /// this clock, replace its origin, widen a deadline or revive a refusal.
    pub(super) fn complete_authentication(&mut self, mut child: Self) -> Result<()> {
        let result = (|| {
            ensure!(
                self.valid
                    && child.valid
                    && self.scope == child.scope
                    && Rc::ptr_eq(&self.observation, &child.observation)
                    && child.domain == self.domain
                    && child.process == self.process
                    && child.origin == self.origin
                    && child.deadline <= self.deadline
                    && self.deadline > self.origin
                    && self.deadline - self.origin <= self.scope.limit()
                    && child.deadline > child.origin
                    && child.deadline - child.origin <= MAX_ACQUISITION,
                "epoch_native_authentication_clock_changed"
            );
            let sample = child.sample()?;
            self.observe(sample.elapsed)?;
            self.sample()?;
            Ok(())
        })();
        if result.is_err() {
            child.refuse();
            self.refuse();
        }
        result
    }

    /// A narrower I/O clock derived from this actual owner, never from stored
    /// DATA. The original domain/origin and spent time are preserved. This
    /// grants no role or provider authority and cannot extend either deadline.
    pub(super) fn narrow(&mut self, max_lease_seconds: u32, ceiling: Duration) -> Result<Self> {
        let mut pending = PendingNativeNarrow::empty();
        self.narrow_retained(max_lease_seconds, ceiling, &mut pending)
    }

    /// The actual affine caller retains failed-child custody through its posts.
    /// Successful transfer moves the same child; no deadline/cell is renewed.
    pub(super) fn narrow_retained(
        &mut self,
        max_lease_seconds: u32,
        ceiling: Duration,
        pending: &mut PendingNativeNarrow,
    ) -> Result<Self> {
        let _failure = pending.enter(self, None)?;
        self.construct_pending_narrow(max_lease_seconds, ceiling, pending, None)?;
        pending.take_sampled()
    }

    /// One shared construction body for clock-only and actual stage-owned I/O
    /// callers. The caller's attempt owns the child BEFORE its first sample.
    pub(super) fn construct_pending_narrow(
        &mut self,
        max_lease_seconds: u32,
        ceiling: Duration,
        pending: &mut PendingNativeNarrow,
        stage: Option<*const ()>,
    ) -> Result<()> {
        let result = (|| {
            pending.require_context(self, stage)?;
            ensure!(
                pending.state.get() == NativeNarrowState::Entered && pending.child.is_none(),
                "epoch_native_narrow_child_already_constructed"
            );
            let sample = self.sample()?;
            ensure!(
                (1..=60).contains(&max_lease_seconds),
                "epoch_native_acquisition_bound"
            );
            let deadline = self
                .origin
                .checked_add(Duration::from_secs(u64::from(max_lease_seconds)))
                .ok_or_else(|| anyhow::anyhow!("epoch_native_clock_overflow"))?
                .min(self.deadline)
                .min(ceiling);
            ensure!(
                sample.elapsed < deadline,
                "epoch_native_narrowed_acquisition_expired"
            );
            pending.child = Some(Self {
                scope: self.scope,
                domain: self.domain.clone(),
                identity_domain: self.identity_domain.clone(),
                process: self.process,
                origin: self.origin,
                observation: Rc::clone(&self.observation),
                connection_observation: self.connection_observation.as_ref().map(Rc::clone),
                deadline,
                valid: true,
                local: PhantomData,
                #[cfg(test)]
                fixture_time: self.fixture_time,
            });
            pending
                .child
                .as_mut()
                .expect("actual installed native child")
                .sample()?;
            pending.state.set(NativeNarrowState::Sampled);
            Ok(())
        })();
        if result.is_err() {
            pending.refuse();
            self.refuse();
        }
        result
    }

    /// Authentication always consumes the first five seconds of THIS origin;
    /// starting a second authentication child cannot restart that interval.
    pub(super) fn narrow_authentication(&mut self) -> Result<Self> {
        self.narrow(5, self.deadline)
    }

    #[cfg(test)]
    pub(super) fn fixture(domain: Digest, process: u32, origin: Duration, limit: Duration) -> Self {
        Self {
            scope: AcquisitionScope::Current,
            identity_domain: domain.clone(),
            domain,
            process,
            origin,
            observation: Rc::new(Cell::new(OriginalObservation {
                latest: origin,
                refused: false,
                retired_at: None,
            })),
            connection_observation: None,
            deadline: origin + limit,
            valid: true,
            local: PhantomData,
            fixture_time: Some(origin),
        }
    }
}

/// Test-only clock controls, not inherent acquisition APIs or native owners.
#[cfg(test)]
pub(super) fn fixture_observe_at(original: &mut NativeAcquisition, now: Duration) {
    assert!(original.fixture_time.is_some(), "fixture clock only");
    original.fixture_time = Some(now);
}

#[cfg(test)]
pub(super) fn fixture_bootstrap(
    domain: Digest,
    process: u32,
    origin: Duration,
) -> NativeAcquisition {
    let mut original = NativeAcquisition::fixture(domain, process, origin, STORAGE_BOOTSTRAP_LIMIT);
    original.scope = AcquisitionScope::StorageBootstrap;
    original
}

#[cfg(target_os = "linux")]
pub(super) fn boottime() -> Result<Duration> {
    let value = rustix::time::clock_gettime_dynamic(rustix::time::DynamicClockId::Boottime)?;
    ensure!(
        value.tv_sec >= 0 && (0..1_000_000_000).contains(&value.tv_nsec),
        "epoch_native_clock_value"
    );
    Ok(Duration::new(
        value.tv_sec.try_into()?,
        value.tv_nsec.try_into()?,
    ))
}

#[cfg(not(target_os = "linux"))]
pub(super) fn boottime() -> Result<Duration> {
    anyhow::bail!("epoch_native_clock_platform_unsupported")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admitted_clock_joins_distinct_requests_without_renewing_old_intervals() {
        // Clock-only DATA fixtures; this constructs no enrolled native owner.
        let admission = NativeAcquisition::fixture(
            Digest::new(b"admission"),
            std::process::id(),
            Duration::from_secs(100),
            MAX_ACQUISITION,
        );
        let admitted_identity = admission.identity_domain.clone();
        let mut connection = admission.into_connection_clock().unwrap();
        let mut first = connection
            .join_request(NativeAcquisition::fixture(
                Digest::new(b"first-request"),
                std::process::id(),
                Duration::from_secs(102),
                MAX_ACQUISITION,
            ))
            .unwrap();
        let first_interval = (first.domain.clone(), first.origin, first.deadline);
        let mut second = connection
            .join_request(NativeAcquisition::fixture(
                Digest::new(b"second-request"),
                std::process::id(),
                Duration::from_secs(104),
                MAX_ACQUISITION,
            ))
            .unwrap();
        assert_ne!(first.domain, second.domain);
        assert_eq!(first.identity_domain, admitted_identity);
        assert_eq!(second.identity_domain, admitted_identity);
        assert!(!Rc::ptr_eq(&first.observation, &second.observation));
        assert!(Rc::ptr_eq(
            first.connection_observation.as_ref().unwrap(),
            second.connection_observation.as_ref().unwrap()
        ));
        assert_eq!(
            (first.domain.clone(), first.origin, first.deadline),
            first_interval
        );
        first.fixture_time = Some(Duration::from_secs(105));
        assert_eq!(first.remaining().unwrap(), Duration::from_secs(2));
        second.fixture_time = Some(Duration::from_secs(105));
        assert_eq!(second.remaining().unwrap(), Duration::from_secs(4));
        // The old request's equality expiry remains terminal even though the
        // later request would otherwise still have two seconds left.
        first.fixture_time = Some(Duration::from_secs(107));
        assert!(first.remaining().is_err());
        second.fixture_time = Some(Duration::from_secs(107));
        assert!(second.remaining().is_err());
    }

    #[test]
    fn admitted_clock_keeps_rewind_and_refusal_between_requests() {
        for case in 0..4 {
            let admission = NativeAcquisition::fixture(
                Digest::new(b"admission"),
                std::process::id(),
                Duration::from_secs(100),
                MAX_ACQUISITION,
            );
            let mut connection = admission.into_connection_clock().unwrap();
            let mut first = connection
                .join_request(NativeAcquisition::fixture(
                    Digest::new(b"first"),
                    std::process::id(),
                    Duration::from_secs(102),
                    MAX_ACQUISITION,
                ))
                .unwrap();
            first.fixture_time = Some(Duration::from_secs(104));
            first.sample().unwrap();
            let mut next = NativeAcquisition::fixture(
                Digest::new(b"next"),
                std::process::id(),
                Duration::from_secs(105),
                MAX_ACQUISITION,
            );
            match case {
                // Recovering after a rewind in the origin is insufficient.
                0 => next.origin = Duration::from_secs(103),
                1 => next.process = next.process.wrapping_add(1),
                2 => next.refuse(),
                _ => first.refuse(),
            }
            assert!(connection.join_request(next).is_err(), "case {case}");
            first.fixture_time = Some(Duration::from_secs(105));
            assert!(first.remaining().is_err(), "case {case}");
            assert!(
                connection
                    .join_request(NativeAcquisition::fixture(
                        Digest::new(b"later"),
                        std::process::id(),
                        Duration::from_secs(106),
                        MAX_ACQUISITION,
                    ))
                    .is_err(),
                "case {case}"
            );
        }
    }

    #[test]
    fn admitted_clock_cannot_hide_a_request_rewind_at_a_later_handoff() {
        let admission = NativeAcquisition::fixture(
            Digest::new(b"admission"),
            std::process::id(),
            Duration::from_secs(100),
            MAX_ACQUISITION,
        );
        let mut connection = admission.into_connection_clock().unwrap();
        let mut first = connection
            .join_request(NativeAcquisition::fixture(
                Digest::new(b"first"),
                std::process::id(),
                Duration::from_secs(102),
                MAX_ACQUISITION,
            ))
            .unwrap();
        let mut second = connection
            .join_request(NativeAcquisition::fixture(
                Digest::new(b"second"),
                std::process::id(),
                Duration::from_secs(103),
                MAX_ACQUISITION,
            ))
            .unwrap();
        first.fixture_time = Some(Duration::from_millis(104_500));
        first.sample().unwrap();
        second.fixture_time = Some(Duration::from_millis(104_250));
        assert!(second.budget().is_err());
        first.fixture_time = Some(Duration::from_millis(104_750));
        assert!(first.remaining().is_err());
    }

    #[test]
    fn admitted_clock_keeps_each_request_diagnostic_samples_separate() {
        let admission = NativeAcquisition::fixture(
            Digest::new(b"admission"),
            std::process::id(),
            Duration::from_secs(100),
            MAX_ACQUISITION,
        );
        let mut connection = admission.into_connection_clock().unwrap();
        let mut first = connection
            .join_request(NativeAcquisition::fixture(
                Digest::new(b"first"),
                std::process::id(),
                Duration::from_secs(102),
                MAX_ACQUISITION,
            ))
            .unwrap();
        let progress = first.diagnostic_progress();
        first.fixture_time = Some(Duration::from_secs(104));
        first.sample().unwrap();
        assert_eq!(progress.last_checked_elapsed_micros(), Some(2_000_000));
        drop(first);
        let mut second = connection
            .join_request(NativeAcquisition::fixture(
                Digest::new(b"second"),
                std::process::id(),
                Duration::from_secs(110),
                MAX_ACQUISITION,
            ))
            .unwrap();
        second.sample().unwrap();
        assert_eq!(progress.last_checked_elapsed_micros(), Some(2_000_000));
        assert_eq!(second.last_checked_elapsed_micros(), Some(0));
    }

    #[test]
    fn captured_current_binding_spends_the_preselection_original_and_shorter_ceiling() {
        // Clock-only model fixtures, never enrolled/native success owners.
        let admission = NativeAcquisition::fixture(
            Digest::new(b"admission"),
            std::process::id(),
            Duration::from_secs(100),
            MAX_ACQUISITION,
        );
        let identity = admission.identity_domain.clone();
        let mut connection = admission.into_connection_clock().unwrap();
        let mut captured = NativeAcquisition::fixture(
            Digest::new(b"before-body-and-scope-selection"),
            std::process::id(),
            Duration::from_secs(102),
            Duration::from_secs(3),
        );
        captured.fixture_time = Some(Duration::from_secs(104));
        captured.sample().unwrap();
        let original = (captured.domain.clone(), captured.origin, captured.deadline);
        let observation = Rc::clone(&captured.observation);
        let mut bound = connection.bind_captured_current(captured).unwrap();
        assert_eq!(
            (bound.domain.clone(), bound.origin, bound.deadline),
            original
        );
        assert_eq!(bound.identity_domain, identity);
        assert!(Rc::ptr_eq(&bound.observation, &observation));
        assert_eq!(bound.remaining().unwrap(), Duration::from_secs(1));
        let mut callback = bound.narrow(5, Duration::from_secs(200)).unwrap();
        assert_eq!(
            (callback.domain.clone(), callback.origin, callback.deadline),
            original
        );
        callback.fixture_time = Some(Duration::from_secs(105));
        assert!(callback.remaining().is_err());
        // A larger wrapper bound or a later callback cannot renew the original.
        bound.fixture_time = Some(Duration::from_secs(105));
        assert!(bound.remaining().is_err());
        assert!(connection.observation.get().refused);
    }

    #[test]
    fn diagnostic_binding_is_unavailable_without_annotation_and_never_checks_or_revives() {
        // Historical DATA fixtures only. Annotating a diagnostic cannot
        // construct an enrolled role, permission or successful native owner.
        let mut original = NativeAcquisition::fixture(
            Digest::new(b"first-request"),
            std::process::id(),
            Duration::from_secs(100),
            MAX_ACQUISITION,
        );
        assert!(
            original
                .diagnostic_progress()
                .historical_request_binding_data()
                .is_err()
        );
        let incarnation = Digest::new(b"fixture-historical-enrollment-data");
        let progress = original
            .diagnostic_progress()
            .with_enrollment_data(incarnation.clone());
        let before = progress.historical_request_binding_data().unwrap();
        assert_eq!(before.enrolled_incarnation, incarnation);
        assert_ne!(before.request_original, original.domain);
        original.fixture_time = Some(Duration::from_secs(102));
        original.sample().unwrap();
        assert_eq!(progress.last_checked_elapsed_micros(), Some(2_000_000));
        original.refuse();
        let after = progress.historical_request_binding_data().unwrap();
        assert_eq!(after.enrolled_incarnation, before.enrolled_incarnation);
        assert_eq!(after.request_original, before.request_original);
        assert!(original.remaining().is_err());
        let encoded = serde_json::to_value(after).unwrap();
        assert_eq!(encoded.as_object().unwrap().len(), 2);
        assert!(encoded["enrolled_incarnation"].is_string());
        assert!(encoded["request_original"].is_string());
        let next = NativeAcquisition::fixture(
            Digest::new(b"second-request"),
            std::process::id(),
            Duration::from_secs(110),
            MAX_ACQUISITION,
        );
        let next = next
            .diagnostic_progress()
            .with_enrollment_data(incarnation)
            .historical_request_binding_data()
            .unwrap();
        assert_ne!(next.request_original, before.request_original);
    }

    #[test]
    fn captured_current_binding_rejects_wrong_scope_late_selection_and_recovery() {
        for case in 0..5 {
            let admission = NativeAcquisition::fixture(
                Digest::new(b"admission"),
                std::process::id(),
                Duration::from_secs(100),
                MAX_ACQUISITION,
            );
            let mut connection = admission.into_connection_clock().unwrap();
            let mut captured = NativeAcquisition::fixture(
                Digest::new(b"captured"),
                std::process::id(),
                Duration::from_secs(102),
                MAX_ACQUISITION,
            );
            match case {
                0 => captured.scope = AcquisitionScope::StorageBootstrap,
                1 => captured.process = captured.process.wrapping_add(1),
                // Intervening actual observations conservatively refuse a
                // preselected original; a later now cannot hide the ordering.
                2 => connection.observation.set(OriginalObservation {
                    latest: Duration::from_secs(103),
                    refused: false,
                    retired_at: None,
                }),
                3 => captured.fixture_time = Some(Duration::from_secs(107)),
                _ => captured.refuse(),
            }
            assert!(
                connection.bind_captured_current(captured).is_err(),
                "case {case}"
            );
            assert!(connection.observation.get().refused, "case {case}");
            let later = NativeAcquisition::fixture(
                Digest::new(b"later"),
                std::process::id(),
                Duration::from_secs(110),
                MAX_ACQUISITION,
            );
            assert!(
                connection.bind_captured_current(later).is_err(),
                "case {case}"
            );
        }
    }

    fn storage_fixture(scope: AcquisitionScope) -> NativeAcquisition {
        let mut clock = NativeAcquisition::fixture(
            Digest::new(b"storage-bootstrap-clock"),
            std::process::id(),
            Duration::from_secs(100),
            scope.limit(),
        );
        clock.scope = scope;
        clock
    }

    #[test]
    fn retained_short_view_charges_final_parent_guard_without_renewal() {
        for end in [100_999, 101_000, 101_100] {
            let mut parent = NativeAcquisition::fixture(
                Digest::new(b"retained-child-clock-data"),
                std::process::id(),
                Duration::from_secs(100),
                Duration::from_secs(5),
            );
            let mut retained = parent.narrow(1, parent.deadline).unwrap();
            retained.fixture_time = Some(Duration::from_millis(100_900));
            let earlier = retained.sample().unwrap();
            assert_eq!(earlier.elapsed, Duration::from_millis(100_900));
            // Model the final real parent/stage check: it can still succeed
            // while the retained one-second view has already expired.
            parent.fixture_time = Some(Duration::from_millis(end));
            assert!(parent.sample().is_ok());
            retained.fixture_time = parent.fixture_time;
            let final_sample = retained.sample();
            assert_eq!(final_sample.is_ok(), end < 101_000);
            assert_eq!(retained.origin, Duration::from_secs(100));
            assert_eq!(retained.deadline, Duration::from_secs(101));
            if end >= 101_000 {
                retained.fixture_time = Some(Duration::from_millis(100_900));
                parent.fixture_time = Some(Duration::from_millis(100_900));
                assert!(retained.sample().is_err());
                assert!(parent.sample().is_err());
            }
        }
    }

    // DATA-only transport schedule over the real budget/clock arithmetic. No
    // native role, physical file, provider identity or positive permission is
    // constructed. Pre/post times represent work inside a guarded exchange.
    struct BudgetTransport {
        clock: NativeAcquisition,
        pre: Duration,
        post: Duration,
        sends: usize,
        selected: Option<Duration>,
        transport_error: bool,
        post_error: bool,
        omit_post_budget: bool,
        status: u16,
        bytes: usize,
    }

    impl super::super::firestore::Port for BudgetTransport {
        fn sample(&mut self) -> Result<Sample> {
            self.clock.sample()
        }

        fn post(
            &mut self,
            _: &str,
            _: &[u8],
            budget: &mut Budget,
            _: usize,
        ) -> Result<super::super::firestore::EpochReply> {
            self.clock.fixture_time = Some(self.pre);
            let timeout = budget
                .remaining_native(&mut self.clock)?
                .min(Duration::from_secs(5));
            self.selected = Some(timeout);
            self.sends += 1;
            self.clock.fixture_time = Some(self.post);
            let requested = if self.transport_error {
                Err(anyhow::anyhow!("original_model_transport_failure"))
            } else {
                Ok(super::super::firestore::EpochReply {
                    status: self.status,
                    body: vec![0; self.bytes],
                })
            };
            let checked = (|| {
                ensure!(!self.post_error, "model_full_postguard_refused");
                if !self.omit_post_budget {
                    budget.remaining_native(&mut self.clock)?;
                }
                Ok::<(), anyhow::Error>(())
            })();
            let reply = requested?;
            checked?;
            Ok(reply)
        }

        fn refuse(&mut self) {
            self.clock.refuse();
        }
    }

    fn budget_transport() -> (Budget, BudgetTransport, NativeAcquisition) {
        let mut clock = storage_fixture(AcquisitionScope::StorageBootstrap);
        let sample = clock.sample().unwrap();
        let budget =
            Budget::from_native_origin(sample, clock.origin, clock.origin + Duration::from_secs(5))
                .unwrap();
        let sibling = clock.narrow(60, clock.deadline).unwrap();
        (
            budget,
            BudgetTransport {
                clock,
                pre: Duration::from_secs(101),
                post: Duration::from_secs(102),
                sends: 0,
                selected: None,
                transport_error: false,
                post_error: false,
                omit_post_budget: false,
                status: 200,
                bytes: 0,
            },
            sibling,
        )
    }

    #[test]
    fn intersected_budget_keeps_earliest_original_deadline_through_actual_clock_transport() {
        for shorter_outgoing in [false, true] {
            for expire_after_send in [false, true] {
                let (mut outgoing, mut port, mut sibling) = budget_transport();
                let mut other = Budget::from_native_origin(
                    port.clock.sample().unwrap(),
                    port.clock.origin,
                    Duration::from_secs(102),
                )
                .unwrap();
                if shorter_outgoing {
                    std::mem::swap(&mut outgoing, &mut other);
                }
                port.clock.fixture_time = Some(Duration::from_secs(101));
                let sample = port.clock.sample().unwrap();
                assert_eq!(
                    outgoing.constrain_to(&mut other, &sample).unwrap(),
                    Duration::from_secs(1)
                );
                port.pre = if expire_after_send {
                    Duration::from_millis(101_500)
                } else {
                    Duration::from_secs(102)
                };
                port.post = Duration::from_secs(102);
                // The actual sixty-second parent is independently live;
                // the narrower caller must still stop before or after send.
                port.clock.fixture_time = Some(port.pre);
                assert!(port.clock.sample().is_ok());
                assert!(outgoing.call(&mut port, "fixed-data-model", &[]).is_err());
                assert_eq!(port.sends, usize::from(expire_after_send));
                if expire_after_send {
                    assert_eq!(port.selected, Some(Duration::from_millis(500)));
                }
                port.clock.fixture_time = Some(Duration::from_secs(101));
                assert!(outgoing.call(&mut port, "fixed-data-model", &[]).is_err());
                assert_eq!(port.sends, usize::from(expire_after_send));
                assert!(sibling.sample().is_err());
            }
        }
    }

    #[test]
    fn transport_charges_preguard_work_to_shorter_caller_budget_before_send() {
        for millis in [104_999, 105_000, 106_000] {
            let (mut budget, mut port, mut sibling) = budget_transport();
            port.pre = Duration::from_millis(millis);
            port.post = port.pre;
            // The parent really remains live beyond the caller's five seconds.
            port.clock.fixture_time = Some(port.pre);
            assert!(port.clock.sample().is_ok());
            let result = budget.call(&mut port, "fixed-data-model", &[]);
            if millis < 105_000 {
                assert!(result.is_ok());
                assert_eq!(port.sends, 1);
                assert_eq!(port.selected, Some(Duration::from_millis(1)));
            } else {
                assert!(result.is_err());
                assert_eq!(port.sends, 0);
                assert_eq!(
                    sibling.sample().err().unwrap().to_string(),
                    "epoch_native_acquisition_refused"
                );
            }
            assert_eq!(port.clock.deadline, Duration::from_secs(160));
        }
    }

    #[test]
    fn transport_full_postwork_and_missing_post_budget_cannot_escape_expiry() {
        for omit_post_budget in [false, true] {
            let (mut budget, mut port, mut sibling) = budget_transport();
            port.post = Duration::from_secs(105);
            port.omit_post_budget = omit_post_budget;
            assert!(budget.call(&mut port, "fixed-data-model", &[]).is_err());
            assert_eq!(port.sends, 1);
            // Catching the error and restoring a clock cannot revive either
            // actual narrowed view of the original DATA clock.
            port.clock.fixture_time = Some(Duration::from_secs(102));
            assert!(budget.call(&mut port, "fixed-data-model", &[]).is_err());
            assert_eq!(port.sends, 1);
            assert_eq!(
                sibling.sample().err().unwrap().to_string(),
                "epoch_native_acquisition_refused"
            );
        }
    }

    #[test]
    fn transport_budget_domain_rewind_and_response_contract_failures_refuse_siblings() {
        for fault in [
            "domain",
            "rewind",
            "status",
            "size",
            "request-size",
            "postguard",
        ] {
            let (mut budget, mut port, mut sibling) = budget_transport();
            let mut body = Vec::new();
            match fault {
                "domain" => {
                    budget = Budget::from_native_origin(
                        Sample {
                            domain: Digest::new(b"foreign-data-clock"),
                            elapsed: Duration::from_secs(100),
                        },
                        Duration::from_secs(100),
                        Duration::from_secs(105),
                    )
                    .unwrap()
                }
                "rewind" => {
                    port.clock.fixture_time = Some(Duration::from_secs(102));
                    budget.remaining_native(&mut port.clock).unwrap();
                }
                "status" => port.status = 503,
                "size" => port.bytes = 65_537,
                "request-size" => body = vec![0; 65_537],
                _ => port.post_error = true,
            }
            assert!(
                budget.call(&mut port, "fixed-data-model", &body).is_err(),
                "{fault}"
            );
            assert_eq!(
                port.sends,
                usize::from(matches!(fault, "status" | "size" | "postguard")),
                "{fault}"
            );
            assert!(sibling.sample().is_err(), "{fault}");
        }
    }

    #[test]
    fn attempted_transport_preserves_first_error_over_postguard_refusal() {
        let (mut budget, mut port, mut sibling) = budget_transport();
        port.transport_error = true;
        port.post_error = true;
        assert_eq!(
            budget
                .call(&mut port, "fixed-data-model", &[])
                .unwrap_err()
                .to_string(),
            "original_model_transport_failure"
        );
        assert_eq!(port.sends, 1);
        assert!(sibling.sample().is_err());
    }

    #[test]
    fn both_storage_authentication_children_spend_the_first_original_five_seconds() {
        for scope in [
            AcquisitionScope::StorageBootstrap,
            AcquisitionScope::StorageMetadataObservation,
        ] {
            let mut parent = storage_fixture(scope);
            match scope {
                AcquisitionScope::StorageBootstrap => parent.require_storage_bootstrap().unwrap(),
                AcquisitionScope::StorageMetadataObservation => {
                    parent.require_storage_metadata_observation().unwrap();
                }
                _ => unreachable!(),
            }
            let mut role_authentication = parent.narrow_authentication().unwrap();
            role_authentication.fixture_time = Some(Duration::from_millis(103_063));
            parent.fixture_time = role_authentication.fixture_time;
            parent.complete_authentication(role_authentication).unwrap();
            let mut provider_authentication = parent.narrow_authentication().unwrap();
            assert_eq!(provider_authentication.origin, parent.origin);
            assert_eq!(provider_authentication.deadline, Duration::from_secs(105));
            assert_eq!(
                provider_authentication.remaining().unwrap(),
                Duration::from_millis(1_937)
            );
            provider_authentication.fixture_time = Some(Duration::from_millis(104_255));
            parent.fixture_time = provider_authentication.fixture_time;
            parent
                .complete_authentication(provider_authentication)
                .unwrap();
            // The completed authentication child is gone. Subsequent I/O is
            // derived from THIS actual parent, never by widening that child.
            let mut io = parent.narrow(60, parent.deadline).unwrap();
            io.fixture_time = Some(Duration::from_millis(106_300));
            parent.fixture_time = io.fixture_time;
            match scope {
                AcquisitionScope::StorageBootstrap => {
                    parent.join_storage_bootstrap_view(io).unwrap();
                }
                AcquisitionScope::StorageMetadataObservation => {
                    parent.join_storage_metadata_observation_view(io).unwrap();
                }
                _ => unreachable!(),
            }
            assert_eq!(
                parent.remaining().unwrap(),
                scope.limit() - Duration::from_millis(6_300)
            );
            assert_eq!(parent.origin, Duration::from_secs(100));
            assert_eq!(parent.deadline, parent.origin + scope.limit());
        }
    }

    #[test]
    fn bootstrap_peer_wait_cannot_defer_provider_authentication_past_original_five_seconds() {
        for elapsed in [Duration::from_secs(5), Duration::from_millis(6_300)] {
            let mut parent = storage_fixture(AcquisitionScope::StorageBootstrap);
            let mut role = parent.narrow_authentication().unwrap();
            role.fixture_time = Some(parent.origin + Duration::from_millis(1_400));
            parent.fixture_time = role.fixture_time;
            parent.complete_authentication(role).unwrap();
            // The bootstrap interval itself is still live. A peer wait is not
            // authentication completion and cannot issue a new five seconds.
            parent.fixture_time = Some(parent.origin + elapsed);
            assert!(parent.remaining().is_ok());
            let error = parent.narrow_authentication().err().unwrap();
            assert_eq!(
                error.to_string(),
                "epoch_native_narrowed_acquisition_expired"
            );
            assert!(parent.remaining().is_err());
        }

        let mut parent = storage_fixture(AcquisitionScope::StorageBootstrap);
        let mut role = parent.narrow_authentication().unwrap();
        role.fixture_time = Some(parent.origin + Duration::from_millis(1_400));
        parent.fixture_time = role.fixture_time;
        parent.complete_authentication(role).unwrap();
        let mut provider = parent.narrow_authentication().unwrap();
        provider.fixture_time = Some(parent.origin + Duration::from_millis(2_300));
        parent.fixture_time = provider.fixture_time;
        parent.complete_authentication(provider).unwrap();
        // Authenticate first, consume that actual successful child, then spend
        // peer/file I/O time on the same original bootstrap parent.
        let mut io = parent.narrow(60, parent.deadline).unwrap();
        io.fixture_time = Some(parent.origin + Duration::from_millis(6_300));
        parent.fixture_time = io.fixture_time;
        parent.join_storage_bootstrap_view(io).unwrap();
        assert_eq!(parent.remaining().unwrap(), Duration::from_millis(53_700));
        parent.fixture_time = Some(parent.origin + STORAGE_BOOTSTRAP_LIMIT);
        assert!(parent.remaining().is_err());
    }

    #[test]
    fn storage_authentication_expiry_or_foreign_kind_permanently_refuses_parent() {
        for scope in [
            AcquisitionScope::StorageBootstrap,
            AcquisitionScope::StorageMetadataObservation,
        ] {
            for changed in ["equality", "foreign_kind", "wider_child", "rewind"] {
                let mut parent = storage_fixture(scope);
                let mut child = parent.narrow_authentication().unwrap();
                child.fixture_time = Some(Duration::from_millis(104_900));
                parent.fixture_time = child.fixture_time;
                match changed {
                    "equality" => child.fixture_time = Some(Duration::from_secs(105)),
                    "foreign_kind" => child.scope = AcquisitionScope::Current,
                    "wider_child" => child.deadline = Duration::from_secs(106),
                    "rewind" => parent.fixture_time = Some(Duration::from_millis(104_800)),
                    _ => unreachable!(),
                }
                assert!(parent.complete_authentication(child).is_err(), "{changed}");
                parent.fixture_time = Some(Duration::from_secs(106));
                assert!(parent.remaining().is_err());
                parent.fixture_time = Some(Duration::from_secs(101));
                assert!(parent.narrow_authentication().is_err());
            }
        }
    }

    #[test]
    fn storage_views_cannot_alias_current_or_each_other_even_with_short_deadlines() {
        for scope in [
            AcquisitionScope::StorageBootstrap,
            AcquisitionScope::StorageMetadataObservation,
        ] {
            let mut original = storage_fixture(scope);
            let mut current_candidate = original.narrow(4, Duration::from_secs(104)).unwrap();
            let child = original.narrow(4, Duration::from_secs(104)).unwrap();
            // Every non-purpose identity and <=5 ceiling is valid. Refusal
            // must be caused by the actual private purpose, not a long clock.
            assert!(current_candidate.join_current_view(child).is_err());
            assert!(original.remaining().is_err());

            let mut parent = storage_fixture(scope);
            let mut child = parent.narrow(4, Duration::from_secs(104)).unwrap();
            child.scope = if scope == AcquisitionScope::StorageBootstrap {
                AcquisitionScope::StorageMetadataObservation
            } else {
                AcquisitionScope::StorageBootstrap
            };
            let result = match scope {
                AcquisitionScope::StorageBootstrap => {
                    parent.exchange_storage_bootstrap_views(&mut child)
                }
                AcquisitionScope::StorageMetadataObservation => {
                    parent.exchange_storage_metadata_observation_views(&mut child)
                }
                _ => unreachable!(),
            };
            assert!(result.is_err());
            assert!(parent.remaining().is_err());
            assert!(child.remaining().is_err());
        }
    }

    #[test]
    fn storage_exchange_retains_shorter_cap_and_shared_latest_observation() {
        for scope in [
            AcquisitionScope::StorageBootstrap,
            AcquisitionScope::StorageMetadataObservation,
        ] {
            let mut parent = storage_fixture(scope);
            let mut other = parent.narrow(8, Duration::from_secs(110)).unwrap();
            parent.fixture_time = Some(Duration::from_millis(106_300));
            other.fixture_time = parent.fixture_time;
            match scope {
                AcquisitionScope::StorageBootstrap => {
                    parent.exchange_storage_bootstrap_views(&mut other).unwrap();
                }
                AcquisitionScope::StorageMetadataObservation => {
                    parent
                        .exchange_storage_metadata_observation_views(&mut other)
                        .unwrap();
                }
                _ => unreachable!(),
            }
            assert_eq!(parent.deadline, Duration::from_secs(108));
            assert_eq!(other.deadline, parent.deadline);
            assert_eq!(parent.remaining().unwrap(), Duration::from_millis(1_700));
            other.fixture_time = Some(Duration::from_millis(106_299));
            assert!(other.remaining().is_err());
            assert!(parent.remaining().is_err());
        }
    }

    #[test]
    fn storage_deadline_and_shorter_caps_refuse_equality_without_recovery() {
        assert_eq!(STORAGE_BOOTSTRAP_LIMIT, Duration::from_secs(60));
        assert_eq!(STORAGE_METADATA_OBSERVATION_LIMIT, Duration::from_secs(10));
        assert_eq!(
            INITIAL_FIRST_HOLDER_HANDSHAKE_LIMIT,
            Duration::from_secs(10)
        );
        assert_eq!(MAX_ACQUISITION, Duration::from_secs(5));
        for scope in [
            AcquisitionScope::StorageBootstrap,
            AcquisitionScope::StorageMetadataObservation,
        ] {
            for seconds in [7, scope.limit().as_secs().try_into().unwrap()] {
                let mut parent = storage_fixture(scope);
                let mut child = parent.narrow(seconds, parent.deadline).unwrap();
                let original = (child.domain.clone(), child.origin, child.deadline);
                child.fixture_time = Some(Duration::from_secs(100 + u64::from(seconds)));
                assert!(child.remaining().is_err());
                child.fixture_time = Some(Duration::from_secs(101));
                assert!(child.remaining().is_err());
                assert_eq!((child.domain, child.origin, child.deadline), original);
                assert!(parent.remaining().is_err());
            }
        }
    }

    #[test]
    fn only_bootstrap_spends_sixty_seconds_and_every_original_deadline_is_exclusive() {
        for (scope, seconds) in [
            (AcquisitionScope::Current, 5),
            (AcquisitionScope::InitialFirstHolder, 10),
            (AcquisitionScope::StorageMetadataObservation, 10),
            (AcquisitionScope::StorageBootstrap, 60),
        ] {
            assert_eq!(scope.limit(), Duration::from_secs(seconds));
            let mut clock = storage_fixture(scope);
            let identity = (clock.domain.clone(), clock.origin, clock.deadline);
            clock.fixture_time = Some(clock.deadline - Duration::from_nanos(1));
            assert_eq!(clock.remaining().unwrap(), Duration::from_nanos(1));
            clock.fixture_time = Some(clock.deadline);
            assert!(clock.remaining().is_err());
            clock.fixture_time = Some(clock.origin + Duration::from_secs(1));
            assert!(clock.remaining().is_err());
            assert_eq!((clock.domain, clock.origin, clock.deadline), identity);
        }
        let mut bootstrap = storage_fixture(AcquisitionScope::StorageBootstrap);
        bootstrap.fixture_time = Some(bootstrap.origin + Duration::from_secs(11));
        assert_eq!(bootstrap.remaining().unwrap(), Duration::from_secs(49));
        // A live bootstrap purpose cannot start late provider authentication.
        assert!(bootstrap.narrow_authentication().is_err());
        assert!(bootstrap.remaining().is_err());
    }

    #[test]
    fn storage_scope_requirement_refuses_same_length_wrong_purpose_permanently() {
        let mut initial = storage_fixture(AcquisitionScope::InitialFirstHolder);
        assert!(initial.require_storage_bootstrap().is_err());
        assert!(initial.remaining().is_err());
        let mut actual = storage_fixture(AcquisitionScope::StorageBootstrap);
        assert!(actual.require_storage_metadata_observation().is_err());
        assert!(actual.require_storage_bootstrap().is_err());
        let mut diagnostic = storage_fixture(AcquisitionScope::StorageMetadataObservation);
        assert!(diagnostic.require_storage_bootstrap().is_err());
        assert!(diagnostic.require_storage_metadata_observation().is_err());
    }

    #[test]
    fn storage_epoch_budget_requires_actual_bootstrap_clock_and_retains_spent_time() {
        let mut actual = storage_fixture(AcquisitionScope::StorageBootstrap);
        actual.fixture_time = Some(Duration::from_millis(106_300));
        let mut budget = actual.budget().unwrap();
        assert_eq!(
            budget.remaining_native(&mut actual).unwrap(),
            Duration::from_millis(53_700)
        );
        actual.fixture_time = Some(Duration::from_secs(131));
        assert_eq!(
            budget.remaining_native(&mut actual).unwrap(),
            Duration::from_secs(29)
        );
        actual.fixture_time = Some(Duration::from_secs(160));
        assert!(budget.remaining_native(&mut actual).is_err());
        assert!(actual.remaining().is_err());

        let mut diagnostic = storage_fixture(AcquisitionScope::StorageMetadataObservation);
        assert!(diagnostic.budget().is_err());
        assert!(diagnostic.remaining().is_err());

        let mut current = NativeAcquisition::fixture(
            Digest::new(b"ordinary-budget"),
            std::process::id(),
            Duration::from_secs(100),
            Duration::from_secs(5),
        );
        assert!(Budget::from_storage_bootstrap(&mut current).is_err());
        assert!(current.remaining().is_err());
    }

    #[test]
    fn bootstrap_context_budget_charges_prior_construction_work_without_resetting_original() {
        // This is only the real original-clock/budget leaf with DATA fixture
        // time. No enrolled Controller, file, peer or P3 is manufactured.
        for (ceiling, now) in [(130_000, 106_300), (104_500, 104_400)] {
            let mut parent = storage_fixture(AcquisitionScope::StorageBootstrap);
            let mut actual = parent.narrow(60, Duration::from_millis(ceiling)).unwrap();
            let original = (
                actual.domain.clone(),
                actual.origin,
                actual.deadline,
                Rc::clone(&actual.observation),
            );
            // Model time already spent in full checks and binding DATA before
            // the production constructor calls this exact closed clock leaf.
            actual.fixture_time = Some(Duration::from_millis(now));
            let (sample, mut budget, deadline) = actual.bootstrap_context_budget().unwrap();
            assert_eq!(sample.domain, original.0);
            assert_eq!(sample.elapsed, Duration::from_millis(now));
            assert_eq!(deadline, Duration::from_millis(ceiling));
            assert_eq!(
                budget.remaining_native(&mut actual).unwrap(),
                Duration::from_millis(ceiling - now)
            );
            assert_eq!(
                (actual.domain.clone(), actual.origin, actual.deadline),
                (original.0, original.1, original.2)
            );
            assert!(Rc::ptr_eq(&actual.observation, &original.3));
            assert_eq!(actual.observation.get().latest, sample.elapsed);
            actual.fixture_time = Some(deadline);
            assert!(budget.remaining_native(&mut actual).is_err());
            actual.fixture_time = Some(Duration::from_millis(now));
            assert!(actual.bootstrap_context_budget().is_err());
            let restored = Duration::from_millis(now);
            assert!(restored >= parent.observation.get().latest && restored < parent.deadline);
            parent.fixture_time = Some(restored);
            assert!(parent.sample().is_err());
        }
    }

    #[test]
    fn bootstrap_context_budget_rejects_other_purposes_and_original_failure_restoration() {
        for scope in [
            AcquisitionScope::Current,
            AcquisitionScope::InitialFirstHolder,
            AcquisitionScope::StorageMetadataObservation,
        ] {
            let mut clock = storage_fixture(scope);
            assert!(clock.bootstrap_context_budget().is_err());
            assert!(clock.sample().is_err());
        }
        for fault in ["equality", "rewind", "refused", "process"] {
            let mut clock = storage_fixture(AcquisitionScope::StorageBootstrap);
            let mut sibling = clock.narrow(60, clock.deadline).unwrap();
            match fault {
                "equality" => clock.fixture_time = Some(clock.deadline),
                "rewind" => {
                    clock.fixture_time = Some(Duration::from_secs(102));
                    clock.sample().unwrap();
                    clock.fixture_time = Some(Duration::from_secs(101));
                }
                "refused" => clock.refuse(),
                _ => clock.process = clock.process.wrapping_add(1),
            }
            assert!(clock.bootstrap_context_budget().is_err(), "{fault}");
            clock.process = std::process::id();
            // Restore a live, non-rewinding time in BOTH views, so a new
            // clock fault cannot explain their continued shared refusal.
            let restored = Duration::from_secs(103);
            assert!(restored >= clock.observation.get().latest && restored < clock.deadline);
            assert!(restored >= sibling.observation.get().latest && restored < sibling.deadline);
            clock.fixture_time = Some(restored);
            sibling.fixture_time = Some(restored);
            assert!(clock.bootstrap_context_budget().is_err(), "{fault}");
            assert!(sibling.sample().is_err(), "{fault}");
        }
    }

    #[test]
    fn historical_progress_never_samples_renews_or_clears_a_refusal() {
        let mut acquisition = NativeAcquisition::fixture(
            Digest::new(b"clock-progress"),
            std::process::id(),
            Duration::from_secs(100),
            Duration::from_secs(5),
        );
        let retained_data = acquisition.diagnostic_progress();
        acquisition
            .observe(Duration::from_micros(102_123_456))
            .unwrap();
        assert_eq!(acquisition.last_checked_elapsed_micros(), Some(2_123_456));
        assert_eq!(retained_data.last_checked_elapsed_micros(), Some(2_123_456));
        let original = (
            acquisition.origin,
            acquisition.observation.get().latest,
            acquisition.deadline,
        );
        assert!(acquisition.observe(Duration::from_secs(105)).is_err());
        assert_eq!(retained_data.last_checked_elapsed_micros(), Some(2_123_456));
        assert_eq!(acquisition.last_checked_elapsed_micros(), Some(2_123_456));
        assert_eq!(
            (
                acquisition.origin,
                acquisition.observation.get().latest,
                acquisition.deadline
            ),
            original
        );
        assert!(acquisition.remaining().is_err());
        assert!(acquisition.observe(Duration::from_secs(103)).is_err());
    }

    #[test]
    fn retained_diagnostic_data_follows_original_samples_but_survives_only_as_data() {
        let mut original = NativeAcquisition::fixture(
            Digest::new(b"retained-progress"),
            std::process::id(),
            Duration::from_secs(100),
            Duration::from_secs(5),
        );
        let progress = original.diagnostic_progress();
        let mut child = original.narrow(5, original.deadline).unwrap();
        child.observe(Duration::from_secs(103)).unwrap();
        assert_eq!(progress.last_checked_elapsed_micros(), Some(3_000_000));
        assert!(child.observe(Duration::from_secs(105)).is_err());
        assert!(original.sample().is_err());
        assert_eq!(progress.last_checked_elapsed_micros(), Some(3_000_000));
        drop(child);
        drop(original);
        assert_eq!(progress.last_checked_elapsed_micros(), Some(3_000_000));
    }

    #[test]
    fn one_origin_covers_prior_observation_time_and_cannot_renew() {
        let mut acquisition = NativeAcquisition::fixture(
            Digest::new(b"clock"),
            std::process::id(),
            Duration::from_secs(100),
            Duration::from_secs(5),
        );
        let sample = acquisition.observe(Duration::from_millis(104_900)).unwrap();
        assert_eq!(
            acquisition.deadline - sample.elapsed,
            Duration::from_millis(100)
        );
        assert!(acquisition.observe(Duration::from_secs(105)).is_err());
        assert!(acquisition.observe(Duration::from_secs(101)).is_err());
    }

    #[test]
    fn bootstrap_read_handoff_preserves_spent_time_and_shorter_original_ceiling() {
        for retained_seconds in [4, 5] {
            let origin = Duration::from_secs(100);
            let mut current = NativeAcquisition::fixture(
                Digest::new(b"same-current"),
                std::process::id(),
                origin,
                Duration::from_secs(5),
            );
            let mut retained = current
                .narrow(
                    retained_seconds.try_into().unwrap(),
                    origin + Duration::from_secs(5),
                )
                .unwrap();
            let now = origin + Duration::from_millis(retained_seconds * 1000 - 100);
            retained.fixture_time = Some(now);
            current.fixture_time = Some(now);
            let expected = (retained.domain.clone(), retained.origin, retained.deadline);
            retained.join_current_view(current).unwrap();
            assert_eq!(
                (retained.domain.clone(), retained.origin, retained.deadline),
                expected
            );
            assert_eq!(retained.remaining().unwrap(), Duration::from_millis(100));
            retained.fixture_time = Some(retained.deadline);
            assert!(retained.remaining().is_err());
            retained.fixture_time = Some(now);
            assert!(retained.remaining().is_err());
        }
    }

    #[test]
    fn bootstrap_read_handoff_refuses_replacement_wider_or_initial_interval() {
        for changed in 0..8 {
            let origin = Duration::from_secs(100);
            let mut retained = NativeAcquisition::fixture(
                Digest::new(b"same-current"),
                std::process::id(),
                origin,
                Duration::from_secs(5),
            );
            let mut current = retained.narrow(5, origin + Duration::from_secs(5)).unwrap();
            match changed {
                0 => current.domain = Digest::new(b"later-stage-same-owner"),
                1 => current.origin += Duration::from_millis(1),
                2 => current.process = current.process.wrapping_add(1),
                3 => current.deadline -= Duration::from_millis(1),
                4 => retained.refuse(),
                5 => current.refuse(),
                6 => current.deadline = origin + INITIAL_FIRST_HOLDER_HANDSHAKE_LIMIT,
                7 => retained.deadline = origin,
                _ => unreachable!(),
            }
            assert!(
                retained.join_current_view(current).is_err(),
                "case {changed}"
            );
            retained.fixture_time = Some(origin);
            assert!(retained.remaining().is_err(), "case {changed}");
        }
    }

    #[test]
    fn bootstrap_read_handoff_cannot_mask_current_to_retained_rewind() {
        let origin = Duration::from_secs(100);
        let mut retained = NativeAcquisition::fixture(
            Digest::new(b"same-current"),
            std::process::id(),
            origin,
            Duration::from_secs(5),
        );
        let mut current = retained.narrow(5, origin + Duration::from_secs(5)).unwrap();
        retained.fixture_time = Some(Duration::from_millis(104_000));
        current.fixture_time = Some(Duration::from_millis(104_500));
        assert!(retained.join_current_view(current).is_err());
        assert_eq!(
            retained.observation.get().latest,
            Duration::from_millis(104_500)
        );
        retained.fixture_time = Some(Duration::from_millis(104_750));
        assert!(retained.remaining().is_err());
    }

    #[test]
    fn bootstrap_read_handoff_refuses_equality_in_either_actual_interval() {
        for expire_retained in [false, true] {
            let origin = Duration::from_secs(100);
            let mut retained = NativeAcquisition::fixture(
                Digest::new(b"same-current"),
                std::process::id(),
                origin,
                Duration::from_secs(5),
            );
            let mut current = retained.narrow(5, origin + Duration::from_secs(5)).unwrap();
            retained.fixture_time = Some(if expire_retained {
                retained.deadline
            } else {
                origin
            });
            current.fixture_time = Some(if expire_retained {
                origin
            } else {
                current.deadline
            });
            assert!(retained.join_current_view(current).is_err());
            retained.fixture_time = Some(origin);
            assert!(retained.remaining().is_err());
        }
    }

    #[test]
    fn acquisition_refuses_process_change_before_clock_access() {
        let process = std::process::id().wrapping_add(1);
        let mut acquisition = NativeAcquisition::fixture(
            Digest::new(b"clock"),
            process,
            Duration::ZERO,
            Duration::from_secs(5),
        );
        let error = acquisition.sample().err().unwrap().to_string();
        assert!(error.contains("epoch_native_process_changed"));
        acquisition.process = std::process::id();
        assert!(acquisition.sample().is_err());
    }

    #[test]
    fn retained_negative_original_refuses_siblings_and_connection_without_sampling() {
        let origin = Duration::from_secs(100);
        let mut original = NativeAcquisition::fixture(
            Digest::new(b"retained-negative"),
            std::process::id(),
            origin,
            Duration::from_secs(5),
        );
        let connection = Rc::new(Cell::new(OriginalObservation {
            latest: origin,
            refused: false,
            retired_at: None,
        }));
        original.connection_observation = Some(Rc::clone(&connection));
        let mut sibling = original.narrow(5, origin + Duration::from_secs(5)).unwrap();
        let negative = original.retained_refusal();
        let before = original.observation.get().latest;
        assert!(!original.observation.get().refused);
        assert!(!connection.get().refused);
        // Refusal does not consult the clock, even when it is already invalid.
        original.fixture_time = Some(Duration::ZERO);
        negative.refuse();
        assert!(original.observation.get().refused);
        assert!(connection.get().refused);
        assert_eq!(original.observation.get().latest, before);
        original.fixture_time = Some(origin + Duration::from_secs(1));
        sibling.fixture_time = original.fixture_time;
        assert!(original.remaining().is_err());
        assert!(sibling.remaining().is_err());
        negative.refuse();
        assert!(connection.get().refused);
    }

    #[test]
    fn narrowed_io_keeps_original_domain_origin_and_spent_time() {
        let mut original = NativeAcquisition::fixture(
            Digest::new(b"original"),
            std::process::id(),
            Duration::from_secs(100),
            Duration::from_secs(5),
        );
        original.fixture_time = Some(Duration::from_millis(104_900));
        let mut child = original.narrow(60, Duration::from_millis(104_950)).unwrap();
        assert_eq!(child.domain, original.domain);
        assert_eq!(child.origin, original.origin);
        assert_eq!(child.remaining().unwrap(), Duration::from_millis(50));
        let mut original_bound = original.narrow(60, Duration::from_secs(200)).unwrap();
        assert_eq!(
            original_bound.remaining().unwrap(),
            Duration::from_millis(100)
        );
        child.fixture_time = Some(Duration::from_millis(104_950));
        assert!(child.remaining().is_err());
        child.fixture_time = Some(Duration::from_millis(104_910));
        assert!(child.remaining().is_err());
        assert!(original_bound.remaining().is_err());
        assert!(original.narrow(1, Duration::from_secs(200)).is_err());
        assert!(original.remaining().is_err());
    }

    #[test]
    fn initial_handshake_keeps_spent_time_and_ten_second_equality_refusal() {
        assert_eq!(
            INITIAL_FIRST_HOLDER_HANDSHAKE_LIMIT,
            Duration::from_secs(10)
        );
        assert_eq!(MAX_ACQUISITION, Duration::from_secs(5));
        let mut original = NativeAcquisition::fixture(
            Digest::new(b"initial-first-holder"),
            std::process::id(),
            Duration::from_secs(100),
            INITIAL_FIRST_HOLDER_HANDSHAKE_LIMIT,
        );
        original.scope = AcquisitionScope::InitialFirstHolder;
        let mut authentication = original.narrow(5, Duration::from_secs(110)).unwrap();
        assert_eq!(authentication.domain, original.domain);
        assert_eq!(authentication.origin, original.origin);
        authentication.fixture_time = Some(Duration::from_secs(102));
        original.fixture_time = Some(Duration::from_secs(102));
        original.complete_authentication(authentication).unwrap();
        // Model a successful authentication before spending the remaining
        // original peer interval; a refused child is never a fallback route.
        original.fixture_time = Some(Duration::from_millis(106_300));
        let mut peer = original
            .narrow(
                INITIAL_FIRST_HOLDER_HANDSHAKE_LIMIT
                    .as_secs()
                    .try_into()
                    .unwrap(),
                Duration::from_secs(110),
            )
            .unwrap();
        assert_eq!(peer.domain, original.domain);
        assert_eq!(peer.origin, original.origin);
        assert_eq!(peer.remaining().unwrap(), Duration::from_millis(3_700));
        peer.fixture_time = Some(Duration::from_secs(110));
        assert!(peer.remaining().is_err());
        peer.fixture_time = Some(Duration::from_secs(107));
        assert!(peer.remaining().is_err());
        original.fixture_time = Some(Duration::from_secs(110));
        assert!(original.narrow(60, Duration::from_secs(120)).is_err());
        original.fixture_time = Some(Duration::from_secs(101));
        assert!(original.remaining().is_err());
    }

    #[test]
    fn initial_file_cap_and_signed_ceiling_only_narrow_the_original_interval() {
        let mut original = NativeAcquisition::fixture(
            Digest::new(b"initial-file-cap"),
            std::process::id(),
            Duration::from_secs(100),
            INITIAL_FIRST_HOLDER_HANDSHAKE_LIMIT,
        );
        original.scope = AcquisitionScope::InitialFirstHolder;
        original.fixture_time = Some(Duration::from_secs(102));
        let mut configured = original.narrow(3, Duration::from_secs(110)).unwrap();
        assert_eq!(configured.remaining().unwrap(), Duration::from_secs(1));
        let mut signed = original.narrow(30, Duration::from_secs(108)).unwrap();
        assert_eq!(signed.remaining().unwrap(), Duration::from_secs(6));
        configured.fixture_time = Some(Duration::from_secs(103));
        assert!(configured.remaining().is_err());
        assert!(signed.remaining().is_err());
        assert!(original.narrow(0, Duration::from_secs(110)).is_err());
        assert!(original.remaining().is_err());
        let mut original = NativeAcquisition::fixture(
            Digest::new(b"initial-invalid-file-cap"),
            std::process::id(),
            Duration::from_secs(100),
            INITIAL_FIRST_HOLDER_HANDSHAKE_LIMIT,
        );
        original.scope = AcquisitionScope::InitialFirstHolder;
        assert!(original.narrow(61, Duration::from_secs(110)).is_err());
        assert!(original.remaining().is_err());
    }

    #[test]
    fn authentication_handoff_keeps_its_last_sample_and_refuses_an_intervening_rewind() {
        for limit in [MAX_ACQUISITION, INITIAL_FIRST_HOLDER_HANDSHAKE_LIMIT] {
            for (parent_now, accepted) in [(104_950, true), (104_800, false)] {
                let mut original = NativeAcquisition::fixture(
                    Digest::new(b"authentication-handoff"),
                    std::process::id(),
                    Duration::from_secs(100),
                    limit,
                );
                if limit == INITIAL_FIRST_HOLDER_HANDSHAKE_LIMIT {
                    original.scope = AcquisitionScope::InitialFirstHolder;
                }
                let mut child = original.narrow(5, Duration::from_secs(110)).unwrap();
                child.fixture_time = Some(Duration::from_millis(104_900));
                original.fixture_time = Some(Duration::from_millis(parent_now));
                assert_eq!(original.complete_authentication(child).is_ok(), accepted);
                assert_eq!(original.deadline, Duration::from_secs(100) + limit);
                if accepted {
                    assert_eq!(
                        original.observation.get().latest,
                        Duration::from_millis(parent_now)
                    );
                    original.fixture_time = Some(Duration::from_millis(104_925));
                    assert!(original.remaining().is_err());
                }
                assert!(original.remaining().is_err());
            }
        }
    }

    #[test]
    fn failed_or_foreign_authentication_cannot_fall_back_to_a_live_parent() {
        for refusal in [
            "expired_child",
            "expired_parent",
            "refused_child",
            "refused_parent",
            "domain",
            "origin",
            "process",
            "longer_child",
            "parent_ahead",
        ] {
            let mut original = NativeAcquisition::fixture(
                Digest::new(b"authentication-refusal"),
                std::process::id(),
                Duration::from_secs(100),
                INITIAL_FIRST_HOLDER_HANDSHAKE_LIMIT,
            );
            original.scope = AcquisitionScope::InitialFirstHolder;
            let mut child = original.narrow(5, Duration::from_secs(110)).unwrap();
            original.fixture_time = Some(Duration::from_secs(106));
            child.fixture_time = Some(Duration::from_secs(104));
            match refusal {
                "expired_child" => child.fixture_time = Some(Duration::from_secs(105)),
                "expired_parent" => original.fixture_time = Some(Duration::from_secs(110)),
                "refused_child" => child.refuse(),
                "refused_parent" => original.refuse(),
                "domain" => child.domain = Digest::new(b"another-original"),
                "origin" => child.origin += Duration::from_millis(1),
                "process" => child.process = child.process.wrapping_add(1),
                "longer_child" => child.deadline = Duration::from_secs(106),
                "parent_ahead" => {
                    original.observe(Duration::from_millis(104_500)).unwrap();
                }
                _ => unreachable!(),
            }
            assert!(
                original.complete_authentication(child).is_err(),
                "{refusal}"
            );
            // Without the join this parent could remain live until 110. An
            // expired/refused child cannot fall back to it or move time back.
            assert!(original.remaining().is_err());
            original.fixture_time = Some(Duration::from_secs(102));
            assert!(original.remaining().is_err());
        }
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn unsupported_platform_never_substitutes_instant_or_wall_time() {
        assert!(NativeAcquisition::begin(5).is_err());
    }

    #[test]
    fn restored_admission_meets_the_tighter_ceiling_without_reopening_spent_time() {
        for rewind in [false, true] {
            let origin = Duration::from_secs(100);
            let mut original = NativeAcquisition::fixture(
                Digest::new(b"actual-restore-clock-fixture-only"),
                std::process::id(),
                origin,
                MAX_ACQUISITION,
            );
            original.fixture_time = Some(origin + Duration::from_secs(1));
            let domain = original.domain.clone();
            let ceiling = origin + Duration::from_secs(4);
            let mut actual_child = original.narrow(5, ceiling).unwrap();
            original.exchange_current_views(&mut actual_child).unwrap();
            assert!(Rc::ptr_eq(&original.observation, &actual_child.observation));
            assert_eq!(original.origin, origin);
            assert_eq!(original.domain, domain);
            assert_eq!(original.deadline, ceiling);
            assert_eq!(original.remaining().unwrap(), Duration::from_secs(3));
            // A later signed ceiling cannot widen this same original again.
            let mut later = original.narrow(5, origin + MAX_ACQUISITION).unwrap();
            original.exchange_current_views(&mut later).unwrap();
            assert_eq!(original.deadline, ceiling);
            if rewind {
                original.observe(origin + Duration::from_secs(3)).unwrap();
                original.fixture_time = Some(origin + Duration::from_secs(2));
            } else {
                original.fixture_time = Some(ceiling);
            }
            assert!(original.remaining().is_err());
            original.fixture_time = Some(origin + Duration::from_secs(1));
            assert!(original.remaining().is_err());
            assert!(original.narrow(5, origin + MAX_ACQUISITION).is_err());
            assert!(actual_child.remaining().is_err());
            assert!(later.remaining().is_err());
        }
    }

    #[test]
    fn restored_client_meets_actual_views_instead_of_joining_a_larger_parent() {
        use syn::visit::Visit;
        fn calls(source: &str) -> Vec<String> {
            struct Calls(Vec<String>);
            impl<'ast> Visit<'ast> for Calls {
                fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
                    self.0.push(node.method.to_string());
                    syn::visit::visit_expr_method_call(self, node);
                }
            }
            let file = syn::parse_file(source).unwrap();
            let method = file
                .items
                .iter()
                .filter_map(|item| match item {
                    syn::Item::Impl(item) => Some(item),
                    _ => None,
                })
                .flat_map(|item| &item.items)
                .find_map(|item| match item {
                    syn::ImplItem::Fn(item) if item.sig.ident == "narrow_authenticated_ceiling" => {
                        Some(item)
                    }
                    _ => None,
                })
                .expect("actual restore client ceiling handoff");
            let mut calls = Calls(Vec::new());
            calls.visit_block(&method.block);
            calls.0
        }
        let source = include_str!("native_enrollment/restored/receiver.rs");
        assert_eq!(calls(source), ["narrow", "exchange_current_views"]);
        let mutant = source.replace(
            "exchange_current_views(&mut narrowed)",
            "join_current_view(narrowed)",
        );
        assert_ne!(mutant, source);
        assert_ne!(calls(&mutant), ["narrow", "exchange_current_views"]);
    }

    #[test]
    fn shared_current_views_keep_spent_time_and_accept_either_shorter_ceiling() {
        for (left, right) in [(1, 5), (5, 1), (3, 5), (5, 3)] {
            let origin = Duration::from_secs(100);
            let mut original = NativeAcquisition::fixture(
                Digest::new(b"same"),
                std::process::id(),
                origin,
                MAX_ACQUISITION,
            );
            let mut a = original.narrow(left, origin + MAX_ACQUISITION).unwrap();
            let mut b = original.narrow(right, origin + MAX_ACQUISITION).unwrap();
            a.fixture_time = Some(origin + Duration::from_millis(500));
            b.fixture_time = a.fixture_time;
            a.exchange_current_views(&mut b).unwrap();
            let ceiling = origin + Duration::from_secs(u64::from(left.min(right)));
            assert_eq!((a.origin, b.origin), (origin, origin));
            assert_eq!((a.deadline, b.deadline), (ceiling, ceiling));
            assert_eq!(a.observation.get().latest, b.observation.get().latest);
            assert_eq!(
                a.remaining().unwrap(),
                Duration::from_secs(u64::from(left.min(right))) - Duration::from_millis(500)
            );
            a.fixture_time = Some(ceiling);
            b.fixture_time = Some(ceiling);
            assert!(a.exchange_current_views(&mut b).is_err());
            a.fixture_time = Some(origin);
            b.fixture_time = Some(origin);
            assert!(a.remaining().is_err());
            assert!(b.remaining().is_err());
        }
    }

    #[test]
    fn completing_a_counter_child_does_not_remove_the_release_stages_earlier_cap() {
        // Clock-only model: no enrolled role or native physical stage exists
        // in this fixture. The production handoff wiring is guarded separately.
        let origin = Duration::from_secs(100);
        let mut stage = NativeAcquisition::fixture(
            Digest::new(b"one-http-original"),
            std::process::id(),
            origin,
            MAX_ACQUISITION,
        );
        let domain = stage.domain.clone();
        let token_expiry = origin + Duration::from_secs(2);
        let mut read = stage.narrow(5, token_expiry).unwrap();
        stage.exchange_current_views(&mut read).unwrap();
        assert_eq!(stage.deadline, token_expiry);
        assert_eq!((stage.domain.clone(), stage.origin), (domain, origin));
        drop(read); // Known counter completion, before the physical release.
        stage.fixture_time = Some(token_expiry);
        assert!(stage.remaining().is_err());
        assert!(stage.narrow(5, origin + MAX_ACQUISITION).is_err());
    }

    #[test]
    fn shared_views_reject_foreign_refused_and_initial_intervals_permanently() {
        for case in 0..7 {
            let origin = Duration::from_secs(100);
            let mut a = NativeAcquisition::fixture(
                Digest::new(b"same"),
                std::process::id(),
                origin,
                Duration::from_secs(5),
            );
            let mut b = a.narrow(5, origin + Duration::from_secs(5)).unwrap();
            match case {
                0 => b.domain = Digest::new(b"other"),
                1 => b.process = b.process.wrapping_add(1),
                2 => b.origin += Duration::from_secs(1),
                3 => b.refuse(),
                4 => a.refuse(),
                5 => b.deadline = origin + INITIAL_FIRST_HOLDER_HANDSHAKE_LIMIT,
                _ => a.deadline = origin,
            }
            assert!(a.exchange_current_views(&mut b).is_err());
            assert!(a.remaining().is_err());
            assert!(b.remaining().is_err());
        }
    }

    #[test]
    fn shared_views_cannot_mask_either_last_sample_with_a_maximum() {
        for later_left in [false, true] {
            let origin = Duration::from_secs(100);
            let mut a = NativeAcquisition::fixture(
                Digest::new(b"same"),
                std::process::id(),
                origin,
                Duration::from_secs(5),
            );
            let mut b = a.narrow(5, origin + Duration::from_secs(5)).unwrap();
            if later_left {
                a.observe(origin + Duration::from_millis(4500)).unwrap();
            } else {
                b.observe(origin + Duration::from_millis(4500)).unwrap();
            }
            a.fixture_time = Some(origin + Duration::from_millis(4250));
            b.fixture_time = a.fixture_time;
            assert!(a.exchange_current_views(&mut b).is_err());
            assert!(a.remaining().is_err());
            assert!(b.remaining().is_err());
        }
    }

    #[test]
    fn three_actual_views_refuse_the_first_rewind_before_send_budget_or_interval() {
        // Pure clock DATA only: no fabricated role, process observation, peer,
        // authenticated owner, successful request or native lifecycle proof.
        for advanced in 0..3 {
            for resumed in 0..3 {
                let origin = Duration::from_secs(100);
                let mut role = NativeAcquisition::fixture(
                    Digest::new(b"one-actual-origin"),
                    std::process::id(),
                    origin,
                    MAX_ACQUISITION,
                );
                let authenticated = role.narrow(5, origin + MAX_ACQUISITION).unwrap();
                let provider = role.narrow(5, origin + MAX_ACQUISITION).unwrap();
                let mut views = [role, authenticated, provider];
                for view in &mut views {
                    view.fixture_time = Some(origin + Duration::from_millis(3800));
                    view.sample().unwrap();
                }
                // ONLY one real view observes 4.000. The others would have
                // accepted 3.900 under the former copied-latest design.
                views[advanced].fixture_time = Some(origin + Duration::from_millis(4000));
                views[advanced].sample().unwrap();
                views[resumed].fixture_time = Some(origin + Duration::from_millis(3900));
                let mut sends = 0;
                let requested: Result<()> = (|| {
                    match resumed {
                        0 => {
                            views[resumed].sample()?;
                        }
                        1 => {
                            views[resumed].budget()?;
                        }
                        _ => {
                            views[resumed].interval_data()?;
                        }
                    }
                    sends += 1;
                    Ok(())
                })();
                assert!(requested.is_err(), "advanced {advanced}, resumed {resumed}");
                assert_eq!(sends, 0);
                for view in &mut views {
                    view.fixture_time = Some(origin + Duration::from_millis(4100));
                    assert!(view.remaining().is_err());
                }
            }
        }
    }

    #[test]
    fn matching_data_cannot_reconstruct_the_private_original_state_at_any_handoff() {
        for handoff in 0..3 {
            let origin = Duration::from_secs(100);
            let mut parent = NativeAcquisition::fixture(
                Digest::new(b"identical-data"),
                std::process::id(),
                origin,
                MAX_ACQUISITION,
            );
            let mut foreign = NativeAcquisition::fixture(
                parent.domain.clone(),
                parent.process,
                parent.origin,
                MAX_ACQUISITION,
            );
            let foreign_state = Rc::clone(&foreign.observation);
            assert!(!Rc::ptr_eq(&parent.observation, &foreign.observation));
            let result = match handoff {
                0 => parent.join_current_view(foreign),
                1 => parent.complete_authentication(foreign),
                _ => parent.exchange_current_views(&mut foreign),
            };
            assert!(result.is_err());
            assert!(parent.remaining().is_err());
            assert!(foreign_state.get().refused);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_native_boottime_acquisition_is_live_and_private() {
        let mut acquisition = NativeAcquisition::begin(5).unwrap();
        let before = acquisition.sample().unwrap();
        let after = acquisition.sample().unwrap();
        assert_eq!(before.domain, after.domain);
        assert!(after.elapsed >= before.elapsed);
        assert!(acquisition.remaining().unwrap() <= MAX_ACQUISITION);
    }

    // Actual clock arithmetic and shared cells only; this constructs no native
    // enrolled role, kernel peer, physical owner, ACK or restore completion.
    fn retirement_cold_pair() -> (NativeConnectionClock, NativeAcquisition, NativeAcquisition) {
        let mut original = NativeAcquisition::fixture(
            Digest::new(b"retirement-admission"),
            std::process::id(),
            Duration::from_secs(100),
            MAX_ACQUISITION,
        );
        let sibling = original.narrow(5, original.deadline).unwrap();
        let connection = original
            .narrow(5, original.deadline)
            .unwrap()
            .into_connection_clock()
            .unwrap();
        assert!(Rc::ptr_eq(&connection.observation, &original.observation));
        (connection, original, sibling)
    }

    #[test]
    fn successful_original_retirement_is_sticky_across_actual_connection_highwater_updates() {
        let (mut connection, mut original, mut sibling) = retirement_cold_pair();
        let progress = original.diagnostic_progress();
        original.fixture_time = Some(Duration::from_secs(102));
        connection.retire_checked(&mut original).unwrap();
        assert_eq!(
            original.observation.get().retired_at,
            Some(Duration::from_secs(102))
        );
        assert!(!connection.observation.get().refused);
        for (domain, origin, now) in [
            (b"following-1".as_slice(), 103, 104),
            (b"following-2".as_slice(), 106, 107),
        ] {
            let mut following = connection
                .join_request(NativeAcquisition::fixture(
                    Digest::new(domain),
                    std::process::id(),
                    Duration::from_secs(origin),
                    MAX_ACQUISITION,
                ))
                .unwrap();
            following.fixture_time = Some(Duration::from_secs(now));
            following.sample().unwrap();
            assert_eq!(
                connection.observation.get().latest,
                Duration::from_secs(now)
            );
            assert_eq!(
                connection.observation.get().retired_at,
                Some(Duration::from_secs(102))
            );
            sibling.fixture_time = Some(Duration::from_secs(now));
            assert!(sibling.sample().is_err());
            assert_eq!(progress.last_checked_elapsed_micros(), Some(2_000_000));
            assert_eq!(original.last_checked_elapsed_micros(), Some(2_000_000));
            assert_eq!(
                original.historical_interval_observation().3,
                Duration::from_secs(102)
            );
            assert!(!connection.observation.get().refused);
        }
        // Successful retirement never silences a genuine later negative path.
        sibling.refuse();
        assert!(connection.observation.get().refused);
        assert!(
            connection
                .join_request(NativeAcquisition::fixture(
                    Digest::new(b"after-negative"),
                    std::process::id(),
                    Duration::from_secs(108),
                    MAX_ACQUISITION
                ))
                .is_err()
        );
    }

    #[test]
    fn attached_request_retirement_preserves_the_distinct_admission_anchor_and_next_request() {
        let (mut connection, mut admission, _) = retirement_cold_pair();
        admission.fixture_time = Some(Duration::from_secs(101));
        connection.retire_checked(&mut admission).unwrap();
        let mut request = connection
            .join_request(NativeAcquisition::fixture(
                Digest::new(b"retire-bound-request"),
                std::process::id(),
                Duration::from_secs(102),
                MAX_ACQUISITION,
            ))
            .unwrap();
        assert!(!Rc::ptr_eq(&request.observation, &connection.observation));
        let mut sibling = request.narrow(5, request.deadline).unwrap();
        request.fixture_time = Some(Duration::from_secs(103));
        connection.retire_checked(&mut request).unwrap();
        let mut following = connection
            .join_request(NativeAcquisition::fixture(
                Digest::new(b"after-bound-request"),
                std::process::id(),
                Duration::from_secs(104),
                MAX_ACQUISITION,
            ))
            .unwrap();
        following.fixture_time = Some(Duration::from_secs(105));
        following.sample().unwrap();
        assert_eq!(
            connection.observation.get().retired_at,
            Some(Duration::from_secs(101))
        );
        assert_eq!(
            request.observation.get().retired_at,
            Some(Duration::from_secs(103))
        );
        assert_eq!(
            connection.observation.get().latest,
            Duration::from_secs(105)
        );
        sibling.fixture_time = Some(Duration::from_secs(105));
        assert!(sibling.remaining().is_err());
        assert!(!connection.observation.get().refused);
    }

    #[test]
    fn retired_predecessor_joins_only_the_actual_later_request_without_resampling_old_time() {
        for (attached, sibling_view) in [(false, false), (false, true), (true, false), (true, true)]
        {
            let (mut connection, mut old, _) = retirement_cold_pair();
            if attached {
                old.fixture_time = Some(Duration::from_secs(101));
                connection.retire_checked(&mut old).unwrap();
                old = connection
                    .join_request(NativeAcquisition::fixture(
                        Digest::new(b"attached-installed-original"),
                        std::process::id(),
                        Duration::from_secs(102),
                        MAX_ACQUISITION,
                    ))
                    .unwrap();
            }
            old.fixture_time = Some(Duration::from_secs(103));
            let sibling = old.narrow(5, old.deadline).unwrap();
            connection.retire_checked(&mut old).unwrap();
            if sibling_view {
                old = sibling;
                // Retirement invalidates the actual shared observation of
                // every view, without rewriting a sibling's copied valid bit.
                assert!(old.valid);
            }
            let old_history = old.historical_interval_observation();
            let old_observation = old.observation.get();
            let mut fresh = connection
                .join_request(NativeAcquisition::fixture(
                    Digest::new(b"genuine-following-current"),
                    std::process::id(),
                    Duration::from_secs(900),
                    MAX_ACQUISITION,
                ))
                .unwrap();
            let fresh_observation = Rc::clone(&fresh.observation);
            let deadline = fresh.deadline;
            // An attempted old positive sample here would fail after expiry.
            old.fixture_time = Some(Duration::from_secs(901));
            fresh.fixture_time = Some(Duration::from_secs(901));
            old.require_retired_predecessor(&mut fresh).unwrap();
            assert_eq!(old.historical_interval_observation(), old_history);
            assert_eq!(old.observation.get().retired_at, old_observation.retired_at);
            assert!(!old.observation.get().refused);
            assert_eq!(fresh.origin, Duration::from_secs(900));
            assert_eq!(fresh.deadline, deadline);
            assert!(Rc::ptr_eq(&fresh.observation, &fresh_observation));
            assert_eq!(
                connection.observation.get().latest,
                Duration::from_secs(901)
            );
            assert!(!connection.observation.get().refused);
            assert!(old.sample().is_err());
            fresh.remaining().unwrap();
            // The comparison is not another clock or permission factory.
            old.require_retired_predecessor(&mut fresh).unwrap();
            assert_eq!(fresh.deadline, deadline);
        }
    }

    #[test]
    fn retired_predecessor_rejects_changed_root_scope_identity_and_time_permanently() {
        for (attached, fault) in [false, true]
            .into_iter()
            .flat_map(|attached| (0..17).map(move |fault| (attached, fault)))
        {
            let (mut connection, mut old, _) = retirement_cold_pair();
            if attached {
                old.fixture_time = Some(Duration::from_secs(100));
                connection.retire_checked(&mut old).unwrap();
                old = connection
                    .join_request(NativeAcquisition::fixture(
                        Digest::new(b"attached-predecessor-negative"),
                        std::process::id(),
                        Duration::from_secs(101),
                        MAX_ACQUISITION,
                    ))
                    .unwrap();
            }
            old.fixture_time = Some(Duration::from_secs(102));
            connection.retire_checked(&mut old).unwrap();
            let mut fresh = connection
                .join_request(NativeAcquisition::fixture(
                    Digest::new(b"following-current-for-negative"),
                    std::process::id(),
                    Duration::from_secs(103),
                    MAX_ACQUISITION,
                ))
                .unwrap();
            let old_root = Rc::clone(&connection.observation);
            let fresh_state = Rc::clone(&fresh.observation);
            match fault {
                0 => old.observation.set(OriginalObservation {
                    retired_at: None,
                    ..old.observation.get()
                }),
                1 => old.refuse(),
                2 => old_root.set(OriginalObservation {
                    refused: true,
                    ..old_root.get()
                }),
                3 => fresh.refuse(),
                4 => old.scope = AcquisitionScope::StorageBootstrap,
                5 => fresh.scope = AcquisitionScope::StorageBootstrap,
                6 => fresh.domain = old.domain.clone(),
                7 => fresh.origin = old.origin,
                8 => fresh.origin = Duration::from_secs(101),
                9 => fresh.identity_domain = Digest::new(b"wrong-native-identity"),
                10 => fresh.process = fresh.process.wrapping_add(1),
                11 => fresh.connection_observation = Some(Rc::new(Cell::new(old_root.get()))),
                12 => fresh.connection_observation = None,
                13 => fresh.observation = Rc::clone(&old.observation),
                14 => fresh.fixture_time = Some(fresh.deadline),
                15 => fresh.fixture_time = Some(Duration::from_secs(102)),
                _ => fresh.observation = Rc::clone(&old_root),
            }
            assert!(
                old.require_retired_predecessor(&mut fresh).is_err(),
                "fault{fault}"
            );
            assert!(old_root.get().refused, "old root {fault}");
            assert!(fresh.observation.get().refused, "fresh root {fault}");
            fresh.fixture_time = Some(Duration::from_secs(104));
            assert!(fresh.sample().is_err(), "repair {fault}");
            assert!(
                old.require_retired_predecessor(&mut fresh).is_err(),
                "reuse {fault}"
            );
            if fault != 13 && fault != 16 {
                assert!(fresh_state.get().refused);
            }
        }
    }

    #[test]
    fn equal_data_from_a_different_retired_connection_never_supplies_the_current_root() {
        let (mut first, mut predecessor, _) = retirement_cold_pair();
        let (mut other, mut other_predecessor, _) = retirement_cold_pair();
        predecessor.fixture_time = Some(Duration::from_secs(102));
        other_predecessor.fixture_time = Some(Duration::from_secs(102));
        first.retire_checked(&mut predecessor).unwrap();
        other.retire_checked(&mut other_predecessor).unwrap();
        assert_eq!(
            predecessor.historical_interval_observation(),
            other_predecessor.historical_interval_observation()
        );
        let mut foreign = other
            .join_request(NativeAcquisition::fixture(
                Digest::new(b"current-on-the-wrong-real-root"),
                std::process::id(),
                Duration::from_secs(103),
                MAX_ACQUISITION,
            ))
            .unwrap();
        assert!(
            predecessor
                .require_retired_predecessor(&mut foreign)
                .is_err()
        );
        assert!(first.observation.get().refused && other.observation.get().refused);
        assert_eq!(
            predecessor.observation.get().retired_at,
            Some(Duration::from_secs(102))
        );
        assert_eq!(
            other_predecessor.observation.get().retired_at,
            Some(Duration::from_secs(102))
        );
        foreign.fixture_time = Some(Duration::from_secs(104));
        assert!(foreign.remaining().is_err());
    }

    #[test]
    fn retired_peer_pair_requires_one_actual_original_even_with_a_shared_connection() {
        for fault in 0..3 {
            let (mut connection, mut old, mut peer) = retirement_cold_pair();
            old.fixture_time = Some(Duration::from_secs(101));
            connection.retire_checked(&mut old).unwrap();
            let mut other_root = None;
            if fault == 1 {
                peer = connection
                    .join_request(NativeAcquisition::fixture(
                        Digest::new(b"another-retired-request-same-real-connection"),
                        std::process::id(),
                        Duration::from_secs(102),
                        MAX_ACQUISITION,
                    ))
                    .unwrap();
                peer.fixture_time = Some(Duration::from_secs(103));
                connection.retire_checked(&mut peer).unwrap();
            } else if fault == 2 {
                let (mut other, mut impostor, _) = retirement_cold_pair();
                impostor.fixture_time = Some(Duration::from_secs(101));
                other.retire_checked(&mut impostor).unwrap();
                assert_eq!(
                    impostor.historical_interval_observation(),
                    old.historical_interval_observation()
                );
                peer = impostor;
                other_root = Some(other);
            }
            let mut fresh = connection
                .join_request(NativeAcquisition::fixture(
                    Digest::new(b"fresh-after-both-retired-views"),
                    std::process::id(),
                    Duration::from_secs(104),
                    MAX_ACQUISITION,
                ))
                .unwrap();
            // Old time is deliberately unusable; only the real new view may
            // advance the shared live high-water mark.
            old.fixture_time = Some(Duration::from_secs(900));
            peer.fixture_time = Some(Duration::from_secs(900));
            fresh.fixture_time = Some(Duration::from_secs(105));
            let old_interval = old.historical_interval_observation();
            assert_eq!(
                old.require_same_retired_peer(&mut peer, &mut fresh).is_ok(),
                fault == 0
            );
            assert_eq!(old.historical_interval_observation(), old_interval);
            if fault == 0 {
                assert!(!connection.observation.get().refused);
                fresh.remaining().unwrap();
            } else {
                assert!(connection.observation.get().refused);
                if let Some(other) = other_root {
                    assert!(other.observation.get().refused);
                }
                fresh.fixture_time = Some(Duration::from_secs(106));
                assert!(
                    old.require_same_retired_peer(&mut peer, &mut fresh)
                        .is_err()
                );
                assert!(fresh.remaining().is_err());
            }
        }
    }

    #[test]
    fn retired_original_views_cannot_narrow_mint_budget_convert_identity_or_repeat_retirement() {
        for action in 0..7 {
            let (mut connection, mut original, mut sibling) = retirement_cold_pair();
            let mut captured_budget = original.budget().unwrap();
            original.fixture_time = Some(Duration::from_secs(101));
            connection.retire_checked(&mut original).unwrap();
            sibling.fixture_time = Some(Duration::from_secs(102));
            let result = match action {
                0 => sibling.sample().map(|_| ()),
                1 => sibling.narrow(5, Duration::from_secs(105)).map(|_| ()),
                2 => sibling.budget().map(|_| ()),
                3 => sibling.identity_domain().map(|_| ()),
                4 => sibling.into_connection_clock().map(|_| ()),
                5 => captured_budget.remaining_native(&mut sibling).map(|_| ()),
                _ => connection.retire_checked(&mut sibling),
            };
            assert!(result.is_err(), "retired action={action}");
            assert_eq!(
                connection.observation.get().retired_at,
                Some(Duration::from_secs(101))
            );
            original.fixture_time = Some(Duration::from_secs(102));
            assert!(original.sample().is_err());
        }
    }

    #[test]
    fn original_retirement_rejects_deadline_rewind_refusal_scope_and_unbound_or_foreign_identity() {
        for fault in 0..8 {
            let (mut connection, mut original, _) = retirement_cold_pair();
            original.fixture_time = Some(Duration::from_secs(102));
            original.sample().unwrap();
            match fault {
                0 => original.fixture_time = Some(Duration::from_secs(105)),
                1 => original.fixture_time = Some(Duration::from_secs(101)),
                2 => original.refuse(),
                3 => connection.observation.set(OriginalObservation {
                    refused: true,
                    ..connection.observation.get()
                }),
                4 => original.scope = AcquisitionScope::StorageBootstrap,
                5 => original.identity_domain = Digest::new(b"foreign-identity"),
                6 => original.process = original.process.wrapping_add(1),
                _ => {
                    original = NativeAcquisition::fixture(
                        Digest::new(b"retirement-admission"),
                        std::process::id(),
                        Duration::from_secs(100),
                        MAX_ACQUISITION,
                    )
                }
            }
            assert!(
                connection.retire_checked(&mut original).is_err(),
                "fault={fault}"
            );
            assert!(connection.observation.get().refused);
            assert!(original.observation.get().refused);
            assert_eq!(original.observation.get().retired_at, None);
            original.fixture_time = Some(Duration::from_secs(103));
            assert!(original.remaining().is_err());
            assert!(
                connection
                    .join_request(NativeAcquisition::fixture(
                        Digest::new(b"cannot-repair"),
                        std::process::id(),
                        Duration::from_secs(104),
                        MAX_ACQUISITION
                    ))
                    .is_err()
            );
        }
    }

    #[test]
    fn foreign_connection_retirement_refuses_both_real_anchors_without_retiring_either() {
        let (mut first, _, _) = retirement_cold_pair();
        let (second, mut second_original, _) = retirement_cold_pair();
        // Even identical semantic fields cannot replace the SAME actual cell.
        assert!(!Rc::ptr_eq(&first.observation, &second.observation));
        assert!(first.retire_checked(&mut second_original).is_err());
        assert!(first.observation.get().refused && second.observation.get().refused);
        assert_eq!(first.observation.get().retired_at, None);
        assert_eq!(second.observation.get().retired_at, None);
    }

    #[test]
    fn retired_connection_rejects_new_origins_below_the_full_live_highwater() {
        for after_following_request in [false, true] {
            let (mut connection, mut original, _) = retirement_cold_pair();
            original.fixture_time = Some(Duration::from_secs(102));
            connection.retire_checked(&mut original).unwrap();
            let stale_origin = if after_following_request {
                let mut following = connection
                    .join_request(NativeAcquisition::fixture(
                        Digest::new(b"retirement-live-highwater"),
                        std::process::id(),
                        Duration::from_secs(103),
                        MAX_ACQUISITION,
                    ))
                    .unwrap();
                following.fixture_time = Some(Duration::from_secs(104));
                following.sample().unwrap();
                Duration::from_millis(103_500)
            } else {
                Duration::from_secs(101)
            };
            // The lower bound is latest=102 or104, never original100 or the
            // frozen retirement diagnostic102 after a later request advances.
            assert!(
                connection
                    .join_request(NativeAcquisition::fixture(
                        Digest::new(b"stale-after-retirement"),
                        std::process::id(),
                        stale_origin,
                        MAX_ACQUISITION
                    ))
                    .is_err()
            );
            assert!(connection.observation.get().refused);
            assert_eq!(
                connection.observation.get().retired_at,
                Some(Duration::from_secs(102))
            );
            assert!(
                connection
                    .join_request(NativeAcquisition::fixture(
                        Digest::new(b"highwater-repair-denied"),
                        std::process::id(),
                        Duration::from_secs(105),
                        MAX_ACQUISITION
                    ))
                    .is_err()
            );
        }
    }

    #[test]
    fn negative_original_identity_does_not_sample_or_prove_an_unexpired_clock() {
        let (_, mut original, _) = retirement_cold_pair();
        let first = original.retained_refusal();
        let same = original.retained_refusal();
        let before = original.historical_interval_observation();
        // The identity comparison must not turn into another sample. Even
        // here it proves only identity; the actual clock check still refuses.
        original.fixture_time = Some(Duration::from_secs(1000));
        first.require_same(&same).unwrap();
        assert_eq!(original.historical_interval_observation(), before);
        assert!(original.remaining().is_err());
        assert!(first.require_same(&same).is_err());
        original.fixture_time = Some(Duration::from_secs(101));
        assert!(original.remaining().is_err());
    }

    #[test]
    fn negative_original_identity_rejects_another_request_on_the_same_connection() {
        let (mut connection, _, _) = retirement_cold_pair();
        let mut first = connection
            .join_request(NativeAcquisition::fixture(
                Digest::new(b"first-consumer-request"),
                std::process::id(),
                Duration::from_secs(101),
                MAX_ACQUISITION,
            ))
            .unwrap();
        let mut second = connection
            .join_request(NativeAcquisition::fixture(
                Digest::new(b"second-consumer-request"),
                std::process::id(),
                Duration::from_secs(102),
                MAX_ACQUISITION,
            ))
            .unwrap();
        assert!(Rc::ptr_eq(
            first.connection_observation.as_ref().unwrap(),
            second.connection_observation.as_ref().unwrap()
        ));
        assert!(!Rc::ptr_eq(&first.observation, &second.observation));
        assert!(
            first
                .retained_refusal()
                .require_same(&second.retained_refusal())
                .is_err()
        );
        assert!(first.observation.get().refused && second.observation.get().refused);
        assert!(connection.observation.get().refused);
        first.fixture_time = Some(Duration::from_secs(103));
        second.fixture_time = Some(Duration::from_secs(103));
        assert!(first.remaining().is_err() && second.remaining().is_err());
    }

    #[test]
    fn negative_original_identity_rejects_equal_data_from_another_real_root() {
        let (first_connection, mut first, _) = retirement_cold_pair();
        let (second_connection, mut second, _) = retirement_cold_pair();
        assert_eq!(
            first.historical_interval_observation(),
            second.historical_interval_observation()
        );
        assert!(
            first
                .retained_refusal()
                .require_same(&second.retained_refusal())
                .is_err()
        );
        assert!(first_connection.observation.get().refused);
        assert!(second_connection.observation.get().refused);
        first.fixture_time = Some(Duration::from_secs(101));
        second.fixture_time = Some(Duration::from_secs(101));
        assert!(first.remaining().is_err() && second.remaining().is_err());
    }
}

#[cfg(test)]
mod retained_narrow_tests {
    use super::*;

    fn parent(label: &[u8]) -> NativeAcquisition {
        let origin = Duration::from_secs(100);
        let mut parent = NativeAcquisition::fixture(
            Digest::new(label),
            std::process::id(),
            origin,
            Duration::from_secs(5),
        );
        fixture_observe_at(&mut parent, origin + Duration::from_secs(1));
        parent
    }

    #[test]
    fn actual_pending_narrow_keeps_the_derived_child_and_transfer_drop_is_inert() {
        let mut original = parent(b"retained-narrow-success");
        let mut pending = PendingNativeNarrow::empty();
        let guard = pending.enter(&mut original, None).unwrap();
        original
            .construct_pending_narrow(3, Duration::from_secs(104), &mut pending, None)
            .unwrap();
        let child = pending.child.as_ref().unwrap();
        assert!(child.scope == original.scope);
        assert_eq!(child.domain, original.domain);
        assert_eq!(child.identity_domain, original.identity_domain);
        assert_eq!(child.origin, Duration::from_secs(100));
        assert_eq!(child.deadline, Duration::from_secs(103));
        assert_eq!(child.process, original.process);
        assert!(Rc::ptr_eq(&child.observation, &original.observation));
        let mut child = pending.take_sampled().unwrap();
        assert!(pending.child.is_none());
        drop(guard);
        drop(pending);
        child.sample().unwrap();
        original.sample().unwrap();
    }

    #[test]
    fn actual_shorter_child_expiry_refuses_unchanged_parent_deadline_permanently() {
        // Clock primitives only, never a native process/role or Ready owner.
        let mut original = parent(b"courier-negative-child");
        let mut pending = PendingNativeNarrow::empty();
        let mut child = original
            .narrow_retained(5, Duration::from_secs(103), &mut pending)
            .unwrap();
        assert_eq!(original.deadline, Duration::from_secs(105));
        assert_eq!(child.deadline, Duration::from_secs(103));
        assert!(Rc::ptr_eq(&original.observation, &child.observation));
        fixture_observe_at(&mut child, Duration::from_secs(103));
        assert!(child.remaining().is_err());
        // The stored parent ceiling is NOT rewritten by narrow. It refuses
        // through the same retained lineage before its own five seconds pass.
        assert_eq!(original.deadline, Duration::from_secs(105));
        fixture_observe_at(&mut original, Duration::from_secs(104));
        assert!(original.remaining().is_err());
        for time in [102, 101] {
            fixture_observe_at(&mut child, Duration::from_secs(time));
            fixture_observe_at(&mut original, Duration::from_secs(time));
            assert!(child.remaining().is_err());
            assert!(original.remaining().is_err());
        }
    }

    #[test]
    fn actual_failed_child_sample_stays_in_pending_through_refused_parent_posts() {
        // A deterministic clock-only cut AFTER construction and BEFORE take.
        // This exercises a real child sample failure without a new getter,
        // injected production callback or fabricated enrolled/native owner.
        let mut original = parent(b"courier-pending-sample-failure");
        let mut pending = PendingNativeNarrow::empty();
        let mut acquired = None;
        let result = (|| -> Result<()> {
            let _failure = pending.enter(&mut original, None)?;
            original.construct_pending_narrow(3, Duration::from_secs(103), &mut pending, None)?;
            let child = pending.child.as_mut().expect("installed clock-only child");
            acquired = Some(std::ptr::from_ref(child));
            let deadline = child.deadline;
            fixture_observe_at(child, deadline);
            child.sample()?;
            Ok(())
        })();
        assert!(result.is_err());
        assert!(pending.state.get() == NativeNarrowState::Refused);
        assert!(acquired.is_some());
        for _ in 0..4 {
            assert_eq!(pending.child.as_ref().map(std::ptr::from_ref), acquired);
            assert!(original.remaining().is_err());
        }
        assert!(pending.take_sampled().is_err());
        assert_eq!(pending.child.as_ref().map(std::ptr::from_ref), acquired);
        assert!(pending.enter(&mut original, None).is_err());
        assert_eq!(pending.child.as_ref().map(std::ptr::from_ref), acquired);
    }

    #[derive(Debug)]
    struct Primary;
    impl std::fmt::Display for Primary {
        fn fmt(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            panic!("foreign primary must not be formatted")
        }
    }
    impl std::error::Error for Primary {}

    #[test]
    fn actual_pending_narrow_keeps_the_child_through_error_unwind_and_outer_posts() {
        // Clock-model-only post fault. No enrolled owner/stage is fabricated.
        for unwind in [false, true] {
            let mut original = parent(b"retained-narrow-failure");
            let mut pending = PendingNativeNarrow::empty();
            let primary = anyhow::Error::new(Primary);
            let primary_pointer = std::ptr::from_ref(primary.downcast_ref::<Primary>().unwrap());
            let panic_marker = Box::new(17_u8);
            let panic_pointer = std::ptr::from_ref(&*panic_marker);
            let mut acquired = None;
            let result =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<()> {
                    let _guard = pending.enter(&mut original, None)?;
                    original.construct_pending_narrow(
                        4,
                        Duration::from_secs(105),
                        &mut pending,
                        None,
                    )?;
                    acquired = pending.child.as_ref().map(std::ptr::from_ref);
                    if unwind {
                        std::panic::resume_unwind(panic_marker);
                    }
                    Err(primary)
                }));
            if unwind {
                let panic = result.unwrap_err();
                assert_eq!(
                    std::ptr::from_ref(panic.downcast_ref::<u8>().unwrap()),
                    panic_pointer
                );
            } else {
                let error = result.unwrap().unwrap_err();
                assert_eq!(
                    std::ptr::from_ref(error.downcast_ref::<Primary>().unwrap()),
                    primary_pointer
                );
            }
            assert!(pending.state.get() == NativeNarrowState::Refused);
            assert!(acquired.is_some());
            // Every independent outer post observes that SAME actual child
            // still owned by the caller, even after a prior post refuses.
            let mut posts = Vec::new();
            for post in ["counter", "requester", "root", "original"] {
                assert_eq!(pending.child.as_ref().map(std::ptr::from_ref), acquired);
                assert!(original.sample().is_err());
                posts.push(post);
            }
            assert_eq!(posts, ["counter", "requester", "root", "original"]);
            assert!(pending.take_sampled().is_err());
            assert_eq!(pending.child.as_ref().map(std::ptr::from_ref), acquired);
        }
    }

    #[test]
    fn actual_pending_narrow_spends_an_empty_failure_and_refuses_a_second_parent() {
        let mut first = parent(b"narrow-first-empty-failure");
        let mut second = parent(b"narrow-second-after-spent");
        let mut pending = PendingNativeNarrow::empty();
        {
            let _guard = pending.enter(&mut first, None).unwrap();
            assert!(
                first
                    .construct_pending_narrow(0, Duration::from_secs(105), &mut pending, None)
                    .is_err()
            );
        }
        assert!(pending.child.is_none());
        assert!(first.sample().is_err());
        assert!(pending.enter(&mut second, None).is_err());
        assert!(second.sample().is_err());
        assert!(pending.child.is_none());
    }

    #[test]
    fn actual_pending_narrow_rejects_other_actual_parent_and_cannot_reenter_after_transfer() {
        let mut first = parent(b"narrow-parent-identity");
        // This sibling shares the real observation/domain, so matching clock
        // DATA alone cannot distinguish it from the actual captured parent.
        let mut sibling = first.narrow(5, Duration::from_secs(105)).unwrap();
        let mut pending = PendingNativeNarrow::empty();
        let guard = pending.enter(&mut first, None).unwrap();
        first
            .construct_pending_narrow(4, Duration::from_secs(105), &mut pending, None)
            .unwrap();
        let held = pending.child.as_ref().map(std::ptr::from_ref);
        assert!(pending.require_context(&sibling, None).is_err());
        assert!(first.sample().is_err());
        assert!(sibling.sample().is_err());
        assert_eq!(pending.child.as_ref().map(std::ptr::from_ref), held);
        drop(guard);

        // Independent refusal cells must be refused too; a sibling alone
        // would be stopped by the held parent's shared latch even if the
        // explicit supplied-parent refusal were accidentally deleted.
        let mut held_parent = parent(b"narrow-independent-held");
        let mut independent = parent(b"narrow-independent-supplied");
        let mut held_attempt = PendingNativeNarrow::empty();
        let held_guard = held_attempt.enter(&mut held_parent, None).unwrap();
        held_parent
            .construct_pending_narrow(4, Duration::from_secs(105), &mut held_attempt, None)
            .unwrap();
        let held_child = held_attempt.child.as_ref().map(std::ptr::from_ref);
        assert!(held_attempt.require_context(&independent, None).is_err());
        assert!(held_parent.sample().is_err());
        assert!(independent.sample().is_err());
        assert_eq!(
            held_attempt.child.as_ref().map(std::ptr::from_ref),
            held_child
        );
        drop(held_guard);

        let mut first = parent(b"narrow-success-one-transfer");
        let mut pending = PendingNativeNarrow::empty();
        let guard = pending.enter(&mut first, None).unwrap();
        first
            .construct_pending_narrow(5, Duration::from_secs(105), &mut pending, None)
            .unwrap();
        let mut child = pending.take_sampled().unwrap();
        drop(guard);
        assert!(pending.take_sampled().is_err());
        assert!(child.sample().is_err());
        assert!(first.sample().is_err());
        let mut other = parent(b"narrow-reentry-after-transfer");
        assert!(pending.enter(&mut other, None).is_err());
        assert!(child.sample().is_err());
        assert!(other.sample().is_err());
    }
    #[test]
    fn ordinary_narrow_preserves_refused_sample_primary_and_detects_replaced_parent_cells() {
        let mut refused = parent(b"narrow-old-first-error");
        refused.refuse();
        let error = refused
            .narrow(5, Duration::from_secs(105))
            .err()
            .expect("refused narrow");
        assert_eq!(error.to_string(), "epoch_native_acquisition_refused");

        // Actual address and all clock DATA remain equal; the distinct real
        // observation cells must still prevent adoption at that address.
        let mut original = Box::new(parent(b"narrow-same-address"));
        let mut pending = PendingNativeNarrow::empty();
        let guard = pending.enter(original.as_mut(), None).unwrap();
        original
            .construct_pending_narrow(4, Duration::from_secs(105), &mut pending, None)
            .unwrap();
        let address = std::ptr::from_ref(original.as_ref());
        let held = pending.child.as_ref().map(std::ptr::from_ref);
        *original = parent(b"narrow-same-address");
        assert_eq!(std::ptr::from_ref(original.as_ref()), address);
        assert!(pending.require_context(original.as_ref(), None).is_err());
        assert!(original.sample().is_err());
        assert!(pending.child.as_mut().unwrap().sample().is_err());
        assert_eq!(pending.child.as_ref().map(std::ptr::from_ref), held);
        drop(guard);
    }

    #[test]
    fn pending_context_rejects_changed_stage_address_data_without_creating_a_stage() {
        let first = Box::new(1_u8);
        let second = Box::new(2_u8);
        let stage = Some(std::ptr::from_ref(&*first).cast::<()>());
        let changed = Some(std::ptr::from_ref(&*second).cast::<()>());
        let mut original = parent(b"narrow-stage-comparison-only");
        let mut pending = PendingNativeNarrow::empty();
        let guard = pending.enter(&mut original, stage).unwrap();
        original
            .construct_pending_narrow(4, Duration::from_secs(105), &mut pending, stage)
            .unwrap();
        let held = pending.child.as_ref().map(std::ptr::from_ref);
        assert!(pending.require_context(&original, changed).is_err());
        assert!(original.sample().is_err());
        assert_eq!(pending.child.as_ref().map(std::ptr::from_ref), held);
        drop(guard);
        // Only the lower identity comparison is exercised: no
        // EnrolledRoleStage, native owner or stage completion was constructed.
    }
}

#[cfg(test)]
mod retained_narrow_source_tests {
    use quote::ToTokens;

    const CLOCK: &str = include_str!("native_clock.rs");
    const OWNER: &str = include_str!("native_enrollment/owner.rs");

    fn method(source: &str, owner: &str, name: &str) -> syn::ImplItemFn {
        let mut selected = Vec::new();
        for item in syn::parse_file(source).unwrap().items {
            let syn::Item::Impl(item) = item else {
                continue;
            };
            if item.trait_.is_some() || item.self_ty.to_token_stream().to_string() != owner {
                continue;
            }
            for member in item.items {
                if let syn::ImplItem::Fn(member) = member
                    && member.sig.ident == name
                {
                    selected.push(member);
                }
            }
        }
        assert_eq!(selected.len(), 1, "actual method selector");
        selected.remove(0)
    }

    fn mutate(source: &str, owner: &str, name: &str, old: &str, new: &str) -> String {
        let mut file = syn::parse_file(source).unwrap();
        let mut count = 0;
        for item in &mut file.items {
            let syn::Item::Impl(item) = item else {
                continue;
            };
            if item.trait_.is_some() || item.self_ty.to_token_stream().to_string() != owner {
                continue;
            }
            for member in &mut item.items {
                let syn::ImplItem::Fn(member) = member else {
                    continue;
                };
                if member.sig.ident != name {
                    continue;
                }
                let body = member.block.to_token_stream().to_string();
                let old = syn::parse_str::<syn::Expr>(old)
                    .unwrap()
                    .to_token_stream()
                    .to_string();
                let new = syn::parse_str::<syn::Expr>(new)
                    .unwrap()
                    .to_token_stream()
                    .to_string();
                assert_eq!(body.matches(&old).count(), 1, "actual mutation target");
                member.block = syn::parse_str(&body.replacen(&old, &new, 1)).unwrap();
                count += 1;
            }
        }
        assert_eq!(count, 1);
        file.to_token_stream().to_string()
    }

    fn fixed_clock_path(source: &str) -> bool {
        let wrapper = method(source, "NativeAcquisition", "narrow");
        let expected: syn::Block = syn::parse_quote!({
            let mut pending = PendingNativeNarrow::empty();
            self.narrow_retained(max_lease_seconds, ceiling, &mut pending)
        });
        let retained = method(source, "NativeAcquisition", "narrow_retained");
        let retained_expected: syn::Block = syn::parse_quote!({
            let _failure = pending.enter(self, None)?;
            self.construct_pending_narrow(max_lease_seconds, ceiling, pending, None)?;
            pending.take_sampled()
        });
        let constructor = method(source, "NativeAcquisition", "construct_pending_narrow");
        let body = constructor.block.to_token_stream().to_string();
        let ordered = [
            "pending.require_context(self,stage)?",
            "self.sample()?",
            "pending.child=Some(Self{scope:self.scope,domain:self.domain.clone(),identity_domain:self.identity_domain.clone(),process:self.process,origin:self.origin,observation:Rc::clone(&self.observation),connection_observation:self.connection_observation.as_ref().map(Rc::clone),deadline,valid:true,local:PhantomData,#[cfg(test)]fixture_time:self.fixture_time,})",
            "pending.child.as_mut().expect(\"actual installed native child\").sample()?",
            "pending.state.set(NativeNarrowState::Sampled)",
        ];
        let mut last = None;
        for step in ordered {
            let step = syn::parse_str::<syn::Expr>(step)
                .unwrap()
                .to_token_stream()
                .to_string();
            let hits = body
                .match_indices(&step)
                .map(|(i, _)| i)
                .collect::<Vec<_>>();
            let [at] = hits.as_slice() else {
                return false;
            };
            if last.is_some_and(|last| last >= *at) {
                return false;
            }
            last = Some(*at);
        }
        let take = method(source, "PendingNativeNarrow", "take_sampled");
        let error: syn::Stmt = syn::parse_quote!(if result.is_err() {
            pending.refuse();
            self.refuse();
        });
        if constructor.block.stmts.len() != 3
            || constructor.block.stmts[1].to_token_stream().to_string()
                != error.to_token_stream().to_string()
        {
            return false;
        }
        struct ChildWrites {
            count: usize,
        }
        impl<'ast> syn::visit::Visit<'ast> for ChildWrites {
            fn visit_expr_assign(&mut self, node: &'ast syn::ExprAssign) {
                if node.left.to_token_stream().to_string() == "pending . child" {
                    self.count += 1;
                }
                syn::visit::visit_expr_assign(self, node);
            }
        }
        let mut writes = ChildWrites { count: 0 };
        syn::visit::Visit::visit_block(&mut writes, &constructor.block);
        wrapper.block.to_token_stream().to_string() == expected.to_token_stream().to_string()
            && retained.block.to_token_stream().to_string()
                == retained_expected.to_token_stream().to_string()
            && matches!(take.vis, syn::Visibility::Inherited)
            && constructor.sig.inputs.len() == 5
            && writes.count == 1
            && !body.contains(". take (")
            && !body.contains("NativeAcquisition :: begin")
    }

    fn fixed_stage_path(clock: &str, owner: &str) -> bool {
        let driver = method(clock, "PendingNativeNarrow", "narrow_io");
        let expected: syn::Block = syn::parse_quote!({
            let _failure = stage.enter_pending_narrow(self)?;
            stage.construct_pending_narrow(self, max_lease_seconds)?;
            self.take_sampled()
        });
        let stage = method(
            owner,
            "EnrolledRoleStage < '_ >",
            "construct_pending_narrow",
        );
        let body: syn::Block = syn::parse_quote!({
            let requested = (|| {
                let stage = std::ptr::from_ref(self).cast::<()>();
                self.require_purpose(StagePurpose::CurrentRole)?;
                self.check()?;
                self.acquisition.as_mut().construct_pending_narrow(
                    max_lease_seconds,
                    self.deadline,
                    pending,
                    Some(stage),
                )?;
                self.check()?;
                Ok(())
            })();
            if requested.is_err() {
                pending.refuse();
                self.owner.refused = true;
                self.acquisition.refuse();
            }
            requested
        });
        driver.block.to_token_stream().to_string() == expected.to_token_stream().to_string()
            && stage.block.to_token_stream().to_string() == body.to_token_stream().to_string()
    }

    #[test]
    fn actual_retained_narrow_installs_before_sampling_and_has_no_sibling_take() {
        assert!(fixed_clock_path(CLOCK));
        for (old, new) in [
            (
                "pending.child.as_mut().expect(\"actual installed native child\").sample()?",
                "Ok(())?",
            ),
            (
                "pending.state.set(NativeNarrowState::Sampled)",
                "pending.state.set(NativeNarrowState::Transferred)",
            ),
            ("pending.require_context(self,stage)?", "Ok(())?"),
        ] {
            assert!(!fixed_clock_path(&mutate(
                CLOCK,
                "NativeAcquisition",
                "construct_pending_narrow",
                old,
                new
            )));
        }
        assert!(!fixed_clock_path(&mutate(
            CLOCK,
            "NativeAcquisition",
            "narrow_retained",
            "self.construct_pending_narrow(max_lease_seconds,ceiling,pending,None)?",
            "Ok(())?"
        )));
        assert!(!fixed_clock_path(&mutate(
            CLOCK,
            "NativeAcquisition",
            "narrow",
            "self.narrow_retained(max_lease_seconds,ceiling,&mut pending)",
            "unrelated_retained_clock()"
        )));
        let mut file = syn::parse_file(CLOCK).unwrap();
        let mut changed = 0;
        for item in &mut file.items {
            let syn::Item::Impl(item) = item else {
                continue;
            };
            if item.trait_.is_some()
                || item.self_ty.to_token_stream().to_string() != "NativeAcquisition"
            {
                continue;
            }
            for member in &mut item.items {
                let syn::ImplItem::Fn(member) = member else {
                    continue;
                };
                if member.sig.ident != "construct_pending_narrow" {
                    continue;
                }
                let syn::Stmt::Expr(syn::Expr::If(error), _) = &mut member.block.stmts[1] else {
                    panic!("actual error branch")
                };
                error
                    .then_branch
                    .stmts
                    .insert(0, syn::parse_quote!(pending.child=None;));
                changed += 1;
            }
        }
        assert_eq!(changed, 1);
        assert!(!fixed_clock_path(&file.to_token_stream().to_string()));
    }

    #[test]
    fn actual_retained_narrow_keeps_exact_stage_post_before_immediate_transfer() {
        assert!(fixed_stage_path(CLOCK, OWNER));
        assert!(!fixed_stage_path(
            &mutate(
                CLOCK,
                "PendingNativeNarrow",
                "narrow_io",
                "stage.construct_pending_narrow(self,max_lease_seconds)?",
                "Ok(())?"
            ),
            OWNER
        ));
        assert!(!fixed_stage_path(
            CLOCK,
            &mutate(
                OWNER,
                "EnrolledRoleStage < '_ >",
                "construct_pending_narrow",
                "self.require_purpose(StagePurpose::CurrentRole)?",
                "Ok(())?"
            )
        ));
        assert!(!fixed_stage_path(
            CLOCK,
            &mutate(
                OWNER,
                "EnrolledRoleStage < '_ >",
                "construct_pending_narrow",
                "self.acquisition.as_mut().construct_pending_narrow(max_lease_seconds,self.deadline,pending,Some(stage),)?",
                "self.acquisition.as_mut().construct_pending_narrow(max_lease_seconds,self.deadline,pending,None)?"
            )
        ));
        let mut source = OWNER.to_owned();
        let function = method(
            OWNER,
            "EnrolledRoleStage < '_ >",
            "construct_pending_narrow",
        );
        let actual = function.to_token_stream().to_string();
        let check: syn::Expr = syn::parse_quote!(self.check()?);
        let check = check.to_token_stream().to_string();
        assert_eq!(actual.matches(&check).count(), 2);
        // Each actual stage check is separately indispensable; no second
        // check may be moved after extraction or inserted as a replacement.
        for remove in [0, 1] {
            let mut file = syn::parse_file(OWNER).unwrap();
            for item in &mut file.items {
                let syn::Item::Impl(item) = item else {
                    continue;
                };
                if item.trait_.is_some()
                    || item.self_ty.to_token_stream().to_string() != "EnrolledRoleStage < '_ >"
                {
                    continue;
                }
                for member in &mut item.items {
                    let syn::ImplItem::Fn(member) = member else {
                        continue;
                    };
                    if member.sig.ident != "construct_pending_narrow" {
                        continue;
                    }
                    let body = member.block.to_token_stream().to_string();
                    let at = body.match_indices(&check).nth(remove).unwrap().0;
                    member.block = syn::parse_str(&format!(
                        "{}Ok(())?{}",
                        &body[..at],
                        &body[at + check.len()..]
                    ))
                    .unwrap();
                }
            }
            source.clear();
            source.push_str(&file.to_token_stream().to_string());
            assert!(!fixed_stage_path(CLOCK, &source));
        }
    }
}
