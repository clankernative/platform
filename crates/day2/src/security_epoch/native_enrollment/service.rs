use super::issuer_costs::{Costs, Operation, Outcome, Recorder, Subject, preserve_error};
use crate::security_epoch::native_clock::NativeAcquisition;
use crate::security_epoch::native_enrollment::{
    NativeRole,
    birth::{self, IssuerOwner},
    channel::Channel,
    policy::{EnrollmentPolicy, decode_key},
    process::{MessageProcess, SelfSnapshot, backup_anchor::ForwardedJobAnchors},
    protocol::{self, Packet, ProcessData, SignedStage, StageData},
    runtime::{self, RuntimeBinding},
};
use crate::security_epoch::scheduled_backup::requester;
use anyhow::{Context, Result, ensure};
use std::collections::BTreeMap;

struct Enrollment {
    public_key: String,
    process: ProcessData,
    runtime: RuntimeBinding,
}

// Closing is irreversible even when the reply is lost. The retained cohort
// owns the actual received Controller anchors and original; a later restore
// request cannot reconstruct this generation from the signed DATA alone.
enum Issuance {
    Open,
    Frozen(Box<FrozenCohort>),
    Refused,
}

struct FrozenCohort {
    statement: protocol::FrozenIssuance,
    signature: String,
    certificate: protocol::IssuerCertificate,
    controller: MessageProcess,
    bound: MessageProcess,
    original: NativeAcquisition,
    restore_attempted: bool,
    restore: Option<AuthorizedRestore>,
    finish_attempted: bool,
    completion: Option<protocol::SignedRestoreIssuerCompletion>,
    role_decision: RestoreRoleDecision,
}

// A retained signed decision is NOT permission for later cold admission.
// The issuer remains Frozen; uncertainty cannot turn this into Open or retry.
enum RestoreRoleDecision {
    Fresh,
    Spent,
    Retained(Box<protocol::SignedRestoreRoleActivation>),
}

struct AuthorizedRestore {
    authorization: protocol::SignedRestoreAuthorization,
    app: RestoreAppAdmission,
}

// One-way attempt state; prepared/retained is deliberately not "delivered".
// No bool/optional-owner combination can reopen a spent admission.
enum RestoreAppAdmission {
    Available,
    Started,
    Retained(Box<AuthorizedRestoreApp>),
}

impl RestoreAppAdmission {
    fn begin(&mut self) -> Result<()> {
        ensure!(
            matches!(self, Self::Available),
            "native_restore_app_attempt_spent"
        );
        *self = Self::Started;
        Ok(())
    }

    fn retain(&mut self, app: AuthorizedRestoreApp) -> Result<()> {
        ensure!(
            matches!(self, Self::Started),
            "native_restore_app_cohort_repeated"
        );
        *self = Self::Retained(Box::new(app));
        Ok(())
    }
}

/// Actual prepared App admission plus the ORIGINAL received hello/bind kernel
/// anchors. Retained before the grant send; this proves neither delivery nor
/// keeper completion, ordinary enrollment, issuer reopening or serving.
struct AuthorizedRestoreApp {
    policy: EnrollmentPolicy,
    certificate: protocol::IssuerCertificate,
    authorization: protocol::SignedRestoreAuthorization,
    admission: protocol::SignedRestoreAdmission,
    hello: MessageProcess,
    bound: MessageProcess,
    original: NativeAcquisition,
    // One-way negative attempt gate, never delivery or ordinary permission.
    confirmation_attempted: bool,
    confirmation: Option<protocol::SignedRestorePreparedConfirmation>,
}

impl AuthorizedRestoreApp {
    // Comparison DATA from this retained, verified grant. The App's actual
    // original was narrowed to this exact signed effective ceiling at receipt.
    // This does not reconstruct that original or adopt its opaque domain.
    fn statement_data(
        &mut self,
        costs: &Costs,
    ) -> Result<super::restore_peer_wire::RestoreAppStatement> {
        self.check(costs)?;
        let requested: Result<_> = {
            let admitted = &self.admission.statement;
            Ok(super::restore_peer_wire::RestoreAppStatement {
                certificate: self.certificate.clone(),
                authorization: self.authorization.clone(),
                admission: self.admission.clone(),
                original: super::restore_peer_wire::RestoreOriginal {
                    domain: admitted.receiver_clock.clone(),
                    origin_ns: admitted.receiver_origin_ns,
                    deadline_ns: admitted.effective_deadline_ns,
                },
            })
        };
        let checked = self.check(costs);
        if requested.is_err() || checked.is_err() {
            self.original.refuse();
        }
        let statement = requested?;
        checked?;
        Ok(statement)
    }

    fn capture(
        issuer: &IssuerOwner,
        authorization: &protocol::SignedRestoreAuthorization,
        admission: protocol::SignedRestoreAdmission,
        originals: (&mut NativeAcquisition, &mut NativeAcquisition),
        peers: (&mut MessageProcess, &mut MessageProcess),
        costs: &Costs,
    ) -> Result<Self> {
        let (frozen, acquisition) = originals;
        let (peer, bound) = peers;
        let requested: Result<Self> = (|| {
            frozen.remaining()?;
            acquisition.remaining()?;
            // Acquisition IDs intentionally differ across requests/processes.
            // Actual admitted node/boot/time-namespace anchors, not equality of
            // opaque IDs, establish the physical clock domain before bounds.
            runtime::require_common(peer.data(), &issuer.certificate.data.process)?;
            admission.verify_data(
                &issuer.policy,
                &issuer.certificate,
                authorization,
                frozen.sample()?.elapsed,
            )?;
            ensure!(
                admission.statement.process == *peer.data() && peer.data() == bound.data(),
                "native_restore_app_retained_actor_changed"
            );
            let (_, frozen_ceiling) = frozen.interval_data()?;
            let (_, request_ceiling) = acquisition.interval_data()?;
            let ceiling =
                std::time::Duration::from_nanos(admission.statement.effective_deadline_ns)
                    .min(frozen_ceiling)
                    .min(request_ceiling);
            // This is a child of the retained FREEZE original, never a fresh
            // request clock or an origin rebased to App admission.
            let mut original = frozen.narrow(5, ceiling)?;
            let mut hello =
                peer.retain_message_anchor(&mut original, &costs.hashes(Subject::Requester))?;
            let mut answer =
                bound.retain_message_anchor(&mut original, &costs.hashes(Subject::Requester))?;
            MessageProcess::check_same_actor(
                &mut [peer, bound, &mut hello, &mut answer],
                &mut original,
                &costs.hashes(Subject::Requester),
            )?;
            admission.verify_data(
                &issuer.policy,
                &issuer.certificate,
                authorization,
                original.sample()?.elapsed,
            )?;
            original.remaining()?;
            acquisition.remaining()?;
            // All admission checks ran on the existing actual owners before
            // this positive resource value is constructed or retained.
            Ok(Self {
                policy: issuer.policy.clone(),
                certificate: issuer.certificate.clone(),
                authorization: authorization.clone(),
                admission,
                hello,
                bound: answer,
                original,
                confirmation_attempted: false,
                confirmation: None,
            })
        })();
        let checked = frozen.remaining();
        if requested.is_err() || checked.is_err() {
            frozen.refuse();
            acquisition.refuse();
        }
        let app = requested?;
        checked?;
        Ok(app)
    }

    fn check(&mut self, costs: &Costs) -> Result<()> {
        let requested: Result<()> = (|| {
            self.admission.verify_data(
                &self.policy,
                &self.certificate,
                &self.authorization,
                self.original.sample()?.elapsed,
            )?;
            ensure!(
                self.admission.statement.process == *self.hello.data()
                    && self.hello.data() == self.bound.data(),
                "native_restore_app_retained_actor_changed"
            );
            MessageProcess::check_same_actor(
                &mut [&mut self.hello, &mut self.bound],
                &mut self.original,
                &costs.hashes(Subject::Requester),
            )?;
            self.original.remaining().map(|_| ())
        })();
        let checked = self.original.remaining();
        if requested.is_err() || checked.is_err() {
            self.original.refuse();
        }
        requested?;
        checked.map(|_| ())
    }
}

struct ClosingFreeze<'issuer> {
    issuance: &'issuer mut Issuance,
}

impl Issuance {
    fn require_open(&self) -> Result<()> {
        ensure!(
            matches!(self, Self::Open),
            "native_enrollment_issuance_closed"
        );
        Ok(())
    }

    fn close(&mut self) -> Result<ClosingFreeze<'_>> {
        self.require_open()?;
        *self = Self::Refused;
        Ok(ClosingFreeze { issuance: self })
    }
}

impl ClosingFreeze<'_> {
    fn retain_frozen(self, cohort: FrozenCohort) -> Result<()> {
        // Only the already-closed successful freeze tail can install this.
        // Open, a prior retained generation and every repeated freeze refuse.
        ensure!(
            matches!(self.issuance, Issuance::Refused),
            "native_restore_freeze_already_retained"
        );
        *self.issuance = Issuance::Frozen(Box::new(cohort));
        Ok(())
    }
}

impl FrozenCohort {
    fn check_prepared_confirmation(&mut self, costs: &Costs) -> Result<()> {
        let Some(RestoreAppAdmission::Retained(app)) =
            self.restore.as_mut().map(|entry| &mut entry.app)
        else {
            return Ok(());
        };
        let Some(confirmation) = app.confirmation.clone() else {
            return Ok(());
        };
        ensure!(
            app.confirmation_attempted,
            "native_restore_prepared_record_without_attempt"
        );
        let completion = self
            .completion
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("native_restore_completion_missing"))?;
        let RestoreRoleDecision::Retained(decision) = &self.role_decision else {
            anyhow::bail!("native_restore_role_decision_missing")
        };
        let statement = app.statement_data(costs)?;
        confirmation.verify_data(
            &app.policy,
            &self.certificate,
            (decision, completion),
            &statement,
            (
                &confirmation.statement.request,
                &confirmation.statement.challenge,
            ),
            self.original.sample()?.elapsed,
        )
    }

    fn capture(
        statement: protocol::FrozenIssuance,
        signature: String,
        certificate: &protocol::IssuerCertificate,
        peer: &mut MessageProcess,
        bound: &mut MessageProcess,
        acquisition: &mut NativeAcquisition,
        costs: &Costs,
    ) -> Result<Self> {
        // Cold issuer grants identify the already enrolled actors. Their old
        // expiry is not the lifetime of this authenticated freeze request.
        // Meet BOTH signed Current request ceilings with THIS actual original;
        // narrow preserves its origin, spent time and shared refusal state.
        let ceiling = statement
            .selection
            .current_deadline_data(acquisition.sample()?.elapsed)?;
        let mut original = acquisition.narrow(5, ceiling)?;
        let controller =
            peer.retain_message_anchor(&mut original, &costs.hashes(Subject::Requester))?;
        let bound =
            bound.retain_message_anchor(&mut original, &costs.hashes(Subject::Requester))?;
        let mut cohort = Self {
            statement,
            signature,
            certificate: certificate.clone(),
            controller,
            bound,
            original,
            restore_attempted: false,
            restore: None,
            finish_attempted: false,
            completion: None,
            role_decision: RestoreRoleDecision::Fresh,
        };
        cohort.check(costs)?;
        acquisition.remaining()?;
        Ok(cohort)
    }

    fn check(&mut self, costs: &Costs) -> Result<()> {
        let requested: Result<()> = (|| {
            self.original.remaining()?;
            ensure!(
                self.statement.issuer == self.certificate.digest()?,
                "native_restore_frozen_issuer_changed"
            );
            protocol::verify(
                &self.certificate.data.public_key,
                "restore-issuer-frozen",
                &self.statement,
                &self.signature,
            )?;
            ensure!(
                self.controller.data() == &self.statement.selection.controller.stage.data.process
                    && self.bound.data() == self.controller.data(),
                "native_restore_frozen_controller_changed"
            );
            MessageProcess::check_same_actor(
                &mut [&mut self.controller, &mut self.bound],
                &mut self.original,
                &costs.hashes(Subject::Requester),
            )?;
            self.original.remaining().map(|_| ())
        })();
        // App and Controller native observations remain independent even when
        // the first actor failed. A retained grant is never a delivery receipt.
        let app = match self.restore.as_mut().map(|restore| &mut restore.app) {
            Some(RestoreAppAdmission::Retained(app)) => app.check(costs),
            _ => Ok(()),
        };
        let confirmation = self.check_prepared_confirmation(costs);
        let checked = self.original.remaining();
        if requested.is_err() || app.is_err() || confirmation.is_err() || checked.is_err() {
            self.original.refuse();
        }
        requested?;
        app?;
        confirmation?;
        checked.map(|_| ())
    }
}

const _: () = {
    macro_rules! assert_not_impl {
        ($owner:ty, $bound:path) => {{
            trait Ambiguous<T> {
                fn check() {}
            }
            impl<T: ?Sized> Ambiguous<()> for T {}
            impl<T: ?Sized + $bound> Ambiguous<u8> for T {}
            let _ = <$owner as Ambiguous<_>>::check;
        }};
    }
    assert_not_impl!(AppConfirmationAttempt<'static, 'static>, Clone);
    assert_not_impl!(AppConfirmationAttempt<'static, 'static>, Copy);
    assert_not_impl!(AppConfirmationAttempt<'static, 'static>, Default);
    assert_not_impl!(AppConfirmationAttempt<'static, 'static>, Send);
    assert_not_impl!(AppConfirmationAttempt<'static, 'static>, Sync);
    assert_not_impl!(AppConfirmationAttempt<'static, 'static>, std::fmt::Debug);
    assert_not_impl!(AppConfirmationAttempt<'static, 'static>, serde::Serialize);
    assert_not_impl!(
        AppConfirmationAttempt<'static, 'static>,
        serde::Deserialize<'static>
    );
    assert_not_impl!(FrozenCohort, Clone);
    assert_not_impl!(FrozenCohort, Copy);
    assert_not_impl!(FrozenCohort, Default);
    assert_not_impl!(FrozenCohort, Send);
    assert_not_impl!(FrozenCohort, Sync);
    assert_not_impl!(FrozenCohort, std::fmt::Debug);
    assert_not_impl!(FrozenCohort, serde::Serialize);
    assert_not_impl!(FrozenCohort, serde::Deserialize<'static>);
    assert_not_impl!(FrozenCohort, std::ops::Deref);
    assert_not_impl!(FrozenCohort, AsRef<std::fs::File>);
    assert_not_impl!(FrozenCohort, std::borrow::Borrow<std::fs::File>);
    assert_not_impl!(AuthorizedRestoreApp, Clone);
    assert_not_impl!(AuthorizedRestoreApp, Copy);
    assert_not_impl!(AuthorizedRestoreApp, Default);
    assert_not_impl!(AuthorizedRestoreApp, Send);
    assert_not_impl!(AuthorizedRestoreApp, Sync);
    assert_not_impl!(AuthorizedRestoreApp, std::fmt::Debug);
    assert_not_impl!(AuthorizedRestoreApp, serde::Serialize);
    assert_not_impl!(AuthorizedRestoreApp, serde::Deserialize<'static>);
    assert_not_impl!(AuthorizedRestoreApp, std::ops::Deref);
    assert_not_impl!(AuthorizedRestoreApp, AsRef<std::fs::File>);
    assert_not_impl!(AuthorizedRestoreApp, std::borrow::Borrow<std::fs::File>);
    assert_not_impl!(ClosingFreeze<'static>, Clone);
    assert_not_impl!(ClosingFreeze<'static>, Copy);
    assert_not_impl!(ClosingFreeze<'static>, Default);
    assert_not_impl!(ClosingFreeze<'static>, Send);
    assert_not_impl!(ClosingFreeze<'static>, Sync);
    assert_not_impl!(ClosingFreeze<'static>, std::fmt::Debug);
    assert_not_impl!(ClosingFreeze<'static>, serde::Serialize);
    assert_not_impl!(ClosingFreeze<'static>, serde::Deserialize<'static>);
    assert_not_impl!(ClosingFreeze<'static>, std::ops::Deref);
    assert_not_impl!(ClosingFreeze<'static>, AsRef<std::fs::File>);
    assert_not_impl!(ClosingFreeze<'static>, std::borrow::Borrow<std::fs::File>);
    assert_not_impl!(IssuerConnectionAttempt, Clone);
    assert_not_impl!(IssuerConnectionAttempt, Copy);
    assert_not_impl!(IssuerConnectionAttempt, Default);
    assert_not_impl!(IssuerConnectionAttempt, Send);
    assert_not_impl!(IssuerConnectionAttempt, Sync);
    assert_not_impl!(IssuerConnectionAttempt, std::fmt::Debug);
    assert_not_impl!(IssuerConnectionAttempt, serde::Serialize);
    assert_not_impl!(IssuerConnectionAttempt, serde::Deserialize<'static>);
    assert_not_impl!(IssuerConnectionAttempt, rustix::fd::AsFd);
    assert_not_impl!(IssuerConnectionAttempt, std::os::fd::AsRawFd);
    assert_not_impl!(IssuerConnectionAttempt, std::ops::Deref);
    assert_not_impl!(IssuerConnectionAttempt, AsRef<std::fs::File>);
    assert_not_impl!(IssuerConnectionAttempt, std::borrow::Borrow<std::fs::File>);
};

/// The one accepted issuer exchange. Actual admitted sub-observations, raw
/// receipts and successful actors stay here through request and parent health.
/// No role/owner/descriptor getter, callback, fresh request or authority exists.
pub(super) struct IssuerConnectionAttempt {
    process: Option<crate::security_epoch::NativeProcessObservation>,
    namespace: Option<crate::security_epoch::NativeNamespaceObservation>,
    current: Option<SelfSnapshot>,
    peer: Option<MessageProcess>,
    hello_raw: Option<rustix::net::ReceivedPidfdPacket>,
    hello_packet: Option<Packet>,
    backup_raw: Option<rustix::net::ReceivedPidfdRightsPacket>,
    backup_packet: Option<Packet>,
    anchors: Option<ForwardedJobAnchors>,
    socket: Option<std::rc::Rc<std::fs::File>>,
    original: Option<super::owner::BackupSubmitOriginal>,
    hello_attempted: bool,
    backup_attempted: bool,
    refused: bool,
}

impl IssuerConnectionAttempt {
    fn empty() -> Self {
        Self {
            process: None,
            namespace: None,
            current: None,
            peer: None,
            hello_raw: None,
            hello_packet: None,
            backup_raw: None,
            backup_packet: None,
            anchors: None,
            socket: None,
            original: None,
            hello_attempted: false,
            backup_attempted: false,
            refused: false,
        }
    }

    /// The one fixed issuer admission prefix; fields stay in this attempt.
    /// No snapshot, role, signing loan or authority witness is returned.
    fn admit_issuer_prefix(
        &mut self,
        issuer: &IssuerOwner,
        acquisition: &mut NativeAcquisition,
        costs: &Costs,
    ) -> Result<()> {
        ensure!(
            super::birth::load_policy(acquisition)? == issuer.policy,
            "native_enrollment_operator_selection_changed"
        );
        costs.measure(Operation::IssuerSnapshot, || {
            SelfSnapshot::acquire_into(
                &issuer.policy.issuer_code,
                acquisition,
                &costs.hashes(Subject::Issuer),
                &mut self.process,
                &mut self.namespace,
                &mut self.current,
            )
        })?;
        let current = self
            .current
            .as_mut()
            .context("native_issuer_snapshot_missing")?;
        current.require_node_init(acquisition)?;
        ensure!(
            current.data == issuer.certificate.data.process,
            "native_enrollment_issuer_identity_changed"
        );
        Ok(())
    }

    pub(super) fn begin_hello(
        &mut self,
        socket: &std::rc::Rc<std::fs::File>,
        original: &mut NativeAcquisition,
    ) -> Result<()> {
        ensure!(
            !self.hello_attempted
                && !self.refused
                && self.socket.is_none()
                && self.original.is_none()
                && self.hello_raw.is_none()
                && self.hello_packet.is_none()
                && self.peer.is_none(),
            "native_issuer_hello_attempt_spent"
        );
        self.hello_attempted = true;
        self.socket = Some(std::rc::Rc::clone(socket));
        self.original = Some(super::owner::BackupSubmitOriginal::capture(original)?);
        Ok(())
    }

    // The fixed Channel receiver prevalidates the empty slot BEFORE waiting.
    // No check/callback/drop of another owner intervenes in this inert install.
    pub(super) fn retain_hello(&mut self, received: rustix::net::ReceivedPidfdPacket) {
        self.hello_raw = Some(received);
    }

    pub(super) fn admit_received_hello(
        &mut self,
        bytes: &[u8],
        policy: &EnrollmentPolicy,
        socket: &std::rc::Rc<std::fs::File>,
        original: &mut NativeAcquisition,
        costs: &super::issuer_costs::HashCosts,
    ) -> Result<Option<super::handshake::Frame>> {
        self.require_binding(socket, original)?;
        let packet = protocol::decode(bytes)?;
        let role = match &packet {
            Packet::StageHello { role, .. } => *role,
            Packet::FreezeHello { .. }
            | Packet::BackupObserveHello { .. }
            | Packet::RestorePrepareHello { .. }
            | Packet::RestoreFinishHello { .. }
            | Packet::RestoreRoleHello { .. } => NativeRole::EpochController,
            Packet::RestoreAppHello { .. } | Packet::RestoreAppConfirmHello { .. } => {
                NativeRole::AppHost
            }
            _ => anyhow::bail!("native_enrollment_role_order"),
        };
        let received = self
            .hello_raw
            .take()
            .context("native_issuer_hello_receipt_missing")?;
        self.peer = Some(MessageProcess::receive(
            received,
            policy.code(role),
            original,
            costs,
        )?);
        let frame = packet.frame();
        self.hello_packet = Some(packet);
        Ok(frame)
    }

    pub(super) fn begin_backup(
        &mut self,
        socket: &std::rc::Rc<std::fs::File>,
        original: &mut NativeAcquisition,
    ) -> Result<()> {
        self.require_binding(socket, original)?;
        ensure!(
            !self.backup_attempted
                && !self.refused
                && self.backup_raw.is_none()
                && self.backup_packet.is_none()
                && self.anchors.is_none()
                && self.peer.is_some(),
            "native_issuer_backup_attempt_spent"
        );
        self.backup_attempted = true;
        Ok(())
    }

    pub(super) fn retain_backup(&mut self, received: rustix::net::ReceivedPidfdRightsPacket) {
        self.backup_raw = Some(received);
    }

    pub(super) fn admit_received_backup(
        &mut self,
        bytes: &[u8],
        code: &day2_capabilities::Digest,
        socket: &std::rc::Rc<std::fs::File>,
        original: &mut NativeAcquisition,
        costs: &super::issuer_costs::HashCosts,
    ) -> Result<Option<super::handshake::Frame>> {
        self.require_binding(socket, original)?;
        let packet = protocol::decode(bytes)?;
        ensure!(
            matches!(packet, Packet::BackupObserveBind { .. }),
            "native_backup_observation_order"
        );
        let received = self
            .backup_raw
            .take()
            .context("native_issuer_backup_receipt_missing")?;
        self.anchors = Some(ForwardedJobAnchors::receive(
            received,
            self.peer
                .as_mut()
                .context("native_issuer_controller_missing")?,
            code,
            original,
            costs,
        )?);
        let frame = packet.frame();
        self.backup_packet = Some(packet);
        Ok(frame)
    }

    fn require_binding(
        &mut self,
        socket: &std::rc::Rc<std::fs::File>,
        original: &mut NativeAcquisition,
    ) -> Result<()> {
        ensure!(
            !self.refused
                && self
                    .socket
                    .as_ref()
                    .is_some_and(|saved| std::rc::Rc::ptr_eq(saved, socket)),
            "native_issuer_attempt_channel_changed"
        );
        self.original
            .as_mut()
            .context("native_issuer_attempt_original_missing")?
            .check(original)
    }

    fn post_process(&mut self, original: &mut NativeAcquisition) -> Result<()> {
        if let Some(current) = &mut self.current {
            current.process.check(original)?;
        } else if let Some(process) = &mut self.process {
            process.check(original)?;
        }
        Ok(())
    }

    fn post_namespace(&mut self, original: &mut NativeAcquisition) -> Result<()> {
        if let Some(current) = &mut self.current {
            current.namespace.check(original)?;
        } else if let Some(namespace) = &mut self.namespace {
            namespace.check(original)?;
        }
        Ok(())
    }

    fn post_peer(&mut self, original: &mut NativeAcquisition, costs: &Costs) -> Result<()> {
        if let Some(peer) = &mut self.peer {
            peer.check_identity(original, &costs.hashes(Subject::Requester))?;
        }
        Ok(())
    }

    fn post_anchors(&mut self, original: &mut NativeAcquisition, costs: &Costs) -> Result<()> {
        if let Some(anchors) = &mut self.anchors {
            anchors.check(original, &costs.hashes(Subject::Requester))?;
        }
        Ok(())
    }

    fn post_original(&mut self, original: &mut NativeAcquisition) -> Result<()> {
        if let Some(saved) = &mut self.original {
            saved.check(original)?;
        } else {
            original.remaining()?;
        }
        Ok(())
    }

    fn refuse_exchange(&mut self, channel: &mut Channel, original: &mut NativeAcquisition) {
        self.refused = true;
        channel.refuse();
        original.refuse();
    }
}

impl Drop for IssuerConnectionAttempt {
    fn drop(&mut self) {
        // Negative local retirement only. A successful FREEZE/restore may have
        // transferred genuine child originals; do NOT poison those on success.
        self.refused = true;
    }
}

pub(super) fn run() -> Result<()> {
    let mut issuer = IssuerOwner::born()?;
    let mut enrolled = BTreeMap::new();
    let mut issuance = Issuance::Open;
    let mut recorder = Recorder::new(std::io::stderr());
    loop {
        let (mut channel, mut acquisition) = issuer.listener.next()?;
        let mut work = crate::security_epoch::admission_work::begin(
            crate::security_epoch::admission_work::Work::IssuerServiceAdmission,
        );
        let costs = recorder.connection();
        // Parent failure remains fatal; request failure still closes only its
        // own connection. No diagnostic record formats the native error.
        let before = costs.measure(Operation::ParentBefore, || {
            issuer
                .parent
                .check_identity(&mut acquisition, &costs.hashes(Subject::ParentBefore))
        });
        if let Err(error) = before {
            work.finish(false);
            drop(channel);
            drop(acquisition);
            return preserve_error(
                Err(error),
                recorder.emit(&costs, Outcome::ParentBeforeError),
            );
        }
        let mut attempt = IssuerConnectionAttempt::empty();
        let served = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            costs.measure(Operation::Serve, || {
                serve(
                    &mut issuer,
                    &mut enrolled,
                    &mut issuance,
                    &mut channel,
                    &mut acquisition,
                    &costs,
                    &mut attempt,
                )
            })
        }));
        // Independent request-local posts never re-check the shared parent
        // under an already-refused request clock.
        let process_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            attempt.post_process(&mut acquisition)
        }));
        let namespace_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            attempt.post_namespace(&mut acquisition)
        }));
        let peer_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            attempt.post_peer(&mut acquisition, &costs)
        }));
        let anchors_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            attempt.post_anchors(&mut acquisition, &costs)
        }));
        let original_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            attempt.post_original(&mut acquisition)
        }));
        let resource_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            channel.post_issuer_resource()
        }));
        let posts = crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
            process_post,
            namespace_post,
            peer_post,
            anchors_post,
            original_post,
            resource_post,
        ]);
        // The EXISTING health-only five-second ParentAfter is not a renewed
        // request. It remains fatal even if an earlier request error is primary.
        // No request authority/transport work follows this separate health check.
        let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut check = NativeAcquisition::begin(5)?;
            costs.measure(Operation::ParentAfter, || {
                issuer
                    .parent
                    .check_identity(&mut check, &costs.hashes(Subject::ParentAfter))
            })
        }));
        let health_failed = !matches!(&checked, Ok(Ok(())));
        let request_failed = !matches!(&served, Ok(Ok(()))) || !matches!(&posts, Ok(Ok(())));
        if request_failed || health_failed {
            attempt.refuse_exchange(&mut channel, &mut acquisition);
        }
        let outcome = if health_failed {
            Outcome::ParentAfterError
        } else if request_failed {
            Outcome::RequestError
        } else {
            Outcome::Completed
        };
        work.finish(!request_failed && !health_failed);
        let settled = crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
            served, posts, checked,
        ]);
        // Actual admitted fields survive all posts AND health. Successful
        // freeze/restore child originals are not refused by generic Drop.
        drop(attempt);
        drop(channel);
        drop(acquisition);
        let exported = recorder.emit(&costs, outcome);
        let result = match settled {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        };
        if health_failed || exported.is_err() {
            return preserve_error(result, exported);
        }
        // As before, a malformed/failed request alone does not restart or
        // reconstruct this issuer generation or clear an enrollment row.
    }
}

fn serve(
    issuer: &mut IssuerOwner,
    enrolled: &mut BTreeMap<(u32, u64, super::NativeRole), Enrollment>,
    issuance: &mut Issuance,
    channel: &mut Channel,
    acquisition: &mut NativeAcquisition,
    costs: &Costs,
    attempt: &mut IssuerConnectionAttempt,
) -> Result<()> {
    attempt.admit_issuer_prefix(issuer, acquisition, costs)?;
    // The closed selector installs the actual packet/sender before later
    // remaining/transcript checks. No success-only tuple may escape first.
    costs.measure(Operation::Hello, || {
        channel.receive_role_into(
            &issuer.policy,
            attempt,
            acquisition,
            &costs.hashes(Subject::Requester),
        )
    })?;
    let packet = attempt
        .hello_packet
        .take()
        .context("native_issuer_hello_packet_missing")?;
    if let Packet::BackupObserveHello {
        policy,
        public_key,
        request,
        intent,
    } = packet
    {
        return backup_observe(
            issuer,
            enrolled,
            issuance,
            (channel, acquisition),
            costs,
            attempt,
            BackupObservationHello {
                policy,
                public_key,
                request,
                intent,
            },
        );
    }
    let current = attempt
        .current
        .as_mut()
        .context("native_issuer_snapshot_missing")?;
    let peer = attempt
        .peer
        .as_mut()
        .context("native_issuer_peer_missing")?;
    if let Packet::FreezeHello { selection, request } = packet {
        return freeze(
            issuer,
            enrolled,
            issuance,
            (channel, acquisition),
            (costs, current, peer),
            *selection,
            request,
        );
    }
    match packet {
        Packet::RestorePrepareHello {
            authorization,
            request,
        } => {
            let Issuance::Frozen(cohort) = issuance else {
                anyhow::bail!("native_restore_frozen_generation_required");
            };
            return restore_prepare(
                issuer,
                cohort,
                (channel, acquisition),
                (costs, current, peer),
                *authorization,
                request,
            );
        }
        Packet::RestoreAppHello { request } => {
            let Issuance::Frozen(cohort) = issuance else {
                anyhow::bail!("native_restore_frozen_generation_required");
            };
            return restore_app(
                issuer,
                cohort,
                (channel, acquisition),
                (costs, current, peer),
                *request,
            );
        }
        Packet::RestoreFinishHello {
            completion,
            request,
        } => {
            let Issuance::Frozen(cohort) = issuance else {
                anyhow::bail!("native_restore_frozen_generation_required");
            };
            return restore_finish(
                issuer,
                cohort,
                (channel, acquisition),
                (costs, current, peer),
                *completion,
                request,
            );
        }
        Packet::RestoreAppConfirmHello { decision, request } => {
            let Issuance::Frozen(cohort) = issuance else {
                anyhow::bail!("native_restore_frozen_generation_required")
            };
            return restore_app_confirmation(
                issuer,
                cohort,
                (channel, acquisition),
                (costs, current, peer),
                *decision,
                request,
            );
        }
        Packet::RestoreRoleHello {
            completion,
            request,
        } => {
            let Issuance::Frozen(cohort) = issuance else {
                anyhow::bail!("native_restore_frozen_generation_required");
            };
            return restore_role_decision(
                issuer,
                cohort,
                (channel, acquisition),
                (costs, current, peer),
                *completion,
                request,
            );
        }
        _ => {}
    }
    issuance.require_open()?;
    let Packet::StageHello {
        policy,
        role,
        purpose,
        public_key,
        request,
    } = packet
    else {
        anyhow::bail!("native_enrollment_role_order")
    };
    purpose.require_role(role)?;
    ensure!(
        policy == issuer.policy.digest()?,
        "native_enrollment_policy_mismatch"
    );
    decode_key(&public_key)?;
    let identity = (peer.data().process, peer.data().start_ticks, role);
    if let Some(existing) = enrolled.get(&identity) {
        ensure!(
            existing.public_key == public_key && existing.process == *peer.data(),
            "native_enrollment_process_rekey_refused"
        );
    } else {
        ensure!(enrolled.len() < 1024, "native_enrollment_table_full");
    }
    runtime::require_common(peer.data(), &issuer.certificate.data.process)?;
    let challenge = protocol::nonce("role-bind")?;
    channel.send(
        &Packet::StageNonce {
            request: request.clone(),
            challenge: challenge.clone(),
        },
        acquisition,
    )?;
    let (packet, mut bound) = costs.measure(Operation::Bind, || {
        channel.receive(
            issuer.policy.code(role),
            acquisition,
            &costs.hashes(Subject::Requester),
        )
    })?;
    let Packet::StageBind {
        policy: selected,
        role: selected_role,
        purpose: selected_purpose,
        public_key: selected_key,
        request: echoed,
        challenge: answered,
        signature,
    } = packet
    else {
        anyhow::bail!("native_enrollment_role_order")
    };
    ensure!(
        selected == policy
            && selected_role == role
            && selected_purpose == purpose
            && selected_key == public_key
            && echoed == request
            && answered == challenge
            && peer.data() == bound.data(),
        "native_enrollment_role_binding"
    );
    protocol::verify(
        &public_key,
        "role-bind",
        &(&policy, role, purpose, &public_key, &request, &challenge),
        &signature,
    )?;
    let runtime = costs.measure(Operation::Runtime, || {
        runtime::current(&issuer.policy, role, peer, acquisition, costs)
    })?;
    if let Some(existing) = enrolled.get(&identity) {
        ensure!(
            existing.runtime == runtime,
            "native_enrollment_runtime_incarnation_changed"
        );
    }
    costs.measure(Operation::ParentBeforeGrant, || {
        issuer
            .parent
            .check_identity(acquisition, &costs.hashes(Subject::ParentBefore))
    })?;
    issuer.certificate.verify(&issuer.policy)?;
    MessageProcess::check_same_actor(
        &mut [peer, &mut bound],
        acquisition,
        &costs.hashes(Subject::Requester),
    )?;
    let (origin, _) = acquisition.interval_data()?;
    // Serving this request still has the original five-second issuer budget.
    // A signed closed purpose may carry its separate subsequent interval;
    // it never widens this authentication budget or another purpose.
    let deadline = origin
        .checked_add(purpose.limit())
        .ok_or_else(|| anyhow::anyhow!("native_enrollment_stage_interval_overflow"))?;
    let data = StageData {
        issuer: issuer.certificate.digest()?,
        policy,
        role,
        purpose,
        public_key: public_key.clone(),
        challenge,
        request,
        process: peer.data().clone(),
        runtime: runtime.clone(),
        origin_ns: origin.as_nanos().try_into()?,
        deadline_ns: deadline.as_nanos().try_into()?,
    };
    let stage = SignedStage {
        signature: issuer.key.sign("role-stage", &data)?,
        data,
    };
    // Bind before the ambiguous send. Losing a reply never enables a new key
    // or reconstructs the lost native owner from a stored row.
    enrolled.entry(identity).or_insert_with(|| Enrollment {
        public_key,
        process: peer.data().clone(),
        runtime,
    });
    costs.measure(Operation::ParentBeforePublish, || {
        issuer
            .parent
            .check_identity(acquisition, &costs.hashes(Subject::ParentBefore))
    })?;
    current.check(acquisition)?;
    channel.send(
        &Packet::StageGrant {
            certificate: issuer.certificate.clone(),
            stage: Box::new(stage),
        },
        acquisition,
    )?;
    Ok(())
}

// No replacement enrollment table, expiry pruning or issuer restart adoption.
// Only the actual serial grant loop can close itself. This proves only new
// role/cold-peer exclusion, not termination of any business/remote right.
fn freeze(
    issuer: &mut IssuerOwner,
    enrolled: &BTreeMap<(u32, u64, super::NativeRole), Enrollment>,
    issuance: &mut Issuance,
    transport: (&mut Channel, &mut NativeAcquisition),
    observations: (&Costs, &mut SelfSnapshot, &mut MessageProcess),
    selection: protocol::FreezeSelection,
    request: day2_capabilities::Digest,
) -> Result<()> {
    use super::NativeRole;
    let (channel, acquisition) = transport;
    let (costs, current, peer) = observations;
    issuance.require_open()?;
    let controller = &selection.controller;
    let app = &selection.app;
    let now = acquisition.sample()?.elapsed;
    for (statement, role) in [
        (app, NativeRole::AppHost),
        (controller, NativeRole::EpochController),
    ] {
        ensure!(
            statement.certificate == issuer.certificate
                && statement.stage.data.issuer == issuer.certificate.digest()?
                && statement.stage.data.policy == issuer.policy.digest()?
                && statement.stage.data.role == role,
            "native_restore_issuer_selection_changed"
        );
        statement.validate_issued_request_data(&issuer.policy, &issuer.certificate, role, now)?;
        let key = (
            statement.stage.data.process.process,
            statement.stage.data.process.start_ticks,
            role,
        );
        let actual = enrolled
            .get(&key)
            .ok_or_else(|| anyhow::anyhow!("native_restore_actor_not_enrolled"))?;
        ensure!(
            actual.process == statement.stage.data.process
                && actual.runtime == statement.stage.data.runtime
                && actual.public_key == statement.stage.data.public_key,
            "native_restore_actor_changed"
        );
    }
    ensure!(
        peer.data() == &controller.stage.data.process
            && app.stage.data.process != controller.stage.data.process,
        "native_restore_controller_sender_changed"
    );
    let challenge = protocol::nonce("restore-issuer-freeze")?;
    channel.send(
        &Packet::FreezeNonce {
            request: request.clone(),
            challenge: challenge.clone(),
        },
        acquisition,
    )?;
    let (packet, mut bound) = channel.receive(
        issuer.policy.code(NativeRole::EpochController),
        acquisition,
        &costs.hashes(Subject::Requester),
    )?;
    let Packet::FreezeBind {
        selection: selected,
        request: echoed,
        challenge: answered,
        signature,
    } = packet
    else {
        anyhow::bail!("native_restore_freeze_order");
    };
    ensure!(
        *selected == selection && echoed == request && answered == challenge,
        "native_restore_freeze_binding_changed"
    );
    protocol::verify(
        &controller.stage.data.public_key,
        "restore-issuer-freeze",
        &(&selection, &request, &challenge),
        &signature,
    )?;
    MessageProcess::check_same_actor(
        &mut [peer, &mut bound],
        acquisition,
        &costs.hashes(Subject::Requester),
    )?;
    issuer
        .parent
        .check_identity(acquisition, &costs.hashes(Subject::ParentBefore))?;
    // Arm before inspecting/publishing. Unsupported historical actors and a
    // failed/lost reply leave this issuer closed forever, never retryable.
    let closing = issuance.close()?;
    ensure!(enrolled.len() == 2, "native_restore_unclosed_role_cohort");
    let statement = protocol::FrozenIssuance {
        policy: issuer.policy.digest()?,
        issuer: issuer.certificate.digest()?,
        cohort: selection.history_digest()?,
        selection,
        request,
        challenge,
    };
    let signature = issuer.key.sign("restore-issuer-frozen", &statement)?;
    // Recheck this Current request after nonce/bind IO on the same clock.
    // The historical cold grant is identity, never a renewed request deadline.
    // This is DATA validation, not App liveness or complete business Stop.
    let now = acquisition.sample()?.elapsed;
    for (statement, role) in [
        (&statement.selection.app, NativeRole::AppHost),
        (&statement.selection.controller, NativeRole::EpochController),
    ] {
        statement.validate_issued_request_data(&issuer.policy, &issuer.certificate, role, now)?;
    }
    // Same publication guards as enrollment, on the actual entry snapshot and
    // original request acquisition; freezing is not an issuer-check exemption.
    issuer.certificate.verify(&issuer.policy)?;
    issuer
        .parent
        .check_identity(acquisition, &costs.hashes(Subject::ParentBefore))?;
    current.check(acquisition)?;
    acquisition.remaining()?;
    let sent = channel.send(
        &Packet::FreezeGrant {
            statement: Box::new(statement.clone()),
            signature: signature.clone(),
        },
        acquisition,
    );
    // Retained native postchecks are mandatory even on a primary send error.
    // The primary error wins and the closed generation cannot become available.
    let retained = FrozenCohort::capture(
        statement,
        signature,
        &issuer.certificate,
        peer,
        &mut bound,
        acquisition,
        costs,
    );
    sent?;
    let cohort = retained?;
    closing.retain_frozen(cohort)
}

/// The original retained generation and actual kernel sender anchors survive
/// every restore request. New request clocks may only TIGHTEN its ceiling.
fn restore_publish_check(
    issuer: &mut IssuerOwner,
    cohort: &mut FrozenCohort,
    acquisition: &mut NativeAcquisition,
    current: &mut SelfSnapshot,
    costs: &Costs,
) -> Result<()> {
    cohort.check(costs)?;
    issuer.certificate.verify(&issuer.policy)?;
    ensure!(
        issuer.certificate == cohort.certificate,
        "native_restore_issuer_generation_changed"
    );
    issuer
        .parent
        .check_identity(acquisition, &costs.hashes(Subject::ParentBefore))?;
    current.check(acquisition)?;
    acquisition.remaining()?;
    cohort.original.remaining()?;
    Ok(())
}

/// One authenticated Controller authorization, armed before the nonce/send.
/// Lost replies or failed posts permanently refuse this retained generation.
fn restore_prepare(
    issuer: &mut IssuerOwner,
    cohort: &mut FrozenCohort,
    transport: (&mut Channel, &mut NativeAcquisition),
    observations: (&Costs, &mut SelfSnapshot, &mut MessageProcess),
    authorization: protocol::RestoreAuthorizationData,
    request: day2_capabilities::Digest,
) -> Result<()> {
    let (channel, acquisition) = transport;
    let (costs, current, peer) = observations;
    let requested = (|| {
        ensure!(
            !cohort.restore_attempted && cohort.restore.is_none(),
            "native_restore_authorization_attempt_spent"
        );
        // Permanent one-shot BEFORE any possible restore nonce or grant send.
        cohort.restore_attempted = true;
        restore_publish_check(issuer, cohort, acquisition, current, costs)?;
        let now = acquisition.sample()?.elapsed;
        authorization.validate_data(&issuer.policy, &issuer.certificate, now)?;
        ensure!(
            authorization.frozen
                == day2_capabilities::Digest::of(&(
                    "day2-native-frozen-issuer-v1",
                    &cohort.statement,
                    &cohort.signature
                ))?
                && authorization.controller == cohort.statement.selection.controller.digest()?
                && peer.data() == cohort.controller.data(),
            "native_restore_authorizing_controller_changed"
        );
        runtime::require_common(peer.data(), &issuer.certificate.data.process)?;
        MessageProcess::check_same_actor(
            &mut [&mut cohort.controller, &mut cohort.bound, peer],
            acquisition,
            &costs.hashes(Subject::Requester),
        )?;
        let challenge = protocol::nonce("restore-controller-authorize")?;
        channel.send(
            &Packet::RestorePrepareNonce {
                authorization: authorization.digest_data()?,
                request: request.clone(),
                challenge: challenge.clone(),
            },
            acquisition,
        )?;
        let (packet, mut bound) = channel.receive(
            issuer.policy.code(super::NativeRole::EpochController),
            acquisition,
            &costs.hashes(Subject::Requester),
        )?;
        let Packet::RestorePrepareBind {
            authorization: selected,
            request: echoed,
            challenge: answered,
            signature,
        } = packet
        else {
            anyhow::bail!("native_restore_authorization_order");
        };
        ensure!(
            *selected == authorization && echoed == request && answered == challenge,
            "native_restore_authorization_binding_changed"
        );
        protocol::verify(
            &cohort.statement.selection.controller.stage.data.public_key,
            "restore-controller-authorize",
            &(&authorization, &request, &challenge),
            &signature,
        )?;
        MessageProcess::check_same_actor(
            &mut [&mut cohort.controller, &mut cohort.bound, peer, &mut bound],
            acquisition,
            &costs.hashes(Subject::Requester),
        )?;
        restore_publish_check(issuer, cohort, acquisition, current, costs)?;
        let (_, frozen_ceiling) = cohort.original.interval_data()?;
        let (_, request_ceiling) = acquisition.interval_data()?;
        let effective = std::time::Duration::from_nanos(authorization.parent_deadline_ns)
            .min(frozen_ceiling)
            .min(request_ceiling);
        let statement = protocol::RestoreAuthorizationStatement {
            data: authorization,
            request,
            challenge,
            effective_deadline_ns: effective.as_nanos().try_into()?,
        };
        let signed = protocol::SignedRestoreAuthorization {
            signature: issuer
                .key
                .sign("restore-controller-authorized-v1", &statement)?,
            statement,
        };
        signed.verify_data(
            &issuer.policy,
            &issuer.certificate,
            acquisition.sample()?.elapsed,
        )?;
        let sent = channel.send(
            &Packet::RestorePrepareGrant {
                authorization: Box::new(signed.clone()),
            },
            acquisition,
        );
        // The actual post runs even if sending failed. No DATA is adopted on
        // either failure and the primary send error keeps its identity.
        let post = restore_publish_check(issuer, cohort, acquisition, current, costs);
        let peer_post = MessageProcess::check_same_actor(
            &mut [&mut cohort.controller, &mut cohort.bound, peer, &mut bound],
            acquisition,
            &costs.hashes(Subject::Requester),
        );
        sent?;
        post?;
        peer_post?;
        cohort.restore = Some(AuthorizedRestore {
            authorization: signed,
            app: RestoreAppAdmission::Available,
        });
        Ok(())
    })();
    let checked = restore_publish_check(issuer, cohort, acquisition, current, costs);
    if requested.is_err() || checked.is_err() {
        cohort.original.refuse();
    }
    requested?;
    checked
}

/// Distinct new-App admission; this never constructs an ordinary role stage.
/// The candidate is still non-serving until the fixed writer CAS, its separate
/// full readback/postchecks and the actual keeper promotion all complete.
fn restore_app(
    issuer: &mut IssuerOwner,
    cohort: &mut FrozenCohort,
    transport: (&mut Channel, &mut NativeAcquisition),
    observations: (&Costs, &mut SelfSnapshot, &mut MessageProcess),
    request: protocol::RestoreAppRequest,
) -> Result<()> {
    let (channel, acquisition) = transport;
    let (costs, current, peer) = observations;
    let requested =
        (|| {
            let authorized = cohort.restore.as_mut().ok_or_else(|| {
                anyhow::anyhow!("native_restore_controller_authorization_missing")
            })?;
            authorized.app.begin()?;
            let authorization = authorized.authorization.clone();
            restore_publish_check(issuer, cohort, acquisition, current, costs)?;
            authorization.verify_data(
                &issuer.policy,
                &issuer.certificate,
                acquisition.sample()?.elapsed,
            )?;
            decode_key(&request.public_key)?;
            // Process AND key must be new independently; domain separation alone
            // must not reauthorize the old App or its retained signing key.
            ensure!(
                (peer.data().process, peer.data().start_ticks)
                    != (
                        cohort.statement.selection.app.stage.data.process.process,
                        cohort
                            .statement
                            .selection
                            .app
                            .stage
                            .data
                            .process
                            .start_ticks
                    )
                    && request.public_key != cohort.statement.selection.app.stage.data.public_key,
                "native_restore_app_not_distinct"
            );
            runtime::require_common(peer.data(), &issuer.certificate.data.process)?;
            let now = acquisition.sample()?.elapsed.as_nanos();
            ensure!(
                request.receiver_origin_ns < request.receiver_deadline_ns
                    && request.receiver_deadline_ns - request.receiver_origin_ns <= 5_000_000_000
                    && u128::from(request.receiver_origin_ns) <= now
                    && now < u128::from(request.receiver_deadline_ns),
                "native_restore_receiver_interval"
            );
            let challenge = protocol::nonce("restore-app-bind")?;
            channel.send(
                &Packet::RestoreAppNonce {
                    certificate: issuer.certificate.clone(),
                    authorization: Box::new(authorization.clone()),
                    request: request.request.clone(),
                    challenge: challenge.clone(),
                },
                acquisition,
            )?;
            let (packet, mut bound) = channel.receive(
                issuer.policy.code(super::NativeRole::AppHost),
                acquisition,
                &costs.hashes(Subject::Requester),
            )?;
            let Packet::RestoreAppBind {
                authorization: selected_authorization,
                request: selected,
                challenge: answered,
                signature,
            } = packet
            else {
                anyhow::bail!("native_restore_app_order");
            };
            ensure!(
                *selected == request
                    && selected_authorization == authorization.digest_data()?
                    && answered == challenge,
                "native_restore_app_binding_changed"
            );
            protocol::verify(
                &request.public_key,
                "restore-app-bind",
                &(&request, &selected_authorization, &challenge),
                &signature,
            )?;
            MessageProcess::check_same_actor(
                &mut [peer, &mut bound],
                acquisition,
                &costs.hashes(Subject::Requester),
            )?;
            let runtime = costs.measure(Operation::Runtime, || {
                runtime::current(
                    &issuer.policy,
                    super::NativeRole::AppHost,
                    peer,
                    acquisition,
                    costs,
                )
            })?;
            restore_publish_check(issuer, cohort, acquisition, current, costs)?;
            MessageProcess::check_same_actor(
                &mut [peer, &mut bound],
                acquisition,
                &costs.hashes(Subject::Requester),
            )?;
            let (_, frozen_ceiling) = cohort.original.interval_data()?;
            let (_, request_ceiling) = acquisition.interval_data()?;
            let effective = std::time::Duration::from_nanos(request.receiver_deadline_ns)
                .min(std::time::Duration::from_nanos(
                    authorization.statement.effective_deadline_ns,
                ))
                .min(frozen_ceiling)
                .min(request_ceiling);
            let statement = protocol::RestoreAdmissionStatement {
                issuer: issuer.certificate.digest()?,
                policy: issuer.policy.digest()?,
                authorization: authorization.digest_data()?,
                process: peer.data().clone(),
                runtime,
                public_key: request.public_key,
                request: request.request,
                challenge,
                receiver_clock: request.receiver_clock,
                receiver_origin_ns: request.receiver_origin_ns,
                receiver_deadline_ns: request.receiver_deadline_ns,
                effective_deadline_ns: effective.as_nanos().try_into()?,
            };
            let signed = protocol::SignedRestoreAdmission {
                signature: issuer.key.sign("restore-app-admission-v1", &statement)?,
                statement,
            };
            signed.verify_data(
                &issuer.policy,
                &issuer.certificate,
                &authorization,
                acquisition.sample()?.elapsed,
            )?;
            let app = AuthorizedRestoreApp::capture(
                issuer,
                &authorization,
                signed.clone(),
                (&mut cohort.original, &mut *acquisition),
                (&mut *peer, &mut bound),
                costs,
            )?;
            let authorized = cohort.restore.as_mut().ok_or_else(|| {
                anyhow::anyhow!("native_restore_controller_authorization_missing")
            })?;
            // Retain actual handles BEFORE the possibly ambiguous send. An error
            // refuses the same frozen original; it cannot erase/regrant this App.
            authorized.app.retain(app)?;
            let sent = channel.send(
                &Packet::RestoreAppGrant {
                    certificate: issuer.certificate.clone(),
                    admission: Box::new(signed),
                },
                acquisition,
            );
            let post = restore_publish_check(issuer, cohort, acquisition, current, costs);
            // Same actual App anchors are checked after the send as well.
            let peer_post = MessageProcess::check_same_actor(
                &mut [peer, &mut bound],
                acquisition,
                &costs.hashes(Subject::Requester),
            );
            sent?;
            post?;
            peer_post?;
            Ok(())
        })();
    let checked = restore_publish_check(issuer, cohort, acquisition, current, costs);
    if requested.is_err() || checked.is_err() {
        cohort.original.refuse();
    }
    requested?;
    checked
}

// All three actual native actors are observed even after an earlier failure.
// Only comparison DATA crosses this helper; the retained handles stay here.
fn finish_publish_check(
    issuer: &mut IssuerOwner,
    cohort: &mut FrozenCohort,
    acquisition: &mut NativeAcquisition,
    current: &mut SelfSnapshot,
    peer: &mut MessageProcess,
    costs: &Costs,
) -> Result<()> {
    let requested = restore_publish_check(issuer, cohort, acquisition, current, costs);
    let checked = MessageProcess::check_same_actor(
        &mut [&mut cohort.controller, &mut cohort.bound, peer],
        acquisition,
        &costs.hashes(Subject::Requester),
    );
    let original_post = cohort.original.remaining();
    if requested.is_err() || checked.is_err() || original_post.is_err() {
        cohort.original.refuse();
        acquisition.refuse();
    }
    requested?;
    checked?;
    original_post.map(|_| ())
}

/// Fixed one-shot Controller completion statement. The frozen generation and
/// actual App handles remain retained even on success: this does NOT reopen
/// admission or manufacture an ordinary App role/Current. A later real owner
/// transition must separately consume/check the completed resources.
fn restore_finish(
    issuer: &mut IssuerOwner,
    cohort: &mut FrozenCohort,
    transport: (&mut Channel, &mut NativeAcquisition),
    observations: (&Costs, &mut SelfSnapshot, &mut MessageProcess),
    completion: protocol::RestoreIssuerCompletionData,
    request: day2_capabilities::Digest,
) -> Result<()> {
    let (channel, acquisition) = transport;
    let (costs, current, peer) = observations;
    let requested: Result<()> = (|| {
        ensure!(
            !cohort.finish_attempted && cohort.completion.is_none(),
            "native_restore_finish_attempt_spent"
        );
        cohort.finish_attempted = true;
        finish_publish_check(issuer, cohort, acquisition, current, peer, costs)?;
        ensure!(
            peer.data() == cohort.controller.data(),
            "native_restore_finish_controller_changed"
        );
        runtime::require_common(peer.data(), &issuer.certificate.data.process)?;
        let authorized = cohort
            .restore
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("native_restore_authorization_missing"))?;
        let RestoreAppAdmission::Retained(app) = &mut authorized.app else {
            anyhow::bail!("native_restore_finish_actual_app_required");
        };
        let app = app.statement_data(costs)?;
        completion.validate_data(
            &issuer.policy,
            &issuer.certificate,
            &app,
            cohort.original.sample()?.elapsed,
        )?;
        ensure!(
            completion.frozen
                == day2_capabilities::Digest::of(&(
                    "day2-native-frozen-issuer-v1",
                    &cohort.statement,
                    &cohort.signature
                ))?,
            "native_restore_finish_frozen_generation_changed"
        );
        let challenge = protocol::nonce("restore-issuer-finish-request")?;
        let sent = channel.send(
            &Packet::RestoreFinishNonce {
                completion: completion.digest_data()?,
                request: request.clone(),
                challenge: challenge.clone(),
            },
            acquisition,
        );
        let checked = finish_publish_check(issuer, cohort, acquisition, current, peer, costs);
        sent?;
        checked?;
        let received = channel.receive(
            issuer.policy.code(super::NativeRole::EpochController),
            acquisition,
            &costs.hashes(Subject::Requester),
        );
        let checked = finish_publish_check(issuer, cohort, acquisition, current, peer, costs);
        let (packet, mut bound) = received?;
        checked?;
        let Packet::RestoreFinishBind {
            completion: selected,
            request: echoed,
            challenge: answered,
            signature,
        } = packet
        else {
            anyhow::bail!("native_restore_finish_bind_expected");
        };
        ensure!(
            *selected == completion && echoed == request && answered == challenge,
            "native_restore_finish_bind_changed"
        );
        protocol::verify(
            &cohort.statement.selection.controller.stage.data.public_key,
            "restore-issuer-finish-bind-v1",
            &(&completion, &request, &challenge),
            &signature,
        )?;
        MessageProcess::check_same_actor(
            &mut [&mut cohort.controller, &mut cohort.bound, peer, &mut bound],
            acquisition,
            &costs.hashes(Subject::Requester),
        )?;
        finish_publish_check(issuer, cohort, acquisition, current, peer, costs)?;
        let (_, frozen_ceiling) = cohort.original.interval_data()?;
        let (_, request_ceiling) = acquisition.interval_data()?;
        let effective = std::time::Duration::from_nanos(app.original.deadline_ns)
            .min(frozen_ceiling)
            .min(request_ceiling);
        let statement = protocol::RestoreIssuerCompletionStatement {
            data: completion,
            request,
            challenge,
            effective_deadline_ns: effective.as_nanos().try_into()?,
        };
        let signed = issuer.key.sign("restore-issuer-completed-v1", &statement);
        let checked = finish_publish_check(issuer, cohort, acquisition, current, peer, costs);
        let signature = signed?;
        checked?;
        let signed = protocol::SignedRestoreIssuerCompletion {
            statement,
            signature,
        };
        signed.verify_data(
            &issuer.policy,
            &issuer.certificate,
            &signed.statement.data,
            &app,
            cohort.original.sample()?.elapsed,
        )?;
        // Retention precedes even an ambiguous send. It is not a delivery flag.
        cohort.completion = Some(signed.clone());
        let sent = channel.send(
            &Packet::RestoreFinishGrant {
                completion: Box::new(signed),
            },
            acquisition,
        );
        let checked = finish_publish_check(issuer, cohort, acquisition, current, peer, costs);
        let peer_post = MessageProcess::check_same_actor(
            &mut [&mut cohort.controller, &mut cohort.bound, peer, &mut bound],
            acquisition,
            &costs.hashes(Subject::Requester),
        );
        sent?;
        checked?;
        peer_post?;
        Ok(())
    })();
    let checked = finish_publish_check(issuer, cohort, acquisition, current, peer, costs);
    if requested.is_err() || checked.is_err() {
        cohort.original.refuse();
        acquisition.refuse();
    }
    requested?;
    checked
}

/// Retain one exact signed role decision on the ACTUAL frozen cohort. This
/// does not reopen enrollment or prove delivery, Controller outer-post success,
/// App acceptance, ordinary admission or successful original retirement.
fn restore_role_decision(
    issuer: &mut IssuerOwner,
    cohort: &mut FrozenCohort,
    transport: (&mut Channel, &mut NativeAcquisition),
    observations: (&Costs, &mut SelfSnapshot, &mut MessageProcess),
    completion: protocol::SignedRestoreIssuerCompletion,
    request: day2_capabilities::Digest,
) -> Result<()> {
    let (channel, acquisition) = transport;
    let (costs, current, peer) = observations;
    let requested: Result<()> = (|| {
        let fresh = match &cohort.role_decision {
            RestoreRoleDecision::Fresh => true,
            RestoreRoleDecision::Spent => false,
            RestoreRoleDecision::Retained(decision) => {
                ensure!(
                    decision.statement.completion == completion.digest_data()?,
                    "native_restore_role_decision_replay_changed"
                );
                false
            }
        };
        ensure!(fresh, "native_restore_role_decision_attempt_spent");
        cohort.role_decision = RestoreRoleDecision::Spent;
        finish_publish_check(issuer, cohort, acquisition, current, peer, costs)?;
        ensure!(
            cohort.finish_attempted
                && cohort.completion.as_ref() == Some(&completion)
                && peer.data() == cohort.controller.data(),
            "native_restore_role_decision_completion_changed"
        );
        runtime::require_common(peer.data(), &issuer.certificate.data.process)?;
        let authorized = cohort
            .restore
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("native_restore_authorization_missing"))?;
        let RestoreAppAdmission::Retained(app) = &mut authorized.app else {
            anyhow::bail!("native_restore_role_actual_app_required");
        };
        let app = app.statement_data(costs)?;
        completion.verify_data(
            &issuer.policy,
            &issuer.certificate,
            &completion.statement.data,
            &app,
            cohort.original.sample()?.elapsed,
        )?;
        let challenge = protocol::nonce("restore-app-role-challenge")?;
        let sent = channel.send(
            &Packet::RestoreRoleNonce {
                completion: completion.digest_data()?,
                request: request.clone(),
                challenge: challenge.clone(),
            },
            acquisition,
        );
        let checked = finish_publish_check(issuer, cohort, acquisition, current, peer, costs);
        sent?;
        checked?;
        let received = channel.receive(
            issuer.policy.code(super::NativeRole::EpochController),
            acquisition,
            &costs.hashes(Subject::Requester),
        );
        let checked = finish_publish_check(issuer, cohort, acquisition, current, peer, costs);
        let (packet, mut bound) = received?;
        checked?;
        let Packet::RestoreRoleBind {
            completion: selected,
            request: echoed,
            challenge: answered,
            signature,
        } = packet
        else {
            anyhow::bail!("native_restore_role_bind_expected");
        };
        ensure!(
            *selected == completion && echoed == request && answered == challenge,
            "native_restore_role_bind_changed"
        );
        protocol::verify(
            &cohort.statement.selection.controller.stage.data.public_key,
            "restore-app-role-bind-v1",
            &(&completion, &request, &challenge),
            &signature,
        )?;
        MessageProcess::check_same_actor(
            &mut [&mut cohort.controller, &mut cohort.bound, peer, &mut bound],
            acquisition,
            &costs.hashes(Subject::Requester),
        )?;
        finish_publish_check(issuer, cohort, acquisition, current, peer, costs)?;
        let (_, frozen_ceiling) = cohort.original.interval_data()?;
        let (_, request_ceiling) = acquisition.interval_data()?;
        let effective = std::time::Duration::from_nanos(completion.statement.effective_deadline_ns)
            .min(std::time::Duration::from_nanos(app.original.deadline_ns))
            .min(frozen_ceiling)
            .min(request_ceiling);
        let data = protocol::StageData {
            issuer: issuer.certificate.digest()?,
            policy: issuer.policy.digest()?,
            role: super::NativeRole::AppHost,
            purpose: protocol::StagePurpose::CurrentRole,
            public_key: app.admission.statement.public_key.clone(),
            request: request.clone(),
            challenge: challenge.clone(),
            process: app.admission.statement.process.clone(),
            runtime: app.admission.statement.runtime.clone(),
            origin_ns: app.original.origin_ns,
            deadline_ns: effective.as_nanos().try_into()?,
        };
        let signed = issuer.key.sign("role-stage", &data);
        let checked = finish_publish_check(issuer, cohort, acquisition, current, peer, costs);
        let signature = signed?;
        checked?;
        let stage = protocol::SignedStage { data, signature };
        let statement = protocol::RestoreRoleActivationStatement {
            completion: completion.digest_data()?,
            stage,
            request,
            challenge,
            effective_deadline_ns: effective.as_nanos().try_into()?,
        };
        let signed = issuer.key.sign("restore-app-role-activated-v1", &statement);
        let checked = finish_publish_check(issuer, cohort, acquisition, current, peer, costs);
        let signature = signed?;
        checked?;
        let signed = protocol::SignedRestoreRoleActivation {
            statement,
            signature,
        };
        signed.verify_data(
            &issuer.policy,
            &issuer.certificate,
            &completion,
            &app,
            (&signed.statement.request, &signed.statement.challenge),
            cohort.original.sample()?.elapsed,
        )?;
        // Retain BEFORE the possibly ambiguous send. This state deliberately
        // remains frozen and is neither delivery nor future cold eligibility.
        cohort.role_decision = RestoreRoleDecision::Retained(Box::new(signed.clone()));
        let sent = channel.send(
            &Packet::RestoreRoleGrant {
                activation: Box::new(signed),
            },
            acquisition,
        );
        let checked = finish_publish_check(issuer, cohort, acquisition, current, peer, costs);
        let peer_post = MessageProcess::check_same_actor(
            &mut [&mut cohort.controller, &mut cohort.bound, peer, &mut bound],
            acquisition,
            &costs.hashes(Subject::Requester),
        );
        sent?;
        checked?;
        peer_post?;
        Ok(())
    })();
    let checked = finish_publish_check(issuer, cohort, acquisition, current, peer, costs);
    if requested.is_err() || checked.is_err() {
        cohort.original.refuse();
        acquisition.refuse();
    }
    requested?;
    checked
}

struct AppConfirmationAttempt<'cohort, 'request> {
    cohort: &'cohort mut FrozenCohort,
    acquisition: &'request mut NativeAcquisition,
    done: bool,
}

impl Drop for AppConfirmationAttempt<'_, '_> {
    fn drop(&mut self) {
        if !self.done {
            self.cohort.original.refuse();
            self.acquisition.refuse();
        }
    }
}

fn prepared_actor_check(
    cohort: &mut FrozenCohort,
    acquisition: &mut NativeAcquisition,
    peer: &mut MessageProcess,
    bound: Option<&mut MessageProcess>,
    costs: &Costs,
) -> Result<()> {
    let Some(RestoreAppAdmission::Retained(app)) =
        cohort.restore.as_mut().map(|entry| &mut entry.app)
    else {
        anyhow::bail!("native_restore_prepared_actual_app_required")
    };
    match bound {
        Some(bound) => MessageProcess::check_same_actor(
            &mut [&mut app.hello, &mut app.bound, peer, bound],
            acquisition,
            &costs.hashes(Subject::Requester),
        ),
        None => MessageProcess::check_same_actor(
            &mut [&mut app.hello, &mut app.bound, peer],
            acquisition,
            &costs.hashes(Subject::Requester),
        ),
    }
}

fn prepared_publish_check(
    issuer: &mut IssuerOwner,
    cohort: &mut FrozenCohort,
    acquisition: &mut NativeAcquisition,
    current: &mut SelfSnapshot,
    peer: &mut MessageProcess,
    costs: &Costs,
) -> Result<()> {
    let requested = restore_publish_check(issuer, cohort, acquisition, current, costs);
    let checked = prepared_actor_check(cohort, acquisition, peer, None, costs);
    let tail = cohort.original.remaining();
    if requested.is_err() || checked.is_err() || tail.is_err() {
        cohort.original.refuse();
        acquisition.refuse();
    }
    requested?;
    checked?;
    tail.map(|_| ())
}

/// One direct App proof under the retained frozen generation. Prepared is not
/// Controller acceptance, ordinary role installation, readiness or completion.
fn restore_app_confirmation(
    issuer: &mut IssuerOwner,
    cohort: &mut FrozenCohort,
    transport: (&mut Channel, &mut NativeAcquisition),
    observations: (&Costs, &mut SelfSnapshot, &mut MessageProcess),
    decision: protocol::SignedRestoreRoleActivation,
    request: day2_capabilities::Digest,
) -> Result<()> {
    let (channel, acquisition) = transport;
    let (costs, current, peer) = observations;
    let mut attempt = AppConfirmationAttempt {
        cohort,
        acquisition,
        done: false,
    };
    let requested: Result<()> = (|| {
        let Some(RestoreAppAdmission::Retained(app)) =
            attempt.cohort.restore.as_mut().map(|entry| &mut entry.app)
        else {
            anyhow::bail!("native_restore_prepared_actual_app_required")
        };
        ensure!(
            !app.confirmation_attempted && app.confirmation.is_none(),
            "native_restore_prepared_attempt_spent"
        );
        // One-way before native checks, entropy, signing, transport or waits.
        app.confirmation_attempted = true;
        let RestoreRoleDecision::Retained(retained) = &attempt.cohort.role_decision else {
            anyhow::bail!("native_restore_role_decision_missing")
        };
        ensure!(
            retained.as_ref() == &decision,
            "native_restore_prepared_decision_changed"
        );
        let completion = attempt
            .cohort
            .completion
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("native_restore_completion_missing"))?
            .clone();
        prepared_publish_check(
            issuer,
            attempt.cohort,
            attempt.acquisition,
            current,
            peer,
            costs,
        )?;
        runtime::require_common(peer.data(), &issuer.certificate.data.process)?;
        let Some(RestoreAppAdmission::Retained(app)) =
            attempt.cohort.restore.as_mut().map(|entry| &mut entry.app)
        else {
            anyhow::bail!("native_restore_prepared_actual_app_required")
        };
        let app = app.statement_data(costs)?;
        decision.verify_data(
            &issuer.policy,
            &issuer.certificate,
            &completion,
            &app,
            (&decision.statement.request, &decision.statement.challenge),
            attempt.acquisition.sample()?.elapsed,
        )?;
        // The newly accepted issuer connection has its own work bound, but
        // every subsequent send/wait is also clipped to ALL earlier known
        // retained originals and the signed decision. narrow preserves THIS
        // acquisition's origin/domain/refusal rather than capturing a new one.
        let (_, frozen_ceiling) = attempt.cohort.original.interval_data()?;
        let Some(RestoreAppAdmission::Retained(actual_app)) =
            attempt.cohort.restore.as_mut().map(|entry| &mut entry.app)
        else {
            anyhow::bail!("native_restore_prepared_actual_app_required")
        };
        let (_, app_ceiling) = actual_app.original.interval_data()?;
        let ceiling = std::time::Duration::from_nanos(decision.statement.effective_deadline_ns)
            .min(frozen_ceiling)
            .min(app_ceiling);
        channel.narrow_restore_app_confirmation(attempt.acquisition, ceiling)?;
        let challenge = protocol::nonce("restore-app-prepared-challenge")?;
        prepared_publish_check(
            issuer,
            attempt.cohort,
            attempt.acquisition,
            current,
            peer,
            costs,
        )?;
        let sent = channel.send(
            &Packet::RestoreAppConfirmNonce {
                decision: decision.digest_data()?,
                request: request.clone(),
                challenge: challenge.clone(),
            },
            attempt.acquisition,
        );
        let checked = prepared_publish_check(
            issuer,
            attempt.cohort,
            attempt.acquisition,
            current,
            peer,
            costs,
        );
        sent?;
        checked?;
        let received = channel.receive(
            issuer.policy.code(super::NativeRole::AppHost),
            attempt.acquisition,
            &costs.hashes(Subject::Requester),
        );
        let checked = prepared_publish_check(
            issuer,
            attempt.cohort,
            attempt.acquisition,
            current,
            peer,
            costs,
        );
        let (packet, mut bound) = received?;
        let sender = prepared_actor_check(
            attempt.cohort,
            attempt.acquisition,
            peer,
            Some(&mut bound),
            costs,
        );
        checked?;
        sender?;
        let Packet::RestoreAppConfirmBind {
            decision: selected,
            request: echoed,
            challenge: answered,
            signature,
        } = packet
        else {
            anyhow::bail!("native_restore_prepared_bind_expected")
        };
        ensure!(
            *selected == decision && echoed == request && answered == challenge,
            "native_restore_prepared_bind_changed"
        );
        protocol::verify(
            &app.admission.statement.public_key,
            "restore-app-prepared-bind-v1",
            &(&decision, &request, &challenge),
            &signature,
        )?;
        prepared_publish_check(
            issuer,
            attempt.cohort,
            attempt.acquisition,
            current,
            peer,
            costs,
        )?;
        let (_, frozen_ceiling) = attempt.cohort.original.interval_data()?;
        let (_, request_ceiling) = attempt.acquisition.interval_data()?;
        let effective = std::time::Duration::from_nanos(decision.statement.effective_deadline_ns)
            .min(frozen_ceiling)
            .min(request_ceiling);
        let statement = protocol::RestorePreparedConfirmationStatement {
            issuer: issuer.certificate.digest()?,
            decision: decision.digest_data()?,
            completion: completion.digest_data()?,
            app: app.digest()?,
            request,
            challenge,
            effective_deadline_ns: effective.as_nanos().try_into()?,
        };
        let signed = issuer
            .key
            .sign("restore-app-prepared-confirmed-v1", &statement);
        let checked = prepared_publish_check(
            issuer,
            attempt.cohort,
            attempt.acquisition,
            current,
            peer,
            costs,
        );
        let signature = signed?;
        checked?;
        let signed = protocol::SignedRestorePreparedConfirmation {
            statement,
            signature,
        };
        signed.verify_data(
            &issuer.policy,
            &issuer.certificate,
            (&decision, &completion),
            &app,
            (&signed.statement.request, &signed.statement.challenge),
            attempt.acquisition.sample()?.elapsed,
        )?;
        let Some(RestoreAppAdmission::Retained(retained_app)) =
            attempt.cohort.restore.as_mut().map(|entry| &mut entry.app)
        else {
            anyhow::bail!("native_restore_prepared_actual_app_required")
        };
        // Retain exact DATA on the actual App/kernel/original owner before a
        // possibly ambiguous send. Never reset its spent gate or reopen issuer.
        retained_app.confirmation = Some(signed.clone());
        let sent = channel.send(
            &Packet::RestoreAppConfirmGrant {
                confirmation: Box::new(signed),
            },
            attempt.acquisition,
        );
        let checked = prepared_publish_check(
            issuer,
            attempt.cohort,
            attempt.acquisition,
            current,
            peer,
            costs,
        );
        let sender = prepared_actor_check(
            attempt.cohort,
            attempt.acquisition,
            peer,
            Some(&mut bound),
            costs,
        );
        sent?;
        checked?;
        sender?;
        Ok(())
    })();
    let checked = prepared_publish_check(
        issuer,
        attempt.cohort,
        attempt.acquisition,
        current,
        peer,
        costs,
    );
    if requested.is_err() || checked.is_err() {
        attempt.cohort.original.refuse();
        attempt.acquisition.refuse();
    }
    requested?;
    checked?;
    attempt.done = true;
    Ok(())
}

// Fixed comparison-only purpose; no Job role, CREATE proof or source owner.
struct BackupObservationHello {
    policy: day2_capabilities::Digest,
    public_key: String,
    request: day2_capabilities::Digest,
    intent: String,
}

fn backup_observe(
    issuer: &mut IssuerOwner,
    enrolled: &BTreeMap<(u32, u64, NativeRole), Enrollment>,
    issuance: &Issuance,
    wire: (&mut Channel, &mut NativeAcquisition),
    costs: &Costs,
    attempt: &mut IssuerConnectionAttempt,
    hello: BackupObservationHello,
) -> Result<()> {
    let (channel, original) = wire;
    let requested = (|| {
        issuance.require_open()?;
        ensure!(
            hello.policy == issuer.policy.digest()?,
            "native_backup_policy_changed"
        );
        let selected = issuer
            .policy
            .scheduled_backup
            .as_ref()
            .context("native_backup_requester_disabled")?;
        let job_code = selected.executable.clone();
        decode_key(&hello.public_key)?;
        let controller = attempt
            .peer
            .as_mut()
            .context("native_issuer_controller_missing")?;
        let key = (
            controller.data().process,
            controller.data().start_ticks,
            NativeRole::EpochController,
        );
        let existing = enrolled
            .get(&key)
            .context("native_backup_enrolled_controller_required")?;
        ensure!(
            existing.public_key == hello.public_key && existing.process == *controller.data(),
            "native_backup_controller_changed"
        );
        runtime::require_common(controller.data(), &issuer.certificate.data.process)?;
        let actual = costs.measure(Operation::Runtime, || {
            runtime::current(
                &issuer.policy,
                NativeRole::EpochController,
                controller,
                original,
                costs,
            )
        })?;
        ensure!(
            actual == existing.runtime,
            "native_backup_controller_runtime_changed"
        );
        let intent = requester::intent_digest_data(hello.intent.as_bytes())?;
        let challenge = protocol::nonce("scheduled-backup-observe")?;
        channel.send(
            &Packet::BackupObserveNonce {
                request: hello.request.clone(),
                challenge: challenge.clone(),
            },
            original,
        )?;
        // Exactly THIS Bind packet carries the Controller's kernel PIDFD and
        // the two Job anchors. The normal enrollment receiver remains strict.
        channel.receive_backup_anchors_into(
            attempt,
            &job_code,
            original,
            &costs.hashes(Subject::Requester),
        )?;
        let packet = attempt
            .backup_packet
            .take()
            .context("native_issuer_backup_packet_missing")?;
        let controller = attempt
            .peer
            .as_mut()
            .context("native_issuer_controller_missing")?;
        let current = attempt
            .current
            .as_mut()
            .context("native_issuer_snapshot_missing")?;
        let anchors = attempt
            .anchors
            .as_mut()
            .context("native_issuer_anchors_missing")?;
        let Packet::BackupObserveBind {
            request,
            challenge: answered,
            signature,
        } = packet
        else {
            anyhow::bail!("native_backup_observation_order")
        };
        ensure!(
            request == hello.request && answered == challenge,
            "native_backup_observation_binding"
        );
        protocol::verify(
            &hello.public_key,
            "scheduled-backup-observe-bind",
            &(
                &hello.policy,
                &hello.public_key,
                &hello.request,
                &challenge,
                &intent,
            ),
            &signature,
        )?;
        let job = day2_capabilities::Digest::of(&(
            "day2-scheduled-backup-process-v1",
            anchors.process_data(),
        ))?;
        let controller_commitment = day2_capabilities::Digest::of(&(
            "day2-scheduled-backup-controller-v1",
            &hello.public_key,
            controller.data(),
        ))?;
        ensure!(
            requester::validate_process_commitments_data(
                hello.intent.as_bytes(),
                &job,
                &controller_commitment
            )? == intent,
            "native_backup_intent_changed"
        );
        let observed =
            anchors.observe_runtime(&issuer.policy, hello.intent.as_bytes(), original, costs)?;
        ensure!(
            birth::load_policy(original)? == issuer.policy,
            "native_backup_policy_changed"
        );
        issuer.certificate.verify(&issuer.policy)?;
        issuer
            .parent
            .check_identity(original, &costs.hashes(Subject::ParentBefore))?;
        current.check(original)?;
        controller.check_identity(original, &costs.hashes(Subject::Requester))?;
        anchors.check(original, &costs.hashes(Subject::Requester))?;
        let (origin, deadline) = original.interval_data()?;
        let data = protocol::BackupObservationData {
            issuer: issuer.certificate.digest()?,
            policy: hello.policy,
            controller: controller.data().clone(),
            controller_key: hello.public_key,
            job: anchors.process_data().clone(),
            runtime: observed.runtime,
            workload: observed.workload,
            intent,
            request: hello.request,
            challenge,
            issuer_original: original.identity_domain()?,
            origin_ns: origin.as_nanos().try_into()?,
            deadline_ns: deadline.as_nanos().try_into()?,
        };
        let observation = protocol::SignedBackupObservation {
            signature: issuer.key.sign("scheduled-backup-observation", &data)?,
            data,
        };
        // The signature attests this historical observation only. It cannot
        // attest the later sender post or complete a source/transfer owner.
        issuer
            .parent
            .check_identity(original, &costs.hashes(Subject::ParentBefore))?;
        current.check(original)?;
        controller.check_identity(original, &costs.hashes(Subject::Requester))?;
        anchors.check(original, &costs.hashes(Subject::Requester))?;
        channel.send(
            &Packet::BackupObserveGrant {
                observation: Box::new(observation),
            },
            original,
        )?;
        anchors.check(original, &costs.hashes(Subject::Requester))?;
        controller.check_identity(original, &costs.hashes(Subject::Requester))?;
        current.check(original)?;
        issuer
            .parent
            .check_identity(original, &costs.hashes(Subject::ParentBefore))?;
        original.remaining()?;
        Ok(())
    })();
    if requested.is_err() {
        channel.refuse();
        original.refuse();
    }
    requested
}

#[cfg(test)]
mod retained_restore_app_tests {
    use super::RestoreAppAdmission;

    #[test]
    fn actual_app_admission_is_one_attempt_and_a_clock_repair_cannot_reopen_it() {
        // State only, no synthetic native Role/Current or MessageProcess.
        for attempts in 1..=32 {
            let mut actual = RestoreAppAdmission::Available;
            let mut expected_fresh = true;
            for _ in 0..attempts {
                let accepted = actual.begin().is_ok();
                assert_eq!(accepted, expected_fresh);
                expected_fresh = false;
                // No observation or later request resets the actual state.
                assert!(matches!(&actual, RestoreAppAdmission::Started));
            }
        }
    }
}
