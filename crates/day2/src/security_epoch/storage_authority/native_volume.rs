//! Native controller-only provider/mount acquisition. This reads actual provider
//! and kernel resources under the retained original enrolled stage. It neither
//! creates the initial file nor turns a JSON reply into a P3/writer permission.

use super::{DirectoryIdentity, directory_identity, persistent_disk::PersistentDiskSelection};
use crate::security_epoch::controller::bootstrap_timing::BootstrapTiming;
use crate::security_epoch::controller::evidence::{PreparationFailure, PreparationStep};
use crate::security_epoch::controller::preparation_timing::{Operation, Timings};
use crate::security_epoch::{
    admission_work::{self, Work},
    authenticated_reads::{
        ControllerEpochReads, PendingCounterRequest, ProviderEpochReads, RefusalGuard,
        StorageMetadataRead,
    },
    credential_material::CredentialMaterial,
    identity_protocol,
    native_clock::{NativeAcquisition, NativeOriginalRefusal, PendingNativeNarrow},
    native_enrollment::{EnrolledRoleStage, NativeRole, SameEnrolledOwner, StagePurpose},
    transport::{NativeHttp, Route},
};
use anyhow::{Context, Result, ensure};
use day2_capabilities::security_epoch::{EpochStore, bootstrap::InitialBootstrapPolicy};
use serde_json::Value;
use std::{cell::Cell, fs::File, io::Read, rc::Rc};

mod scheduled_backup;
use scheduled_backup::PendingBackupOperationBirth;
pub(in crate::security_epoch) use scheduled_backup::PendingBackupOperationLock;
pub(in crate::security_epoch) use scheduled_backup::PendingBackupRoot;
mod authentication_store;
pub(crate) use authentication_store::AuthenticationStoreFiles;
mod restore_approval;
pub(in crate::security_epoch) use restore_approval::HistoricalKeyAvailability;
pub(crate) use restore_approval::NativeApprovalSource;

const ROOT: &str = "/state";
const PROFILE: &str = "/etc/day2-native/storage.json";
const MAX_PROFILE: usize = 16_384;
const PRIVATE_DIRECTORY: &str = "day2-native";

/// Path DATA from the same fixed layout as native volume admission. This is
/// not an admitted directory: the consuming restore must pin and validate the
/// actual volume and private child before creating anything beneath it.
pub(in crate::security_epoch) fn restore_staging_root_path_data() -> std::path::PathBuf {
    std::path::Path::new(ROOT).join(PRIVATE_DIRECTORY)
}

struct ProviderReader<'role> {
    stage: EnrolledRoleStage<'role>,
    policy: InitialBootstrapPolicy,
    store: EpochStore,
    profile: PersistentDiskSelection,
    profile_file: ProfileFile,
    authentication: ProviderAuthentication,
    acquisition: NativeAcquisition,
    timings: Timings,
    bootstrap: BootstrapTiming,
}

/// Partial resource custody, never a stage getter or native permission. The
/// future volume root retains this SAME object until its outer posts settle.
struct PendingProviderRequest<'role> {
    stage: Option<EnrolledRoleStage<'role>>,
    narrow: PendingNativeNarrow,
    acquisition: Option<NativeAcquisition>,
    profile: PendingProfileBorrow,
    reader: Option<ProviderReader<'role>>,
    state: ProviderRequestState,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProviderRequestState {
    Fresh,
    Entered,
    Assembled,
    Checked,
    Transferred,
    Refused,
}

impl<'role> PendingProviderRequest<'role> {
    fn new(stage: EnrolledRoleStage<'role>) -> Self {
        Self {
            stage: Some(stage),
            narrow: PendingNativeNarrow::empty(),
            acquisition: None,
            profile: PendingProfileBorrow::empty(),
            reader: None,
            state: ProviderRequestState::Fresh,
        }
    }

    fn prepare(
        &mut self,
        policy: &InitialBootstrapPolicy,
        store: &EpochStore,
        profile: &PersistentDiskSelection,
        admitted_profile: &mut ProfileFile,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ensure!(
                self.state == ProviderRequestState::Fresh
                    && self.stage.is_some()
                    && self.acquisition.is_none()
                    && self.reader.is_none(),
                "storage_native_provider_request_spent"
            );
            self.state = ProviderRequestState::Entered;
            let stage = self.stage.as_mut().expect("retained actual input stage");
            stage.require_purpose(StagePurpose::CurrentRole)?;
            stage.check_selection(policy, store, NativeRole::EpochController)?;
            self.acquisition = Some(
                stage.narrow_io_acquisition_retained(store.max_lease_seconds, &mut self.narrow)?,
            );
            admitted_profile.borrow_descriptor_retained(
                self.acquisition
                    .as_mut()
                    .expect("installed actual narrowed child"),
                &mut self.profile,
            )
        }));
        // The original second selection remains before copies/assembly and is
        // independently attempted on profile failure or unwind as well.
        let selected = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.stage
                .as_mut()
                .ok_or_else(|| anyhow::anyhow!("storage_native_input_stage_missing"))?
                .check_selection(policy, store, NativeRole::EpochController)
        }));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&selected, Ok(Ok(()))) {
            self.refuse();
        }
        settle_retained_posts(requested, selected)?;
        let assembled = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            // All slot validation and allocating copies precede the FIRST take.
            ensure!(
                self.state == ProviderRequestState::Entered
                    && self.stage.is_some()
                    && self.acquisition.is_some()
                    && self.reader.is_none(),
                "storage_native_provider_assembly_inputs_missing"
            );
            self.profile.require_checked()?;
            let policy = policy.clone();
            let store = store.clone();
            let profile = profile.clone();
            let timings = Timings::disabled();
            let bootstrap = BootstrapTiming::disabled();
            // Fixed infallible move tail: no Result, copy, callback, I/O or wait
            // between the FIRST actual child take and whole-reader install.
            let profile_file = self.profile.move_checked();
            let stage = self.stage.take().expect("prevalidated actual input stage");
            let acquisition = self
                .acquisition
                .take()
                .expect("prevalidated narrowed child");
            self.reader = Some(ProviderReader {
                stage,
                policy,
                store,
                profile,
                profile_file,
                authentication: ProviderAuthentication::ConnectionRequest,
                acquisition,
                timings,
                bootstrap,
            });
            self.state = ProviderRequestState::Assembled;
            self.reader
                .as_mut()
                .expect("installed whole actual reader")
                .check()?;
            self.state = ProviderRequestState::Checked;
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

    fn require_checked(&mut self) -> Result<()> {
        if self.state != ProviderRequestState::Checked || self.reader.is_none() {
            self.refuse();
            anyhow::bail!("storage_native_provider_reader_not_checked");
        }
        Ok(())
    }

    fn move_checked(&mut self) -> ProviderReader<'role> {
        if self.state != ProviderRequestState::Checked || self.reader.is_none() {
            self.refuse();
            panic!("prevalidated actual reader required");
        }
        let reader = self
            .reader
            .take()
            .expect("prevalidated whole actual reader");
        self.state = ProviderRequestState::Transferred;
        reader
    }

    fn refuse(&mut self) {
        self.state = ProviderRequestState::Refused;
        self.narrow.refuse();
        self.profile.refuse();
        if let Some(stage) = &mut self.stage {
            stage.refuse();
        }
        if let Some(acquisition) = &mut self.acquisition {
            acquisition.refuse();
        }
        if let Some(reader) = &mut self.reader {
            reader.stage.refuse();
            reader.acquisition.refuse();
            reader.profile_file.valid.set(false);
        }
    }
}

impl Drop for PendingProviderRequest<'_> {
    fn drop(&mut self) {
        if self.state != ProviderRequestState::Transferred {
            self.refuse();
        }
    }
}

enum ProviderAuthentication {
    // No provider-call authority: a warm request only borrows the admitted
    // physical owners. Fresh counter transport is owned separately.
    ConnectionRequest,
    Acquired(Box<AcquiredProviderAuthentication>),
    Retained(ProviderEpochReads),
}

struct AcquiredProviderAuthentication {
    http: NativeHttp,
    source: CredentialMaterial,
    controller: CredentialMaterial,
    kubernetes: CredentialMaterial,
}

pub(super) struct NativeVolumeObservation<'role> {
    reader: ProviderReader<'role>,
    resources: NativeVolumeResources,
}

/// The original descriptors survive a successful preparation. These resources
/// have no clock or permission of their own. Every use requires a fresh request
/// from the SAME still-live enrollment owner and actual named-handle checks.
/// Full attachment and durability admission remains on the initial paths.
pub(super) struct NativeVolumeContinuity {
    resources: NativeVolumeResources,
    owner: SameEnrolledOwner,
    policy: InitialBootstrapPolicy,
    store: EpochStore,
    profile: PersistentDiskSelection,
    profile_file: ProfileFile,
}

pub(super) struct CurrentVolumePhase<'volume, 'role> {
    resources: &'volume mut NativeVolumeResources,
    reader: ProviderReader<'role>,
    owner: CurrentVolumeOwner<'volume>,
}

// Constructor provenance, never caller DATA or a purpose-based substitute.
// begin_initial also uses CurrentRole; purpose alone cannot select Retained.
struct CurrentVolumeOwner<'volume> {
    binding: CurrentVolumeOwnerBinding<'volume>,
}

enum CurrentVolumeOwnerBinding<'volume> {
    Initial,
    Retained(&'volume mut SameEnrolledOwner),
}

/// Actual external volume borrows and the SAME input stage, installed before
/// the first admission/owner check. No field reborrows another field of self.
pub(super) struct PendingCurrentVolume<'volume, 'role> {
    resources: Option<&'volume mut NativeVolumeResources>,
    owner: Option<&'volume mut SameEnrolledOwner>,
    policy: &'volume InitialBootstrapPolicy,
    store: &'volume EpochStore,
    profile: &'volume PersistentDiskSelection,
    admitted_profile: &'volume mut ProfileFile,
    request: PendingProviderRequest<'role>,
    phase: Option<CurrentVolumePhase<'volume, 'role>>,
    state: ProviderRequestState,
    counter_entry_spent: bool,
}

pub(super) fn spend_counter_entry(spent: &mut bool) -> Result<()> {
    ensure!(
        !std::mem::replace(spent, true),
        "retained_counter_preparation_entry_spent"
    );
    Ok(())
}

impl<'volume, 'role> PendingCurrentVolume<'volume, 'role> {
    /// Owed post through this actual retained stage, including partial failure.
    /// No file/disposition precheck, stage getter or replacement owner is used.
    pub(super) fn post_scheduled_backup_source(
        &mut self,
        source_post: &mut crate::security_epoch::bootstrap::ScheduledBackupSourcePostLoan<
            '_,
            '_,
            '_,
            '_,
        >,
    ) -> Result<()> {
        let posted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if let Some(phase) = &mut self.phase {
                phase.post_scheduled_backup_source(source_post)
            } else if let Some(reader) = &mut self.request.reader {
                source_post.post(&mut reader.stage)
            } else {
                let stage = self
                    .request
                    .stage
                    .as_mut()
                    .ok_or_else(|| anyhow::anyhow!("storage_native_input_stage_missing"))?;
                source_post.post(stage)
            }
        }));
        if !matches!(&posted, Ok(Ok(()))) {
            source_post.refuse();
            self.refuse();
        }
        match posted {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }

    /// Fixed counter-before-physical preparation, using only this root's
    /// actually held input stage and retained selection. No stage escapes.
    /// Fixed selection/requester/counter preparation through this root's
    /// actual retained input stage. Shares the old counter-entry spend gate.
    pub(super) fn prepare_scheduled_backup_source(
        &mut self,
        source: &mut crate::security_epoch::bootstrap::ScheduledBackupSourcePrepareLoan<'_, '_, '_>,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            spend_counter_entry(&mut self.counter_entry_spent)?;
            ensure!(
                self.state == ProviderRequestState::Fresh
                    && self.resources.is_some()
                    && self.phase.is_none()
                    && self.request.state == ProviderRequestState::Fresh
                    && self.request.reader.is_none(),
                "retained_counter_physical_preparation_spent"
            );
            let stage = self
                .request
                .stage
                .as_mut()
                .ok_or_else(|| anyhow::anyhow!("storage_native_input_stage_missing"))?;
            source.prepare(stage)
        }));
        if !matches!(&requested, Ok(Ok(()))) {
            source.refuse();
            self.refuse();
        }
        match requested {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }

    pub(super) fn prepare_counter(
        &mut self,
        counter: &mut PendingCounterRequest<'_>,
    ) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            spend_counter_entry(&mut self.counter_entry_spent)?;
            ensure!(
                self.state == ProviderRequestState::Fresh
                    && self.resources.is_some()
                    && self.phase.is_none()
                    && self.request.state == ProviderRequestState::Fresh
                    && self.request.reader.is_none(),
                "retained_counter_physical_preparation_spent"
            );
            let stage = self
                .request
                .stage
                .as_mut()
                .ok_or_else(|| anyhow::anyhow!("storage_native_input_stage_missing"))?;
            counter.prepare(stage, self.policy, self.store, NativeRole::EpochController)
        }));
        if !matches!(&requested, Ok(Ok(()))) {
            counter.refuse();
            self.refuse();
        }
        match requested {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }

    /// Owed post after partial or whole preparation. No file/disposition or
    /// positive-validity predicate may suppress the actual counter's posts.
    pub(super) fn post_counter(&mut self, counter: &mut PendingCounterRequest<'_>) -> Result<()> {
        let posted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if let Some(phase) = &mut self.phase {
                phase.post_counter(counter)
            } else if let Some(reader) = &mut self.request.reader {
                counter.post_retained(&mut reader.stage)
            } else {
                let stage = self
                    .request
                    .stage
                    .as_mut()
                    .ok_or_else(|| anyhow::anyhow!("storage_native_input_stage_missing"))?;
                counter.post_retained(stage)
            }
        }));
        if !matches!(&posted, Ok(Ok(()))) {
            counter.refuse();
            self.refuse();
        }
        match posted {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }

    pub(super) fn post_controller_peer(
        &mut self,
        peer: &mut crate::security_epoch::native_enrollment::ControllerHolderPeerContinuity,
    ) -> Result<()> {
        let posted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if let Some(phase) = &mut self.phase {
                phase.post_controller_peer(peer)
            } else if let Some(reader) = &mut self.request.reader {
                peer.check_retained_identity(&mut reader.stage)
            } else {
                peer.check_retained_identity(
                    self.request
                        .stage
                        .as_mut()
                        .ok_or_else(|| anyhow::anyhow!("storage_native_input_stage_missing"))?,
                )
            }
        }));
        if !matches!(&posted, Ok(Ok(()))) {
            peer.refuse();
            self.refuse();
        }
        match posted {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }

    pub(super) fn prepare(&mut self) -> Result<()> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ensure!(
                self.state == ProviderRequestState::Fresh
                    && self.resources.is_some()
                    && self.phase.is_none(),
                "storage_native_current_volume_spent"
            );
            self.state = ProviderRequestState::Entered;
            ensure!(
                self.resources
                    .as_ref()
                    .expect("actual external resources")
                    .admission
                    == VolumeAdmission::Admitted,
                "storage_native_admission_incomplete"
            );
            self.owner
                .as_mut()
                .ok_or_else(|| anyhow::anyhow!("storage_native_retained_owner_missing"))?
                .check(
                    self.request
                        .stage
                        .as_mut()
                        .expect("actual retained input stage"),
                )?;
            self.request
                .prepare(self.policy, self.store, self.profile, self.admitted_profile)?;
            // Validate ALL inputs before the FIRST whole-reader take. Move the
            // external mutable reference itself, never a reborrow through self.
            self.request.require_checked()?;
            ensure!(
                self.resources.is_some() && self.owner.is_some() && self.phase.is_none(),
                "storage_native_current_volume_assembly_inputs_missing"
            );
            let reader = self.request.move_checked();
            let resources = self
                .resources
                .take()
                .expect("prevalidated external resource borrow");
            let owner = CurrentVolumeOwner {
                binding: CurrentVolumeOwnerBinding::Retained(
                    self.owner.take().expect("prevalidated actual same owner"),
                ),
            };
            self.phase = Some(CurrentVolumePhase {
                resources,
                reader,
                owner,
            });
            self.state = ProviderRequestState::Assembled;
            let phase = self
                .phase
                .as_mut()
                .expect("installed whole actual volume phase");
            phase.resources.check_current(&mut phase.reader)
        }));
        // The final SAME owner/stage post is attempted after actual resource
        // refusal or unwind too, with every acquired child still rooted here.
        let posted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.post_owner()));
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&posted, Ok(Ok(()))) {
            self.refuse();
        }
        settle_retained_posts(requested, posted)?;
        self.state = ProviderRequestState::Checked;
        Ok(())
    }

    pub(super) fn post_owner(&mut self) -> Result<()> {
        if let Some(phase) = &mut self.phase {
            phase.post_retained_owner()
        } else {
            let owner = self
                .owner
                .as_mut()
                .ok_or_else(|| anyhow::anyhow!("storage_native_retained_owner_missing"))?;
            if let Some(reader) = &mut self.request.reader {
                owner.check(&mut reader.stage)
            } else {
                owner.check(
                    self.request
                        .stage
                        .as_mut()
                        .ok_or_else(|| anyhow::anyhow!("storage_native_retained_stage_missing"))?,
                )
            }
        }
    }

    pub(super) fn require_checked(&mut self) -> Result<()> {
        if self.state != ProviderRequestState::Checked || self.phase.is_none() {
            self.refuse();
            anyhow::bail!("storage_native_current_volume_not_checked");
        }
        Ok(())
    }

    pub(super) fn move_checked(&mut self) -> CurrentVolumePhase<'volume, 'role> {
        if self.state != ProviderRequestState::Checked || self.phase.is_none() {
            self.refuse();
            panic!("prevalidated actual current-volume phase required");
        }
        let phase = self
            .phase
            .take()
            .expect("checked whole actual volume phase");
        self.state = ProviderRequestState::Transferred;
        phase
    }

    pub(super) fn refuse(&mut self) {
        self.state = ProviderRequestState::Refused;
        self.counter_entry_spent = true;
        self.request.refuse();
        self.admitted_profile.valid.set(false);
        if let Some(resources) = self.resources.as_deref_mut() {
            resources.admission = VolumeAdmission::Refused;
        }
        if let Some(phase) = &mut self.phase {
            phase.refuse();
        }
    }
}

impl Drop for PendingCurrentVolume<'_, '_> {
    fn drop(&mut self) {
        if self.state != ProviderRequestState::Transferred {
            self.refuse();
        }
    }
}

struct NativeVolumeResources {
    backup_operation_birth: Option<PendingBackupOperationBirth>,
    directory: File,
    identity: DirectoryIdentity,
    block: File,
    device_name: String,
    admission: VolumeAdmission,
}

// A closed milestone on the actual retained resources, never an independently
// returned positive witness. Only successful full durability admission advances
// Observed; a failed resource cannot be admitted or revived.
#[derive(PartialEq, Eq)]
enum VolumeAdmission {
    Observed,
    Admitted,
    Refused,
}

fn read_fixed(path: &str, limit: usize, acquisition: &mut NativeAcquisition) -> Result<Vec<u8>> {
    acquisition.remaining()?;
    let file = File::from(rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::CLOEXEC
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::NOFOLLOW,
        rustix::fs::Mode::empty(),
    )?);
    ensure!(
        file.metadata()?.is_file(),
        "storage_native_regular_required"
    );
    let mut bytes = Vec::new();
    file.take((limit + 1).try_into()?).read_to_end(&mut bytes)?;
    ensure!(
        !bytes.is_empty() && bytes.len() <= limit,
        "storage_native_read_bound"
    );
    acquisition.remaining()?;
    Ok(bytes)
}

fn cluster_ca(acquisition: &mut NativeAcquisition) -> Result<Vec<u8>> {
    // Kubernetes' atomic writer uses a projection symlink. These public bytes
    // are authenticated against the selected digest and real GKE response
    // before any Kubernetes credential can be sent.
    acquisition.remaining()?;
    let file = File::from(rustix::fs::open(
        "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt",
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::CLOEXEC | rustix::fs::OFlags::NONBLOCK,
        rustix::fs::Mode::empty(),
    )?);
    ensure!(
        file.metadata()?.is_file(),
        "storage_native_ca_regular_required"
    );
    let mut bytes = Vec::new();
    file.take(65_537).read_to_end(&mut bytes)?;
    ensure!(
        !bytes.is_empty() && bytes.len() <= 65_536,
        "storage_native_ca_bound"
    );
    acquisition.remaining()?;
    Ok(bytes)
}

fn profile(acquisition: &mut NativeAcquisition) -> Result<PersistentDiskSelection> {
    let _profile = crate::security_epoch::self_check_profile::enter(
        crate::security_epoch::self_check_profile::Category::StorageProfile,
    );
    let bytes = read_fixed(PROFILE, MAX_PROFILE, acquisition)?;
    crate::json::decode(&bytes)
}

/// The selected configuration's actual descriptor, not a reconstructed owner
/// or a content certificate. Admission reads its bytes; requests only join the
/// fixed name and retained descriptor. Ongoing content integrity is entrusted
/// to the admitted services under the selected connection profile.
struct ProfileFile {
    file: File,
    identity: ProfileFileIdentity,
    // Shared negative disposition only. A duplicate grants no new admission,
    // and neither descriptor can survive a refusal of the same profile loan.
    valid: Rc<Cell<bool>>,
}

/// Caller-owned custody for the actual newly duplicated profile descriptor.
/// Empty/spent/checked state is not a stage, source or native admission.
struct PendingProfileBorrow {
    borrowed: Option<ProfileFile>,
    parent: Option<*const ProfileFile>,
    state: Rc<Cell<ProfileBorrowState>>,
    valid: Option<Rc<Cell<bool>>>,
    original: Option<NativeOriginalRefusal>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProfileBorrowState {
    Fresh,
    Entered,
    Checked,
    Transferred,
    Refused,
}

struct ProfileBorrowFailure {
    state: Rc<Cell<ProfileBorrowState>>,
    valid: Rc<Cell<bool>>,
    original: NativeOriginalRefusal,
}

impl PendingProfileBorrow {
    fn empty() -> Self {
        Self {
            borrowed: None,
            parent: None,
            state: Rc::new(Cell::new(ProfileBorrowState::Fresh)),
            valid: None,
            original: None,
        }
    }

    fn enter(
        &mut self,
        profile: &ProfileFile,
        acquisition: &mut NativeAcquisition,
    ) -> Result<ProfileBorrowFailure> {
        let fresh = self.state.replace(ProfileBorrowState::Entered) == ProfileBorrowState::Fresh;
        if !fresh
            || self.borrowed.is_some()
            || self.parent.is_some()
            || self.valid.is_some()
            || self.original.is_some()
        {
            self.refuse();
            profile.valid.set(false);
            acquisition.refuse();
            anyhow::bail!("storage_native_profile_borrow_spent");
        }
        // Comparison only; never dereferenced. The fixed synchronous body keeps
        // this actual profile unmoved until both original posts have finished.
        self.parent = Some(std::ptr::from_ref(profile));
        self.valid = Some(Rc::clone(&profile.valid));
        self.original = Some(acquisition.retained_refusal());
        Ok(ProfileBorrowFailure {
            state: Rc::clone(&self.state),
            valid: Rc::clone(&profile.valid),
            original: acquisition.retained_refusal(),
        })
    }

    fn install_duplicate(&mut self, profile: &ProfileFile) -> Result<()> {
        let requested = (|| {
            ensure!(
                self.state.get() == ProfileBorrowState::Entered
                    && self.borrowed.is_none()
                    && self.parent == Some(std::ptr::from_ref(profile))
                    && self
                        .valid
                        .as_ref()
                        .is_some_and(|valid| Rc::ptr_eq(valid, &profile.valid)),
                "storage_native_profile_borrow_parent_changed"
            );
            // Prepare all comparison copies before acquiring the unique child.
            // Only infallible field moves follow File::try_clone's return.
            let identity = profile.identity.clone();
            let valid = Rc::clone(&profile.valid);
            self.borrowed = Some(ProfileFile {
                file: File::try_clone(&profile.file)?,
                identity,
                valid,
            });
            Ok(())
        })();
        if requested.is_err() {
            self.refuse();
            profile.valid.set(false);
        }
        requested
    }

    fn require_checked(&self) -> Result<()> {
        if self.state.get() != ProfileBorrowState::Checked || self.borrowed.is_none() {
            self.refuse();
            anyhow::bail!("storage_native_profile_borrow_not_checked");
        }
        Ok(())
    }

    fn move_checked(&mut self) -> ProfileFile {
        // This defensive assertion precedes whole-reader assembly's FIRST take.
        if self.state.get() != ProfileBorrowState::Checked || self.borrowed.is_none() {
            self.refuse();
            panic!("prevalidated actual profile required");
        }
        let borrowed = self
            .borrowed
            .take()
            .expect("checked actual profile duplicate");
        self.state.set(ProfileBorrowState::Transferred);
        borrowed
    }

    fn refuse(&self) {
        self.state.set(ProfileBorrowState::Refused);
        if let Some(valid) = &self.valid {
            valid.set(false);
        }
        if let Some(original) = &self.original {
            original.refuse();
        }
    }
}

impl Drop for PendingProfileBorrow {
    fn drop(&mut self) {
        if self.state.get() != ProfileBorrowState::Transferred {
            self.refuse();
        }
    }
}

impl Drop for ProfileBorrowFailure {
    fn drop(&mut self) {
        if !matches!(
            self.state.get(),
            ProfileBorrowState::Checked | ProfileBorrowState::Transferred
        ) {
            self.state.set(ProfileBorrowState::Refused);
            self.valid.set(false);
            self.original.refuse();
        }
    }
}

// Only already evaluated results, no callback or native authority. The actual
// original-profile post is attempted even when duplication/child checking
// refuses or unwinds; its result cannot replace the earlier primary.
pub(super) fn settle_retained_posts(
    requested: std::thread::Result<Result<()>>,
    original_post: std::thread::Result<Result<()>>,
) -> Result<()> {
    for result in [requested, original_post] {
        match result {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result?,
        }
    }
    Ok(())
}

#[derive(Clone, PartialEq, Eq)]
struct ProfileFileIdentity {
    device_major: u32,
    device_minor: u32,
    inode: u64,
    mount: u64,
    mode: u16,
    uid: u32,
    gid: u32,
    size: u64,
    modified: (i64, u32),
    changed: (i64, u32),
}

impl ProfileFileIdentity {
    fn require_operator_file(&self) -> Result<()> {
        // The selected ConfigMap is mounted read-only with defaultMode0444.
        // fsGroup may change its group; it must never make configuration owned
        // by the unprivileged Controller or writable at initial admission.
        ensure!(
            self.uid == 0 && self.mode & 0o7777 == 0o444,
            "storage_native_operator_profile_required"
        );
        Ok(())
    }
}

impl ProfileFile {
    fn open_named(acquisition: &mut NativeAcquisition) -> Result<File> {
        acquisition.remaining()?;
        let file = File::from(rustix::fs::open(
            PROFILE,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::CLOEXEC
                | rustix::fs::OFlags::NONBLOCK
                | rustix::fs::OFlags::NOFOLLOW,
            rustix::fs::Mode::empty(),
        )?);
        acquisition.remaining()?;
        Ok(file)
    }

    fn admit(acquisition: &mut NativeAcquisition) -> Result<(PersistentDiskSelection, Self)> {
        let _profile = crate::security_epoch::self_check_profile::enter(
            crate::security_epoch::self_check_profile::Category::StorageProfile,
        );
        let file: File = Self::open_named(acquisition)?;
        let identity = profile_file_identity(&file)?;
        identity.require_operator_file()?;
        let mut bytes = Vec::new();
        (&file)
            .take((MAX_PROFILE + 1).try_into()?)
            .read_to_end(&mut bytes)?;
        ensure!(
            !bytes.is_empty() && bytes.len() <= MAX_PROFILE,
            "storage_native_read_bound"
        );
        let selected = crate::json::decode(&bytes)?;
        let mut retained = Self {
            file,
            identity,
            valid: Rc::new(Cell::new(true)),
        };
        retained.check(acquisition)?;
        Ok((selected, retained))
    }

    fn check(&mut self, acquisition: &mut NativeAcquisition) -> Result<()> {
        let result = (|| {
            ensure!(self.valid.get(), "storage_native_profile_refused");
            self.identity.require_operator_file()?;
            acquisition.remaining()?;
            let named = Self::open_named(acquisition)?;
            self.check_named(&named)?;
            acquisition.remaining()?;
            Ok(())
        })();
        if result.is_err() {
            self.valid.set(false);
            acquisition.refuse();
        }
        result
    }

    fn check_named(&mut self, named: &File) -> Result<()> {
        let result = (|| {
            ensure!(self.valid.get(), "storage_native_profile_refused");
            ensure!(
                profile_file_identity(&self.file)? == self.identity,
                "storage_native_profile_handle_changed"
            );
            ensure!(
                profile_file_identity(named)? == self.identity,
                "storage_native_profile_path_changed"
            );
            Ok(())
        })();
        if result.is_err() {
            self.valid.set(false);
        }
        result
    }

    fn borrow_descriptor_retained(
        &mut self,
        acquisition: &mut NativeAcquisition,
        pending: &mut PendingProfileBorrow,
    ) -> Result<()> {
        let _failure = pending.enter(self, acquisition)?;
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check(acquisition)?;
            pending.install_duplicate(self)?;
            pending
                .borrowed
                .as_mut()
                .expect("installed actual profile duplicate")
                .check(acquisition)
        }));
        let original_post =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check(acquisition)));
        settle_retained_posts(requested, original_post)?;
        // Only after BOTH original checks and the actual child check. The local
        // failure guard may retire, but the root's pending owner still refuses
        // on Drop until the whole same descriptor is transferred.
        pending.state.set(ProfileBorrowState::Checked);
        Ok(())
    }
}

fn profile_file_identity(file: &File) -> Result<ProfileFileIdentity> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = file;
        anyhow::bail!("storage_native_platform_unsupported")
    }
    #[cfg(target_os = "linux")]
    {
        use rustix::fs::{AtFlags, FileType, StatxFlags};
        let flags = StatxFlags::BASIC_STATS | StatxFlags::MNT_ID;
        let observed = rustix::fs::statx(file, "", AtFlags::EMPTY_PATH, flags)?;
        ensure!(
            observed.stx_mask & flags.bits() == flags.bits()
                && FileType::from_raw_mode(u32::from(observed.stx_mode)) == FileType::RegularFile
                && observed.stx_nlink > 0
                && observed.stx_ino != 0
                && observed.stx_size > 0
                && observed.stx_size <= MAX_PROFILE as u64,
            "storage_native_profile_regular_required"
        );
        Ok(ProfileFileIdentity {
            device_major: observed.stx_dev_major,
            device_minor: observed.stx_dev_minor,
            inode: observed.stx_ino,
            mount: observed.stx_mnt_id,
            mode: observed.stx_mode,
            uid: observed.stx_uid,
            gid: observed.stx_gid,
            size: observed.stx_size,
            modified: (observed.stx_mtime.tv_sec, observed.stx_mtime.tv_nsec),
            changed: (observed.stx_ctime.tv_sec, observed.stx_ctime.tv_nsec),
        })
    }
}

impl<'role> ProviderReader<'role> {
    fn acquire(
        mut stage: EnrolledRoleStage<'role>,
        policy: &InitialBootstrapPolicy,
        store: &EpochStore,
        timings: Timings,
        purpose: StagePurpose,
    ) -> Result<Self> {
        stage.require_purpose(purpose)?;
        stage.check_selection(policy, store, NativeRole::EpochController)?;
        let mut acquisition = match purpose {
            StagePurpose::CurrentRole => stage.narrow_io_acquisition(store.max_lease_seconds)?,
            StagePurpose::InitialFirstHolder => {
                stage.initial_first_holder_acquisition(store.max_lease_seconds)?
            }
            StagePurpose::StorageBootstrap | StagePurpose::StorageMetadataObservation => {
                anyhow::bail!("storage_provider_authenticated_purpose_required")
            }
        };
        let (selected, profile_file) = ProfileFile::admit(&mut acquisition)
            .map_err(|error| PreparationFailure::at(PreparationStep::StorageProfile, error))?;
        selected
            .validate(policy)
            .map_err(|error| PreparationFailure::at(PreparationStep::StorageProfile, error))?;
        stage.check_selection(policy, store, NativeRole::EpochController)?;
        let mut reader = Self {
            stage,
            policy: policy.clone(),
            store: store.clone(),
            profile: selected,
            profile_file,
            authentication: ProviderAuthentication::ConnectionRequest,
            acquisition,
            timings,
            bootstrap: BootstrapTiming::disabled(),
        };
        reader.authentication =
            ProviderAuthentication::Acquired(Box::new(reader.acquire_material()?));
        Ok(reader)
    }

    // Both the original admission and the closed auth-ledger operation obtain
    // real material here. A warm ConnectionRequest never supplies provider I/O.
    fn acquire_material(&mut self) -> Result<AcquiredProviderAuthentication> {
        let ca = cluster_ca(&mut self.acquisition)
            .map_err(|error| PreparationFailure::at(PreparationStep::ClusterCa, error))?;
        let mut http = NativeHttp::new(&self.store, &self.policy.cluster, &ca)
            .map_err(|error| PreparationFailure::at(PreparationStep::TransportSetup, error))?;
        self.stage
            .check_selection(&self.policy, &self.store, NativeRole::EpochController)?;
        let source = self
            .timings
            .measure(Operation::MetadataToken, || {
                CredentialMaterial::metadata_source(&mut self.acquisition)
            })
            .map_err(|error| PreparationFailure::at(PreparationStep::MetadataCredential, error))?;
        self.stage
            .check_selection(&self.policy, &self.store, NativeRole::EpochController)?;
        self.timings
            .measure(Operation::Project, || {
                identity_protocol::project(
                    &self.store,
                    &http
                        .request(
                            Route::Project,
                            &source.authorization()?,
                            None,
                            &mut self.acquisition,
                        )
                        .map_err(|error| {
                            PreparationFailure::at(PreparationStep::ProjectIdentity, error)
                        })?,
                )
            })
            .map_err(|error| PreparationFailure::at(PreparationStep::ProjectIdentity, error))?;
        self.stage
            .check_selection(&self.policy, &self.store, NativeRole::EpochController)?;
        self.timings
            .measure(Operation::Cluster, || {
                http.verify_cluster(&ca, &source.authorization()?, &mut self.acquisition)
            })
            .map_err(|error| PreparationFailure::at(PreparationStep::ClusterIdentity, error))?;
        self.stage
            .check_selection(&self.policy, &self.store, NativeRole::EpochController)?;
        self.timings
            .measure(Operation::ControllerIdentity, || {
                identity_protocol::google_service_account(
                    &self.policy.controller.google_service_account,
                    &self.policy.cluster.project,
                    &http
                        .request(
                            Route::GoogleAccount(&self.policy.controller.google_service_account),
                            &source.authorization()?,
                            None,
                            &mut self.acquisition,
                        )
                        .map_err(|error| {
                            PreparationFailure::at(PreparationStep::ControllerIdentity, error)
                        })?,
                )
            })
            .map_err(|error| PreparationFailure::at(PreparationStep::ControllerIdentity, error))?;
        self.stage
            .check_selection(&self.policy, &self.store, NativeRole::EpochController)?;
        let controller = self
            .timings
            .measure(Operation::ControllerToken, || {
                CredentialMaterial::mint_target(
                    &source,
                    &self.policy.controller.google_service_account,
                    &http,
                    &mut self.acquisition,
                )
            })
            .map_err(|error| {
                PreparationFailure::at(PreparationStep::ControllerCredential, error)
            })?;
        self.stage
            .check_selection(&self.policy, &self.store, NativeRole::EpochController)?;
        self.timings
            .measure(Operation::Database, || {
                identity_protocol::database(
                    &self.store,
                    &http
                        .request(
                            Route::Database,
                            &controller.authorization()?,
                            None,
                            &mut self.acquisition,
                        )
                        .map_err(|error| {
                            PreparationFailure::at(PreparationStep::EpochDatabase, error)
                        })?,
                )
            })
            .map_err(|error| PreparationFailure::at(PreparationStep::EpochDatabase, error))?;
        self.stage
            .check_selection(&self.policy, &self.store, NativeRole::EpochController)?;
        let kubernetes =
            CredentialMaterial::kubernetes_api(&mut self.acquisition).map_err(|error| {
                PreparationFailure::at(PreparationStep::KubernetesCredential, error)
            })?;
        self.stage
            .check_selection(&self.policy, &self.store, NativeRole::EpochController)?;
        Ok(AcquiredProviderAuthentication {
            http,
            source,
            controller,
            kubernetes,
        })
    }

    fn acquire_authenticated(
        mut stage: EnrolledRoleStage<'role>,
        policy: &InitialBootstrapPolicy,
        store: &EpochStore,
        timings: Timings,
        mut authentication: ProviderEpochReads,
        bootstrap: BootstrapTiming,
        purpose: StagePurpose,
    ) -> Result<Self> {
        // The actual read-only GKE probe took 3.168939s, including 0.714994s
        // of repeated provider authentication. Reuse ONLY its genuine full
        // same-stage material, not a previous provider observation. All live
        // profile/provider/physical/durability checks remain. The original
        // purpose-bound interval is retained; no margin is inferred here.
        let guard = authentication.arm_refusal()?;
        stage.require_purpose(purpose)?;
        stage.check_selection(policy, store, NativeRole::EpochController)?;
        let mut acquisition = match purpose {
            StagePurpose::StorageBootstrap => stage
                .storage()?
                .narrow_storage_bootstrap_io_acquisition(store.max_lease_seconds)?,
            StagePurpose::StorageMetadataObservation => stage
                .storage()?
                .narrow_storage_metadata_observation_io_acquisition(store.max_lease_seconds)?,
            _ => anyhow::bail!("storage_provider_authenticated_purpose_required"),
        };
        authentication.check(&mut stage, policy, store, &mut acquisition)?;
        let (selected, profile_file) = ProfileFile::admit(&mut acquisition)
            .map_err(|error| PreparationFailure::at(PreparationStep::StorageProfile, error))?;
        selected
            .validate(policy)
            .map_err(|error| PreparationFailure::at(PreparationStep::StorageProfile, error))?;
        authentication.check(&mut stage, policy, store, &mut acquisition)?;
        let reader = Self {
            stage,
            policy: policy.clone(),
            store: store.clone(),
            profile: selected,
            profile_file,
            authentication: ProviderAuthentication::Retained(authentication),
            acquisition,
            timings,
            bootstrap,
        };
        guard.complete()?;
        Ok(reader)
    }

    fn refusal_guard(&self) -> Result<Option<RefusalGuard>> {
        match &self.authentication {
            ProviderAuthentication::Acquired(_) | ProviderAuthentication::ConnectionRequest => {
                Ok(None)
            }
            ProviderAuthentication::Retained(authentication) => {
                authentication.arm_refusal().map(Some)
            }
        }
    }

    fn check(&mut self) -> Result<()> {
        let guard = self.refusal_guard()?;
        let result = (|| {
            self.stage
                .check_selection(&self.policy, &self.store, NativeRole::EpochController)?;
            if let ProviderAuthentication::Retained(authentication) = &mut self.authentication {
                authentication.check(
                    &mut self.stage,
                    &self.policy,
                    &self.store,
                    &mut self.acquisition,
                )?;
            }
            self.acquisition.remaining()?;
            self.profile_file.check(&mut self.acquisition)?;
            if !matches!(
                self.authentication,
                ProviderAuthentication::ConnectionRequest
            ) {
                ensure!(
                    profile(&mut self.acquisition).map_err(|error| PreparationFailure::at(
                        PreparationStep::StorageProfile,
                        error
                    ))? == self.profile,
                    "storage_native_profile_changed"
                );
            }
            self.profile.validate(&self.policy)?;
            self.stage
                .check_selection(&self.policy, &self.store, NativeRole::EpochController)?;
            if let ProviderAuthentication::Retained(authentication) = &mut self.authentication {
                authentication.check(
                    &mut self.stage,
                    &self.policy,
                    &self.store,
                    &mut self.acquisition,
                )?;
            }
            Ok(())
        })();
        if result.is_err() {
            self.acquisition.refuse();
            if let ProviderAuthentication::Retained(authentication) = &mut self.authentication {
                authentication.refuse();
            }
        }
        result?;
        if let Some(guard) = guard {
            guard.complete()?;
        }
        Ok(())
    }

    fn get(&mut self, read: StorageMetadataRead) -> Result<Value> {
        let guard = self.refusal_guard()?;
        self.check()?;
        let operation = match read {
            StorageMetadataRead::Claim => Operation::Claim,
            StorageMetadataRead::Volume => Operation::Volume,
            StorageMetadataRead::Node => Operation::Node,
            StorageMetadataRead::Disk => Operation::Disk,
            StorageMetadataRead::Instance => Operation::Instance,
        };
        let result = self
            .timings
            .measure(operation, || match &mut self.authentication {
                ProviderAuthentication::ConnectionRequest => {
                    self.acquisition.refuse();
                    anyhow::bail!("storage_request_has_no_provider_admission")
                }
                ProviderAuthentication::Acquired(material) => {
                    let authorization = if read.google() {
                        material.source.authorization()?
                    } else {
                        material.kubernetes.authorization()?
                    };
                    material.http.request(
                        read.route(&self.profile, &self.policy),
                        &authorization,
                        None,
                        &mut self.acquisition,
                    )
                }
                ProviderAuthentication::Retained(authentication) => authentication.get(
                    &mut self.stage,
                    &self.policy,
                    &self.store,
                    &self.profile,
                    read,
                    &mut self.acquisition,
                ),
            });
        // Always perform the original postcheck, including after a failed
        // request. Preserve the first request failure instead of replacing it
        // with the acquisition-refused consequence of that same failure.
        let checked = self.check();
        let bytes = result?;
        checked?;
        let value: Value = crate::json::decode(&bytes)?;
        ensure!(value.is_object(), "storage_provider_reply_object_required");
        if let Some(guard) = guard {
            guard.complete()?;
        }
        Ok(value)
    }

    fn observe_provider(&mut self) -> Result<String> {
        let trace = self.bootstrap.clone();
        trace.provider_round(|| self.observe_provider_inner())
    }

    fn observe_provider_inner(&mut self) -> Result<String> {
        // One complete physical-profile validation invocation. Its five
        // provider requests have separate PhysicalProfile call/body rows;
        // partial refusal here never becomes a completed five-read round.
        let mut work = admission_work::begin(Work::PhysicalAdmission);
        let result = (|| {
            let guard = self.refusal_guard()?;
            // Clone only desired DATA so no self-borrow is held during actual I/O.
            let profile = self.profile.clone();
            let policy = self.policy.clone();
            let claim = self
                .get(StorageMetadataRead::Claim)
                .map_err(|error| PreparationFailure::at(PreparationStep::ClaimBinding, error))?;
            profile
                .claim(&policy, &claim)
                .map_err(|error| PreparationFailure::at(PreparationStep::ClaimBinding, error))?;
            let volume = self
                .get(StorageMetadataRead::Volume)
                .map_err(|error| PreparationFailure::at(PreparationStep::VolumeBinding, error))?;
            profile
                .volume(&policy, &volume)
                .map_err(|error| PreparationFailure::at(PreparationStep::VolumeBinding, error))?;
            self.check()?;
            let boot = read_fixed(
                "/proc/sys/kernel/random/boot_id",
                128,
                &mut self.acquisition,
            )
            .map_err(|error| PreparationFailure::at(PreparationStep::NodeBoot, error))?;
            let boot = std::str::from_utf8(&boot)
                .map_err(|error| PreparationFailure::at(PreparationStep::NodeBoot, error.into()))?
                .trim_end_matches('\n');
            let node = self
                .get(StorageMetadataRead::Node)
                .map_err(|error| PreparationFailure::at(PreparationStep::NodeBinding, error))?;
            profile
                .node(&policy, boot, &node)
                .map_err(|error| PreparationFailure::at(PreparationStep::NodeBinding, error))?;
            let disk = self
                .get(StorageMetadataRead::Disk)
                .map_err(|error| PreparationFailure::at(PreparationStep::DiskBinding, error))?;
            profile
                .disk(&policy, &disk)
                .map_err(|error| PreparationFailure::at(PreparationStep::DiskBinding, error))?;
            let instance = self
                .get(StorageMetadataRead::Instance)
                .map_err(|error| PreparationFailure::at(PreparationStep::InstanceBinding, error))?;
            let device = profile
                .instance(&policy, &instance)
                .map_err(|error| PreparationFailure::at(PreparationStep::InstanceBinding, error))?;
            self.check()?;
            if let Some(guard) = guard {
                guard.complete()?;
            }
            Ok(device)
        })();
        work.finish(result.is_ok());
        result
    }
}

/// One authenticated provider-metadata frontier on the supplied original
/// Current stage. No /state directory or block-device descriptor is opened,
/// no mount is adopted, and no storage/file/peer/writer owner is returned.
/// A detached or changed attachment must still refuse; its validation is not
/// omitted just because this diagnostic returns only unit DATA.
pub(super) fn observe_provider_read_only(
    stage: EnrolledRoleStage<'_>,
    policy: &InitialBootstrapPolicy,
    store: &EpochStore,
    trace: &BootstrapTiming,
    authentication: ProviderEpochReads,
) -> Result<()> {
    let guard = authentication.arm_refusal()?;
    let mut reader = ProviderReader::acquire_authenticated(
        stage,
        policy,
        store,
        trace.timings(),
        authentication,
        trace.clone(),
        StagePurpose::StorageMetadataObservation,
    )?;
    // Three successive fresh validations through ONE genuine authentication
    // and original Current stage, matching the bootstrap's metadata-round
    // count. First error returns immediately; no renew/retry, state/block
    // descriptor, SQL, peer or writer exists in this closed diagnostic.
    for _ in 0..3 {
        reader.observe_provider()?;
    }
    reader.check()?;
    guard.complete()
}

impl<'role> NativeVolumeObservation<'role> {
    pub(super) fn timings(&self) -> Timings {
        self.reader.timings.clone()
    }
    pub(super) fn original_seed(
        &mut self,
    ) -> Result<crate::security_epoch::seed_core::OriginalSeedCore> {
        self.check_current()?;
        let mut nonce = [0_u8; 96];
        crate::host_inputs::Entropy::fill(&crate::host_inputs::SecureEntropy, &mut nonce)?;
        self.check_current()?;
        let core = crate::security_epoch::seed_core::OriginalSeedCore::new(
            &self.reader.policy,
            &self.reader.store,
            crate::security_epoch::seed_core::Incarnations {
                record: day2_capabilities::Digest::new(&nonce[..32]),
                database: day2_capabilities::Digest::new(&nonce[32..64]),
                activation: day2_capabilities::Digest::new(&nonce[64..]),
            },
        )?;
        self.check_current()?;
        Ok(core)
    }

    pub(super) fn create_initial_directory(
        &mut self,
    ) -> Result<(File, DirectoryIdentity, NativeAcquisition)> {
        self.check_current()?;
        use rustix::fs::Mode;
        self.reader
            .stage
            .check_for(&self.reader.policy.scope, NativeRole::EpochController)?;
        let operation = self
            .reader
            .stage
            .storage()?
            .scheduled_backup_operation_selection_data()?;
        if let Some((scope, name)) = &operation {
            ensure!(
                *scope == self.reader.store.scope
                    && *scope == self.reader.policy.scope
                    && *name == crate::deployment::operation_file_name_data(scope.app.as_str())?,
                "backup_operation_birth_scope_changed"
            );
        }
        let directory = self.create_private_initial_directory()?;
        if let Some((scope, name)) = operation {
            self.create_initial_backup_operation(&directory, scope, name)?;
        } else {
            // Do not inherit an fsGroup setgid bit into the private anchor.
            rustix::fs::fchmod(&directory, Mode::from_raw_mode(0o700))?;
        }
        let identity = directory_identity(&directory)?;
        self.check_directory(&directory, &identity)?;
        let acquisition = self.reader.acquisition.narrow(
            self.reader.store.max_lease_seconds,
            std::time::Duration::MAX,
        )?;
        Ok((directory, identity, acquisition))
    }

    fn create_private_initial_directory(&mut self) -> Result<File> {
        #[cfg(target_os = "linux")]
        {
            use rustix::fs::{Mode, OFlags, ResolveFlags};
            // A failed create is not permission to adopt or retry. Any created
            // leaf remains, and all later constructors refuse EEXIST.
            rustix::fs::mkdirat(
                &self.resources.directory,
                PRIVATE_DIRECTORY,
                Mode::from_raw_mode(0o700),
            )?;
            self.check_current()?;
            Ok(File::from(rustix::fs::openat2(
                &self.resources.directory,
                PRIVATE_DIRECTORY,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                Mode::empty(),
                ResolveFlags::BENEATH
                    | ResolveFlags::NO_SYMLINKS
                    | ResolveFlags::NO_MAGICLINKS
                    | ResolveFlags::NO_XDEV,
            )?))
        }
        #[cfg(not(target_os = "linux"))]
        anyhow::bail!("storage_native_platform_unsupported")
    }

    fn create_initial_backup_operation(
        &mut self,
        directory: &File,
        scope: day2_capabilities::security_epoch::AuthorityScope,
        name: String,
    ) -> Result<()> {
        ensure!(
            self.resources.backup_operation_birth.is_none(),
            "backup_operation_birth_already_entered"
        );
        // The whole actual volume owns the empty slot BEFORE clone/open/stat/
        // sync. Every successful File remains rooted across independent posts.
        self.resources.backup_operation_birth =
            Some(PendingBackupOperationBirth::capture(scope, name));
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.resources
                .backup_operation_birth
                .as_mut()
                .expect("installed actual operation birth")
                .prepare_directory(directory, &mut self.reader.acquisition)?;
            // Actual native mount/name/profile check, before CREATE; the
            // mechanical directory identity alone grants no native admission.
            self.check_directory(directory, &directory_identity(directory)?)?;
            let birth = self
                .resources
                .backup_operation_birth
                .as_mut()
                .expect("installed actual operation birth");
            birth.create_file(directory, &mut self.reader.acquisition)?;
            birth.require_ready(directory)
        }));
        let directory_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.resources
                .backup_operation_birth
                .as_ref()
                .expect("installed actual operation birth")
                .post_directory_data(directory)
        }));
        let file_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.resources
                .backup_operation_birth
                .as_ref()
                .expect("installed actual operation birth")
                .post_file_data()
        }));
        let private_directory_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check_directory(directory, &directory_identity(directory)?)
        }));
        let native_post =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check_current()));
        let posts = crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
            directory_post,
            file_post,
            private_directory_post,
            native_post,
        ]);
        if !matches!(&requested, Ok(Ok(()))) || !matches!(&posts, Ok(Ok(()))) {
            self.resources
                .backup_operation_birth
                .as_mut()
                .expect("installed actual operation birth")
                .refuse();
            self.resources.admission = VolumeAdmission::Refused;
            self.reader.acquisition.refuse();
        }
        match crate::security_epoch::bootstrap::settle_scheduled_backup_posts([requested, posts]) {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }

    pub(super) fn check_directory(
        &mut self,
        directory: &File,
        identity: &DirectoryIdentity,
    ) -> Result<()> {
        self.resources
            .check_directory(&mut self.reader, directory, identity)
    }

    /// Capture only while the original preparation remains valid. The caller
    /// performs its final original-file check before the infallible move below.
    pub(super) fn capture_same_owner(&mut self) -> Result<SameEnrolledOwner> {
        self.check_current()?;
        self.reader.stage.capture_same_owner()
    }

    pub(super) fn retain_resources(self, owner: SameEnrolledOwner) -> NativeVolumeContinuity {
        NativeVolumeContinuity {
            resources: self.resources,
            owner,
            policy: self.reader.policy,
            store: self.reader.store,
            profile: self.reader.profile,
            profile_file: self.reader.profile_file,
        }
    }

    pub(super) fn acquire(
        stage: EnrolledRoleStage<'role>,
        policy: &InitialBootstrapPolicy,
        store: &EpochStore,
        timings: Timings,
    ) -> Result<Self> {
        let mut reader =
            ProviderReader::acquire(stage, policy, store, timings, StagePurpose::CurrentRole)?;
        let device_name = reader.observe_provider()?;
        reader.check()?;
        #[cfg(not(target_os = "linux"))]
        {
            let _ = device_name;
            anyhow::bail!("storage_native_platform_unsupported")
        }
        #[cfg(target_os = "linux")]
        {
            let directory = File::from(
                rustix::fs::open(
                    ROOT,
                    rustix::fs::OFlags::RDONLY
                        | rustix::fs::OFlags::DIRECTORY
                        | rustix::fs::OFlags::CLOEXEC
                        | rustix::fs::OFlags::NOFOLLOW,
                    rustix::fs::Mode::empty(),
                )
                .map_err(|error| {
                    PreparationFailure::at(PreparationStep::VolumeDirectory, error.into())
                })?,
            );
            let identity = directory_identity(&directory)
                .map_err(|error| PreparationFailure::at(PreparationStep::VolumeIdentity, error))?;
            let block = open_device(&device_name, &mut reader.acquisition)
                .map_err(|error| PreparationFailure::at(PreparationStep::BlockDevice, error))?;
            let mut owner = Self {
                reader,
                resources: NativeVolumeResources {
                    backup_operation_birth: None,
                    directory,
                    identity,
                    block,
                    device_name,
                    admission: VolumeAdmission::Observed,
                },
            };
            owner
                .check_current()
                .map_err(|error| PreparationFailure::at(PreparationStep::VolumeCurrent, error))?;
            Ok(owner)
        }
    }

    pub(super) fn check_current(&mut self) -> Result<()> {
        self.resources.check_current(&mut self.reader)
    }
}

impl NativeVolumeResources {
    fn check_directory(
        &mut self,
        reader: &mut ProviderReader<'_>,
        directory: &File,
        identity: &DirectoryIdentity,
    ) -> Result<()> {
        self.check_current(reader)?;
        ensure!(
            directory_identity(directory)? == *identity,
            "storage_native_private_anchor_changed"
        );
        #[cfg(not(target_os = "linux"))]
        anyhow::bail!("storage_native_platform_unsupported");
        #[cfg(target_os = "linux")]
        {
            use rustix::fs::{AtFlags, FileType, StatxFlags};
            use std::os::unix::fs::MetadataExt;
            let metadata = directory.metadata()?;
            ensure!(
                metadata.uid() == rustix::process::geteuid().as_raw()
                    && metadata.mode() & 0o7777 == 0o700
                    && identity.device_major == self.identity.device_major
                    && identity.device_minor == self.identity.device_minor
                    && identity.mount == self.identity.mount,
                "storage_native_private_anchor_profile"
            );
            let flags = StatxFlags::TYPE | StatxFlags::INO | StatxFlags::MNT_ID;
            let named = rustix::fs::statx(
                &self.directory,
                PRIVATE_DIRECTORY,
                AtFlags::SYMLINK_NOFOLLOW,
                flags,
            )?;
            ensure!(
                named.stx_mask & flags.bits() == flags.bits()
                    && FileType::from_raw_mode(u32::from(named.stx_mode)) == FileType::Directory
                    && named.stx_ino == identity.inode
                    && named.stx_mnt_id == identity.mount
                    && named.stx_dev_major == identity.device_major
                    && named.stx_dev_minor == identity.device_minor,
                "storage_native_private_anchor_path_changed"
            );
            self.check_current(reader)
        }
    }

    fn check_current(&mut self, reader: &mut ProviderReader<'_>) -> Result<()> {
        let timings = reader.timings.clone();
        let result = timings.measure(Operation::NativeCheck, || {
            let _profile = crate::security_epoch::self_check_profile::enter(
                crate::security_epoch::self_check_profile::Category::Volume,
            );
            ensure!(
                self.admission != VolumeAdmission::Refused,
                "storage_native_volume_refused"
            );
            reader.check()?;
            ensure!(
                directory_identity(&self.directory)? == self.identity,
                "storage_native_mount_changed"
            );
            #[cfg(not(target_os = "linux"))]
            anyhow::bail!("storage_native_platform_unsupported");
            #[cfg(target_os = "linux")]
            {
                use rustix::fs::{AtFlags, FileType, StatxFlags};
                // ext4 on an actual block device is the selected PD profile.
                ensure!(
                    self.identity.filesystem == 0xef53,
                    "storage_native_filesystem_profile"
                );
                let flags = StatxFlags::BASIC_STATS | StatxFlags::MNT_ID;
                let observed = rustix::fs::statx(&self.block, "", AtFlags::EMPTY_PATH, flags)?;
                ensure!(
                    observed.stx_mask & flags.bits() == flags.bits()
                        && FileType::from_raw_mode(u32::from(observed.stx_mode))
                            == FileType::BlockDevice
                        && observed.stx_rdev_major == self.identity.device_major
                        && observed.stx_rdev_minor == self.identity.device_minor,
                    "storage_native_block_device_mismatch"
                );
                let named = File::from(rustix::fs::open(
                    ROOT,
                    rustix::fs::OFlags::RDONLY
                        | rustix::fs::OFlags::DIRECTORY
                        | rustix::fs::OFlags::CLOEXEC
                        | rustix::fs::OFlags::NOFOLLOW,
                    rustix::fs::Mode::empty(),
                )?);
                ensure!(
                    directory_identity(&named)? == self.identity,
                    "storage_native_anchor_path_changed"
                );
                let current = open_device(&self.device_name, &mut reader.acquisition)?;
                let current = rustix::fs::statx(current, "", AtFlags::EMPTY_PATH, flags)?;
                ensure!(
                    current.stx_mask & flags.bits() == flags.bits()
                        && current.stx_ino == observed.stx_ino
                        && current.stx_mnt_id == observed.stx_mnt_id
                        && current.stx_rdev_major == observed.stx_rdev_major
                        && current.stx_rdev_minor == observed.stx_rdev_minor,
                    "storage_native_device_path_changed"
                );
                let mounts = read_fixed(
                    "/proc/thread-self/mountinfo",
                    65_536,
                    &mut reader.acquisition,
                )?;
                mount(
                    &mounts,
                    self.identity.mount,
                    self.identity.device_major,
                    self.identity.device_minor,
                )?;
                reader.check()
            }
        });
        if result.is_err() {
            self.admission = VolumeAdmission::Refused;
            reader.acquisition.refuse();
        }
        result
    }
}

impl NativeVolumeResources {
    fn check_durability_profile(&mut self, reader: &mut ProviderReader<'_>) -> Result<()> {
        let result = (|| {
            self.check_current(reader)?;
            // Repeat the authenticated selected disk/attachment join within
            // this SAME original phase, before accepting the provider contract.
            ensure!(
                reader.observe_provider()? == self.device_name,
                "storage_durability_attachment_changed"
            );
            #[cfg(not(target_os = "linux"))]
            anyhow::bail!("storage_native_platform_unsupported");
            #[cfg(target_os = "linux")]
            {
                let uevent = read_fixed(
                    &format!(
                        "/sys/dev/block/{}:{}/uevent",
                        self.identity.device_major, self.identity.device_minor
                    ),
                    4096,
                    &mut reader.acquisition,
                )?;
                let device = kernel_block_name(
                    &uevent,
                    self.identity.device_major,
                    self.identity.device_minor,
                )?;
                // ext4_seq_options_show uses nodefs=1 here: unlike mountinfo,
                // it prints the live data mode and barrier choice explicitly.
                let options = read_fixed(
                    &format!("/proc/fs/ext4/{device}/options"),
                    8192,
                    &mut reader.acquisition,
                )?;
                ext4_durability_options(&options)?;
                let mut superblock = [0_u8; 1024];
                let mut offset = 0;
                while offset < superblock.len() {
                    reader.acquisition.remaining()?;
                    let read = rustix::io::pread(
                        &self.block,
                        &mut superblock[offset..],
                        (1024 + offset) as u64,
                    )?;
                    ensure!(
                        read > 0 && read <= superblock.len() - offset,
                        "storage_durability_superblock_read_progress"
                    );
                    offset += read;
                    reader.acquisition.remaining()?;
                }
                ext4_internal_journal(&superblock)?;
                self.check_current(reader)
            }
        })();
        if result.is_err() {
            self.admission = VolumeAdmission::Refused;
            reader.acquisition.refuse();
        } else {
            self.admission = VolumeAdmission::Admitted;
        }
        result
    }
}

// All parsers below validate DATA only. Native ownership comes exclusively from
// the retained block/directory FDs and role/provider checks around actual reads.
fn kernel_block_name(bytes: &[u8], major: u32, minor: u32) -> Result<String> {
    let fields = kernel_lines(bytes, 4096)?;
    ensure!(
        fields.get("MAJOR").copied() == Some(major.to_string().as_str())
            && fields.get("MINOR").copied() == Some(minor.to_string().as_str())
            && fields.get("DEVTYPE").copied() == Some("disk"),
        "storage_durability_kernel_device_identity"
    );
    let name = fields
        .get("DEVNAME")
        .context("storage_durability_kernel_device_name")?;
    ensure!(
        !name.is_empty()
            && name.len() <= 63
            && name
                .bytes()
                .all(|v| v.is_ascii_alphanumeric() || matches!(v, b'-' | b'_')),
        "storage_durability_kernel_device_component"
    );
    Ok((*name).to_owned())
}

fn kernel_lines(bytes: &[u8], limit: usize) -> Result<std::collections::BTreeMap<&str, &str>> {
    ensure!(
        !bytes.is_empty() && bytes.len() <= limit && bytes.ends_with(b"\n"),
        "storage_durability_kernel_snapshot_bound"
    );
    let text = std::str::from_utf8(bytes)?;
    let mut fields = std::collections::BTreeMap::new();
    for line in text.lines() {
        ensure!(
            !line.is_empty() && line.len() <= 512 && line.bytes().all(|v| v.is_ascii_graphic()),
            "storage_durability_kernel_line"
        );
        let (key, value) = line.split_once('=').unwrap_or((line, ""));
        ensure!(
            !key.is_empty() && fields.len() < 128 && fields.insert(key, value).is_none(),
            "storage_durability_kernel_duplicate_or_bound"
        );
    }
    Ok(fields)
}

fn ext4_durability_options(bytes: &[u8]) -> Result<()> {
    let fields = kernel_lines(bytes, 8192)?;
    ensure!(
        fields.get("rw") == Some(&"")
            && !fields.contains_key("ro")
            && fields.get("data") == Some(&"ordered")
            && fields
                .get("barrier")
                .is_some_and(|v| matches!(*v, "" | "1"))
            && fields.get("dax").is_none_or(|v| *v == "never")
            && ![
                "nobarrier",
                "noload",
                "norecovery",
                "journal_dev",
                "journal_path",
                "journal_async_commit",
                "abort",
                "sb"
            ]
            .iter()
            .any(|v| fields.contains_key(*v)),
        "storage_durability_ext4_options"
    );
    Ok(())
}

fn ext4_internal_journal(bytes: &[u8]) -> Result<()> {
    ensure!(bytes.len() == 1024, "storage_durability_superblock_bound");
    let word = |offset| {
        u32::from_le_bytes(
            bytes[offset..offset + 4]
                .try_into()
                .expect("fixed superblock offsets"),
        )
    };
    ensure!(
        u16::from_le_bytes(bytes[0x38..0x3a].try_into()?) == 0xef53
            && u16::from_le_bytes(bytes[0x3a..0x3c].try_into()?) & 2 == 0
            && word(0x5c) & 4 != 0
            && word(0x60) & 8 == 0
            && word(0xe0) != 0
            && word(0xe4) == 0,
        "storage_durability_internal_journal_required"
    );
    Ok(())
}

impl NativeVolumeContinuity {
    /// Owed same-owner post on actual captured inputs before a stage has moved
    /// into PendingCurrentVolume. No reader, file grant or child is invented.
    pub(super) fn post_retained_input_owner(
        &mut self,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<()> {
        let posted =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.owner.check(stage)));
        if !matches!(&posted, Ok(Ok(()))) {
            self.refuse_retained_inputs();
            stage.refuse();
        }
        match posted {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }

    pub(super) fn refuse_retained_inputs(&mut self) {
        self.resources.admission = VolumeAdmission::Refused;
        self.profile_file.valid.set(false);
    }

    pub(super) fn begin_authenticated<'volume, 'role>(
        &'volume mut self,
        mut stage: EnrolledRoleStage<'role>,
        authentication: ProviderEpochReads,
        trace: &BootstrapTiming,
    ) -> Result<CurrentVolumePhase<'volume, 'role>> {
        let guard = authentication.arm_refusal()?;
        let result = (|| {
            stage.require_purpose(StagePurpose::StorageBootstrap)?;
            ensure!(
                self.resources.admission != VolumeAdmission::Refused,
                "storage_native_volume_refused"
            );
            self.owner.check(&mut stage)?;
            ProviderReader::acquire_authenticated(
                stage,
                &self.policy,
                &self.store,
                trace.timings(),
                authentication,
                trace.clone(),
                StagePurpose::StorageBootstrap,
            )
        })();
        let phase = self.finish_begin(result)?;
        guard.complete()?;
        Ok(phase)
    }

    pub(super) fn retain_current<'volume, 'role>(
        &'volume mut self,
        stage: EnrolledRoleStage<'role>,
    ) -> PendingCurrentVolume<'volume, 'role> {
        // Split the ACTUAL external owner, never parts supplied by a caller.
        // Stage is installed before any fallible admission/purpose/owner work.
        let Self {
            resources,
            owner,
            policy,
            store,
            profile,
            profile_file,
        } = self;
        PendingCurrentVolume {
            resources: Some(resources),
            owner: Some(owner),
            policy,
            store,
            profile,
            admitted_profile: profile_file,
            request: PendingProviderRequest::new(stage),
            phase: None,
            state: ProviderRequestState::Fresh,
            counter_entry_spent: false,
        }
    }

    pub(super) fn begin_initial<'volume, 'role>(
        &'volume mut self,
        stage: EnrolledRoleStage<'role>,
    ) -> Result<CurrentVolumePhase<'volume, 'role>> {
        self.begin_phase(stage, StagePurpose::CurrentRole)
    }

    pub(super) fn begin_first_holder<'volume, 'role>(
        &'volume mut self,
        stage: EnrolledRoleStage<'role>,
    ) -> Result<CurrentVolumePhase<'volume, 'role>> {
        self.begin_phase(stage, StagePurpose::InitialFirstHolder)
    }

    fn begin_phase<'volume, 'role>(
        &'volume mut self,
        mut stage: EnrolledRoleStage<'role>,
        purpose: StagePurpose,
    ) -> Result<CurrentVolumePhase<'volume, 'role>> {
        let result = (|| {
            stage.require_purpose(purpose)?;
            ensure!(
                self.resources.admission != VolumeAdmission::Refused,
                "storage_native_volume_refused"
            );
            self.owner.check(&mut stage)?;
            ProviderReader::acquire(
                stage,
                &self.policy,
                &self.store,
                Timings::disabled(),
                purpose,
            )
        })();
        self.finish_begin(result)
    }

    fn finish_begin<'volume, 'role>(
        &'volume mut self,
        result: Result<ProviderReader<'role>>,
    ) -> Result<CurrentVolumePhase<'volume, 'role>> {
        let result = result.and_then(|mut reader| {
            self.profile_file.check(&mut reader.acquisition)?;
            ensure!(
                reader.profile_file.identity == self.profile_file.identity,
                "storage_native_profile_owner_changed"
            );
            ensure!(
                reader.profile == self.profile,
                "storage_native_profile_changed"
            );
            // The reply is read again inside this fresh original bounded phase;
            // a previous successful attachment observation is never authority.
            ensure!(
                reader.observe_provider()? == self.resources.device_name,
                "storage_native_device_selection_changed"
            );
            self.resources.check_current(&mut reader)?;
            self.owner.check(&mut reader.stage)?;
            Ok(reader)
        });
        match result {
            Ok(reader) => Ok(CurrentVolumePhase {
                resources: &mut self.resources,
                reader,
                owner: CurrentVolumeOwner {
                    binding: CurrentVolumeOwnerBinding::Initial,
                },
            }),
            Err(error) => {
                self.resources.admission = VolumeAdmission::Refused;
                Err(error)
            }
        }
    }
}

impl CurrentVolumePhase<'_, '_> {
    /// Owed post through this actual retained stage, including partial failure.
    /// No file/disposition precheck, stage getter or replacement owner is used.
    pub(super) fn post_scheduled_backup_source(
        &mut self,
        source_post: &mut crate::security_epoch::bootstrap::ScheduledBackupSourcePostLoan<
            '_,
            '_,
            '_,
            '_,
        >,
    ) -> Result<()> {
        let posted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            source_post.post(&mut self.reader.stage)
        }));
        if !matches!(&posted, Ok(Ok(()))) {
            source_post.refuse();
            self.refuse();
        }
        match posted {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }

    pub(super) fn post_controller_peer(
        &mut self,
        peer: &mut crate::security_epoch::native_enrollment::ControllerHolderPeerContinuity,
    ) -> Result<()> {
        let posted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            peer.check_retained_identity(&mut self.reader.stage)
        }));
        if !matches!(&posted, Ok(Ok(()))) {
            peer.refuse();
            self.refuse();
        }
        match posted {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }

    pub(super) fn post_counter(&mut self, counter: &mut PendingCounterRequest<'_>) -> Result<()> {
        let posted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            counter.post_retained(&mut self.reader.stage)
        }));
        if !matches!(&posted, Ok(Ok(()))) {
            counter.refuse();
            self.refuse();
        }
        match posted {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result,
        }
    }

    /// The same actual owner and stage, even after file/disposition failure.
    /// Do not precheck resources, file or continuation before this owed post.
    /// Initial/cold construction cannot satisfy this retained-only operation.
    pub(super) fn post_retained_owner(&mut self) -> Result<()> {
        let requested = (|| {
            let CurrentVolumeOwnerBinding::Retained(owner) = &mut self.owner.binding else {
                anyhow::bail!("storage_native_retained_owner_required");
            };
            owner.check(&mut self.reader.stage)
        })();
        if requested.is_err() {
            self.refuse();
        }
        requested
    }

    pub(super) fn refuse(&mut self) {
        self.resources.admission = VolumeAdmission::Refused;
        self.reader.stage.refuse();
        self.reader.acquisition.refuse();
        self.reader.profile_file.valid.set(false);
    }

    pub(super) fn check_authenticated_reads(&mut self, reads: &ControllerEpochReads) -> Result<()> {
        self.reader.check()?;
        ensure!(
            matches!(&self.reader.authentication, ProviderAuthentication::Retained(provider) if provider.matches(reads)),
            "epoch_writer_provider_authentication_changed"
        );
        Ok(())
    }

    /// Observe the live selected filesystem contract, not omitted mountinfo
    /// defaults or desired fsType. This grants no standalone P3 permission.
    pub(super) fn check_durability_profile(&mut self) -> Result<()> {
        if matches!(
            self.reader.authentication,
            ProviderAuthentication::ConnectionRequest
        ) {
            self.resources.admission = VolumeAdmission::Refused;
            self.reader.acquisition.refuse();
            anyhow::bail!("storage_durability_requires_initial_admission");
        }
        self.resources.check_durability_profile(&mut self.reader)
    }

    pub(super) fn check_directory(
        &mut self,
        directory: &File,
        identity: &DirectoryIdentity,
    ) -> Result<()> {
        self.resources
            .check_directory(&mut self.reader, directory, identity)
    }

    // Only the owning fixed file operation uses this interval. No stage, native
    // descriptor or reusable permission is exposed to the application.
    pub(super) fn acquisition(&mut self) -> &mut NativeAcquisition {
        &mut self.reader.acquisition
    }
}

impl<'role> CurrentVolumePhase<'_, 'role> {
    /// Permanently close the actual old volume before moving its OWNED stage
    /// through the fixed native retirement. This is a native role borrow only:
    /// no volume, file, epoch, writer or installed-ACK permission is returned.
    pub(super) fn retire_restore_native(
        mut self,
    ) -> Result<crate::security_epoch::native_enrollment::RetainedControllerNative<'role>> {
        let checked = self.resources.check_current(&mut self.reader);
        self.resources.admission = VolumeAdmission::Refused;
        if checked.is_err() {
            self.reader.acquisition.refuse();
        }
        checked?;
        self.reader.stage.retire_controller_native()
    }

    /// Authentication DATA uses the actual owned stage without recursively
    /// acquiring file/P3 admission merely to borrow that stage. The facade must
    /// be the SAME state retained by this phase's provider, not a same-policy
    /// replacement. This grants no physical-file or provider permission.
    pub(super) fn check_authentication(&mut self, reads: &mut ControllerEpochReads) -> Result<()> {
        let result = (|| {
            ensure!(
                self.resources.admission != VolumeAdmission::Refused,
                "storage_native_volume_refused"
            );
            self.reader.acquisition.require_storage_bootstrap()?;
            let ProviderAuthentication::Retained(provider) = &self.reader.authentication else {
                anyhow::bail!("storage_provider_authenticated_purpose_required");
            };
            ensure!(
                provider.matches(reads),
                "storage_original_authentication_changed"
            );
            reads.check_stage(
                &mut self.reader.stage,
                &self.reader.policy,
                &self.reader.store,
            )?;
            self.reader.acquisition.remaining()?;
            Ok(())
        })();
        if result.is_err() {
            self.resources.admission = VolumeAdmission::Refused;
            self.reader.acquisition.refuse();
            if let ProviderAuthentication::Retained(provider) = &mut self.reader.authentication {
                provider.refuse();
            }
            reads.refuse();
        }
        result
    }

    pub(super) fn controller_stage(&mut self) -> Result<&mut EnrolledRoleStage<'role>> {
        self.reader.check()?;
        self.reader.acquisition.remaining()?;
        Ok(&mut self.reader.stage)
    }

    /// Only the owning current file phase calls this immediately after its
    /// complete file/directory check, whose final step checked this reader.
    /// No I/O or ownership transfer may intervene. This is the same lexical
    /// stage borrow, not cached authentication, P3 permission or a new clock.
    pub(super) fn controller_stage_after_file_check(
        &mut self,
    ) -> Result<&mut EnrolledRoleStage<'role>> {
        ensure!(
            self.resources.admission != VolumeAdmission::Refused,
            "storage_native_volume_refused"
        );
        self.reader.acquisition.remaining()?;
        Ok(&mut self.reader.stage)
    }
}

#[cfg(target_os = "linux")]
fn open_device(device: &str, acquisition: &mut NativeAcquisition) -> Result<File> {
    // device is taken only from the exact authenticated selected attachment,
    // validated before it can become a path component.
    ensure!(
        !device.is_empty()
            && device.len() <= 253
            && device
                .bytes()
                .all(|v| v.is_ascii_alphanumeric() || v == b'-'),
        "storage_native_device_name"
    );
    acquisition.remaining()?;
    let root = rustix::fs::open(
        "/dev",
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::DIRECTORY
            | rustix::fs::OFlags::CLOEXEC
            | rustix::fs::OFlags::NOFOLLOW,
        rustix::fs::Mode::empty(),
    )?;
    let file = File::from(rustix::fs::openat2(
        root,
        format!("disk/by-id/google-{device}"),
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NONBLOCK | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
        rustix::fs::ResolveFlags::BENEATH | rustix::fs::ResolveFlags::NO_MAGICLINKS,
    )?);
    acquisition.remaining()?;
    Ok(file)
}

fn mount(bytes: &[u8], expected: u64, major: u32, minor: u32) -> Result<()> {
    let text = std::str::from_utf8(bytes)?;
    ensure!(
        text.ends_with('\n') && text.lines().count() <= 512,
        "storage_native_mount_snapshot_bound"
    );
    let mut found = false;
    for line in text.lines() {
        let fields = line.split_ascii_whitespace().collect::<Vec<_>>();
        ensure!(fields.len() <= 64, "storage_native_mount_entry_bound");
        let id = fields
            .first()
            .context("storage_native_mount_entry")?
            .parse::<u64>()?;
        if id != expected {
            continue;
        }
        ensure!(!found, "storage_native_mount_ambiguous");
        found = true;
        let separator = fields
            .iter()
            .position(|value| *value == "-")
            .context("storage_native_mount_separator")?;
        ensure!(
            separator >= 6
                && fields.len() == separator + 4
                && fields[2] == format!("{major}:{minor}")
                && fields[3] == "/"
                && fields[4] == ROOT
                && fields[5].split(',').any(|v| v == "rw")
                && !fields[5].split(',').any(|v| v == "ro")
                && !fields[6..separator].iter().any(|v| v.starts_with("shared:")
                    || v.starts_with("master:")
                    || v.starts_with("propagate_from:"))
                && fields[separator + 1] == "ext4"
                && fields[separator + 3].split(',').any(|v| v == "rw")
                && !fields[separator + 3].split(',').any(|v| v == "ro"),
            "storage_native_mount_binding"
        );
    }
    ensure!(found, "storage_native_mount_missing");
    Ok(())
}

/// The actual root remains owned from BEFORE the first staging effect through
/// the consuming writer. No path, descriptor or native-stage getter is exposed.
/// The fixed loan facade must bind its Fenced target internally and retain this
/// with the SAME loan; this physical owner cannot authorize restore by itself.
pub(in crate::security_epoch) struct RestoreCreatorRoot {
    volume: File,
    directory: File,
    volume_identity: DirectoryIdentity,
    directory_identity: DirectoryIdentity,
    original: NativeAcquisition,
    previous: NativeOriginalRefusal,
    owner: SameEnrolledOwner,
    policy: InitialBootstrapPolicy,
    store: EpochStore,
}

struct RestoreRootCurrentAttempt<'root, 'stage, 'role> {
    root: &'root mut RestoreCreatorRoot,
    stage: &'stage mut EnrolledRoleStage<'role>,
    current: Option<NativeAcquisition>,
    completed: bool,
}

impl Drop for RestoreRootCurrentAttempt<'_, '_, '_> {
    fn drop(&mut self) {
        if !self.completed {
            // Negative roots are usable during unwind, without observing the
            // retired interval. Both actual connection and request stay dead.
            self.stage.refuse_serving();
            self.root.previous.refuse();
            self.root.original.refuse();
            if let Some(current) = &mut self.current {
                current.refuse();
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn restore_pin_directory(parent: &File) -> Result<File> {
    Ok(File::from(rustix::fs::openat(
        parent,
        PRIVATE_DIRECTORY,
        rustix::fs::OFlags::PATH
            | rustix::fs::OFlags::DIRECTORY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )?))
}

#[cfg(not(target_os = "linux"))]
fn restore_pin_directory(_parent: &File) -> Result<File> {
    anyhow::bail!("restore_writer_native_root_required")
}

#[cfg(target_os = "linux")]
fn restore_private_directory(file: &File) -> Result<DirectoryIdentity> {
    use std::os::unix::fs::MetadataExt;
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_dir()
            && metadata.uid() == rustix::process::geteuid().as_raw()
            && metadata.mode() & 0o7777 == 0o700,
        "restore_writer_root_profile"
    );
    directory_identity(file)
}

#[cfg(not(target_os = "linux"))]
fn restore_private_directory(_file: &File) -> Result<DirectoryIdentity> {
    anyhow::bail!("restore_writer_native_root_required")
}

impl CurrentVolumePhase<'_, '_> {
    /// Called only by the fixed retained restore-loan facade. The input file is
    /// checked against the actually retained native volume; it is never promoted
    /// merely because it has a path, matching mode or caller-supplied identity.
    pub(in crate::security_epoch::storage_authority) fn admit_restore_creator_root(
        &mut self,
        held_root: &File,
        anchor: &DirectoryIdentity,
    ) -> Result<RestoreCreatorRoot> {
        let result = (|| {
            self.reader
                .stage
                .require_purpose(StagePurpose::CurrentRole)?;
            self.check_directory(held_root, anchor)?;
            ensure!(
                matches!(
                    self.reader.authentication,
                    ProviderAuthentication::ConnectionRequest
                ),
                "restore_writer_current_volume_required"
            );
            // Acquire and qualify on the actual current original. Meet the
            // retained post-peer ceiling BEFORE any credential/provider IO.
            let mut current = self
                .reader
                .stage
                .narrow_io_acquisition(self.reader.store.max_lease_seconds)?;
            current.exchange_current_views(&mut self.reader.acquisition)?;
            let material = self.reader.acquire_material()?;
            self.reader.authentication = ProviderAuthentication::Acquired(Box::new(material));
            self.check_durability_profile()?;
            self.check_directory(held_root, anchor)?;
            let mut original = self
                .reader
                .stage
                .narrow_io_acquisition(self.reader.store.max_lease_seconds)?;
            original.exchange_current_views(&mut self.reader.acquisition)?;
            let volume = self.resources.directory.try_clone()?;
            let volume_identity = directory_identity(&volume)?;
            let directory = restore_pin_directory(&volume)?;
            let directory_identity = restore_private_directory(&directory)?;
            ensure!(
                directory_identity == *anchor
                    && restore_private_directory(held_root)? == directory_identity,
                "restore_writer_wrong_native_root"
            );
            let mut root = RestoreCreatorRoot {
                volume,
                directory,
                volume_identity,
                directory_identity,
                previous: original.retained_refusal(),
                original,
                owner: self.reader.stage.capture_same_owner()?,
                policy: self.reader.policy.clone(),
                store: self.reader.store.clone(),
            };
            root.check(held_root)?;
            // Physical admission does not retain provider-call authority for
            // later local units. The SAME actual role/volume remains in the loan.
            self.reader.authentication = ProviderAuthentication::ConnectionRequest;
            self.check_directory(held_root, anchor)?;
            Ok(root)
        })();
        if result.is_err() {
            self.resources.admission = VolumeAdmission::Refused;
            self.reader.acquisition.refuse();
        }
        result
    }
}

impl RestoreCreatorRoot {
    /// Physical comparison under the actual fresh Controller request only.
    /// The original retained during restore is negative identity, never a
    /// sampled/renewed clock. This returns no Current, descriptor or witness.
    pub(in crate::security_epoch) fn check_current(
        &mut self,
        held_root: &File,
        stage: &mut EnrolledRoleStage<'_>,
    ) -> Result<()> {
        let mut attempt = RestoreRootCurrentAttempt {
            root: self,
            stage,
            current: None,
            completed: false,
        };
        let requested: Result<()> = (|| {
            attempt
                .root
                .previous
                .require_same(&attempt.root.original.retained_refusal())?;
            attempt.stage.check_current_selection(
                &attempt.root.policy,
                &attempt.root.store,
                NativeRole::EpochController,
            )?;
            attempt.root.owner.check(attempt.stage)?;
            attempt.current = Some(
                attempt
                    .stage
                    .narrow_io_acquisition(attempt.root.store.max_lease_seconds)?,
            );
            let current = attempt
                .current
                .as_mut()
                .context("restore_root_current_missing")?;
            current.remaining()?;
            ensure!(
                directory_identity(&attempt.root.volume)? == attempt.root.volume_identity
                    && restore_private_directory(&attempt.root.directory)?
                        == attempt.root.directory_identity
                    && restore_private_directory(held_root)? == attempt.root.directory_identity,
                "restore_writer_root_changed"
            );
            let named = restore_pin_directory(&attempt.root.volume)?;
            ensure!(
                restore_private_directory(&named)? == attempt.root.directory_identity,
                "restore_writer_named_root_changed"
            );
            current.remaining()?;
            Ok(())
        })();
        // Every native post is evaluated even after descriptor, path or primary
        // failure. The child meets its actual shorter bound back into this SAME
        // saved request; no scalar deadline or replacement acquisition is used.
        let native_post = attempt.root.owner.check(attempt.stage);
        let selected_post = attempt.stage.check_current_selection(
            &attempt.root.policy,
            &attempt.root.store,
            NativeRole::EpochController,
        );
        let view_post = match &mut attempt.current {
            Some(current) => attempt
                .root
                .owner
                .meet_current_read_view(attempt.stage, current),
            None => Err(anyhow::anyhow!("restore_root_current_missing")),
        };
        requested?;
        native_post?;
        selected_post?;
        view_post?;
        attempt.completed = true;
        Ok(())
    }

    /// Check the staging State's held file as INPUT; no root/FD can escape.
    /// The consuming Parent must also check its actual retained loan before
    /// every effect. These physical checks alone are not current authority.
    pub(in crate::security_epoch) fn check(&mut self, held_root: &File) -> Result<()> {
        let result = (|| {
            self.original.remaining()?;
            ensure!(
                directory_identity(&self.volume)? == self.volume_identity
                    && restore_private_directory(&self.directory)? == self.directory_identity
                    && restore_private_directory(held_root)? == self.directory_identity,
                "restore_writer_root_changed"
            );
            let named = restore_pin_directory(&self.volume)?;
            ensure!(
                restore_private_directory(&named)? == self.directory_identity,
                "restore_writer_named_root_changed"
            );
            self.original.remaining()?;
            Ok(())
        })();
        if result.is_err() {
            self.original.refuse();
        }
        result
    }
}

impl Drop for RestoreCreatorRoot {
    fn drop(&mut self) {
        // Losing this actual physical owner cannot leave its old action usable.
        // It must move with the loan through the eventual writer handoff.
        self.original.refuse();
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
            let _ = <RestoreRootCurrentAttempt<'static, 'static, 'static> as Ambiguous<_>>::check;
            let _ = <ProfileFile as Ambiguous<_>>::check;
            let _ = <PendingProfileBorrow as Ambiguous<_>>::check;
            let _ = <ProfileBorrowFailure as Ambiguous<_>>::check;
            let _ = <CurrentVolumeOwner<'static> as Ambiguous<_>>::check;
            let _ = <PendingProviderRequest<'static> as Ambiguous<_>>::check;
            let _ = <PendingCurrentVolume<'static, 'static> as Ambiguous<_>>::check;
        }};
    }
    assert_not_impl!(Clone);
    assert_not_impl!(Default);
    assert_not_impl!(std::fmt::Debug);
    assert_not_impl!(Send);
    assert_not_impl!(Sync);
    assert_not_impl!(serde::Serialize);
    assert_not_impl!(serde::Deserialize<'static>);
};

#[cfg(test)]
#[path = "native_volume/restore_writer/tests.rs"]
mod restore_writer_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn physical_admission_capture(source: &str) -> bool {
        fn path(expression: &syn::Expr, names: &[&str]) -> bool {
            matches!(expression,syn::Expr::Path(p)
                if p.path.segments.iter().map(|s|s.ident.to_string()).collect::<Vec<_>>()==names)
        }
        let file = syn::parse_file(source).unwrap();
        let Some(body) = file.items.iter().find_map(|item| {
            let syn::Item::Impl(item) = item else {
                return None;
            };
            if !matches!(&*item.self_ty,syn::Type::Path(p)
                if p.path.segments.last().is_some_and(|s|s.ident=="ProviderReader"))
            {
                return None;
            }
            item.items.iter().find_map(|item| match item {
                syn::ImplItem::Fn(function) if function.sig.ident == "observe_provider_inner" => {
                    Some(&function.block)
                }
                _ => None,
            })
        }) else {
            return false;
        };
        if body.stmts.len() != 4 {
            return false;
        }
        let started = matches!(&body.stmts[0],syn::Stmt::Local(local)
            if matches!(&local.pat,syn::Pat::Ident(p) if p.ident=="work")
            && local.init.as_ref().is_some_and(|init| matches!(&*init.expr,syn::Expr::Call(call)
                if path(&call.func,&["admission_work","begin"]) && call.args.len()==1
                && path(&call.args[0],&["Work","PhysicalAdmission"]))));
        let captured = matches!(&body.stmts[1],syn::Stmt::Local(local)
            if matches!(&local.pat,syn::Pat::Ident(p) if p.ident=="result")
            && local.init.as_ref().is_some_and(|init| matches!(&*init.expr,syn::Expr::Call(call)
                if call.args.is_empty() && matches!(&*call.func,syn::Expr::Paren(p)
                    if matches!(&*p.expr,syn::Expr::Closure(c) if matches!(&*c.body,syn::Expr::Block(_)))))));
        let finished = matches!(&body.stmts[2],syn::Stmt::Expr(syn::Expr::MethodCall(call),Some(_))
            if call.method=="finish" && path(&call.receiver,&["work"]) && call.args.len()==1
            && matches!(&call.args[0],syn::Expr::MethodCall(ok)
                if ok.method=="is_ok" && ok.args.is_empty() && path(&ok.receiver,&["result"])));
        started
            && captured
            && finished
            && matches!(&body.stmts[3],syn::Stmt::Expr(value,None) if path(value,&["result"]))
    }

    #[test]
    fn storage_admission_counts_full_physical_validation_even_on_refusal() {
        let source = include_str!("native_volume.rs");
        assert!(physical_admission_capture(source));
        for (before, after) in [
            (
                "admission_work::begin(Work::PhysicalAdmission)",
                "admission_work::begin(Work::PhysicalProfile)",
            ),
            ("work.finish(result.is_ok());", "work.finish(true);"),
            (
                "let mut work = admission_work::begin(Work::PhysicalAdmission);",
                "let mut work = if false { admission_work::begin(Work::PhysicalAdmission) } else { unrelated };",
            ),
        ] {
            let changed = source.replacen(before, after, 1);
            assert_ne!(source, changed);
            assert!(!physical_admission_capture(&changed));
        }
    }

    #[test]
    fn storage_request_profile_requires_initial_operator_ownership_and_read_only_mode() {
        // Metadata predicate DATA only: no descriptor or native owner is made.
        let selected = ProfileFileIdentity {
            device_major: 1,
            device_minor: 2,
            inode: 3,
            mount: 4,
            mode: 0o100444,
            uid: 0,
            gid: 10001,
            size: 10,
            modified: (1, 0),
            changed: (1, 0),
        };
        selected.require_operator_file().unwrap();
        for (uid, mode) in [
            (10001, 0o100444),
            (0, 0o100644),
            (0, 0o100664),
            (0, 0o100555),
            (0, 0o104444),
        ] {
            let changed = ProfileFileIdentity {
                uid,
                mode,
                ..selected.clone()
            };
            assert!(
                changed.require_operator_file().is_err(),
                "uid={uid}, mode={mode:o}"
            );
        }
    }

    #[cfg(target_os = "linux")]
    fn profile_file_fixture() -> Result<(tempfile::NamedTempFile, ProfileFile)> {
        // Real file-adapter conformance only. Public fixture bytes do not
        // construct a native stage, volume, initial holder or writer.
        let mut named = tempfile::NamedTempFile::new()?;
        std::io::Write::write_all(named.as_file_mut(), b"public profile fixture")?;
        let file = named.reopen()?;
        let identity = profile_file_identity(&file)?;
        Ok((
            named,
            ProfileFile {
                file,
                identity,
                valid: Rc::new(Cell::new(true)),
            },
        ))
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn storage_request_profile_replacement_refuses_the_retained_handle_permanently() -> Result<()> {
        let (named, mut retained) = profile_file_fixture()?;
        retained.check_named(&named.reopen()?)?;
        let (foreign, _) = profile_file_fixture()?;
        assert!(retained.check_named(&foreign.reopen()?).is_err());
        assert!(retained.check_named(&named.reopen()?).is_err());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn storage_request_profile_truncation_mode_and_unlink_refuse_before_reuse() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        for change in 0..3 {
            let (named, mut retained) = profile_file_fixture()?;
            let opened = named.reopen()?;
            let permissions = named.as_file().metadata()?.permissions();
            match change {
                0 => named.as_file().set_len(0)?,
                1 => named
                    .as_file()
                    .set_permissions(std::fs::Permissions::from_mode(0o644))?,
                _ => std::fs::remove_file(named.path())?,
            }
            assert!(retained.check_named(&opened).is_err());
            // Even restoring metadata cannot clear this actual adapter's
            // failed handle. A caller cannot catch refusal and adopt it.
            if change == 0 {
                named.as_file().set_len(retained.identity.size)?;
            }
            if change == 1 {
                named.as_file().set_permissions(permissions)?;
            }
            assert!(retained.check_named(&opened).is_err());
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn storage_request_profile_same_length_mutation_refuses_metadata_drift() -> Result<()> {
        let (named, mut retained) = profile_file_fixture()?;
        let before = profile_file_identity(&retained.file)?;
        assert_eq!(rustix::io::pwrite(named.as_file(), b"P", 0)?, 1);
        named.as_file().set_times(
            std::fs::FileTimes::new()
                .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1)),
        )?;
        let after = profile_file_identity(&retained.file)?;
        assert_eq!(
            (after.inode, after.mount, after.size),
            (before.inode, before.mount, before.size)
        );
        assert!(after != before);
        assert!(retained.check_named(&named.reopen()?).is_err());
        // Metadata joins are not a fresh content proof. The approved profile
        // delegates ongoing integrity to admitted services, but visible drift
        // still refuses even when the same inode and length remain.
        Ok(())
    }

    fn retained_method(source: &str, owner: &str, method: &str) -> Option<syn::Block> {
        let file = syn::parse_file(source).ok()?;
        file.items.into_iter().find_map(|item| {
            let syn::Item::Impl(implementation) = item else {
                return None;
            };
            if !matches!(&*implementation.self_ty, syn::Type::Path(path)
                if path.path.segments.last().is_some_and(|part| part.ident == owner))
            {
                return None;
            }
            implementation
                .items
                .into_iter()
                .find_map(|item| match item {
                    syn::ImplItem::Fn(function) if function.sig.ident == method => {
                        Some(function.block)
                    }
                    _ => None,
                })
        })
    }

    fn retained_local<'a>(statement: &'a syn::Stmt, name: &str) -> Option<&'a syn::Expr> {
        let syn::Stmt::Local(local) = statement else {
            return None;
        };
        if !matches!(&local.pat, syn::Pat::Ident(binding) if binding.ident == name) {
            return None;
        }
        Some(&local.init.as_ref()?.expr)
    }

    fn retained_capture<'a>(method: &'a syn::Block, name: &str) -> Option<&'a syn::Block> {
        let expression = method
            .stmts
            .iter()
            .find_map(|statement| retained_local(statement, name))?;
        let syn::Expr::Call(catch) = expression else {
            return None;
        };
        if !matches!(&*catch.func, syn::Expr::Path(path) if path.path.segments.iter()
            .map(|part| part.ident.to_string()).collect::<Vec<_>>() == ["std", "panic", "catch_unwind"])
            || catch.args.len() != 1
        {
            return None;
        }
        let syn::Expr::Call(wrapper) = &catch.args[0] else {
            return None;
        };
        if !matches!(&*wrapper.func, syn::Expr::Path(path) if path.path.segments.iter()
            .map(|part| part.ident.to_string()).collect::<Vec<_>>() == ["std", "panic", "AssertUnwindSafe"])
            || wrapper.args.len() != 1
        {
            return None;
        }
        let syn::Expr::Closure(closure) = &wrapper.args[0] else {
            return None;
        };
        let syn::Expr::Block(block) = &*closure.body else {
            return None;
        };
        Some(&block.block)
    }

    fn retained_mutated_method(
        source: &str,
        owner: &str,
        method: &str,
        update: impl FnOnce(&mut syn::Block),
    ) -> String {
        use quote::ToTokens;
        let mut file = syn::parse_file(source).unwrap();
        let mut update = Some(update);
        let mut count = 0;
        for item in &mut file.items {
            let syn::Item::Impl(implementation) = item else {
                continue;
            };
            if !matches!(&*implementation.self_ty, syn::Type::Path(path)
                if path.path.segments.last().is_some_and(|part| part.ident == owner))
            {
                continue;
            }
            for item in &mut implementation.items {
                let syn::ImplItem::Fn(function) = item else {
                    continue;
                };
                if function.sig.ident == method {
                    update.take().expect("one selected actual method")(&mut function.block);
                    count += 1;
                }
            }
        }
        assert_eq!(count, 1);
        file.to_token_stream().to_string()
    }

    fn retained_mutated_capture(
        source: &str,
        owner: &str,
        name: &str,
        update: impl FnOnce(&mut syn::Block),
    ) -> String {
        retained_mutated_method(source, owner, "prepare", |method| {
            let mut update = Some(update);
            let mut count = 0;
            for statement in &mut method.stmts {
                let syn::Stmt::Local(local) = statement else {
                    continue;
                };
                if !matches!(&local.pat, syn::Pat::Ident(binding) if binding.ident == name) {
                    continue;
                }
                let syn::Expr::Call(catch) = &mut *local.init.as_mut().unwrap().expr else {
                    panic!();
                };
                let syn::Expr::Call(wrapper) = &mut catch.args[0] else {
                    panic!();
                };
                let syn::Expr::Closure(closure) = &mut wrapper.args[0] else {
                    panic!();
                };
                let syn::Expr::Block(block) = &mut *closure.body else {
                    panic!();
                };
                update.take().expect("one actual captured block")(&mut block.block);
                count += 1;
            }
            assert_eq!(count, 1);
        })
    }

    fn retained_field(expression: &syn::Expr, name: &str) -> bool {
        matches!(expression, syn::Expr::Field(field) if matches!(&*field.base,
            syn::Expr::Path(path) if path.path.is_ident("self"))
            && matches!(&field.member, syn::Member::Named(member) if member == name))
    }

    fn retained_move(expression: &syn::Expr, field: &str) -> bool {
        matches!(expression, syn::Expr::MethodCall(call) if call.method == "move_checked"
            && call.args.is_empty() && retained_field(&call.receiver, field))
    }

    fn retained_take(expression: &syn::Expr, field: &str) -> bool {
        matches!(expression, syn::Expr::MethodCall(expect) if expect.method == "expect"
            && expect.args.len() == 1 && matches!(&expect.args[0], syn::Expr::Lit(literal)
                if matches!(literal.lit, syn::Lit::Str(_)))
            && matches!(&*expect.receiver, syn::Expr::MethodCall(take)
                if take.method == "take" && take.args.is_empty() && retained_field(&take.receiver, field)))
    }

    fn retained_install(statement: &syn::Stmt, slot: &str, owner: &str, fields: &[&str]) -> bool {
        let syn::Stmt::Expr(syn::Expr::Assign(assignment), Some(_)) = statement else {
            return false;
        };
        if !retained_field(&assignment.left, slot) {
            return false;
        }
        let syn::Expr::Call(some) = &*assignment.right else {
            return false;
        };
        if !matches!(&*some.func, syn::Expr::Path(path) if path.path.is_ident("Some"))
            || some.args.len() != 1
        {
            return false;
        }
        let syn::Expr::Struct(value) = &some.args[0] else {
            return false;
        };
        if !value.path.is_ident(owner) || value.rest.is_some() || value.fields.len() != fields.len()
        {
            return false;
        }
        let mut actual = std::collections::BTreeSet::new();
        for field in &value.fields {
            let syn::Member::Named(name) = &field.member else {
                return false;
            };
            if !actual.insert(name.to_string()) {
                return false;
            }
            let expected_value = if name == "authentication" {
                matches!(&field.expr, syn::Expr::Path(path) if path.path.segments.iter()
                    .map(|part| part.ident.to_string()).collect::<Vec<_>>() ==
                    ["ProviderAuthentication", "ConnectionRequest"])
            } else {
                matches!(&field.expr, syn::Expr::Path(path) if path.path.is_ident(name))
            };
            if !expected_value {
                return false;
            }
        }
        actual == fields.iter().map(|field| (*field).to_owned()).collect()
    }

    fn retained_ensure(statement: &syn::Stmt, expected: &syn::Expr) -> bool {
        use quote::ToTokens;
        use syn::parse::Parser;
        let definition = match statement {
            syn::Stmt::Macro(statement) => &statement.mac,
            syn::Stmt::Expr(syn::Expr::Macro(expression), _) => &expression.mac,
            _ => return false,
        };
        let Ok(arguments) =
            syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated
                .parse2(definition.tokens.clone())
        else {
            return false;
        };
        definition.path.is_ident("ensure")
            && arguments.len() == 2
            && matches!(&arguments[1], syn::Expr::Lit(literal) if matches!(literal.lit, syn::Lit::Str(_)))
            && arguments[0].to_token_stream().to_string() == expected.to_token_stream().to_string()
    }

    // Normalize only optional call/struct trailing punctuation and a single
    // literal anyhow constructor's closure block. Keep tuples, operators,
    // borrowing, statement order, messages and every other block untouched.
    fn retained_normalize_expression(expression: &mut syn::Expr) {
        match expression {
            syn::Expr::Call(call) => {
                call.args.pop_punct();
                retained_normalize_expression(&mut call.func);
                for argument in &mut call.args {
                    retained_normalize_expression(argument);
                }
            }
            syn::Expr::MethodCall(call) => {
                call.args.pop_punct();
                retained_normalize_expression(&mut call.receiver);
                for argument in &mut call.args {
                    retained_normalize_expression(argument);
                }
            }
            syn::Expr::Struct(value) => {
                if value.rest.is_none() {
                    value.fields.pop_punct();
                }
                for field in &mut value.fields {
                    retained_normalize_expression(&mut field.expr);
                }
                if let Some(rest) = &mut value.rest {
                    retained_normalize_expression(rest);
                }
            }
            syn::Expr::Closure(closure) => {
                retained_normalize_expression(&mut closure.body);
                if let syn::Expr::Block(body) = &*closure.body
                    && body.attrs.is_empty()
                    && body.label.is_none()
                    && body.block.stmts.len() == 1
                    && let syn::Stmt::Expr(syn::Expr::Macro(error), None) = &body.block.stmts[0]
                    && error.attrs.is_empty()
                    && error
                        .mac
                        .path
                        .segments
                        .iter()
                        .map(|part| part.ident.to_string())
                        .collect::<Vec<_>>()
                        == ["anyhow", "anyhow"]
                    && syn::parse2::<syn::LitStr>(error.mac.tokens.clone()).is_ok()
                {
                    *closure.body = syn::Expr::Macro(error.clone());
                }
            }
            syn::Expr::Block(body) => retained_normalize_block(&mut body.block),
            syn::Expr::If(branch) => {
                retained_normalize_expression(&mut branch.cond);
                retained_normalize_block(&mut branch.then_branch);
                if let Some((_, otherwise)) = &mut branch.else_branch {
                    retained_normalize_expression(otherwise);
                }
            }
            syn::Expr::Try(value) => retained_normalize_expression(&mut value.expr),
            syn::Expr::Paren(value) => retained_normalize_expression(&mut value.expr),
            syn::Expr::Field(value) => retained_normalize_expression(&mut value.base),
            syn::Expr::Unary(value) => retained_normalize_expression(&mut value.expr),
            syn::Expr::Binary(value) => {
                retained_normalize_expression(&mut value.left);
                retained_normalize_expression(&mut value.right);
            }
            syn::Expr::Assign(value) => {
                retained_normalize_expression(&mut value.left);
                retained_normalize_expression(&mut value.right);
            }
            syn::Expr::Let(value) => retained_normalize_expression(&mut value.expr),
            syn::Expr::Reference(value) => retained_normalize_expression(&mut value.expr),
            _ => {}
        }
    }

    fn retained_normalize_pattern(pattern: &mut syn::Pat) {
        if let syn::Pat::Struct(value) = pattern {
            // A comma before .. is required, so preserve that case verbatim.
            if value.rest.is_none() {
                value.fields.pop_punct();
            }
            for field in &mut value.fields {
                retained_normalize_pattern(&mut field.pat);
            }
        }
    }

    fn retained_normalize_statement(statement: &mut syn::Stmt) {
        match statement {
            syn::Stmt::Local(local) => {
                retained_normalize_pattern(&mut local.pat);
                if let Some(initial) = &mut local.init {
                    retained_normalize_expression(&mut initial.expr);
                    if let Some((_, diverge)) = &mut initial.diverge {
                        retained_normalize_expression(diverge);
                    }
                }
            }
            syn::Stmt::Expr(expression, _) => retained_normalize_expression(expression),
            _ => {}
        }
    }

    fn retained_normalize_block(block: &mut syn::Block) {
        for statement in &mut block.stmts {
            retained_normalize_statement(statement);
        }
    }

    fn retained_block_tokens(block: &syn::Block) -> String {
        use quote::ToTokens;
        let mut block = block.clone();
        retained_normalize_block(&mut block);
        block.to_token_stream().to_string()
    }

    fn retained_same_statement(actual: &syn::Stmt, expected: syn::Stmt) -> bool {
        use quote::ToTokens;
        let mut actual = actual.clone();
        let mut expected = expected;
        retained_normalize_statement(&mut actual);
        retained_normalize_statement(&mut expected);
        actual.to_token_stream().to_string() == expected.to_token_stream().to_string()
    }

    #[test]
    fn retained_ast_layout_normalization_keeps_authority_and_side_effect_differences() {
        assert!(retained_same_statement(
            &syn::parse_quote!(send(owner,);),
            syn::parse_quote!(send(owner);)
        ));
        assert!(retained_same_statement(
            &syn::parse_quote!(let owner = Owner { held, };),
            syn::parse_quote!(let owner = Owner { held };)
        ));
        assert!(retained_same_statement(
            &syn::parse_quote!(let error = || { anyhow::anyhow!("missing") };),
            syn::parse_quote!(let error = || anyhow::anyhow!("missing");)
        ));
        assert!(retained_same_statement(
            &syn::parse_quote!(let Owner { guard, } = held;),
            syn::parse_quote!(let Owner { guard } = held;)
        ));
        for (left, right) in [
            (
                syn::parse_quote!(let Owner { guard } = held;),
                syn::parse_quote!(let Owner { other } = held;),
            ),
            (
                syn::parse_quote!(take((owner,));),
                syn::parse_quote!(take((owner));),
            ),
            (
                syn::parse_quote!(check(&mut owner);),
                syn::parse_quote!(check(&owner);),
            ),
            (
                syn::parse_quote!(owner.check(actual);),
                syn::parse_quote!(owner.check(other);),
            ),
            (
                syn::parse_quote!(let error = || { send(); anyhow::anyhow!("missing") };),
                syn::parse_quote!(let error = || anyhow::anyhow!("missing");),
            ),
            (
                syn::parse_quote!(let error = || { anyhow::anyhow!("other") };),
                syn::parse_quote!(let error = || anyhow::anyhow!("missing");),
            ),
            (
                syn::parse_quote!(let grant = || { accept() };),
                syn::parse_quote!(let grant = || accept();),
            ),
        ] {
            assert!(!retained_same_statement(&left, right));
        }
    }

    fn retained_assembly_shape(source: &str) -> bool {
        let Some(provider) = retained_method(source, "PendingProviderRequest", "prepare") else {
            return false;
        };
        let Some(body) = retained_capture(&provider, "assembled") else {
            return false;
        };
        let Some(first) = body
            .stmts
            .iter()
            .position(|statement| retained_local(statement, "profile_file").is_some())
        else {
            return false;
        };
        let inputs: syn::Expr = syn::parse_quote!(
            self.state == ProviderRequestState::Entered
                && self.stage.is_some()
                && self.acquisition.is_some()
                && self.reader.is_none()
        );
        if first != 7 || body.stmts.len() != first + 8 || !retained_ensure(&body.stmts[0], &inputs)
        {
            return false;
        }
        let fields = [
            "stage",
            "policy",
            "store",
            "profile",
            "profile_file",
            "authentication",
            "acquisition",
            "timings",
            "bootstrap",
        ];
        if !retained_local(&body.stmts[first], "profile_file")
            .is_some_and(|expression| retained_move(expression, "profile"))
            || !retained_local(&body.stmts[first + 1], "stage")
                .is_some_and(|expression| retained_take(expression, "stage"))
            || !retained_local(&body.stmts[first + 2], "acquisition")
                .is_some_and(|expression| retained_take(expression, "acquisition"))
            || !retained_install(&body.stmts[first + 3], "reader", "ProviderReader", &fields)
        {
            return false;
        }
        let fixed: [(usize, syn::Stmt); 10] = [
            (1, syn::parse_quote!(self.profile.require_checked()?;)),
            (2, syn::parse_quote!(let policy = policy.clone();)),
            (3, syn::parse_quote!(let store = store.clone();)),
            (4, syn::parse_quote!(let profile = profile.clone();)),
            (5, syn::parse_quote!(let timings = Timings::disabled();)),
            (
                6,
                syn::parse_quote!(let bootstrap = BootstrapTiming::disabled();),
            ),
            (
                11,
                syn::parse_quote!(self.state = ProviderRequestState::Assembled;),
            ),
            (
                12,
                syn::parse_quote!(self.reader.as_mut().expect("installed whole actual reader").check()?;),
            ),
            (
                13,
                syn::parse_quote!(self.state = ProviderRequestState::Checked;),
            ),
            (14, syn::Stmt::Expr(syn::parse_quote!(Ok(())), None)),
        ];
        if fixed
            .into_iter()
            .any(|(index, expected)| !retained_same_statement(&body.stmts[index], expected))
        {
            return false;
        }
        let Some(volume) = retained_method(source, "PendingCurrentVolume", "prepare") else {
            return false;
        };
        let Some(body) = retained_capture(&volume, "requested") else {
            return false;
        };
        let Some(first) = body
            .stmts
            .iter()
            .position(|statement| retained_local(statement, "reader").is_some())
        else {
            return false;
        };
        let inputs: syn::Expr = syn::parse_quote!(
            self.resources.is_some() && self.owner.is_some() && self.phase.is_none()
        );
        first == 7
            && body.stmts.len() == first + 7
            && retained_ensure(&body.stmts[first - 1], &inputs)
            && retained_same_statement(
                &body.stmts[5],
                syn::parse_quote!(self.request.require_checked()?;),
            )
            && retained_same_statement(
                &body.stmts[11],
                syn::parse_quote!(self.state = ProviderRequestState::Assembled;),
            )
            && retained_same_statement(
                &body.stmts[12],
                syn::parse_quote!(let phase = self.phase.as_mut().expect("installed whole actual volume phase");),
            )
            && retained_same_statement(
                &body.stmts[13],
                syn::Stmt::Expr(
                    syn::parse_quote!(phase.resources.check_current(&mut phase.reader)),
                    None,
                ),
            )
            && retained_local(&body.stmts[first], "reader")
                .is_some_and(|expression| retained_move(expression, "request"))
            && retained_local(&body.stmts[first + 1], "resources")
                .is_some_and(|expression| retained_take(expression, "resources"))
            && retained_same_statement(
                &body.stmts[first + 2],
                syn::parse_quote!(
                    let owner = CurrentVolumeOwner { binding: CurrentVolumeOwnerBinding::Retained(self.owner.take().expect("prevalidated actual same owner")) };
                ),
            )
            && retained_install(
                &body.stmts[first + 3],
                "phase",
                "CurrentVolumePhase",
                &["resources", "reader", "owner"],
            )
    }

    #[test]
    fn retained_actual_assemblies_prevalidate_all_slots_and_install_whole_owners_without_a_late_effect()
     {
        use quote::ToTokens;
        let source = include_str!("native_volume.rs");
        assert!(retained_assembly_shape(source));
        for mutation in 0..9 {
            let (owner, capture, first_name) = if mutation < 3 || mutation == 5 || mutation == 7 {
                ("PendingProviderRequest", "assembled", "profile_file")
            } else {
                ("PendingCurrentVolume", "requested", "reader")
            };
            let mut file = syn::parse_file(source).unwrap();
            let mut changed = 0;
            for item in &mut file.items {
                let syn::Item::Impl(implementation) = item else {
                    continue;
                };
                if !matches!(&*implementation.self_ty, syn::Type::Path(path)
                    if path.path.segments.last().is_some_and(|part| part.ident == owner))
                {
                    continue;
                }
                for item in &mut implementation.items {
                    let syn::ImplItem::Fn(function) = item else {
                        continue;
                    };
                    if function.sig.ident != "prepare" {
                        continue;
                    }
                    for statement in &mut function.block.stmts {
                        let syn::Stmt::Local(local) = statement else {
                            continue;
                        };
                        if !matches!(&local.pat, syn::Pat::Ident(binding) if binding.ident == capture)
                        {
                            continue;
                        }
                        let syn::Expr::Call(catch) = &mut *local.init.as_mut().unwrap().expr else {
                            panic!();
                        };
                        let syn::Expr::Call(wrapper) = &mut catch.args[0] else {
                            panic!();
                        };
                        let syn::Expr::Closure(closure) = &mut wrapper.args[0] else {
                            panic!();
                        };
                        let syn::Expr::Block(body) = &mut *closure.body else {
                            panic!();
                        };
                        let first = body
                            .block
                            .stmts
                            .iter()
                            .position(|statement| retained_local(statement, first_name).is_some())
                            .unwrap();
                        match mutation {
                            0 => {
                                body.block.stmts[0] = syn::parse_quote!(ensure!(self.state == ProviderRequestState::Entered && self.stage.is_some() && self.reader.is_none(), "missing_later_field" );)
                            }
                            1 => body
                                .block
                                .stmts
                                .insert(first + 1, syn::parse_quote!(self.stage = None;)),
                            2 => {
                                body.block.stmts[first + 1] = syn::parse_quote!(let stage = self.stage.take().ok_or_else(|| anyhow::anyhow!("late"))?;)
                            }
                            3 => body
                                .block
                                .stmts
                                .insert(first + 1, syn::parse_quote!(self.resources = None;)),
                            4 => {
                                body.block.stmts[first + 1] = syn::parse_quote!(let resources = self.resources.as_deref_mut().unwrap();)
                            }
                            5 => {
                                let copy = body.block.stmts.remove(2);
                                let moved_first = body
                                    .block
                                    .stmts
                                    .iter()
                                    .position(|statement| {
                                        retained_local(statement, first_name).is_some()
                                    })
                                    .unwrap();
                                body.block.stmts.insert(moved_first + 1, copy);
                            }
                            6 => {
                                let installation = body.block.stmts.remove(first + 3);
                                body.block.stmts.push(installation);
                            }
                            7 => {
                                body.block.stmts[1] =
                                    syn::parse_quote!(Ok::<_, anyhow::Error>(())?;)
                            }
                            _ => {
                                body.block.stmts[5] =
                                    syn::parse_quote!(Ok::<_, anyhow::Error>(())?;)
                            }
                        }
                        changed += 1;
                    }
                }
            }
            assert_eq!(changed, 1);
            assert!(
                !retained_assembly_shape(&file.to_token_stream().to_string()),
                "late/partial/reborrowed ownership tail admitted"
            );
        }
    }

    fn retained_phase_owner_shape(source: &str) -> bool {
        use quote::ToTokens;
        let Some(post) = retained_method(source, "CurrentVolumePhase", "post_retained_owner")
        else {
            return false;
        };
        let expected: syn::Block = syn::parse_quote!({
            let requested = (|| {
                let CurrentVolumeOwnerBinding::Retained(owner) = &mut self.owner.binding else {
                    anyhow::bail!("storage_native_retained_owner_required");
                };
                owner.check(&mut self.reader.stage)
            })();
            if requested.is_err() {
                self.refuse();
            }
            requested
        });
        if retained_block_tokens(&post) != retained_block_tokens(&expected) {
            return false;
        }
        let Some(refusal) = retained_method(source, "CurrentVolumePhase", "refuse") else {
            return false;
        };
        let expected: syn::Block = syn::parse_quote!({
            self.resources.admission = VolumeAdmission::Refused;
            self.reader.stage.refuse();
            self.reader.acquisition.refuse();
            self.reader.profile_file.valid.set(false);
        });
        if retained_block_tokens(&refusal) != retained_block_tokens(&expected) {
            return false;
        }
        let Some(cold) = retained_method(source, "NativeVolumeContinuity", "finish_begin") else {
            return false;
        };
        let tokens = cold.to_token_stream().to_string();
        tokens
            .matches("owner : CurrentVolumeOwner { binding : CurrentVolumeOwnerBinding :: Initial")
            .count()
            == 1
            && !tokens.contains("CurrentVolumeOwnerBinding :: Retained")
    }

    #[test]
    fn retained_phase_carries_actual_owner_and_cold_provenance_cannot_skip_an_owed_post() {
        let source = include_str!("native_volume.rs");
        assert!(retained_phase_owner_shape(source));
        let skipped = retained_mutated_method(
            source,
            "CurrentVolumePhase",
            "post_retained_owner",
            |body| {
                *body = syn::parse_quote!({ Ok(()) });
            },
        );
        assert!(!retained_phase_owner_shape(&skipped));
        let guarded = retained_mutated_method(
            source,
            "CurrentVolumePhase",
            "post_retained_owner",
            |body| {
                body.stmts.insert(
                    0,
                    syn::parse_quote!(self.resources.check_current(&mut self.reader)?;),
                );
            },
        );
        assert!(!retained_phase_owner_shape(&guarded));
        let ignored = retained_mutated_method(
            source,
            "CurrentVolumePhase",
            "post_retained_owner",
            |body| {
                body.stmts[1] = syn::parse_quote!(if false {
                    self.refuse();
                });
            },
        );
        assert!(!retained_phase_owner_shape(&ignored));
        let lost = retained_mutated_method(source, "CurrentVolumePhase", "refuse", |body| {
            body.stmts.remove(1);
        });
        assert!(!retained_phase_owner_shape(&lost));
        assert!(retained_assembly_shape(source));
        for mutation in 0..3 {
            let changed = retained_mutated_capture(
                source,
                "PendingCurrentVolume",
                "requested",
                |body| match mutation {
                    0 => {
                        body.stmts[6] = syn::parse_quote!(ensure!(self.resources.is_some() && self.phase.is_none(), "owner_not_validated");)
                    }
                    1 => {
                        body.stmts[9] = syn::parse_quote!(let owner = CurrentVolumeOwner { binding: CurrentVolumeOwnerBinding::Initial };)
                    }
                    _ => {
                        body.stmts[9] = syn::parse_quote!(let owner = CurrentVolumeOwner { binding: CurrentVolumeOwnerBinding::Retained(self.owner.as_deref_mut().unwrap()) };)
                    }
                },
            );
            assert!(!retained_assembly_shape(&changed));
        }
    }

    fn retained_checked_tail(body: &syn::Block, state: syn::Expr) -> bool {
        let count = body.stmts.len();
        count >= 2
            && retained_same_statement(
                &body.stmts[count - 2],
                syn::parse_quote!(self.state = #state;),
            )
            && retained_same_statement(
                &body.stmts[count - 1],
                syn::Stmt::Expr(syn::parse_quote!(Ok(())), None),
            )
    }

    fn retained_physical_shape(source: &str) -> bool {
        let Some(factory) =
            retained_method(source, "PendingPhysicalFilePhase", "retain_acquisition")
        else {
            return false;
        };
        let expected: syn::Block = syn::parse_quote!({
            let PendingPreparedFilePhase {
                volume,
                selection,
                directory,
                anchor,
                file,
                identity,
                layout,
                process,
                thread,
                disposition,
            } = self.inputs;
            PendingPhysicalAcquisition {
                inputs: Some(PhysicalFileInputs {
                    selection,
                    directory,
                    anchor,
                    file,
                    identity,
                    layout,
                    process,
                    thread,
                    disposition,
                    _local: std::marker::PhantomData,
                }),
                volume: volume.retain_current(stage),
                phase: None,
                state: PhysicalAcquisitionState::Fresh,
                counter_entry_spent: false,
            }
        });
        if retained_block_tokens(&factory) != retained_block_tokens(&expected) {
            return false;
        }
        let Some(method) = retained_method(source, "PendingPhysicalAcquisition", "prepare") else {
            return false;
        };
        let Some(requested) = retained_capture(&method, "requested") else {
            return false;
        };
        if requested.stmts.len() != 12
            || method.stmts.len() != 6
            || !retained_checked_tail(
                &method,
                syn::parse_quote!(PhysicalAcquisitionState::Checked),
            )
        {
            return false;
        }
        let initial = syn::parse_quote!(
            self.state == PhysicalAcquisitionState::Fresh
                && self.inputs.is_some()
                && self.phase.is_none()
        );
        let inputs = syn::parse_quote!(self.inputs.is_some() && self.phase.is_none());
        if !retained_ensure(&requested.stmts[0], &initial)
            || !retained_ensure(&requested.stmts[6], &inputs)
        {
            return false;
        }
        let fixed: [(usize, syn::Stmt); 10] = [
            (
                1,
                syn::parse_quote!(self.state = PhysicalAcquisitionState::Entered;),
            ),
            (
                2,
                syn::parse_quote!(self.inputs.as_ref().expect("actual retained physical inputs").disposition.require_entry()?;),
            ),
            (
                3,
                syn::parse_quote!(self.inputs.as_ref().expect("actual retained physical inputs").disposition.check()?;),
            ),
            (4, syn::parse_quote!(self.volume.prepare()?;)),
            (5, syn::parse_quote!(self.volume.require_checked()?;)),
            (
                7,
                syn::parse_quote!(let inputs = self.inputs.take().expect("prevalidated physical inputs");),
            ),
            (
                8,
                syn::parse_quote!(let phase = self.volume.move_checked();),
            ),
            (
                9,
                syn::parse_quote!(self.phase = Some(CurrentPhysicalFilePhase { inner: CurrentPreparedFilePhase {
                phase, selection: inputs.selection, directory: inputs.directory, anchor: inputs.anchor,
                file: inputs.file, identity: inputs.identity, layout: inputs.layout,
                process: inputs.process, thread: inputs.thread, disposition: inputs.disposition,
            } });),
            ),
            (
                10,
                syn::parse_quote!(self.state = PhysicalAcquisitionState::Assembled;),
            ),
            (
                11,
                syn::Stmt::Expr(
                    syn::parse_quote!(
                        self.phase
                            .as_mut()
                            .expect("installed whole physical phase")
                            .check()
                    ),
                    None,
                ),
            ),
        ];
        if fixed
            .into_iter()
            .any(|(index, expected)| !retained_same_statement(&requested.stmts[index], expected))
        {
            return false;
        }
        if !retained_same_statement(
            &method.stmts[1],
            syn::parse_quote!(let posted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.post_owner()));),
        ) || !retained_same_statement(
            &method.stmts[2],
            syn::parse_quote!(
                if !matches!(&requested, Ok(Ok(()))) || !matches!(&posted, Ok(Ok(()))) {
                    self.refuse();
                }
            ),
        ) || !retained_same_statement(
            &method.stmts[3],
            syn::parse_quote!(settle_retained_posts(requested, posted)?;),
        ) {
            return false;
        }
        let Some(entry) = retained_method(source, "PendingPhysicalFilePhase", "acquire") else {
            return false;
        };
        let expected: syn::Block = syn::parse_quote!({
            let mut pending = self.retain_acquisition(stage);
            pending.prepare()?;
            pending.require_checked()?;
            Ok(pending.move_checked())
        });
        if retained_block_tokens(&entry) != retained_block_tokens(&expected) {
            return false;
        }
        let Some(checked) =
            retained_method(source, "PendingPhysicalAcquisition", "require_checked")
        else {
            return false;
        };
        let expected: syn::Block = syn::parse_quote!({
            if self.state != PhysicalAcquisitionState::Checked || self.phase.is_none() {
                self.refuse();
                anyhow::bail!("retained_physical_acquisition_not_checked");
            }
            Ok(())
        });
        if retained_block_tokens(&checked) != retained_block_tokens(&expected) {
            return false;
        }
        let Some(moved) = retained_method(source, "PendingPhysicalAcquisition", "move_checked")
        else {
            return false;
        };
        let expected: syn::Block = syn::parse_quote!({
            if self.state != PhysicalAcquisitionState::Checked || self.phase.is_none() {
                self.refuse();
                panic!("prevalidated whole physical phase required");
            }
            let phase = self
                .phase
                .take()
                .expect("prevalidated whole physical phase");
            self.state = PhysicalAcquisitionState::Transferred;
            phase
        });
        if retained_block_tokens(&moved) != retained_block_tokens(&expected) {
            return false;
        }
        let Some(post) = retained_method(source, "PendingPhysicalAcquisition", "post_owner") else {
            return false;
        };
        let expected: syn::Block = syn::parse_quote!({
            if let Some(phase) = &mut self.phase {
                phase.inner.phase.post_retained_owner()
            } else {
                self.volume.post_owner()
            }
        });
        if retained_block_tokens(&post) != retained_block_tokens(&expected) {
            return false;
        }
        let Some(refusal) = retained_method(source, "PendingPhysicalAcquisition", "refuse") else {
            return false;
        };
        let expected: syn::Block = syn::parse_quote!({
            self.state = PhysicalAcquisitionState::Refused;
            self.counter_entry_spent = true;
            self.volume.refuse();
            if let Some(inputs) = &mut self.inputs {
                inputs.disposition.refuse();
            }
            if let Some(phase) = &mut self.phase {
                phase.inner.disposition.refuse();
                phase.inner.phase.refuse();
            }
        });
        if retained_block_tokens(&refusal) != retained_block_tokens(&expected) {
            return false;
        }
        let Some(drop) = retained_method(source, "PendingPhysicalAcquisition", "drop") else {
            return false;
        };
        let expected: syn::Block = syn::parse_quote!({
            if self.state != PhysicalAcquisitionState::Transferred {
                self.refuse();
            }
        });
        retained_block_tokens(&drop) == retained_block_tokens(&expected)
    }

    #[test]
    fn retained_physical_constructor_roots_actual_disjoint_inputs_before_every_fallible_boundary() {
        let source = include_str!("preparation/continuity.rs");
        assert!(retained_physical_shape(source));
        let early_drop =
            retained_mutated_method(source, "PendingPhysicalAcquisition", "prepare", |body| {
                *body.stmts.last_mut().unwrap() = syn::Stmt::Expr(
                    syn::parse_quote!(Ok({
                        drop(self.phase.take());
                    })),
                    None,
                );
            });
        assert!(!retained_physical_shape(&early_drop));
        for (owner, method) in [
            ("PendingPhysicalFilePhase", "acquire"),
            ("PendingPhysicalAcquisition", "require_checked"),
            ("PendingPhysicalAcquisition", "move_checked"),
        ] {
            let bypass = retained_mutated_method(source, owner, method, |body| {
                if owner == "PendingPhysicalFilePhase" {
                    *body = syn::parse_quote!({
                        let mut pending = self.retain_acquisition(stage);
                        pending.prepare()?;
                        drop(pending);
                        anyhow::bail!("dropped_before_outer_posts");
                    });
                } else {
                    body.stmts
                        .insert(0, syn::parse_quote!(drop(self.phase.take());));
                }
            });
            assert!(!retained_physical_shape(&bypass));
        }
        for mutation in 0..6 {
            let changed = retained_mutated_capture(
                source,
                "PendingPhysicalAcquisition",
                "requested",
                |body| match mutation {
                    0 => {
                        body.stmts.swap(8, 11);
                    }
                    1 => body
                        .stmts
                        .insert(8, syn::parse_quote!(self.volume.prepare()?;)),
                    2 => body.stmts[5] = syn::parse_quote!(Ok::<_, anyhow::Error>(())?;),
                    3 => {
                        body.stmts[8] = syn::parse_quote!(let phase = self.volume.move_checked()?;)
                    }
                    4 => {
                        let install = body.stmts.remove(9);
                        body.stmts.push(install);
                    }
                    _ => {
                        body.stmts.remove(2);
                    }
                },
            );
            assert!(!retained_physical_shape(&changed));
        }
        let suppressed =
            retained_mutated_method(source, "PendingPhysicalAcquisition", "post_owner", |body| {
                body.stmts.insert(
                    0,
                    syn::parse_quote!(self.inputs.as_ref().unwrap().disposition.check()?;),
                );
            });
        assert!(!retained_physical_shape(&suppressed));
        let skipped =
            retained_mutated_method(source, "PendingPhysicalAcquisition", "prepare", |body| {
                body.stmts.insert(1, syn::parse_quote!(requested?;));
            });
        assert!(!retained_physical_shape(&skipped));
        let released =
            retained_mutated_method(source, "PendingPhysicalAcquisition", "refuse", |body| {
                body.stmts.remove(1);
            });
        assert!(!retained_physical_shape(&released));
        let renewed = retained_mutated_method(
            source,
            "PendingPhysicalFilePhase",
            "retain_acquisition",
            |body| {
                body.stmts.insert(
                    0,
                    syn::parse_quote!(let stage = controller.begin_current_stage()?;),
                );
            },
        );
        assert!(!retained_physical_shape(&renewed));
    }

    fn retained_posts_shape(source: &str) -> bool {
        let Some(provider) = retained_method(source, "PendingProviderRequest", "prepare") else {
            return false;
        };
        let Some(selection) = retained_capture(&provider, "selected") else {
            return false;
        };
        let expected: syn::Block = syn::parse_quote!({
            self.stage
                .as_mut()
                .ok_or_else(|| anyhow::anyhow!("storage_native_input_stage_missing"))?
                .check_selection(policy, store, NativeRole::EpochController)
        });
        if provider.stmts.len() != 7
            || retained_block_tokens(selection) != retained_block_tokens(&expected)
            || retained_local(&provider.stmts[0], "requested").is_none()
            || retained_local(&provider.stmts[1], "selected").is_none()
            || !retained_same_statement(
                &provider.stmts[2],
                syn::parse_quote!(if !matches!(&requested, Ok(Ok(())))
                    || !matches!(&selected, Ok(Ok(())))
                {
                    self.refuse();
                }),
            )
            || !retained_same_statement(
                &provider.stmts[3],
                syn::parse_quote!(settle_retained_posts(requested, selected)?;),
            )
        {
            return false;
        }
        let Some(owner_post) = retained_method(source, "PendingCurrentVolume", "post_owner") else {
            return false;
        };
        let expected_post: syn::Block =
            syn::parse_quote!({
                if let Some(phase) = &mut self.phase {
                    phase.post_retained_owner()
                } else {
                    let owner = self
                        .owner
                        .as_mut()
                        .ok_or_else(|| anyhow::anyhow!("storage_native_retained_owner_missing"))?;
                    if let Some(reader) = &mut self.request.reader {
                        owner.check(&mut reader.stage)
                    } else {
                        owner.check(self.request.stage.as_mut().ok_or_else(|| {
                            anyhow::anyhow!("storage_native_retained_stage_missing")
                        })?)
                    }
                }
            });
        if retained_block_tokens(&owner_post) != retained_block_tokens(&expected_post) {
            return false;
        }
        let Some(volume) = retained_method(source, "PendingCurrentVolume", "prepare") else {
            return false;
        };
        volume.stmts.len() == 6
            && retained_checked_tail(&volume, syn::parse_quote!(ProviderRequestState::Checked))
            && retained_local(&volume.stmts[0], "requested").is_some()
            && retained_same_statement(
                &volume.stmts[1],
                syn::parse_quote!(
                    let posted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.post_owner()));
                ),
            )
            && retained_same_statement(
                &volume.stmts[2],
                syn::parse_quote!(if !matches!(&requested, Ok(Ok(())))
                    || !matches!(&posted, Ok(Ok(())))
                {
                    self.refuse();
                }),
            )
            && retained_same_statement(
                &volume.stmts[3],
                syn::parse_quote!(settle_retained_posts(requested, posted)?;),
            )
    }

    #[test]
    fn retained_provider_and_volume_posts_are_unconditional_before_first_primary_settlement() {
        use quote::ToTokens;
        let source = include_str!("native_volume.rs");
        assert!(retained_posts_shape(source));
        let early_drop =
            retained_mutated_method(source, "PendingCurrentVolume", "prepare", |body| {
                *body.stmts.last_mut().unwrap() = syn::Stmt::Expr(
                    syn::parse_quote!(Ok({
                        drop(self.phase.take());
                    })),
                    None,
                );
            });
        assert!(!retained_posts_shape(&early_drop));
        let bypass =
            retained_mutated_method(source, "PendingCurrentVolume", "post_owner", |body| {
                let original = body.clone();
                *body = syn::parse_quote!({ if false { let _ = (|| #original)(); } Ok(()) });
            });
        assert!(!retained_posts_shape(&bypass));
        for mutation in 0..6 {
            let owner = if mutation < 3 {
                "PendingProviderRequest"
            } else {
                "PendingCurrentVolume"
            };
            let mut file = syn::parse_file(source).unwrap();
            let mut changed = 0;
            for item in &mut file.items {
                let syn::Item::Impl(implementation) = item else {
                    continue;
                };
                if !matches!(&*implementation.self_ty, syn::Type::Path(path)
                    if path.path.segments.last().is_some_and(|part| part.ident == owner))
                {
                    continue;
                }
                for item in &mut implementation.items {
                    let syn::ImplItem::Fn(function) = item else {
                        continue;
                    };
                    if function.sig.ident != "prepare" {
                        continue;
                    }
                    match mutation % 3 {
                        0 => function
                            .block
                            .stmts
                            .insert(1, syn::parse_quote!(requested?;)),
                        1 => {
                            function.block.stmts[2] = syn::parse_quote!(if false {
                                self.refuse();
                            })
                        }
                        _ => {
                            function.block.stmts[3] =
                                syn::parse_quote!(Ok::<_, anyhow::Error>(())?;)
                        }
                    }
                    changed += 1;
                }
            }
            assert_eq!(changed, 1);
            assert!(!retained_posts_shape(&file.to_token_stream().to_string()));
        }
    }

    #[test]
    fn retained_empty_provider_prevalidation_and_repeated_moves_never_regrant() {
        // A missing-resource custody model only, never an enrolled stage,
        // ProviderReader, volume phase or Source. There is no successful path.
        let mut pending = PendingProviderRequest {
            stage: None,
            narrow: PendingNativeNarrow::empty(),
            acquisition: None,
            profile: PendingProfileBorrow::empty(),
            reader: None,
            state: ProviderRequestState::Fresh,
        };
        assert!(pending.require_checked().is_err());
        assert!(pending.state == ProviderRequestState::Refused);
        assert!(pending.require_checked().is_err());
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| pending.move_checked()))
                .is_err()
        );
        assert!(pending.state == ProviderRequestState::Refused);
        assert!(
            pending.stage.is_none() && pending.acquisition.is_none() && pending.reader.is_none()
        );
    }

    fn retained_stage_refusal_shape(source: &str) -> bool {
        use quote::ToTokens;
        let file = syn::parse_file(source).unwrap();
        let found = file
            .items
            .iter()
            .filter_map(|item| {
                let syn::Item::Impl(implementation) = item else {
                    return None;
                };
                if !matches!(&*implementation.self_ty, syn::Type::Path(path)
                if path.path.segments.last().is_some_and(|part| part.ident == "EnrolledRoleStage"))
                {
                    return None;
                }
                implementation.items.iter().find_map(|item| match item {
                    syn::ImplItem::Fn(function) if function.sig.ident == "refuse" => Some(function),
                    _ => None,
                })
            })
            .collect::<Vec<_>>();
        let expected: syn::ImplItemFn = syn::parse_quote!(
            pub(crate) fn refuse(&mut self) {
                self.owner.refused = true;
                self.acquisition.refuse();
            }
        );
        found.len() == 1
            && found[0]
                .attrs
                .iter()
                .all(|attribute| attribute.path().is_ident("doc"))
            && found[0].vis.to_token_stream().to_string()
                == expected.vis.to_token_stream().to_string()
            && found[0].sig.to_token_stream().to_string()
                == expected.sig.to_token_stream().to_string()
            && found[0].block.to_token_stream().to_string()
                == expected.block.to_token_stream().to_string()
    }

    #[test]
    fn retained_stage_negative_disposition_cannot_sample_check_dispose_or_return_authority() {
        let source = include_str!("../native_enrollment/owner.rs");
        assert!(retained_stage_refusal_shape(source));
        // The actual carrier owns this negative-only stage from the OAuth
        // module. Keep its reviewed crate scope exact; neither a broader
        // export nor a different scope can hide behind the same body.
        for visibility in ["pub", "pub(super)"] {
            use quote::ToTokens;
            let mut file = syn::parse_file(source).unwrap();
            let mut changed = 0;
            for item in &mut file.items {
                if let syn::Item::Impl(implementation) = item
                    && matches!(&*implementation.self_ty, syn::Type::Path(path)
                        if path.path.segments.last().is_some_and(|part| part.ident == "EnrolledRoleStage"))
                {
                    for item in &mut implementation.items {
                        if let syn::ImplItem::Fn(function) = item
                            && function.sig.ident == "refuse"
                        {
                            function.vis = syn::parse_str(visibility).unwrap();
                            changed += 1;
                        }
                    }
                }
            }
            assert_eq!(changed, 1);
            assert!(!retained_stage_refusal_shape(
                &file.to_token_stream().to_string()
            ));
        }
        for (before, after) in [
            ("self.owner.refused = true;", "self.owner.refused = false;"),
            ("self.acquisition.refuse();", ""),
        ] {
            // Mutate the actual selected method rather than another owner's
            // repeated refusal statements or this test's fixture strings.
            use quote::ToTokens;
            let mut file = syn::parse_file(source).unwrap();
            let mut changed = 0;
            for item in &mut file.items {
                if let syn::Item::Impl(implementation) = item
                    && matches!(&*implementation.self_ty, syn::Type::Path(path)
                        if path.path.segments.last().is_some_and(|part| part.ident == "EnrolledRoleStage"))
                {
                    for item in &mut implementation.items {
                        if let syn::ImplItem::Fn(function) = item
                            && function.sig.ident == "refuse"
                        {
                            let expected: syn::Block =
                                syn::parse_str(&format!("{{ {before} }}")).unwrap();
                            let original = expected.stmts[0].to_token_stream().to_string();
                            let body = function.block.to_token_stream().to_string();
                            assert_eq!(body.matches(&original).count(), 1);
                            function.block =
                                syn::parse_str(&body.replacen(&original, after, 1)).unwrap();
                            changed += 1;
                        }
                    }
                }
            }
            assert_eq!(changed, 1);
            assert!(!retained_stage_refusal_shape(
                &file.to_token_stream().to_string()
            ));
        }
    }

    fn retained_profile_shape(source: &str) -> bool {
        use quote::ToTokens;
        let file = syn::parse_file(source).unwrap();
        let body = |owner: &str, method: &str| {
            file.items.iter().find_map(|item| {
                let syn::Item::Impl(item) = item else {
                    return None;
                };
                if !matches!(&*item.self_ty, syn::Type::Path(path)
                    if path.path.is_ident(owner))
                {
                    return None;
                }
                item.items.iter().find_map(|item| match item {
                    syn::ImplItem::Fn(function) if function.sig.ident == method => {
                        Some(function.block.to_token_stream().to_string())
                    }
                    _ => None,
                })
            })
        };
        let retained: syn::Block = syn::parse_quote!({
            let _failure = pending.enter(self, acquisition)?;
            let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.check(acquisition)?;
                pending.install_duplicate(self)?;
                pending
                    .borrowed
                    .as_mut()
                    .expect("installed actual profile duplicate")
                    .check(acquisition)
            }));
            let original_post =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check(acquisition)));
            settle_retained_posts(requested, original_post)?;
            pending.state.set(ProfileBorrowState::Checked);
            Ok(())
        });
        let transfer: syn::Block = syn::parse_quote!({
            if self.state.get() != ProfileBorrowState::Checked || self.borrowed.is_none() {
                self.refuse();
                panic!("prevalidated actual profile required");
            }
            let borrowed = self
                .borrowed
                .take()
                .expect("checked actual profile duplicate");
            self.state.set(ProfileBorrowState::Transferred);
            borrowed
        });
        let duplicate = body("PendingProfileBorrow", "install_duplicate");
        let duplicate_order = duplicate.as_ref().is_some_and(|body| {
            let identity = body.find("let identity = profile . identity . clone ()");
            let validity = body.find("let valid = Rc :: clone (& profile . valid)");
            let install = body.find("self . borrowed = Some (ProfileFile");
            let duplicate = body.find("File :: try_clone (& profile . file)");
            matches!((identity, validity, install, duplicate), (Some(a),Some(b),Some(c),Some(d))
                if a < b && b < c && c < d)
                && body.matches("File :: try_clone").count() == 1
                && body.matches("self . borrowed =").count() == 1
                && body.contains("self . parent == Some (std :: ptr :: from_ref (profile))")
                && body.contains("Rc :: ptr_eq (valid , & profile . valid)")
                && !body.contains("Cell :: new")
        });
        body("ProfileFile", "borrow_descriptor_retained")
            == Some(retained.to_token_stream().to_string())
            && body("PendingProfileBorrow", "move_checked")
                == Some(transfer.to_token_stream().to_string())
            && duplicate_order
    }

    #[test]
    fn retained_profile_actual_body_keeps_child_before_posts_and_never_clears_on_error() {
        let source = include_str!("native_volume.rs");
        assert!(retained_profile_shape(source));
        use quote::ToTokens;
        for mutation in 0..4 {
            let mut file = syn::parse_file(source).unwrap();
            let mut changed = 0;
            for item in &mut file.items {
                if let syn::Item::Impl(implementation) = item
                    && matches!(&*implementation.self_ty, syn::Type::Path(path)
                        if path.path.is_ident("ProfileFile"))
                {
                    for item in &mut implementation.items {
                        if let syn::ImplItem::Fn(function) = item
                            && function.sig.ident == "borrow_descriptor_retained"
                        {
                            match mutation {
                                0 => {
                                    function.block.stmts.remove(0);
                                }
                                1 => function.block.stmts.swap(1, 2),
                                2 => {
                                    function.block.stmts.remove(2);
                                }
                                _ => {
                                    function.block.stmts[1] =
                                        syn::parse_quote!(let requested = Ok(Ok(())););
                                }
                            }
                            changed += 1;
                        }
                    }
                }
            }
            assert_eq!(changed, 1);
            assert!(!retained_profile_shape(&file.to_token_stream().to_string()));
        }
        for (before, after) in [
            (
                "let identity = profile.identity.clone();",
                "let identity = unrelated();",
            ),
            ("self.parent == Some(std::ptr::from_ref(profile))", "true"),
            ("Rc::ptr_eq(valid, &profile.valid)", "true"),
            (
                "if requested.is_err() {\n            self.refuse();",
                "if requested.is_err() {\n            self.borrowed = None;\n            self.refuse();",
            ),
        ] {
            let changed = source.replacen(before, after, 1);
            assert_ne!(source, changed, "mutation target missing");
            assert!(
                !retained_profile_shape(&changed),
                "resource-retention mutant admitted"
            );
        }
    }

    fn profile_resource_fixture() -> (tempfile::NamedTempFile, ProfileFile, NativeAcquisition) {
        // Resource/clock model only. Synthetic metadata cannot pass real
        // profile admission; no enrolled stage, native file phase or Source.
        let named = tempfile::NamedTempFile::new().unwrap();
        let profile = ProfileFile {
            file: named.reopen().unwrap(),
            identity: ProfileFileIdentity {
                device_major: 0,
                device_minor: 0,
                inode: 0,
                mount: 0,
                mode: 0o100600,
                uid: 10001,
                gid: 10001,
                size: 0,
                modified: (0, 0),
                changed: (0, 0),
            },
            valid: Rc::new(Cell::new(true)),
        };
        let origin = std::time::Duration::from_secs(100);
        let mut acquisition = NativeAcquisition::fixture(
            day2_capabilities::Digest::new(b"profile-resource-only"),
            std::process::id(),
            origin,
            std::time::Duration::from_secs(5),
        );
        crate::security_epoch::native_clock::fixture_observe_at(
            &mut acquisition,
            origin + std::time::Duration::from_secs(1),
        );
        (named, profile, acquisition)
    }

    #[test]
    fn retained_profile_duplicate_survives_primary_error_unwind_and_every_model_post() {
        #[derive(Debug)]
        struct Primary;
        impl std::fmt::Display for Primary {
            fn fmt(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                panic!("foreign primary must not be formatted")
            }
        }
        impl std::error::Error for Primary {}
        for unwind in [false, true] {
            let (_named, profile, mut acquisition) = profile_resource_fixture();
            let mut pending = PendingProfileBorrow::empty();
            let error = anyhow::Error::new(Primary);
            let error_pointer = std::ptr::from_ref(error.downcast_ref::<Primary>().unwrap());
            let marker = Box::new(19_u8);
            let panic_pointer = std::ptr::from_ref(&*marker);
            let mut held = None;
            let result =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<()> {
                    let _failure = pending.enter(&profile, &mut acquisition)?;
                    pending.install_duplicate(&profile)?;
                    held = pending
                        .borrowed
                        .as_ref()
                        .map(|profile| std::ptr::from_ref(&profile.file));
                    if unwind {
                        std::panic::resume_unwind(marker);
                    }
                    Err(error)
                }));
            if unwind {
                let marker = result.unwrap_err();
                assert_eq!(
                    std::ptr::from_ref(marker.downcast_ref::<u8>().unwrap()),
                    panic_pointer
                );
            } else {
                let error = result.unwrap().unwrap_err();
                assert_eq!(
                    std::ptr::from_ref(error.downcast_ref::<Primary>().unwrap()),
                    error_pointer
                );
            }
            assert!(!profile.valid.get());
            assert!(pending.state.get() == ProfileBorrowState::Refused);
            assert!(held.is_some());
            for _post in ["counter", "requester", "root", "original"] {
                let borrowed = pending.borrowed.as_ref().unwrap();
                assert_eq!(Some(std::ptr::from_ref(&borrowed.file)), held);
                borrowed.file.metadata().unwrap();
                assert!(!borrowed.valid.get());
                assert!(acquisition.remaining().is_err());
            }
            assert!(pending.require_checked().is_err());
            assert_eq!(
                pending
                    .borrowed
                    .as_ref()
                    .map(|profile| std::ptr::from_ref(&profile.file)),
                held
            );
        }
    }

    #[test]
    fn retained_profile_checks_transfer_custody_and_share_only_negative_disposition() {
        let (_named, profile, mut acquisition) = profile_resource_fixture();
        let mut pending = PendingProfileBorrow::empty();
        let failure = pending.enter(&profile, &mut acquisition).unwrap();
        pending.install_duplicate(&profile).unwrap();
        assert!(Rc::ptr_eq(
            &profile.valid,
            &pending.borrowed.as_ref().unwrap().valid
        ));
        // MODEL state only: actual native check order is pinned separately.
        // This fixture cannot pass the operator/profile-path checks.
        pending.state.set(ProfileBorrowState::Checked);
        drop(failure);
        assert!(profile.valid.get());
        pending.require_checked().unwrap();
        let borrowed = pending.move_checked();
        drop(pending);
        acquisition.remaining().unwrap();
        assert!(profile.valid.get() && borrowed.valid.get());
        borrowed.valid.set(false);
        assert!(!profile.valid.get());
    }

    #[test]
    fn retained_profile_foreign_parent_spent_and_unchecked_take_are_terminal() {
        for same_cell in [false, true] {
            let (_named, profile, mut acquisition) = profile_resource_fixture();
            let (_other, mut foreign, mut second) = profile_resource_fixture();
            let mut pending = PendingProfileBorrow::empty();
            let failure = pending.enter(&profile, &mut acquisition).unwrap();
            if same_cell {
                // Equal refusal cells cannot replace the ACTUAL parent either.
                foreign.valid = Rc::clone(&profile.valid);
            }
            assert!(pending.install_duplicate(&foreign).is_err());
            drop(failure);
            assert!(!profile.valid.get() && !foreign.valid.get());
            assert!(acquisition.remaining().is_err());
            assert!(pending.enter(&foreign, &mut second).is_err());
            assert!(second.remaining().is_err());
            assert!(pending.borrowed.is_none());
        }
        let (_named, profile, mut acquisition) = profile_resource_fixture();
        let mut pending = PendingProfileBorrow::empty();
        let _failure = pending.enter(&profile, &mut acquisition).unwrap();
        pending.install_duplicate(&profile).unwrap();
        assert!(pending.require_checked().is_err());
        assert!(!profile.valid.get());
        assert!(acquisition.remaining().is_err());
        assert!(pending.borrowed.is_some());
    }

    #[test]
    fn retained_profile_checked_but_not_transferred_drop_still_refuses_the_parent() {
        let (_named, profile, mut acquisition) = profile_resource_fixture();
        let mut pending = PendingProfileBorrow::empty();
        let failure = pending.enter(&profile, &mut acquisition).unwrap();
        pending.install_duplicate(&profile).unwrap();
        // Model only: no real profile checks are claimed by setting this state.
        pending.state.set(ProfileBorrowState::Checked);
        drop(failure);
        assert!(profile.valid.get());
        drop(pending);
        assert!(!profile.valid.get());
        assert!(acquisition.remaining().is_err());
    }

    #[test]
    fn retained_profile_result_settlement_keeps_first_typed_error_and_unwind() {
        #[derive(Debug)]
        struct Primary;
        impl std::fmt::Display for Primary {
            fn fmt(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                panic!("foreign error must not be formatted")
            }
        }
        impl std::error::Error for Primary {}
        for failed in 0..2 {
            let primary = anyhow::Error::new(Primary);
            let pointer = std::ptr::from_ref(primary.downcast_ref::<Primary>().unwrap());
            let mut results: [std::thread::Result<Result<()>>; 2] = [Ok(Ok(())), Ok(Ok(()))];
            results[failed] = Ok(Err(primary));
            if failed == 0 {
                results[1] = Err(Box::new(29_u8));
            }
            let [requested, posted] = results;
            let error = settle_retained_posts(requested, posted).unwrap_err();
            assert_eq!(
                std::ptr::from_ref(error.downcast_ref::<Primary>().unwrap()),
                pointer
            );
            let marker = Box::new(failed);
            let pointer = std::ptr::from_ref(&*marker);
            let mut results = [Ok(Ok(())), Ok(Ok(()))];
            results[failed] = Err(marker as Box<dyn std::any::Any + Send>);
            if failed == 0 {
                results[1] = Ok(Err(anyhow::anyhow!("later_profile_post")));
            }
            let [requested, posted] = results;
            let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                settle_retained_posts(requested, posted)
            }))
            .unwrap_err();
            assert_eq!(
                std::ptr::from_ref(panic.downcast_ref::<usize>().unwrap()),
                pointer
            );
        }
        settle_retained_posts(Ok(Ok(())), Ok(Ok(()))).unwrap();
    }

    fn method_calls(source: &str, owner: &str, method: &str) -> Vec<String> {
        use syn::{parse::Parser, visit::Visit};
        #[derive(Default)]
        struct Calls(Vec<String>);
        impl<'ast> Visit<'ast> for Calls {
            fn visit_local(&mut self, node: &'ast syn::Local) {
                if matches!(&node.pat, syn::Pat::Type(binding)
                    if matches!(&*binding.pat, syn::Pat::Ident(name) if name.ident == "file")
                    && matches!(&*binding.ty, syn::Type::Path(path) if path.path.is_ident("File")))
                {
                    self.0.push("typed_profile_descriptor".into());
                }
                syn::visit::visit_local(self, node);
            }
            fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
                if matches!(&*node.cond, syn::Expr::Unary(unary)
                    if matches!(unary.op, syn::UnOp::Not(_))
                    && matches!(&*unary.expr, syn::Expr::Macro(expression)
                        if expression.mac.path.is_ident("matches")
                        && expression.mac.tokens.to_string() == "self . authentication , ProviderAuthentication :: ConnectionRequest"))
                    && node.else_branch.is_none()
                {
                    let mut guarded = Calls::default();
                    guarded.visit_block(&node.then_branch);
                    if guarded
                        .0
                        .iter()
                        .filter(|call| call.as_str() == "profile")
                        .count()
                        == 1
                    {
                        self.0.push("admission_only_profile_read".into());
                    }
                }
                syn::visit::visit_expr_if(self, node);
            }
            fn visit_macro(&mut self, node: &'ast syn::Macro) {
                if node.path.is_ident("ensure")
                    && node
                        .tokens
                        .to_string()
                        .contains("self . resources . admission == VolumeAdmission :: Admitted")
                {
                    self.0.push("completed_admission_required".into());
                }
                if node.path.is_ident("ensure")
                    && let Ok(arguments) =
                        syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated
                            .parse2(node.tokens.clone())
                    && let Some(condition) = arguments.first()
                {
                    let mut expression = Calls::default();
                    expression.visit_expr(condition);
                    self.0.extend(expression.0);
                }
                syn::visit::visit_macro(self, node);
            }
            fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
                if let syn::Expr::Path(path) = &*call.func {
                    self.0.push(
                        path.path
                            .segments
                            .iter()
                            .map(|part| part.ident.to_string())
                            .collect::<Vec<_>>()
                            .join("::"),
                    );
                }
                syn::visit::visit_expr_call(self, call);
            }
            fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
                self.0.push(call.method.to_string());
                if call.method == "check"
                    && matches!(&*call.receiver, syn::Expr::Field(field)
                        if field.member == syn::Member::Named(syn::Ident::new("profile_file", proc_macro2::Span::call_site())))
                {
                    self.0.push("retained_profile_handle".into());
                }
                syn::visit::visit_expr_method_call(self, call);
            }
        }
        let file = syn::parse_file(source).unwrap();
        let mut calls = Calls::default();
        for item in &file.items {
            if let syn::Item::Impl(item) = item
                && matches!(&*item.self_ty, syn::Type::Path(path) if path.path.segments.len() == 1 && path.path.segments[0].ident == owner)
            {
                for member in &item.items {
                    if let syn::ImplItem::Fn(function) = member
                        && function.sig.ident == method
                    {
                        calls.visit_block(&function.block);
                        return calls.0;
                    }
                }
            }
        }
        calls.0
    }

    fn storage_request_shape(source: &str) -> bool {
        let current = method_calls(source, "NativeVolumeContinuity", "retain_current");
        let retained = method_calls(source, "NativeVolumeContinuity", "retain_current");
        let request = method_calls(source, "PendingCurrentVolume", "prepare");
        let owner_post = method_calls(source, "PendingCurrentVolume", "post_owner");
        let check = method_calls(source, "ProviderReader", "check");
        let initial = method_calls(source, "NativeVolumeContinuity", "begin_initial");
        let admitted = method_calls(source, "NativeVolumeContinuity", "finish_begin");
        let profile = method_calls(source, "ProfileFile", "admit");
        let profile_check = method_calls(source, "ProfileFile", "check");
        let pending_request = method_calls(source, "PendingProviderRequest", "prepare");
        let retained_borrow = method_calls(source, "ProfileFile", "borrow_descriptor_retained");
        let profile_duplicate = method_calls(source, "PendingProfileBorrow", "install_duplicate");
        let count = |calls: &[String], name: &str| {
            calls.iter().filter(|call| call.as_str() == name).count()
        };
        count(&current, "PendingProviderRequest::new") == 1
            && count(&retained, "PendingProviderRequest::new") == 1
            && count(&request, "check") == 1
            && count(&request, "prepare") == 1
            && count(&request, "check_current") == 1
            && count(&request, "post_owner") == 1
            && count(&owner_post, "check") == 2
            && count(&owner_post, "post_retained_owner") == 1
            && retained_assembly_shape(source)
            && retained_method(source, "PendingCurrentVolume", "prepare")
                .and_then(|body| retained_capture(&body, "requested").cloned())
                .is_some_and(|body| {
                    retained_ensure(
                        &body.stmts[2],
                        &syn::parse_quote!(
                            self.resources
                                .as_ref()
                                .expect("actual external resources")
                                .admission
                                == VolumeAdmission::Admitted
                        ),
                    )
                })
            && !current
                .iter()
                .chain(&request)
                .chain(&pending_request)
                .any(|call| {
                    matches!(
                        call.as_str(),
                        "begin_phase"
                            | "observe_provider"
                            | "ProviderReader::acquire"
                            | "ProviderReader::acquire_authenticated"
                            | "ProfileFile::admit"
                            | "profile"
                            | "read_fixed"
                            | "cluster_ca"
                    )
                })
            && count(&pending_request, "borrow_descriptor_retained") == 1
            && count(&pending_request, "narrow_io_acquisition_retained") == 1
            && count(&check, "profile") == 1
            && count(&check, "admission_only_profile_read") == 1
            && count(&check, "retained_profile_handle") == 1
            && count(&initial, "begin_phase") == 1
            && count(&admitted, "retained_profile_handle") == 1
            && count(&profile, "require_operator_file") == 1
            && count(&profile, "typed_profile_descriptor") == 1
            && count(&profile_check, "require_operator_file") == 1
            && count(&retained_borrow, "install_duplicate") == 1
            && count(&profile_duplicate, "File::try_clone") == 1
    }

    #[test]
    fn storage_request_uses_only_retained_physical_owners_and_initial_keeps_admission() {
        let source = include_str!("native_volume.rs");
        assert!(storage_request_shape(source));
        assert!(!storage_request_shape(&source.replacen(
            "let file: File = Self::open_named(",
            "let file = Self::open_named(",
            1
        )));
        assert!(!storage_request_shape(&source.replacen(
            "File::try_clone(&profile.file)",
            "profile.file.try_clone()",
            1
        )));
        assert!(!storage_request_shape(&source.replacen(
            "identity.require_operator_file()?;",
            "",
            1
        )));
        let admission_only = "if !matches!(\n                self.authentication,\n                ProviderAuthentication::ConnectionRequest\n            )";
        assert_eq!(source.matches(admission_only).count(), 1);
        assert!(!storage_request_shape(&source.replacen(
            admission_only,
            &admission_only.replacen("!matches!", "matches!", 1),
            1
        )));
        let incomplete = retained_mutated_capture(
            source,
            "PendingCurrentVolume",
            "requested",
            |body| {
                let expected = syn::parse_quote!(
                    self.resources
                        .as_ref()
                        .expect("actual external resources")
                        .admission
                        == VolumeAdmission::Admitted
                );
                assert!(retained_ensure(&body.stmts[2], &expected));
                body.stmts[2] = syn::parse_quote!(ensure!(self.resources.as_ref().expect("actual external resources").admission != VolumeAdmission::Refused, "storage_native_admission_incomplete"););
            },
        );
        assert!(!storage_request_shape(&incomplete));
        let bypass =
            retained_mutated_method(source, "NativeVolumeContinuity", "retain_current", |body| {
                *body = syn::parse_quote!({ panic!("bypassed_actual_retention") });
            });
        assert!(!storage_request_shape(&bypass));
        assert!(!storage_request_shape(&source.replacen(
            "admitted_profile.borrow_descriptor_retained(",
            "ProfileFile::admit(",
            1
        )));
        let extra_provider =
            retained_mutated_capture(source, "PendingCurrentVolume", "requested", |body| {
                assert!(retained_same_statement(
                    &body.stmts[13],
                    syn::Stmt::Expr(
                        syn::parse_quote!(phase.resources.check_current(&mut phase.reader)),
                        None
                    )
                ));
                body.stmts[13] = syn::parse_quote!({
                    phase.reader.observe_provider()?;
                    phase.resources.check_current(&mut phase.reader)
                });
            });
        assert!(!storage_request_shape(&extra_provider));

        let continuity = include_str!("preparation/continuity.rs");
        let pending = method_calls(continuity, "PendingPhysicalFilePhase", "acquire");
        assert_eq!(
            pending
                .iter()
                .filter(|call| call.as_str() == "retain_acquisition")
                .count(),
            1
        );
        let initial = method_calls(
            continuity,
            "CurrentPreparedFilePhase",
            "check_initial_durability",
        );
        assert_eq!(
            initial
                .iter()
                .filter(|call| call.as_str() == "check_durability_profile")
                .count(),
            2
        );
        assert_eq!(
            initial
                .iter()
                .filter(|call| call.as_str() == "rustix::fs::fsync")
                .count(),
            2
        );
        assert!(
            method_calls(
                continuity,
                "CurrentPhysicalFilePhase",
                "check_current_durability"
            )
            .is_empty()
        );
    }

    #[test]
    fn durability_options_require_explicit_live_ordering_and_barriers() {
        let good = "rw\nbarrier\ndata=ordered\nerrors=remount-ro\n";
        ext4_durability_options(good.as_bytes()).unwrap();
        ext4_durability_options(b"rw\nbarrier=1\ndata=ordered\ndax=never\n").unwrap();
        for bad in [
            good.replace("barrier\n", ""),
            good.replace("barrier\n", "barrier=0\n"),
            good.replace("data=ordered", "data=writeback"),
            good.replace("data=ordered", "data=journal"),
            good.replace("data=ordered\n", ""),
            good.replace("rw\n", "ro\n"),
            format!("{good}ro\n"),
            format!("{good}nobarrier\n"),
            format!("{good}noload\n"),
            format!("{good}norecovery\n"),
            format!("{good}journal_dev=8:17\n"),
            format!("{good}journal_path=/another-device\n"),
            format!("{good}journal_async_commit\n"),
            format!("{good}abort\n"),
            format!("{good}sb=2\n"),
            format!("{good}dax\n"),
            format!("{good}dax=always\n"),
            format!("{good}dax=inode\n"),
            format!("{good}data=ordered\n"),
            good.replace('\n', ","),
            good.trim_end().to_owned(),
        ] {
            assert!(ext4_durability_options(bad.as_bytes()).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn kernel_device_component_is_bound_to_the_actual_whole_block_device() {
        let good = "MAJOR=8\nMINOR=16\nDEVNAME=sdb\nDEVTYPE=disk\n";
        assert_eq!(kernel_block_name(good.as_bytes(), 8, 16).unwrap(), "sdb");
        for bad in [
            good.replace("MAJOR=8", "MAJOR=9"),
            good.replace("MINOR=16", "MINOR=17"),
            good.replace("DEVTYPE=disk", "DEVTYPE=partition"),
            good.replace("DEVNAME=sdb", "DEVNAME=../../sdb"),
            good.replace("DEVNAME=sdb", "DEVNAME="),
            format!("{good}DEVNAME=sdb\n"),
            good.replace("MAJOR=8", "MAJOR=08"),
            good.trim_end().to_owned(),
            "x".repeat(4097),
        ] {
            assert!(kernel_block_name(bad.as_bytes(), 8, 16).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn durability_superblock_requires_a_healthy_internal_journal() {
        let mut good = [0_u8; 1024];
        good[0x38..0x3a].copy_from_slice(&0xef53_u16.to_le_bytes());
        good[0x5c..0x60].copy_from_slice(&4_u32.to_le_bytes());
        good[0xe0..0xe4].copy_from_slice(&8_u32.to_le_bytes());
        ext4_internal_journal(&good).unwrap();
        for (offset, value) in [
            (0x38, 0),
            (0x3a, 2),
            (0x5c, 0),
            (0x60, 8),
            (0xe0, 0),
            (0xe4, 1),
        ] {
            let mut bad = good;
            bad[offset] = value;
            assert!(ext4_internal_journal(&bad).is_err(), "offset {offset}");
        }
        assert!(ext4_internal_journal(&good[..1023]).is_err());
        assert!(ext4_internal_journal(&[0_u8; 1025]).is_err());
    }

    #[test]
    fn kernel_options_refuse_duplicate_truncated_and_unbounded_metadata() {
        for bytes in [
            b"".as_slice(),
            b"rw\n\n",
            b"rw\nbarrier\nbarrier\n",
            b"rw\nnon graphic=value\n",
            b"rw\nbarrier\x00\n",
            b"rw\nbarrier",
        ] {
            assert!(kernel_lines(bytes, 8192).is_err());
        }
        let too_many = (0..129)
            .map(|v| format!("key{v}=value\n"))
            .collect::<String>();
        assert!(kernel_lines(too_many.as_bytes(), 8192).is_err());
    }

    #[test]
    fn exact_private_ext4_mount_refuses_aliases_propagation_and_partial_snapshots() {
        let good = b"91 1 8:16 / /state rw,nosuid - ext4 /dev/sdb rw\n";
        mount(good, 91, 8, 16).unwrap();
        for bad in [
            "91 1 8:17 / /state rw - ext4 /dev/sdb rw\n",
            "91 1 8:16 /sub /state rw - ext4 /dev/sdb rw\n",
            "91 1 8:16 / /state-copy rw - ext4 /dev/sdb rw\n",
            "91 1 8:16 / /state ro - ext4 /dev/sdb rw\n",
            "91 1 8:16 / /state rw shared:1 - ext4 /dev/sdb rw\n",
            "91 1 8:16 / /state rw - xfs /dev/sdb rw\n",
            "91 1 8:16 / /state rw - ext4 /dev/sdb ro\n",
            "91 1 8:16 / /state rw - ext4 /dev/sdb rw",
        ] {
            assert!(mount(bad.as_bytes(), 91, 8, 16).is_err());
        }
        let duplicate = [good.as_slice(), good.as_slice()].concat();
        assert!(mount(&duplicate, 91, 8, 16).is_err());
    }

    fn fixed_counter_adapter_shape(volume: &str, physical: &str) -> bool {
        let methods = [
            (
                true,
                "PendingCurrentVolume",
                "prepare_counter",
                r#"{
                let requested=std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    spend_counter_entry(&mut self.counter_entry_spent)?;
                    ensure!(self.state==ProviderRequestState::Fresh && self.resources.is_some() && self.phase.is_none() && self.request.state==ProviderRequestState::Fresh && self.request.reader.is_none(),"retained_counter_physical_preparation_spent");
                    let stage=self.request.stage.as_mut().ok_or_else(||anyhow::anyhow!("storage_native_input_stage_missing"))?;
                    counter.prepare(stage,self.policy,self.store,NativeRole::EpochController)
                }));
                if !matches!(&requested,Ok(Ok(()))) {counter.refuse();self.refuse();}
                match requested {Err(panic)=>std::panic::resume_unwind(panic),Ok(result)=>result,}
            }"#,
            ),
            (
                true,
                "PendingCurrentVolume",
                "post_counter",
                r#"{
                let posted=std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    if let Some(phase)=&mut self.phase {phase.post_counter(counter)}
                    else if let Some(reader)=&mut self.request.reader {counter.post_retained(&mut reader.stage)}
                    else {
                        let stage=self.request.stage.as_mut().ok_or_else(||anyhow::anyhow!("storage_native_input_stage_missing"))?;
                        counter.post_retained(stage)
                    }
                }));
                if !matches!(&posted,Ok(Ok(()))) {counter.refuse();self.refuse();}
                match posted {Err(panic)=>std::panic::resume_unwind(panic),Ok(result)=>result,}
            }"#,
            ),
            (
                true,
                "CurrentVolumePhase",
                "post_counter",
                r#"{
                let posted=std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {counter.post_retained(&mut self.reader.stage)}));
                if !matches!(&posted,Ok(Ok(()))) {counter.refuse();self.refuse();}
                match posted {Err(panic)=>std::panic::resume_unwind(panic),Ok(result)=>result,}
            }"#,
            ),
            (
                false,
                "PendingPhysicalAcquisition",
                "prepare_counter",
                r#"{
                let requested=std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    spend_counter_entry(&mut self.counter_entry_spent)?;
                    ensure!(self.state==PhysicalAcquisitionState::Fresh && self.inputs.is_some() && self.phase.is_none(),"retained_counter_physical_preparation_spent");
                    self.volume.prepare_counter(counter)
                }));
                if !matches!(&requested,Ok(Ok(()))) {counter.refuse();self.refuse();}
                match requested {Err(panic)=>std::panic::resume_unwind(panic),Ok(result)=>result,}
            }"#,
            ),
            (
                false,
                "PendingPhysicalAcquisition",
                "post_counter",
                r#"{
                let posted=std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    if let Some(phase)=&mut self.phase {phase.inner.phase.post_counter(counter)}
                    else {self.volume.post_counter(counter)}
                }));
                if !matches!(&posted,Ok(Ok(()))) {counter.refuse();self.refuse();}
                match posted {Err(panic)=>std::panic::resume_unwind(panic),Ok(result)=>result,}
            }"#,
            ),
            (
                true,
                "PendingCurrentVolume",
                "refuse",
                r#"{
                self.state=ProviderRequestState::Refused;
                self.counter_entry_spent=true;
                self.request.refuse();
                self.admitted_profile.valid.set(false);
                if let Some(resources)=self.resources.as_deref_mut() {resources.admission=VolumeAdmission::Refused;}
                if let Some(phase)=&mut self.phase {phase.refuse();}
            }"#,
            ),
            (
                false,
                "PendingPhysicalAcquisition",
                "refuse",
                r#"{
                self.state=PhysicalAcquisitionState::Refused;
                self.counter_entry_spent=true;
                self.volume.refuse();
                if let Some(inputs)=&mut self.inputs {inputs.disposition.refuse();}
                if let Some(phase)=&mut self.phase {phase.inner.disposition.refuse();phase.inner.phase.refuse();}
            }"#,
            ),
        ];
        let parsed = syn::parse_file(volume).unwrap();
        let body = parsed.items.into_iter().find_map(|item| match item {
            syn::Item::Fn(f) if f.sig.ident == "spend_counter_entry" => Some(f.block),
            _ => None,
        });
        let Some(body) = body else {
            return false;
        };
        let expected: syn::Block = syn::parse_quote!({
            ensure!(
                !std::mem::replace(spent, true),
                "retained_counter_preparation_entry_spent"
            );
            Ok(())
        });
        if retained_block_tokens(&body) != retained_block_tokens(&expected) {
            return false;
        }
        methods
            .into_iter()
            .all(|(is_volume, owner, name, expected)| {
                let Some(actual) =
                    retained_method(if is_volume { volume } else { physical }, owner, name)
                else {
                    return false;
                };
                let expected: syn::Block = syn::parse_str(expected).unwrap();
                retained_block_tokens(&actual) == retained_block_tokens(&expected)
            })
    }

    #[test]
    fn fixed_counter_preparation_uses_only_the_actual_input_stage_and_held_selection() {
        let volume = include_str!("native_volume.rs");
        let physical = include_str!("preparation/continuity.rs");
        assert!(fixed_counter_adapter_shape(volume, physical));
        for (is_volume, owner, method) in [
            (true, "PendingCurrentVolume", "prepare_counter"),
            (false, "PendingPhysicalAcquisition", "prepare_counter"),
        ] {
            let source = if is_volume { volume } else { physical };
            for replacement in [
                syn::parse_quote!({ Ok(()) }),
                syn::parse_quote!({
                    counter.refuse();
                    Ok(())
                }),
            ] {
                let changed =
                    retained_mutated_method(source, owner, method, |body| *body = replacement);
                assert!(!fixed_counter_adapter_shape(
                    if is_volume { &changed } else { volume },
                    if is_volume { physical } else { &changed }
                ));
            }
        }
    }

    #[test]
    fn fixed_counter_posts_visit_whole_reader_and_input_without_a_file_precheck_or_getter() {
        let volume = include_str!("native_volume.rs");
        let physical = include_str!("preparation/continuity.rs");
        assert!(fixed_counter_adapter_shape(volume, physical));
        for (is_volume, owner) in [
            (true, "PendingCurrentVolume"),
            (true, "CurrentVolumePhase"),
            (false, "PendingPhysicalAcquisition"),
        ] {
            let source = if is_volume { volume } else { physical };
            let missing = retained_mutated_method(source, owner, "post_counter", |body| {
                *body = syn::parse_quote!({ Ok(()) })
            });
            assert!(!fixed_counter_adapter_shape(
                if is_volume { &missing } else { volume },
                if is_volume { physical } else { &missing }
            ));
            let gated = retained_mutated_method(source, owner, "post_counter", |body| {
                let guard = if owner == "CurrentVolumePhase" {
                    syn::parse_quote!(self.resources.check_current(&mut self.reader)?;)
                } else {
                    syn::parse_quote!(self.require_checked()?;)
                };
                body.stmts.insert(0, guard);
            });
            assert!(!fixed_counter_adapter_shape(
                if is_volume { &gated } else { volume },
                if is_volume { physical } else { &gated }
            ));
        }
    }
    #[test]
    fn fixed_counter_entry_stays_spent_for_a_different_later_attempt() {
        // Only the real negative scalar primitive, no fake counter/stage/owner.
        let mut spent = false;
        for attempt in [11, 29, 47] {
            let result = super::spend_counter_entry(&mut spent);
            assert_eq!(result.is_ok(), attempt == 11);
            assert!(spent);
        }
        let volume = include_str!("native_volume.rs");
        let physical = include_str!("preparation/continuity.rs");
        assert!(fixed_counter_adapter_shape(volume, physical));
        for (is_volume, owner) in [
            (true, "PendingCurrentVolume"),
            (false, "PendingPhysicalAcquisition"),
        ] {
            let source = if is_volume { volume } else { physical };
            let reset = retained_mutated_method(source, owner, "refuse", |body| {
                body.stmts[1] = syn::parse_quote!(self.counter_entry_spent=false;);
            });
            assert!(!fixed_counter_adapter_shape(
                if is_volume { &reset } else { volume },
                if is_volume { physical } else { &reset }
            ));
            for mutation in 0..2 {
                let changed = retained_mutated_method(source, owner, "prepare_counter", |body| {
                    let requested = body.stmts.first_mut().unwrap();
                    let syn::Stmt::Local(local) = requested else {
                        panic!("actual requested capture")
                    };
                    let syn::Expr::Call(call) = &mut *local.init.as_mut().unwrap().expr else {
                        panic!("actual catch")
                    };
                    let syn::Expr::Call(wrapper) = &mut call.args[0] else {
                        panic!("actual wrapper")
                    };
                    let syn::Expr::Closure(closure) = &mut wrapper.args[0] else {
                        panic!("actual closure")
                    };
                    let syn::Expr::Block(capture) = &mut *closure.body else {
                        panic!("actual closed block")
                    };
                    if mutation == 0 {
                        capture.block.stmts.remove(0);
                    } else {
                        capture.block.stmts.swap(0, 1);
                    }
                });
                assert!(!fixed_counter_adapter_shape(
                    if is_volume { &changed } else { volume },
                    if is_volume { physical } else { &changed }
                ));
            }
        }
    }
}
