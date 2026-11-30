//! Controller-only native storage creation. The native factory consumes an
//! enrolled controller and performs real provider/device/mount acquisition.
//! Namespace, Kubernetes and volume DATA cannot construct the native owner.
//! Live profile qualification and current counter/writer admission are separate.

use super::controller::bootstrap_timing::BootstrapTiming;
use super::controller::evidence::{PreparationFailure, PreparationProgress, PreparationStep};
use super::controller::preparation_timing::{Operation, Timings};
use super::{firestore::Budget, native_clock::NativeAcquisition, seed_core::OriginalSeedCore};
use anyhow::{Result, ensure};
use day2_capabilities::{
    Digest,
    security_epoch::{EpochStore, bootstrap::InitialBootstrapPolicy},
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs::File, marker::PhantomData, rc::Rc, thread::ThreadId};

mod initial;
#[cfg(test)]
pub(super) use initial::request_binding_fixture;
pub(in crate::security_epoch) use initial::{
    AppBackupPhysical, AppBackupPhysicalTail, ControllerBackupPhysical, PendingControllerStorageAcquisition,
    PendingControllerStoragePhase,
};
mod native_volume;
pub(crate) use initial::{
    AppInitialStorageContinuity, CurrentAppStorageBootstrapPhase, CurrentAppStoragePhase,
    CurrentControllerStoragePhase, CurrentStorageBootstrapPhase, InitialStorageContinuity,
    InitialStorageOutcome,
};
pub(crate) use native_volume::AuthenticationStoreFiles;
pub(in crate::security_epoch) use native_volume::HistoricalKeyAvailability;
pub(crate) use native_volume::NativeApprovalSource;
use native_volume::NativeVolumeObservation;
pub(in crate::security_epoch) use native_volume::{PendingBackupOperationLock, PendingBackupRoot};
pub(in crate::security_epoch) use native_volume::{
    RestoreCreatorRoot, restore_staging_root_path_data,
};
mod persistent_disk;
pub(in crate::security_epoch) use persistent_disk::PersistentDiskSelection;
mod preparation;
#[cfg(test)]
pub(in crate::security_epoch) use preparation::lifecycle_fixture;
#[cfg(all(test, target_os = "linux"))]
pub(in crate::security_epoch) use preparation::tests::lifecycle_file::FileFixture;
pub(crate) use preparation::{
    AppFileContinuity, AppPreparedFile, BeforeAttemptRefusal, CurrentPhysicalFilePhase,
    CurrentPreparedFilePhase, NativeOriginalPreparationOutcome, OriginalCreatorFd,
    PreparationCoordinator, PreparedFileContinuity, PreparedFileProjection, PreparedInitialFile,
    PreparedRetentionOutcome, RefusedOriginalPreparation,
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SelectionData {
    policy: InitialBootstrapPolicy,
    store: EpochStore,
    seed: OriginalSeedCore,
}

/// Checked selection DATA; neither the name nor its digest supplies an issuer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ReviewedStorageSelection {
    data: SelectionData,
    digest: Digest,
}

impl ReviewedStorageSelection {
    pub(super) fn decode(bytes: &[u8]) -> Result<Self> {
        ensure!(bytes.len() <= 65_536, "storage_selection_bound");
        let value: serde_json::Value = crate::json::decode(bytes)?;
        ensure!(value.is_object(), "storage_selection_object_required");
        for field in ["policy", "store", "seed"] {
            ensure!(
                value.get(field).is_some_and(serde_json::Value::is_object),
                "storage_selection_record_object_required"
            );
        }
        let data: SelectionData = serde_json::from_value(value)?;
        data.policy.validate(&BTreeMap::from([(
            data.policy.epoch_store.id.clone(),
            data.store.clone(),
        )]))?;
        data.seed.validate(&data.policy, &data.store)?;
        let digest = Digest::of(&("day2-native-storage-selection-v1", &data))?;
        Ok(Self { data, digest })
    }

    pub(super) fn digest(&self) -> &Digest {
        &self.digest
    }

    pub(super) fn policy(&self) -> &InitialBootstrapPolicy {
        &self.data.policy
    }

    pub(super) fn store(&self) -> &EpochStore {
        &self.data.store
    }

    pub(super) fn seed(&self) -> &OriginalSeedCore {
        &self.data.seed
    }
}

#[derive(PartialEq, Eq)]
struct DirectoryIdentity {
    #[cfg(target_os = "linux")]
    filesystem: rustix::fs::FsWord,
    device_major: u32,
    device_minor: u32,
    inode: u64,
    mount: u64,
}

/// Retains the actual enrolled stage and provider/mount owners. The controlled
/// filesystem fixture remains a distinct test-only variant, never a fallback.
enum StorageIssuerOwner<'role> {
    Native(Box<NativeVolumeObservation<'role>>),
    #[cfg(test)]
    UnqualifiedFilesystemFixture {
        domain: Digest,
        process: u32,
        thread: ThreadId,
    },
}

impl StorageIssuerOwner<'_> {
    fn check_current(
        &mut self,
        directory: &File,
        identity: &DirectoryIdentity,
        acquisition: &mut NativeAcquisition,
    ) -> Result<()> {
        let sample = acquisition.sample()?;
        let _ = &sample;
        match *self {
            Self::Native(ref mut volume) => volume.check_directory(directory, identity),
            #[cfg(test)]
            Self::UnqualifiedFilesystemFixture {
                ref domain,
                process,
                ref thread,
            } => {
                ensure!(
                    sample.domain == *domain
                        && std::process::id() == process
                        && std::thread::current().id() == *thread,
                    "storage_fixture_owner_changed"
                );
                Ok(())
            }
        }
    }
}

enum StorageRefusal {
    CurrentCheckFailed,
    PreparationFailed,
}

/// The native factory owns fixed file operations and the actual enrolled
/// controller/provider anchors. No descriptor
/// getter, AsFd/AsRawFd, clone/dup/export or callback API is supplied.
pub(crate) struct NativeStorageCreationAuthority<'role> {
    selection: ReviewedStorageSelection,
    directory: File,
    identity: DirectoryIdentity,
    issuer: StorageIssuerOwner<'role>,
    preparation: Budget,
    process: u32,
    thread: ThreadId,
    refusal: Option<StorageRefusal>,
    local: PhantomData<Rc<()>>,
}

impl<'role> NativeStorageCreationAuthority<'role> {
    /// The only native creation factory consumes an actual enrolled controller
    /// stage and performs the fixed provider/device/mount acquisition itself.
    /// Nothing accepts an issuer flag, parsed provider proof or caller FD.
    pub(super) fn acquire_initial(
        stage: crate::security_epoch::native_enrollment::EnrolledRoleStage<'role>,
        policy: &InitialBootstrapPolicy,
        store: &EpochStore,
        timings: &Timings,
    ) -> Result<(Self, NativeAcquisition)> {
        let mut volume = timings
            .measure(Operation::VolumeAcquisition, || {
                NativeVolumeObservation::acquire(stage, policy, store, timings.clone())
            })
            .map_err(|error| PreparationFailure::at(PreparationStep::StorageAcquisition, error))?;
        let seed = volume
            .original_seed()
            .map_err(|error| PreparationFailure::at(PreparationStep::Seed, error))?;
        let selection = ReviewedStorageSelection::decode(&serde_json::to_vec(&SelectionData {
            policy: policy.clone(),
            store: store.clone(),
            seed,
        })?)?;
        let (directory, identity, mut acquisition) = volume
            .create_initial_directory()
            .map_err(|error| PreparationFailure::at(PreparationStep::PrivateDirectory, error))?;
        let preparation = acquisition.budget()?;
        let mut authority = Self {
            selection,
            directory,
            identity,
            issuer: StorageIssuerOwner::Native(Box::new(volume)),
            preparation,
            process: std::process::id(),
            thread: std::thread::current().id(),
            refusal: None,
            local: PhantomData,
        };
        authority.check_current(&mut acquisition)?;
        Ok((authority, acquisition))
    }

    fn timings(&self) -> Timings {
        match &self.issuer {
            StorageIssuerOwner::Native(volume) => volume.timings(),
            #[cfg(test)]
            StorageIssuerOwner::UnqualifiedFilesystemFixture { .. } => Timings::disabled(),
        }
    }
    pub(super) fn check_current(&mut self, acquisition: &mut NativeAcquisition) -> Result<()> {
        let result = (|| {
            ensure!(self.refusal.is_none(), "storage_creation_authority_refused");
            self.preparation.remaining_native(acquisition)?;
            ensure!(
                std::process::id() == self.process && std::thread::current().id() == self.thread,
                "storage_creation_owner_changed"
            );
            let identity = directory_identity(&self.directory)?;
            ensure!(identity == self.identity, "storage_creation_anchor_changed");
            self.preparation.remaining_native(acquisition)?;
            // The native issuer performs current role, original provider lease,
            // actual device/mount and fresh private-anchor path joins.
            self.issuer
                .check_current(&self.directory, &self.identity, acquisition)?;
            self.preparation.remaining_native(acquisition)?;
            Ok(())
        })();
        if result.is_err() {
            self.refusal = Some(StorageRefusal::CurrentCheckFailed);
            acquisition.refuse();
        }
        result
    }

    /// This refusal retains every owned descriptor; it grants no retry or
    /// future use and cannot be cleared by another acquisition.
    fn refuse_preparation(&mut self, acquisition: &mut NativeAcquisition) {
        self.refusal = Some(StorageRefusal::PreparationFailed);
        acquisition.refuse();
    }

    /// Only unqualified filesystem fault controls may create a test owner.
    /// This is not runtime, role, provider, volume or P3 qualification.
    #[cfg(test)]
    fn filesystem_fixture(
        selection: ReviewedStorageSelection,
        directory: File,
        acquisition: &mut NativeAcquisition,
    ) -> Result<Self> {
        let result = (|| {
            let sample = acquisition.sample()?;
            let preparation = acquisition.budget()?;
            let process = std::process::id();
            let thread = std::thread::current().id();
            let identity = directory_identity(&directory)?;
            acquisition.remaining()?;
            let mut authority = Self {
                selection,
                directory,
                identity,
                issuer: StorageIssuerOwner::UnqualifiedFilesystemFixture {
                    domain: sample.domain,
                    process,
                    thread,
                },
                preparation,
                process,
                thread,
                refusal: None,
                local: PhantomData,
            };
            authority.check_current(acquisition)?;
            Ok(authority)
        })();
        if result.is_err() {
            acquisition.refuse();
        }
        result
    }
}

#[cfg(target_os = "linux")]
fn directory_identity(file: &File) -> Result<DirectoryIdentity> {
    use rustix::fs::{AtFlags, StatxFlags};
    ensure!(
        file.metadata()?.is_dir(),
        "storage_creation_directory_required"
    );
    let filesystem = rustix::fs::fstatfs(file)?;
    let mask = StatxFlags::INO | StatxFlags::MNT_ID;
    let observed = rustix::fs::statx(file, "", AtFlags::EMPTY_PATH, mask)?;
    ensure!(
        observed.stx_mask & mask.bits() == mask.bits()
            && observed.stx_ino != 0
            && observed.stx_mnt_id != 0,
        "storage_creation_anchor_identity_required"
    );
    Ok(DirectoryIdentity {
        filesystem: filesystem.f_type,
        device_major: observed.stx_dev_major,
        device_minor: observed.stx_dev_minor,
        inode: observed.stx_ino,
        mount: observed.stx_mnt_id,
    })
}

#[cfg(not(target_os = "linux"))]
fn directory_identity(_file: &File) -> Result<DirectoryIdentity> {
    anyhow::bail!("storage_creation_directory_platform_unsupported")
}

#[cfg(test)]
mod tests;

/// One fixed Controller startup operation. Only a successfully checked native
/// creator can be retained. All error paths stop the caller; there is no
/// conversion of a refused/unknown original into a new candidate or adoption.
pub(in crate::security_epoch) fn prepare_controller_initial(
    metadata: &crate::store::InitialStoreMetadata,
    stage: crate::security_epoch::native_enrollment::EnrolledRoleStage<'_>,
    policy: &InitialBootstrapPolicy,
    store: &EpochStore,
    timings: &Timings,
) -> Result<PreparedFileContinuity> {
    let (authority, mut acquisition) =
        NativeStorageCreationAuthority::acquire_initial(stage, policy, store, timings)?;
    let mut progress = PreparationProgress {
        acquired_us: acquisition.last_checked_elapsed_micros(),
        ..PreparationProgress::default()
    };
    let layout = timings.measure(Operation::Image, || {
        preparation::ReviewedFileLayout::prepare(metadata, &authority.selection, &mut acquisition)
    });
    progress.image_us = acquisition.last_checked_elapsed_micros();
    let layout = layout.map_err(|error| {
        PreparationFailure::with_progress(PreparationStep::ImageAdmission, error, progress)
    })?;
    let outcome = timings.measure(Operation::OriginalFile, || {
        preparation::prepare_original_file(authority, &layout, &mut acquisition)
    });
    progress.prepared_us = acquisition.last_checked_elapsed_micros();
    match outcome {
        NativeOriginalPreparationOutcome::Prepared(creator) => {
            let original = PreparedInitialFile::retain_original(creator, layout, acquisition);
            match original.retain_for_current_phases() {
                PreparedRetentionOutcome::Retained(file) => Ok(*file),
                PreparedRetentionOutcome::Refused { original, error } => {
                    let _refused_original = original;
                    Err(PreparationFailure::with_progress(
                        PreparationStep::OriginalRetention,
                        error,
                        progress,
                    ))
                }
            }
        }
        NativeOriginalPreparationOutcome::RefusedBeforeAttempt(original) => {
            let _refused_original = original;
            Err(PreparationFailure::with_progress(
                PreparationStep::OriginalPreparation,
                anyhow::anyhow!("native_controller_initial_preparation_refused"),
                progress,
            ))
        }
        NativeOriginalPreparationOutcome::RefusedAfterAttempt(original) => {
            let _refused_original = original;
            Err(PreparationFailure::with_progress(
                PreparationStep::OriginalPreparation,
                anyhow::anyhow!("native_controller_initial_preparation_unknown"),
                progress,
            ))
        }
    }
}

/// Fixed read-only authentication/provider-metadata diagnostic frontier under
/// ONE original interval; errors stop it permanently. No /state/block open,
/// mount adoption, seed, private-directory/file factory, SQLite open, provider
/// mutation or owner is returned. Existing originals are never inspected.
/// Full Controller authentication precedes the provider path, as it does in
/// bootstrap, finishing within the SAME original first five seconds as role
/// acquisition. The separately signed metadata purpose then bounds provider
/// I/O; it never enters the initial first-holder or actual bootstrap paths.
/// This measures the sequential auth/provider frontier only: no App rendezvous,
/// file/durability cost, current writer, successful bootstrap or cause is proved.
pub(in crate::security_epoch) fn observe_preparation_read_only(
    mut stage: crate::security_epoch::native_enrollment::EnrolledRoleStage<'_>,
    policy: &InitialBootstrapPolicy,
    store: &EpochStore,
    trace: &BootstrapTiming,
) -> Result<()> {
    let provider =
        trace
            .timings()
            .measure(Operation::BootstrapAuthentication, || {
                // Retain genuine material, not a copied credential or parsed proof.
                // This diagnostic never consumes it into the fixed writer. The actual
                // provider metadata reads stay fresh; only this same-stage authenticated
                // material is reused, never a preceding observation or permission.
                let reads = crate::security_epoch::authenticated_reads::AuthenticatedReads::acquire_storage_metadata_observation(
            policy,
            store,
            &mut stage,
        )
        .and_then(crate::security_epoch::authenticated_reads::AuthenticatedReads::retain_storage_metadata_observation)
        .map_err(|error| PreparationFailure::at(PreparationStep::BootstrapTransport, error))?;
                reads
                    .into_provider_observation(&mut stage, policy, store, trace.timings())
                    .map_err(|error| {
                        PreparationFailure::at(PreparationStep::BootstrapTransport, error)
                    })
            })?;
    native_volume::observe_provider_read_only(stage, policy, store, trace, provider)
}
