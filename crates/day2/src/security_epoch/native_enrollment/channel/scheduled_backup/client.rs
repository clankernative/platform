//! Unadmitted Job-side socket custody only. Connecting and sending Hello is
//! neither protected scheduler provenance nor a native role/source permission.
//! The one public Offer is comparison DATA only. No private image/right,
//! descriptor getter, native peer authentication, ACK or upload path exists here.

use super::{PATH, configure, idle_open, require_idle_socket_profile, wait};
use crate::security_epoch::{
    native_clock::{NativeAcquisition, PendingNativeNarrow},
    native_enrollment::{
        birth::{self, PolicyFileOwner},
        issuer_costs::HashCosts,
        owner::BackupSubmitOriginal,
        policy::EnrollmentPolicy,
        process::{SelfSnapshot, pidfs_data as root_data},
        protocol::{self, PidfsComparisonData, backup_handoff},
        scheduled_backup_client_result::{settle, settle_offer},
    },
    scheduled_backup::requester,
};
use anyhow::{Context, Result, ensure};
use day2_capabilities::Digest;
use rustix::{
    event::PollFlags,
    fs::OFlags,
    net::{self, AddressFamily, SendFlags, SocketFlags, SocketType},
};
use std::{
    fs::File,
    io::{IoSliceMut, Read},
    marker::PhantomData,
    os::{fd::AsFd, unix::fs::MetadataExt},
    rc::Rc,
    thread::ThreadId,
};

const JOB_INPUT_PATHS: [&str; 3] = [
    "/etc/day2/backup-job/job-name",
    "/etc/day2/backup-job/job-uid",
    "/etc/day2/backup-job/pod-uid",
];
const MAX_JOB_INPUT_BYTES: u64 = 63;

// Observed file comparison DATA only. Actual Files stay in the SAME client.
#[derive(PartialEq, Eq)]
struct JobInputStamp {
    device: u64,
    inode: u64,
    mount: u64,
    length: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Progress {
    Captured,
    SocketHeld,
    Connected,
    HelloAttempted,
    HelloSent,
    OfferAttempted,
    OfferReceived,
    Refused,
}

/// This is a resource client, not an admitted Job. The real Controller must
/// still authenticate the actual sender, protected CREATE and final request.
/// Its clock is solely this client's wait bound, never the Controller's saved
/// BackupSubmitOriginal, Offer.original or a native connection/role clock.
pub(super) struct UnadmittedScheduledBackupClient {
    socket: Option<File>,
    original: NativeAcquisition,
    self_attempted: bool,
    policy: Option<EnrollmentPolicy>,
    policy_file: Option<PolicyFileOwner>,
    self_process: Option<crate::security_epoch::NativeProcessObservation>,
    self_namespace: Option<crate::security_epoch::NativeNamespaceObservation>,
    self_current: Option<SelfSnapshot>,
    // Actual kernel resources, not receiving or requester authority.
    self_root: Option<File>,
    self_root_data: Option<PidfsComparisonData>,
    connection_root: Option<File>,
    connection_root_data: Option<PidfsComparisonData>,
    requester_nonce: Option<Digest>,
    offer_packet: Option<net::ReceivedPidfdPacket>,
    offer_root_data: Option<PidfsComparisonData>,
    offer: Option<backup_handoff::SignedControllerOfferData>,
    submit_attempted: bool,
    submit_checked: bool,
    submit_wire: Option<Vec<u8>>,
    job_inputs: [Option<File>; 3],
    job_input_stamps: [Option<JobInputStamp>; 3],
    job_input_bytes: [Vec<u8>; 3],
    // Intent/Submit freeze belongs to THIS one-shot preparation. The later
    // capture/Ready context remains unavailable, with no DATA-taking initializer.
    courier_intent: Option<Vec<u8>>,
    courier_request_wire: Option<Vec<u8>>,
    courier_socket: Option<File>,
    courier_connector: Option<File>,
    courier_receive_attempted: bool,
    courier_receive: net::PidfdReceiveAttempt,
    courier_packet: Option<net::ReceivedPidfdTransferPacket>,
    courier_wire: [u8; backup_handoff::MAX_COURIER_READY_BYTES],
    courier_ready: Option<backup_handoff::SignedCourierReadyData>,
    courier_parent: Option<BackupSubmitOriginal>,
    courier_narrow: PendingNativeNarrow,
    courier_narrow_attempted: bool,
    courier_child: Option<NativeAcquisition>,
    courier_child_guard: Option<BackupSubmitOriginal>,
    // EXISTING Controller→Job packets, distinct from the later FourRights
    // forwarding set: two capture rights, then one completion-page right.
    courier_capture: Option<net::ReceivedPidfdTransferPacket>,
    courier_source_page: Option<net::ReceivedPidfdTransferPacket>,
    progress: Progress,
    process: u32,
    thread: ThreadId,
    local: PhantomData<Rc<()>>,
}

impl UnadmittedScheduledBackupClient {
    /// One fixed resource attempt. No configuration, path, descriptor, payload,
    /// caller clock or purported native-owner input can supply this client.
    pub(super) fn connect_hello() -> Result<Self> {
        // begin samples the actual clock before its own entropy. No later
        // connection, wait, nonce or packet recaptures or renews this interval.
        let original = NativeAcquisition::begin(5)?;
        let mut client = Self {
            socket: None,
            original,
            self_attempted: false,
            policy: None,
            policy_file: None,
            self_process: None,
            self_namespace: None,
            self_current: None,
            self_root: None,
            self_root_data: None,
            connection_root: None,
            connection_root_data: None,
            requester_nonce: None,
            offer_packet: None,
            offer_root_data: None,
            offer: None,
            submit_attempted: false,
            submit_checked: false,
            submit_wire: None,
            job_inputs: [None, None, None],
            job_input_stamps: [None, None, None],
            job_input_bytes: [Vec::new(), Vec::new(), Vec::new()],
            courier_intent: None,
            courier_request_wire: None,
            courier_socket: None,
            courier_connector: None,
            courier_receive_attempted: false,
            courier_receive: net::PidfdReceiveAttempt::new(),
            courier_packet: None,
            courier_wire: [0; backup_handoff::MAX_COURIER_READY_BYTES],
            courier_ready: None,
            courier_parent: None,
            courier_narrow: PendingNativeNarrow::empty(),
            courier_narrow_attempted: false,
            courier_child: None,
            courier_child_guard: None,
            courier_capture: None,
            courier_source_page: None,
            progress: Progress::Captured,
            process: std::process::id(),
            thread: std::thread::current().id(),
            local: PhantomData,
        };
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            client.capture_reviewed_self()?;
            client.connect_and_send_hello()
        }));
        // Retain the actual socket while BOTH independent posts are attempted,
        // including on an error or unwind. Returning an Err drops it only after
        // these real checks; no remembered PID, path or receipt substitutes.
        let socket_post =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| client.check_socket()));
        let self_post =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| client.check_self_root()));
        let connection_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            client.check_connection_root()
        }));
        let native_post = client.post_reviewed_self();
        let clock_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            client.original.remaining().map(|_| ())
        }));
        if !matches!(&requested, Ok(Ok(())))
            || !matches!(&socket_post, Ok(Ok(())))
            || !matches!(&self_post, Ok(Ok(())))
            || !matches!(&connection_post, Ok(Ok(())))
            || !matches!(&native_post, Ok(Ok(())))
            || !matches!(&clock_post, Ok(Ok(())))
        {
            client.refuse();
        }
        settle(
            requested,
            socket_post,
            self_post,
            connection_post,
            native_post,
            clock_post,
        )?;
        Ok(client)
    }

    /// Receive one bounded public comparison on the actual Hello socket.
    /// Retaining credentials/PIDFD does not authenticate a Controller, syscall
    /// writer or creator. No source or later receiving grant follows from Ok.
    pub(super) fn receive_offer_data(&mut self) -> Result<()> {
        let requested =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.receive_offer_once()));
        let socket_post =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check_socket()));
        let packet_post =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check_offer_packet()));
        let self_post =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check_self_root()));
        let connection_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check_connection_root()
        }));
        let native_post = self.post_reviewed_self();
        let clock_post = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.original.remaining().map(|_| ())
        }));
        if !matches!(&requested, Ok(Ok(())))
            || !matches!(&socket_post, Ok(Ok(())))
            || !matches!(&packet_post, Ok(Ok(())))
            || !matches!(&self_post, Ok(Ok(())))
            || !matches!(&connection_post, Ok(Ok(())))
            || !matches!(&native_post, Ok(Ok(())))
            || !matches!(&clock_post, Ok(Ok(())))
        {
            self.refuse();
        }
        settle_offer(
            requested,
            socket_post,
            packet_post,
            self_post,
            connection_post,
            native_post,
            clock_post,
        )
    }

    /// Closed continuation on THIS Job resource root. Fixed Submit-send and
    /// later capture prerequisites refuse before any Ready wait or handoff.
    /// A received header cannot supply the independently frozen request.
    pub(super) fn receive_ready_and_handoff_closed(&mut self) -> Result<std::convert::Infallible> {
        let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.prepare_submit_data()?;
            require_submit_send_closed()?;
            require_frozen_courier_submit_closed()?;
            self.require_courier_context()?;
            self.receive_courier_ready_once()?;
            self.handoff_capture_closed()
        }));
        // Every actual partial resource remains in this SAME client while
        // each independent post is attempted, including Err and unwind.
        let controller_socket =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check_socket()));
        let controller_message =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check_offer_packet()));
        let controller_connection = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check_connection_root()
        }));
        let capture_packets = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.post_courier_capture_packets()
        }));
        let own_root =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check_self_root()));
        let native_self = self.post_reviewed_self();
        let job_inputs =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.post_job_inputs()));
        let courier_socket =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.post_courier_socket()));
        let courier_message =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.post_courier_message()));
        let courier_connector = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.post_courier_connector()
        }));
        let courier_job = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.post_courier_ready_job()
        }));
        let originals = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.post_courier_originals()
        }));
        let results = [
            requested,
            controller_socket,
            controller_message,
            controller_connection,
            capture_packets,
            own_root,
            native_self,
            job_inputs,
            courier_socket,
            courier_message,
            courier_connector,
            courier_job,
            originals,
        ];
        if results.iter().any(|r| !matches!(r, Ok(Ok(())))) {
            self.refuse();
        }
        crate::security_epoch::bootstrap::settle_scheduled_backup_posts(results)
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))?;
        anyhow::bail!("backup_courier_forwarding_unavailable")
    }

    fn prepare_submit_data(&mut self) -> Result<()> {
        let requested =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.prepare_submit_once()));
        let socket = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check_socket()));
        let message =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check_offer_packet()));
        let connection = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check_connection_root()
        }));
        let self_root =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check_self_root()));
        let inputs =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.post_job_inputs()));
        let native_self = self.post_reviewed_self();
        let original = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.original.remaining().map(|_| ())
        }));
        let results = [
            requested,
            socket,
            message,
            connection,
            self_root,
            inputs,
            native_self,
            original,
        ];
        if results.iter().any(|r| !matches!(r, Ok(Ok(())))) {
            self.refuse();
        }
        crate::security_epoch::bootstrap::settle_scheduled_backup_posts(results)
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))?;
        self.submit_checked = true;
        Ok(())
    }

    fn prepare_submit_once(&mut self) -> Result<()> {
        ensure!(
            !std::mem::replace(&mut self.submit_attempted, true)
                && !self.submit_checked
                && self.submit_wire.is_none()
                && self.courier_intent.is_none(),
            "backup_client_submit_preparation_spent"
        );
        self.check_window()?;
        ensure!(
            self.progress == Progress::OfferReceived,
            "backup_client_submit_before_offer"
        );
        self.check_offer_packet()?;
        self.check_connection_root()?;
        self.check_self_root()?;
        let policy = self
            .policy
            .as_ref()
            .context("backup_client_policy_missing")?;
        let offer = self.offer.as_ref().context("backup_client_offer_missing")?;
        offer.verify_key_lineage_data(
            policy,
            self.requester_nonce
                .as_ref()
                .context("backup_client_requester_nonce_missing")?,
        )?;
        self.capture_job_inputs()?;
        let policy = self.policy.as_ref().expect("same admitted policy");
        let selected = policy
            .scheduled_backup
            .as_ref()
            .context("backup_client_policy_disabled")?;
        let offer = self.offer.as_ref().expect("same verified Offer");
        self.courier_intent = Some(requester::complete_offer_intent_data(
            selected,
            &policy.store,
            std::str::from_utf8(&self.job_input_bytes[0])
                .map_err(|_| anyhow::anyhow!("backup_job_input_encoding"))?,
            std::str::from_utf8(&self.job_input_bytes[1])
                .map_err(|_| anyhow::anyhow!("backup_job_input_encoding"))?,
            std::str::from_utf8(&self.job_input_bytes[2])
                .map_err(|_| anyhow::anyhow!("backup_job_input_encoding"))?,
            &offer.data.offer,
        )?);
        self.submit_wire = Some(requester::encode_submit_data(
            self.courier_intent.as_ref().expect("same retained Intent"),
        )?);
        self.require_frozen_submit_data()
    }

    fn require_frozen_submit_data(&mut self) -> Result<()> {
        self.check_window()?;
        let intent = self
            .courier_intent
            .as_ref()
            .context("backup_client_submit_intent_missing")?;
        let wire = self
            .submit_wire
            .as_ref()
            .context("backup_client_submit_wire_missing")?;
        ensure!(
            requester::decode_submit_data(wire)? == *intent,
            "backup_client_frozen_submit_changed"
        );
        let policy = self
            .policy
            .as_ref()
            .context("backup_client_policy_missing")?;
        let offer = self.offer.as_ref().context("backup_client_offer_missing")?;
        offer.verify_key_lineage_data(
            policy,
            self.requester_nonce
                .as_ref()
                .context("backup_client_requester_nonce_missing")?,
        )?;
        requester::require_submit_offer_data(intent, &offer.data.offer)?;
        requester::require_issuer_cohort_data(intent, &offer.data.certificate.digest()?)
    }

    fn capture_job_inputs(&mut self) -> Result<()> {
        ensure!(
            self.job_inputs.iter().all(Option::is_none)
                && self.job_input_stamps.iter().all(Option::is_none)
                && self.job_input_bytes.iter().all(Vec::is_empty),
            "backup_job_input_occupied"
        );
        for (index, path) in JOB_INPUT_PATHS.iter().enumerate() {
            self.original.remaining()?;
            self.job_inputs[index] = Some(File::from(rustix::fs::openat2(
                rustix::fs::CWD,
                *path,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
                rustix::fs::Mode::empty(),
                rustix::fs::ResolveFlags::NO_SYMLINKS | rustix::fs::ResolveFlags::NO_MAGICLINKS,
            )?));
            let file = self.job_inputs[index]
                .as_ref()
                .expect("installed actual projected file");
            self.job_input_stamps[index] = Some(job_input_stamp_data(file, &mut self.original)?);
            file.take(MAX_JOB_INPUT_BYTES + 1)
                .read_to_end(&mut self.job_input_bytes[index])?;
            ensure!(
                self.job_input_bytes[index].len() as u64
                    == self.job_input_stamps[index]
                        .as_ref()
                        .expect("same stamp")
                        .length,
                "backup_job_input_length_changed"
            );
            self.post_job_input(index)?;
        }
        Ok(())
    }

    fn post_job_input(&mut self, index: usize) -> Result<()> {
        if let Some(file) = &self.job_inputs[index] {
            let actual = job_input_stamp_data(file, &mut self.original)?;
            ensure!(
                self.job_input_stamps[index].as_ref() == Some(&actual),
                "backup_job_input_changed"
            );
            let named = rustix::fs::statx(
                rustix::fs::CWD,
                JOB_INPUT_PATHS[index],
                rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
                rustix::fs::StatxFlags::INO | rustix::fs::StatxFlags::MNT_ID,
            )?;
            ensure!(
                named.stx_mask
                    & (rustix::fs::StatxFlags::INO | rustix::fs::StatxFlags::MNT_ID).bits()
                    == (rustix::fs::StatxFlags::INO | rustix::fs::StatxFlags::MNT_ID).bits()
                    && named.stx_ino == actual.inode
                    && named.stx_mnt_id == actual.mount,
                "backup_job_input_name_changed"
            );
        } else {
            ensure!(
                self.job_input_stamps[index].is_none() && self.job_input_bytes[index].is_empty(),
                "backup_job_input_missing"
            );
        }
        self.original.remaining().map(|_| ())
    }

    fn post_job_inputs(&mut self) -> Result<()> {
        let name =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.post_job_input(0)));
        let job = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.post_job_input(1)));
        let pod = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.post_job_input(2)));
        crate::security_epoch::bootstrap::settle_scheduled_backup_posts([name, job, pod])
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    }

    fn require_courier_context(&mut self) -> Result<()> {
        ensure!(self.submit_checked, "backup_client_submit_not_settled");
        self.require_frozen_submit_data()?;
        self.check_window()?;
        self.check_offer_packet()?;
        self.check_connection_root()?;
        let policy = self
            .policy
            .as_ref()
            .context("backup_client_policy_missing")?;
        let offer = self.offer.as_ref().context("backup_client_offer_missing")?;
        offer.verify_key_lineage_data(
            policy,
            self.requester_nonce
                .as_ref()
                .context("backup_client_requester_nonce_missing")?,
        )?;
        let intent = self
            .courier_intent
            .as_ref()
            .context("backup_courier_frozen_intent_missing")?;
        requester::require_submit_offer_data(intent, &offer.data.offer)?;
        requester::require_issuer_cohort_data(intent, &offer.data.certificate.digest()?)?;
        let request = backup_handoff::decode_courier_request_data(
            self.courier_request_wire
                .as_ref()
                .context("backup_courier_request_missing")?,
        )?;
        ensure!(
            request.intent == Digest::new(intent),
            "backup_courier_frozen_intent_changed"
        );
        // Native roots for BOTH existing Controller packets remain required;
        // incoming capture/header DATA never fills the frozen intent above.
        self.post_courier_capture_packets()?;
        ensure!(
            self.courier_capture.is_some() && self.courier_source_page.is_some(),
            "backup_courier_capture_context_missing"
        );
        Ok(())
    }

    fn receive_courier_ready_once(&mut self) -> Result<()> {
        require_frozen_courier_submit_closed()?;
        ensure!(
            !std::mem::replace(&mut self.courier_receive_attempted, true)
                && self.courier_packet.is_none()
                && self.courier_ready.is_none()
                && self.courier_parent.is_none(),
            "backup_courier_ready_spent"
        );
        self.courier_parent = Some(BackupSubmitOriginal::capture(&mut self.original)?);
        self.require_courier_context()?;
        self.post_courier_socket()?;
        self.post_courier_connector()?;
        receive_ready_packet_once_data(
            self.courier_socket
                .as_ref()
                .context("backup_courier_socket_missing")?,
            &mut self.courier_receive,
            &mut self.courier_packet,
            &mut self.courier_wire,
            &mut self.original,
        )?;
        let count = match self.courier_packet.as_ref() {
            Some(net::ReceivedPidfdTransferPacket::NoRights(packet)) => packet.bytes,
            _ => anyhow::bail!("backup_courier_ready_profile"),
        };
        self.courier_ready = Some(backup_handoff::decode_courier_ready_data(
            &self.courier_wire[..count],
        )?);
        let policy = self.policy.as_ref().expect("same protected policy");
        let offer = self.offer.as_ref().expect("same verified Offer");
        let ready = self
            .courier_ready
            .as_ref()
            .expect("retained complete Ready DATA");
        ready.verify_data(
            policy,
            &offer.data.certificate.digest()?,
            self.courier_request_wire
                .as_ref()
                .expect("same frozen request"),
        )?;
        ensure!(
            ready.data.job.matches_process_data(
                &self
                    .self_current
                    .as_ref()
                    .context("backup_courier_self_missing")?
                    .data
            ),
            "backup_courier_ready_job_changed"
        );
        self.post_courier_message()?;
        self.post_courier_connector()?;
        self.check_self_root()?;
        self.post_courier_ready_job()?;
        // Parsing a matching boot/namespace claim is not physical clock
        // qualification. This fixed missing native supplier is STILL closed.
        require_courier_clock_qualification_closed()?;
        self.narrow_ready_original()?;
        Ok(())
    }

    fn narrow_ready_original(&mut self) -> Result<()> {
        require_courier_clock_qualification_closed()?;
        let ready = self
            .courier_ready
            .as_ref()
            .context("backup_courier_ready_missing")?;
        let sample = self.original.sample()?;
        ensure!(
            std::time::Duration::from_nanos(ready.data.issuer_original.sample_ns) <= sample.elapsed,
            "backup_courier_ready_future_sample"
        );
        ensure!(
            !std::mem::replace(&mut self.courier_narrow_attempted, true)
                && self.courier_child.is_none()
                && self.courier_child_guard.is_none(),
            "backup_courier_ready_narrow_spent"
        );
        self.courier_child = Some(self.original.narrow_retained(
            5,
            std::time::Duration::from_nanos(ready.data.issuer_original.deadline_ns),
            &mut self.courier_narrow,
        )?);
        self.courier_child_guard = Some(BackupSubmitOriginal::capture(
            self.courier_child
                .as_mut()
                .expect("retained actual negative child"),
        )?);
        self.post_courier_originals()
    }

    fn post_courier_originals(&mut self) -> Result<()> {
        let parent = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if let Some(parent) = &mut self.courier_parent {
                parent.check(&mut self.original)
            } else if !self.courier_receive_attempted {
                self.original.remaining().map(|_| ())
            } else {
                let clock = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    self.original.remaining().map(|_| ())
                }));
                crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
                    Ok(Err(anyhow::anyhow!("backup_courier_parent_guard_missing"))),
                    clock,
                ])
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
            }
        }));
        let child = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            match (&mut self.courier_child, &mut self.courier_child_guard) {
                (Some(child), Some(guard)) => guard.check(child),
                (Some(child), None) => {
                    let sampled = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        child.remaining().map(|_| ())
                    }));
                    crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
                        Ok(Err(anyhow::anyhow!("backup_courier_child_guard_missing"))),
                        sampled,
                    ])
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
                }
                (None, None) if !self.courier_narrow_attempted => Ok(()),
                (None, None) => {
                    self.courier_narrow.refuse();
                    self.original.refuse();
                    anyhow::bail!("backup_courier_child_partial_or_missing")
                }
                (None, Some(_)) => anyhow::bail!("backup_courier_child_missing"),
            }
        }));
        let actual_parent = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.original.remaining().map(|_| ())
        }));
        crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
            parent,
            child,
            actual_parent,
        ])
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    }

    fn post_courier_socket(&mut self) -> Result<()> {
        if let Some(socket) = &self.courier_socket {
            self.original.remaining()?;
            require_idle_socket_profile(socket)?;
            ensure!(
                rustix::fs::fcntl_getfl(socket)?.contains(OFlags::NONBLOCK),
                "backup_courier_socket_blocking"
            );
            idle_open(socket)?;
            self.original.remaining()?;
        } else {
            ensure!(
                !self.courier_receive_attempted,
                "backup_courier_socket_missing"
            );
        }
        Ok(())
    }

    fn post_courier_message(&mut self) -> Result<()> {
        if let Some(packet) = &self.courier_packet {
            let net::ReceivedPidfdTransferPacket::NoRights(packet) = packet else {
                anyhow::bail!("backup_courier_ready_profile");
            };
            let actual = root_data(packet.process.as_fd(), &mut self.original)?;
            if let Some(ready) = &self.courier_ready {
                ensure!(
                    actual == ready.data.issuer_self,
                    "backup_courier_ready_message_changed"
                );
            }
        } else {
            ensure!(
                !self.courier_receive_attempted,
                "backup_courier_ready_packet_missing"
            );
        }
        Ok(())
    }

    fn post_courier_connector(&mut self) -> Result<()> {
        if let Some(connector) = &self.courier_connector {
            let actual = root_data(connector.as_fd(), &mut self.original)?;
            if let Some(ready) = &self.courier_ready {
                ensure!(
                    actual == ready.data.issuer_self,
                    "backup_courier_ready_connector_changed"
                );
            }
        } else {
            ensure!(
                !self.courier_receive_attempted,
                "backup_courier_connector_missing"
            );
        }
        Ok(())
    }

    fn post_courier_ready_job(&mut self) -> Result<()> {
        if let Some(ready) = &self.courier_ready {
            let root = self
                .self_root
                .as_ref()
                .context("backup_courier_self_root_missing")?;
            let actual = root_data(root.as_fd(), &mut self.original)?;
            ensure!(
                ready.data.job_message == actual && ready.data.job_connection == actual,
                "backup_courier_ready_job_roots_changed"
            );
            ensure!(
                ready.data.job.matches_process_data(
                    &self
                        .self_current
                        .as_ref()
                        .context("backup_courier_self_missing")?
                        .data
                ),
                "backup_courier_ready_job_changed"
            );
        }
        Ok(())
    }

    fn post_courier_capture_packets(&mut self) -> Result<()> {
        let capture = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let Some(packet) = &self.courier_capture else {
                return Ok(());
            };
            let net::ReceivedPidfdTransferPacket::Rights(received) = packet else {
                anyhow::bail!("backup_courier_capture_profile");
            };
            ensure!(
                matches!(&received.rights, net::ReceivedPidfdRights::Two(_)),
                "backup_courier_capture_profile"
            );
            let actual = root_data(received.packet.process.as_fd(), &mut self.original)?;
            ensure!(
                self.connection_root_data.as_ref() == Some(&actual),
                "backup_courier_capture_actor_changed"
            );
            Ok(())
        }));
        let page = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let Some(packet) = &self.courier_source_page else {
                return Ok(());
            };
            let net::ReceivedPidfdTransferPacket::Rights(received) = packet else {
                anyhow::bail!("backup_courier_source_page_profile");
            };
            ensure!(
                matches!(&received.rights, net::ReceivedPidfdRights::One(_)),
                "backup_courier_source_page_profile"
            );
            let actual = root_data(received.packet.process.as_fd(), &mut self.original)?;
            ensure!(
                self.connection_root_data.as_ref() == Some(&actual),
                "backup_courier_source_page_actor_changed"
            );
            Ok(())
        }));
        crate::security_epoch::bootstrap::settle_scheduled_backup_posts([capture, page])
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    }

    fn handoff_capture_closed(&mut self) -> Result<()> {
        // No send call or descriptor list is constructed. The SAME retained
        // Controller endpoint/two capture rights/one page remain in this root.
        anyhow::bail!("backup_courier_forwarding_unavailable")
    }

    fn receive_offer_once(&mut self) -> Result<()> {
        self.check_window()?;
        self.check_self_root()?;
        self.check_connection_root()?;
        ensure!(
            self.progress == Progress::HelloSent
                && self.offer_packet.is_none()
                && self.offer_root_data.is_none()
                && self.offer.is_none(),
            "backup_client_offer_spent"
        );
        // Spend before receive, wait, parsing or any subsequent post. Neither
        // a failed attempt nor a valid-looking packet permits another receive.
        self.progress = Progress::OfferAttempted;
        let mut bytes = [0_u8; backup_handoff::MAX_CONTROLLER_OFFER_BYTES];
        let socket = self
            .socket
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("backup_client_socket_missing"))?;
        // The receiver can report Io after consuming a packet (for example a
        // descriptor metadata failure). Readiness waits spend the SAME original;
        // once receive is entered EVERY error is terminal, including AGAIN/INTR.
        wait(socket, PollFlags::IN, &mut self.original)?;
        self.original.remaining()?;
        let packet = net::recv_pidfd_packet(socket, &mut [IoSliceMut::new(&mut bytes)])?;
        // Retain a successful packet before any metadata, parsing or post.
        self.offer_packet = Some(packet);
        self.offer_root_data = Some(root_data(
            self.offer_packet
                .as_ref()
                .expect("retained Offer packet")
                .process
                .as_fd(),
            &mut self.original,
        )?);
        self.check_offer_packet()?;
        let count = self
            .offer_packet
            .as_ref()
            .expect("retained Offer packet")
            .bytes;
        self.offer = Some(backup_handoff::decode_controller_offer_data(
            &bytes[..count],
        )?);
        let offer = self.offer.as_ref().expect("retained whole offer proof");
        ensure!(
            self.requester_nonce.as_ref() == Some(&offer.data.offer.requester_nonce),
            "backup_client_offer_nonce_changed"
        );
        self.check_offer_packet()?;
        // Do not compare endpoint-local socket cookies across the pair. The
        // returned lineage remains untrusted public comparison DATA here.
        // This client supplies neither independent trust nor peer admission.
        self.progress = Progress::OfferReceived;
        Ok(())
    }

    fn check_offer_packet(&mut self) -> Result<()> {
        ensure!(
            self.process == std::process::id() && self.thread == std::thread::current().id(),
            "backup_client_packet_owner_changed"
        );
        let packet = self
            .offer_packet
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("backup_client_offer_packet_missing"))?;
        ensure!(
            packet.bytes > 0 && packet.bytes <= backup_handoff::MAX_CONTROLLER_OFFER_BYTES,
            "backup_client_offer_packet_bound"
        );
        let actual = root_data(packet.process.as_fd(), &mut self.original)?;
        ensure!(
            self.offer_root_data.as_ref() == Some(&actual),
            "backup_client_offer_root_changed"
        );
        if let Some(offer) = &self.offer {
            offer.data.roots.validate_data()?;
            ensure!(
                offer.data.roots.controller_self == actual
                    && self.connection_root_data.as_ref()
                        == Some(&offer.data.roots.controller_self)
                    && self.self_root_data.as_ref() == Some(&offer.data.roots.hello_message)
                    && self.self_root_data.as_ref() == Some(&offer.data.roots.hello_connection),
                "backup_client_offer_roots_changed"
            );
        }
        // No numeric-PID, credential, executable, role or CREATE inference.
        // Explicit credentials can affect which process this PIDFD denotes.
        Ok(())
    }

    /// Fixed protected selection and real own-process facts only. Holding this
    /// trust file or self snapshot grants no requester, CREATE or role.
    fn capture_reviewed_self(&mut self) -> Result<()> {
        ensure!(
            !std::mem::replace(&mut self.self_attempted, true)
                && self.progress == Progress::Captured
                && self.socket.is_none()
                && self.policy.is_none()
                && self.policy_file.is_none()
                && self.self_process.is_none()
                && self.self_namespace.is_none()
                && self.self_current.is_none()
                && self.self_root.is_none()
                && self.self_root_data.is_none(),
            "backup_client_self_spent"
        );
        let (policy, file) = birth::admit_policy(&mut self.original)?;
        // Inert installation of BOTH actual results before selection or any
        // later fallible snapshot operation. Posts never reload another file.
        self.policy_file = Some(file);
        self.policy = Some(policy);
        let code = self
            .policy
            .as_ref()
            .expect("installed actual policy")
            .scheduled_backup
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("backup_client_policy_disabled"))?
            .executable
            .clone();
        SelfSnapshot::acquire_into(
            &code,
            &mut self.original,
            &HashCosts::disabled(),
            &mut self.self_process,
            &mut self.self_namespace,
            &mut self.self_current,
        )?;
        self.self_root = Some(File::from(rustix::process::pidfd_open(
            rustix::process::getpid(),
            rustix::process::PidfdFlags::empty(),
        )?));
        self.self_root_data = Some(root_data(
            self.self_root
                .as_ref()
                .expect("installed actual self root")
                .as_fd(),
            &mut self.original,
        )?);
        self.check_window()?;
        self.check_self_root()
    }

    // Entered owners are checked independently, including a partial snapshot.
    // This is already-evaluated result DATA, never an ownership projection.
    fn post_reviewed_self(&mut self) -> std::thread::Result<Result<()>> {
        let policy = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            match &mut self.policy_file {
                Some(file) => file.check(&mut self.original),
                None => Ok(()),
            }
        }));
        let process = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if let Some(snapshot) = &mut self.self_current {
                snapshot.process.check(&mut self.original)
            } else if let Some(process) = &mut self.self_process {
                process.check(&mut self.original)
            } else {
                Ok(())
            }
        }));
        let namespace = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if let Some(snapshot) = &mut self.self_current {
                snapshot.namespace.check(&mut self.original)
            } else if let Some(namespace) = &mut self.self_namespace {
                namespace.check(&mut self.original)
            } else {
                Ok(())
            }
        }));
        let original = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.original.remaining().map(|_| ())
        }));
        if [&policy, &process, &namespace, &original]
            .iter()
            .any(|r| !matches!(r, Ok(Ok(()))))
        {
            self.refuse();
        }
        crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
            policy, process, namespace, original,
        ])
    }

    fn connect_and_send_hello(&mut self) -> Result<()> {
        self.check_window()?;
        ensure!(
            self.progress == Progress::Captured && self.socket.is_none(),
            "backup_client_connect_spent"
        );
        let socket = net::socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )?;
        // Infallible ownership moves before configure/connect/any postcheck.
        // Nothing replaces or takes a populated socket slot on a failure.
        self.socket = Some(File::from(socket));
        self.progress = Progress::SocketHeld;
        let socket = self
            .socket
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("backup_client_socket_missing"))?;
        configure(socket)?;
        require_idle_socket_profile(socket)?;
        // A failed or interrupted connect is not repaired with a reconnect.
        net::connect(socket, &net::SocketAddrUnix::new(PATH)?)?;
        self.progress = Progress::Connected;
        self.check_socket()?;
        self.check_window()?;
        // This actual peer is acquired only after connect, independently of
        // the retained self root captured before any socket work.
        self.connection_root = Some(File::from(nix::sys::socket::getsockopt(
            self.socket.as_ref().expect("installed actual socket"),
            nix::sys::socket::sockopt::PeerPidfd,
        )?));
        self.connection_root_data = Some(root_data(
            self.connection_root
                .as_ref()
                .expect("installed actual connection root")
                .as_fd(),
            &mut self.original,
        )?);
        ensure!(
            self.self_root_data.as_ref().map(|data| &data.boot)
                == self.connection_root_data.as_ref().map(|data| &data.boot),
            "backup_client_root_boot_changed"
        );
        self.check_self_root()?;
        self.check_connection_root()?;
        // Spend this one Hello before entropy, encoding or the first send.
        // Unsent AGAIN/INTR may wait under the SAME bound; a successful/partial
        // send or any other error can never start a second Hello attempt.
        self.progress = Progress::HelloAttempted;
        self.requester_nonce = Some(protocol::nonce("scheduled-backup-client-hello")?);
        let bytes = requester::encode_hello_data(
            self.requester_nonce
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("backup_client_nonce_missing"))?
                .clone(),
        )?;
        ensure!(
            bytes.len() <= requester::MAX_HELLO_BYTES,
            "backup_client_hello_bound"
        );
        loop {
            self.check_window()?;
            let socket = self
                .socket
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("backup_client_socket_missing"))?;
            match net::send(socket, &bytes, SendFlags::DONTWAIT | SendFlags::NOSIGNAL) {
                Ok(count) => {
                    ensure!(count == bytes.len(), "backup_client_partial_hello");
                    break;
                }
                Err(rustix::io::Errno::AGAIN | rustix::io::Errno::INTR) => {
                    wait(socket, PollFlags::OUT, &mut self.original)?;
                }
                Err(error) => return Err(error.into()),
            }
        }
        self.progress = Progress::HelloSent;
        self.check_window()?;
        self.check_socket()
    }

    // Inspect installed partial roots BEFORE requiring saved comparison DATA.
    // A failed second acquisition never suppresses the first owner's post.
    fn check_self_root(&mut self) -> Result<()> {
        if let Some(root) = &self.self_root {
            let actual = root_data(root.as_fd(), &mut self.original)?;
            ensure!(
                self.self_root_data.as_ref() == Some(&actual),
                "backup_client_self_root_changed"
            );
        } else {
            ensure!(
                !self.self_attempted
                    && self.self_root_data.is_none()
                    && matches!(
                        self.progress,
                        Progress::Captured
                            | Progress::SocketHeld
                            | Progress::Connected
                            | Progress::Refused
                    ),
                "backup_client_self_root_missing"
            );
        }
        Ok(())
    }

    fn check_connection_root(&mut self) -> Result<()> {
        if let Some(root) = &self.connection_root {
            let actual = root_data(root.as_fd(), &mut self.original)?;
            ensure!(
                self.connection_root_data.as_ref() == Some(&actual),
                "backup_client_connection_root_changed"
            );
        } else {
            ensure!(
                self.connection_root_data.is_none()
                    && matches!(
                        self.progress,
                        Progress::Captured
                            | Progress::SocketHeld
                            | Progress::Connected
                            | Progress::Refused
                    ),
                "backup_client_connection_root_missing"
            );
        }
        Ok(())
    }

    fn check_window(&mut self) -> Result<()> {
        ensure!(
            self.progress != Progress::Refused
                && self.process == std::process::id()
                && self.thread == std::thread::current().id(),
            "backup_client_owner_changed_or_refused"
        );
        ensure!(
            self.self_attempted && self.policy.is_some(),
            "backup_client_self_unentered"
        );
        self.policy_file
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("backup_client_policy_owner_missing"))?
            .check(&mut self.original)?;
        self.self_current
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("backup_client_snapshot_missing"))?
            .check(&mut self.original)?;
        self.original.remaining().map(|_| ())
    }

    fn check_socket(&self) -> Result<()> {
        ensure!(
            self.process == std::process::id() && self.thread == std::thread::current().id(),
            "backup_client_socket_owner_changed"
        );
        let Some(socket) = &self.socket else {
            ensure!(
                self.progress == Progress::Captured,
                "backup_client_socket_missing"
            );
            return Ok(());
        };
        require_idle_socket_profile(socket)?;
        ensure!(
            rustix::fs::fcntl_getfl(socket)?.contains(OFlags::NONBLOCK),
            "backup_client_socket_blocking"
        );
        if matches!(
            self.progress,
            Progress::Connected
                | Progress::HelloAttempted
                | Progress::HelloSent
                | Progress::OfferAttempted
                | Progress::OfferReceived
        ) {
            idle_open(socket)?;
        }
        Ok(())
    }

    fn refuse(&mut self) {
        self.progress = Progress::Refused;
        self.courier_receive.refuse();
        self.courier_narrow.refuse();
        if let Some(child) = &mut self.courier_child {
            child.refuse();
        }
        self.original.refuse();
    }
}

fn job_input_stamp_data(file: &File, original: &mut NativeAcquisition) -> Result<JobInputStamp> {
    original.remaining()?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file()
            && meta.uid() == 0
            && meta.gid() == 0
            && meta.mode() & 0o7777 == 0o444
            && meta.len() > 0
            && meta.len() <= MAX_JOB_INPUT_BYTES,
        "backup_job_input_profile"
    );
    ensure!(
        rustix::fs::fstatvfs(file)?
            .f_flag
            .contains(rustix::fs::StatVfsMountFlags::RDONLY),
        "backup_job_input_writable_mount"
    );
    let mounted = rustix::fs::statx(
        file,
        "",
        rustix::fs::AtFlags::EMPTY_PATH,
        rustix::fs::StatxFlags::INO | rustix::fs::StatxFlags::MNT_ID,
    )?;
    let mask = rustix::fs::StatxFlags::INO | rustix::fs::StatxFlags::MNT_ID;
    ensure!(
        mounted.stx_mask & mask.bits() == mask.bits()
            && mounted.stx_ino == meta.ino()
            && mounted.stx_ino != 0
            && mounted.stx_mnt_id != 0,
        "backup_job_input_mount"
    );
    original.remaining()?;
    Ok(JobInputStamp {
        device: meta.dev(),
        inode: meta.ino(),
        mount: mounted.stx_mnt_id,
        length: meta.len(),
        modified: (meta.mtime(), meta.mtime_nsec()),
        changed: (meta.ctime(), meta.ctime_nsec()),
    })
}

fn require_submit_send_closed() -> Result<()> {
    anyhow::bail!("backup_client_submit_send_unavailable")
}

fn require_frozen_courier_submit_closed() -> Result<()> {
    anyhow::bail!("backup_courier_frozen_submit_unavailable")
}

fn require_courier_clock_qualification_closed() -> Result<()> {
    anyhow::bail!("backup_courier_native_clock_qualification_unavailable")
}

/// Fixed mechanical NoRights receive only. It supplies packet/DATA custody,
/// not an issuer, qualified clock, Source, requester or receiving permission.
fn receive_ready_packet_once_data(
    socket: &File,
    receive: &mut net::PidfdReceiveAttempt,
    packet: &mut Option<net::ReceivedPidfdTransferPacket>,
    wire: &mut [u8; backup_handoff::MAX_COURIER_READY_BYTES],
    original: &mut NativeAcquisition,
) -> Result<()> {
    ensure!(packet.is_none(), "backup_courier_ready_packet_occupied");
    wait(socket, PollFlags::IN, original)?;
    original.remaining()?;
    receive.receive_once(
        socket,
        &mut [IoSliceMut::new(wire)],
        net::PidfdReceiveProfile::NoRights,
    )?;
    *packet = receive.take_validated_data();
    let Some(net::ReceivedPidfdTransferPacket::NoRights(actual)) = packet else {
        anyhow::bail!("backup_courier_ready_profile");
    };
    ensure!(
        actual.bytes > 0 && actual.bytes <= wire.len(),
        "backup_courier_ready_bound"
    );
    original.remaining().map(|_| ())
}

impl Drop for UnadmittedScheduledBackupClient {
    fn drop(&mut self) {
        // Negative and I/O-free. There is no completion/role conversion.
        self.refuse();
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
            let _ = <UnadmittedScheduledBackupClient as Ambiguous<_>>::check;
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
    assert_not_impl!(rustix::fd::AsFd);
    assert_not_impl!(std::os::fd::AsRawFd);
    assert_not_impl!(std::ops::Deref);
};

#[cfg(test)]
mod courier_ready_mechanical_tests {
    use super::*;

    fn pair_data() -> Result<(File, File)> {
        let (left, right) = net::socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )?;
        configure(&left)?;
        configure(&right)?;
        Ok((File::from(left), File::from(right)))
    }

    #[test]
    fn real_no_rights_ready_receive_retains_packet_and_occupied_retry_does_not_consume_next()
    -> Result<()> {
        let (send, receive_socket) = pair_data()?;
        let payload = b"mechanical Ready comparison DATA";
        assert_eq!(
            net::send(&send, payload, SendFlags::DONTWAIT | SendFlags::NOSIGNAL)?,
            payload.len()
        );
        let mut original = NativeAcquisition::begin(5)?;
        let mut attempt = net::PidfdReceiveAttempt::new();
        let mut packet = None;
        let mut wire = [0; backup_handoff::MAX_COURIER_READY_BYTES];
        receive_ready_packet_once_data(
            &receive_socket,
            &mut attempt,
            &mut packet,
            &mut wire,
            &mut original,
        )?;
        let Some(net::ReceivedPidfdTransferPacket::NoRights(actual)) = &packet else {
            panic!("strict NoRights packet");
        };
        assert_eq!(&wire[..actual.bytes], payload);
        let actual_root = root_data(actual.process.as_fd(), &mut original)?;
        let self_root = rustix::process::pidfd_open(
            rustix::process::getpid(),
            rustix::process::PidfdFlags::empty(),
        )?;
        assert!(actual_root == root_data(self_root.as_fd(), &mut original)?);
        assert!(
            backup_handoff::decode_courier_ready_data(&wire[..actual.bytes]).is_err(),
            "a genuine kernel receipt is not a signed Ready transcript"
        );
        let next = b"next mechanical packet";
        net::send(&send, next, SendFlags::DONTWAIT | SendFlags::NOSIGNAL)?;
        assert!(
            receive_ready_packet_once_data(
                &receive_socket,
                &mut attempt,
                &mut packet,
                &mut wire,
                &mut original
            )
            .is_err()
        );
        let mut next_attempt = net::PidfdReceiveAttempt::new();
        let mut next_packet = None;
        receive_ready_packet_once_data(
            &receive_socket,
            &mut next_attempt,
            &mut next_packet,
            &mut wire,
            &mut original,
        )?;
        let Some(net::ReceivedPidfdTransferPacket::NoRights(actual)) = next_packet else {
            panic!("second strict packet");
        };
        assert_eq!(&wire[..actual.bytes], next);
        Ok(())
    }

    #[test]
    fn real_ready_receive_refuses_unexpected_rights_and_retains_failed_attempt_without_repair()
    -> Result<()> {
        use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage};
        use std::{io::IoSlice, mem::MaybeUninit};
        let (send, receive_socket) = pair_data()?;
        let file = tempfile::tempfile()?;
        let fds = [file.as_fd()];
        let mut storage = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut ancillary = SendAncillaryBuffer::new(&mut storage);
        assert!(ancillary.push(SendAncillaryMessage::ScmRights(&fds)));
        net::sendmsg(
            &send,
            &[IoSlice::new(b"unexpected right")],
            &mut ancillary,
            SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
        )?;
        let mut original = NativeAcquisition::begin(5)?;
        let mut attempt = net::PidfdReceiveAttempt::new();
        let mut packet = None;
        let mut wire = [0; backup_handoff::MAX_COURIER_READY_BYTES];
        assert!(
            receive_ready_packet_once_data(
                &receive_socket,
                &mut attempt,
                &mut packet,
                &mut wire,
                &mut original
            )
            .is_err()
        );
        assert!(packet.is_none());
        // The whole refused attempt is still held. It cannot become fresh even
        // when a later packet has the right ancillary shape.
        net::send(&send, b"later", SendFlags::DONTWAIT | SendFlags::NOSIGNAL)?;
        assert!(
            receive_ready_packet_once_data(
                &receive_socket,
                &mut attempt,
                &mut packet,
                &mut wire,
                &mut original
            )
            .is_err()
        );
        assert!(packet.is_none());
        Ok(())
    }

    #[test]
    fn real_ready_receive_preserves_exact_cap_and_refuses_oversize_without_clipping() -> Result<()>
    {
        for extra in [0, 1] {
            let (send, receive_socket) = pair_data()?;
            let payload = vec![b'x'; backup_handoff::MAX_COURIER_READY_BYTES + extra];
            assert_eq!(
                net::send(&send, &payload, SendFlags::DONTWAIT | SendFlags::NOSIGNAL)?,
                payload.len()
            );
            let mut original = NativeAcquisition::begin(5)?;
            let mut attempt = net::PidfdReceiveAttempt::new();
            let mut packet = None;
            let mut wire = [0; backup_handoff::MAX_COURIER_READY_BYTES];
            let result = receive_ready_packet_once_data(
                &receive_socket,
                &mut attempt,
                &mut packet,
                &mut wire,
                &mut original,
            );
            assert_eq!(result.is_ok(), extra == 0);
            if extra == 0 {
                let Some(net::ReceivedPidfdTransferPacket::NoRights(actual)) = packet else {
                    panic!("exact packet");
                };
                assert_eq!(actual.bytes, wire.len());
                assert_eq!(wire.as_slice(), payload.as_slice());
            } else {
                assert!(
                    packet.is_none(),
                    "truncation cannot supply an accepted prefix"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn missing_submit_and_native_clock_prerequisites_never_become_positive() {
        for _ in 0..32 {
            assert!(require_submit_send_closed().is_err());
            assert!(require_frozen_courier_submit_closed().is_err());
            assert!(require_courier_clock_qualification_closed().is_err());
        }
    }
}
