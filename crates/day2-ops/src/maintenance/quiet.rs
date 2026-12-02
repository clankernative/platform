//! Activation's quiet stop. A migration refuses a store holding runnable work
//! (`migration_requires_drained_invocations`), and an app's own schedules put
//! work in flight on a grid the clock alone derives (`k * interval + anchor`,
//! UTC; see `day2::schedules`). So while the source still serves, that refusal
//! of the online rehearsal is transient: the session declines the checkpoint
//! (`admitted: false`), and Maintain.roc discards it, waits as long as the
//! session says and retakes it, until the source has drained. The session
//! admits a drained checkpoint as the last before the stop only when no bound
//! schedule occurrence, nor the catch-up a just-started source offers, can
//! fall between that snapshot and the stop. Work found in the stopped store
//! anyway (unscheduled, deferred, or from a schedule too frequent to step
//! around) restores the source on its image, before the confirmation and the
//! fence, and the run prepares again in a new session, a bounded number of
//! times. A count that does not fall, or that outlasts the deadline, fails
//! naming it. The count is the migration's own: what
//! `day2::recovery::MigrationAbandons` leaves runnable.
//!
//! Nothing here abandons, skips or reorders work: the source finishes it.
use super::*;
use day2::{recovery::MigrationAbandons, schedules::Schedule};
use std::{fs, time::Duration};

/// What the target's migration says, in its own words, of runnable work.
const NOT_DRAINED: &str = "migration_requires_drained_invocations";
/// The wait before a refused online snapshot is retaken.
const ONLINE_PAUSE_MS: i64 = 15_000;
/// No online snapshot is retaken later than this after a session's first.
const ONLINE_DEADLINE_MS: i64 = 600_000;
/// Intervals in a row between refused snapshots, none spanning a schedule
/// occurrence, over which the count did not fall: a backlog, not a tick.
const STALLED_INTERVALS: u32 = 3;
/// A source offers an occurrence within its 10-second schedule tick of the
/// grid instant, or of becoming Ready for the ones it missed; the rest covers
/// clock skew between the runner and the node.
const OCCURRENCE_SLACK_MS: i64 = 15_000;
/// From the stop decision until the source runs nothing: the stop's own
/// checks, the scale-down and the pod's graceful termination.
const STOP_LEAD_MS: i64 = 45_000;
/// The longest wait a declined online checkpoint asks for: until the slack
/// past an occurrence at most the stop lead ahead.
const LONGEST_WAIT_MS: i64 = STOP_LEAD_MS + OCCURRENCE_SLACK_MS;
/// How long activation's first operation claim waits out a scheduled backup
/// that holds the app's operation lease, and how often it asks again.
const LEASE_WAIT_MS: i64 = 300_000;
const LEASE_POLL_MS: i64 = 10_000;
/// What a scheduled backup or release holding the operation lease refuses with.
const LEASE_BUSY: &str = "another_backup_or_release_owns_this_app";
/// Sessions one `maintain activate` may take: the first, and one more after
/// each of two stops that found runnable work.
pub const ACTIVATION_ATTEMPTS: u32 = 3;
/// The longest an activation session waits before its stop: for the lease,
/// for online snapshots to stop being retaken, and for one last retake. Its
/// helper lives this much longer than other operations' (`pod_deadline_seconds`).
pub(super) const PREPARATION_WAIT_SECONDS: u32 =
    ((LEASE_WAIT_MS + ONLINE_DEADLINE_MS + LONGEST_WAIT_MS) / 1_000) as u32;
/// The name the journal gives a just-started source's catch-up.
const SOURCE_START: &str = "source start";

#[derive(Default)]
pub(super) struct Quiet {
    /// When the online snapshot being rehearsed started (ms since the epoch).
    snapshot_ms: Option<i64>,
    /// When this session's first online snapshot started.
    first_ms: Option<i64>,
    /// Each refused online snapshot: when it started and the work it held.
    refused: Vec<(i64, u64)>,
    /// Intervals in a row between refused snapshots, none spanning an
    /// occurrence, over which the count did not fall.
    stalled: u32,
    /// The online checkpoint the session declined, for Maintain.roc to
    /// discard and then wait out before it takes the next.
    retake: Option<Retake>,
    /// The work the stopped store held, once this session may restart.
    restart: Option<u64>,
}

#[derive(Clone, Copy)]
struct Retake {
    resume_ms: i64,
    discarded: bool,
}

/// What activation reads of a digest-verified artifact: its declared
/// operations and schedules, each in its exact declared form.
#[derive(Deserialize)]
struct Declarations {
    #[serde(default)]
    operations: Vec<day2::artifact::Operation>,
    #[serde(default)]
    schedules: Vec<day2::artifact::Schedule>,
}

/// The earliest occurrence of `schedules` after `after_ms` and no later than
/// `until_ms`, with its schedule's name.
pub(super) fn next_occurrence(
    schedules: &[Schedule],
    after_ms: i64,
    until_ms: i64,
) -> Option<(String, i64)> {
    schedules
        .iter()
        .map(|schedule| {
            (
                schedule.name.clone(),
                schedule.occurrence_at(after_ms) + schedule.interval_ms,
            )
        })
        .filter(|(_, at)| *at <= until_ms)
        .min_by_key(|(_, at)| *at)
}

fn stamp(ms: i64) -> Result<String> {
    crate::offsite::utc_stamp(std::time::UNIX_EPOCH + Duration::from_millis(u64::try_from(ms)?))
}

impl Session {
    /// Number this session within its run; only activation takes more than one.
    pub fn attempt(mut self, attempt: u32) -> Result<Self> {
        ensure!(
            (1..=ACTIVATION_ATTEMPTS).contains(&attempt)
                && (attempt == 1 || self.operation == Operation::Activate),
            "activation_attempts_exhausted"
        );
        self.attempt = attempt;
        if attempt > 1 {
            self.record(
                "attempt",
                json!({"attempt": attempt, "of": ACTIVATION_ATTEMPTS}),
            )?;
            eprintln!(
                "== activation attempt {attempt} of {ACTIVATION_ATTEMPTS}; journal {}",
                self.journal.display()
            );
        }
        Ok(self)
    }

    pub fn request_digest(&self) -> &str {
        &self.request_digest
    }

    /// The online backup starts now; its snapshot is no older than this.
    pub(super) fn online_snapshot_started(&mut self) -> Result<()> {
        ensure!(
            self.state.quiet.retake.is_none(),
            "online_checkpoint_retake_out_of_order"
        );
        let now = self.tools.clock.now_ms()?;
        self.state.quiet.snapshot_ms = Some(now);
        self.state.quiet.first_ms.get_or_insert(now);
        Ok(())
    }

    fn declarations(&self, artifact_id: &str) -> Result<Declarations> {
        let path = self
            .work
            .path()
            .join("artifacts")
            .join(artifact_id)
            .join("artifact.json");
        serde_json::from_slice(&fs::read(&path)?).context("artifact declarations")
    }

    /// One of the session's private instance copies, exactly as day2 reads it.
    fn instance(&self, name: &str) -> Result<day2::artifact::Instance> {
        day2::artifact::Instance::from_bytes(&fs::read(self.work.path().join(name))?)
    }

    /// The source's schedules its instance binds and has not disabled: the
    /// only ones that put work in flight before the stop.
    fn bound_schedules(&self) -> Result<Vec<Schedule>> {
        let instance = self.instance("current-instance.json")?;
        let bindings = &instance
            .apps
            .get(&self.request.app)
            .context("instance app")?
            .schedules;
        self.declarations(&self.request.artifact_id)?
            .schedules
            .iter()
            .filter(|declared| {
                bindings
                    .get(&declared.name)
                    .is_some_and(|binding| !binding.disabled)
            })
            .map(|declared| day2::schedules::from_declaration(&self.request.app, declared))
            .collect()
    }

    /// When the source began serving, from its Ready condition as `open` read
    /// it. It offers the occurrences it missed while stopped then, off the grid.
    fn source_ready_ms(&self) -> Option<i64> {
        self.incumbent.as_ref()?["status"]["conditions"]
            .as_array()?
            .iter()
            .find(|condition| condition["type"] == "Ready" && condition["status"] == "True")?
            ["lastTransitionTime"]
            .as_str()
            .and_then(day2::google_workspace_calendar::rfc3339_seconds)
            .map(|seconds| seconds * 1_000)
    }

    /// The earliest moment after `after_ms` and no later than `until_ms` at
    /// which the source offers schedule work: an occurrence of `schedules`,
    /// or its catch-up on becoming Ready.
    fn offered_between(
        &self,
        schedules: &[Schedule],
        after_ms: i64,
        until_ms: i64,
    ) -> Option<(String, i64)> {
        let start = self
            .source_ready_ms()
            .filter(|at| (after_ms + 1..=until_ms).contains(at))
            .map(|at| (SOURCE_START.to_owned(), at));
        next_occurrence(schedules, after_ms, until_ms)
            .into_iter()
            .chain(start)
            .min_by_key(|(_, at)| *at)
    }

    /// The work the session's verified checkpoint copy holds that the
    /// migration requires drained, by the migration's own rule: the copy
    /// migrates under the instance it was given (the target for a
    /// StatefulSet, the current one for a Deployment), and its store's
    /// activated artifact, the source's, names what its scheduler resumes.
    fn undrained_in_checkpoint(&self) -> Result<u64> {
        // The plan names the artifact the migration loaded from this copy;
        // count by it only when it is the request's, whose declarations the
        // session verified, rather than assume they agree.
        let plan = self.state.plan.as_ref().context("migration plan")?;
        let verified = format!("sha256:{}", self.request.artifact_id);
        ensure!(
            plan["source_artifact"].as_str() == Some(verified.as_str()),
            "activation_count_artifact_differs: the checkpoint of {} activates {}, not the request's artifact {verified}, so the session cannot count its runnable work by that artifact's rule; {} is left as it was, before the fence; journal {} ({NOT_DRAINED})",
            self.request.app,
            plan["source_artifact"],
            self.request.statefulset,
            self.journal.display()
        );
        let instance = self.instance(
            if self.request.kind(self.operation) == WorkloadKind::Deployment {
                "current-instance.json"
            } else {
                "instance.json"
            },
        )?;
        let abandons = MigrationAbandons::for_instance(
            &instance,
            &self.request.app,
            &self.declarations(&self.request.artifact_id)?.operations,
        )?;
        let backup = self.state.backup.as_ref().context("verified checkpoint")?;
        let connection = rusqlite::Connection::open_with_flags(
            backup.join("app.sqlite"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        day2::migration::undrained_invocations(&connection, &abandons)
            .context("counting the runnable invocations in the checkpoint")
    }

    /// Fail unless the next online snapshot can start by `resume_ms`.
    fn require_online_time(&self, resume_ms: i64, refusal: impl FnOnce() -> String) -> Result<()> {
        let first = self.state.quiet.first_ms.context("online snapshot")?;
        ensure!(resume_ms - first <= ONLINE_DEADLINE_MS, "{}", refusal());
        Ok(())
    }

    /// Decline the online checkpoint: Maintain.roc discards it, waits until
    /// `resume_ms`, and takes the next.
    fn decline(&mut self, resume_ms: i64, mut outcome: Value) -> Result<Value> {
        self.state.quiet.retake = Some(Retake {
            resume_ms,
            discarded: false,
        });
        outcome["admitted"] = json!(false);
        outcome["resume"] = json!(stamp(resume_ms)?);
        Ok(outcome)
    }

    /// Whether the target-admitted online checkpoint may be the last before
    /// the stop: no bound schedule occurrence, and no catch-up of a source
    /// that just became Ready, falls between its snapshot and the stop.
    /// Otherwise the session declines it until past that moment; the next
    /// snapshot then sees its work. A schedule more frequent than twice that
    /// window leaves no reliable quiet moment; work it starts, like work a
    /// run in flight deferred, is the stopped store's to find.
    pub(super) fn quiet_after_admission(&mut self) -> Result<Option<Value>> {
        if !self.preparing_online() {
            return Ok(None);
        }
        let snapshot = self.state.quiet.snapshot_ms.context("online snapshot")?;
        let now = self.tools.clock.now_ms()?;
        let window = now - snapshot + OCCURRENCE_SLACK_MS + STOP_LEAD_MS;
        let (avoidable, frequent): (Vec<_>, Vec<_>) = self
            .bound_schedules()?
            .into_iter()
            .partition(|schedule| schedule.interval_ms > 2 * window);
        let frequent: Vec<_> = frequent.into_iter().map(|schedule| schedule.name).collect();
        let Some((schedule, occurrence)) = self.offered_between(
            &avoidable,
            snapshot - OCCURRENCE_SLACK_MS,
            now + STOP_LEAD_MS,
        ) else {
            self.record(
                "online-quiet",
                json!({"snapshot": stamp(snapshot)?, "window_ms": window,
                    "schedules": avoidable.iter().map(|schedule| &schedule.name).collect::<Vec<_>>(),
                    "too_frequent": frequent}),
            )?;
            return Ok(None);
        };
        let resume = occurrence + OCCURRENCE_SLACK_MS;
        self.require_online_time(resume, || {
            format!(
                "activation_no_quiet_window: {schedule} of {} offers work at {} before a stop after its drained online snapshot could finish, and the online deadline of {} s ends first; {} kept serving and nothing was stopped; journal {} ({NOT_DRAINED})",
                self.request.app,
                stamp(occurrence).unwrap_or_default(),
                ONLINE_DEADLINE_MS / 1_000,
                self.request.statefulset,
                self.journal.display()
            )
        })?;
        self.record(
            "online-schedule-ahead",
            json!({"schedule": schedule, "occurrence": stamp(occurrence)?,
                "snapshot": stamp(snapshot)?, "resume": stamp(resume)?}),
        )?;
        eprintln!(
            "== {schedule} offers work at {} before the stop could finish; {} keeps serving through it",
            stamp(occurrence)?,
            self.request.statefulset
        );
        self.decline(
            resume,
            json!({"schedule": schedule, "occurrence": stamp(occurrence)?}),
        )
        .map(Some)
    }

    /// The target refused the rehearsal copy only because work was runnable
    /// in it. While the source serves that is transient while the count falls
    /// within the deadline; once a source this session prepared online has
    /// stopped, the session may restart while attempts remain. Any other
    /// refusal, and this one for a source that was not serving (a fenced
    /// resume, or an app already stopped), is the caller's to report.
    pub(super) fn not_drained(&mut self, cause: &str) -> Result<Option<Value>> {
        if self.operation != Operation::Activate || !cause.contains(NOT_DRAINED) {
            return Ok(None);
        }
        let online = self.preparing_online();
        if !online
            && !(self.state.stopped
                && self.state.preflight_done
                && self.replicas == 1
                && !self.state.confirmed
                && !self.state.fence_entered
                && !self.state.fenced)
        {
            return Ok(None);
        }
        let pending = self.undrained_in_checkpoint()?;
        // The count applies the migration's own rule to the same copy; a
        // refusal it cannot see is a defect to report, never a wait.
        ensure!(
            pending > 0,
            "activation_drain_count_disagrees: the target's migration refused the checkpoint of {} for runnable work, yet the migration's rule counts none in it; {} is left as it was, before the fence; report this with journal {} ({NOT_DRAINED})",
            self.request.app,
            self.request.statefulset,
            self.journal.display()
        );
        if online {
            return self.online_not_drained(pending).map(Some);
        }
        let restart = self.attempt < ACTIVATION_ATTEMPTS;
        self.record(
            "final-not-drained",
            json!({"pending": pending, "attempt": self.attempt, "restart": restart}),
        )?;
        ensure!(
            restart,
            "activation_source_not_drained_at_stop: the stopped store of {} held {pending} runnable invocation(s) on attempt {} of {ACTIVATION_ATTEMPTS}; {} is restored as it was, before the fence, and nothing was migrated; journal {} ({NOT_DRAINED})",
            self.request.app,
            self.attempt,
            self.request.statefulset,
            self.journal.display()
        );
        eprintln!(
            "== the stopped store holds {pending} runnable invocation(s) that reached it after the online snapshot"
        );
        self.state.quiet.restart = Some(pending);
        Ok(Some(json!({"admitted": false, "pending": pending})))
    }

    fn online_not_drained(&mut self, pending: u64) -> Result<Value> {
        let snapshot = self.state.quiet.snapshot_ms.context("online snapshot")?;
        let first = self.state.quiet.first_ms.context("online snapshot")?;
        if let Some(&(previous_ms, previous)) = self.state.quiet.refused.last() {
            // An interval that spans an occurrence may have gained work, so
            // it says nothing about draining: it starts the streak again.
            let offered = self
                .offered_between(
                    &self.bound_schedules()?,
                    previous_ms - OCCURRENCE_SLACK_MS,
                    snapshot,
                )
                .is_some();
            self.state.quiet.stalled = if pending < previous || offered {
                0
            } else {
                self.state.quiet.stalled + 1
            };
        }
        self.state.quiet.refused.push((snapshot, pending));
        let snapshots = self.state.quiet.refused.len();
        let stalled = self.state.quiet.stalled;
        self.record(
            "online-not-drained",
            json!({"snapshot": stamp(snapshot)?, "pending": pending, "stalled": stalled}),
        )?;
        eprintln!(
            "== the online snapshot holds {pending} runnable invocation(s); {} keeps serving while they drain",
            self.request.statefulset
        );
        let counts = self
            .state
            .quiet
            .refused
            .iter()
            .map(|(_, count)| count.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        let refusal = |why: String| {
            format!(
                "activation_source_not_drained: the online snapshots of {} still held {pending} runnable invocation(s) after {snapshots} snapshot(s) over {} s (counts {counts}); {why}. {} kept serving and nothing was stopped or abandoned; let that work finish, or recover it (docs/OPERATOR-RECOVERY.md), then rerun; journal {} ({NOT_DRAINED})",
                self.request.app,
                (snapshot - first) / 1_000,
                self.request.statefulset,
                self.journal.display()
            )
        };
        ensure!(
            stalled < STALLED_INTERVALS,
            "{}",
            refusal(format!(
                "the count did not fall over the last {STALLED_INTERVALS} intervals between snapshots, none of which spanned a schedule occurrence"
            ))
        );
        let resume = self.tools.clock.now_ms()? + ONLINE_PAUSE_MS;
        self.require_online_time(resume, || {
            refusal(format!(
                "they did not drain within {} s",
                ONLINE_DEADLINE_MS / 1_000
            ))
        })?;
        self.decline(resume, json!({"pending": pending}))
    }

    /// Discard the checkpoint the session declined: its rehearsal and in-pod
    /// backup, and its verified local copy. Nothing relies on a declined
    /// copy, and each is the size of the store.
    pub fn checkpoint_discard(&mut self) -> Result<Value> {
        ensure!(
            self.preparing_online()
                && self
                    .state
                    .quiet
                    .retake
                    .is_some_and(|retake| !retake.discarded),
            "a declined online checkpoint is discarded once, before its wait"
        );
        self.check_activation_owner()?;
        let backup = format!("{ROOT}/backup-{}", self.backup_name());
        self.exec(&["rm", "-rf", ADMISSION, &backup], Duration::from_secs(300))?;
        let local = self.state.backup.clone();
        if let Some(local) = &local {
            writable(local);
            fs::remove_dir_all(local)?;
        }
        self.reset_checkpoint();
        if let Some(retake) = &mut self.state.quiet.retake {
            retake.discarded = true;
        }
        self.record("checkpoint-discarded", json!({"backup": local}))?;
        Ok(json!({"discarded": true}))
    }

    /// Wait until the declined checkpoint's retake may start, at most
    /// `LONGEST_WAIT_MS`; an interrupt ends the wait and the step.
    pub fn checkpoint_wait(&mut self) -> Result<Value> {
        let retake = self
            .state
            .quiet
            .retake
            .filter(|retake| retake.discarded && self.preparing_online())
            .context("the wait follows a discarded online checkpoint, once")?;
        let wait = retake.resume_ms - self.tools.clock.now_ms()?;
        ensure!(wait <= LONGEST_WAIT_MS, "online_checkpoint_wait_bound");
        self.tools
            .clock
            .pause(Duration::from_millis(u64::try_from(wait.max(0))?))?;
        self.state.quiet.retake = None;
        Ok(json!({"resumed": stamp(self.tools.clock.now_ms()?)?}))
    }

    /// Whether a refused operation claim waits: activation's first claim
    /// while its source serves (not a fenced resume or an app already
    /// stopped), refused only because a scheduled backup or release holds the
    /// lease, within `LEASE_WAIT_MS` of the first refusal.
    pub(super) fn lease_wait(&mut self, refusal: &str, since_ms: &mut Option<i64>) -> Result<bool> {
        if self.operation != Operation::Activate
            || self.replicas != 1
            || self.state.fenced
            || self.state.operation_claimed
            || self.state.stopped
            || !refusal.contains(LEASE_BUSY)
        {
            return Ok(false);
        }
        let now = self.tools.clock.now_ms()?;
        let since = *since_ms.get_or_insert(now);
        if now + LEASE_POLL_MS - since > LEASE_WAIT_MS {
            return Ok(false);
        }
        if now == since {
            self.record("operation-lease-busy", json!({"since": stamp(since)?}))?;
            eprintln!(
                "== a scheduled backup or release holds the operation lease of {}; waiting up to {} s while it serves",
                self.request.app,
                LEASE_WAIT_MS / 1_000
            );
        }
        self.tools
            .clock
            .pause(Duration::from_millis(u64::try_from(LEASE_POLL_MS)?))?;
        Ok(true)
    }

    /// After a stopped store held runnable work: restore the source on its
    /// image, before the confirmation and the fence, exactly as a failed
    /// activation does, and end this session so the run can prepare again
    /// while the source finishes that work. Once the restored source's
    /// rollout is ready, this session's checkpoint copies are superseded,
    /// never a recovery point (nothing changed the store before the fence),
    /// so they are removed. A source that is not ready keeps them and ends
    /// the run: no further attempt starts against it.
    pub fn restart(&mut self) -> Result<Value> {
        let pending = self
            .state
            .quiet
            .restart
            .context("activation_restart_requires_a_drain_refusal_after_the_stop")?;
        ensure!(
            self.operation == Operation::Activate
                && self.state.stopped
                && !self.state.confirmed
                && !self.state.fence_entered
                && !self.state.fenced
                && !self.state.finished
                && self.attempt < ACTIVATION_ATTEMPTS,
            "activation_restart_requires_a_drain_refusal_after_the_stop"
        );
        self.record(
            "restart",
            json!({"attempt": self.attempt, "pending": pending}),
        )?;
        eprintln!(
            "== restoring {} on its image to finish {pending} runnable invocation(s), then preparing again (attempt {} of {ACTIVATION_ATTEMPTS}); journal {} ends here",
            self.request.statefulset,
            self.attempt + 1,
            self.journal.display()
        );
        let restored = self.close()?;
        self.state.finished = true;
        ensure!(restored, "activation_restart_did_not_restore_the_source");
        if !self.state.source_ready {
            self.record(
                "restarted",
                json!({"attempt": self.attempt, "removed": [], "kept": "source not ready"}),
            )?;
            bail!(
                "activation_restart_source_not_ready: {} is restored on its image, before the fence, but its rollout was not ready within 300 s; this session's checkpoint copies are kept beside journal {}, and no further attempt runs. Find why the pod is not ready, then rerun ({NOT_DRAINED})",
                self.request.statefulset,
                self.journal.display()
            );
        }
        let mut removed = Vec::new();
        for name in [format!("{}-preflight", self.stamp), self.stamp.clone()] {
            let copy = self.backup_root.join(name);
            writable(&copy);
            match fs::remove_dir_all(&copy) {
                Ok(()) => removed.push(copy),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        self.record(
            "restarted",
            json!({"attempt": self.attempt, "removed": removed}),
        )?;
        Ok(json!({"restarted": true, "attempt": self.attempt, "pending": pending}))
    }
}
