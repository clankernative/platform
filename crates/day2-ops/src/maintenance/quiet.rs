//! Activation's quiet stop. A migration refuses a store holding runnable work
//! (`migration_requires_drained_invocations`), and an app's own schedules put
//! work in flight on a grid the clock alone derives (`k * interval + anchor`,
//! UTC; see `day2::schedules`). So while the source still serves, that refusal
//! of the online rehearsal is transient: the session retakes the online
//! snapshot until the source has drained, and lets the recipe stop it only
//! when no bound schedule occurrence can fall between that snapshot and the
//! stop. Work found in the stopped store anyway (unscheduled, or from a
//! schedule too frequent to step around) restores the source on its image,
//! before the confirmation and the fence, and the run prepares again in a new
//! session, a bounded number of times. A count that does not fall, or that
//! outlasts the deadline, fails naming it.
//!
//! Nothing here abandons, skips or reorders work: the source finishes it.
use super::*;
use day2::schedules::Schedule;
use std::{fs, time::Duration};

/// What the target's migration says, in its own words, of runnable work.
const NOT_DRAINED: &str = "migration_requires_drained_invocations";
/// The pause before a refused online snapshot is retaken.
const ONLINE_PAUSE_MS: i64 = 15_000;
/// No online snapshot is retaken later than this after a session's first.
const ONLINE_DEADLINE_MS: i64 = 600_000;
/// Refused snapshots in a row whose count did not fall, with no schedule
/// occurrence between them: a backlog, not a schedule's tick.
const STALLED_SNAPSHOTS: u32 = 3;
/// A source offers an occurrence within its 10-second schedule tick of the
/// grid instant; the rest covers clock skew between the runner and the node.
const OCCURRENCE_SLACK_MS: i64 = 15_000;
/// From the stop decision until the source runs nothing: the stop's own
/// checks, the scale-down and the pod's graceful termination.
const STOP_LEAD_MS: i64 = 45_000;
/// Sessions one `maintain activate` may take: the first, and one more after
/// each of two stops that found runnable work.
pub const ACTIVATION_ATTEMPTS: u32 = 3;

#[derive(Default)]
pub(super) struct Quiet {
    /// When the online snapshot being rehearsed started (ms since the epoch).
    snapshot_ms: Option<i64>,
    /// When this session's first online snapshot started.
    first_ms: Option<i64>,
    /// Each refused online snapshot: when it started and the work it held.
    refused: Vec<(i64, u64)>,
    /// Refused snapshots in a row whose count did not fall although no
    /// schedule occurrence fell between them.
    stalled: u32,
    /// The work the stopped store held, once this session may restart.
    restart: Option<u64>,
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
        }
        Ok(self)
    }

    pub fn request_digest(&self) -> &str {
        &self.request_digest
    }

    /// The online backup starts now; its snapshot is no older than this.
    pub(super) fn online_snapshot_started(&mut self) -> Result<()> {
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

    /// The source's schedules its instance binds and has not disabled: the
    /// only ones that put work in flight before the stop.
    fn bound_schedules(&self) -> Result<Vec<Schedule>> {
        let instance: Value =
            serde_json::from_slice(&fs::read(self.work.path().join("current-instance.json"))?)?;
        let bindings = &instance["apps"][&self.request.app]["schedules"];
        self.declarations(&self.request.artifact_id)?
            .schedules
            .iter()
            .filter(|declared| {
                let binding = &bindings[&declared.name];
                binding.is_object() && binding["disabled"] != true
            })
            .map(|declared| day2::schedules::from_declaration(&self.request.app, declared))
            .collect()
    }

    /// The work the session's verified checkpoint copy holds that the
    /// migration requires drained. The rehearsal migrates under the instance
    /// it copied, so that instance's artifact names the commands.
    fn undrained_in_checkpoint(&self) -> Result<u64> {
        let artifact = if self.request.kind(self.operation) == WorkloadKind::Deployment {
            self.request.artifact_id.clone()
        } else {
            self.request
                .target
                .as_ref()
                .context("target")?
                .artifact_id
                .clone()
        };
        let commands: Vec<String> = self
            .declarations(&artifact)?
            .operations
            .into_iter()
            .filter(|operation| operation.kind == "command")
            .map(|operation| operation.name)
            .collect();
        let backup = self.state.backup.as_ref().context("verified checkpoint")?;
        let connection = rusqlite::Connection::open_with_flags(
            backup.join("app.sqlite"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        day2::migration::undrained_invocations(&connection, &commands)
            .context("counting the runnable invocations in the checkpoint")
    }

    /// Forget the online checkpoint and its rehearsal: nothing relies on a
    /// refused or superseded copy, and each is the size of the store.
    fn discard_online_checkpoint(&mut self) -> Result<()> {
        let backup = format!("{ROOT}/backup-{}", self.backup_name());
        self.exec(&["rm", "-rf", ADMISSION, &backup], Duration::from_secs(300))?;
        if let Some(local) = self.state.backup.clone() {
            writable(&local);
            fs::remove_dir_all(&local)?;
        }
        self.reset_checkpoint();
        Ok(())
    }

    /// Fail unless the next online snapshot can start by `resume_ms`.
    fn require_online_time(&self, resume_ms: i64, refusal: impl FnOnce() -> String) -> Result<()> {
        let first = self.state.quiet.first_ms.context("online snapshot")?;
        ensure!(resume_ms - first <= ONLINE_DEADLINE_MS, "{}", refusal());
        Ok(())
    }

    /// Whether the target-admitted online checkpoint may be the last before
    /// the stop: no bound schedule occurrence falls between its snapshot and
    /// the stop. Otherwise the checkpoint is discarded and the session waits
    /// past the occurrence; the next snapshot then sees its work. A schedule
    /// more frequent than twice that window leaves no reliable quiet moment;
    /// work it starts is the stopped store's to find.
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
        let Some((schedule, occurrence)) = next_occurrence(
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
                "activation_no_quiet_window: schedule {schedule} of {} fires at {} before a stop after its drained online snapshot could finish, and the online deadline of {} s ends first; {} kept serving and nothing was stopped ({NOT_DRAINED})",
                self.request.app,
                stamp(occurrence).unwrap_or_default(),
                ONLINE_DEADLINE_MS / 1_000,
                self.request.statefulset
            )
        })?;
        self.record(
            "online-schedule-ahead",
            json!({"schedule": schedule, "occurrence": stamp(occurrence)?,
                "snapshot": stamp(snapshot)?, "resume": stamp(resume)?}),
        )?;
        eprintln!(
            "== schedule {schedule} fires at {} before the stop could finish; {} keeps serving through its work",
            stamp(occurrence)?,
            self.request.statefulset
        );
        self.discard_online_checkpoint()?;
        self.tools
            .clock
            .pause(Duration::from_millis(u64::try_from((resume - now).max(0))?))?;
        Ok(Some(
            json!({"admitted": false, "schedule": schedule, "occurrence": stamp(occurrence)?}),
        ))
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
        if self.preparing_online() {
            let pending = self.undrained_in_checkpoint()?;
            return self.online_not_drained(pending).map(Some);
        }
        if !(self.state.stopped
            && self.state.preflight_done
            && self.replicas == 1
            && !self.state.confirmed
            && !self.state.fence_entered
            && !self.state.fenced)
        {
            return Ok(None);
        }
        let pending = self.undrained_in_checkpoint()?;
        let restart = self.attempt < ACTIVATION_ATTEMPTS;
        self.record(
            "final-not-drained",
            json!({"pending": pending, "attempt": self.attempt, "restart": restart}),
        )?;
        ensure!(
            restart,
            "activation_source_not_drained_at_stop: the stopped store of {} held {pending} runnable invocation(s) on attempt {} of {ACTIVATION_ATTEMPTS}; {} is restored as it was, before the fence, and nothing was migrated ({NOT_DRAINED})",
            self.request.app,
            self.attempt,
            self.request.statefulset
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
            if pending < previous {
                self.state.quiet.stalled = 0;
            } else if next_occurrence(
                &self.bound_schedules()?,
                previous_ms - OCCURRENCE_SLACK_MS,
                snapshot,
            )
            .is_none()
            {
                self.state.quiet.stalled += 1;
            }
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
                "activation_source_not_drained: the online snapshots of {} still held {pending} runnable invocation(s) after {snapshots} snapshot(s) over {} s (counts {counts}); {why}. {} kept serving and nothing was stopped or abandoned; let that work finish, or recover it (docs/OPERATOR-RECOVERY.md), then rerun ({NOT_DRAINED})",
                self.request.app,
                (snapshot - first) / 1_000,
                self.request.statefulset
            )
        };
        ensure!(
            stalled < STALLED_SNAPSHOTS,
            "{}",
            refusal(format!(
                "the count did not fall in {STALLED_SNAPSHOTS} snapshots in a row with no schedule occurrence between them"
            ))
        );
        let now = self.tools.clock.now_ms()?;
        self.require_online_time(now + ONLINE_PAUSE_MS, || {
            refusal(format!(
                "they did not drain within {} s",
                ONLINE_DEADLINE_MS / 1_000
            ))
        })?;
        self.discard_online_checkpoint()?;
        self.tools
            .clock
            .pause(Duration::from_millis(u64::try_from(ONLINE_PAUSE_MS)?))?;
        Ok(json!({"admitted": false, "pending": pending}))
    }

    /// After a stopped store held runnable work: restore the source on its
    /// image, before the confirmation and the fence, exactly as a failed
    /// activation does, and end this session so the run can prepare again
    /// while the source finishes that work.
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
            "== restoring {} on its image to finish {pending} runnable invocation(s), then preparing again (attempt {} of {ACTIVATION_ATTEMPTS})",
            self.request.statefulset,
            self.attempt + 1
        );
        let restored = self.close()?;
        self.state.finished = true;
        ensure!(restored, "activation_restart_did_not_restore_the_source");
        self.record("restarted", json!({"attempt": self.attempt}))?;
        Ok(json!({"restarted": true, "attempt": self.attempt, "pending": pending}))
    }
}
