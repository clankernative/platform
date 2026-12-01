//! Private host pump decisions. Wakeup delivery is not occurrence time: timers
//! skip missed deliveries, while schedules derive occurrences from the wall clock.
use std::time::Duration;

pub(crate) const COMMAND_TICK: Duration = Duration::from_millis(200);
pub(crate) const COMMAND_BUDGET: usize = 8;
pub(crate) const SCHEDULE_TICK: Duration = Duration::from_secs(10);
pub(crate) const JOURNAL_TICK: Duration = Duration::from_secs(60);
pub(crate) const JOURNAL_BATCH: usize = 500;
pub(crate) const JOURNAL_BATCHES: usize = 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(test, derive(serde::Serialize, serde::Deserialize))]
enum Pump {
    Commands,
    Schedules,
    Journal,
}

impl Pump {
    const ALL: [Self; 3] = [Self::Commands, Self::Schedules, Self::Journal];

    fn index(self) -> usize {
        match self {
            Self::Commands => 0,
            Self::Schedules => 1,
            Self::Journal => 2,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Disabled,
    Waiting,
    Ready,
    Running,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(test, derive(serde::Serialize, serde::Deserialize))]
enum Completion {
    Finished,
    Refused,
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(test, derive(serde::Serialize, serde::Deserialize))]
enum Event {
    Wake(Pump),
    Dispatch(Pump, bool),
    Complete(Pump, Completion),
    Stop,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct State {
    phases: [Phase; 3],
    stopping: bool,
}

// This same guard is checked by the pure dispatch transition and again at the
// blocking adapter's entry. Passing it admits one call; it does not promise to
// interrupt an already admitted native call when shutdown is observed later.
fn accepts_work(stopping: bool, admitting: bool) -> bool {
    !stopping && admitting
}

impl State {
    fn new(declared: bool) -> Self {
        Self {
            phases: [
                Phase::Waiting,
                if declared {
                    Phase::Waiting
                } else {
                    Phase::Disabled
                },
                Phase::Waiting,
            ],
            stopping: false,
        }
    }

    fn poll(&self, pump: Pump) -> bool {
        !self.stopping && self.phases[pump.index()] == Phase::Waiting
    }

    fn ready(&self) -> Option<Pump> {
        Pump::ALL
            .into_iter()
            .find(|pump| self.phases[pump.index()] == Phase::Ready)
    }

    fn drained(&self) -> bool {
        self.stopping && !self.phases.contains(&Phase::Running)
    }

    fn apply(&mut self, event: Event) -> Result<(), &'static str> {
        match event {
            Event::Stop => {
                self.stopping = true;
                for phase in &mut self.phases {
                    if *phase != Phase::Running {
                        *phase = Phase::Disabled;
                    }
                }
            }
            Event::Wake(pump) => {
                if self.poll(pump) {
                    self.phases[pump.index()] = Phase::Ready;
                }
                // Duplicate or undeliverable wakeups never build an unbounded
                // queue. The live adapter does not poll a running pump's timer.
            }
            Event::Dispatch(pump, admitting) => {
                if self.phases[pump.index()] != Phase::Ready {
                    return Err("host_pump_not_ready");
                }
                if accepts_work(self.stopping, admitting) {
                    self.phases[pump.index()] = Phase::Running;
                } else {
                    self.apply(Event::Stop)?;
                }
            }
            Event::Complete(pump, _) => {
                if self.phases[pump.index()] != Phase::Running {
                    return Err("host_pump_not_running");
                }
                self.phases[pump.index()] = if self.stopping {
                    Phase::Disabled
                } else {
                    Phase::Waiting
                };
            }
        }
        Ok(())
    }
}

// Native supervision stays private. The adapter delivers ticks/completions to
// the same State used by bounded schedules; it does not model DB/provider work.
use crate::{
    host_inputs::{Clock, LiveTicks},
    store::Runtime,
};
use anyhow::Result;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};

trait Work: Send + Sync + 'static {
    fn execute(&self, pump: Pump) -> Completion;

    /// Where diagnostic run timing goes, if anywhere. It never gates a run.
    fn timing(&self) -> Option<crate::request_timing::Output> {
        None
    }

    // Instance-local evidence only; no global hook or alternate decision path.
    #[cfg(test)]
    fn observe(&self, _event: Event, _state: &State) {}
}

struct NativeWork {
    runtime: Arc<Runtime>,
    clock: Arc<dyn Clock>,
    reported: Mutex<crate::schedules::Refusals>,
    // Held across ticks so work the budget ledger refused waits for a probe
    // instead of being retried, and re-audited, on every tick.
    pacing: Mutex<crate::invocations::Pacing>,
    timing: Option<crate::request_timing::Output>,
}

impl Work for NativeWork {
    fn timing(&self) -> Option<crate::request_timing::Output> {
        self.timing.clone()
    }

    fn execute(&self, pump: Pump) -> Completion {
        let result =
            crate::oauth::native_management::with_runtime_operation(&self.runtime, || match pump {
                Pump::Commands => {
                    crate::rollout::run_probe(&self.runtime)?;
                    let mut pacing = self.pacing.lock().unwrap_or_else(|poisoned| {
                        // Pacing only decides when refused work is tried again,
                        // so a tick that panicked holding it starts over empty.
                        let mut pacing = poisoned.into_inner();
                        *pacing = crate::invocations::Pacing::default();
                        self.pacing.clear_poison();
                        pacing
                    });
                    let drained = crate::invocations::drain_paced(
                        &self.runtime,
                        COMMAND_BUDGET,
                        &mut pacing,
                    )?;
                    // A budget wait is a condition, reported when it starts. It
                    // is not a failed tick: the work runs once capacity returns.
                    for wait in &drained.started {
                        eprintln!(
                            "command_budget_wait {} {}",
                            wait.id,
                            crate::error::classify(&wait.error).code()
                        );
                    }
                    drained.failure.map_or(Ok(()), Err)
                }
                Pump::Schedules => (|| -> Result<()> {
                    let ticks = crate::schedules::tick(
                        &self.runtime,
                        self.clock.wall_time()?.as_millis().try_into()?,
                    )?;
                    let mut reported = self
                        .reported
                        .lock()
                        .expect("schedule refusal lock poisoned");
                    for tick in ticks {
                        // A refusal is a condition, reported only when it changes.
                        if reported.should_report(&tick.schedule, tick.skipped.as_ref()) {
                            eprintln!("schedule_not_offered {} {:?}", tick.schedule, tick.skipped);
                        }
                        // A blocked occurrence never runs; say so once per occurrence.
                        if reported.should_report_blocked(&tick.schedule, tick.blocked.as_ref())
                            && let Some(blocked) = &tick.blocked
                        {
                            eprintln!(
                                "schedule_occurrence_blocked {} {} {}",
                                tick.schedule, blocked.occurrence_ms, blocked.reason
                            );
                        }
                        for (occurrence, outcome) in tick.offered {
                            if outcome.status == "failure" {
                                eprintln!(
                                    "schedule_run_failed {} {occurrence} {}",
                                    tick.schedule, outcome.error
                                );
                            }
                        }
                    }
                    Ok(())
                })(),
                Pump::Journal => compact_batches(|batch| {
                    crate::journal::compact(
                        &self.runtime,
                        self.clock.wall_time()?.as_secs().try_into()?,
                        batch,
                    )
                }),
            });
        match result {
            Ok(Some(())) => Completion::Finished,
            Ok(None) => Completion::Refused,
            Err(error) => {
                crate::request_timing::failure(crate::error::classify(&error).code());
                let diagnostic = crate::error::diagnostic(&error);
                match pump {
                    Pump::Commands => eprintln!("command_scheduler_tick_failed {diagnostic}"),
                    Pump::Schedules => eprintln!("schedule_source_tick_failed {diagnostic}"),
                    Pump::Journal => eprintln!("journal_compaction_failed {diagnostic}"),
                }
                Completion::Failed
            }
        }
    }
}

/// Run one admitted pump, timed as a background run when the instance asked
/// for timing lines. The recorder is entered around the unchanged run.
fn execute_timed(work: &dyn Work, pump: Pump) -> Completion {
    // Declared before the entry guard, so the thread leaves the recorder
    // before its line is written.
    let timing = work.timing().map(|output| {
        crate::request_timing::Recorder::job(
            output,
            match pump {
                Pump::Commands => "commands",
                Pump::Schedules => "schedules",
                Pump::Journal => "journal",
            },
        )
    });
    let _entered = timing.as_ref().map(crate::request_timing::Recorder::enter);
    work.execute(pump)
}

fn compact_batches(mut compact: impl FnMut(usize) -> Result<usize>) -> Result<()> {
    for _ in 0..JOURNAL_BATCHES {
        if compact(JOURNAL_BATCH)? < JOURNAL_BATCH {
            break;
        }
    }
    Ok(())
}

pub(crate) async fn run(
    runtime: Arc<Runtime>,
    clock: Arc<dyn Clock>,
    ticks: Arc<dyn LiveTicks>,
    admitting: Arc<AtomicBool>,
    stopped: tokio::sync::watch::Receiver<bool>,
    timing: Option<crate::request_timing::Output>,
) -> Result<()> {
    run_mode(
        runtime,
        clock,
        ticks,
        admitting,
        stopped,
        Execution::BlockingPool,
        timing,
    )
    .await
}

pub(crate) async fn run_on_owner(
    runtime: Arc<Runtime>,
    clock: Arc<dyn Clock>,
    ticks: Arc<dyn LiveTicks>,
    admitting: Arc<AtomicBool>,
    stopped: tokio::sync::watch::Receiver<bool>,
    timing: Option<crate::request_timing::Output>,
) -> Result<()> {
    run_mode(
        runtime,
        clock,
        ticks,
        admitting,
        stopped,
        Execution::OwnerThread,
        timing,
    )
    .await
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Execution {
    BlockingPool,
    OwnerThread,
}

async fn run_mode(
    runtime: Arc<Runtime>,
    clock: Arc<dyn Clock>,
    ticks: Arc<dyn LiveTicks>,
    admitting: Arc<AtomicBool>,
    stopped: tokio::sync::watch::Receiver<bool>,
    execution: Execution,
    timing: Option<crate::request_timing::Output>,
) -> Result<()> {
    let declared = !runtime.artifact().contract().schedules.is_empty();
    drive_mode(
        Arc::new(NativeWork {
            runtime,
            clock,
            reported: Mutex::new(crate::schedules::Refusals::default()),
            pacing: Mutex::new(crate::invocations::Pacing::default()),
            timing,
        }),
        ticks,
        admitting,
        stopped,
        declared,
        execution,
    )
    .await
}

async fn drive_mode(
    work: Arc<dyn Work>,
    ticks: Arc<dyn LiveTicks>,
    admitting: Arc<AtomicBool>,
    mut stopped: tokio::sync::watch::Receiver<bool>,
    declared: bool,
    execution: Execution,
) -> Result<()> {
    let mut state = State::new(declared);
    let mut commands = crate::oauth::native_http::timer(|| ticks.start(COMMAND_TICK));
    let mut schedules =
        declared.then(|| crate::oauth::native_http::timer(|| ticks.start(SCHEDULE_TICK)));
    let mut journal = crate::oauth::native_http::timer(|| ticks.start(JOURNAL_TICK));
    let mut jobs = tokio::task::JoinSet::new();
    let mut running = std::collections::HashMap::new();
    let mut owner_failure = false;
    loop {
        if execution == Execution::OwnerThread {
            crate::oauth::native_http::cooperate().await;
        }
        if *stopped.borrow() || !admitting.load(Ordering::Acquire) {
            admitting.store(false, Ordering::Release);
            state.apply(Event::Stop).map_err(anyhow::Error::msg)?;
            #[cfg(test)]
            work.observe(Event::Stop, &state);
        }
        if state.drained() {
            anyhow::ensure!(!owner_failure, "native_owner_pump_failed");
            return Ok(());
        }
        // Stable preference for stop, settlement, commands, schedules, journal.
        // Timers are not polled while their pump runs. On completion the Skip
        // stream may deliver one late tick, never a burst of missed deliveries.
        let event = tokio::select! {
            biased;
            _ = stopped.changed(), if !state.stopping => Event::Stop,
            Some(joined) = jobs.join_next_with_id(), if !jobs.is_empty() => {
                let (id, completion) = match joined {
                    Ok(value) => value,
                    Err(error) => {
                        let pump = running.get(&error.id()).expect("unknown host pump task");
                        match pump {
                            Pump::Commands => eprintln!("command_scheduler_task_failed"),
                            Pump::Schedules => eprintln!("schedule_source_task_failed"),
                            Pump::Journal => eprintln!("journal_compaction_task_failed"),
                        }
                        (error.id(), Completion::Failed)
                    }
                };
                let pump = running.remove(&id).expect("unknown host pump completion");
                Event::Complete(pump, completion)
            }
            _ = crate::oauth::native_http::readiness(commands.next()), if state.poll(Pump::Commands) => Event::Wake(Pump::Commands),
            _ = async { crate::oauth::native_http::readiness(schedules.as_mut().expect("undeclared schedule polled").next()).await },
                if state.poll(Pump::Schedules) => Event::Wake(Pump::Schedules),
            _ = crate::oauth::native_http::readiness(journal.next()), if state.poll(Pump::Journal) => Event::Wake(Pump::Journal),
        };
        if event == Event::Stop {
            admitting.store(false, Ordering::Release);
        }
        state.apply(event).map_err(anyhow::Error::msg)?;
        #[cfg(test)]
        work.observe(event, &state);
        while let Some(pump) = state.ready() {
            let dispatch = Event::Dispatch(pump, admitting.load(Ordering::Acquire));
            state.apply(dispatch).map_err(anyhow::Error::msg)?;
            #[cfg(test)]
            work.observe(dispatch, &state);
            if state.stopping {
                break;
            }
            if execution == Execution::OwnerThread {
                let completion = if accepts_work(false, admitting.load(Ordering::Acquire)) {
                    execute_timed(work.as_ref(), pump)
                } else {
                    Completion::Refused
                };
                let event = Event::Complete(pump, completion);
                state.apply(event).map_err(anyhow::Error::msg)?;
                #[cfg(test)]
                work.observe(event, &state);
                if completion == Completion::Failed {
                    // A failed SQL unit can have permanently refused its
                    // actual native owner. A later timer is not a new grant.
                    owner_failure = true;
                    admitting.store(false, Ordering::Release);
                    state.apply(Event::Stop).map_err(anyhow::Error::msg)?;
                    #[cfg(test)]
                    work.observe(Event::Stop, &state);
                    break;
                }
                continue;
            }
            let work = work.clone();
            let admitting = admitting.clone();
            let task = jobs.spawn_blocking(move || {
                // A queued blocking task may not have started when stop arrives.
                // Recheck the shared guard before entering native work. A call
                // already admitted here may commit/send/settle after shutdown;
                // neither abort nor dropping a JoinHandle would interrupt it.
                if accepts_work(false, admitting.load(Ordering::Acquire)) {
                    execute_timed(work.as_ref(), pump)
                } else {
                    Completion::Refused
                }
            });
            running.insert(task.id(), pump);
        }
    }
}

#[cfg(test)]
async fn drive(
    work: Arc<dyn Work>,
    ticks: Arc<dyn LiveTicks>,
    admitting: Arc<AtomicBool>,
    stopped: tokio::sync::watch::Receiver<bool>,
    declared: bool,
) -> Result<()> {
    drive_mode(
        work,
        ticks,
        admitting,
        stopped,
        declared,
        Execution::BlockingPool,
    )
    .await
}

#[cfg(test)]
#[path = "host_loop_tests.rs"]
mod tests;
