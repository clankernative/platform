//! The selected App/Shell HTTP executor. Tokio supplies readiness, not polling
//! of the service, provider calls, or HTTP connection. A single OS thread polls
//! those futures through socket completion. No response crosses a task queue.
//!
//! One HTTP/1 request per connection prevents pipelining/keepalive from moving
//! a response to another operation. Capacity includes slow response writes and
//! disconnected callers whose synchronous native operation has not returned.
//! Admission and successful physical delivery are distinct outcomes.

use anyhow::{Context, Result, ensure};
use axum::{body::Body, extract::Request, response::Response};
use futures_util::{StreamExt, stream::FuturesUnordered};
use hyper::{rt, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use std::{
    cell::RefCell,
    future::Future,
    io,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context as TaskContext, Poll},
    thread::{JoinHandle, ThreadId},
};
use tokio::{net::TcpListener, runtime::Handle};

pub(super) mod response_io;

// Keep the actual thread handles through TLS teardown. A result sent by its
// body is not proof that the owning thread and its thread-local roles exited.
#[derive(Default)]
struct OwnerThreads {
    closed: bool,
    started: bool,
    threads: Vec<JoinHandle<()>>,
}

static OWNER_THREADS: Mutex<OwnerThreads> = Mutex::new(OwnerThreads {
    closed: false,
    started: false,
    threads: Vec::new(),
});

impl OwnerThreads {
    fn spawn(&mut self, run: impl FnOnce() + Send + 'static) -> Result<()> {
        ensure!(!self.closed, "native HTTP executor launch closed");
        let mut live = Vec::new();
        for thread in self.threads.drain(..) {
            if thread.is_finished() {
                let _ = thread.join();
            } else {
                live.push(thread);
            }
        }
        self.threads = live;
        ensure!(self.threads.len() < 128, "native HTTP executor capacity");
        self.threads.push(
            std::thread::Builder::new()
                .name("day2-oauth-owner".into())
                .spawn(run)
                .context("start native HTTP owner")?,
        );
        self.started = true;
        Ok(())
    }

    fn close(&mut self) -> (bool, Vec<JoinHandle<()>>) {
        self.closed = true;
        (self.started, std::mem::take(&mut self.threads))
    }
}

/// Entrypoint-only, after the readiness runtime has stopped. Permanently close
/// launch admission and join the actual retained threads, including their TLS
/// destructors. This creates no role, clock, replacement or retry.
pub(crate) fn close_owner_threads() -> Result<bool> {
    let (started, threads) = OWNER_THREADS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .close();
    join_owner_threads(threads)?;
    Ok(started)
}

fn join_owner_threads(threads: Vec<JoinHandle<()>>) -> Result<()> {
    let mut self_join = false;
    for thread in threads {
        if thread.thread().id() == std::thread::current().id() {
            self_join = true;
        } else {
            // A panicked thread is still joined and all of its TLS has ended.
            let _ = thread.join();
        }
    }
    ensure!(!self_join, "native HTTP owner cannot close itself");
    Ok(())
}

#[cfg(test)]
use std::convert::Infallible;

thread_local! {
    // Only timer creation enters this handle. Keeping an entered Tokio runtime
    // across dispatch would prohibit reqwest's existing blocking adapter.
    static REACTOR: RefCell<Option<Handle>> = const { RefCell::new(None) };
    static LIVE: RefCell<Option<tokio::sync::mpsc::Sender<NativeLiveWork>>> = const { RefCell::new(None) };
}

struct NativeLiveWork {
    work: LiveJob,
    sink: super::native_management::Sink,
    effects: crate::managed_credentials::effects::Captured,
}

enum LiveJob {
    Page(Box<crate::web::live::LiveWork>),
    #[cfg(test)]
    Probe(Arc<tests::Exchange>, tokio::sync::oneshot::Sender<String>),
}

impl NativeLiveWork {
    async fn run(self) {
        self.effects
            .run_async(self.sink.scope(async move {
                match self.work {
                    LiveJob::Page(work) => (*work).run().await,
                    #[cfg(test)]
                    LiveJob::Probe(exchange, response) => {
                        exchange
                            .background
                            .lock()
                            .unwrap()
                            .push(std::thread::current().id());
                        let _ = response.send("live".into());
                    }
                }
            }))
            .await;
    }
}

pub(crate) fn start_live(work: crate::web::live::LiveWork) -> Result<()> {
    let work = NativeLiveWork {
        work: LiveJob::Page(Box::new(work)),
        sink: super::native_management::current_sink()?,
        effects: crate::managed_credentials::effects::capture(),
    };
    LIVE.with(|slot| {
        slot.try_borrow()?
            .as_ref()
            .context("native live executor missing")?
            .try_send(work)
            .map_err(|_| anyhow::anyhow!("native live executor capacity"))
    })
}

/// Tokio's implicit task budget is absent on the local owner executor. A live
/// refresh must yield explicitly even if its interval has accumulated ticks.
pub(crate) async fn cooperate() {
    let mut first = true;
    std::future::poll_fn(|cx| {
        if std::mem::take(&mut first) {
            cx.waker().wake_by_ref();
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    })
    .await
}

pub(crate) fn timer<F>(create: impl FnOnce() -> F) -> F {
    REACTOR.with(|slot| {
        let slot = slot.borrow();
        let _entered = slot.as_ref().map(Handle::enter);
        create()
    })
}

/// Poll only reactor readiness here; native dispatch stays outside runtime
/// entry. Tokio interval polling also needs its selected (possibly paused)
/// clock, rather than falling back to an unrelated ambient clock.
pub(crate) async fn readiness<F: Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    std::future::poll_fn(|cx| timer(|| future.as_mut().poll(cx))).await
}

/// Closed transport composition; never an app-supplied callback/task port.
pub(crate) enum Endpoint {
    Shell(Arc<super::security_shell::SecurityShell>),
    App(Arc<crate::web::Host>),
    Receiver(Arc<super::shell_transport::AppApprovalReceiver>),
    #[cfg(test)]
    Test(Arc<tests::Exchange>),
    #[cfg(test)]
    Prepared(Box<Endpoint>, Box<dyn FnOnce() -> Result<()> + Send>),
}

impl Endpoint {
    async fn pump(&self, stopped: tokio::sync::watch::Receiver<bool>) -> Result<()> {
        match self {
            Self::App(host) => crate::web::native_pump(host.clone(), stopped).await,
            _ => std::future::pending().await,
        }
    }
    fn backup_control(&self) -> Result<()> {
        match self {
            Self::App(host) => crate::web::native_backup_control(host),
            _ => Ok(()),
        }
    }
    fn install(&self) -> Result<()> {
        #[cfg(test)]
        if super::native_management::simulation_installed() {
            return Ok(());
        }
        use crate::security_epoch::native_enrollment::NativeRole;
        let (scopes, role) = match self {
            Self::Shell(shell) => (
                shell.native_selections().to_vec(),
                NativeRole::SecurityShell,
            ),
            Self::App(host) => (crate::web::native_selections(host)?, NativeRole::AppHost),
            Self::Receiver(receiver) => (receiver.native_selections()?, NativeRole::AppHost),
            #[cfg(test)]
            Self::Test(_) => return Ok(()),
            #[cfg(test)]
            Self::Prepared(_, _) => anyhow::bail!("nested native fixture preparation"),
        };
        super::native_management::install(&scopes, role)
    }

    async fn handle(
        &self,
        request: Request,
        admission: Arc<AtomicBool>,
    ) -> crate::web::NativeResponse {
        match self {
            Self::Shell(shell) => crate::web::NativeResponse::application(
                shell.clone().handle_native(request, admission).await,
            ),
            Self::App(host) => crate::web::handle_native(host.clone(), request).await,
            Self::Receiver(receiver) => {
                crate::web::NativeResponse::application(receiver.clone().handle(request).await)
            }
            #[cfg(test)]
            Self::Test(exchange) => {
                crate::web::NativeResponse::application(exchange.handle(request).await)
            }
            #[cfg(test)]
            Self::Prepared(_, _) => panic!("native fixture not prepared"),
        }
    }

    /// Capture on the final executor before body/cookie parsing or operation
    /// entropy/I/O. Headers select no permission; actual suppliers are borrowed.
    fn capture_request<B>(
        &self,
        sink: &super::native_management::Sink,
        request: &axum::http::Request<B>,
    ) -> Result<Option<crate::web::NativeResponse>> {
        if let Self::App(host) = self
            && let Some(response) = crate::web::native_literal_health(host, request)
        {
            sink.capture_literal_health(&response)?;
            return Ok(Some(response));
        }
        #[cfg(test)]
        if super::native_management::simulation_installed() || matches!(self, Self::Test(_)) {
            sink.capture_model_request()?;
            return Ok(None);
        }
        match self {
            Self::Shell(shell) => {
                if shell.native_selections().is_empty() {
                    sink.capture_non_native_request()?;
                } else {
                    sink.capture_shell_request()?;
                }
            }
            // None means the immutable Runtime does not use native storage.
            // A native Runtime with no current owner returns Err, never None.
            Self::App(host) => match crate::web::native_runtime_response_scope(host)? {
                Some(scope) => sink.capture_app_request(&scope)?,
                None => sink.capture_non_native_request()?,
            },
            Self::Receiver(receiver) => match receiver.native_runtime_response_scope()? {
                Some(scope) => sink.capture_app_request(&scope)?,
                None => sink.capture_non_native_request()?,
            },
            #[cfg(test)]
            Self::Test(_) | Self::Prepared(_, _) => {
                anyhow::bail!("native request endpoint unavailable")
            }
        }
        Ok(None)
    }

    /// Where an App endpoint writes per-request timing lines, if anywhere.
    fn request_timing(&self) -> Option<crate::request_timing::Output> {
        match self {
            Self::App(host) => host.request_timing_output(),
            _ => None,
        }
    }

    fn prepare_response(
        &self,
        sink: &super::native_management::Sink,
        response: &crate::web::NativeResponse,
        finite: bool,
    ) -> Result<()> {
        let scope = match self {
            Self::App(host) => {
                response.app_scope(|| crate::web::native_captured_response_scope(host, sink))?
            }
            Self::Receiver(receiver) => receiver.native_captured_response_scope(sink)?,
            Self::Shell(_) => None,
            #[cfg(test)]
            Self::Test(_) => None,
            #[cfg(test)]
            Self::Prepared(_, _) => anyhow::bail!("native fixture preparation not complete"),
        };
        sink.prepare_response(scope, finite)
    }
}

pub(super) async fn serve_receiver(
    receiver: Arc<super::shell_transport::AppApprovalReceiver>,
    listener: TcpListener,
) -> Result<()> {
    serve(
        Endpoint::Receiver(receiver),
        listener,
        32,
        Arc::new(AtomicBool::new(true)),
        std::future::pending(),
    )
    .await
}

/// The only value returned to the launcher is completion DATA. The endpoint is
/// moved to its final thread before it can acquire a native original.
pub(crate) async fn serve(
    endpoint: Endpoint,
    listener: TcpListener,
    capacity: usize,
    admission: Arc<AtomicBool>,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<()> {
    ensure!(
        (1..=256).contains(&capacity),
        "invalid native HTTP capacity"
    );
    launch(
        Launch::Ready {
            endpoint,
            listener,
            capacity,
            admission,
        },
        shutdown,
    )
    .await
}

/// Continue only the genuine restored executor already installed on THIS
/// thread. This never enrolls again or moves a !Send owner to a new thread.
pub(crate) async fn serve_restored(
    endpoint: Endpoint,
    listener: TcpListener,
    admission: Arc<AtomicBool>,
    owner: super::native_management::RestoredExecutorGuard,
    shutdown: impl Future<Output = ()>,
) -> Result<()> {
    owner.require_executor()?;
    let reactor = REACTOR
        .with(|slot| slot.borrow().clone())
        .or_else(|| Handle::try_current().ok())
        .context("restored HTTP readiness runtime missing")?;
    struct RestoreReactor(Option<Handle>);
    impl Drop for RestoreReactor {
        fn drop(&mut self) {
            REACTOR.with(|slot| slot.replace(self.0.take()));
        }
    }
    let _reactor = RestoreReactor(REACTOR.with(|slot| slot.replace(Some(reactor))));
    run(
        endpoint,
        listener,
        crate::web::MAX_QUEUED,
        admission,
        shutdown,
        ExecutorInstallation::Restored(owner),
    )
    .await
}

pub(crate) async fn serve_app(
    startup: crate::deployment::NativeAppStartup,
    admission: Arc<AtomicBool>,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<()> {
    launch(Launch::App(Box::new(startup), admission), shutdown).await
}

/// Only resource DATA crosses the final executor's thread boundary. The
/// genuine restore receiver, parent and captured requests are born there.
pub(crate) async fn serve_restored_app(
    published: std::path::PathBuf,
    listener: TcpListener,
    concurrency: usize,
    admission: Arc<AtomicBool>,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<()> {
    ensure!((1..=32).contains(&concurrency), "invalid HTTP concurrency");
    launch(
        Launch::Restored {
            published,
            listener,
            concurrency,
            admission,
        },
        shutdown,
    )
    .await
}

struct RestoredAdmission(Arc<AtomicBool>);

impl Drop for RestoredAdmission {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

enum Launch {
    Ready {
        endpoint: Endpoint,
        listener: TcpListener,
        capacity: usize,
        admission: Arc<AtomicBool>,
    },
    App(Box<crate::deployment::NativeAppStartup>, Arc<AtomicBool>),
    Restored {
        published: std::path::PathBuf,
        listener: TcpListener,
        concurrency: usize,
        admission: Arc<AtomicBool>,
    },
}

impl Launch {
    async fn run(self, shutdown: impl Future<Output = ()>) -> Result<()> {
        match self {
            Self::Ready {
                endpoint,
                listener,
                capacity,
                admission,
            } => {
                run(
                    endpoint,
                    listener,
                    capacity,
                    admission,
                    shutdown,
                    ExecutorInstallation::Enroll,
                )
                .await
            }
            Self::Restored {
                published,
                listener,
                concurrency,
                admission,
            } => {
                let _closed = RestoredAdmission(Arc::clone(&admission));
                ensure!(
                    admission.load(Ordering::Acquire),
                    "restored HTTP admission closed"
                );
                let installed =
                    crate::security_epoch::native_enrollment::install_restored_app_host(
                        &published,
                        listener,
                        concurrency,
                        admission,
                    )?;
                installed.serve(shutdown).await
            }
            Self::App(startup, admission) => {
                let scopes = startup.selections()?;
                super::native_management::install(
                    &scopes,
                    crate::security_epoch::native_enrollment::NativeRole::AppHost,
                )?;
                let (host, listener) = (*startup).prepare(admission.clone())?;
                ensure!(
                    crate::web::native_selections(&host)? == scopes,
                    "native App startup scope changed"
                );
                run(
                    Endpoint::App(host),
                    listener,
                    crate::web::MAX_QUEUED,
                    admission,
                    shutdown,
                    ExecutorInstallation::InitialInstalled,
                )
                .await
            }
        }
    }
}

async fn launch(launch: Launch, shutdown: impl Future<Output = ()> + Send + 'static) -> Result<()> {
    let reactor = Handle::try_current().context("native HTTP readiness runtime missing")?;
    let effects = crate::managed_credentials::effects::capture();
    let (completed, completion) = tokio::sync::oneshot::channel();
    // Dropping the launcher's receiver cannot cancel native work or free its
    // capacity. The thread owns every live connection until drain completes.
    OWNER_THREADS
        .lock()
        .map_err(|_| anyhow::anyhow!("native HTTP executor registry refused"))?
        .spawn(move || {
            REACTOR.with(|slot| *slot.borrow_mut() = Some(reactor));
            let result = effects.run(|| futures_executor::block_on(launch.run(shutdown)));
            REACTOR.with(|slot| slot.borrow_mut().take());
            let _ = completed.send(result);
        })?;
    completion.await.context("native HTTP owner terminated")?
}

enum ExecutorInstallation {
    Enroll,
    InitialInstalled,
    Restored(super::native_management::RestoredExecutorGuard),
}

// Scheduling DATA only. Actual installed rights and native owners are still
// required inside the fixed endpoint; no zero count is an authority witness.
fn backup_control_safepoint(
    draining: bool,
    admission: bool,
    pump: bool,
    app: bool,
    connections: usize,
    live: usize,
    queued: usize,
) -> bool {
    !draining && admission && pump && app && connections == 0 && live == 0 && queued == 0
}

async fn run(
    endpoint: Endpoint,
    listener: TcpListener,
    capacity: usize,
    admission: Arc<AtomicBool>,
    shutdown: impl Future<Output = ()>,
    installation: ExecutorInstallation,
) -> Result<()> {
    let owner = std::thread::current().id();
    // Fixtures create their originals on this final executor too. Only Send
    // metadata may return to the test driver; native owners never move.
    #[cfg(test)]
    let endpoint = match endpoint {
        Endpoint::Prepared(endpoint, prepare) => {
            prepare()?;
            *endpoint
        }
        endpoint => endpoint,
    };
    if matches!(&installation, ExecutorInstallation::Enroll) {
        endpoint.install()?;
    }
    let (live_sender, mut live_receiver) = tokio::sync::mpsc::channel(32);
    LIVE.with(|slot| slot.replace(Some(live_sender)));
    struct Clear(ExecutorInstallation);
    impl Drop for Clear {
        fn drop(&mut self) {
            match &self.0 {
                ExecutorInstallation::Restored(owner) => owner.retire(),
                ExecutorInstallation::Enroll | ExecutorInstallation::InitialInstalled => {
                    super::native_management::clear()
                }
            }
            LIVE.with(|slot| slot.borrow_mut().take());
        }
    }
    let _clear = Clear(installation);
    let endpoint = &endpoint;
    let (pump_stop, pump_stopped) = tokio::sync::watch::channel(false);
    let mut pump = std::pin::pin!(endpoint.pump(pump_stopped));
    let mut pump_finished = !matches!(endpoint, Endpoint::App(_));
    let mut connections = FuturesUnordered::new();
    let mut live = FuturesUnordered::new();
    let mut shutdown = std::pin::pin!(shutdown);
    let mut draining = false;
    let mut backup_ticks = timer(|| tokio::time::interval(std::time::Duration::from_millis(5)));
    backup_ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        if draining && connections.is_empty() && live.is_empty() && pump_finished {
            return Ok(());
        }
        tokio::select! {
            biased;
            _ = &mut shutdown, if !draining => {
                draining = true;
                admission.store(false, Ordering::Release);
                let _ = pump_stop.send(true);
                live_receiver.close();
                while live_receiver.try_recv().is_ok() {} // Not-started work owns no external send.
            }
            result = &mut pump, if !pump_finished => {
                result?;
                pump_finished = true;
                ensure!(!admission.load(Ordering::Acquire), "native App pump completed with admission open");
                // Admission stop drains background work; explicit shutdown
                // drains the listener. Keep idle health/refusal responses
                // available between those distinct lifecycle events.
                live_receiver.close();
                while live_receiver.try_recv().is_ok() {}
            }
            // Sink TLS may be empty between polls while futures still own
            // authority. These concrete sets/queue, not TLS, bound this point.
            // The native App pump executes work synchronously on this thread;
            // no Runtime frame survives one completed pump poll.
            _ = readiness(backup_ticks.tick()), if backup_control_safepoint(draining,admission.load(Ordering::Acquire),!pump_finished,matches!(endpoint,Endpoint::App(_)),connections.len(),live.len(),live_receiver.len()) => {
                // External admission may close after select's guard was read.
                if admission.load(Ordering::Acquire) && !pump_finished { endpoint.backup_control()?; }
            }
            work = live_receiver.recv(), if !draining && !live_receiver.is_closed() => {
                if let Some(work) = work { live.push(work.run()); }
            }
            _ = live.next(), if !live.is_empty() => {}
            _ = connections.next(), if !connections.is_empty() => {}
            accepted = futures_util::future::poll_fn(|cx| timer(|| listener.poll_accept(cx))), if !draining && connections.len() < capacity => {
                let (stream, _) = accepted?;
                // Timing starts at accept: while one native operation runs, the
                // others wait on this owner thread, and that wait is theirs.
                let accepted_at = crate::request_timing::now();
                let inflight = connections.len();
                let timing_output = endpoint.request_timing();
                let timing = std::rc::Rc::new(RefCell::new(None::<crate::request_timing::Recorder>));
                let sink = super::native_management::Sink::new();
                let driver = std::rc::Rc::new(RefCell::new(None));
                let connection_io = OwnerIo { inner: std::rc::Rc::new(RefCell::new(TokioIo::new(stream))), owner, sink: sink.clone(), driver: driver.clone(),
                    #[cfg(test)]
                    exchange: match endpoint { Endpoint::Test(exchange) => Some(exchange.clone()), _ => None },
                };
                let admitted = admission.clone();
                connections.push(async move {
                    struct Completion {
                        sink: super::native_management::Sink,
                        known: bool,
                    }
                    impl Drop for Completion {
                        fn drop(&mut self) {
                            if !self.known { self.sink.abort(); }
                        }
                    }
                    let mut completion = Completion { sink: sink.clone(), known: false };
                    let service_timing = timing.clone();
                    let service = service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
                        let admitted = admitted.clone();
                        let sink = sink.clone();
                        let captured = endpoint.capture_request(&sink, &request);
                        let timing_output = timing_output.clone();
                        let service_timing = service_timing.clone();
                        async move {
                            let response = match captured {
                                Ok(Some(literal)) => literal,
                                Ok(None) => {
                                    let request = timed_request(request.map(Body::new), timing_output, accepted_at, inflight, &service_timing);
                                    sink.scope(endpoint.handle(request, admitted)).await
                                }
                                Err(_) => {
                                    sink.abort();
                                    return Err(io::Error::other("native request authority unavailable"));
                                }
                            };
                            let finite = finite_app_body_candidate(response.response());
                            if endpoint.prepare_response(&sink, &response, finite).is_err() {
                                sink.abort();
                                return Err(io::Error::other("native response authority unavailable"));
                            }
                            match sink.scope(prepare_finite_app_body(response.into_response(), &sink)).await {
                                Ok(response) => Ok::<_, io::Error>(response),
                                Err(_) => {
                                    sink.abort();
                                    Err(io::Error::other("native finite response preparation unavailable"))
                                }
                            }
                        }
                    });
                    // A failed write means delivery is unknown/failed. Never
                    // replay the handler or turn it into a successful receipt.
                    let connection = http1::Builder::new().keep_alive(false)
                        .timer(OwnerTimer)
                        .header_read_timeout(std::time::Duration::from_secs(3))
                        .serve_connection(connection_io, service);
                    let served = timer(|| tokio::time::timeout(std::time::Duration::from_secs(30), connection)).await;
                    let timed_out = served.is_err();
                    if let Ok(Ok(())) = served {
                        // Known local transport completion only. This is not
                        // evidence that a browser/human received the bytes.
                        // Hyper may already have dropped OwnerIo. The retained
                        // handle finishes THIS driver, never a replacement.
                        let held = driver.borrow().clone();
                        completion.known = match held {
                            Some(driver) => driver.finish().await.is_ok(),
                            None => completion.sink.finish().is_ok(),
                        };
                    }
                    let held = driver.borrow().clone();
                    if let Some(driver) = held {
                        if !completion.known { driver.abort(); }
                        // No native owner remains borrowed during DATA export.
                        // Missing output is never a known delivery receipt.
                        driver.report();
                    }
                    let recorded = timing.borrow_mut().take();
                    if let Some(recorder) = recorded {
                        recorder.delivered(if completion.known {
                            "delivered"
                        } else if timed_out {
                            "connection_timeout"
                        } else {
                            "failed"
                        });
                    }
                });
            }
        }
    }
}

/// Start a captured App request's timing record at its connection's accept,
/// when the App endpoint writes timing lines. The handler finds it in the
/// request's extensions; the connection keeps a clone to report delivery.
fn timed_request(
    mut request: Request,
    output: Option<crate::request_timing::Output>,
    accepted_at: std::time::Instant,
    inflight: usize,
    slot: &RefCell<Option<crate::request_timing::Recorder>>,
) -> Request {
    if let Some(output) = output {
        let recorder = crate::request_timing::Recorder::request(output, accepted_at);
        recorder.completed("accept_wait", accepted_at, crate::request_timing::now());
        recorder.attribute("inflight", serde_json::json!(inflight));
        request.extensions_mut().insert(recorder.clone());
        slot.borrow_mut().replace(recorder);
    }
    request
}

/// This wraps the socket, not just Body::poll_frame: response headers, buffered
/// body writes, flush and shutdown all run on the native owning OS thread.
struct OwnerIo<T> {
    inner: std::rc::Rc<RefCell<T>>,
    owner: ThreadId,
    sink: super::native_management::Sink,
    driver: std::rc::Rc<RefCell<Option<response_io::Driver>>>,
    #[cfg(test)]
    exchange: Option<Arc<tests::Exchange>>,
}

#[derive(Clone, Copy)]
struct OwnerTimer;

impl rt::Timer for OwnerTimer {
    fn sleep(&self, duration: std::time::Duration) -> Pin<Box<dyn rt::Sleep>> {
        timer(|| rt::Timer::sleep(&hyper_util::rt::TokioTimer::new(), duration))
    }

    fn sleep_until(&self, deadline: std::time::Instant) -> Pin<Box<dyn rt::Sleep>> {
        timer(|| rt::Timer::sleep_until(&hyper_util::rt::TokioTimer::new(), deadline))
    }
}

impl<T> OwnerIo<T> {
    fn check(&self) -> io::Result<()> {
        if std::thread::current().id() != self.owner {
            return Err(io::Error::other("native HTTP executor changed"));
        }
        Ok(())
    }
}

impl<T: rt::Write + Unpin + 'static> OwnerIo<T> {
    fn response_driver(&self) -> Option<response_io::Driver> {
        if !self.sink.uses_retained_app_io() {
            return None;
        }
        Some(
            self.driver
                .borrow_mut()
                .get_or_insert_with(|| {
                    response_io::Driver::new(self.inner.clone(), self.sink.clone())
                })
                .clone(),
        )
    }
}

impl<T: rt::Read + Unpin> rt::Read for OwnerIo<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        self.check()?;
        Pin::new(&mut *self.inner.borrow_mut()).poll_read(cx, buf)
    }
}

impl<T: rt::Write + Unpin + 'static> rt::Write for OwnerIo<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.check()?;
        #[cfg(test)]
        if let Some(exchange) = &self.exchange {
            exchange
                .writes
                .lock()
                .unwrap()
                .push(std::thread::current().id());
        }
        let this = self.get_mut();
        if let Some(driver) = this.response_driver() {
            return driver.poll_write(cx, bytes);
        }
        this.sink
            .poll_io(|| Pin::new(&mut *this.inner.borrow_mut()).poll_write(cx, bytes))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.check()?;
        let this = self.get_mut();
        if let Some(driver) = this.response_driver() {
            return driver.poll_flush(cx);
        }
        this.sink
            .poll_io(|| Pin::new(&mut *this.inner.borrow_mut()).poll_flush(cx))
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.check()?;
        let this = self.get_mut();
        if let Some(driver) = this.response_driver() {
            return driver.poll_shutdown(cx);
        }
        this.sink
            .poll_io(|| Pin::new(&mut *this.inner.borrow_mut()).poll_shutdown(cx))
    }
}

/// Only a bounded, fully prepared App body enters a retained delivery scope.
/// Unknown-length/live bodies retain their existing admission choreography: do
/// not lease an owner that their producer still needs to render the next frame.
async fn prepare_finite_app_body(
    response: Response,
    sink: &super::native_management::Sink,
) -> Result<Response> {
    use hyper::body::Body as _;
    const MAX_BODY: usize = 64 * 1024;
    const MAX_FRAMES: usize = 64;
    if !sink.can_retain_app_response()? {
        return Ok(response);
    }
    let Some(exact) = response
        .body()
        .size_hint()
        .exact()
        .filter(|size| *size <= MAX_BODY as u64)
    else {
        return Ok(response);
    };
    let (parts, body) = response.into_parts();
    let mut body = std::pin::pin!(body);
    let mut frames = std::collections::VecDeque::new();
    let mut bytes = 0usize;
    let mut metadata = 0usize;
    while let Some(frame) = std::future::poll_fn(|cx| body.as_mut().poll_frame(cx)).await {
        let frame = frame?;
        ensure!(
            frames.len() < MAX_FRAMES,
            "native finite response frame budget"
        );
        if let Some(data) = frame.data_ref() {
            bytes = bytes
                .checked_add(data.len())
                .context("native finite response byte overflow")?;
            ensure!(
                bytes <= MAX_BODY && bytes as u64 <= exact,
                "native finite response byte budget"
            );
        }
        if let Some(trailers) = frame.trailers_ref() {
            for (name, value) in trailers {
                metadata = metadata
                    .checked_add(name.as_str().len())
                    .and_then(|total| total.checked_add(value.len()))
                    .context("native finite response trailer overflow")?;
                ensure!(
                    metadata <= MAX_BODY,
                    "native finite response trailer budget"
                );
            }
        }
        frames.push_back(frame);
    }
    ensure!(
        bytes as u64 == exact,
        "native finite response length changed"
    );
    sink.retain_finite_app_io()?;
    Ok(Response::from_parts(
        parts,
        Body::new(PreparedBody {
            frames,
            remaining: exact,
        }),
    ))
}

fn finite_app_body_candidate(response: &Response) -> bool {
    use hyper::body::Body as _;
    response
        .body()
        .size_hint()
        .exact()
        .is_some_and(|size| size <= 64 * 1024)
}

struct PreparedBody {
    frames: std::collections::VecDeque<hyper::body::Frame<axum::body::Bytes>>,
    remaining: u64,
}

impl hyper::body::Body for PreparedBody {
    type Data = axum::body::Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut TaskContext<'_>,
    ) -> Poll<Option<std::result::Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        let frame = self.frames.pop_front();
        if let Some(data) = frame.as_ref().and_then(|frame| frame.data_ref()) {
            self.remaining -= data.len() as u64;
        }
        Poll::Ready(frame.map(Ok))
    }

    fn is_end_stream(&self) -> bool {
        self.frames.is_empty()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        hyper::body::SizeHint::with_exact(self.remaining)
    }
}

#[cfg(test)]
mod finite_response_tests {
    use super::*;
    use axum::body::Bytes;
    use hyper::body::Body as _;
    use std::{cell::Cell, rc::Rc};

    #[test]
    fn literal_platform_health_never_resolves_or_acquires_current() -> Result<()> {
        futures_executor::block_on(async {
            for ready in [false, true] {
                let response = crate::web::literal_health_fixture(&axum::http::Method::GET, ready);
                let called = Cell::new(0);
                let scope = response.app_scope(|| {
                    called.set(called.get() + 1);
                    anyhow::bail!("native supplier must not be entered by a literal probe")
                })?;
                assert!(scope.is_none());
                assert_eq!(called.get(), 0);
                let sink = super::super::native_management::Sink::new();
                sink.capture_literal_health(&response)?;
                sink.prepare_response(scope, false)?;
                let response = prepare_finite_app_body(response.into_response(), &sink).await?;
                assert!(!sink.uses_retained_app_io());
                assert!(
                    axum::body::to_bytes(response.into_body(), 1)
                        .await?
                        .is_empty()
                );
                sink.finish()?;
            }
            Ok(())
        })
    }

    #[test]
    fn ordinary_or_spoofed_empty_responses_still_require_the_real_app_scope() {
        for body in [Body::empty(), Body::from("private app result")] {
            let mut raw =
                crate::web::literal_health_fixture(&axum::http::Method::GET, true).into_response();
            *raw.body_mut() = body;
            raw.headers_mut()
                .insert("x-native-health", "true".parse().unwrap());
            let response = crate::web::NativeResponse::application(raw);
            let sink = super::super::native_management::Sink::new();
            assert!(sink.capture_literal_health(&response).is_err());
            let called = Cell::new(0);
            assert!(
                response
                    .app_scope(|| {
                        called.set(called.get() + 1);
                        anyhow::bail!("actual current supplier absent")
                    })
                    .is_err()
            );
            assert_eq!(called.get(), 1);
        }
    }

    fn app_scope_wiring_is_preserved(source: &str) -> bool {
        use syn::visit::Visit;
        #[derive(Default)]
        struct Calls {
            scoped: usize,
            direct: usize,
            valid: bool,
        }
        impl<'ast> Visit<'ast> for Calls {
            fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
                if node.method == "app_scope" {
                    self.scoped += 1;
                    self.valid = matches!(&*node.receiver, syn::Expr::Path(path) if path.path.is_ident("response"))
                        && node.args.len() == 1
                        && matches!(&node.args[0], syn::Expr::Closure(closure)
                            if matches!(&*closure.body, syn::Expr::Call(call)
                                if matches!(&*call.func, syn::Expr::Path(path)
                                    if path.path.segments.iter().map(|part| part.ident.to_string()).collect::<Vec<_>>() == ["crate", "web", "native_captured_response_scope"])
                                && call.args.len() == 2
                                && matches!(&call.args[0], syn::Expr::Path(path) if path.path.is_ident("host"))
                                && matches!(&call.args[1], syn::Expr::Path(path) if path.path.is_ident("sink"))));
                    return;
                }
                syn::visit::visit_expr_method_call(self, node);
            }
            fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
                if matches!(&*node.func, syn::Expr::Path(path)
                    if path.path.segments.last().is_some_and(|part| part.ident == "native_captured_response_scope"))
                {
                    self.direct += 1;
                }
                syn::visit::visit_expr_call(self, node);
            }
        }
        let file = syn::parse_file(source).unwrap();
        let mut selected = Vec::new();
        for item in &file.items {
            if let syn::Item::Impl(item) = item
                && matches!(&*item.self_ty, syn::Type::Path(path) if path.path.is_ident("Endpoint"))
            {
                for method in &item.items {
                    if let syn::ImplItem::Fn(method) = method
                        && method.sig.ident == "prepare_response"
                    {
                        selected.push(&method.block);
                    }
                }
            }
        }
        assert_eq!(selected.len(), 1);
        let mut calls = Calls::default();
        calls.visit_block(selected[0]);
        calls.valid && calls.scoped == 1 && calls.direct == 0
    }

    #[test]
    fn actual_app_response_boundary_uses_the_closed_health_classification() {
        let source = include_str!("native_http.rs");
        assert!(app_scope_wiring_is_preserved(source));
        let selected = concat!(
            "response.app_scope(|| crate::web::",
            "native_captured_response_scope(host, sink))?"
        );
        assert_eq!(source.matches(selected).count(), 1);
        let old = source.replacen(
            selected,
            "crate::web::native_captured_response_scope(host, sink)?",
            1,
        );
        assert!(!app_scope_wiring_is_preserved(&old));
        for replacement in [
            "response.app_scope(|| crate::web::native_captured_response_scope(host, other))?",
            "response.app_scope(|| crate::web::native_runtime_response_scope(host))?",
        ] {
            let changed = source.replacen(selected, replacement, 1);
            assert!(!app_scope_wiring_is_preserved(&changed));
        }
    }

    fn metadata_sink() -> super::super::native_management::Sink {
        super::super::native_management::Sink::fixture_unowned_app_response(
            day2_capabilities::security_epoch::AuthorityScope {
                installation: "testco".to_owned().try_into().unwrap(),
                environment: "test".to_owned().try_into().unwrap(),
                app: "calendar".to_owned().try_into().unwrap(),
            },
        )
    }

    #[test]
    fn simulated_owners_cannot_select_the_actual_native_response_driver() {
        let world = super::super::simulation::World::new(917);
        super::super::effects::scope(world, || {
            futures_executor::block_on(async {
                let sink = metadata_sink();
                assert!(!sink.can_retain_app_response().unwrap());
                assert!(sink.retain_finite_app_io().is_err());
                // This deferred body asserts that it is polled only for a
                // genuine native candidate. Model selection leaves it alone.
                let response = prepare_finite_app_body(
                    Response::new(Body::new(Deferred { produced: false })),
                    &sink,
                )
                .await
                .unwrap();
                assert!(!sink.uses_retained_app_io());
                drop(response);
            });
        });
        // Without a model hook, this DATA-only fixture still selects the real
        // driver, which must refuse its missing enrolled owner before I/O.
        assert!(metadata_sink().can_retain_app_response().unwrap());
    }

    struct Deferred {
        produced: bool,
    }

    impl hyper::body::Body for Deferred {
        type Data = Bytes;
        type Error = io::Error;
        fn poll_frame(
            mut self: Pin<&mut Self>,
            _: &mut TaskContext<'_>,
        ) -> Poll<Option<io::Result<hyper::body::Frame<Bytes>>>> {
            let sink = super::super::native_management::current_sink().unwrap();
            assert!(
                !sink.uses_retained_app_io(),
                "body production precedes the native lease"
            );
            assert!(sink.can_retain_app_response().unwrap());
            if std::mem::replace(&mut self.produced, true) {
                Poll::Ready(None)
            } else {
                Poll::Ready(Some(Ok(hyper::body::Frame::data(Bytes::from_static(
                    b"abc",
                )))))
            }
        }
        fn size_hint(&self) -> hyper::body::SizeHint {
            hyper::body::SizeHint::with_exact(if self.produced { 0 } else { 3 })
        }
    }

    #[test]
    fn deferred_finite_body_finishes_before_lease_and_preserves_headers_and_trailers() {
        futures_executor::block_on(async {
            let sink = metadata_sink();
            let response = Response::new(Body::new(Deferred { produced: false }));
            let response = sink
                .scope(prepare_finite_app_body(response, &sink))
                .await
                .unwrap();
            assert!(sink.uses_retained_app_io());
            assert_eq!(
                axum::body::to_bytes(response.into_body(), 10)
                    .await
                    .unwrap(),
                b"abc"[..]
            );

            let sink = metadata_sink();
            let mut trailers = axum::http::HeaderMap::new();
            trailers.insert("x-delivery", "same".parse().unwrap());
            let mut response = Response::new(Body::new(PreparedBody {
                frames: [
                    hyper::body::Frame::data(Bytes::from_static(b"abc")),
                    hyper::body::Frame::trailers(trailers.clone()),
                ]
                .into(),
                remaining: 3,
            }));
            response
                .headers_mut()
                .insert("x-owner", "original".parse().unwrap());
            let response = prepare_finite_app_body(response, &sink).await.unwrap();
            assert_eq!(response.headers()["x-owner"], "original");
            let mut body = Box::pin(response.into_body());
            let first = std::future::poll_fn(|cx| body.as_mut().poll_frame(cx))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(first.data_ref().unwrap(), &Bytes::from_static(b"abc"));
            let second = std::future::poll_fn(|cx| body.as_mut().poll_frame(cx))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(second.trailers_ref().unwrap(), &trailers);
            assert!(
                std::future::poll_fn(|cx| body.as_mut().poll_frame(cx))
                    .await
                    .is_none()
            );
        });
    }

    #[test]
    fn finite_preparation_rejects_size_lies_and_frame_overflow_without_selecting_io() {
        futures_executor::block_on(async {
            for (frames, remaining) in [
                (
                    [hyper::body::Frame::data(Bytes::from_static(b"abc"))]
                        .into_iter()
                        .collect(),
                    4,
                ),
                (
                    (0..65)
                        .map(|_| hyper::body::Frame::data(Bytes::new()))
                        .collect(),
                    0,
                ),
            ] {
                let sink = metadata_sink();
                let response = Response::new(Body::new(PreparedBody { frames, remaining }));
                assert!(prepare_finite_app_body(response, &sink).await.is_err());
                assert!(!sink.uses_retained_app_io());
            }
        });
    }

    #[test]
    fn live_and_large_bodies_keep_their_existing_scope_choreography() {
        futures_executor::block_on(async {
            let sink = metadata_sink();
            let polled = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let captured = polled.clone();
            let body = Body::from_stream(futures_util::stream::once(async move {
                captured.fetch_add(1, Ordering::Relaxed);
                Ok::<_, io::Error>(Bytes::from_static(b"live"))
            }));
            let response = prepare_finite_app_body(Response::new(body), &sink)
                .await
                .unwrap();
            assert!(!sink.uses_retained_app_io());
            assert_eq!(polled.load(Ordering::Relaxed), 0);
            assert_eq!(
                axum::body::to_bytes(response.into_body(), 10)
                    .await
                    .unwrap(),
                b"live"[..]
            );
            assert_eq!(polled.load(Ordering::Relaxed), 1);

            let sink = metadata_sink();
            let response =
                prepare_finite_app_body(Response::new(Body::from(vec![b'x'; 65537])), &sink)
                    .await
                    .unwrap();
            assert!(!sink.uses_retained_app_io());
            assert_eq!(response.body().size_hint().exact(), Some(65537));
        });
    }

    #[test]
    fn classification_data_cannot_create_native_owner_or_write_socket_bytes() {
        struct Socket(Rc<Cell<u32>>);
        impl rt::Write for Socket {
            fn poll_write(
                self: Pin<&mut Self>,
                _: &mut TaskContext<'_>,
                bytes: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.0.set(self.0.get() + 1);
                Poll::Ready(Ok(bytes.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
                self.0.set(self.0.get() + 1);
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: Pin<&mut Self>,
                _: &mut TaskContext<'_>,
            ) -> Poll<io::Result<()>> {
                self.0.set(self.0.get() + 1);
                Poll::Ready(Ok(()))
            }
        }
        let sink = metadata_sink();
        let _ = futures_executor::block_on(prepare_finite_app_body(
            Response::new(Body::from("abc")),
            &sink,
        ))
        .unwrap();
        let polls = Rc::new(Cell::new(0));
        let mut io = OwnerIo {
            inner: Rc::new(RefCell::new(Socket(polls.clone()))),
            owner: std::thread::current().id(),
            sink: sink.clone(),
            driver: Rc::new(RefCell::new(None)),
            exchange: None,
        };
        let mut cx = TaskContext::from_waker(futures_util::task::noop_waker_ref());
        assert!(matches!(
            rt::Write::poll_write(Pin::new(&mut io), &mut cx, b"abc"),
            Poll::Ready(Err(_))
        ));
        assert_eq!(polls.get(), 0);
        assert!(!sink.is_open());
        assert!(matches!(
            rt::Write::poll_shutdown(Pin::new(&mut io), &mut cx),
            Poll::Ready(Err(_))
        ));
        assert_eq!(polls.get(), 0);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn restored_server_retains_the_actual_installation_until_async_exit_and_retires_it() {
        use quote::ToTokens;
        use syn::visit::Visit;
        let file = syn::parse_file(include_str!("native_http.rs")).unwrap();
        let function = |name: &str| {
            file.items
                .iter()
                .find_map(|item| match item {
                    syn::Item::Fn(item) if item.sig.ident == name => Some(item),
                    _ => None,
                })
                .unwrap()
        };
        let restored = function("serve_restored");
        let first: syn::Stmt = syn::parse_quote!(owner.require_executor()?;);
        let tail: syn::Stmt = syn::Stmt::Expr(
            syn::parse_quote!(
                run(
                    endpoint,
                    listener,
                    crate::web::MAX_QUEUED,
                    admission,
                    shutdown,
                    ExecutorInstallation::Restored(owner),
                )
                .await
            ),
            None,
        );
        let forwards = |body: &syn::Block| {
            body.stmts.first().is_some_and(|actual| {
                actual.to_token_stream().to_string() == first.to_token_stream().to_string()
            }) && body.stmts.last().is_some_and(|actual| {
                actual.to_token_stream().to_string() == tail.to_token_stream().to_string()
            })
        };
        assert!(forwards(&restored.block));
        let mut foreign = (*restored.block).clone();
        *foreign.stmts.last_mut().unwrap() = syn::Stmt::Expr(
            syn::parse_quote!(
                run(
                    endpoint,
                    listener,
                    crate::web::MAX_QUEUED,
                    admission,
                    shutdown,
                    ExecutorInstallation::Enroll
                )
                .await
            ),
            None,
        );
        assert!(!forwards(&foreign));
        let mut unchecked = (*restored.block).clone();
        unchecked.stmts.remove(0);
        assert!(!forwards(&unchecked));
        fn retained(body: &syn::Block) -> bool {
            use quote::ToTokens;
            use syn::ext::IdentExt;
            fn named(path: &syn::Path, name: &str) -> bool {
                path.get_ident()
                    .is_some_and(|actual| actual.unraw() == name)
            }
            let expected_guard: syn::Stmt = syn::parse_quote!(let _clear = Clear(installation););
            let guards = body.stmts.iter().enumerate().filter(|(_, stmt)| {
                matches!(stmt, syn::Stmt::Local(local) if matches!(&local.pat,syn::Pat::Ident(name) if name.ident == "_clear"))
            }).collect::<Vec<_>>();
            let [(guard, actual)] = guards.as_slice() else {
                return false;
            };
            if actual.to_token_stream().to_string() != expected_guard.to_token_stream().to_string()
            {
                return false;
            }
            let Some(syn::Stmt::Expr(syn::Expr::Loop(_), None)) = body.stmts.last() else {
                return false;
            };
            if *guard >= body.stmts.len() - 1 {
                return false;
            }
            let structure: syn::ItemStruct = syn::parse_quote!(
                struct Clear(ExecutorInstallation);
            );
            let disposal: syn::ItemImpl = syn::parse_quote!(impl Drop for Clear {
                fn drop(&mut self) {
                    match &self.0 {
                        ExecutorInstallation::Restored(owner) => owner.retire(),
                        ExecutorInstallation::Enroll | ExecutorInstallation::InitialInstalled => {
                            super::native_management::clear()
                        }
                    }
                    LIVE.with(|slot| slot.borrow_mut().take());
                }
            });
            let structures = body.stmts[..*guard].iter().filter(|stmt| matches!(stmt,
                syn::Stmt::Item(syn::Item::Struct(item)) if item.to_token_stream().to_string() == structure.to_token_stream().to_string()
            )).count();
            let disposals = body.stmts[..*guard].iter().filter(|stmt| matches!(stmt,
                syn::Stmt::Item(syn::Item::Impl(item)) if item.to_token_stream().to_string() == disposal.to_token_stream().to_string()
            )).count();
            #[derive(Default)]
            struct Uses {
                constructions: usize,
                moves: usize,
            }
            impl<'ast> syn::visit::Visit<'ast> for Uses {
                fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
                    self.constructions += usize::from(
                        matches!(&*call.func,syn::Expr::Path(path) if path.qself.is_none() && named(&path.path,"Clear")),
                    );
                    syn::visit::visit_expr_call(self, call);
                }
                fn visit_expr_path(&mut self, path: &'ast syn::ExprPath) {
                    self.moves += usize::from(path.qself.is_none() && named(&path.path, "_clear"));
                    syn::visit::visit_expr_path(self, path);
                }
            }
            let mut uses = Uses::default();
            uses.visit_block(body);
            fn mentions(tokens: proc_macro2::TokenStream) -> usize {
                tokens
                    .into_iter()
                    .map(|token| match token {
                        proc_macro2::TokenTree::Group(group) => mentions(group.stream()),
                        proc_macro2::TokenTree::Ident(name) => {
                            usize::from(name.unraw() == "_clear")
                        }
                        _ => 0,
                    })
                    .sum()
            }
            // The sole identifier is the declaration. Also inspect opaque
            // macro tokens so an early move cannot hide inside select!.
            structures == 1
                && disposals == 1
                && uses.constructions == 1
                && uses.moves == 0
                && mentions(body.to_token_stream()) == 1
        }
        let run = function("run");
        assert!(retained(&run.block));
        let guard = run.block.stmts.iter().position(|stmt| matches!(stmt,
            syn::Stmt::Local(local) if matches!(&local.pat,syn::Pat::Ident(name) if name.ident == "_clear")
        )).unwrap();
        let mut early = (*run.block).clone();
        early
            .stmts
            .insert(guard + 1, syn::parse_quote!(drop(_clear);));
        assert!(!retained(&early));
        let mut raw_early = (*run.block).clone();
        raw_early
            .stmts
            .insert(guard + 1, syn::parse_quote!(drop(r#_clear);));
        assert!(!retained(&raw_early));
        let mut hidden = (*run.block).clone();
        hidden
            .stmts
            .insert(guard + 1, syn::parse_quote!(opaque! { drop(_clear); }));
        assert!(!retained(&hidden));
        let mut raw_hidden = (*run.block).clone();
        raw_hidden
            .stmts
            .insert(guard + 1, syn::parse_quote!(opaque! { drop(r#_clear); }));
        assert!(!retained(&raw_hidden));
        let mut raw_extra = (*run.block).clone();
        raw_extra.stmts.insert(
            guard + 1,
            syn::parse_quote!(let extra = r#Clear(other_installation);),
        );
        assert!(!retained(&raw_extra));
        let mut removed = (*run.block).clone();
        removed.stmts.remove(guard);
        assert!(!retained(&removed));
        let mut foreign = (*run.block).clone();
        foreign.stmts[guard] = syn::parse_quote!(let _clear = Clear(other_installation););
        assert!(!retained(&foreign));
        let mut conditional = (*run.block).clone();
        conditional.stmts[guard] = syn::parse_quote!(if false {
            let _clear = Clear(installation);
        });
        assert!(!retained(&conditional));
        let mut no_retirement = (*run.block).clone();
        let disposal = no_retirement.stmts.iter_mut().find(|stmt| matches!(stmt,
            syn::Stmt::Item(syn::Item::Impl(item)) if matches!(&*item.self_ty,syn::Type::Path(path) if path.path.is_ident("Clear"))
        )).unwrap();
        *disposal = syn::parse_quote!(impl Drop for Clear { fn drop(&mut self) {} });
        assert!(!retained(&no_retirement));
    }

    #[test]
    fn restored_admission_closes_on_normal_error_and_unwind_without_a_native_owner() {
        for panic in [false, true] {
            let admission = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
            let retained = std::sync::Arc::clone(&admission);
            let result = std::panic::catch_unwind(|| {
                let _closed = super::RestoredAdmission(admission);
                if panic {
                    std::panic::panic_any(31u8);
                }
                Err::<(), _>("actual failure")
            });
            if panic {
                assert_eq!(*result.unwrap_err().downcast::<u8>().unwrap(), 31);
            } else {
                assert_eq!(result.unwrap().unwrap_err(), "actual failure");
            }
            assert!(!retained.load(std::sync::atomic::Ordering::Acquire));
        }
    }

    #[test]
    fn restored_launch_creates_native_owners_only_on_the_existing_final_executor_and_never_reenrolls()
     {
        use quote::ToTokens;
        let file = syn::parse_file(include_str!("native_http.rs")).unwrap();
        let entry = file
            .items
            .iter()
            .find_map(|item| match item {
                syn::Item::Fn(item) if item.sig.ident == "serve_restored_app" => Some(item),
                _ => None,
            })
            .unwrap();
        let private_entry: syn::Visibility = syn::parse_quote!(pub(crate));
        assert_eq!(
            entry.vis.to_token_stream().to_string(),
            private_entry.to_token_stream().to_string()
        );
        let expected: syn::Block = syn::parse_quote!({
            ensure!((1..=32).contains(&concurrency), "invalid HTTP concurrency");
            launch(
                Launch::Restored {
                    published,
                    listener,
                    concurrency,
                    admission,
                },
                shutdown,
            )
            .await
        });
        assert_eq!(
            entry.block.to_token_stream().to_string(),
            expected.to_token_stream().to_string()
        );
        let run = file
            .items
            .iter()
            .find_map(|item| {
                let syn::Item::Impl(item) = item else {
                    return None;
                };
                if !matches!(&*item.self_ty,syn::Type::Path(path) if path.path.is_ident("Launch")) {
                    return None;
                }
                item.items.iter().find_map(|item| match item {
                    syn::ImplItem::Fn(item) if item.sig.ident == "run" => Some(item),
                    _ => None,
                })
            })
            .unwrap();
        let syn::Stmt::Expr(syn::Expr::Match(branches), _) = &run.block.stmts[0] else {
            panic!("actual source choice");
        };
        let branches = branches.arms.iter().filter(|arm| matches!(&arm.pat,syn::Pat::Struct(value) if value.path.segments.last().unwrap().ident == "Restored")).collect::<Vec<_>>();
        assert_eq!(branches.len(), 1);
        let syn::Expr::Block(branch) = &*branches[0].body else {
            panic!("actual restored branch");
        };
        let expected: syn::Block = syn::parse_quote!({
            let _closed = RestoredAdmission(Arc::clone(&admission));
            ensure!(
                admission.load(Ordering::Acquire),
                "restored HTTP admission closed"
            );
            let installed = crate::security_epoch::native_enrollment::install_restored_app_host(
                &published,
                listener,
                concurrency,
                admission,
            )?;
            installed.serve(shutdown).await
        });
        let guarded = |body: &syn::Block| {
            body.to_token_stream().to_string() == expected.to_token_stream().to_string()
        };
        assert!(guarded(&branch.block));
        for index in 0..branch.block.stmts.len() {
            let mut changed = branch.block.clone();
            changed.stmts.remove(index);
            assert!(!guarded(&changed));
        }
        let mut wrong = branch.block.clone();
        wrong.stmts[2] = syn::parse_quote!(let installed = fake_metadata.install_host(&published,listener,concurrency,admission)?;);
        assert!(!guarded(&wrong));
        let mut relaunched = branch.block.clone();
        *relaunched.stmts.last_mut().unwrap() =
            syn::Stmt::Expr(syn::parse_quote!(launch(installed, shutdown).await), None);
        assert!(!guarded(&relaunched));
        let source = branch.block.to_token_stream().to_string();
        assert!(
            !source.contains("Endpoint ::")
                && !source.contains("native_management :: install")
                && !source.contains("serve_app")
        );
    }

    use super::*;
    use axum::body::Bytes;
    use std::sync::{Condvar, Mutex};
    use std::thread;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn terminal_close_joins_tls_teardown_and_permanently_refuses_new_launches() -> Result<()> {
        struct ExitGate {
            entered: std::sync::mpsc::Sender<()>,
            release: std::sync::mpsc::Receiver<()>,
        }
        impl Drop for ExitGate {
            fn drop(&mut self) {
                let _ = self.entered.send(());
                let _ = self.release.recv();
            }
        }
        thread_local! {
            static EXIT_GATE: RefCell<Option<ExitGate>> = const { RefCell::new(None) };
        }
        let (entered, at_exit) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel();
        let mut owners = OwnerThreads::default();
        owners.spawn(move || {
            EXIT_GATE.with(|slot| {
                slot.replace(Some(ExitGate {
                    entered,
                    release: released,
                }));
            });
        })?;
        at_exit.recv_timeout(std::time::Duration::from_secs(2))?;
        let (started, threads) = owners.close();
        assert!(started && owners.closed);
        let (finished, observed) = std::sync::mpsc::channel();
        let joined = thread::spawn(move || {
            let result = join_owner_threads(threads);
            let _ = finished.send(result);
        });
        assert!(
            observed
                .recv_timeout(std::time::Duration::from_millis(20))
                .is_err()
        );
        release.send(())?;
        observed.recv_timeout(std::time::Duration::from_secs(2))??;
        joined.join().unwrap();
        let ran = Arc::new(AtomicBool::new(false));
        let attempted = ran.clone();
        assert!(
            owners
                .spawn(move || attempted.store(true, Ordering::Release))
                .is_err()
        );
        assert!(!ran.load(Ordering::Acquire));
        assert!(owners.close().1.is_empty());
        Ok(())
    }

    pub(crate) struct Exchange {
        calls: Mutex<Vec<ThreadId>>,
        bodies: Mutex<Vec<ThreadId>>,
        pub(super) writes: Mutex<Vec<ThreadId>>,
        pub(super) background: Mutex<Vec<ThreadId>>,
        entered: tokio::sync::Notify,
        release: (Mutex<bool>, Condvar),
        large: bool,
    }

    impl Exchange {
        fn new(large: bool) -> Arc<Self> {
            Arc::new(Self {
                calls: Mutex::new(Vec::new()),
                bodies: Mutex::new(Vec::new()),
                writes: Mutex::new(Vec::new()),
                background: Mutex::new(Vec::new()),
                entered: tokio::sync::Notify::new(),
                release: (Mutex::new(false), Condvar::new()),
                large,
            })
        }

        pub(super) async fn handle(self: &Arc<Self>, request: Request) -> Response {
            assert!(
                Handle::try_current().is_err(),
                "dispatch must allow the blocking provider adapter"
            );
            self.calls.lock().unwrap().push(thread::current().id());
            self.entered.notify_one();
            if request.uri().path() == "/live" {
                let (sender, receiver) = tokio::sync::oneshot::channel();
                let work = NativeLiveWork {
                    work: LiveJob::Probe(self.clone(), sender),
                    sink: super::super::native_management::current_sink().unwrap(),
                    effects: crate::managed_credentials::effects::capture(),
                };
                LIVE.with(|slot| {
                    slot.borrow()
                        .as_ref()
                        .unwrap()
                        .try_send(work)
                        .unwrap_or_else(|_| panic!("probe queue full"))
                });
                let exchange = self.clone();
                return Response::new(Body::from_stream(futures_util::stream::once(async move {
                    exchange.bodies.lock().unwrap().push(thread::current().id());
                    receiver.await.map(Bytes::from).map_err(io::Error::other)
                })));
            }
            if request.uri().path() == "/block" {
                let (lock, changed) = &self.release;
                let mut released = lock.lock().unwrap();
                while !*released {
                    released = changed.wait(released).unwrap();
                }
            }
            let exchange = self.clone();
            let count = if self.large { 1024 } else { 1 };
            let body = Body::from_stream(futures_util::stream::unfold(
                (exchange, count),
                |(exchange, left)| async move {
                    if left == 0 {
                        return None;
                    }
                    exchange.bodies.lock().unwrap().push(thread::current().id());
                    Some((
                        Ok::<_, Infallible>(Bytes::from(vec![b'x'; 65536])),
                        (exchange, left - 1),
                    ))
                },
            ));
            Response::new(body)
        }
    }

    #[tokio::test]
    async fn owner_preparation_commits_before_http_and_refusal_never_dispatches() -> Result<()> {
        for refuse in [false, true] {
            let directory = tempfile::tempdir()?;
            let path = directory.path().join("startup.sqlite");
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let address = listener.local_addr()?;
            let exchange = Exchange::new(false);
            let entered = Arc::new(tokio::sync::Notify::new());
            let gate = Arc::new((Mutex::new(false), Condvar::new()));
            struct Release(Arc<(Mutex<bool>, Condvar)>);
            impl Drop for Release {
                fn drop(&mut self) {
                    *self.0.0.lock().unwrap() = true;
                    self.0.1.notify_all();
                }
            }
            let release = Release(gate.clone());
            let prepared_on = Arc::new(Mutex::new(None));
            let preparation = {
                let path = path.clone();
                let entered = entered.clone();
                let prepared_on = prepared_on.clone();
                move || {
                    *prepared_on.lock().unwrap() = Some(thread::current().id());
                    let mut db = rusqlite::Connection::open(path)?;
                    let tx = db.transaction()?;
                    tx.execute_batch(
                        "CREATE TABLE startup(value INTEGER); INSERT INTO startup VALUES(1);",
                    )?;
                    entered.notify_one();
                    let (lock, changed) = &*gate;
                    let (ready, timeout) = changed
                        .wait_timeout_while(
                            lock.lock().unwrap(),
                            std::time::Duration::from_secs(5),
                            |ready| !*ready,
                        )
                        .unwrap();
                    ensure!(
                        *ready && !timeout.timed_out(),
                        "startup test release watchdog"
                    );
                    ensure!(!refuse, "startup deliberately refused");
                    tx.commit()?;
                    Ok(())
                }
            };
            let (stop, stopped) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(serve(
                Endpoint::Prepared(
                    Box::new(Endpoint::Test(exchange.clone())),
                    Box::new(preparation),
                ),
                listener,
                1,
                Arc::new(AtomicBool::new(true)),
                async {
                    let _ = stopped.await;
                },
            ));
            let mut client = tokio::net::TcpStream::connect(address).await?;
            client
                .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await?;
            tokio::time::timeout(std::time::Duration::from_secs(5), entered.notified()).await?;
            assert!(exchange.calls.lock().unwrap().is_empty());
            let observer = rusqlite::Connection::open(path)?;
            let tables: i64 = observer.query_row(
                "SELECT count(*) FROM sqlite_master WHERE name='startup'",
                [],
                |row| row.get(0),
            )?;
            assert_eq!(tables, 0, "startup transaction leaked before commit");
            drop(release);
            if refuse {
                assert!(
                    tokio::time::timeout(std::time::Duration::from_secs(5), server)
                        .await??
                        .is_err()
                );
                assert!(exchange.calls.lock().unwrap().is_empty());
                let tables: i64 = observer.query_row(
                    "SELECT count(*) FROM sqlite_master WHERE name='startup'",
                    [],
                    |row| row.get(0),
                )?;
                assert_eq!(tables, 0);
            } else {
                let mut response = Vec::new();
                tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    client.read_to_end(&mut response),
                )
                .await??;
                assert!(response.starts_with(b"HTTP/1.1 200"));
                let value: i64 =
                    observer.query_row("SELECT value FROM startup", [], |row| row.get(0))?;
                assert_eq!(value, 1);
                assert_eq!(
                    exchange.calls.lock().unwrap().as_slice(),
                    &[prepared_on.lock().unwrap().unwrap()]
                );
                stop.send(()).unwrap();
                tokio::time::timeout(std::time::Duration::from_secs(5), server).await???;
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn dispatch_body_and_actual_socket_writes_keep_one_native_thread() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let exchange = Exchange::new(false);
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(serve(
            Endpoint::Test(exchange.clone()),
            listener,
            1,
            Arc::new(AtomicBool::new(true)),
            async {
                let _ = stopped.await;
            },
        ));
        let mut client = tokio::net::TcpStream::connect(address).await?;
        client
            .write_all(b"GET /live HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await?;
        let mut bytes = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.read_to_end(&mut bytes),
        )
        .await??;
        assert!(bytes.starts_with(b"HTTP/1.1 200"));
        assert!(bytes.windows(17).any(|w| w == b"connection: close"));
        stop.send(()).unwrap();
        server.await??;
        let calls = exchange.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_ne!(calls[0], thread::current().id());
        for observations in [&exchange.bodies, &exchange.background, &exchange.writes] {
            let observations = observations.lock().unwrap();
            assert!(!observations.is_empty());
            assert!(observations.iter().all(|id| id == &calls[0]));
        }
        Ok(())
    }

    #[tokio::test]
    async fn incomplete_connection_keeps_capacity_until_it_is_closed() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let exchange = Exchange::new(false);
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(serve(
            Endpoint::Test(exchange.clone()),
            listener,
            1,
            Arc::new(AtomicBool::new(true)),
            async {
                let _ = stopped.await;
            },
        ));
        let mut first = tokio::net::TcpStream::connect(address).await?;
        first.write_all(b"GET / HTTP/1.1\r\n").await?;
        let mut second = tokio::net::TcpStream::connect(address).await?;
        second
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await?;
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(20),
                exchange.entered.notified()
            )
            .await
            .is_err()
        );
        assert!(exchange.calls.lock().unwrap().is_empty());
        drop(first);
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            exchange.entered.notified(),
        )
        .await?;
        let mut bytes = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            second.read_to_end(&mut bytes),
        )
        .await??;
        assert!(bytes.starts_with(b"HTTP/1.1 200"));
        stop.send(()).unwrap();
        server.await??;
        assert_eq!(exchange.calls.lock().unwrap().len(), 1);
        Ok(())
    }

    #[test]
    fn pending_socket_write_cannot_continue_after_original_expiry() -> Result<()> {
        struct Blocked(usize);
        impl rt::Write for Blocked {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _: &mut TaskContext<'_>,
                _: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.0 += 1;
                Poll::Pending
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
                Poll::Pending
            }
            fn poll_shutdown(
                self: Pin<&mut Self>,
                _: &mut TaskContext<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Pending
            }
        }
        let world = crate::oauth::simulation::World::new(19);
        super::super::effects::scope(world.clone(), || -> Result<()> {
            let identity = crate::iap::Verified {
                email: "alice@example.com".into(),
                subject: "alice".into(),
            };
            let intent = super::super::fresh_auth::FreshIntent::fixture_oauth(
                &identity,
                "sink-attempt",
                &day2_capabilities::Digest::new(b"challenge"),
                "https://security.example.com",
                5,
                305,
            )?;
            let sink = super::super::native_management::Sink::new();
            futures_executor::block_on(
                sink.scope(async { super::super::native_management::reserve_shell(&intent, 5) }),
            )?;
            let mut io = OwnerIo {
                inner: std::rc::Rc::new(RefCell::new(Blocked(0))),
                owner: thread::current().id(),
                sink,
                driver: std::rc::Rc::new(RefCell::new(None)),
                exchange: None,
            };
            let waker = futures_util::task::noop_waker();
            let mut cx = TaskContext::from_waker(&waker);
            assert!(
                rt::Write::poll_write(Pin::new(&mut io), &mut cx, b"private response").is_pending()
            );
            assert_eq!(io.inner.borrow().0, 1);
            world.advance(300);
            assert!(matches!(
                rt::Write::poll_write(Pin::new(&mut io), &mut cx, b"private response"),
                Poll::Ready(Err(_))
            ));
            assert_eq!(io.inner.borrow().0, 1);
            Ok(())
        })
    }

    #[tokio::test]
    async fn disconnect_does_not_cancel_native_work_or_free_capacity_early() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let exchange = Exchange::new(true);
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let mut server = tokio::spawn(serve(
            Endpoint::Test(exchange.clone()),
            listener,
            1,
            Arc::new(AtomicBool::new(true)),
            async {
                let _ = stopped.await;
            },
        ));
        let mut client = tokio::net::TcpStream::connect(address).await?;
        client
            .write_all(b"GET /block HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await?;
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            exchange.entered.notified(),
        )
        .await?;
        drop(client);
        stop.send(()).unwrap();
        // Shutdown cannot report completion while the disconnected caller's
        // synchronous native operation still owns the executor.
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(20), &mut server)
                .await
                .is_err()
        );
        *exchange.release.0.lock().unwrap() = true;
        exchange.release.1.notify_one();
        tokio::time::timeout(std::time::Duration::from_secs(5), server).await???;
        assert_eq!(exchange.calls.lock().unwrap().len(), 1);
        Ok(())
    }
}

#[cfg(test)]
mod backup_control_safepoint_tests {
    use super::backup_control_safepoint;
    use quote::ToTokens;
    use syn::visit::Visit;

    #[test]
    fn data_idle_predicate_requires_every_retained_work_set_empty() {
        assert!(backup_control_safepoint(false, true, true, true, 0, 0, 0));
        for (draining, admission, pump, app, connections, live, queued) in [
            (true, true, true, true, 0, 0, 0),
            (false, false, true, true, 0, 0, 0),
            (false, true, false, true, 0, 0, 0),
            (false, true, true, false, 0, 0, 0),
            (false, true, true, true, 1, 0, 0),
            (false, true, true, true, 0, 1, 0),
            (false, true, true, true, 0, 0, 1),
            (false, true, true, true, usize::MAX, usize::MAX, usize::MAX),
        ] {
            assert!(!backup_control_safepoint(
                draining,
                admission,
                pump,
                app,
                connections,
                live,
                queued
            ));
        }
    }

    fn function(source: &str, name: &str) -> syn::ItemFn {
        let found = syn::parse_file(source)
            .unwrap()
            .items
            .into_iter()
            .filter_map(|item| match item {
                syn::Item::Fn(item) if item.sig.ident == name => Some(item),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(found.len(), 1);
        found.into_iter().next().unwrap()
    }

    fn loop_guard(source: &str) -> bool {
        #[derive(Default)]
        struct Selects(Vec<String>);
        impl<'ast> Visit<'ast> for Selects {
            fn visit_macro(&mut self, node: &'ast syn::Macro) {
                if node
                    .path
                    .segments
                    .last()
                    .is_some_and(|part| part.ident == "select")
                {
                    self.0.push(node.tokens.to_string());
                }
                syn::visit::visit_macro(self, node);
            }
        }
        let run = function(source, "run");
        let mut selects = Selects::default();
        selects.visit_block(&run.block);
        let [actual] = selects.0.as_slice() else {
            return false;
        };
        let expected="backup_control_safepoint(draining,admission.load(Ordering::Acquire),!pump_finished,matches!(endpoint,Endpoint::App(_)),connections.len(),live.len(),live_receiver.len())"
            .parse::<proc_macro2::TokenStream>().unwrap().to_string();
        actual.matches(&expected).count() == 1
            && actual.matches("endpoint . backup_control () ?").count() == 1
            && actual.contains("readiness (backup_ticks . tick ())")
            && !actual.contains("ACTIVE_REQUEST")
    }

    #[test]
    fn actual_owner_loop_cannot_substitute_empty_tls_or_zero_for_suspended_work() {
        let source = include_str!("native_http.rs");
        assert!(loop_guard(source));
        let normalized = syn::parse_file(source)
            .unwrap()
            .to_token_stream()
            .to_string();
        let needle="backup_control_safepoint(draining,admission.load(Ordering::Acquire),!pump_finished,matches!(endpoint,Endpoint::App(_)),connections.len(),live.len(),live_receiver.len())"
            .parse::<proc_macro2::TokenStream>().unwrap().to_string();
        assert_eq!(normalized.matches(&needle).count(), 1);
        for old in ["connections.len()", "live.len()", "live_receiver.len()"] {
            let old = old.parse::<proc_macro2::TokenStream>().unwrap().to_string();
            assert!(needle.contains(&old));
            assert!(!loop_guard(&normalized.replacen(
                &needle,
                &needle.replace(&old, "0"),
                1
            )));
        }
    }

    #[test]
    fn native_app_pump_selects_synchronous_owner_work_instead_of_parked_runtime_tasks() {
        let source = include_str!("../host_loop.rs");
        let native = function(source, "run_on_owner");
        assert!(
            native
                .block
                .to_token_stream()
                .to_string()
                .contains("Execution :: OwnerThread")
        );
        let parsed = syn::parse_file(source).unwrap();
        #[derive(Default)]
        struct OwnerBranches(Vec<syn::ExprIf>);
        impl<'ast> Visit<'ast> for OwnerBranches {
            fn visit_expr_if(&mut self, item: &'ast syn::ExprIf) {
                if item.cond.to_token_stream().to_string()
                    == "execution == Execution :: OwnerThread"
                {
                    self.0.push(item.clone());
                }
                syn::visit::visit_expr_if(self, item);
            }
        }
        let mut branches = OwnerBranches::default();
        branches.visit_file(&parsed);
        let work = branches
            .0
            .iter()
            .map(|branch| branch.then_branch.to_token_stream().to_string())
            .filter(|body| body.contains("execute_timed"))
            .collect::<Vec<_>>();
        assert_eq!(work.len(), 1);
        assert!(!work[0].contains("await"));
        assert!(!work[0].contains("spawn_blocking"));
        assert!(work[0].contains("continue"));
        assert!(function(source, "execute_timed").sig.asyncness.is_none());
    }
}
