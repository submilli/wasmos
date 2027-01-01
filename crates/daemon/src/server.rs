//! Unix domain socket server (`DaemonServer`), request dispatch, `Attach` stream upgrade, and
//! idle auto-exit (`docs/arch.md` §13.5; `docs/arch-plan.md` M8-06).

#![forbid(unsafe_code)]

use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Notify;
use wasmos_vm::{
    DEFAULT_DISK_CACHE_SOFT_LIMIT_BYTES, DEFAULT_FIBER_STACK_SIZE, DEFAULT_MODULE_CACHE_BYTES,
    DEFAULT_TASK_SIZE, Host, HostConfig, MemoryAdmission, default_worker_count,
};

use crate::cache::prepare_and_verify_daemon_cache_dir;
use crate::console::AttachSession;
use crate::error::{DaemonError, ErrorCode};
use crate::lock::{DaemonLock, LockMetadata, LockOutcome};
use crate::paths::{DEFAULT_IDLE_TIMEOUT, DaemonPaths, set_owner_only_permissions};
use crate::protocol::{AttachFrame, Request, Response};
use crate::table::{ConnectionGuard, DaemonState};
use crate::wire::{read_attach_frame, read_json_frame, write_attach_frame, write_json_frame};

/// Why [`DaemonServer::serve`] returned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerExit {
    /// Another live daemon already holds `wasmosd.lock`.
    AlreadyRunning,
    /// Client requested `ShutdownDaemon` or host sent `SIGTERM`/`SIGINT`.
    ShutdownRequested,
    /// Zero OSes, networks, and client connections existed for `idle_timeout`.
    IdleTimeout,
}

/// Configuration for [`DaemonServer::serve`].
#[derive(Clone, Debug)]
pub struct DaemonConfig {
    pub paths: DaemonPaths,
    pub store_dir: PathBuf,
    pub cache_dir: Option<PathBuf>,
    /// Soft total-size limit for the on-disk compiled-module cache in bytes (`docs/arch.md` §13.5).
    pub disk_cache_max_bytes: u64,
    pub task_size: u64,
    pub workers: usize,
    pub module_cache_bytes: usize,
    pub fiber_stack_size: usize,
    pub memory_admission: MemoryAdmission,
    /// Idle auto-exit timeout (`None` disables idle exit).
    pub idle_timeout: Option<Duration>,
    /// Grace period given to running OSes when the daemon stops.
    pub shutdown_grace: Duration,
    /// Write `"ready\n"` or `"locked\n"` to stdout and redirect stdout to `/dev/null` once bound.
    pub notify_stdout: bool,
    /// Detach into a new session (`setsid`) on startup.
    pub detach_session: bool,
}

impl DaemonConfig {
    #[must_use]
    pub fn new(paths: DaemonPaths, store_dir: PathBuf) -> Self {
        let cache_dir = wasmos_vm::resolve_disk_cache_dir(None, false);
        Self {
            paths,
            store_dir,
            cache_dir,
            disk_cache_max_bytes: DEFAULT_DISK_CACHE_SOFT_LIMIT_BYTES,
            task_size: DEFAULT_TASK_SIZE,
            workers: default_worker_count(),
            module_cache_bytes: DEFAULT_MODULE_CACHE_BYTES,
            fiber_stack_size: DEFAULT_FIBER_STACK_SIZE,
            memory_admission: MemoryAdmission::default(),
            idle_timeout: Some(DEFAULT_IDLE_TIMEOUT),
            shutdown_grace: Duration::from_secs(5),
            notify_stdout: false,
            detach_session: false,
        }
    }
}

#[cfg(unix)]
fn raise_nofile_limit() {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
    let now = getrlimit(Resource::Nofile);
    for want in [1_u64 << 16, 10_240] {
        let target = now.maximum.map_or(want, |max| max.min(want));
        if now.current.is_none_or(|current| current >= target) {
            return;
        }
        let raised = Rlimit {
            current: Some(target),
            maximum: now.maximum,
        };
        if setrlimit(Resource::Nofile, raised).is_ok() {
            return;
        }
    }
}

#[cfg(unix)]
fn notify_and_close_stdout(line: &str) {
    let _ = writeln!(io::stdout(), "{line}");
    let _ = io::stdout().flush();
    if let Ok(devnull) = fs::OpenOptions::new().read(true).write(true).open("/dev/null") {
        let _ = rustix::stdio::dup2_stdout(&devnull);
    }
}

/// Runs the Unix socket daemon server until shutdown or idle timeout.
pub struct DaemonServer;

impl DaemonServer {
    #[cfg(unix)]
    pub async fn serve(cfg: DaemonConfig) -> Result<ServerExit, DaemonError> {
        if cfg.detach_session {
            let _ = rustix::process::setsid();
        }
        cfg.paths.ensure_runtime_dir()?;

        let meta = LockMetadata {
            pid: std::process::id(),
            socket: cfg.paths.socket.display().to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
        };
        let lock = match DaemonLock::try_acquire(&cfg.paths.lock, &meta)? {
            LockOutcome::Acquired(lock) => lock,
            LockOutcome::AlreadyLocked => {
                if cfg.notify_stdout {
                    notify_and_close_stdout("locked");
                }
                return Ok(ServerExit::AlreadyRunning);
            }
        };

        // Safe to remove any stale socket file now that we hold the exclusive `flock`.
        let _ = fs::remove_file(&cfg.paths.socket);
        raise_nofile_limit();

        // Validate and enforce daemon-owned compilation cache permissions before building `Host`
        // (`docs/arch.md` §3.4, §13.5, §16; `docs/arch-plan.md` M8-11).
        let canonical_cache_dir = match cfg.cache_dir.as_deref() {
            Some(dir) => Some(prepare_and_verify_daemon_cache_dir(dir)?),
            None => None,
        };

        let host = Arc::new(
            Host::new(HostConfig {
                cache_dir: canonical_cache_dir.as_deref(),
                disk_cache_max_bytes: cfg.disk_cache_max_bytes,
                module_cache_bytes: cfg.module_cache_bytes,
                task_size: cfg.task_size,
                workers: cfg.workers,
                fiber_stack_size: cfg.fiber_stack_size,
                memory_admission: cfg.memory_admission,
                ..HostConfig::default()
            })
            .map_err(|e| DaemonError::from_kernel_error(&e))?,
        );

        for warning in host.limits().warnings() {
            let _ = writeln!(io::stderr(), "wasmosd: warning: {warning}");
        }

        let listener = UnixListener::bind(&cfg.paths.socket)?;
        set_owner_only_permissions(&cfg.paths.socket)?;

        let state = DaemonState::new(
            Arc::clone(&host),
            cfg.store_dir.clone(),
            canonical_cache_dir,
            cfg.paths.runtime_dir.clone(),
        );
        let shutdown_notify = Arc::new(Notify::new());

        if cfg.notify_stdout {
            notify_and_close_stdout("ready");
        }

        let exit_reason =
            accept_loop(&listener, &state, &shutdown_notify, cfg.idle_timeout).await;

        // Stop accepting new clients and unlink `wasmosd.sock` first, then run ordered OS &
        // network teardown while still holding `wasmosd.lock`. Only release `wasmosd.lock` once
        // every OS, published port, and Host admission slot is gone (`docs/arch-plan.md` M8-09).
        state.begin_shutdown();
        drop(listener);
        let _ = fs::remove_file(&cfg.paths.socket);

        let shutdown_fut = state.shutdown_all(cfg.shutdown_grace);
        tokio::pin!(shutdown_fut);
        let second_sig = wait_host_termination_signal();
        tokio::pin!(second_sig);
        tokio::select! {
            _ = &mut shutdown_fut => {}
            () = &mut second_sig => {
                state.kill_all_now();
                let _ = shutdown_fut.await;
            }
        }

        lock.unlock();
        Ok(exit_reason)
    }

    #[cfg(not(unix))]
    pub async fn serve(_cfg: DaemonConfig) -> Result<ServerExit, DaemonError> {
        Err(DaemonError::Unsupported(
            "wasmosd Unix domain socket server requires a Unix host".into(),
        ))
    }
}

#[cfg(unix)]
async fn wait_host_termination_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate()).ok();
    let mut intr = signal(SignalKind::interrupt()).ok();
    tokio::select! {
        _ = async {
            match &mut term {
                Some(s) => { let _ = s.recv().await; }
                None => std::future::pending::<()>().await,
            }
        } => {}
        _ = async {
            match &mut intr {
                Some(s) => { let _ = s.recv().await; }
                None => std::future::pending::<()>().await,
            }
        } => {}
    }
}

#[cfg(unix)]
async fn accept_loop(
    listener: &UnixListener,
    state: &Arc<DaemonState>,
    shutdown_notify: &Arc<Notify>,
    idle_timeout: Option<Duration>,
) -> ServerExit {
    let sig_fut = wait_host_termination_signal();
    tokio::pin!(sig_fut);

    loop {
        let shut = shutdown_notify.notified();
        tokio::pin!(shut);
        shut.as_mut().enable();
        if state.is_shutting_down() {
            return ServerExit::ShutdownRequested;
        }

        let act = state.activity_notify().notified();
        tokio::pin!(act);
        act.as_mut().enable();

        let idle_sleep = idle_timeout.filter(|_| state.is_idle()).map(tokio::time::sleep);

        tokio::select! {
            biased;
            () = &mut sig_fut => return ServerExit::ShutdownRequested,
            () = &mut shut => return ServerExit::ShutdownRequested,
            res = listener.accept() => {
                if let Ok((stream, _)) = res {
                    let conn_guard = state.enter_connection();
                    let conn_state = Arc::clone(state);
                    let conn_shut = Arc::clone(shutdown_notify);
                    tokio::spawn(async move {
                        handle_connection(stream, conn_state, conn_shut, conn_guard).await;
                    });
                }
            }
            () = async {
                match idle_sleep {
                    Some(s) => s.await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                if state.is_idle() {
                    return ServerExit::IdleTimeout;
                }
            }
            () = &mut act => {}
        }
    }
}

#[cfg(unix)]
async fn handle_connection(
    mut stream: UnixStream,
    state: Arc<DaemonState>,
    shutdown_notify: Arc<Notify>,
    _guard: ConnectionGuard,
) {
    while let Ok(Some(req)) = read_json_frame::<_, Request>(&mut stream).await {
        match req {
            Request::Attach { target, replay } => {
                match state.attach(&target, replay).await {
                    Ok((id, session)) => {
                        let resp = Response::Attached {
                            id,
                            tty: session.tty(),
                            stdin_open: session.stdin_open(),
                        };
                        if write_json_frame(&mut stream, &resp).await.is_ok() {
                            run_attached_stream(stream, &state, id, session).await;
                        }
                        return;
                    }
                    Err(err) => {
                        let _ = write_json_frame(&mut stream, &err_response(err)).await;
                    }
                }
            }
            Request::ShutdownDaemon => {
                state.begin_shutdown();
                let _ = write_json_frame(&mut stream, &Response::Ok).await;
                shutdown_notify.notify_waiters();
                return;
            }
            other => {
                let resp = dispatch_request(&state, other).await;
                if write_json_frame(&mut stream, &resp).await.is_err() {
                    return;
                }
            }
        }
    }
}

#[cfg(unix)]
async fn run_attached_stream(
    stream: UnixStream,
    state: &Arc<DaemonState>,
    id: u64,
    session: AttachSession,
) {
    let (mut rd, mut wr) = stream.into_split();
    let (input, mut output) = session.split();
    let id_str = id.to_string();

    let outbound = async {
        while let Some(ev) = output.recv().await {
            let is_exit = matches!(ev, crate::console::BrokerEvent::Exit(_));
            if write_attach_frame(&mut wr, &ev.into_attach_frame())
                .await
                .is_err()
            {
                break;
            }
            if is_exit {
                use tokio::io::AsyncWriteExt;
                let _ = wr.shutdown().await;
                break;
            }
        }
    };

    let inbound = async {
        while let Ok(Some(frame)) = read_attach_frame(&mut rd).await {
            match frame {
                AttachFrame::Stdin(bytes) => {
                    let _ = input.write_stdin(&bytes).await;
                }
                AttachFrame::StdinEof => {
                    input.close_stdin();
                }
                AttachFrame::Resize(ws) => {
                    let _ = state.resize(&id_str, ws);
                }
                AttachFrame::Signal(sig) => {
                    let _ = state.signal(&id_str, sig, None);
                }
                AttachFrame::Stdout(_)
                | AttachFrame::Stderr(_)
                | AttachFrame::Exit(_)
                | AttachFrame::Error(_) => {}
            }
        }
    };

    tokio::select! {
        () = outbound => {}
        () = inbound => {}
    }
}

fn err_response(err: DaemonError) -> Response {
    match err {
        DaemonError::Remote { code, message } => Response::Error { code, message },
        other => Response::Error {
            code: ErrorCode::Internal,
            message: other.to_string(),
        },
    }
}

async fn dispatch_request(state: &Arc<DaemonState>, req: Request) -> Response {
    let res: Result<Response, DaemonError> = match req {
        Request::Ping => Ok(Response::Pong { info: state.info() }),
        Request::PrepareImage { rootfs } => state
            .prepare_image(rootfs)
            .await
            .map(|image| Response::ImagePrepared { image: Box::new(image) }),
        Request::ReleaseImage { key } => {
            state.release_image(&key);
            Ok(Response::Ok)
        }
        Request::Create { spec } => state.create(*spec).await.map(|os| Response::Os { os: Box::new(os) }),
        Request::Start { target } => state.start(&target).await.map(|os| Response::Os { os: Box::new(os) }),
        Request::Stop { target, grace_ms } => state
            .stop(&target, grace_ms.map(Duration::from_millis))
            .await
            .map(|os| Response::Os { os: Box::new(os) }),
        Request::Delete { target, force } => state.delete(&target, force).await.map(|()| Response::Ok),
        Request::Get { target } => state.get(&target).map(|os| Response::Os { os: Box::new(os) }),
        Request::List => Ok(Response::OsList { oses: state.list() }),
        Request::Signal { target, signal, pid } => state
            .signal(&target, signal, pid)
            .map(|delivered| Response::SignalsDelivered { delivered }),
        Request::Resize { target, winsize } => state.resize(&target, winsize).map(|()| Response::Ok),
        Request::Wait { target } => state.wait(&target).await.map(|result| Response::Waited { result }),
        Request::Stats { target } => state
            .stats(&target)
            .map(|stats| Response::Stats { stats: Box::new(stats) }),
        Request::Events { target, since_seq } => state
            .events(&target, since_seq)
            .map(|events| Response::Events { events }),
        Request::CreateNetwork { name } => state.create_network(name).map(|()| Response::Ok),
        Request::DeleteNetwork { name } => state.delete_network(&name).map(|()| Response::Ok),
        Request::ListNetworks => Ok(Response::Networks {
            networks: state.list_networks(),
        }),
        Request::Attach { .. } | Request::ShutdownDaemon => Ok(Response::Ok),
    };
    match res {
        Ok(r) => r,
        Err(e) => err_response(e),
    }
}
