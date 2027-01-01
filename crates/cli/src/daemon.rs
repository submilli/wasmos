//! `wasmos daemon` subcommand (`serve`, `start`, `status`, `stop`) backed by `wasmos-daemon`
//! (`docs/arch.md` §13.5; `docs/arch-plan.md` M8-06).

#![forbid(unsafe_code)]

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use clap::{Args, Subcommand};
use wasmos_daemon::{
    Client, DEFAULT_IDLE_TIMEOUT, DaemonConfig, DaemonPaths, DaemonServer, SpawnConfig, is_lock_held,
    spawn_daemon_serve_and_wait_ready,
};
use wasmos_vm::MemoryAdmission;

use crate::args::{parse_memory_bytes, parse_task_size_bytes, resolve_cache_dir};

#[derive(Args)]
pub(crate) struct DaemonArgs {
    #[command(subcommand)]
    pub(crate) action: DaemonAction,
}

#[derive(Subcommand)]
pub(crate) enum DaemonAction {
    /// Start the background daemon on demand if it is not already running.
    Start(DaemonStartArgs),
    /// Run the daemon server loop (foreground by default, or detached via `daemon start`).
    Serve(DaemonServeArgs),
    /// Show the running daemon's status, active OS count, and host admission capacity.
    Status(DaemonSocketArgs),
    /// Stop the running daemon cleanly.
    Stop(DaemonSocketArgs),
}

#[derive(Args)]
pub(crate) struct DaemonSocketArgs {
    /// Output daemon info as JSON (`daemon status --json`).
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args)]
pub(crate) struct DaemonStartArgs {
    /// Override on-disk compiled-module cache directory.
    #[arg(long)]
    pub(crate) cache_dir: Option<PathBuf>,
    /// Disable on-disk compiled-module cache.
    #[arg(long)]
    pub(crate) no_cache: bool,
    /// Soft total-size limit for the on-disk compiled-module cache (e.g. `2g`, `512m`).
    #[arg(long)]
    pub(crate) cache_max_bytes: Option<String>,
    /// Idle auto-exit timeout in milliseconds (`0` disables idle exit; default 15m).
    #[arg(long)]
    pub(crate) idle_timeout_ms: Option<u64>,
}

#[derive(Args)]
pub(crate) struct DaemonServeArgs {
    /// Override on-disk compiled-module cache directory.
    #[arg(long)]
    pub(crate) cache_dir: Option<PathBuf>,
    /// Disable on-disk compiled-module cache.
    #[arg(long)]
    pub(crate) no_cache: bool,
    /// Soft total-size limit for the on-disk compiled-module cache (e.g. `2g`, `512m`).
    #[arg(long)]
    pub(crate) cache_max_bytes: Option<String>,
    /// Per-process virtual address-space reservation (`TASK_SIZE`, power of two, e.g. `4g`, `16g`, `32g`, `256g`).
    #[arg(long, default_value = "32g")]
    pub(crate) task_size: String,
    /// Host worker-pool thread count (defaults to host hardware parallelism).
    #[arg(long)]
    pub(crate) workers: Option<usize>,
    /// Host memory admission cap (`80%`, `4g`, or `unlimited`).
    #[arg(long)]
    pub(crate) memory_admission: Option<String>,
    /// Idle auto-exit timeout in milliseconds (`0` disables idle exit; default 15m).
    #[arg(long)]
    pub(crate) idle_timeout_ms: Option<u64>,
    /// Internal readiness handshake flag used by `daemon start`.
    #[arg(long, hide = true)]
    pub(crate) notify_stdout: bool,
    /// Detach into a new session (`setsid`).
    #[arg(long, hide = true)]
    pub(crate) detach: bool,
}

fn parse_idle_timeout(ms: Option<u64>) -> Option<Duration> {
    match ms {
        None => Some(DEFAULT_IDLE_TIMEOUT),
        Some(0) => None,
        Some(n) => Some(Duration::from_millis(n)),
    }
}

pub(crate) fn parse_memory_admission(spec: &str) -> Result<MemoryAdmission, String> {
    let trimmed = spec.trim().to_ascii_lowercase();
    if matches!(trimmed.as_str(), "unlimited" | "none" | "max") {
        return Ok(MemoryAdmission::Unlimited);
    }
    if let Some(pct_str) = trimmed.strip_suffix('%') {
        let pct: u32 = pct_str
            .trim()
            .parse()
            .map_err(|_| format!("invalid memory admission percentage `{spec}`"))?;
        if pct == 0 {
            return Err("memory admission percentage must be at least 1%".into());
        }
        return Ok(MemoryAdmission::HostShare(pct));
    }
    let bytes = parse_memory_bytes(&trimmed)?;
    Ok(MemoryAdmission::Bytes(bytes))
}

pub(crate) async fn cmd_daemon(
    store_dir: &Path,
    socket: Option<&Path>,
    args: DaemonArgs,
) -> Result<u8, String> {
    match args.action {
        DaemonAction::Start(start) => {
            let paths = DaemonPaths::resolve(socket, store_dir);
            if Client::connect(&paths.socket).await.is_ok() {
                return Ok(0);
            }
            let mut cfg = SpawnConfig::new(paths, store_dir.to_path_buf());
            cfg.cache_dir = start.cache_dir;
            cfg.no_cache = start.no_cache;
            if let Some(limit) = &start.cache_max_bytes {
                cfg.disk_cache_max_bytes = Some(parse_memory_bytes(limit)?);
            }
            cfg.idle_timeout = parse_idle_timeout(start.idle_timeout_ms);
            tokio::task::spawn_blocking(move || spawn_daemon_serve_and_wait_ready(&cfg))
                .await
                .map_err(|e| format!("daemon starter join error: {e}"))?
                .map_err(|e| e.to_string())?;
            Ok(0)
        }
        DaemonAction::Serve(serve) => {
            let paths = DaemonPaths::resolve(socket, store_dir);
            let mut cfg = DaemonConfig::new(paths, store_dir.to_path_buf());
            cfg.cache_dir = resolve_cache_dir(serve.cache_dir.as_deref(), serve.no_cache);
            if let Some(limit) = &serve.cache_max_bytes {
                cfg.disk_cache_max_bytes = parse_memory_bytes(limit)?;
            }
            cfg.task_size = parse_task_size_bytes(&serve.task_size)?;
            if let Some(w) = serve.workers {
                cfg.workers = w;
            }
            if let Some(adm) = &serve.memory_admission {
                cfg.memory_admission = parse_memory_admission(adm)?;
            }
            cfg.idle_timeout = parse_idle_timeout(serve.idle_timeout_ms);
            cfg.notify_stdout = serve.notify_stdout;
            cfg.detach_session = serve.detach;
            DaemonServer::serve(cfg).await.map_err(|e| e.to_string())?;
            Ok(0)
        }
        DaemonAction::Status(sock) => {
            let paths = DaemonPaths::resolve(socket, store_dir);
            match Client::connect(&paths.socket).await {
                Ok(client) => {
                    let info = client.daemon_info();
                    if sock.json {
                        let text =
                            serde_json::to_string_pretty(info).map_err(|e| e.to_string())?;
                        println!("{text}");
                    } else {
                        println!(
                            "running (pid {}, workers {}, oses {}, networks {}, socket {})",
                            info.pid,
                            info.workers,
                            info.os_count,
                            info.network_count,
                            paths.socket.display()
                        );
                    }
                    Ok(0)
                }
                Err(_) => {
                    if sock.json {
                        println!(r#"{{"running":false}}"#);
                    } else {
                        let _ = writeln!(io::stderr(), "stopped ({})", paths.socket.display());
                    }
                    Ok(1)
                }
            }
        }
        DaemonAction::Stop(_sock) => {
            let paths = DaemonPaths::resolve(socket, store_dir);
            let Ok(mut client) = Client::connect(&paths.socket).await else {
                return Ok(0);
            };
            client.shutdown_daemon().await.map_err(|e| e.to_string())?;
            let deadline = Instant::now()
                .checked_add(Duration::from_secs(15))
                .unwrap_or_else(Instant::now);
            while is_lock_held(&paths.lock) && Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Ok(0)
        }
    }
}
