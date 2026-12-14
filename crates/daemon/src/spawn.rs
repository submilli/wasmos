//! On-demand daemon background spawning (`SpawnConfig`, `spawn_daemon_serve_and_wait_ready`).

#![forbid(unsafe_code)]

use std::fs;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::error::DaemonError;
use crate::paths::{DEFAULT_IDLE_TIMEOUT, DaemonPaths};

/// Parameters used by [`crate::Client::connect_or_start`] when spawning an on-demand background daemon.
#[derive(Clone, Debug)]
pub struct SpawnConfig {
    pub paths: DaemonPaths,
    pub store_dir: PathBuf,
    pub cache_dir: Option<PathBuf>,
    pub no_cache: bool,
    /// Optional soft total-size limit for the on-disk compiled-module cache in bytes.
    pub disk_cache_max_bytes: Option<u64>,
    pub idle_timeout: Option<Duration>,
    /// Optional explicit path to the `wasmos` binary (`None` uses `std::env::current_exe()`).
    pub wasmos_exe: Option<PathBuf>,
    pub startup_timeout: Duration,
}

impl SpawnConfig {
    #[must_use]
    pub fn new(paths: DaemonPaths, store_dir: PathBuf) -> Self {
        Self {
            paths,
            store_dir,
            cache_dir: None,
            no_cache: false,
            disk_cache_max_bytes: None,
            idle_timeout: Some(DEFAULT_IDLE_TIMEOUT),
            wasmos_exe: None,
            startup_timeout: Duration::from_secs(15),
        }
    }
}

/// Spawns `wasmos daemon serve --notify-stdout --detach` and waits synchronously for its `"ready"`
/// or `"locked"` notification line. Used by `wasmos daemon start` so the intermediate starter
/// process exits immediately and re-parents the background daemon to host PID 1 (zero zombies).
#[cfg(unix)]
pub fn spawn_daemon_serve_and_wait_ready(cfg: &SpawnConfig) -> Result<(), DaemonError> {
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::process::CommandExt;

    cfg.paths.ensure_runtime_dir()?;
    let exe = match &cfg.wasmos_exe {
        Some(p) => p.clone(),
        None => std::env::current_exe()?,
    };
    let log_file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(&cfg.paths.log)?;

    let mut cmd = Command::new(&exe);
    cmd.arg("--store-dir")
        .arg(&cfg.store_dir)
        .arg("daemon")
        .arg("serve")
        .arg("--socket")
        .arg(&cfg.paths.socket)
        .arg("--notify-stdout")
        .arg("--detach");
    if cfg.no_cache {
        cmd.arg("--no-cache");
    } else if let Some(cd) = &cfg.cache_dir {
        cmd.arg("--cache-dir").arg(cd);
    }
    if let Some(max_bytes) = cfg.disk_cache_max_bytes {
        cmd.arg("--cache-max-bytes").arg(max_bytes.to_string());
    }
    let idle_ms = cfg.idle_timeout.map_or(0_u128, |d| d.as_millis());
    cmd.arg("--idle-timeout-ms").arg(idle_ms.to_string());
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::from(log_file))
        .process_group(0);

    let mut child = cmd.spawn().map_err(|e| {
        DaemonError::Startup(format!("failed to spawn `{}`: {e}", exe.display()))
    })?;
    let Some(stdout) = child.stdout.take() else {
        return Err(DaemonError::Startup("missing daemon stdout pipe".into()));
    };
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let _ = reader.read_line(&mut line)?;
    match line.trim() {
        "ready" => Ok(()),
        "locked" => {
            let _ = child.wait();
            Ok(())
        }
        other => {
            let status = child.wait().ok();
            let log_tail = fs::read_to_string(&cfg.paths.log).unwrap_or_default();
            Err(DaemonError::Startup(format!(
                "daemon exited before ready (output `{other}`, status {status:?}): {}",
                log_tail.trim()
            )))
        }
    }
}

#[cfg(not(unix))]
pub fn spawn_daemon_serve_and_wait_ready(_cfg: &SpawnConfig) -> Result<(), DaemonError> {
    Err(DaemonError::Unsupported(
        "on-demand Unix socket daemon requires a Unix host".into(),
    ))
}

#[cfg(unix)]
pub(crate) fn invoke_daemon_start_helper(cfg: &SpawnConfig) -> Result<(), DaemonError> {
    let exe = match &cfg.wasmos_exe {
        Some(p) => p.clone(),
        None => std::env::current_exe()?,
    };
    let mut cmd = Command::new(&exe);
    cmd.arg("--store-dir")
        .arg(&cfg.store_dir)
        .arg("daemon")
        .arg("start")
        .arg("--socket")
        .arg(&cfg.paths.socket);
    if cfg.no_cache {
        cmd.arg("--no-cache");
    } else if let Some(cd) = &cfg.cache_dir {
        cmd.arg("--cache-dir").arg(cd);
    }
    if let Some(max_bytes) = cfg.disk_cache_max_bytes {
        cmd.arg("--cache-max-bytes").arg(max_bytes.to_string());
    }
    let idle_ms = cfg.idle_timeout.map_or(0_u128, |d| d.as_millis());
    cmd.arg("--idle-timeout-ms").arg(idle_ms.to_string());
    let output = cmd.output().map_err(|e| {
        DaemonError::Startup(format!("failed to run `{} daemon start`: {e}", exe.display()))
    })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(DaemonError::Startup(stderr.trim().to_string()));
    }
    Ok(())
}
