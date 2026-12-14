//! Runtime file paths (`wasmosd.sock`, `wasmosd.lock`, `wasmosd.log`) and private directory setup.

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Default idle duration after which an on-demand daemon with zero OSes, zero named networks, and
/// zero active client connections exits cleanly.
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(900);

/// Resolved filesystem paths owned by one daemon instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DaemonPaths {
    /// Runtime directory containing the socket and lockfile (`0700` on Unix).
    pub runtime_dir: PathBuf,
    /// Unix domain control socket path (`0600` on Unix).
    pub socket: PathBuf,
    /// Advisory `flock` single-instance lockfile (`0600` on Unix).
    pub lock: PathBuf,
    /// Background daemon log file path (`0600` on Unix).
    pub log: PathBuf,
}

impl DaemonPaths {
    /// Derives sibling `.lock` and `.log` paths from an explicit socket path.
    #[must_use]
    pub fn from_socket(socket: impl Into<PathBuf>) -> Self {
        let socket = socket.into();
        let runtime_dir = socket
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
        let stem = socket
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("wasmosd");
        let lock = runtime_dir.join(format!("{stem}.lock"));
        let log = runtime_dir.join(format!("{stem}.log"));
        Self {
            runtime_dir,
            socket,
            lock,
            log,
        }
    }

    /// Resolves daemon paths from an optional explicit `--socket` override, `$WASMOS_SOCKET`,
    /// or `store_dir` (`$WASMOS_HOME` / `~/.wasmos`).
    #[must_use]
    pub fn resolve(explicit_socket: Option<&Path>, store_dir: &Path) -> Self {
        if let Some(sock) = explicit_socket {
            return Self::from_socket(sock);
        }
        if let Some(env_sock) = env::var_os("WASMOS_SOCKET").filter(|v| !v.is_empty()) {
            return Self::from_socket(PathBuf::from(env_sock));
        }
        Self {
            runtime_dir: store_dir.to_path_buf(),
            socket: store_dir.join("wasmosd.sock"),
            lock: store_dir.join("wasmosd.lock"),
            log: store_dir.join("wasmosd.log"),
        }
    }

    /// Ensures `self.runtime_dir` exists with user-private (`0700`) permissions when created.
    pub fn ensure_runtime_dir(&self) -> io::Result<()> {
        ensure_private_dir(&self.runtime_dir)
    }
}

/// Creates `dir` (and parents) if missing, restricting the leaf directory to `0700` on Unix when
/// newly created so no other local user can connect to the Unix socket inside it (`docs/arch.md` §13.2).
pub fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    let existed = dir.exists();
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    if !existed {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    let _ = existed;
    Ok(())
}

/// Restricts an existing file (such as `wasmosd.sock`) to owner-only (`0600`) on Unix.
pub fn set_owner_only_permissions(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}
