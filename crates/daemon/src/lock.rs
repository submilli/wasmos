//! Single-instance advisory `flock` lockfile (`wasmosd.lock`) preventing concurrent auto-start races.
//!
//! Unlike a plain PID file, an exclusive `flock` is tied to the open file description in the host
//! kernel: if the daemon crashes or receives `SIGKILL`, the kernel releases the lock immediately,
//! and while the daemon is alive, any racing spawner observes `EWOULDBLOCK` deterministically.

#![forbid(unsafe_code)]

use std::fs::{self, File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::paths::ensure_private_dir;

/// Metadata written into `wasmosd.lock` by the lock holder for diagnostics (`wasmos daemon status`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockMetadata {
    pub pid: u32,
    pub socket: String,
    pub version: String,
}

/// Result of attempting a non-blocking exclusive lock on `wasmosd.lock`.
#[derive(Debug)]
pub enum LockOutcome {
    /// This process now owns the exclusive lock until the [`DaemonLock`] is dropped or unlocked.
    Acquired(DaemonLock),
    /// Another live daemon process currently holds the exclusive lock.
    AlreadyLocked,
}

/// RAII handle holding the open, exclusively `flock`-locked `wasmosd.lock` descriptor.
#[derive(Debug)]
pub struct DaemonLock {
    file: File,
    path: PathBuf,
}

impl DaemonLock {
    /// Attempts to acquire an exclusive, non-blocking `flock` on `lock_path`, writing `meta` on
    /// success.
    #[cfg(unix)]
    pub fn try_acquire(lock_path: &Path, meta: &LockMetadata) -> io::Result<LockOutcome> {
        use std::os::unix::fs::OpenOptionsExt;
        use rustix::fs::{FlockOperation, flock};

        if let Some(parent) = lock_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            ensure_private_dir(parent)?;
        }
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(lock_path)?;

        match flock(&file, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => {}
            Err(e) if e == rustix::io::Errno::WOULDBLOCK || e == rustix::io::Errno::AGAIN => {
                return Ok(LockOutcome::AlreadyLocked);
            }
            Err(e) => return Err(io::Error::from_raw_os_error(e.raw_os_error())),
        }

        file.set_len(0)?;
        file.seek(SeekFrom::Start(0))?;
        if let Ok(mut encoded) = serde_json::to_vec(meta) {
            encoded.push(b'\n');
            file.write_all(&encoded)?;
            file.flush()?;
        }

        Ok(LockOutcome::Acquired(Self {
            file,
            path: lock_path.to_path_buf(),
        }))
    }

    #[cfg(not(unix))]
    pub fn try_acquire(_lock_path: &Path, _meta: &LockMetadata) -> io::Result<LockOutcome> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "daemon lockfile requires a Unix host",
        ))
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Explicitly unlocks and closes the lockfile. Called right after unlinking `wasmosd.sock` so
    /// a racing spawner never waits behind `Host` teardown.
    pub fn unlock(self) {
        #[cfg(unix)]
        {
            let _ = rustix::fs::flock(&self.file, rustix::fs::FlockOperation::Unlock);
        }
        drop(self);
    }
}

/// Reads the last [`LockMetadata`] written to `lock_path`, if present and valid.
#[must_use]
pub fn read_lock_metadata(lock_path: &Path) -> Option<LockMetadata> {
    let bytes = fs::read(lock_path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Checks whether a live process currently holds the exclusive `flock` on `lock_path`.
#[cfg(unix)]
#[must_use]
pub fn is_lock_held(lock_path: &Path) -> bool {
    use rustix::fs::{FlockOperation, flock};
    let Ok(file) = OpenOptions::new().read(true).write(true).open(lock_path) else {
        return false;
    };
    match flock(&file, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => {
            let _ = flock(&file, FlockOperation::Unlock);
            false
        }
        Err(e) => e == rustix::io::Errno::WOULDBLOCK || e == rustix::io::Errno::AGAIN,
    }
}

#[cfg(not(unix))]
#[must_use]
pub fn is_lock_held(_lock_path: &Path) -> bool {
    false
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn exclusive_lock_refuses_second_holder_until_unlocked() {
        let dir = std::env::temp_dir().join(format!("wasmosd-lck-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let lock_path = dir.join("wasmosd.lock");
        let meta = LockMetadata {
            pid: std::process::id(),
            socket: "/tmp/wasmosd.sock".into(),
            version: "0.2.12".into(),
        };

        let first = match DaemonLock::try_acquire(&lock_path, &meta) {
            Ok(LockOutcome::Acquired(l)) => l,
            other => panic!("expected Acquired, got {other:?}"),
        };
        assert!(is_lock_held(&lock_path));
        assert_eq!(read_lock_metadata(&lock_path), Some(meta.clone()));

        match DaemonLock::try_acquire(&lock_path, &meta) {
            Ok(LockOutcome::AlreadyLocked) => {}
            other => panic!("expected AlreadyLocked, got {other:?}"),
        }

        first.unlock();
        assert!(!is_lock_held(&lock_path));

        let reacquired = match DaemonLock::try_acquire(&lock_path, &meta) {
            Ok(LockOutcome::Acquired(l)) => l,
            other => panic!("expected re-acquire after unlock, got {other:?}"),
        };
        reacquired.unlock();
        let _ = fs::remove_dir_all(&dir);
    }
}
