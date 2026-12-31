//! How bytes get into the store safely while other pulls and loads run (`docs/arch.md`
//! §13.6): every file is written under a name of its own in `ingest/`, hashed as it is
//! written, flushed to disk, and renamed into place. A rename replaces atomically, so a
//! reader sees a blob or a reference whole or not at all, and two writers of one blob write
//! the same bytes. A blob that is downloaded is downloaded once: whoever takes its lock in
//! `locks/` first fetches it, and the others find it there.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use sha2::{Digest, Sha256};

use crate::hex_lower;

/// Files a crashed process left in `ingest/` are tried past, not reused: a name is taken
/// with `O_EXCL`.
const MAX_NAME_TRIES: u32 = 1024;

static NEXT_NAME: AtomicU64 = AtomicU64::new(0);

/// A file being written into the store: hashed and counted as it is written, removed if it
/// is dropped before [`Staged::commit`].
pub(crate) struct Staged {
    file: Option<File>,
    path: PathBuf,
    hasher: Option<Sha256>,
    len: u64,
}

impl Staged {
    pub(crate) fn create(root: &Path) -> Result<Self, String> {
        Self::create_in(&root.join("ingest"), true)
    }

    pub(crate) fn create_unhashed_in(dir: &Path) -> Result<Self, String> {
        Self::create_in(dir, false)
    }

    fn create_in(dir: &Path, hash: bool) -> Result<Self, String> {
        fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
        let pid = std::process::id();
        for _ in 0..MAX_NAME_TRIES {
            let seq = NEXT_NAME.fetch_add(1, Ordering::Relaxed);
            let path = dir.join(format!("{pid}-{seq}"));
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(file) => {
                    return Ok(Self {
                        file: Some(file),
                        path,
                        hasher: hash.then(Sha256::new),
                        len: 0,
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(format!("create {}: {e}", path.display())),
            }
        }
        Err(format!("no free name in {}", dir.display()))
    }

    /// Bytes written so far.
    pub(crate) fn len(&self) -> u64 {
        self.len
    }

    /// `sha256:<hex>` of what was written.
    pub(crate) fn digest(&self) -> String {
        let digest = self
            .hasher
            .as_ref()
            .map_or_else(|| Sha256::new().finalize(), |h| h.clone().finalize());
        format!("sha256:{}", hex_lower(&digest))
    }

    /// The file as written so far, to read back before it is committed.
    pub(crate) fn reopen(&mut self) -> Result<File, String> {
        if let Some(file) = self.file.as_mut() {
            file.flush().map_err(|e| e.to_string())?;
        }
        File::open(&self.path).map_err(|e| format!("reopen {}: {e}", self.path.display()))
    }

    /// Flushes the file to disk and renames it to `dst`, replacing what is there.
    pub(crate) fn commit(mut self, dst: &Path) -> Result<(), String> {
        if let Some(file) = self.file.take() {
            file.sync_all()
                .map_err(|e| format!("sync {}: {e}", self.path.display()))?;
        }
        self.rename_to(dst)
    }

    /// Flushes buffered writes and atomically renames into `dst` without a hardware disk
    /// barrier (`F_FULLFSYNC`), used for regenerable, checksummed cache artifacts.
    pub(crate) fn commit_cache(mut self, dst: &Path) -> Result<(), String> {
        if let Some(mut file) = self.file.take() {
            file.flush()
                .map_err(|e| format!("flush {}: {e}", self.path.display()))?;
        }
        self.rename_to(dst)
    }

    fn rename_to(&mut self, dst: &Path) -> Result<(), String> {
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
        }
        fs::rename(&self.path, dst).map_err(|e| format!("commit {}: {e}", dst.display()))?;
        self.path = PathBuf::new();
        Ok(())
    }
}

impl Write for Staged {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| io::Error::other("staged file committed"))?;
        let n = file.write(buf)?;
        let written = buf.get(..n).unwrap_or_default();
        if let Some(hasher) = self.hasher.as_mut() {
            hasher.update(written);
        }
        self.len = self
            .len
            .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.as_mut().map_or(Ok(()), Write::flush)
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        drop(self.file.take());
        if !self.path.as_os_str().is_empty() {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Writes `bytes` to `dst` through a staged file: readers see the old content or the new.
pub(crate) fn write_atomic(root: &Path, dst: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut staged = Staged::create(root)?;
    staged
        .write_all(bytes)
        .map_err(|e| format!("write {}: {e}", dst.display()))?;
    staged.commit(dst)
}

/// An exclusive lock on one blob, across threads and processes, held until it is dropped.
pub(crate) struct BlobLock {
    file: File,
    path: PathBuf,
}

impl BlobLock {
    /// Blocks until no other pull holds the lock of the blob `hex`.
    pub(crate) fn acquire(root: &Path, hex: &str) -> Result<Self, String> {
        let dir = root.join("locks");
        fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
        let path = dir.join(hex);
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|e| format!("open {}: {e}", path.display()))?;
        file.lock()
            .map_err(|e| format!("lock {}: {e}", path.display()))?;
        Ok(Self { file, path })
    }

    /// Unlocks after the blob is in the store, and removes the lock's file. A pull that
    /// waits on the removed file, or makes a new one, then finds the blob: what the lock
    /// orders is the check for it, so a second holder only ever skips the download.
    pub(crate) fn release_committed(self) {
        let _ = fs::remove_file(&self.path);
        drop(self.file);
    }
}

/// A reader that hashes what is read through it.
pub(crate) struct HashingReader<R> {
    inner: R,
    hasher: Sha256,
}

impl<R: Read> HashingReader<R> {
    pub(crate) fn new(inner: R) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
        }
    }

    /// Reads what is left and returns the digest of the whole (`sha256:<hex>`).
    pub(crate) fn digest(mut self) -> Result<String, String> {
        io::copy(&mut self, &mut io::sink()).map_err(|e| e.to_string())?;
        Ok(format!("sha256:{}", hex_lower(&self.hasher.finalize())))
    }

    /// Reads what is left, then checks the whole against `digest` (`sha256:<hex>`).
    pub(crate) fn finish(self, digest: &str) -> Result<(), String> {
        crate::parse_sha256_hex(digest)?;
        let actual = self.digest()?;
        if actual != digest {
            return Err(format!(
                "digest mismatch: expected {digest}, computed {actual}"
            ));
        }
        Ok(())
    }
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hasher.update(buf.get(..n).unwrap_or_default());
        Ok(n)
    }
}

/// Reads at most `max` bytes of `path`, failing if the file is longer.
pub(crate) fn read_bounded(path: &Path, max: u64, what: &str) -> Result<Vec<u8>, String> {
    let file = File::open(path).map_err(|e| format!("read {what}: {e}"))?;
    let mut out = Vec::new();
    file.take(max.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e| format!("read {what}: {e}"))?;
    if u64::try_from(out.len()).unwrap_or(u64::MAX) > max {
        return Err(format!("{what} is larger than {} bytes", max));
    }
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use std::io::Write;

    use super::{read_bounded, write_atomic, HashingReader, Staged};
    use crate::sha256_hex;

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("wasmos-oci-ingest-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn a_staged_file_is_removed_unless_committed() {
        let root = scratch("staged");
        let mut dropped = Staged::create(&root).unwrap_or_else(|e| panic!("{e}"));
        assert!(dropped.write_all(b"gone").is_ok());
        drop(dropped);
        let mut kept = Staged::create(&root).unwrap_or_else(|e| panic!("{e}"));
        assert!(kept.write_all(b"kept").is_ok());
        assert_eq!(kept.digest(), format!("sha256:{}", sha256_hex(b"kept")));
        assert_eq!(kept.len(), 4);
        let dst = root.join("blobs/x");
        assert!(kept.commit(&dst).is_ok());
        assert_eq!(
            std::fs::read(&dst).ok().as_deref(),
            Some(b"kept".as_slice())
        );
        let left = std::fs::read_dir(root.join("ingest"))
            .map(Iterator::count)
            .unwrap_or(1);
        assert_eq!(left, 0, "nothing is left in ingest/");

        assert!(write_atomic(&root, &dst, b"again").is_ok());
        assert_eq!(
            read_bounded(&dst, 5, "x").ok().as_deref(),
            Some(b"again".as_slice())
        );
        assert!(read_bounded(&dst, 4, "x").is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn hashing_reader_checks_the_whole_stream() {
        let digest = format!("sha256:{}", sha256_hex(b"abcdef"));
        let mut r = HashingReader::new(&b"abcdef"[..]);
        let mut head = [0_u8; 2];
        assert!(std::io::Read::read_exact(&mut r, &mut head).is_ok());
        assert!(r.finish(&digest).is_ok());
        assert!(HashingReader::new(&b"abcdeg"[..]).finish(&digest).is_err());
    }
}
