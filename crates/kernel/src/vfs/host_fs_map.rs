//! Host files that a shared mapping maps directly (`docs/arch.md` I10, §11.5): opening one to
//! be mapped, and the never-shrink rule for as long as it is.
//!
//! A page of a mapping that lies past the end of its file faults when touched. The kernel
//! owns no page of a host file, so it cannot keep the file's length apart from the host's as
//! it does for a tmpfs file; what it can do is refuse to make a mapped file shorter. Every
//! truncation [`StdHostFs`](super::StdHostFs) performs goes through [`set_len`], which answers
//! `ETXTBSY` for a file that is mapped. Opening for a mapping and truncating take one lock, so
//! a file is either mapped after it was cut or not cut at all.
//!
//! The table is one for the host process, not one per OS: what a shrinking file does to the
//! threads that touch its mapping is the host's doing, whichever OS mapped it. Something
//! outside this process can still truncate the file; `wasmos-hostmem` survives that
//! (`docs/arch.md` §11.5).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};

use wasmos_abi::Errno;

use super::io::{io_to_errno, metadata_to_host};

/// The host's identity of a file: `(st_dev, st_ino)`.
pub type HostFileId = (u64, u64);

/// How many [`MappedFile`]s hold each mapped host file.
static MAPPED: Mutex<BTreeMap<HostFileId, usize>> = Mutex::new(BTreeMap::new());

fn mapped() -> MutexGuard<'static, BTreeMap<HostFileId, usize>> {
    MAPPED.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Keeps one host file from getting shorter for as long as it lives.
#[derive(Debug)]
pub struct MappedFile {
    id: HostFileId,
}

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
impl MappedFile {
    fn new(id: HostFileId) -> Self {
        let mut table = mapped();
        let count = table.entry(id).or_insert(0);
        *count = count.saturating_add(1);
        Self { id }
    }
}

impl Drop for MappedFile {
    fn drop(&mut self) {
        let mut table = mapped();
        let left = table.get_mut(&self.id).map(|count| {
            *count = count.saturating_sub(1);
            *count
        });
        if left == Some(0) {
            table.remove(&self.id);
        }
    }
}

/// A host file opened to be mapped shared ([`HostFs::open_mapping`](super::HostFs::open_mapping)).
#[derive(Debug)]
pub struct HostFileMapping {
    /// The open file; `writable` says whether it was opened for writing too.
    pub file: fs::File,
    pub writable: bool,
    /// Held by whatever maps `file`, until the last mapping of it is gone.
    pub pin: MappedFile,
}

impl HostFileMapping {
    /// Which host file this is: two openings of one file have the same identity.
    #[must_use]
    pub const fn id(&self) -> HostFileId {
        self.pin.id
    }
}

/// Opens the regular file at `path` to be mapped; `None` for anything else, and on a host
/// where a file's identity is not known.
#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
pub(super) fn open(path: &Path, writable: bool) -> Result<Option<HostFileMapping>, Errno> {
    super::reject_final_symlink(path)?;
    let mut opts = fs::OpenOptions::new();
    opts.read(true).write(writable);
    let need = if writable { 0o600 } else { 0o400 };
    let file = super::mode::overriding(path, need, || opts.open(path))?;
    let meta = file.metadata().map_err(io_to_errno)?;
    if !meta.is_file() {
        return Ok(None);
    }
    let host = metadata_to_host(&meta);
    Ok(Some(HostFileMapping { file, writable, pin: MappedFile::new((host.dev, host.ino)) }))
}

/// This host has no identity for a file to tell two mappings of it by.
#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
pub(super) fn open(_path: &Path, _writable: bool) -> Result<Option<HostFileMapping>, Errno> {
    Ok(None)
}

/// Sets the length of `file`, unless that would make a mapped file shorter (`ETXTBSY`).
pub(super) fn set_len(file: &fs::File, length: u64) -> Result<(), Errno> {
    let table = mapped();
    if !table.is_empty() {
        let meta = file.metadata().map_err(io_to_errno)?;
        let host = metadata_to_host(&meta);
        if length < meta.len() && table.contains_key(&(host.dev, host.ino)) {
            return Err(Errno::Etxtbsy);
        }
    }
    // Still under the lock: no mapping of the file can begin until it has its new length.
    file.set_len(length).map_err(io_to_errno)
}

#[cfg(test)]
#[path = "host_fs_map_tests.rs"]
mod tests;
