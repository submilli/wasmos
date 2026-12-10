//! Host files that a shared mapping maps directly (`docs/arch.md` I10, §11.5): the
//! never-shrink rule for as long as one is mapped.
//!
//! A page of a mapping that lies past the end of its file faults when touched. The kernel
//! owns no page of a host file, so it cannot keep the file's length apart from the host's as
//! it does for a tmpfs file; what the host can do is refuse to make a mapped file shorter.
//! Every truncation of a host file goes through [`set_len`], which answers `ETXTBSY` for a
//! file that is mapped. Taking a file to be mapped and truncating take one lock, so a file is
//! either mapped after it was cut or not cut at all.
//!
//! The table is one for the host process, not one per OS: what a shrinking file does to the
//! threads that touch its mapping is the host's doing, whichever OS mapped it. Something
//! outside this process can still truncate the file; `wasmos-hostmem` survives that
//! (`docs/arch.md` §11.5).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs::File;
use std::sync::{Mutex, MutexGuard, PoisonError};

use wasmos_abi::Errno;
use wasmos_kernel::vfs::{HostFileId, HostFilePin, HostMetadata};

use super::io_errno;

/// How many [`MappedFile`]s hold each mapped host file.
static MAPPED: Mutex<BTreeMap<HostFileId, usize>> = Mutex::new(BTreeMap::new());

fn mapped() -> MutexGuard<'static, BTreeMap<HostFileId, usize>> {
    MAPPED.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Keeps one host file from getting shorter for as long as it lives.
#[derive(Debug)]
pub(super) struct MappedFile {
    id: HostFileId,
}

impl MappedFile {
    #[cfg_attr(
        not(any(test, target_os = "linux", target_os = "android", target_vendor = "apple")),
        allow(dead_code, reason = "no file is mapped on a host without a file identity")
    )]
    pub(super) fn new(id: HostFileId) -> Self {
        let mut table = mapped();
        let count = table.entry(id).or_insert(0);
        *count = count.saturating_add(1);
        Self { id }
    }
}

impl HostFilePin for MappedFile {}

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

/// Sets the length of `file`, whose metadata `meta` reads, unless that would make a mapped
/// file shorter (`ETXTBSY`).
pub(super) fn set_len(
    file: &File,
    meta: impl FnOnce() -> Result<HostMetadata, Errno>,
    length: u64,
) -> Result<(), Errno> {
    let table = mapped();
    if !table.is_empty() {
        let meta = meta()?;
        if length < meta.len && table.contains_key(&(meta.dev, meta.ino)) {
            return Err(Errno::Etxtbsy);
        }
    }
    // Still under the lock: no mapping of the file can begin until it has its new length.
    file.set_len(length).map_err(io_errno)
}
