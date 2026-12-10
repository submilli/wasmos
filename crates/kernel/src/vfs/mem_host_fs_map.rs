//! Shared mappings of a [`MemHostFs`] file, for tests of `mmap(MAP_SHARED)` on a bind-mounted
//! file (`docs/arch.md` §11.5).
//!
//! A mapping needs a file of the host, which this filesystem has none of and may not make:
//! the test gives a [`MemMapper`] that turns a file's bytes into one. The mapped file is a
//! copy from that moment; what the filesystem keeps of the real rule is that a mapped file
//! does not get shorter (`ETXTBSY`) and that every mapping of one file has one identity.

#![forbid(unsafe_code)]

use std::fmt;
use std::fs::File;
use std::sync::Arc;

use wasmos_abi::Errno;

use super::host_fs::{HostFileMapping, HostFilePin};
use super::mem_host_fs::{Content, MEM_DEV, MemHostFs};

/// Makes a host file that holds the bytes given.
pub type MemMapper = Arc<dyn Fn(&[u8]) -> Result<File, Errno> + Send + Sync>;

/// The [`MemMapper`] of a filesystem, if its files can be mapped.
#[derive(Default)]
pub(super) struct Mapper(pub(super) Option<MemMapper>);

impl fmt::Debug for Mapper {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.0.is_some() { "Mapper(set)" } else { "Mapper(none)" })
    }
}

/// Keeps the file from getting shorter until it is dropped.
#[derive(Debug)]
struct MemPin {
    fs: Arc<MemHostFs>,
    ino: u64,
}

impl HostFilePin for MemPin {}

impl Drop for MemPin {
    fn drop(&mut self) {
        if let Ok(inode) = self.fs.state().get_mut(self.ino) {
            inode.mapped = inode.mapped.saturating_sub(1);
        }
    }
}

pub(super) fn mapping(
    fs: &Arc<MemHostFs>,
    ino: u64,
    writable: bool,
) -> Result<Option<HostFileMapping>, Errno> {
    let Some(mapper) = fs.mapper() else {
        return Ok(None);
    };
    let mut state = fs.state();
    let inode = state.get_mut(ino)?;
    let Content::File(data) = &inode.content else {
        return Ok(None);
    };
    let file = mapper(data)?;
    inode.mapped = inode.mapped.saturating_add(1);
    let pin = Box::new(MemPin { fs: Arc::clone(fs), ino });
    Ok(Some(HostFileMapping { file, writable, id: (MEM_DEV, ino), pin }))
}
