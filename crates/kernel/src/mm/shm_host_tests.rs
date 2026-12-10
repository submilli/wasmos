//! One shared object per mapped host file: files of an in-memory host, and a provider that
//! stands in for the engine's mapping of them (`docs/arch.md` §11.5).

#![allow(clippy::panic)]
#![cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]

use std::any::Any;
use std::fs::File;
use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use wasmos_abi::{Errno, PAGE_SIZE};

use crate::mm::{SharedMemProvider, SharedObjectBacking, SharedObjectTable};
use crate::vfs::{HostAccess, HostFile, HostFileMapping, MemHostFs};

/// A backing that only counts how often it was given another handle.
#[derive(Debug, Default)]
struct Adopted {
    replaced: AtomicUsize,
}

impl SharedObjectBacking for Adopted {
    fn size(&self) -> u64 {
        1 << 40
    }
    fn grow(&self, _new_size: u64) -> Result<(), Errno> {
        Err(Errno::Einval)
    }
    fn read_at(&self, _offset: u64, _dst: &mut [u8]) -> Result<(), Errno> {
        Err(Errno::Einval)
    }
    fn write_at(&self, _offset: u64, _src: &[u8]) -> Result<(), Errno> {
        Err(Errno::Einval)
    }
    fn zero_range(&self, _offset: u64, _len: u64) -> Result<(), Errno> {
        Err(Errno::Einval)
    }
    fn replace_file(&self, _file: File) -> Result<(), Errno> {
        self.replaced.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
    fn as_any(&self) -> &(dyn Any + Send + Sync) {
        self
    }
}

struct Adopting;

impl SharedMemProvider for Adopting {
    fn create(&self, _size: u64) -> Result<Arc<dyn SharedObjectBacking>, Errno> {
        Err(Errno::Enosys)
    }
    fn adopt_host_file(&self, _file: File) -> Result<Arc<dyn SharedObjectBacking>, Errno> {
        Ok(Arc::new(Adopted::default()))
    }
}

/// A file of the real host that holds `bytes`, for a mapping to hand over: made in the
/// temporary directory and unlinked at once, so it lives as long as it is open.
fn real_file(bytes: &[u8]) -> Result<File, Errno> {
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("wasmos-shmhost-{}-{seq}", std::process::id()));
    let made = File::options().read(true).write(true).create_new(true).open(&path);
    let _ = std::fs::remove_file(&path);
    let mut file = made.map_err(|_| Errno::Eio)?;
    file.write_all(bytes).map_err(|_| Errno::Eio)?;
    Ok(file)
}

/// A host whose files can be mapped, with the 64-byte files `a` and `b`.
fn host() -> Arc<MemHostFs> {
    let host = MemHostFs::new();
    host.write("a", &[1_u8; 64]).unwrap_or_else(|e| panic!("write: {e:?}"));
    host.write("b", &[2_u8; 64]).unwrap_or_else(|e| panic!("write: {e:?}"));
    host.map_files_with(Arc::new(real_file));
    host
}

fn open(host: &Arc<MemHostFs>, name: &str, access: HostAccess) -> Arc<dyn HostFile> {
    host.root().open_file(name, access).unwrap_or_else(|e| panic!("open {name}: {e:?}"))
}

/// `name` opened as a descriptor a mapping comes from, and the handle that descriptor gives
/// the mapping.
fn opened(host: &Arc<MemHostFs>, name: &str, writable: bool) -> HostFileMapping {
    let access = if writable { HostAccess::READ_WRITE } else { HostAccess::READ };
    open(host, name, access)
        .mapping(writable)
        .unwrap_or_else(|e| panic!("mapping: {e:?}"))
        .unwrap_or_else(|| panic!("a regular file can be mapped"))
}

fn replaced(object: &crate::mm::SharedObjectRef) -> usize {
    let adopted = object.backing().as_any().downcast_ref::<Adopted>();
    adopted.map_or(usize::MAX, |a| a.replaced.load(Ordering::Relaxed))
}

#[test]
fn every_opening_of_one_host_file_gets_the_same_uncharged_object() {
    let host = host();
    let table = SharedObjectTable::new(Arc::new(Adopting));

    let (first, first_writable) = table.host_file_object(opened(&host, "a", false)).unwrap_or_else(|e| panic!("{e:?}"));
    assert!(!first_writable);
    let (again, _) = table.host_file_object(opened(&host, "a", false)).unwrap_or_else(|e| panic!("{e:?}"));
    let (other, other_writable) = table.host_file_object(opened(&host, "b", true)).unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!(first.id(), again.id(), "one file, one object: futexes are keyed by it");
    assert_ne!(first.id(), other.id());
    assert!(other_writable);
    assert_eq!(table.host_files_mapped(), 2);
    assert_eq!((first.charged_bytes(), table.live_bytes()), (0, 0), "the host's pages are charged to no one");
    assert!(first.size() >= PAGE_SIZE << 20, "any offset of the file can be mapped");

    // By another name of the file: still the one object.
    assert_eq!(host.hard_link("a", "a-too"), Ok(()));
    let (by_link, _) = table.host_file_object(opened(&host, "a-too", false)).unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!((by_link.id(), table.host_files_mapped()), (first.id(), 2));

    // Opened for writing later: the same object, with the writable handle.
    assert_eq!(replaced(&first), 0);
    let (upgraded, writable) = table.host_file_object(opened(&host, "a", true)).unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!((upgraded.id(), writable, replaced(&first)), (first.id(), true, 1));
    let (_, still) = table.host_file_object(opened(&host, "a", false)).unwrap_or_else(|e| panic!("{e:?}"));
    assert!(still, "and it stays writable");
    assert_eq!(replaced(&first), 1);

    // The object keeps the file from shrinking, and nothing else does once it is gone.
    let file = open(&host, "a", HostAccess::READ_WRITE);
    assert_eq!(file.set_len(1), Err(Errno::Etxtbsy));
    assert_eq!(file.set_len(128), Ok(()), "it may grow");
    assert_eq!(file.set_len(64), Err(Errno::Etxtbsy));
    let first_id = first.id();
    drop((first, again, upgraded));
    assert_eq!(file.set_len(1), Err(Errno::Etxtbsy), "one reference to the object is left");
    drop(by_link);
    assert_eq!(table.host_files_mapped(), 1);
    assert_eq!(file.set_len(1), Ok(()));
    assert_eq!(host.read("a"), Some(vec![1_u8]));
    let (reborn, writable) = table.host_file_object(opened(&host, "a", false)).unwrap_or_else(|e| panic!("{e:?}"));
    assert_ne!(reborn.id(), first_id, "a file mapped anew is a new object");
    assert!(!writable);
    drop((reborn, other));
    assert_eq!(table.host_files_mapped(), 0);
}

#[test]
fn a_host_that_cannot_map_files_says_so_and_holds_nothing() {
    let host = host();
    let table = SharedObjectTable::in_memory();
    assert_eq!(table.host_file_object(opened(&host, "a", true)).err(), Some(Errno::Enosys));
    assert_eq!(table.host_files_mapped(), 0);
    let file = open(&host, "a", HostAccess::READ_WRITE);
    assert_eq!(file.set_len(1), Ok(()), "the file is not held");
}
