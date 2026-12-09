//! One shared object per mapped host file, with a provider that stands in for the host
//! (`docs/arch.md` §11.5).

#![allow(clippy::panic)]
#![cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]

use std::any::Any;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use wasmos_abi::{Errno, PAGE_SIZE};

use crate::mm::{SharedMemProvider, SharedObjectBacking, SharedObjectTable};
use crate::vfs::host_fs::{HostFileMapping, HostFs, StdHostFs};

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

fn dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("wasmos-shmhost-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    dir
}

fn opened(path: &Path, writable: bool) -> HostFileMapping {
    StdHostFs
        .open_mapping(path, writable)
        .unwrap_or_else(|e| panic!("open_mapping: {e:?}"))
        .unwrap_or_else(|| panic!("a regular file can be mapped"))
}

fn replaced(object: &crate::mm::SharedObjectRef) -> usize {
    let adopted = object.backing().as_any().downcast_ref::<Adopted>();
    adopted.map_or(usize::MAX, |a| a.replaced.load(Ordering::Relaxed))
}

#[test]
fn every_opening_of_one_host_file_gets_the_same_uncharged_object() {
    let d = dir("one");
    let (a, b) = (d.join("a"), d.join("b"));
    std::fs::write(&a, vec![1_u8; 64]).unwrap_or_else(|e| panic!("write: {e}"));
    std::fs::write(&b, vec![2_u8; 64]).unwrap_or_else(|e| panic!("write: {e}"));
    let table = SharedObjectTable::new(Arc::new(Adopting));

    let (first, first_writable) = table.host_file_object(opened(&a, false)).unwrap_or_else(|e| panic!("{e:?}"));
    assert!(!first_writable);
    let (again, _) = table.host_file_object(opened(&a, false)).unwrap_or_else(|e| panic!("{e:?}"));
    let (other, other_writable) = table.host_file_object(opened(&b, true)).unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!(first.id(), again.id(), "one file, one object: futexes are keyed by it");
    assert_ne!(first.id(), other.id());
    assert!(other_writable);
    assert_eq!(table.host_files_mapped(), 2);
    assert_eq!((first.charged_bytes(), table.live_bytes()), (0, 0), "the host's pages are charged to no one");
    assert!(first.size() >= PAGE_SIZE << 20, "any offset of the file can be mapped");

    // Opened for writing later: the same object, with the writable handle.
    assert_eq!(replaced(&first), 0);
    let (upgraded, writable) = table.host_file_object(opened(&a, true)).unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!((upgraded.id(), writable, replaced(&first)), (first.id(), true, 1));
    let (_, still) = table.host_file_object(opened(&a, false)).unwrap_or_else(|e| panic!("{e:?}"));
    assert!(still, "and it stays writable");
    assert_eq!(replaced(&first), 1);

    // The object keeps the file from shrinking, and nothing else does once it is gone.
    assert_eq!(StdHostFs.truncate(&a, 1), Err(Errno::Etxtbsy));
    let first_id = first.id();
    drop((first, again, upgraded));
    assert_eq!(table.host_files_mapped(), 1);
    assert_eq!(StdHostFs.truncate(&a, 1), Ok(()));
    let (reborn, writable) = table.host_file_object(opened(&a, false)).unwrap_or_else(|e| panic!("{e:?}"));
    assert_ne!(reborn.id(), first_id, "a file mapped anew is a new object");
    assert!(!writable);
    drop((reborn, other));
    assert_eq!(table.host_files_mapped(), 0);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_host_that_cannot_map_files_says_so_and_holds_nothing() {
    let d = dir("none");
    let a = d.join("a");
    std::fs::write(&a, vec![1_u8; 64]).unwrap_or_else(|e| panic!("write: {e}"));
    let table = SharedObjectTable::in_memory();
    assert_eq!(table.host_file_object(opened(&a, true)).err(), Some(Errno::Enosys));
    assert_eq!(table.host_files_mapped(), 0);
    assert_eq!(StdHostFs.truncate(&a, 1), Ok(()), "the file is not held");
    let _ = std::fs::remove_dir_all(&d);
}
