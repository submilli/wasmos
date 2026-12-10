//! Engine-free tests of `mmap(MAP_SHARED)` on a bind-mounted file (`docs/arch.md` I10, §6.3,
//! §11.5; `docs/arch-plan.md` M6-09), on a `MemHostFs`.
//!
//! No engine means no host mapping. The host filesystem here gives a mapping a temporary
//! file that holds the mapped file's bytes, and the provider hands out an in-memory object
//! with what that file holds. That is enough for what the kernel decides: which path serves
//! a mapping, one object per host file, what is charged, who may write, and that a mapped
//! file does not shrink. The pages being the file's own is tested end to end in
//! `crates/vm/tests/shared_file_host.rs`.

#![allow(clippy::panic)]

use std::fs::File;
use std::io::Read;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use wasmos_abi::linux::{
    AT_FDCWD, MAP_PRIVATE, MAP_SHARED, O_CREAT, O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY, PROT_READ,
    PROT_WRITE,
};
use wasmos_abi::{Errno, PAGE_SIZE};

use super::super::{sys_mmap, sys_mprotect, sys_munmap};
use crate::budget::{DEFAULT_MAX_VMAS_PER_OS, VMA_METADATA_BYTES};
use crate::mem::GuestMem;
use crate::mm::{
    InMemorySharedBacking, SharedMemProvider, SharedObjectBacking, SharedObjectTable, VmaBacking,
};
use crate::oom::OomPolicy;
use crate::syscall::fs::{sys_ftruncate, sys_openat};
use crate::syscall::harness::SyscallHarness;
use crate::syscall::io::sys_pwrite64;
use crate::syscall::seam::SyscallOutcome;
use crate::vfs::MemHostFs;

const P: u64 = PAGE_SIZE;
const RW: i32 = PROT_READ | PROT_WRITE;

/// Stands in for the host: an object of 8 pages holding the file's bytes.
struct Snapshot;

impl SharedMemProvider for Snapshot {
    fn create(&self, size: u64) -> Result<Arc<dyn SharedObjectBacking>, Errno> {
        Ok(Arc::new(InMemorySharedBacking::new(size)?))
    }

    fn adopt_host_file(&self, mut file: File) -> Result<Arc<dyn SharedObjectBacking>, Errno> {
        let backing = InMemorySharedBacking::new(8 * P)?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).map_err(|_| Errno::Eio)?;
        backing.write_at(0, &bytes)?;
        Ok(Arc::new(backing))
    }
}

/// A host file holding `bytes`, open for reading and writing, with no name left behind.
fn host_file_of(bytes: &[u8]) -> Result<File, Errno> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("wasmos-mmhost-{}-{n}", std::process::id()));
    let made = std::fs::write(&path, bytes)
        .and_then(|()| File::options().read(true).write(true).open(&path));
    let _ = std::fs::remove_file(&path);
    made.map_err(|_| Errno::Eio)
}

/// A harness with a fresh host filesystem at `/mnt` and, read-only, at `/ro`. If `maps`, the
/// host maps files; if not, it has no file to give a mapping.
fn harness(maps: bool) -> (SyscallHarness, Arc<MemHostFs>) {
    let host = MemHostFs::new();
    let mut h =
        SyscallHarness::with_budget_config(16 << 20, OomPolicy::KillOs, DEFAULT_MAX_VMAS_PER_OS, true);
    h.kernel.vfs.add_bind_dir("/mnt", host.root(), false);
    h.kernel.vfs.add_bind_dir("/ro", host.root(), true);
    if maps {
        host.map_files_with(Arc::new(host_file_of));
        h.kernel.shm = SharedObjectTable::new(Arc::new(Snapshot));
    }
    (h, host)
}

fn open(h: &mut SyscallHarness, path: &str, flags: i32) -> SyscallOutcome {
    let p = h.alloc_cstr(path);
    h.call(|c| sys_openat(c, AT_FDCWD, p, flags, 0o644))
}

fn fd(out: SyscallOutcome) -> i32 {
    match out {
        SyscallOutcome::Done(n) if n >= 0 => i32::try_from(n).unwrap_or(-1),
        other => panic!("expected a descriptor, got {other:?}"),
    }
}

fn addr(out: SyscallOutcome) -> u64 {
    match out {
        SyscallOutcome::Done(n) if n >= 0 => u64::try_from(n).unwrap_or(0),
        other => panic!("expected an address, got {other:?}"),
    }
}

/// The id of the shared object mapped at `at`, and whether the mapping may be made writable.
fn object_at(h: &SyscallHarness, at: u64) -> Option<(u64, bool)> {
    let proc = h.kernel.active_proc().ok()?;
    match &proc.mm.vma_at(at)?.backing {
        VmaBacking::SharedObject { object, writable, .. } => Some((object.id(), *writable)),
        _ => None,
    }
}

#[test]
fn a_shared_mapping_of_a_bind_mounted_file_is_one_uncharged_object_that_holds_the_file() {
    let (mut h, host) = harness(true);
    assert_eq!(host.write("f", b"host bytes"), Ok(()));
    assert_eq!(host.hard_link("f", "g"), Ok(()));
    let rw = fd(open(&mut h, "/mnt/f", O_RDWR));
    let ro = fd(open(&mut h, "/mnt/g", O_RDONLY));

    let used = h.kernel.budget.used();
    let a = addr(h.call(|c| sys_mmap(c, 0, 2 * P, RW, MAP_SHARED, rw, 0)));
    let b = addr(h.call(|c| sys_mmap(c, 0, P, PROT_READ, MAP_SHARED, ro, 0)));
    assert_eq!(h.mem.read_bytes(a, 10), Ok(b"host bytes".to_vec()));
    let (first, second) = (object_at(&h, a), object_at(&h, b));
    assert!(first.is_some_and(|(_, writable)| writable));
    assert!(second.is_some_and(|(_, writable)| !writable), "a read-only descriptor stays read-only");
    assert_eq!(first.map(|o| o.0), second.map(|o| o.0), "two names of one file map one object");
    assert_eq!(h.kernel.shm.host_files_mapped(), 1);
    assert_eq!(h.mem.write_bytes(a, b"HOST"), Ok(()));
    assert_eq!(h.mem.read_bytes(b, 10), Ok(b"HOST bytes".to_vec()), "and so share their pages");
    assert_eq!(
        h.kernel.budget.used().saturating_sub(used),
        2 * VMA_METADATA_BYTES,
        "a mapping is charged its VMA; the pages are the host's"
    );
    assert_eq!(h.call(|c| sys_mprotect(c, b, P, RW)), SyscallOutcome::err(Errno::Eacces));
    assert_eq!(h.call(|c| sys_mmap(c, 0, P, RW, MAP_SHARED, ro, 0)), SyscallOutcome::err(Errno::Eacces));

    // Mapped, the file does not get shorter, by any name; it may grow.
    assert_eq!(h.call(|c| sys_ftruncate(c, rw, 4)), SyscallOutcome::err(Errno::Etxtbsy));
    assert_eq!(open(&mut h, "/mnt/g", O_WRONLY | O_TRUNC), SyscallOutcome::err(Errno::Etxtbsy));
    assert_eq!(h.call(|c| sys_ftruncate(c, rw, 2 * P)), SyscallOutcome::ok(0));
    assert_eq!(host.metadata("f").map(|m| m.len), Some(2 * P));

    assert_eq!(h.call(|c| sys_munmap(c, a, 2 * P)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_ftruncate(c, rw, 4)), SyscallOutcome::err(Errno::Etxtbsy), "one mapping is left");
    assert_eq!(h.call(|c| sys_munmap(c, b, P)), SyscallOutcome::ok(0));
    assert_eq!(h.kernel.shm.host_files_mapped(), 0);
    assert_eq!(h.kernel.budget.used(), used);
    assert_eq!(h.call(|c| sys_ftruncate(c, rw, 4)), SyscallOutcome::ok(0));
    assert_eq!(host.read("f"), Some(b"host".to_vec()));
}

#[test]
fn a_read_only_mount_maps_the_file_read_only() {
    let (mut h, host) = harness(true);
    assert_eq!(host.write("f", b"sealed"), Ok(()));
    let ro = fd(open(&mut h, "/ro/f", O_RDONLY));
    let a = addr(h.call(|c| sys_mmap(c, 0, P, PROT_READ, MAP_SHARED, ro, 0)));
    assert_eq!(h.mem.read_bytes(a, 6), Ok(b"sealed".to_vec()));
    assert!(object_at(&h, a).is_some_and(|(_, writable)| !writable));
    assert_eq!(h.call(|c| sys_mprotect(c, a, P, RW)), SyscallOutcome::err(Errno::Eacces));
    assert_eq!(open(&mut h, "/ro/f", O_RDWR), SyscallOutcome::err(Errno::Erofs));
    // The mount being read-only does not let the file shrink under the mapping either.
    let rw = fd(open(&mut h, "/mnt/f", O_RDWR));
    assert_eq!(h.call(|c| sys_ftruncate(c, rw, 1)), SyscallOutcome::err(Errno::Etxtbsy));
}

#[test]
fn a_private_mapping_and_a_host_that_cannot_map_files_get_a_copy_as_before() {
    // A private mapping where files map; a shared one where the filesystem has no file to
    // give a mapping, and one where it has and the OS cannot map a host file.
    for (case, maps, adopts, flags) in [
        ("private", true, true, MAP_PRIVATE),
        ("no host file", false, false, MAP_SHARED),
        ("no provider", true, false, MAP_SHARED),
    ] {
        let (mut h, host) = harness(maps);
        if !adopts {
            h.kernel.shm = SharedObjectTable::in_memory();
        }
        let rw = fd(open(&mut h, "/mnt/f", O_CREAT | O_RDWR));
        let buf = h.alloc(16);
        assert_eq!(h.mem.write_bytes(buf, b"file data"), Ok(()));
        assert_eq!(h.call(|c| sys_pwrite64(c, rw, buf, 9, 0)), SyscallOutcome::ok(9));
        let a = addr(h.call(|c| sys_mmap(c, 0, P, RW, flags, rw, 0)));
        assert_eq!(h.mem.read_bytes(a, 9), Ok(b"file data".to_vec()));
        let is_copy = h.kernel.active_proc().ok().and_then(|p| p.mm.vma_at(a).map(|v| matches!(v.backing, VmaBacking::File { .. })));
        assert_eq!(is_copy, Some(true), "{case}");
        assert_eq!(h.kernel.shm.host_files_mapped(), 0, "{case}");
        // A copy does not hold the file: it can be cut while mapped, as it always could.
        assert_eq!(h.call(|c| sys_ftruncate(c, rw, 4)), SyscallOutcome::ok(0), "{case}");
        assert_eq!(host.read("f"), Some(b"file".to_vec()), "{case}");
    }
}
