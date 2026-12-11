//! Engine-free unit tests for M6-05 mappable tmpfs file content: promoting a tmpfs inode to a
//! shared object on its first `MAP_SHARED` mapping so `read`/`write`/`ftruncate`/`O_TRUNC` and
//! mapped aliases share the exact same pages (`docs/arch.md` I7, I10, §6.3, §6.4, §11.4, §11.5;
//! `docs/arch-plan.md` M6-05).

#![allow(clippy::panic)]

use std::sync::Arc;

use wasmos_abi::linux::{
    AT_FDCWD, MAP_PRIVATE, MAP_SHARED, MREMAP_FIXED, MREMAP_MAYMOVE, MS_SYNC, O_CREAT, O_PATH,
    O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY, PROT_READ, PROT_WRITE,
};
use wasmos_abi::wire::KStat;
use wasmos_abi::{Errno, PAGE_SIZE};

use super::super::{sys_mmap, sys_mprotect, sys_mremap, sys_msync, sys_munmap};
use crate::syscall::fs::{
    sys_fstat, sys_ftruncate, sys_linkat, sys_openat, sys_renameat2, sys_unlinkat,
};
use crate::syscall::io::{sys_close, sys_pread64, sys_pwrite64};
use crate::budget::{DEFAULT_MAX_VMAS_PER_OS, VMA_METADATA_BYTES};
use crate::mem::{GuestMem, GuestMemExt, PagePerm, VecGuestMem};
use crate::mm::VmaBacking;
use crate::oom::OomPolicy;
use crate::syscall::harness::SyscallHarness;
use crate::syscall::seam::{SyscallControl, SyscallOutcome};
use crate::vfs::{BaseImage, Vfs};

const P: u64 = PAGE_SIZE;
const RW: i32 = PROT_READ | PROT_WRITE;

fn expect_ok(out: SyscallOutcome) -> i64 {
    match out {
        SyscallOutcome::Done(v) if v >= 0 => v,
        other => panic!("expected non-negative Done, got {other:?}"),
    }
}

fn expect_addr(out: SyscallOutcome) -> u64 {
    u64::try_from(expect_ok(out)).unwrap_or(0)
}

fn open_file(h: &mut SyscallHarness, path: &str, flags: i32) -> i32 {
    let p = h.alloc_cstr(path);
    let fd = expect_ok(h.call(|c| sys_openat(c, AT_FDCWD, p, flags, 0o644)));
    i32::try_from(fd).unwrap_or(-1)
}

fn pwrite_bytes(h: &mut SyscallHarness, fd: i32, off: u64, bytes: &[u8]) -> i64 {
    let buf = h.alloc(u64::try_from(bytes.len()).unwrap_or(16));
    assert_eq!(h.mem.write_bytes(buf, bytes), Ok(()));
    expect_ok(h.call(|c| sys_pwrite64(c, fd, buf, u64::try_from(bytes.len()).unwrap_or(0), off)))
}

fn pread_bytes(h: &mut SyscallHarness, fd: i32, off: u64, len: usize) -> Vec<u8> {
    let buf = h.alloc(u64::try_from(len).unwrap_or(16));
    let n = expect_ok(h.call(|c| sys_pread64(c, fd, buf, u64::try_from(len).unwrap_or(0), off)));
    h.mem
        .read_bytes(buf, u64::try_from(n).unwrap_or(0))
        .unwrap_or_else(|e| panic!("read_bytes: {e:?}"))
}

fn fstat_size(h: &mut SyscallHarness, fd: i32) -> i64 {
    let st_buf = h.alloc(u64::try_from(KStat::BYTES).unwrap_or(128));
    assert_eq!(h.call(|c| sys_fstat(c, fd, st_buf)), SyscallOutcome::ok(0));
    let st: KStat = h
        .mem
        .read_struct(st_buf)
        .unwrap_or_else(|e| panic!("read KStat: {e:?}"));
    st.size
}

#[test]
fn tmpfs_map_shared_coherence_read_write_hardlink_and_map_private_isolation() {
    let mut h = SyscallHarness::with_budget_config(
        16 << 20,
        OomPolicy::KillOs,
        DEFAULT_MAX_VMAS_PER_OS,
        true,
    );
    let fd1 = open_file(&mut h, "/tmp/coh.dat", O_CREAT | O_RDWR);
    assert_eq!(pwrite_bytes(&mut h, fd1, 0, b"hello world!"), 12);

    // Hard-link the same inode and open a second descriptor.
    let p_old = h.alloc_cstr("/tmp/coh.dat");
    let p_new = h.alloc_cstr("/tmp/coh_hard.dat");
    assert_eq!(h.call(|c| sys_linkat(c, AT_FDCWD, p_old, AT_FDCWD, p_new, 0)), SyscallOutcome::ok(0));
    let fd2 = open_file(&mut h, "/tmp/coh_hard.dat", O_RDWR);

    // First MAP_SHARED promotes the inode to a SharedObject; second aliases the exact same object.
    let map1 = expect_addr(h.call(|c| sys_mmap(c, 0, 12, RW, MAP_SHARED, fd1, 0)));
    let map2 = expect_addr(h.call(|c| sys_mmap(c, 0, 12, RW, MAP_SHARED, fd2, 0)));
    assert_eq!(h.mem.read_bytes(map1, 12), Ok(b"hello world!".to_vec()));
    assert_eq!(h.mem.read_bytes(map2, 12), Ok(b"hello world!".to_vec()));

    // Write through map1 -> immediately visible to pread64 AND map2 without msync or munmap!
    assert_eq!(h.mem.write_bytes(map1, b"MAPPED-LIVE!"), Ok(()));
    assert_eq!(pread_bytes(&mut h, fd1, 0, 12), b"MAPPED-LIVE!");
    assert_eq!(pread_bytes(&mut h, fd2, 0, 12), b"MAPPED-LIVE!");
    assert_eq!(h.mem.read_bytes(map2, 12), Ok(b"MAPPED-LIVE!".to_vec()));

    // Write via pwrite64 -> immediately visible through map1 AND map2!
    assert_eq!(pwrite_bytes(&mut h, fd2, 7, b"FILE!"), 5);
    assert_eq!(h.mem.read_bytes(map1, 12), Ok(b"MAPPED-FILE!".to_vec()));
    assert_eq!(h.mem.read_bytes(map2, 12), Ok(b"MAPPED-FILE!".to_vec()));

    // MAP_PRIVATE sees current live content, stays isolated from later writes, and never mutates file.
    let priv_map = expect_addr(h.call(|c| sys_mmap(c, 0, 12, RW, MAP_PRIVATE, fd1, 0)));
    assert_eq!(h.mem.read_bytes(priv_map, 12), Ok(b"MAPPED-FILE!".to_vec()));
    assert_eq!(h.mem.write_bytes(priv_map, b"PRIVATE-ONLY"), Ok(()));
    assert_eq!(pread_bytes(&mut h, fd1, 0, 12), b"MAPPED-FILE!");
    assert_eq!(h.mem.read_bytes(map1, 12), Ok(b"MAPPED-FILE!".to_vec()));

    // msync is a no-op returning 0; munmap does NOT clobber newer pwrite64 bytes.
    assert_eq!(h.call(|c| sys_msync(c, map1, 12, MS_SYNC)), SyscallOutcome::ok(0));
    assert_eq!(pwrite_bytes(&mut h, fd1, 0, b"FRESH!"), 6);
    assert_eq!(h.call(|c| sys_munmap(c, map1, P)), SyscallOutcome::ok(0));
    assert_eq!(pread_bytes(&mut h, fd1, 0, 12), b"FRESH!-FILE!");
    assert_eq!(h.mem.read_bytes(map2, 12), Ok(b"FRESH!-FILE!".to_vec()));

    assert_eq!(h.call(|c| sys_munmap(c, map2, P)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_munmap(c, priv_map, P)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_close(c, fd1)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_close(c, fd2)), SyscallOutcome::ok(0));
}

#[test]
fn tmpfs_map_shared_zero_byte_nonzero_offset_and_past_eof_extension() {
    let mut h = SyscallHarness::with_budget_config(
        16 << 20,
        OomPolicy::KillOs,
        DEFAULT_MAX_VMAS_PER_OS,
        true,
    );
    // 1. Mapping a 0-byte file keeps st_size == 0; subsequent write/read stay coherent.
    let empty_fd = open_file(&mut h, "/tmp/empty.dat", O_CREAT | O_RDWR);
    let m0 = expect_addr(h.call(|c| sys_mmap(c, 0, P, RW, MAP_SHARED, empty_fd, 0)));
    assert_eq!(fstat_size(&mut h, empty_fd), 0);
    assert_eq!(pread_bytes(&mut h, empty_fd, 0, 8), b"");
    assert_eq!(pwrite_bytes(&mut h, empty_fd, 0, b"hello"), 5);
    assert_eq!(fstat_size(&mut h, empty_fd), 5);
    assert_eq!(h.mem.read_bytes(m0, 5), Ok(b"hello".to_vec()));
    assert_eq!(h.mem.write_bytes(m0, b"WORLD"), Ok(()));
    assert_eq!(pread_bytes(&mut h, empty_fd, 0, 5), b"WORLD");
    assert_eq!(h.call(|c| sys_munmap(c, m0, P)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_close(c, empty_fd)), SyscallOutcome::ok(0));

    // 2. Non-zero page offset (PAGE_SIZE) and mapping past EOF.
    let fd = open_file(&mut h, "/tmp/multi.dat", O_CREAT | O_RDWR);
    assert_eq!(pwrite_bytes(&mut h, fd, P, b"page1-data"), 10);
    let mp1 = expect_addr(h.call(|c| sys_mmap(c, 0, P, RW, MAP_SHARED, fd, P)));
    assert_eq!(h.mem.read_bytes(mp1, 10), Ok(b"page1-data".to_vec()));
    assert_eq!(h.mem.write_bytes(mp1, b"PAGE1-EDIT"), Ok(()));
    assert_eq!(pread_bytes(&mut h, fd, P, 10), b"PAGE1-EDIT");
    assert_eq!(pwrite_bytes(&mut h, fd, P.saturating_add(6), b"SYNC"), 4);
    assert_eq!(h.mem.read_bytes(mp1, 10), Ok(b"PAGE1-SYNC".to_vec()));

    // Map page 2 past EOF: st_size stays PAGE_SIZE + 10, dirtying page 2 is zeroed on ftruncate grow!
    let mp2 = expect_addr(h.call(|c| sys_mmap(c, 0, P, RW, MAP_SHARED, fd, 2 * P)));
    assert_eq!(fstat_size(&mut h, fd), i64::try_from(P.saturating_add(10)).unwrap_or(0));
    assert_eq!(h.mem.write_bytes(mp2, b"DIRTY!"), Ok(()));
    assert_eq!(
        h.call(|c| sys_ftruncate(c, fd, 2 * P + 16)),
        SyscallOutcome::ok(0)
    );
    assert_eq!(fstat_size(&mut h, fd), i64::try_from(2 * P + 16).unwrap_or(0));
    assert_eq!(h.mem.read_bytes(mp2, 16), Ok(vec![0_u8; 16]));
    assert_eq!(pread_bytes(&mut h, fd, 2 * P, 16), vec![0_u8; 16]);
}

#[test]
fn tmpfs_map_shared_truncate_shrink_o_trunc_sparse_write_and_never_shrink() {
    let mut h = SyscallHarness::with_budget_config(
        16 << 20,
        OomPolicy::KillOs,
        DEFAULT_MAX_VMAS_PER_OS,
        true,
    );
    let fd = open_file(&mut h, "/tmp/trunc.dat", O_CREAT | O_RDWR);
    assert_eq!(pwrite_bytes(&mut h, fd, 0, b"0123456789ABCDEF"), 16);
    assert_eq!(pwrite_bytes(&mut h, fd, P, b"SECOND-PAGE"), 11);

    let m = expect_addr(h.call(|c| sys_mmap(c, 0, 2 * P, RW, MAP_SHARED, fd, 0)));
    let obj = match h.kernel.processes.get(&1).and_then(|p| p.mm.vma_at(m)).map(|v| &v.backing) {
        Some(VmaBacking::SharedObject { object, .. }) => object.clone(),
        other => panic!("expected SharedObject VMA, got {other:?}"),
    };
    assert_eq!(obj.size(), 2 * P);

    // Logical shrink to 8 bytes: backing NEVER shrinks (I10), truncated tail reads zeros!
    assert_eq!(h.call(|c| sys_ftruncate(c, fd, 8)), SyscallOutcome::ok(0));
    assert_eq!(obj.size(), 2 * P, "backing must never shrink (I10)");
    assert_eq!(fstat_size(&mut h, fd), 8);
    assert_eq!(pread_bytes(&mut h, fd, 0, 32), b"01234567");
    assert_eq!(h.mem.read_bytes(m, 16), Ok(b"01234567\0\0\0\0\0\0\0\0".to_vec()));
    assert_eq!(h.mem.read_bytes(m.saturating_add(P), 11), Ok(vec![0_u8; 11]));

    // Dirty past EOF in the partial page, then sparse pwrite at offset 32 -> hole [8..32) zeroed!
    assert_eq!(h.mem.write_bytes(m.saturating_add(16), b"STALE!"), Ok(()));
    assert_eq!(pwrite_bytes(&mut h, fd, 32, b"Z"), 1);
    assert_eq!(fstat_size(&mut h, fd), 33);
    let mut expected = vec![0_u8; 33];
    if let Some(head) = expected.get_mut(..8) {
        head.copy_from_slice(b"01234567");
    }
    if let Some(last) = expected.get_mut(32) {
        *last = b'Z';
    }
    assert_eq!(pread_bytes(&mut h, fd, 0, 33), expected);
    assert_eq!(h.mem.read_bytes(m, 33), Ok(expected));

    // open(..., O_TRUNC) must keep the SAME SharedObject, zero it, and stay coherent with `m`!
    let fd_trunc = open_file(&mut h, "/tmp/trunc.dat", O_RDWR | O_TRUNC);
    assert_eq!(fstat_size(&mut h, fd_trunc), 0);
    assert_eq!(obj.size(), 2 * P);
    assert_eq!(h.mem.read_bytes(m, 33), Ok(vec![0_u8; 33]));
    assert_eq!(pwrite_bytes(&mut h, fd_trunc, 0, b"REBORN!"), 7);
    assert_eq!(h.mem.read_bytes(m, 7), Ok(b"REBORN!".to_vec()));
    assert_eq!(h.call(|c| sys_close(c, fd_trunc)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_close(c, fd)), SyscallOutcome::ok(0));
}

#[test]
fn tmpfs_map_shared_access_checks_mremap_rename_unlink_and_base_image_cow() {
    let mut h = SyscallHarness::with_budget_config(
        16 << 20,
        OomPolicy::KillOs,
        DEFAULT_MAX_VMAS_PER_OS,
        true,
    );
    let mut base = BaseImage::new();
    let seed: Arc<[u8]> = Arc::from(&b"base-image-seed!"[..]);
    base.insert_file("/etc/seed.txt", 0o644, Arc::clone(&seed));
    h.kernel.vfs = Vfs::from_base_image(&base, Arc::clone(&h.kernel.budget));

    // O_PATH / O_WRONLY / directory rejections.
    let path_fd = open_file(&mut h, "/etc/seed.txt", O_PATH);
    assert_eq!(
        h.call(|c| sys_mmap(c, 0, P, PROT_READ, MAP_SHARED, path_fd, 0)),
        SyscallOutcome::err(Errno::Ebadf)
    );
    let wo_fd = open_file(&mut h, "/etc/seed.txt", O_WRONLY);
    assert_eq!(
        h.call(|c| sys_mmap(c, 0, P, PROT_READ, MAP_SHARED, wo_fd, 0)),
        SyscallOutcome::err(Errno::Eacces)
    );
    let dir_fd = open_file(&mut h, "/tmp", O_RDONLY);
    assert_eq!(
        h.call(|c| sys_mmap(c, 0, P, PROT_READ, MAP_SHARED, dir_fd, 0)),
        SyscallOutcome::err(Errno::Eacces)
    );

    // Base-image file promoted on O_RDONLY MAP_SHARED: mprotect(RW) -> EACCES, O_RDWR write visible!
    let ro_fd = open_file(&mut h, "/etc/seed.txt", O_RDONLY);
    let rw_fd = open_file(&mut h, "/etc/seed.txt", O_RDWR);
    let ro_map = expect_addr(h.call(|c| sys_mmap(c, 0, P, PROT_READ, MAP_SHARED, ro_fd, 0)));
    assert_eq!(h.mem.read_bytes(ro_map, 16), Ok(b"base-image-seed!".to_vec()));
    assert_eq!(
        h.call(|c| sys_mprotect(c, ro_map, P, RW)),
        SyscallOutcome::err(Errno::Eacces)
    );
    assert_eq!(pwrite_bytes(&mut h, rw_fd, 0, b"LIVE"), 4);
    assert_eq!(h.mem.read_bytes(ro_map, 16), Ok(b"LIVE-image-seed!".to_vec()));
    assert_eq!(seed.as_ref(), b"base-image-seed!", "BaseImage Arc must stay immutable");

    // mremap grow + fixed move preserves aliasing with file I/O, rename & unlink keep coherence.
    let rw_map = expect_addr(h.call(|c| sys_mmap(c, 0, P, RW, MAP_SHARED, rw_fd, 0)));
    let target = rw_map.saturating_add(4 * P);
    let moved = expect_addr(h.call(|c| {
        sys_mremap(c, rw_map, P, 2 * P, MREMAP_MAYMOVE | MREMAP_FIXED, target)
    }));
    assert_eq!(moved, target);
    let old_p = h.alloc_cstr("/etc/seed.txt");
    let ren_p = h.alloc_cstr("/tmp/moved.txt");
    assert_eq!(
        h.call(|c| sys_renameat2(c, AT_FDCWD, old_p, AT_FDCWD, ren_p, 0)),
        SyscallOutcome::ok(0)
    );
    assert_eq!(h.call(|c| sys_unlinkat(c, AT_FDCWD, ren_p, 0)), SyscallOutcome::ok(0));
    assert_eq!(h.mem.write_bytes(moved, b"MREMAPPED!"), Ok(()));
    assert_eq!(pread_bytes(&mut h, rw_fd, 0, 10), b"MREMAPPED!");
    assert_eq!(h.mem.read_bytes(ro_map, 10), Ok(b"MREMAPPED!".to_vec()));
}

#[test]
fn tmpfs_map_shared_budget_no_double_charge_enospc_and_oom_policy() {
    // 1. 1 MiB budget: write 600 KiB to a tmpfs file, then MAP_SHARED it (640 KiB = 10 pages).
    //    600 KiB + 640 KiB = 1240 KiB > 1 MiB, so any temporary double-charge would OOM-kill!
    let mut h = SyscallHarness::with_budget_config(
        1 << 20,
        OomPolicy::KillOs,
        DEFAULT_MAX_VMAS_PER_OS,
        true,
    );
    let base_used = h.kernel.budget.used();
    let base_vmas = h.kernel.budget.vma_count();
    let fd = open_file(&mut h, "/tmp/big.dat", O_CREAT | O_RDWR);
    // The file's inode and name and its description are charged, whatever it holds.
    let opened = h.kernel.budget.used();
    assert!(opened > base_used);
    assert_eq!(h.call(|c| sys_ftruncate(c, fd, 600 << 10)), SyscallOutcome::ok(0));
    assert_eq!(h.kernel.vfs.tmpfs_used_bytes(), 600 << 10);
    assert_eq!(h.kernel.shm.live_bytes(), 0);

    let m1 = expect_addr(h.call(|c| sys_mmap(c, 0, 640 << 10, RW, MAP_SHARED, fd, 0)));
    assert_eq!(h.kernel.vfs.tmpfs_used_bytes(), 0, "promoted bytes move from tmpfs to shm");
    assert_eq!(h.kernel.shm.live_bytes(), 640 << 10);
    assert_eq!(
        h.kernel.budget.used(),
        opened.saturating_add(640 << 10).saturating_add(VMA_METADATA_BYTES)
    );

    // Mapping a second time and cloning for fork only add VMA metadata (0 extra object bytes).
    let m2 = expect_addr(h.call(|c| sys_mmap(c, 0, 640 << 10, RW, MAP_SHARED, fd, 0)));
    assert_eq!(h.kernel.shm.live_bytes(), 640 << 10);
    assert_eq!(
        h.kernel.budget.used(),
        opened
            .saturating_add(640 << 10)
            .saturating_add(2 * VMA_METADATA_BYTES)
    );
    let snap = h
        .kernel
        .processes
        .get(&1)
        .unwrap_or_else(|| panic!("pid 1"))
        .mm
        .clone_for_fork(&[]);
    let mut child_mem = VecGuestMem::new(usize::try_from(m2.saturating_add(20 * P)).unwrap_or(0));
    for sv in &snap.shared_objects {
        assert_eq!(
            child_mem.map_shared_pages(sv.start, sv.len, &sv.object, sv.object_offset, PagePerm::from(sv.prot)),
            Ok(())
        );
    }
    assert_eq!(child_mem.write_bytes(m1, b"FROM-CHILD"), Ok(()));
    assert_eq!(pread_bytes(&mut h, fd, 0, 10), b"FROM-CHILD");
    assert_eq!(pwrite_bytes(&mut h, fd, 0, b"FROM-PARENT"), 11);
    assert_eq!(child_mem.read_bytes(m2, 11), Ok(b"FROM-PARENT".to_vec()));
    drop(child_mem);
    drop(snap);

    // Growing mapped tmpfs via ftruncate/pwrite past budget fails with ENOSPC, NEVER KillOs!
    assert_eq!(
        h.call(|c| sys_ftruncate(c, fd, 960 << 10)),
        SyscallOutcome::err(Errno::Enospc)
    );
    assert_eq!(h.kernel.budget.oom_kill_count(), 0);
    assert_eq!(h.kernel.shm.live_bytes(), 640 << 10);

    // Unlink, close, and unmap both VMAs -> shm.live_bytes and budget return cleanly to baseline.
    let path_p = h.alloc_cstr("/tmp/big.dat");
    assert_eq!(h.call(|c| sys_unlinkat(c, AT_FDCWD, path_p, 0)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_close(c, fd)), SyscallOutcome::ok(0));
    assert_eq!(h.kernel.shm.live_bytes(), 640 << 10, "VMAs still keep object alive");
    assert_eq!(h.call(|c| sys_munmap(c, m1, 640 << 10)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_munmap(c, m2, 640 << 10)), SyscallOutcome::ok(0));
    assert_eq!(h.kernel.shm.live_bytes(), 0);
    assert_eq!(h.kernel.budget.used(), base_used);
    assert_eq!(h.kernel.budget.vma_count(), base_vmas);

    // 2. OomPolicy::Fail refuses promotion cleanly without mutating the inode.
    let mut hf = SyscallHarness::with_budget_config(
        512 << 10,
        OomPolicy::Fail,
        DEFAULT_MAX_VMAS_PER_OS,
        true,
    );
    let fd_f = open_file(&mut hf, "/tmp/fail.dat", O_CREAT | O_RDWR);
    assert_eq!(pwrite_bytes(&mut hf, fd_f, 0, b"keep-me"), 7);
    assert_eq!(
        hf.call(|c| sys_mmap(c, 0, 512 << 10, RW, MAP_SHARED, fd_f, 0)),
        SyscallOutcome::err(Errno::Enomem)
    );
    assert_eq!(hf.kernel.shm.live_bytes(), 0);
    assert_eq!(pread_bytes(&mut hf, fd_f, 0, 7), b"keep-me");

    // 3. OomPolicy::KillOs triggers OomKill when promotion crosses limit (not single > limit).
    let mut hk = SyscallHarness::with_budget_config(
        512 << 10,
        OomPolicy::KillOs,
        DEFAULT_MAX_VMAS_PER_OS,
        true,
    );
    let fd_k = open_file(&mut hk, "/tmp/kill.dat", O_CREAT | O_RDWR);
    // Single request > limit returns ENOMEM without killing the OS.
    assert_eq!(
        hk.call(|c| sys_mmap(c, 0, 1 << 20, RW, MAP_SHARED, fd_k, 0)),
        SyscallOutcome::err(Errno::Enomem)
    );
    assert_eq!(hk.kernel.budget.oom_kill_count(), 0);
    // Request <= limit that crosses current used triggers OomKill.
    let res = hk.call(|c| sys_mmap(c, 0, 448 << 10, RW, MAP_SHARED, fd_k, 0));
    assert!(matches!(res, SyscallOutcome::Control(SyscallControl::OomKill(_))), "got {res:?}");
}
