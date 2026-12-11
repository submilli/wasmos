//! Engine-free unit tests for M6-06: `/dev/shm` POSIX shared memory mount, `memfd_create`,
//! `fcntl` file seals (`F_ADD_SEALS`/`F_GET_SEALS`), `ftruncate` logical shrink, and `msync`
//! (`docs/arch.md` I10, §11.1, §11.4, §11.5; `docs/arch-plan.md` M6-06).

#![allow(clippy::panic)]

use wasmos_abi::linux::{
    AT_EMPTY_PATH, AT_FDCWD, AT_REMOVEDIR, F_ADD_SEALS, F_GET_SEALS, F_GETFD, F_GETFL,
    F_SEAL_EXEC, F_SEAL_FUTURE_WRITE, F_SEAL_GROW, F_SEAL_SEAL, F_SEAL_SHRINK, F_SEAL_WRITE,
    MAP_PRIVATE, MAP_SHARED, MFD_ALLOW_SEALING, MFD_CLOEXEC, MFD_EXEC, MFD_HUGETLB,
    MFD_NOEXEC_SEAL, MS_ASYNC, MS_INVALIDATE, MS_SYNC, O_CLOEXEC, O_CREAT, O_EXCL, O_NOFOLLOW,
    O_NONBLOCK, O_PATH, O_RDONLY, O_RDWR, O_TRUNC, OPEN_HOW_SIZE_VER0, PROT_READ, PROT_WRITE,
    RESOLVE_NO_XDEV, S_IFDIR, S_IFREG,
};
use wasmos_abi::wire::KStat;
use wasmos_abi::{Errno, PAGE_SIZE};

use super::fs::{
    sys_fallocate, sys_fchmod, sys_fstat, sys_ftruncate, sys_linkat, sys_mkdirat, sys_newfstatat,
    sys_openat, sys_openat2, sys_readlinkat, sys_renameat2, sys_truncate, sys_unlinkat,
};
use super::io::{sys_close, sys_fcntl, sys_pipe2, sys_pread64, sys_pwrite64, sys_read, sys_write};
use super::memfd::sys_memfd_create;
use super::mm::{sys_mmap, sys_mprotect, sys_msync, sys_munmap};
use super::process::sys_execve;
use super::seam::SyscallOutcome;
use super::SyscallHarness;
use crate::budget::DEFAULT_MAX_VMAS_PER_OS;
use crate::mem::{GuestMem, GuestMemExt};
use crate::mm::VmaBacking;
use crate::oom::OomPolicy;
use crate::vfs::mounts::{DEVSHM_MOUNT_ID, MEMFD_MOUNT_ID};

const P: u64 = PAGE_SIZE;
const RW: i32 = PROT_READ | PROT_WRITE;

fn ok_i64(out: SyscallOutcome) -> i64 {
    match out {
        SyscallOutcome::Done(v) if v >= 0 => v,
        other => panic!("expected ok, got {other:?}"),
    }
}

fn ok_fd(out: SyscallOutcome) -> i32 {
    i32::try_from(ok_i64(out)).unwrap_or(-1)
}

fn ok_addr(out: SyscallOutcome) -> u64 {
    u64::try_from(ok_i64(out)).unwrap_or(0)
}

fn open_file(h: &mut SyscallHarness, path: &str, flags: i32, mode: i32) -> Result<i32, SyscallOutcome> {
    let p = h.alloc_cstr(path);
    match h.call(|c| sys_openat(c, AT_FDCWD, p, flags, mode)) {
        SyscallOutcome::Done(fd) if fd >= 0 => Ok(i32::try_from(fd).unwrap_or(-1)),
        other => Err(other),
    }
}

fn read_text(h: &mut SyscallHarness, path: &str) -> String {
    let fd = open_file(h, path, O_RDONLY | O_CLOEXEC, 0).unwrap_or_else(|e| panic!("open {path}: {e:?}"));
    let buf = h.alloc(8192);
    let n = ok_i64(h.call(|c| sys_read(c, fd, buf, 8192)));
    let bytes = h.mem.read_bytes(buf, u64::try_from(n).unwrap_or(0)).unwrap_or_default();
    assert_eq!(h.call(|c| sys_close(c, fd)), SyscallOutcome::ok(0));
    String::from_utf8_lossy(&bytes).into_owned()
}

fn readlink_str(h: &mut SyscallHarness, path: &str) -> String {
    let p = h.alloc_cstr(path);
    let buf = h.alloc(512);
    let n = ok_i64(h.call(|c| sys_readlinkat(c, AT_FDCWD, p, buf, 512)));
    let bytes = h.mem.read_bytes(buf, u64::try_from(n).unwrap_or(0)).unwrap_or_default();
    String::from_utf8_lossy(&bytes).into_owned()
}

fn fstat_of(h: &mut SyscallHarness, fd: i32) -> KStat {
    let buf = h.alloc(u64::try_from(KStat::BYTES).unwrap_or(128));
    assert_eq!(h.call(|c| sys_fstat(c, fd, buf)), SyscallOutcome::ok(0));
    h.mem.read_struct(buf).unwrap_or_else(|e| panic!("KStat: {e:?}"))
}

fn pwrite_all(h: &mut SyscallHarness, fd: i32, off: u64, data: &[u8]) -> SyscallOutcome {
    let buf = h.alloc(u64::try_from(data.len().max(1)).unwrap_or(16));
    if !data.is_empty() {
        assert_eq!(h.mem.write_bytes(buf, data), Ok(()));
    }
    h.call(|c| sys_pwrite64(c, fd, buf, u64::try_from(data.len()).unwrap_or(0), off))
}

fn pread_all(h: &mut SyscallHarness, fd: i32, off: u64, len: usize) -> Vec<u8> {
    let buf = h.alloc(u64::try_from(len.max(1)).unwrap_or(16));
    let n = ok_i64(h.call(|c| sys_pread64(c, fd, buf, u64::try_from(len).unwrap_or(0), off)));
    h.mem.read_bytes(buf, u64::try_from(n).unwrap_or(0)).unwrap_or_default()
}

#[test]
fn dev_shm_mount_readdir_open_unlink_link_rename_and_xdev_boundaries() {
    let mut h = SyscallHarness::new();

    // /dev/shm exists as sticky tmpfs directory (01777) and appears in /dev, /proc/mounts, mountinfo.
    let shm_p = h.alloc_cstr("/dev/shm");
    let st_buf = h.alloc(u64::try_from(KStat::BYTES).unwrap_or(128));
    assert_eq!(h.call(|c| sys_newfstatat(c, AT_FDCWD, shm_p, st_buf, 0)), SyscallOutcome::ok(0));
    let st: KStat = h.mem.read_struct(st_buf).unwrap_or_else(|e| panic!("KStat: {e:?}"));
    assert_eq!(st.mode, S_IFDIR | 0o1777);

    let view = h.kernel.build_proc_view();
    let dev_entries = h.kernel.vfs.readdir("/dev", &view).unwrap_or_default();
    assert!(dev_entries.iter().any(|e| e.name == "shm"), "expected /dev/shm in /dev");
    assert!(read_text(&mut h, "/proc/mounts").contains("tmpfs /dev/shm tmpfs rw,nosuid,nodev 0 0"));
    assert!(read_text(&mut h, "/proc/self/mountinfo").contains("/dev/shm"));

    // Mount point itself cannot be unlinked, rmdir'd, or renamed.
    assert_eq!(h.call(|c| sys_unlinkat(c, AT_FDCWD, shm_p, 0)), SyscallOutcome::err(Errno::Eperm));
    assert_eq!(h.call(|c| sys_unlinkat(c, AT_FDCWD, shm_p, AT_REMOVEDIR)), SyscallOutcome::err(Errno::Eperm));
    let tmp_dst = h.alloc_cstr("/tmp/moved_shm");
    assert_eq!(h.call(|c| sys_renameat2(c, AT_FDCWD, shm_p, AT_FDCWD, tmp_dst, 0)), SyscallOutcome::err(Errno::Eperm));

    // Create, hard-link (musl sem_open pattern), rename, mkdir/rmdir, and unlink inside /dev/shm/.
    let fd = open_file(&mut h, "/dev/shm/sem.tmp", O_CREAT | O_EXCL | O_RDWR, 0o600)
        .unwrap_or_else(|e| panic!("open: {e:?}"));
    assert_eq!(pwrite_all(&mut h, fd, 0, b"semdata"), SyscallOutcome::ok(7));
    let fdinfo = read_text(&mut h, &format!("/proc/self/fdinfo/{fd}"));
    assert!(fdinfo.contains(&format!("mnt_id:\t{DEVSHM_MOUNT_ID}")), "{fdinfo}");

    let p_tmp = h.alloc_cstr("/dev/shm/sem.tmp");
    let p_sem = h.alloc_cstr("/dev/shm/sem.named");
    let p_ren = h.alloc_cstr("/dev/shm/sem.renamed");
    assert_eq!(h.call(|c| sys_linkat(c, AT_FDCWD, p_tmp, AT_FDCWD, p_sem, 0)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_unlinkat(c, AT_FDCWD, p_tmp, 0)), SyscallOutcome::ok(0));
    // fdinfo keeps DEVSHM_MOUNT_ID even after the original dentry was unlinked.
    let fdinfo_unlinked = read_text(&mut h, &format!("/proc/self/fdinfo/{fd}"));
    assert!(fdinfo_unlinked.contains(&format!("mnt_id:\t{DEVSHM_MOUNT_ID}")), "{fdinfo_unlinked}");
    assert_eq!(h.call(|c| sys_renameat2(c, AT_FDCWD, p_sem, AT_FDCWD, p_ren, 0)), SyscallOutcome::ok(0));

    // Cross-mount link and rename between /dev/shm and /tmp fail with EXDEV.
    let p_out = h.alloc_cstr("/tmp/cross");
    assert_eq!(h.call(|c| sys_linkat(c, AT_FDCWD, p_ren, AT_FDCWD, p_out, 0)), SyscallOutcome::err(Errno::Exdev));
    assert_eq!(h.call(|c| sys_renameat2(c, AT_FDCWD, p_ren, AT_FDCWD, p_out, 0)), SyscallOutcome::err(Errno::Exdev));
    assert_eq!(h.call(|c| sys_unlinkat(c, AT_FDCWD, p_ren, 0)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_close(c, fd)), SyscallOutcome::ok(0));

    let sub = h.alloc_cstr("/dev/shm/sub");
    assert_eq!(h.call(|c| sys_mkdirat(c, AT_FDCWD, sub, 0o755)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_unlinkat(c, AT_FDCWD, sub, AT_REMOVEDIR)), SyscallOutcome::ok(0));

    // openat2(RESOLVE_NO_XDEV) refuses crossing from /dev into /dev/shm.
    let dev_fd = open_file(&mut h, "/dev", O_RDONLY, 0).unwrap_or(-1);
    let rel = h.alloc_cstr("shm");
    let how = h.alloc(OPEN_HOW_SIZE_VER0);
    assert_eq!(h.mem.write_u64(how, 0), Ok(()));
    assert_eq!(h.mem.write_u64(how.saturating_add(8), 0), Ok(()));
    assert_eq!(h.mem.write_u64(how.saturating_add(16), RESOLVE_NO_XDEV), Ok(()));
    assert_eq!(h.call(|c| sys_openat2(c, dev_fd, rel, how, OPEN_HOW_SIZE_VER0)), SyscallOutcome::err(Errno::Exdev));
    assert_eq!(h.call(|c| sys_close(c, dev_fd)), SyscallOutcome::ok(0));
}

#[test]
fn posix_shm_open_mmap_logical_shrink_msync_and_unlink_lifecycle() {
    let mut h = SyscallHarness::with_budget_config(
        16 << 20,
        OomPolicy::KillOs,
        DEFAULT_MAX_VMAS_PER_OS,
        true,
    );
    let base_used = h.kernel.budget.used();
    // Exact musl shm_open flag set.
    let flags = O_CREAT | O_EXCL | O_RDWR | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK;
    let fd1 = open_file(&mut h, "/dev/shm/m606_obj", flags, 0o600).unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!(open_file(&mut h, "/dev/shm/m606_obj", flags, 0o600), Err(SyscallOutcome::err(Errno::Eexist)));

    // Negative truncate/ftruncate lengths return EINVAL, never ENOSPC.
    let neg = u64::from_ne_bytes((-1_i64).to_ne_bytes());
    let p_obj = h.alloc_cstr("/dev/shm/m606_obj");
    assert_eq!(h.call(|c| sys_ftruncate(c, fd1, neg)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.call(|c| sys_truncate(c, p_obj, neg)), SyscallOutcome::err(Errno::Einval));

    // Grow to 2 pages, map from two independent opens, verify live aliasing.
    assert_eq!(h.call(|c| sys_ftruncate(c, fd1, 2 * P)), SyscallOutcome::ok(0));
    let fd2 = open_file(&mut h, "/dev/shm/m606_obj", O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0)
        .unwrap_or_else(|e| panic!("{e:?}"));
    let m1 = ok_addr(h.call(|c| sys_mmap(c, 0, 2 * P, RW, MAP_SHARED, fd1, 0)));
    let m2 = ok_addr(h.call(|c| sys_mmap(c, 0, 2 * P, RW, MAP_SHARED, fd2, 0)));

    assert_eq!(h.mem.write_bytes(m1, b"HEAD-DATA"), Ok(()));
    assert_eq!(h.mem.write_bytes(m1.saturating_add(P), b"TAIL-PAGE"), Ok(()));
    assert_eq!(h.mem.read_bytes(m2, 9), Ok(b"HEAD-DATA".to_vec()));
    assert_eq!(h.mem.read_bytes(m2.saturating_add(P), 9), Ok(b"TAIL-PAGE".to_vec()));
    assert_eq!(pread_all(&mut h, fd2, P, 9), b"TAIL-PAGE");

    // shm_unlink removes the name while mappings and open descriptors remain coherent.
    assert_eq!(h.call(|c| sys_unlinkat(c, AT_FDCWD, p_obj, 0)), SyscallOutcome::ok(0));
    assert_eq!(open_file(&mut h, "/dev/shm/m606_obj", O_RDWR, 0), Err(SyscallOutcome::err(Errno::Enoent)));

    // Logical shrink from 2*P to 4 bytes: backing never shrinks (I10), truncated tail reads zeros.
    assert_eq!(h.call(|c| sys_ftruncate(c, fd1, 4)), SyscallOutcome::ok(0));
    assert_eq!(fstat_of(&mut h, fd2).size, 4);
    assert_eq!(pread_all(&mut h, fd2, 0, 32), b"HEAD");
    assert_eq!(h.mem.read_bytes(m2, 9), Ok(b"HEAD\0\0\0\0\0".to_vec()));
    assert_eq!(h.mem.read_bytes(m2.saturating_add(P), 9), Ok(vec![0; 9]));
    let backing_size = match h.kernel.active_proc().ok().and_then(|p| p.mm.vma_at(m1)).map(|v| &v.backing) {
        Some(VmaBacking::SharedObject { object, .. }) => object.size(),
        other => panic!("expected SharedObject, got {other:?}"),
    };
    assert_eq!(backing_size, 2 * P);

    // Re-growing back to 2*P keeps the tail zeroed.
    assert_eq!(h.call(|c| sys_ftruncate(c, fd1, 2 * P)), SyscallOutcome::ok(0));
    assert_eq!(pread_all(&mut h, fd2, 4, 8), vec![0; 8]);
    assert_eq!(pread_all(&mut h, fd2, P, 9), vec![0; 9]);

    // msync matrix on shared tmpfs mapping: valid flags succeed as no-op, invalid inputs rejected.
    assert_eq!(h.call(|c| sys_msync(c, m1, 2 * P, MS_SYNC)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_msync(c, m1, 2 * P, MS_ASYNC)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_msync(c, m1, 2 * P, MS_INVALIDATE)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_msync(c, m1, 2 * P, MS_SYNC | MS_INVALIDATE)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_msync(c, m1, 0, MS_SYNC)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_msync(c, m1.saturating_add(1), P, MS_SYNC)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.call(|c| sys_msync(c, m1, P, MS_ASYNC | MS_SYNC)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.call(|c| sys_msync(c, m1, P, 0x80)), SyscallOutcome::err(Errno::Einval));

    assert_eq!(h.call(|c| sys_munmap(c, m1, 2 * P)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_msync(c, m1, P, MS_SYNC)), SyscallOutcome::err(Errno::Enomem));
    assert_eq!(h.call(|c| sys_munmap(c, m2, 2 * P)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_close(c, fd1)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_close(c, fd2)), SyscallOutcome::ok(0));
    assert_eq!(h.kernel.shm.live_bytes(), 0);
    assert_eq!(h.kernel.budget.used(), base_used);
}

#[test]
fn memfd_create_validation_flags_proc_fd_reopen_and_shared_mapping() {
    let mut h = SyscallHarness::with_budget_config(
        16 << 20,
        OomPolicy::KillOs,
        DEFAULT_MAX_VMAS_PER_OS,
        true,
    );
    let base_used = h.kernel.budget.used();

    // Argument validation: NULL pointer, >249-byte name, unknown/conflicting flags, MFD_HUGETLB.
    assert_eq!(h.call(|c| sys_memfd_create(c, 0, 0)), SyscallOutcome::err(Errno::Efault));
    let too_long = h.alloc_cstr(&"a".repeat(250));
    assert_eq!(h.call(|c| sys_memfd_create(c, too_long, 0)), SyscallOutcome::err(Errno::Einval));
    let ok_name = h.alloc_cstr("ok");
    assert_eq!(h.call(|c| sys_memfd_create(c, ok_name, MFD_HUGETLB)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.call(|c| sys_memfd_create(c, ok_name, 0x100)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(
        h.call(|c| sys_memfd_create(c, ok_name, MFD_NOEXEC_SEAL | MFD_EXEC)),
        SyscallOutcome::err(Errno::Einval)
    );

    // Max-length (249), empty, and slash-containing names succeed.
    let max_name = h.alloc_cstr(&"x".repeat(249));
    let fd_max = ok_fd(h.call(|c| sys_memfd_create(c, max_name, 0)));
    assert_eq!(h.call(|c| sys_fcntl(c, fd_max, F_GETFD, 0)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_fcntl(c, fd_max, F_GETFL, 0)), SyscallOutcome::ok(i64::from(O_RDWR)));
    assert_eq!(h.call(|c| sys_close(c, fd_max)), SyscallOutcome::ok(0));

    let empty = h.alloc_cstr("");
    let fd_empty = ok_fd(h.call(|c| sys_memfd_create(c, empty, MFD_CLOEXEC)));
    assert_eq!(readlink_str(&mut h, &format!("/proc/self/fd/{fd_empty}")), "/memfd: (deleted)");
    assert_eq!(h.call(|c| sys_close(c, fd_empty)), SyscallOutcome::ok(0));

    let slash_name = h.alloc_cstr("sub/ring");
    let mfd = ok_fd(h.call(|c| sys_memfd_create(c, slash_name, MFD_CLOEXEC | MFD_ALLOW_SEALING)));
    assert_eq!(h.call(|c| sys_fcntl(c, mfd, F_GETFD, 0)), SyscallOutcome::ok(1));
    assert_eq!(readlink_str(&mut h, &format!("/proc/self/fd/{mfd}")), "/memfd:sub/ring (deleted)");
    let fdinfo = read_text(&mut h, &format!("/proc/self/fdinfo/{mfd}"));
    assert!(fdinfo.contains(&format!("mnt_id:\t{MEMFD_MOUNT_ID}")), "{fdinfo}");

    let st = fstat_of(&mut h, mfd);
    assert_eq!(st.mode, S_IFREG | 0o777);
    assert_eq!(st.nlink, 1);
    assert_eq!(st.size, 0);

    // Cannot hard-link a memfd onto rootfs.
    let empty_cstr = h.alloc_cstr("");
    let dst = h.alloc_cstr("/tmp/cant_link_memfd");
    assert_eq!(
        h.call(|c| sys_linkat(c, mfd, empty_cstr, AT_FDCWD, dst, AT_EMPTY_PATH)),
        SyscallOutcome::err(Errno::Exdev)
    );

    // Reopen via /proc/self/fd/<mfd> and verify shared-page coherence + logical shrink + msync.
    assert_eq!(pwrite_all(&mut h, mfd, 0, b"MEMFD-PAYLOAD"), SyscallOutcome::ok(13));
    let ro_fd = open_file(&mut h, &format!("/proc/self/fd/{mfd}"), O_RDONLY, 0)
        .unwrap_or_else(|e| panic!("reopen: {e:?}"));
    let m_rw = ok_addr(h.call(|c| sys_mmap(c, 0, P, RW, MAP_SHARED, mfd, 0)));
    let m_ro = ok_addr(h.call(|c| sys_mmap(c, 0, P, PROT_READ, MAP_SHARED, ro_fd, 0)));
    assert_eq!(h.mem.read_bytes(m_ro, 13), Ok(b"MEMFD-PAYLOAD".to_vec()));
    assert_eq!(h.mem.write_bytes(m_rw, b"UPDATED-BYTES"), Ok(()));
    assert_eq!(pread_all(&mut h, ro_fd, 0, 13), b"UPDATED-BYTES");
    assert_eq!(h.call(|c| sys_msync(c, m_rw, P, MS_SYNC)), SyscallOutcome::ok(0));

    assert_eq!(h.call(|c| sys_ftruncate(c, mfd, 7)), SyscallOutcome::ok(0));
    assert_eq!(fstat_of(&mut h, ro_fd).size, 7);
    assert_eq!(h.mem.read_bytes(m_ro, 13), Ok(b"UPDATED\0\0\0\0\0\0".to_vec()));

    assert_eq!(h.call(|c| sys_munmap(c, m_rw, P)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_munmap(c, m_ro, P)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_close(c, ro_fd)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_close(c, mfd)), SyscallOutcome::ok(0));
    assert_eq!(h.kernel.shm.live_bytes(), 0);
    assert_eq!(h.kernel.budget.used(), base_used);
}

#[test]
fn memfd_sealing_full_matrix_and_active_mapping_ebusy() {
    let mut h = SyscallHarness::with_budget_config(
        16 << 20,
        OomPolicy::KillOs,
        DEFAULT_MAX_VMAS_PER_OS,
        true,
    );
    let base_used = h.kernel.budget.used();

    // Regular files, pipes, and O_PATH descriptors reject F_GET_SEALS / F_ADD_SEALS.
    let reg = open_file(&mut h, "/tmp/reg_no_seal", O_CREAT | O_RDWR, 0o644).unwrap_or(-1);
    assert_eq!(h.call(|c| sys_fcntl(c, reg, F_GET_SEALS, 0)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.call(|c| sys_fcntl(c, reg, F_ADD_SEALS, u64::from(F_SEAL_SEAL))), SyscallOutcome::err(Errno::Einval));
    let opath = open_file(&mut h, "/tmp/reg_no_seal", O_PATH, 0).unwrap_or(-1);
    assert_eq!(h.call(|c| sys_fcntl(c, opath, F_GET_SEALS, 0)), SyscallOutcome::err(Errno::Ebadf));
    assert_eq!(h.call(|c| sys_close(c, opath)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_close(c, reg)), SyscallOutcome::ok(0));

    let fds_buf = h.alloc(8);
    assert_eq!(h.call(|c| sys_pipe2(c, fds_buf, 0)), SyscallOutcome::ok(0));
    let rpipe = h.mem.read_i32(fds_buf).unwrap_or(-1);
    let wpipe = h.mem.read_i32(fds_buf.saturating_add(4)).unwrap_or(-1);
    assert_eq!(h.call(|c| sys_fcntl(c, rpipe, F_GET_SEALS, 0)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.call(|c| sys_close(c, rpipe)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_close(c, wpipe)), SyscallOutcome::ok(0));

    // Without MFD_ALLOW_SEALING, F_SEAL_SEAL is already set and F_ADD_SEALS fails with EPERM.
    let n1 = h.alloc_cstr("noseal");
    let fd_ns = ok_fd(h.call(|c| sys_memfd_create(c, n1, 0)));
    assert_eq!(h.call(|c| sys_fcntl(c, fd_ns, F_GET_SEALS, 0)), SyscallOutcome::ok(i64::from(F_SEAL_SEAL)));
    assert_eq!(h.call(|c| sys_fcntl(c, fd_ns, F_ADD_SEALS, u64::from(F_SEAL_WRITE))), SyscallOutcome::err(Errno::Eperm));
    assert_eq!(h.call(|c| sys_close(c, fd_ns)), SyscallOutcome::ok(0));

    // MFD_NOEXEC_SEAL sets mode 0666 + F_SEAL_EXEC, blocking fchmod and execve(/proc/self/fd/N).
    let n2 = h.alloc_cstr("noexec");
    let fd_nx = ok_fd(h.call(|c| sys_memfd_create(c, n2, MFD_NOEXEC_SEAL | MFD_ALLOW_SEALING)));
    assert_eq!(fstat_of(&mut h, fd_nx).mode, S_IFREG | 0o666);
    assert_eq!(h.call(|c| sys_fcntl(c, fd_nx, F_GET_SEALS, 0)), SyscallOutcome::ok(i64::from(F_SEAL_EXEC)));
    assert_eq!(h.call(|c| sys_fchmod(c, fd_nx, 0o755)), SyscallOutcome::err(Errno::Eperm));
    let proc_nx = h.alloc_cstr(&format!("/proc/self/fd/{fd_nx}"));
    assert_eq!(h.call(|c| sys_execve(c, proc_nx, 0, 0)), SyscallOutcome::err(Errno::Eacces));
    assert_eq!(h.call(|c| sys_close(c, fd_nx)), SyscallOutcome::ok(0));

    // Full seal progression with MFD_ALLOW_SEALING.
    let n3 = h.alloc_cstr("sealed");
    let mfd = ok_fd(h.call(|c| sys_memfd_create(c, n3, MFD_ALLOW_SEALING)));
    assert_eq!(h.call(|c| sys_fcntl(c, mfd, F_GET_SEALS, 0)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_fcntl(c, mfd, F_ADD_SEALS, 0x8000)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(pwrite_all(&mut h, mfd, 0, b"0123456789"), SyscallOutcome::ok(10));

    // Read-only reopen cannot add seals (EPERM).
    let ro = open_file(&mut h, &format!("/proc/self/fd/{mfd}"), O_RDONLY, 0).unwrap_or(-1);
    assert_eq!(h.call(|c| sys_fcntl(c, ro, F_ADD_SEALS, u64::from(F_SEAL_SHRINK))), SyscallOutcome::err(Errno::Eperm));

    // F_SEAL_SHRINK blocks shrinking ftruncate and O_TRUNC reopen, allows growth.
    assert_eq!(h.call(|c| sys_fcntl(c, mfd, F_ADD_SEALS, u64::from(F_SEAL_SHRINK))), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_ftruncate(c, mfd, 5)), SyscallOutcome::err(Errno::Eperm));
    assert_eq!(
        open_file(&mut h, &format!("/proc/self/fd/{mfd}"), O_RDWR | O_TRUNC, 0),
        Err(SyscallOutcome::err(Errno::Eperm))
    );
    assert_eq!(h.call(|c| sys_ftruncate(c, mfd, 16)), SyscallOutcome::ok(0));

    // F_SEAL_GROW blocks growing ftruncate, fallocate, and writes past EOF, allows in-place write.
    assert_eq!(h.call(|c| sys_fcntl(c, mfd, F_ADD_SEALS, u64::from(F_SEAL_GROW))), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_ftruncate(c, mfd, 32)), SyscallOutcome::err(Errno::Eperm));
    assert_eq!(h.call(|c| sys_fallocate(c, mfd, 0, 0, 32)), SyscallOutcome::err(Errno::Eperm));
    assert_eq!(pwrite_all(&mut h, mfd, 14, b"ABCD"), SyscallOutcome::err(Errno::Eperm));
    assert_eq!(pwrite_all(&mut h, mfd, 10, b"ABCDEF"), SyscallOutcome::ok(6));

    // Active writable MAP_SHARED mapping (even PROT_READ from O_RDWR fd) blocks F_SEAL_WRITE with EBUSY.
    let map = ok_addr(h.call(|c| sys_mmap(c, 0, P, PROT_READ, MAP_SHARED, mfd, 0)));
    assert_eq!(h.call(|c| sys_fcntl(c, mfd, F_ADD_SEALS, u64::from(F_SEAL_WRITE))), SyscallOutcome::err(Errno::Ebusy));
    // F_SEAL_FUTURE_WRITE succeeds even with the active mapping, and blocks future write/writable mmap.
    assert_eq!(h.call(|c| sys_fcntl(c, mfd, F_ADD_SEALS, u64::from(F_SEAL_FUTURE_WRITE))), SyscallOutcome::ok(0));
    let wbuf = h.alloc_cstr("x");
    assert_eq!(h.call(|c| sys_write(c, mfd, wbuf, 1)), SyscallOutcome::err(Errno::Eperm));
    assert_eq!(h.call(|c| sys_mmap(c, 0, P, RW, MAP_SHARED, mfd, 0)), SyscallOutcome::err(Errno::Eperm));
    assert_eq!(h.call(|c| sys_munmap(c, map, P)), SyscallOutcome::ok(0));

    // Once unmapped, F_SEAL_WRITE succeeds; read-only shared mmap cannot mprotect(PROT_WRITE),
    // while MAP_PRIVATE | PROT_WRITE remains allowed.
    assert_eq!(h.call(|c| sys_fcntl(c, mfd, F_ADD_SEALS, u64::from(F_SEAL_WRITE))), SyscallOutcome::ok(0));
    let ro_map = ok_addr(h.call(|c| sys_mmap(c, 0, P, PROT_READ, MAP_SHARED, mfd, 0)));
    assert_eq!(h.call(|c| sys_mprotect(c, ro_map, P, RW)), SyscallOutcome::err(Errno::Eacces));
    let priv_map = ok_addr(h.call(|c| sys_mmap(c, 0, P, RW, MAP_PRIVATE, mfd, 0)));
    assert_eq!(h.mem.write_bytes(priv_map, b"COW!"), Ok(()));
    assert_eq!(pread_all(&mut h, mfd, 0, 4), b"0123");

    // F_SEAL_SEAL prevents any further F_ADD_SEALS (including 0).
    assert_eq!(h.call(|c| sys_fcntl(c, mfd, F_ADD_SEALS, u64::from(F_SEAL_SEAL))), SyscallOutcome::ok(0));
    assert_eq!(
        h.call(|c| sys_fcntl(c, mfd, F_GET_SEALS, 0)),
        SyscallOutcome::ok(i64::from(
            F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_FUTURE_WRITE
        ))
    );
    assert_eq!(h.call(|c| sys_fcntl(c, mfd, F_ADD_SEALS, 0)), SyscallOutcome::err(Errno::Eperm));

    assert_eq!(h.call(|c| sys_munmap(c, ro_map, P)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_munmap(c, priv_map, P)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_close(c, ro)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_close(c, mfd)), SyscallOutcome::ok(0));
    assert_eq!(h.kernel.shm.live_bytes(), 0);
    // `/tmp/reg_no_seal` is still there, and so are its inode and name.
    let left = h.kernel.vfs.tmpfs_metadata_bytes();
    assert_eq!(h.kernel.budget.used(), base_used.saturating_add(left));
}
