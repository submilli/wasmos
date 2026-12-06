//! Regression tests for Round 4 findings:
//! 1. R4-H1: Nested bind-mount host symlink sandbox escape (`sub/../../etc/secret`) rejected with `EACCES` (`PathSeg` ceiling).
//! 2. R4-H2: Multi-chunk `sys_munmap` extracts `SharedMmap`s up front and trims on racing `MAP_FIXED` without deleting new mappings.
//! 3. R4-M1: Blocking FIFO `openat` preserves `reserved_fds` across `block_on_wq` (`dup3` -> `EBUSY`) and cleans up pipe refcounts on error.
//! 4. R4-H3: `sys_dlopen` and `sys_spawn_async` preload bind-backed `dylink.0` shared objects via `SyscallOutcome::Block`.

#![forbid(unsafe_code)]
#![allow(clippy::panic)]

use std::path::PathBuf;
use std::sync::Arc;

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    AT_FDCWD, MAP_FIXED, MAP_SHARED, O_NONBLOCK, O_RDONLY, O_RDWR, O_WRONLY, PROT_READ, PROT_WRITE,
    RTLD_NOW, S_IFIFO,
};

use super::async_round2_tests::{Round2MockFs, add_sibling_thread, finish_tid, run_async_tid, step_tid};
use super::{BaseImage, Vfs};
use crate::dylink::WASM_SYM_UNDEFINED;
use crate::mem::GuestMem;
use crate::syscall::SyscallHarness;
use crate::syscall::fs::{sys_mknodat, sys_openat, sys_unlinkat};
use crate::syscall::io::{sys_close, sys_dup, sys_dup3};
use crate::syscall::mm::{sys_mmap, sys_munmap};
use crate::syscall::process::sys_dlopen;
use crate::syscall::seam::{SyscallControl, SyscallOutcome, begin_syscall};

#[tokio::test]
async fn nested_bind_mount_host_symlink_cannot_escape_originating_mount_ceiling() {
    let mock = Round2MockFs::new();
    mock.put_file("/host/outer/allowed.txt", b"ALLOWED");
    mock.put_file("/host/inner/leaf.txt", b"LEAF");
    if let Ok(mut d) = mock.dirs.lock() {
        d.insert(PathBuf::from("/host/outer"));
        d.insert(PathBuf::from("/host/outer/sub"));
        d.insert(PathBuf::from("/host/inner"));
    }
    if let Ok(mut s) = mock.symlinks.lock() {
        // R4-H1 exploit: starts in `/mnt`, enters `/mnt/sub`, then ascends TWICE (`..` -> `/mnt`, `..` -> `/`)!
        s.insert(
            PathBuf::from("/host/outer/evil"),
            PathBuf::from("sub/../../etc/secret"),
        );
        // Valid bounce: starts in `/mnt`, enters `/mnt/sub`, ascends ONCE back to `/mnt/allowed.txt`.
        s.insert(
            PathBuf::from("/host/outer/ok_bounce"),
            PathBuf::from("sub/../allowed.txt"),
        );
        // Tightening chain: outer `s1 -> sub/s2` where inner `s2 -> ../allowed.txt` tries to escape `/mnt/sub`!
        s.insert(PathBuf::from("/host/outer/s1"), PathBuf::from("sub/s2"));
        s.insert(
            PathBuf::from("/host/inner/s2"),
            PathBuf::from("../allowed.txt"),
        );
    }

    let mut base = BaseImage::new();
    base.insert_file("/etc/secret", 0o600, b"TOP_SECRET".to_vec());

    let mut h = SyscallHarness::new();
    let budget = Arc::clone(&h.kernel.budget);
    h.kernel.vfs = Vfs::with_host_fs(&base, budget, mock);
    h.kernel
        .vfs
        .add_bind_mount("/mnt", PathBuf::from("/host/outer"), true);
    h.kernel
        .vfs
        .add_bind_mount("/mnt/sub", PathBuf::from("/host/inner"), true);

    let view = h.kernel.build_proc_view();
    assert_eq!(
        h.kernel.vfs.resolve_path("/", "/mnt/evil", true, &view),
        Err(Errno::Eacces)
    );
    assert_eq!(
        h.kernel.vfs.resolve_path("/", "/mnt/s1", true, &view),
        Err(Errno::Eacces)
    );
    assert_eq!(
        h.kernel.vfs.resolve_path("/", "/mnt/ok_bounce", true, &view),
        Ok("/mnt/allowed.txt".to_string())
    );

    let evil_p = h.alloc_cstr("/mnt/evil");
    let s1_p = h.alloc_cstr("/mnt/s1");
    let ok_p = h.alloc_cstr("/mnt/ok_bounce");
    assert_eq!(
        run_async_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, evil_p, O_RDONLY, 0)).await,
        SyscallOutcome::err(Errno::Eacces)
    );
    assert_eq!(
        run_async_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, s1_p, O_RDONLY, 0)).await,
        SyscallOutcome::err(Errno::Eacces)
    );
    let SyscallOutcome::Done(fd) =
        run_async_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, ok_p, O_RDONLY, 0)).await
    else {
        panic!("expected ok_bounce openat");
    };
    assert!(fd >= 3);
}

#[tokio::test]
async fn multichunk_munmap_extracts_shared_mmaps_and_trims_on_racing_map_fixed() {
    let mock = Round2MockFs::new();
    mock.put_file("/host/a.bin", &vec![0x11_u8; 131_072]);
    mock.put_file("/host/b.bin", &vec![0x22_u8; 65_536]);

    let mut h = SyscallHarness::new();
    add_sibling_thread(&mut h, 2);
    assert!(h.mem.grow_pages(8).is_ok());
    let budget = Arc::clone(&h.kernel.budget);
    h.kernel.vfs = Vfs::with_host_fs(&BaseImage::new(), Arc::clone(&budget), mock.clone());
    h.kernel
        .vfs
        .add_bind_mount("/mnt", PathBuf::from("/host"), false);

    let pa = h.alloc_cstr("/mnt/a.bin");
    let pb = h.alloc_cstr("/mnt/b.bin");
    let SyscallOutcome::Done(fda_i64) =
        run_async_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, pa, O_RDWR, 0)).await
    else {
        panic!("open a.bin");
    };
    let SyscallOutcome::Done(fdb_i64) =
        run_async_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, pb, O_RDWR, 0)).await
    else {
        panic!("open b.bin");
    };
    let (fda, fdb) = (
        i32::try_from(fda_i64).unwrap_or(-1),
        i32::try_from(fdb_i64).unwrap_or(-1),
    );

    let SyscallOutcome::Done(addr_i64) = run_async_tid(&mut h, 1, 1, |c| {
        sys_mmap(c, 0, 131_072, PROT_READ | PROT_WRITE, MAP_SHARED, fda, 0)
    })
    .await
    else {
        panic!("mmap a.bin");
    };
    let base = u64::try_from(addr_i64).unwrap_or(0);
    let second_page = base.saturating_add(65_536);
    assert_eq!(h.mem.write_bytes(base, &vec![0xAA_u8; 65_536]), Ok(()));
    assert_eq!(h.mem.write_bytes(second_page, &vec![0xCC_u8; 65_536]), Ok(()));

    // Exhaust budget headroom so `sys_munmap` flushes in 64 KiB fallback chunks (2 chunks total).
    let held = budget
        .try_reserve(budget.limit().saturating_sub(budget.used()))
        .unwrap_or_else(|_| panic!("exhaust budget"));

    begin_syscall(&mut h.kernel, 1);
    assert_eq!(
        step_tid(&mut h, 1, 1, |c| sys_munmap(c, base, 131_072)),
        SyscallOutcome::Block
    );
    // R4-H2(a): `p.mm` must ALREADY have no shared file mmaps so any concurrent `fork()` cannot inherit it!
    assert!(
        h.kernel
            .processes
            .get(&1)
            .is_some_and(|p| !p.mm.has_shared_file_mmaps()),
        "in-flight munmap must remove MAP_SHARED VMA from p.mm on initial entry"
    );

    // Release budget so sibling tid=2 can `MAP_FIXED` `/mnt/b.bin` over `second_page` and write `0xBB`.
    drop(held);
    let fixed_out = run_async_tid(&mut h, 1, 2, |c| {
        sys_mmap(
            c,
            second_page,
            65_536,
            PROT_READ | PROT_WRITE,
            MAP_SHARED | MAP_FIXED,
            fdb,
            0,
        )
    })
    .await;
    assert_eq!(fixed_out, SyscallOutcome::ok(i64::try_from(second_page).unwrap_or(0)));
    assert_eq!(h.mem.write_bytes(second_page, &vec![0xBB_u8; 65_536]), Ok(()));

    // Resume and complete tid=1's `sys_munmap`:
    assert_eq!(
        finish_tid(&mut h, 1, 1, |c| sys_munmap(c, base, 131_072)).await,
        SyscallOutcome::ok(0)
    );

    // R4-H2(b): tid=2's `SharedMmap` for `/mnt/b.bin` must STILL exist, and `/mnt/a.bin`'s second
    // 64 KiB must NOT have been overwritten with tid=2's `0xBB` bytes!
    let b_still_mapped = h
        .kernel
        .processes
        .get(&1)
        .and_then(|p| p.mm.vma_at(second_page))
        .is_some_and(|v| {
            v.sharing == crate::mm::VmaSharing::Shared
                && matches!(
                    &v.backing,
                    crate::mm::VmaBacking::File { path, valid_len, .. }
                        if path == "/mnt/b.bin" && *valid_len == 65_536
                )
        });
    assert!(b_still_mapped, "racing MAP_FIXED SharedMmap must survive sibling munmap");
    let a_bytes = mock.get_file("/host/a.bin").unwrap_or_default();
    assert_eq!(a_bytes.get(..65_536), Some(vec![0xAA_u8; 65_536].as_slice()));
    assert_eq!(a_bytes.get(65_536..131_072), Some(vec![0x11_u8; 65_536].as_slice()));
}

#[test]
fn blocking_fifo_openat_preserves_reserved_fd_and_error_releases_pipe_budget() {
    let mut h = SyscallHarness::new();
    add_sibling_thread(&mut h, 2);
    let fifo_p = h.alloc_cstr("/tmp/r4_fifo");
    let mode = i32::try_from(S_IFIFO | 0o600).unwrap_or(0);
    assert_eq!(
        step_tid(&mut h, 1, 1, |c| sys_mknodat(c, AT_FDCWD, fifo_p, mode, 0)),
        SyscallOutcome::ok(0)
    );

    // 1. tid=1 blocks in `FifoOpen` (`openat` reserved fd=3): `block_on_wq` must NOT clear fd=3!
    begin_syscall(&mut h.kernel, 1);
    assert_eq!(
        step_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, fifo_p, O_RDONLY, 0)),
        SyscallOutcome::Block
    );
    assert_eq!(
        step_tid(&mut h, 1, 2, |c| sys_dup3(c, 0, 3, 0)),
        SyscallOutcome::err(Errno::Ebusy)
    );
    assert_eq!(
        step_tid(&mut h, 1, 2, |c| sys_dup(c, 0, 0, false)),
        SyscallOutcome::ok(4)
    );

    // Peer writer opens on tid=2 (gets fd=5), waking tid=1 which completes with reserved fd=3!
    assert_eq!(
        step_tid(&mut h, 1, 2, |c| {
            sys_openat(c, AT_FDCWD, fifo_p, O_WRONLY | O_NONBLOCK, 0)
        }),
        SyscallOutcome::ok(5)
    );
    let _ = h.kernel.wake_thread(1);
    assert_eq!(
        step_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, fifo_p, O_RDONLY, 0)),
        SyscallOutcome::ok(3)
    );
    for fd in [3, 4, 5] {
        assert_eq!(step_tid(&mut h, 1, 1, |c| sys_close(c, fd)), SyscallOutcome::ok(0));
    }

    // 2. Clear reserved_fd mid-wait and drop RLIMIT_NOFILE to 0 after unlinking FIFO: `EMFILE` in
    //    `finish_fifo_open` must release `pipe.readers` and free the 64 KiB pipe budget!
    begin_syscall(&mut h.kernel, 1);
    assert_eq!(
        step_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, fifo_p, O_RDONLY, 0)),
        SyscallOutcome::Block
    );
    let _ = h.kernel.fs_async.take_reserved_fd(1);
    if let Some(pipe) = h.kernel.pipes.values_mut().next() {
        pipe.w_counter = pipe.w_counter.saturating_add(1);
    }
    assert_eq!(
        step_tid(&mut h, 1, 2, |c| sys_unlinkat(c, AT_FDCWD, fifo_p, 0)),
        SyscallOutcome::ok(0)
    );
    h.kernel.gc_dropped_fifos();
    if let Some(p) = h.kernel.processes.get_mut(&1) {
        p.rlimits = p.rlimits.with(wasmos_abi::linux::RLIMIT_NOFILE, (0, 0));
    }
    let _ = h.kernel.wake_thread(1);
    assert_eq!(
        step_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, fifo_p, O_RDONLY, 0)),
        SyscallOutcome::err(Errno::Emfile)
    );
    assert!(h.kernel.pipes.is_empty(), "unlinked FIFO must be freed on EMFILE");
    assert_eq!(h.kernel.budget.used(), 0, "64 KiB FIFO budget must not leak");
}

fn minimal_dylink_so() -> Vec<u8> {
    let mut sec = Vec::new();
    sec.push(8);
    sec.extend_from_slice(b"dylink.0");
    sec.extend_from_slice(&[1, 4, 16, 4, 0, 0]);
    let _ = WASM_SYM_UNDEFINED;
    let mut wasm = b"\0asm\x01\0\0\0".to_vec();
    wasm.push(0);
    wasm.push(u8::try_from(sec.len()).unwrap_or(0));
    wasm.extend_from_slice(&sec);
    wasm
}

#[tokio::test]
async fn sys_dlopen_preloads_bind_dso_via_syscall_block_before_emitting_control() {
    let mock = Round2MockFs::new();
    let so_bytes = minimal_dylink_so();
    mock.put_file("/host/libplug.so", &so_bytes);

    let mut h = SyscallHarness::new();
    let budget = Arc::clone(&h.kernel.budget);
    h.kernel.vfs = Vfs::with_host_fs(&BaseImage::new(), budget, mock);
    h.kernel
        .vfs
        .add_bind_mount("/mnt", PathBuf::from("/host"), true);
    if let Some(p) = h.kernel.processes.get_mut(&1) {
        p.is_dynamic = true;
    }

    let path_ptr = h.alloc_cstr("/mnt/libplug.so");
    begin_syscall(&mut h.kernel, 1);
    assert_eq!(
        step_tid(&mut h, 1, 1, |c| sys_dlopen(c, path_ptr, RTLD_NOW, 0, 0, 0, 0)),
        SyscallOutcome::Block,
        "sys_dlopen on bind mount must yield SyscallOutcome::Block to preload off-vCPU"
    );
    // Overwrite guest memory before wakeup to prove `path_ptr` is snapshotted once (no TOCTOU).
    let _ = h.mem.put_cstr(path_ptr, "/mnt/nonexistent.so");
    let out = finish_tid(&mut h, 1, 1, |c| sys_dlopen(c, path_ptr, RTLD_NOW, 0, 0, 0, 0)).await;
    let SyscallOutcome::Control(SyscallControl::Dlopen(req)) = out else {
        panic!("expected SyscallControl::Dlopen, got {out:?}");
    };
    let cached = req
        .preloaded_dsos
        .get(&("/".to_string(), "/mnt/libplug.so".to_string()));
    assert!(
        matches!(cached, Some(Ok(hit)) if hit.norm_path == "/mnt/libplug.so" && hit.bytes.as_ref() == so_bytes.as_slice()),
        "DlopenRequest must carry preloaded DSO bytes"
    );
}
