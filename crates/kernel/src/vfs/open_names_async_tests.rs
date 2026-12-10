//! On a Tokio runtime bind operations complete off the kernel lock; what they do to the name
//! of an open file still reaches the file's description when the syscall completes.

#![forbid(unsafe_code)]
#![allow(clippy::panic)]

use wasmos_abi::linux::{AT_FDCWD, MAP_SHARED, O_CREAT, O_RDWR, PROT_READ, PROT_WRITE};
use wasmos_abi::wire::KStat;

use super::MemHostFs;
use super::async_round2_tests::run_async_tid;
use crate::fd::OpenFileKind;
use crate::mem::{GuestMem, GuestMemExt};
use crate::syscall::SyscallHarness;
use crate::syscall::fs::{sys_fstat, sys_ftruncate, sys_openat, sys_renameat, sys_unlinkat};
use crate::syscall::io::sys_close;
use crate::syscall::mm::{sys_mmap, sys_munmap};
use crate::syscall::seam::SyscallOutcome;

fn fd_path(h: &SyscallHarness, fd: i32) -> Option<String> {
    let ofd = h.kernel.active_proc().ok()?.fds.get(&fd)?.ofd_id;
    let desc = h.kernel.open_files.get(&ofd)?;
    matches!(desc.kind, OpenFileKind::VfsFile { .. }).then(|| desc.proc_link(&h.kernel.vfs))
}

#[tokio::test]
async fn async_bind_rename_and_unlink_retarget_open_descriptions() {
    let host = MemHostFs::new();
    let mut h = SyscallHarness::new();
    h.kernel.vfs.add_bind_dir("/mnt", host.root(), false);
    let (a, b) = (h.alloc_cstr("/mnt/a"), h.alloc_cstr("/mnt/b"));

    let fd = match run_async_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, a, O_CREAT | O_RDWR, 0o644)).await {
        SyscallOutcome::Done(n) => i32::try_from(n).unwrap_or(-1),
        other => panic!("open: {other:?}"),
    };
    let out = run_async_tid(&mut h, 1, 1, |c| sys_renameat(c, AT_FDCWD, a, AT_FDCWD, b)).await;
    assert_eq!(out, SyscallOutcome::ok(0));
    assert_eq!(fd_path(&h, fd).as_deref(), Some("/mnt/b"));
    assert_eq!(host.list(""), ["b"]);

    assert_eq!(run_async_tid(&mut h, 1, 1, |c| sys_unlinkat(c, AT_FDCWD, b, 0)).await, SyscallOutcome::ok(0));
    assert_eq!(fd_path(&h, fd).as_deref(), Some("/mnt/b (deleted)"));
    assert!(host.list("").is_empty(), "{:?}", host.list(""));
    let st = h.alloc(128);
    assert_eq!(run_async_tid(&mut h, 1, 1, |c| sys_fstat(c, fd, st)).await, SyscallOutcome::ok(0));
    assert_eq!(h.mem.read_struct::<KStat>(st).map(|s| s.nlink), Ok(0));
}

/// A shared mapping that is a copy (this host gives no file to map) is written back to the
/// file it was made of: not to the file its name has gone to since, and also once the file
/// has no name and its descriptor is closed.
#[tokio::test]
async fn a_shared_mapping_is_written_back_to_its_own_file_whatever_its_name_does() {
    let host = MemHostFs::new();
    let mut h = SyscallHarness::new();
    assert!(h.mem.grow_pages(4).is_ok());
    h.kernel.vfs.add_bind_dir("/mnt", host.root(), false);
    let (a, b) = (h.alloc_cstr("/mnt/a"), h.alloc_cstr("/mnt/b"));
    let prot = PROT_READ | PROT_WRITE;

    for unlink in [false, true] {
        let fd = match run_async_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, a, O_CREAT | O_RDWR, 0o644)).await {
            SyscallOutcome::Done(n) => i32::try_from(n).unwrap_or(-1),
            other => panic!("open: {other:?}"),
        };
        assert_eq!(run_async_tid(&mut h, 1, 1, |c| sys_ftruncate(c, fd, 8)).await, SyscallOutcome::ok(0));
        let at = match run_async_tid(&mut h, 1, 1, |c| sys_mmap(c, 0, 8, prot, MAP_SHARED, fd, 0)).await {
            SyscallOutcome::Done(at) => u64::try_from(at).unwrap_or(0),
            other => panic!("mmap: {other:?}"),
        };
        assert_eq!(h.mem.write_bytes(at, b"mapped!!"), Ok(()));
        // The name goes to another file, or to none; a second file takes the old name.
        // (`keep` is a name the host has for the file, to read it by afterwards.)
        let moved = if unlink {
            assert_eq!(host.hard_link("a", "keep"), Ok(()));
            run_async_tid(&mut h, 1, 1, |c| sys_unlinkat(c, AT_FDCWD, a, 0)).await
        } else {
            run_async_tid(&mut h, 1, 1, |c| sys_renameat(c, AT_FDCWD, a, AT_FDCWD, b)).await
        };
        assert_eq!(moved, SyscallOutcome::ok(0));
        assert_eq!(host.write("a", b"another!"), Ok(()));
        // In the second round the descriptor is closed too: the mapping alone holds the file.
        if unlink {
            assert_eq!(h.call(|c| sys_close(c, fd)), SyscallOutcome::ok(0));
        }
        assert_eq!(run_async_tid(&mut h, 1, 1, |c| sys_munmap(c, at, 8)).await, SyscallOutcome::ok(0));

        assert_eq!(host.read("a"), Some(b"another!".to_vec()), "unlink={unlink}");
        let now_named = if unlink { "keep" } else { "b" };
        assert_eq!(host.read(now_named), Some(b"mapped!!".to_vec()), "unlink={unlink}");
        if !unlink {
            assert_eq!(h.call(|c| sys_close(c, fd)), SyscallOutcome::ok(0));
        }
        assert_eq!(host.remove_all("a"), Ok(()));
    }
}
