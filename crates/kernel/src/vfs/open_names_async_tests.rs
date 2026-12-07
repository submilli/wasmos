//! On a Tokio runtime bind operations complete off the kernel lock; the moves they make to open
//! files still reach the files' descriptions when the syscall completes.

#![forbid(unsafe_code)]
#![allow(clippy::panic)]

use wasmos_abi::linux::{AT_FDCWD, O_CREAT, O_RDWR};
use wasmos_abi::wire::KStat;

use super::async_round2_tests::run_async_tid;
use crate::fd::OpenFileKind;
use crate::mem::GuestMemExt;
use crate::syscall::SyscallHarness;
use crate::syscall::fs::{sys_fstat, sys_openat, sys_renameat, sys_unlinkat};
use crate::syscall::seam::SyscallOutcome;

fn fd_path(h: &SyscallHarness, fd: i32) -> Option<String> {
    let ofd = h.kernel.active_proc().ok()?.fds.get(&fd)?.ofd_id;
    match &h.kernel.open_files.get(&ofd)?.kind {
        kind @ OpenFileKind::VfsFile { .. } => Some(kind.proc_link(&h.kernel.vfs)),
        _ => None,
    }
}

#[tokio::test]
async fn async_bind_rename_and_unlink_retarget_open_descriptions() {
    let dir = std::env::temp_dir().join(format!("wasmos-open-names-async-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(std::fs::create_dir_all(&dir).is_ok());
    let mut h = SyscallHarness::new();
    h.kernel.vfs.add_bind_mount("/mnt", dir.clone(), false);
    let (a, b) = (h.alloc_cstr("/mnt/a"), h.alloc_cstr("/mnt/b"));

    let fd = match run_async_tid(&mut h, 1, 1, |c| sys_openat(c, AT_FDCWD, a, O_CREAT | O_RDWR, 0o644)).await {
        SyscallOutcome::Done(n) => i32::try_from(n).unwrap_or(-1),
        other => panic!("open: {other:?}"),
    };
    let out = run_async_tid(&mut h, 1, 1, |c| sys_renameat(c, AT_FDCWD, a, AT_FDCWD, b)).await;
    assert_eq!(out, SyscallOutcome::ok(0));
    assert_eq!(fd_path(&h, fd).as_deref(), Some("/mnt/b"));

    assert_eq!(run_async_tid(&mut h, 1, 1, |c| sys_unlinkat(c, AT_FDCWD, b, 0)).await, SyscallOutcome::ok(0));
    let hidden = fd_path(&h, fd).unwrap_or_default();
    assert!(hidden.starts_with("/mnt/.wasmos-unlinked-"), "{hidden}");
    let st = h.alloc(128);
    assert_eq!(run_async_tid(&mut h, 1, 1, |c| sys_fstat(c, fd, st)).await, SyscallOutcome::ok(0));
    assert_eq!(h.mem.read_struct::<KStat>(st).map(|s| s.nlink), Ok(0));
    let _ = std::fs::remove_dir_all(&dir);
}
