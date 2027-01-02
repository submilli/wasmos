//! Engine-free Linux syscall execution seam (`SyscallCtx`, `SyscallOutcome`, `SyscallHarness`,
//! ABI-driven dispatch table, and domain handlers).
//!
//! Upholds `docs/arch.md` §5.2 & Invariants I4–I6: no type of the engine's and zero fiber suspension
//! appear anywhere in `syscall/`. Every syscall handler is a synchronous function over
//! [`SyscallCtx`] that can be unit-tested directly against [`SyscallHarness`] (`VecGuestMem` +
//! `FakeClock` + `DeterministicEntropy`).

#![forbid(unsafe_code)]

pub mod clone3;
pub mod copy;
pub mod dispatch;
pub mod dso_preload;
pub mod fs;
pub mod fs_async;
pub mod harness;
pub mod inotify;
pub mod io;
pub mod ipc;
pub mod ipc_msg;
pub mod ipc_sem;
pub mod ipc_shm;
pub mod memfd;
pub mod mm;
mod mm_limits;
pub mod net;
pub mod pidfd;
pub mod poll;
pub mod prctl;
pub mod process;
pub mod seam;
pub mod signal;
pub mod small_pages;
pub mod signal_ext;
mod spawn_actions;
pub mod spawn_async;
pub mod sync;
pub mod sysinfo;
pub mod time_sys;
pub mod timerfd;
pub mod timers;
pub mod unshare;

#[cfg(test)]
mod clone_tests;
#[cfg(test)]
mod console_tests;
#[cfg(test)]
mod copy_tests;
#[cfg(test)]
mod cputime_tests;
#[cfg(test)]
mod dlopen_name_tests;
#[cfg(test)]
mod fdinfo_tests;
#[cfg(test)]
mod inotify_tests;
#[cfg(test)]
mod inotify_vfs_tests;
#[cfg(test)]
mod fs_bind_mode_tests;
#[cfg(test)]
mod openat2_tests;
#[cfg(test)]
mod pidfd_tests;
#[cfg(test)]
mod fork_fb_tests;
#[cfg(test)]
mod fork_refusal_tests;
#[cfg(test)]
mod prctl_tests;
#[cfg(test)]
mod sysinfo_tests;
#[cfg(test)]
mod pty_session_tests;
#[cfg(test)]
mod pty_tests;
#[cfg(test)]
mod rlimit_tests;
#[cfg(test)]
mod kill_group_tests;
#[cfg(test)]
mod ipc_msg_sem_tests;
#[cfg(test)]
mod ipc_shm_tests;
#[cfg(test)]
mod memfd_shm_tests;
#[cfg(test)]
mod signal_complete_tests;
#[cfg(test)]
mod thread_exit_tests;
#[cfg(test)]
mod thread_limits_tests;
#[cfg(test)]
mod timers_tests;
#[cfg(test)]
mod unshare_tests;
#[cfg(test)]
mod vfs_inodes_tests;

pub use self::dispatch::{SyscallHandler, lookup_import_handler, lookup_nr_handler, resolve_syscall};
pub use self::harness::SyscallHarness;
pub use self::seam::{SyscallBlockState, SyscallControl, SyscallCtx, SyscallOutcome};

use wasmos_abi::Errno;

use crate::fd::{OpenFileKind, VfsFileTarget};
use crate::state::KernelState;
use crate::vfs::ProcView;

/// Extracts a 32-bit signed scalar argument from sign-extended `u64` raw syscall args.
#[must_use]
pub fn arg_i32(args: &[u64], idx: usize) -> i32 {
    let raw = args.get(idx).copied().unwrap_or(0) & 0xffff_ffff;
    let low = u32::try_from(raw).unwrap_or(0);
    i32::from_ne_bytes(low.to_ne_bytes())
}

/// Extracts a 64-bit unsigned scalar argument from raw syscall args.
#[must_use]
pub fn arg_u64(args: &[u64], idx: usize) -> u64 {
    args.get(idx).copied().unwrap_or(0)
}

/// Extracts a 64-bit signed scalar argument from raw syscall args.
#[must_use]
pub fn arg_i64(args: &[u64], idx: usize) -> i64 {
    i64::from_ne_bytes(arg_u64(args, idx).to_ne_bytes())
}

/// Resolves `dirfd` (`AT_FDCWD` or an open `VfsFile` directory descriptor) to its live base path.
pub fn resolve_dirfd_base(kernel: &KernelState, dirfd: i32) -> Result<String, Errno> {
    if dirfd == wasmos_abi::linux::AT_FDCWD {
        return Ok(kernel.active_proc()?.cwd.clone());
    }
    let fds = kernel.active_fds()?;
    let entry = fds.get(&dirfd).ok_or(Errno::Ebadf)?;
    let ofd = kernel.open_files.get(&entry.ofd_id).ok_or(Errno::Ebadf)?;
    match &ofd.kind {
        OpenFileKind::VfsFile {
            target: VfsFileTarget::Inode { ino, dentry },
            ..
        } => {
            if !kernel.vfs.inode_is_dir(*ino) {
                return Err(Errno::Enotdir);
            }
            kernel.vfs.dentry_live_path(*dentry).ok_or(Errno::Enoent)
        }
        OpenFileKind::VfsFile {
            target: VfsFileTarget::Path(path),
            ..
        } => Ok(path.clone()),
        _ => Err(Errno::Enotdir),
    }
}

/// Reads a guest path C-string and resolves it relative to `dirfd` inside `Vfs`.
pub fn resolve_at(
    ctx: &SyscallCtx<'_>,
    dirfd: i32,
    path_ptr: u64,
    follow_final_symlink: bool,
) -> Result<(String, ProcView), Errno> {
    let raw_path = ctx.mem.read_cstr(path_ptr)?;
    if raw_path.is_empty() {
        return Err(Errno::Enoent);
    }
    let base_dir = if raw_path.starts_with('/') {
        "/".to_string()
    } else {
        resolve_dirfd_base(ctx.kernel, dirfd)?
    };
    let view = ctx.kernel.build_proc_view();
    let norm = ctx
        .kernel
        .vfs
        .resolve_path(&base_dir, &raw_path, follow_final_symlink, &view)?;
    Ok((norm, view))
}
