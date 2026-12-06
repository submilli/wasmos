//! `renameat` and `renameat2` (`RENAME_NOREPLACE`, `RENAME_EXCHANGE`).

#![forbid(unsafe_code)]

use wasmos_abi::Errno;
use wasmos_abi::linux::{RENAME_EXCHANGE, RENAME_NOREPLACE, RENAME_WHITEOUT};

use super::super::fs_async::{dispatch_two_path_at, plan_at_initial};
use super::super::seam::{SyscallCtx, SyscallOutcome};
use crate::state::KernelState;
use crate::vfs::{BindTable, RenameMode, S_IFDIR, S_IFMT};

/// The mode `renameat2` `flags` ask for. An unknown bit, or `RENAME_EXCHANGE` with
/// `RENAME_NOREPLACE` or `RENAME_WHITEOUT`, is `EINVAL`, as Linux checks before resolving
/// either path. `RENAME_WHITEOUT` alone is `EINVAL` too: no filesystem here has whiteouts,
/// and Linux gives `EINVAL` for a filesystem that does not support the flag.
fn rename_mode(flags: u32) -> Result<RenameMode, Errno> {
    if flags & !(RENAME_NOREPLACE | RENAME_EXCHANGE | RENAME_WHITEOUT) != 0 {
        return Err(Errno::Einval);
    }
    if flags & RENAME_EXCHANGE != 0 && flags & (RENAME_NOREPLACE | RENAME_WHITEOUT) != 0 {
        return Err(Errno::Einval);
    }
    if flags & RENAME_WHITEOUT != 0 {
        return Err(Errno::Einval);
    }
    Ok(if flags & RENAME_EXCHANGE != 0 {
        RenameMode::Exchange
    } else if flags & RENAME_NOREPLACE != 0 {
        RenameMode::NoReplace
    } else {
        RenameMode::Replace
    })
}

pub fn sys_renameat(
    ctx: &mut SyscallCtx<'_>,
    olddirfd: i32,
    old_ptr: u64,
    newdirfd: i32,
    new_ptr: u64,
) -> SyscallOutcome {
    sys_renameat2(ctx, olddirfd, old_ptr, newdirfd, new_ptr, 0)
}

pub fn sys_renameat2(
    ctx: &mut SyscallCtx<'_>,
    olddirfd: i32,
    old_ptr: u64,
    newdirfd: i32,
    new_ptr: u64,
    flags: i32,
) -> SyscallOutcome {
    let mode = match rename_mode(u32::from_ne_bytes(flags.to_ne_bytes())) {
        Ok(m) => m,
        Err(e) => return SyscallOutcome::err(e),
    };
    let open = ctx.kernel.open_bind_paths();
    let exchange = mode == RenameMode::Exchange;
    // A bind rename says whether it moved a directory only when inotify will ask.
    let watching = ctx.kernel.inotify.has_watches();
    dispatch_two_path_at(
        ctx,
        true,
        (
            |c: &mut SyscallCtx<'_>| plan_at_initial(c, olddirfd, old_ptr, false).map(|(p, _)| p),
            |c: &mut SyscallCtx<'_>| plan_at_initial(c, newdirfd, new_ptr, false).map(|(p, _)| p),
        ),
        (
            move |binds: &BindTable, o: &str, n: &str| {
                binds.rename_with_mode(o, n, mode, &open)?;
                Ok(watching && binds.stat_path(n).is_ok_and(|st| st.mode & S_IFMT == S_IFDIR))
            },
            move |k: &mut KernelState, o: &str, n: &str, dir| k.fsn_renamed((o, n), exchange, None, dir),
        ),
        move |c, o, n| {
            let keep_target = o != n && c.kernel.vfs_path_is_open(n);
            let replaced = c.kernel.fsn_capture(n);
            let renamed = c.kernel.vfs.rename_mode(o, n, mode, keep_target)?;
            if renamed.moved {
                c.kernel.fsn_renamed((o, n), exchange, replaced, false);
            }
            if let Some(hidden) = renamed.hidden {
                c.kernel.retarget_vfs_paths(n, &hidden);
            }
            if renamed.moved && mode == RenameMode::Exchange {
                c.kernel.swap_vfs_paths(o, n);
            } else if renamed.moved {
                c.kernel.retarget_vfs_paths(o, n);
            }
            c.kernel.gc_dropped_fifos();
            Ok(0)
        },
    )
}
