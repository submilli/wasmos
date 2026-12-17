//! `unshare(2)` syscall handler (`docs/abi.md` §5.4).

#![forbid(unsafe_code)]

use wasmos_abi::Errno;
use wasmos_abi::linux::CLONE_FILES;

use super::seam::{SyscallCtx, SyscallOutcome};

/// `SYS_unshare(flags)`: `0` is a no-op and `CLONE_FILES` gives the calling thread its own copy
/// of its descriptor table when another thread shares it; any other flag is `EINVAL`.
pub fn sys_unshare(ctx: &mut SyscallCtx<'_>, flags: u64) -> SyscallOutcome {
    if (flags & !CLONE_FILES) != 0 {
        return SyscallOutcome::err(Errno::Einval);
    }
    if (flags & CLONE_FILES) == 0 {
        return SyscallOutcome::ok(0);
    }
    match ctx.kernel.unshare_thread_files(ctx.tid) {
        Ok(()) => SyscallOutcome::ok(0),
        Err(e) => SyscallOutcome::err(e),
    }
}
