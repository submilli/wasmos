//! `prctl(2)`: the child subreaper attribute and the instruction set of generated code;
//! every other option succeeds and does nothing.

#![forbid(unsafe_code)]

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    EM_AARCH64, PR_GET_CHILD_SUBREAPER, PR_GET_DYNCODE_ARCH, PR_SET_CHILD_SUBREAPER,
    PR_SET_DYNCODE_ARCH,
};

use super::seam::{SyscallCtx, SyscallOutcome};

/// `SYS_prctl(option, arg2, ...)`.
///
/// `PR_SET_CHILD_SUBREAPER` marks the calling process (all its threads) as a subreaper when
/// `arg2` is non-zero and clears the mark when it is zero; `PR_GET_CHILD_SUBREAPER` stores the
/// mark as an `int` at `arg2`.
///
/// `PR_SET_DYNCODE_ARCH` accepts only `EM_AARCH64` (anything else is `EINVAL`);
/// `PR_GET_DYNCODE_ARCH` always returns `EM_AARCH64` (`docs/abi.md` §12).
///
/// Other options return 0 without effect, as before this handler.
pub fn sys_prctl(ctx: &mut SyscallCtx<'_>, option: i32, arg2: u64) -> SyscallOutcome {
    match option {
        PR_SET_CHILD_SUBREAPER => ctx
            .kernel
            .active_proc_mut()
            .map(|p| {
                p.child_subreaper = arg2 != 0;
                0
            })
            .into(),
        PR_GET_CHILD_SUBREAPER => {
            let res = (|| -> Result<i64, Errno> {
                let flag = ctx.kernel.active_proc()?.child_subreaper;
                ctx.mem.write_u32(arg2, u32::from(flag))?;
                Ok(0)
            })();
            res.into()
        }
        PR_SET_DYNCODE_ARCH => {
            if arg2 == EM_AARCH64 {
                SyscallOutcome::ok(0)
            } else {
                SyscallOutcome::err(Errno::Einval)
            }
        }
        PR_GET_DYNCODE_ARCH => SyscallOutcome::ok(i64::try_from(EM_AARCH64).unwrap_or(0)),
        _ => SyscallOutcome::ok(0),
    }
}
