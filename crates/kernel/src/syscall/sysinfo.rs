//! What a guest asks about the system it runs on: `uname`, `sethostname`, `setdomainname` and
//! `sysinfo` (`docs/arch.md` §12.7). Each answers from the OS's configuration, the same values
//! `/proc` and `/sys/fs/cgroup` show.

#![forbid(unsafe_code)]

use wasmos_abi::Errno;
use wasmos_abi::wire::SysInfo;

use super::seam::{SyscallCtx, SyscallOutcome};
use crate::uts::{NAME_MAX, machine_from_env};

/// `uname(buf)`.
pub fn sys_uname(ctx: &mut SyscallCtx<'_>, buf_ptr: u64) -> SyscallOutcome {
    let env_override = ctx
        .kernel
        .processes
        .get(&ctx.pid)
        .and_then(|p| machine_from_env(&p.env));
    let uts = ctx.kernel.uts.utsname_for(env_override);
    ctx.write_struct(buf_ptr, &uts).map(|()| 0).into()
}

/// `sethostname(name, len)`. Every process is root, and the OS is its own UTS namespace, so the
/// call is allowed and changes the name of this OS only.
pub fn sys_sethostname(ctx: &mut SyscallCtx<'_>, name_ptr: u64, len: i32) -> SyscallOutcome {
    read_name(ctx, name_ptr, len).and_then(|name| ctx.kernel.uts.set_hostname(&name)).map(|()| 0).into()
}

/// `setdomainname(name, len)`, as [`sys_sethostname`].
pub fn sys_setdomainname(ctx: &mut SyscallCtx<'_>, name_ptr: u64, len: i32) -> SyscallOutcome {
    read_name(ctx, name_ptr, len).and_then(|name| ctx.kernel.uts.set_domainname(&name)).map(|()| 0).into()
}

/// The `len` bytes at `name_ptr`: `EINVAL` for a length below 0 or above [`NAME_MAX`], checked
/// before the guest's memory is read, as Linux checks it.
fn read_name(ctx: &SyscallCtx<'_>, name_ptr: u64, len: i32) -> Result<Vec<u8>, Errno> {
    let len = usize::try_from(len).map_err(|_| Errno::Einval)?;
    if len > NAME_MAX {
        return Err(Errno::Einval);
    }
    ctx.mem.read_bytes(name_ptr, u64::try_from(len).map_err(|_| Errno::Einval)?)
}

/// `sysinfo(info)`: the OS's memory limit as total memory, what it has charged as used, and its
/// tasks (Linux's `procs` counts threads).
pub fn sys_sysinfo(ctx: &mut SyscallCtx<'_>, info_ptr: u64) -> SyscallOutcome {
    let info = {
        let k = &*ctx.kernel;
        let uptime = i64::try_from(k.clock.monotonic_elapsed().as_secs()).unwrap_or(0);
        let total = k.budget.limit();
        let free = total.saturating_sub(k.budget.used());
        let procs = u16::try_from(k.task_count()).unwrap_or(u16::MAX);
        SysInfo::new(uptime, total, free, procs)
    };
    ctx.write_struct(info_ptr, &info).map(|()| 0).into()
}
