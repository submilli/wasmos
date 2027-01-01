//! `clone3`: Linux's `struct clone_args`, checked as Linux checks it and then served by
//! [`sys_clone`] (`docs/abi.md` §5.4).
//!
//! `clone3` checks malformed arguments as Linux does (`EINVAL`/`E2BIG`/`EFAULT`), and refuses
//! unimplemented requests with `ENOSYS`, which is what callers fall back to `clone` or `fork` on.

#![forbid(unsafe_code)]

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    CLONE_CHILD_CLEARTID, CLONE_CHILD_SETTID, CLONE_DETACHED, CLONE_PARENT_SETTID, CLONE_PIDFD,
    CLONE_SIGHAND, CLONE_THREAD, CLONE_VFORK, CLONE_VM, CSIGNAL,
};
use wasmos_abi::signal::{NSIG, SIGCHLD};

use super::process::sys_fork;
use super::seam::{SyscallCtx, SyscallOutcome};
use crate::state::ForkRequest;

/// Process-fork `clone` / `clone3` flags served by this kernel (`docs/abi.md` §5.4).
///
/// Any flag outside this set (e.g. `CLONE_FILES`, `CLONE_FS`, `CLONE_SIGHAND`, `CLONE_THREAD`,
/// `CLONE_SETTLS`, namespace flags) is refused with `ENOSYS` rather than silently ignored.
pub(crate) const SERVED_CLONE_FLAGS: u64 = CLONE_VM
    | CLONE_VFORK
    | CLONE_PIDFD
    | CLONE_PARENT_SETTID
    | CLONE_CHILD_SETTID
    | CLONE_CHILD_CLEARTID;

pub(crate) fn clone_fork(
    ctx: &mut SyscallCtx<'_>,
    high_flags: u64,
    exit_signal: u64,
    child_stack: u64,
    ptid_ptr: u64,
    ctid_ptr: u64,
    pidfd_ptr: Option<u64>,
) -> SyscallOutcome {
    let is_vfork = (high_flags & (CLONE_VM | CLONE_VFORK)) == (CLONE_VM | CLONE_VFORK);
    if (high_flags & !SERVED_CLONE_FLAGS) != 0
        || ((high_flags & CLONE_VM) != 0 && !is_vfork)
        || exit_signal != u64::from(SIGCHLD)
        || child_stack != 0
    {
        return SyscallOutcome::err(Errno::Enosys);
    }
    sys_fork(
        ctx,
        ForkRequest {
            parent_tid_ptr: ((high_flags & CLONE_PARENT_SETTID) != 0 && ptid_ptr != 0).then_some(ptid_ptr),
            child_tid_ptr: ((high_flags & CLONE_CHILD_SETTID) != 0 && ctid_ptr != 0).then_some(ctid_ptr),
            clear_child_tid: if (high_flags & CLONE_CHILD_CLEARTID) != 0 { ctid_ptr } else { 0 },
            pidfd_ptr,
        },
    )
}

/// `sizeof(struct clone_args)` when `clone3` appeared (Linux 5.3): the smallest size accepted.
const SIZE_VER0: u64 = 64;
/// Its size since `cgroup` was added (Linux 5.7): the largest size this kernel knows.
const SIZE_VER2: usize = 88;
/// Linux's limit on `size`: one page.
const SIZE_MAX: u64 = 4096;
/// `MAX_PID_NS_LEVEL`: the most entries `set_tid` can have.
const SET_TID_MAX: u64 = 32;

const CLONE_NEWTIME: u64 = 0x0000_0080;
const CLONE_PARENT: u64 = 0x0000_8000;
const CLONE_CLEAR_SIGHAND: u64 = 0x1_0000_0000;
const CLONE_INTO_CGROUP: u64 = 0x2_0000_0000;
/// Every flag Linux defines for `clone3`.
const KNOWN_FLAGS: u64 = 0xffff_ffff | CLONE_CLEAR_SIGHAND | CLONE_INTO_CGROUP;

/// `struct clone_args` (`linux/sched.h`), each field a little-endian `u64` in this order.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct CloneArgs {
    flags: u64,
    pidfd: u64,
    child_tid: u64,
    parent_tid: u64,
    exit_signal: u64,
    stack: u64,
    stack_size: u64,
    tls: u64,
    set_tid: u64,
    set_tid_size: u64,
    cgroup: u64,
}

impl CloneArgs {
    /// Decodes the `size` bytes the caller passed. A field past the end of a shorter structure
    /// is zero. Bytes past the end of the structure this kernel knows must be zero (`E2BIG`).
    fn decode(bytes: &[u8]) -> Result<Self, Errno> {
        if bytes.get(SIZE_VER2..).is_some_and(|extra| extra.iter().any(|&b| b != 0)) {
            return Err(Errno::E2big);
        }
        let word = |index: usize| {
            let start = index.saturating_mul(8);
            bytes
                .get(start..start.saturating_add(8))
                .and_then(|b| <[u8; 8]>::try_from(b).ok())
                .map_or(0, u64::from_le_bytes)
        };
        Ok(Self {
            flags: word(0),
            pidfd: word(1),
            child_tid: word(2),
            parent_tid: word(3),
            exit_signal: word(4),
            stack: word(5),
            stack_size: word(6),
            tls: word(7),
            set_tid: word(8),
            set_tid_size: word(9),
            cgroup: word(10),
        })
    }

    /// Linux's own checks (`copy_clone_args_from_user` and `clone3_args_valid`), in its order.
    /// They fail with `EINVAL` whatever the kernel can do.
    fn is_valid(&self, size: u64) -> bool {
        let set_tid_ok = self.set_tid_size <= SET_TID_MAX && (self.set_tid == 0) == (self.set_tid_size == 0);
        let exit_signal_ok = self.exit_signal <= u64::from(NSIG);
        let cgroup_ok = (self.flags & CLONE_INTO_CGROUP) == 0
            || (self.cgroup <= u64::from(i32::MAX.unsigned_abs()) && size >= SIZE_VER2 as u64);
        // In `clone3` the exit signal has its own field, and `CLONE_DETACHED` is gone.
        let flags_ok = (self.flags & !KNOWN_FLAGS) == 0
            && (self.flags & (CLONE_DETACHED | (CSIGNAL & !CLONE_NEWTIME))) == 0
            && (self.flags & CLONE_SIGHAND == 0 || self.flags & CLONE_CLEAR_SIGHAND == 0)
            && (self.flags & (CLONE_PIDFD | CLONE_THREAD)) != (CLONE_PIDFD | CLONE_THREAD)
            && ((self.flags & (CLONE_THREAD | CLONE_PARENT)) == 0 || self.exit_signal == 0);
        // The stack is named by its lowest address and its size, both or neither.
        let stack_ok = (self.stack == 0) == (self.stack_size == 0)
            && self.stack.checked_add(self.stack_size).is_some();
        set_tid_ok && exit_signal_ok && cgroup_ok && flags_ok && stack_ok
    }

    /// Whether the request is one `clone` serves here without ignoring any part of it.
    fn is_served(&self) -> bool {
        (self.flags & !SERVED_CLONE_FLAGS) == 0
            && self.exit_signal == u64::from(SIGCHLD)
            && self.set_tid == 0
    }
}

/// `SYS_clone3(uargs, size)`.
pub fn sys_clone3(ctx: &mut SyscallCtx<'_>, uargs: u64, size: u64) -> SyscallOutcome {
    if size > SIZE_MAX {
        return SyscallOutcome::err(Errno::E2big);
    }
    if size < SIZE_VER0 {
        return SyscallOutcome::err(Errno::Einval);
    }
    let args = match ctx.mem.read_bytes(uargs, size).and_then(|bytes| CloneArgs::decode(&bytes)) {
        Ok(args) => args,
        Err(e) => return SyscallOutcome::err(e),
    };
    if !args.is_valid(size) {
        return SyscallOutcome::err(Errno::Einval);
    }
    if !args.is_served() {
        return SyscallOutcome::err(Errno::Enosys);
    }
    // `clone` takes the address a stack starts at, its highest. `is_valid` ruled out overflow.
    let stack_top = args.stack.saturating_add(args.stack_size);
    let pidfd_ptr = ((args.flags & CLONE_PIDFD) != 0).then_some(args.pidfd);
    clone_fork(ctx, args.flags, args.exit_signal, stack_top, args.parent_tid, args.child_tid, pidfd_ptr)
}

#[cfg(test)]
#[path = "clone3_tests.rs"]
mod tests;
