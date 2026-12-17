//! Engine-free process lifecycle, `fork`/`clone`, `dl*`, session/pgid, and `wait4` syscalls.
//!
//! All handlers are synchronous functions over [`SyscallCtx`] returning [`SyscallOutcome`].

#![forbid(unsafe_code)]

#[path = "spawn_exec.rs"]
pub(crate) mod spawn_exec;
pub use spawn_exec::*;

use wasmos_abi::linux::{
    CLONE_CHILD_CLEARTID, CLONE_CHILD_SETTID, CLONE_FILES, CLONE_FS, CLONE_PARENT_SETTID,
    CLONE_SIGHAND, CLONE_THREAD, CLONE_VFORK, CLONE_VM, CSIGNAL, POLLIN, THREAD_CLONE_FLAGS,
    WCONTINUED, WNOHANG, WUNTRACED,
};
use wasmos_abi::{DEFAULT_FORK_FRAME_BUF_BYTES, Errno, kernel_block};

pub use super::dso_preload::{sys_dladdr, sys_dlclose, sys_dlopen, sys_dlsym};
use super::mm::{back_new_mapping, ensure_flat_capacity, mm_charge_outcome};
use super::seam::{SyscallControl, SyscallCtx, SyscallOutcome};
use crate::budget::VMA_METADATA_BYTES;
use crate::mem::PagePerm;
use crate::mm::KernelVmaKind;
use crate::signal::{SIGCHLD, signal_handler_depth_mem};
use crate::state::{ForkRequest, ThreadCloneRequest};

/// Lazily maps the calling thread's `fork` unwind frame buffer on its first `fork`
/// (`docs/abi.md` §6, §8.1; `docs/arch-plan.md` M3-07).
///
/// Returns `(fb_addr, newly_allocated)` on success, or a ready [`SyscallOutcome`] (`-ENOMEM`,
/// `OomKill`, or `GrowMemory`) with `state` left `STATE_RUNNING` and zero leaked pages/budget.
fn ensure_fork_frame_buffer(
    ctx: &mut SyscallCtx<'_>,
    existing_fb: Option<u64>,
) -> Result<(u64, bool), SyscallOutcome> {
    if let Some(fb_addr) = existing_fb {
        return Ok((fb_addr, false));
    }
    let (base, aligned, resv) = {
        let p = ctx.kernel.active_proc().map_err(SyscallOutcome::err)?;
        let (base, aligned) = p
            .mm
            .plan_kernel_region(DEFAULT_FORK_FRAME_BUF_BYTES)
            .map_err(SyscallOutcome::err)?;
        let charge = aligned.saturating_add(VMA_METADATA_BYTES);
        let resv = p.mm.reserve_delta(1, charge, charge).map_err(|err| {
            mm_charge_outcome(ctx, "fork_frame_buf", err, SyscallOutcome::err(Errno::Enomem))
        })?;
        (base, aligned, resv)
    };
    let end = base
        .checked_add(aligned)
        .ok_or_else(|| SyscallOutcome::err(Errno::Enomem))?;
    ensure_flat_capacity(ctx, end)?;
    if let Err(e) = back_new_mapping(ctx.mem, base, aligned, PagePerm::RW, None) {
        return Err(SyscallOutcome::err(e));
    }
    let committed = ctx.kernel.active_proc_mut().and_then(|p| {
        p.mm.commit_kernel_region(base, aligned, KernelVmaKind::ForkFrameBuffer)?;
        p.mm.absorb_and_reconcile(resv);
        Ok(())
    });
    if let Err(e) = committed {
        let _ = ctx.mem.discard_pages(base, aligned);
        return Err(SyscallOutcome::err(e));
    }
    if let Ok(t) = ctx.kernel.active_thread_mut() {
        t.frame_buf_addr = Some(base);
    }
    Ok((base, true))
}

fn write_fork_kernel_block(
    ctx: &mut SyscallCtx<'_>,
    kb_addr: u64,
    fb_addr: u64,
) -> Result<(), Errno> {
    let fb_end = fb_addr.saturating_add(DEFAULT_FORK_FRAME_BUF_BYTES);
    ctx.mem
        .write_u64(kb_addr.saturating_add(kernel_block::FRAME_BUF_START_OFFSET), fb_addr)?;
    ctx.mem
        .write_u64(kb_addr.saturating_add(kernel_block::FRAME_BUF_END_OFFSET), fb_end)?;
    ctx.mem
        .write_u64(kb_addr.saturating_add(kernel_block::FRAME_BUF_TOP_OFFSET), fb_addr)?;
    ctx.mem.write_u32(
        kb_addr.saturating_add(kernel_block::STATE_OFFSET),
        kernel_block::STATE_UNWINDING,
    )
}

/// `SYS_fork`: enforces all ABI v2 §8.3 refusal rules, lazily allocates the calling thread's
/// frame buffer if absent (except for translated ELF executables, `docs/abi.md` §16.5), and
/// marks the kernel block `STATE_UNWINDING` (`docs/abi.md` §8).
pub fn sys_fork(ctx: &mut SyscallCtx<'_>, req: ForkRequest) -> SyscallOutcome {
    let sig_depth = signal_handler_depth_mem(ctx.kernel, ctx.mem);
    let (kb_addr, existing_fb, is_translated, refusal) = {
        let p = match ctx.kernel.active_proc() {
            Ok(p) => p,
            Err(e) => return SyscallOutcome::err(e),
        };
        let t = match ctx.kernel.active_thread() {
            Ok(t) => t,
            Err(e) => return SyscallOutcome::err(e),
        };
        let refusal = p
            .fork_info
            .check_refusal(ctx.pid, ctx.tid, &p.exe_path, sig_depth, t.dyncall_depth, t.dyncall_without_flag);
        (t.kb_addr, t.frame_buf_addr, p.fork_info.is_translated(), refusal)
    };
    if let Some(record) = refusal {
        ctx.kernel.fork_refusals.push(record);
        return SyscallOutcome::err(Errno::Enosys);
    }
    if kb_addr == 0 {
        return SyscallOutcome::err(Errno::Efault);
    }
    if let Err(e) = ctx.kernel.check_task_limits(ctx.pid) {
        return SyscallOutcome::err(e);
    }
    if is_translated {
        if let Err(e) = ctx.mem.write_u32(
            kb_addr.saturating_add(kernel_block::STATE_OFFSET),
            kernel_block::STATE_UNWINDING,
        ) {
            return SyscallOutcome::err(e);
        }
        return SyscallOutcome::Control(SyscallControl::Fork(req));
    }
    let (fb_addr, newly_allocated) = match ensure_fork_frame_buffer(ctx, existing_fb) {
        Ok(v) => v,
        Err(out) => return out,
    };
    if let Err(e) = write_fork_kernel_block(ctx, kb_addr, fb_addr) {
        if newly_allocated {
            if let Ok(t) = ctx.kernel.active_thread_mut() {
                t.frame_buf_addr = None;
            }
            if let Ok(p) = ctx.kernel.active_proc_mut() {
                p.mm.free_kernel_region(fb_addr, DEFAULT_FORK_FRAME_BUF_BYTES);
                let _ = ctx.mem.discard_pages(fb_addr, DEFAULT_FORK_FRAME_BUF_BYTES);
                p.mm.reconcile_release();
            }
        }
        return SyscallOutcome::err(e);
    }
    SyscallOutcome::Control(SyscallControl::Fork(req))
}

/// Process-fork `clone` / `clone3` flags served by this kernel (`docs/abi.md` §5.4).
///
/// Any flag outside this set (e.g. `CLONE_PIDFD`, `CLONE_FILES`, `CLONE_FS`, `CLONE_SIGHAND`,
/// `CLONE_THREAD`, `CLONE_SETTLS`, namespace flags) is refused with `ENOSYS` rather than
/// silently ignored.
pub(crate) const SERVED_CLONE_FLAGS: u64 =
    CLONE_VM | CLONE_VFORK | CLONE_PARENT_SETTID | CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID;

/// `SYS_clone(flags, child_stack, ptid_ptr, tls, ctid_ptr)` process-fork path (`docs/abi.md` §5.4).
pub fn sys_clone(
    ctx: &mut SyscallCtx<'_>,
    flags: u64,
    child_stack: u64,
    ptid_ptr: u64,
    _tls: u64,
    ctid_ptr: u64,
) -> SyscallOutcome {
    let high_flags = flags & !CSIGNAL;
    let exit_signal = flags & CSIGNAL;
    let is_vfork = (high_flags & (CLONE_VM | CLONE_VFORK)) == (CLONE_VM | CLONE_VFORK);
    if (high_flags & !SERVED_CLONE_FLAGS) != 0
        || ((high_flags & CLONE_VM) != 0 && !is_vfork)
        || exit_signal != u64::from(SIGCHLD)
        || child_stack != 0
    {
        return SyscallOutcome::err(Errno::Enosys);
    }
    let fork_req = ForkRequest {
        parent_tid_ptr: ((flags & CLONE_PARENT_SETTID) != 0 && ptid_ptr != 0).then_some(ptid_ptr),
        child_tid_ptr: ((flags & CLONE_CHILD_SETTID) != 0 && ctid_ptr != 0).then_some(ctid_ptr),
        clear_child_tid: if (flags & CLONE_CHILD_CLEARTID) != 0 { ctid_ptr } else { 0 },
    };
    sys_fork(ctx, fork_req)
}

/// `SYS_thread_clone(flags, sp, ptid_ptr, boot_u64, ctid_ptr)`.
pub fn sys_thread_clone(
    ctx: &mut SyscallCtx<'_>,
    flags: u64,
    sp: u64,
    ptid_ptr: u64,
    boot_u64: u64,
    ctid_ptr: u64,
) -> SyscallOutcome {
    let required = CLONE_VM | CLONE_FS | CLONE_SIGHAND | CLONE_THREAD;
    if (flags & required) != required
        || (flags & !(THREAD_CLONE_FLAGS | CSIGNAL)) != 0
        || sp == 0
        || boot_u64 == 0
    {
        return SyscallOutcome::err(Errno::Einval);
    }
    if let Err(e) = ctx.kernel.check_task_limits(ctx.pid) {
        return SyscallOutcome::err(e);
    }
    let child_tid = ctx.kernel.alloc_task_id();
    let rollback_ptid = if (flags & CLONE_PARENT_SETTID) != 0 && ptid_ptr != 0 {
        let prev = match ctx.mem.read_i32(ptid_ptr) {
            Ok(v) => v,
            Err(e) => return SyscallOutcome::err(e),
        };
        if let Err(e) = ctx.mem.write_i32(ptid_ptr, child_tid) {
            return SyscallOutcome::err(e);
        }
        Some((ptid_ptr, prev))
    } else {
        None
    };
    let rollback_ctid = if (flags & CLONE_CHILD_SETTID) != 0 && ctid_ptr != 0 {
        let prev = match ctx.mem.read_i32(ctid_ptr) {
            Ok(v) => v,
            Err(e) => {
                if let Some((ptr, val)) = rollback_ptid {
                    let _ = ctx.mem.write_i32(ptr, val);
                }
                return SyscallOutcome::err(e);
            }
        };
        if let Err(e) = ctx.mem.write_i32(ctid_ptr, child_tid) {
            if let Some((ptr, val)) = rollback_ptid {
                let _ = ctx.mem.write_i32(ptr, val);
            }
            return SyscallOutcome::err(e);
        }
        Some((ctid_ptr, prev))
    } else {
        None
    };
    let share_files = (flags & CLONE_FILES) != 0;
    let clear_child_tid = if (flags & CLONE_CHILD_CLEARTID) != 0 { ctid_ptr } else { 0 };
    let boot_ptr = i64::from_ne_bytes(boot_u64.to_ne_bytes());
    SyscallOutcome::Control(SyscallControl::CloneThread(ThreadCloneRequest {
        child_tid,
        sp,
        boot_ptr,
        share_files,
        clear_child_tid,
        rollback_ptid,
        rollback_ctid,
    }))
}

/// `SYS_exit(code)`: exits only the calling thread.
pub fn sys_exit(ctx: &mut SyscallCtx<'_>, code: i32) -> SyscallOutcome {
    if let Ok(t) = ctx.kernel.active_thread_mut() {
        t.thread_exit_code = Some(code);
    }
    SyscallOutcome::Control(SyscallControl::ExitThread { code })
}

/// `SYS_exit_group(code)`: exits all threads in the calling process.
pub fn sys_exit_group(ctx: &mut SyscallCtx<'_>, code: i32) -> SyscallOutcome {
    if let Ok(p) = ctx.kernel.active_proc_mut() {
        let _ = p.latch_group_exit((code & 0xff) << 8);
    }
    SyscallOutcome::Control(SyscallControl::ExitGroup { code })
}

/// `SYS_set_tid_address(tidptr)`.
pub fn sys_set_tid_address(ctx: &mut SyscallCtx<'_>, tidptr: u64) -> SyscallOutcome {
    ctx.kernel
        .active_thread_mut()
        .map(|t| {
            t.clear_child_tid = tidptr;
            i64::from(t.tid)
        })
        .into()
}

/// `SYS_umask(mask)`.
pub fn sys_umask(ctx: &mut SyscallCtx<'_>, mask_raw: i32) -> SyscallOutcome {
    let mask = u32::try_from(mask_raw & 0o777).unwrap_or(0o022);
    ctx.kernel
        .active_proc_mut()
        .map(|p| {
            let prev = p.umask;
            p.umask = mask;
            i64::from(prev)
        })
        .into()
}

/// `SYS_getpid()`.
pub fn sys_getpid(ctx: &SyscallCtx<'_>) -> SyscallOutcome {
    ctx.kernel.active_proc().map(|p| i64::from(p.pid)).into()
}

/// `SYS_getppid()`.
pub fn sys_getppid(ctx: &SyscallCtx<'_>) -> SyscallOutcome {
    ctx.kernel.active_proc().map(|p| i64::from(p.ppid)).into()
}

/// `SYS_gettid()`.
pub fn sys_gettid(ctx: &SyscallCtx<'_>) -> SyscallOutcome {
    ctx.kernel.active_thread().map(|t| i64::from(t.tid)).into()
}

/// `SYS_getuid` / `SYS_geteuid` / `SYS_getgid` / `SYS_getegid`.
pub fn sys_getugid(_ctx: &SyscallCtx<'_>) -> SyscallOutcome {
    SyscallOutcome::ok(0)
}

/// `SYS_getresuid` / `SYS_getresgid`.
pub fn sys_getresugid(
    ctx: &mut SyscallCtx<'_>,
    r_ptr: u64,
    e_ptr: u64,
    s_ptr: u64,
) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        for ptr in [r_ptr, e_ptr, s_ptr] {
            if ptr != 0 {
                ctx.mem.write_u32(ptr, 0)?;
            }
        }
        Ok(0)
    })();
    res.into()
}

fn notify_parent_pgid_change(ctx: &mut SyscallCtx<'_>, ppid: i32, changed: bool) {
    if changed {
        if let Some(wq) = ctx.kernel.processes.get(&ppid).map(|p| p.child_wq.clone()) {
            let _ = ctx.kernel.notify_wq(&wq, POLLIN);
        }
    }
}

/// `SYS_setpgid(target_pid, pgid)`.
pub fn sys_setpgid(ctx: &mut SyscallCtx<'_>, target_pid: i32, pgid: i32) -> SyscallOutcome {
    if pgid < 0 {
        return SyscallOutcome::err(Errno::Einval);
    }
    let pid_key = if target_pid == 0 { ctx.pid } else { target_pid };
    let new_pg = if pgid == 0 { pid_key } else { pgid };
    let Some((ppid, changed)) = ctx.kernel.processes.get_mut(&pid_key).map(|p| {
        let old = std::mem::replace(&mut p.pgid, new_pg);
        (p.ppid, old != new_pg)
    }) else {
        return SyscallOutcome::err(Errno::Esrch);
    };
    notify_parent_pgid_change(ctx, ppid, changed);
    SyscallOutcome::ok(0)
}

/// `SYS_getpgid(target_pid)`.
pub fn sys_getpgid(ctx: &SyscallCtx<'_>, target_pid: i32) -> SyscallOutcome {
    let pid_key = if target_pid == 0 { ctx.pid } else { target_pid };
    ctx.kernel
        .processes
        .get(&pid_key)
        .map(|p| i64::from(p.pgid))
        .ok_or(Errno::Esrch)
        .into()
}

/// `SYS_getsid(target_pid)`.
pub fn sys_getsid(ctx: &SyscallCtx<'_>, target_pid: i32) -> SyscallOutcome {
    let pid_key = if target_pid == 0 { ctx.pid } else { target_pid };
    ctx.kernel
        .processes
        .get(&pid_key)
        .map(|p| i64::from(p.sid))
        .ok_or(Errno::Esrch)
        .into()
}

/// `SYS_setsid()`.
pub fn sys_setsid(ctx: &mut SyscallCtx<'_>,) -> SyscallOutcome {
    let (sid, ppid, changed) = match ctx.kernel.active_proc_mut() {
        Ok(p) => {
            p.sid = p.pid;
            let old = std::mem::replace(&mut p.pgid, p.pid);
            (p.sid, p.ppid, old != p.pid)
        }
        Err(e) => return SyscallOutcome::err(e),
    };
    notify_parent_pgid_change(ctx, ppid, changed);
    SyscallOutcome::ok(i64::from(sid))
}

fn child_matches_wait(pid_arg: i32, caller_pgid: i32, cpid: i32, cpgid: i32) -> bool {
    match pid_arg {
        -1 => true,
        0 => cpgid == caller_pgid,
        p if p > 0 => cpid == p,
        p => cpgid == p.saturating_neg(),
    }
}

fn write_opt_i32(ctx: &mut SyscallCtx<'_>, ptr: u64, val: i32) -> Result<(), Errno> {
    if ptr != 0 {
        ctx.mem.write_i32(ptr, val)?;
    }
    Ok(())
}

/// `SYS_wait4(pid, status_ptr, options, rusage_ptr)`.
pub fn sys_wait4(
    ctx: &mut SyscallCtx<'_>,
    pid: i32,
    status_ptr: u64,
    options: i32,
    rusage_ptr: u64,
) -> SyscallOutcome {
    let (cur_pid, cur_pgid, child_wq) = {
        let Ok(p) = ctx.kernel.active_proc() else {
            return SyscallOutcome::err(Errno::Esrch);
        };
        (p.pid, p.pgid, p.child_wq.clone())
    };

    let found_zombie = ctx
        .kernel
        .zombies
        .iter()
        .find(|(&cpid, z)| z.ppid == cur_pid && child_matches_wait(pid, cur_pgid, cpid, z.pgid))
        .map(|(&cpid, z)| (cpid, z.wait_status, z.usage));
    if let Some((child_pid, wstatus, usage)) = found_zombie {
        if let Err(e) = write_opt_i32(ctx, status_ptr, wstatus) {
            return SyscallOutcome::err(e);
        }
        if let Err(e) = ctx.write_opt_struct(rusage_ptr, &usage.to_rusage()) {
            return SyscallOutcome::err(e);
        }
        ctx.kernel.zombies.remove(&child_pid);
        ctx.kernel.record_reaped_child_usage(cur_pid, usage);
        return SyscallOutcome::ok(i64::from(child_pid));
    }

    if (options & WUNTRACED) != 0 {
        let stopped_child = ctx
            .kernel
            .processes
            .values_mut()
            .find(|c| c.ppid == cur_pid && child_matches_wait(pid, cur_pgid, c.pid, c.pgid) && c.stop_report.is_some())
            .and_then(|c| c.stop_report.take().map(|sig| (c.pid, (i32::from(sig) << 8) | 0x7f)));
        if let Some((cpid, wstatus)) = stopped_child {
            let ru = ctx.kernel.process_rusage(cpid).unwrap_or_default();
            if let Err(e) = ctx.write_opt_struct(rusage_ptr, &ru) {
                return SyscallOutcome::err(e);
            }
            return write_opt_i32(ctx, status_ptr, wstatus).map(|()| i64::from(cpid)).into();
        }
    }

    if (options & WCONTINUED) != 0 {
        let cont_child = ctx
            .kernel
            .processes
            .values_mut()
            .find(|c| c.ppid == cur_pid && child_matches_wait(pid, cur_pgid, c.pid, c.pgid) && c.continue_report)
            .map(|c| {
                c.continue_report = false;
                (c.pid, 0xffff_i32)
            });
        if let Some((cpid, wstatus)) = cont_child {
            let ru = ctx.kernel.process_rusage(cpid).unwrap_or_default();
            if let Err(e) = ctx.write_opt_struct(rusage_ptr, &ru) {
                return SyscallOutcome::err(e);
            }
            return write_opt_i32(ctx, status_ptr, wstatus).map(|()| i64::from(cpid)).into();
        }
    }

    let has_live_matching = ctx
        .kernel
        .processes
        .values()
        .any(|c| c.ppid == cur_pid && child_matches_wait(pid, cur_pgid, c.pid, c.pgid));
    if !has_live_matching {
        return SyscallOutcome::err(Errno::Echild);
    }
    if (options & WNOHANG) != 0 {
        return SyscallOutcome::ok(0);
    }
    if let Some(sig_out) = ctx.check_signals_for_wait(true) {
        return sig_out;
    }
    ctx.block_on_wq(&child_wq, POLLIN)
}
