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
use wasmos_abi::wire::RUsage;
use wasmos_abi::{DEFAULT_FORK_FRAME_BUF_BYTES, Errno, kernel_block};

pub use super::dso_preload::{sys_dladdr, sys_dlclose, sys_dlopen, sys_dlsym};
use super::mm::{back_new_mapping, ensure_flat_capacity, mm_charge_outcome};
use super::seam::{SyscallControl, SyscallCtx, SyscallOutcome};
use crate::budget::VMA_METADATA_BYTES;
use crate::mem::PagePerm;
use crate::mm::KernelVmaKind;
use crate::signal::{SA_NOCLDSTOP, SIGCHLD, signal_handler_depth_mem};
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
/// frame buffer if absent (except for translated RISC-V executables, `docs/abi.md` §16.5), and
/// marks the kernel block `STATE_UNWINDING` (`docs/abi.md` §8).
pub fn sys_fork(ctx: &mut SyscallCtx<'_>, req: ForkRequest) -> SyscallOutcome {
    let sig_depth = signal_handler_depth_mem(ctx.kernel, ctx.mem);
    let (kb_addr, existing_fb, is_riscv_aot, refusal) = {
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
            .check_refusal(ctx.pid, ctx.tid, &p.exe_path, sig_depth, t.dyncall_depth);
        (t.kb_addr, t.frame_buf_addr, p.fork_info.is_riscv_aot, refusal)
    };
    if let Some(record) = refusal {
        ctx.kernel.fork_refusals.push(record);
        return SyscallOutcome::err(Errno::Enosys);
    }
    if kb_addr == 0 {
        return SyscallOutcome::err(Errno::Efault);
    }
    if is_riscv_aot {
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

/// `SYS_clone(flags, child_stack, ptid_ptr, tls, ctid_ptr)` process-fork path.
pub fn sys_clone(
    ctx: &mut SyscallCtx<'_>,
    flags: u64,
    child_stack: u64,
    ptid_ptr: u64,
    _tls: u64,
    ctid_ptr: u64,
) -> SyscallOutcome {
    let is_vfork = (flags & (CLONE_VM | CLONE_VFORK)) == (CLONE_VM | CLONE_VFORK);
    if ((flags & CLONE_VM) == 0 || is_vfork) && child_stack == 0 {
        let fork_req = ForkRequest {
            parent_tid_ptr: ((flags & CLONE_PARENT_SETTID) != 0 && ptid_ptr != 0).then_some(ptid_ptr),
            child_tid_ptr: ((flags & CLONE_CHILD_SETTID) != 0 && ctid_ptr != 0).then_some(ctid_ptr),
            clear_child_tid: if (flags & CLONE_CHILD_CLEARTID) != 0 { ctid_ptr } else { 0 },
        };
        return sys_fork(ctx, fork_req);
    }
    SyscallOutcome::err(Errno::Enosys)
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
    let required = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;
    if (flags & required) != required
        || (flags & !(THREAD_CLONE_FLAGS | CSIGNAL)) != 0
        || sp == 0
        || boot_u64 == 0
    {
        return SyscallOutcome::err(Errno::Einval);
    }
    let child_tid = ctx.kernel.alloc_task_id();
    if (flags & CLONE_PARENT_SETTID) != 0 && ptid_ptr != 0 {
        if let Err(e) = ctx.mem.write_i32(ptid_ptr, child_tid) {
            return SyscallOutcome::err(e);
        }
    }
    if (flags & CLONE_CHILD_SETTID) != 0 && ctid_ptr != 0 {
        if let Err(e) = ctx.mem.write_i32(ctid_ptr, child_tid) {
            return SyscallOutcome::err(e);
        }
    }
    let clear_child_tid = if (flags & CLONE_CHILD_CLEARTID) != 0 { ctid_ptr } else { 0 };
    let boot_ptr = i64::from_ne_bytes(boot_u64.to_ne_bytes());
    SyscallOutcome::Control(SyscallControl::CloneThread(ThreadCloneRequest {
        child_tid,
        sp,
        boot_ptr,
        clear_child_tid,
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
        p.group_exit_status = Some((code & 0xff) << 8);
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

/// `SYS_setpgid(target_pid, pgid)`.
pub fn sys_setpgid(ctx: &mut SyscallCtx<'_>, target_pid: i32, pgid: i32) -> SyscallOutcome {
    if pgid < 0 {
        return SyscallOutcome::err(Errno::Einval);
    }
    let pid_key = if target_pid == 0 { ctx.pid } else { target_pid };
    let new_pg = if pgid == 0 { pid_key } else { pgid };
    ctx.kernel
        .processes
        .get_mut(&pid_key)
        .ok_or(Errno::Esrch)
        .map(|p| {
            p.pgid = new_pg;
            0
        })
        .into()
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
pub fn sys_setsid(ctx: &mut SyscallCtx<'_>) -> SyscallOutcome {
    ctx.kernel
        .active_proc_mut()
        .map(|p| {
            p.sid = p.pid;
            p.pgid = p.pid;
            i64::from(p.sid)
        })
        .into()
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
    if let Some(sig_out) = ctx.check_signals_for_wait(true) {
        return sig_out;
    }
    let (cur_pid, cur_pgid, nocldstop, child_wq) = {
        let Ok(p) = ctx.kernel.active_proc() else {
            return SyscallOutcome::err(Errno::Esrch);
        };
        let chld_flags = p.sig_actions.get(SIGCHLD).map_or(0, |a| a.flags);
        (
            p.pid,
            p.pgid,
            (chld_flags & SA_NOCLDSTOP) != 0,
            p.child_wq.clone(),
        )
    };

    let found_zombie = ctx
        .kernel
        .zombies
        .iter()
        .find(|(&cpid, z)| z.ppid == cur_pid && child_matches_wait(pid, cur_pgid, cpid, z.pgid))
        .map(|(&cpid, z)| (cpid, z.wait_status));
    if let Some((child_pid, wstatus)) = found_zombie {
        ctx.kernel.zombies.remove(&child_pid);
        if let Err(e) = write_opt_i32(ctx, status_ptr, wstatus) {
            return SyscallOutcome::err(e);
        }
        if let Err(e) = ctx.write_opt_struct(rusage_ptr, &RUsage::default()) {
            return SyscallOutcome::err(e);
        }
        return SyscallOutcome::ok(i64::from(child_pid));
    }

    if (options & WUNTRACED) != 0 && !nocldstop {
        let stopped_child = ctx
            .kernel
            .processes
            .values_mut()
            .find(|c| c.ppid == cur_pid && child_matches_wait(pid, cur_pgid, c.pid, c.pgid) && c.stop_report.is_some())
            .and_then(|c| c.stop_report.take().map(|sig| (c.pid, (i32::from(sig) << 8) | 0x7f)));
        if let Some((cpid, wstatus)) = stopped_child {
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
    ctx.block_on_wq(&child_wq, POLLIN)
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use super::*;
    use crate::mem::{GuestMem, GuestMemExt};
    use crate::state::ZombieChild;
    use crate::state::tests::insert_test_proc_and_thread;
    use crate::syscall::SyscallHarness;

    #[test]
    fn wait4_reaps_zombie_respects_wnohang_and_wakes_on_child_exit() {
        let mut h = SyscallHarness::new();
        assert_eq!(h.call(|c| sys_wait4(c, -1, 0, 0, 0)), SyscallOutcome::err(Errno::Echild));

        insert_test_proc_and_thread(&mut h.kernel, 2, 2, 0x2_0000);
        if let Some(c) = h.kernel.processes.get_mut(&2) {
            c.ppid = 1;
        }
        let status_ptr = h.alloc(16);
        let ru_ptr = h.alloc(144);
        assert_eq!(h.call(|c| sys_wait4(c, -1, status_ptr, WNOHANG, 0)), SyscallOutcome::ok(0));

        let out = h.run_fn_with_wakeup(
            |c| sys_wait4(c, -1, status_ptr, 0, ru_ptr),
            |k, _m| {
                k.processes.remove(&2);
                k.zombies.insert(2, ZombieChild { ppid: 1, pgid: 2, wait_status: 7 << 8 });
            },
        );
        assert_eq!(out, SyscallOutcome::ok(2));
        assert_eq!(h.mem.read_i32(status_ptr), Ok(7 << 8));
        assert_eq!(h.mem.read_struct::<RUsage>(ru_ptr), Ok(RUsage::default()));
        assert!(!h.kernel.zombies.contains_key(&2));
    }

    #[test]
    fn setpgid_setsid_and_exit_codes_behave_per_linux() {
        let mut h = SyscallHarness::new();
        insert_test_proc_and_thread(&mut h.kernel, 5, 5, 0x2_0000);
        h.pid = 5;
        h.tid = 5;
        if let Some(p) = h.kernel.processes.get_mut(&5) {
            p.pgid = 1;
            p.sid = 1;
        }
        assert_eq!(h.call(|c| sys_setpgid(c, 0, 5)), SyscallOutcome::ok(0));
        assert_eq!(h.call(|c| sys_getpgid(c, 0)), SyscallOutcome::ok(5));
        assert_eq!(h.call(sys_setsid), SyscallOutcome::ok(5));
        assert_eq!(h.call(|c| sys_getsid(c, 0)), SyscallOutcome::ok(5));

        assert_eq!(h.call(|c| sys_exit(c, 9)), SyscallOutcome::Control(SyscallControl::ExitThread { code: 9 }));
        assert_eq!(h.kernel.threads.get(&5).and_then(|t| t.thread_exit_code), Some(9));
        assert_eq!(
            h.call(|c| sys_exit_group(c, 3)),
            SyscallOutcome::Control(SyscallControl::ExitGroup { code: 3 })
        );
        assert_eq!(h.kernel.processes.get(&5).and_then(|p| p.group_exit_status), Some(3 << 8));
    }

    #[test]
    fn fork_sets_unwinding_and_refuses_inside_signal_handler() {
        let mut h = SyscallHarness::new();
        assert_eq!(
            h.call(|c| sys_fork(c, ForkRequest::default())),
            SyscallOutcome::Control(SyscallControl::Fork(ForkRequest::default()))
        );
        assert_eq!(
            h.mem.read_u32(SyscallHarness::KB_ADDR.saturating_add(kernel_block::STATE_OFFSET)),
            Ok(kernel_block::STATE_UNWINDING)
        );

        let _ = h.mem.write_u32(SyscallHarness::KB_ADDR.saturating_add(kernel_block::SIG_DEPTH_OFFSET), 1);
        assert_eq!(h.call(|c| sys_fork(c, ForkRequest::default())), SyscallOutcome::err(Errno::Enosys));
    }
}
