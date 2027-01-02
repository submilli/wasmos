//! The host functions behind the `linux.SYS_*` imports, made once for an engine and shared by
//! every process of every OS on it ([`Linker`]).
//!
//! Executes every syscall exclusively through the `docs/arch.md` §4.4 & §5.2 [`SyscallCtx`] seam
//! (`Done` / `Block` / `Control`) under [`Os::lock_kernel`], releasing the kernel lock and all
//! [`ProcMem`] borrows before any fiber suspension, Wasm execution, or memory growth
//! (Invariants I4–I6).

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::sync::Arc;

use wasmos_abi::syscalls::{LINUX_MODULE, SYSCALL_SPECS, WasmScalar, nr};
use wasmos_abi::{Errno, PAGE_SIZE};
use wasmos_kernel::crash::{CrashReason, is_crash_signal};
use wasmos_kernel::signal::SIGILL;
use wasmos_kernel::syscall::dispatch::{
    SyscallHandler, lookup_import_handler, lookup_nr_handler,
};
use wasmos_kernel::syscall::seam::{
    SyscallBlockState, SyscallControl, SyscallCtx, SyscallOutcome, begin_syscall,
    finish_control_return, run_handler_step,
};
use wasmos_wasm_engine::{
    Engine, Extern, ExternType, FuncType, ImportType, Memory, RawVal, SharedFunc, Val, ValType,
};

use crate::crash::build_crash_report_from_backtrace;
use crate::epoch::HostYieldOutcome;
use crate::error::KernelBug;
use crate::host::{ENGINE_BACKTRACE_MAX_FRAMES, ENGINE_BACKTRACE_STACK_WORDS};
use crate::fast_clock::{fast_gettimeofday, try_fast_clock_gettime, try_fast_untyped_clock};
use crate::fault::{ExecResult, HostTrap, VmError};
use crate::guest_mem::ProcMem;
use crate::memory::kernel_memory_grow;
use crate::metrics::KernelLockGuard;
use crate::os::Os;
use crate::os_instance::PendingDlfcn;
pub(crate) use crate::proc_store::caller_task;
use crate::proc_store::{Caller, into_engine};

pub(crate) fn val_to_raw_u64(v: &Val) -> u64 {
    match v {
        Val::I64(x) => u64::from_ne_bytes(x.to_ne_bytes()),
        Val::I32(x) => {
            let ext = i64::from(*x);
            u64::from_ne_bytes(ext.to_ne_bytes())
        }
        _ => 0,
    }
}

pub(crate) fn lock_caller_kernel(os: &Os) -> Result<KernelLockGuard<'_>, HostTrap> {
    os.lock_kernel()
        .map_err(|bug| HostTrap::KernelBug(bug.to_string()))
}

pub(crate) fn finish_caller_return(
    caller: &mut Caller<'_, '_>,
    os: &Os,
    pid: i32,
    tid: i32,
    mem: Memory,
    ret: i64,
) -> ExecResult<i64> {
    let mut guest_mem = ProcMem::for_caller(caller, mem)?;
    let mut kernel = lock_caller_kernel(os)?;
    Ok(finish_control_return(&mut kernel, pid, tid, &mut guest_mem, ret))
}

fn validate_exec_bytes(
    os: &Os,
    wasm_bytes: &Arc<[u8]>,
    exe_path: &str,
) -> Result<Result<(), Errno>, HostTrap> {
    match os.compile_cached_arc(wasm_bytes, Some(exe_path)) {
        Ok(_) => Ok(Ok(())),
        Err(VmError::Guest(fault)) => Ok(Err(fault.errno())),
        Err(VmError::OomKill(diag)) => {
            os.trigger_oom_kill(*diag);
            Err(HostTrap::ControlUnwind)
        }
        Err(VmError::Bug(bug)) => Err(HostTrap::KernelBug(bug.to_string())),
    }
}

fn suspend_caller_fiber(caller: &mut Caller<'_, '_>) -> ExecResult<()> {
    caller.suspend()
}

/// Lock-free check from inside a host import returning `true` when the slice expired or OS stopped.
#[must_use]
pub(crate) fn host_slice_expired(caller: &Caller<'_, '_>) -> bool {
    let (os, pid) = (caller.data().os(), caller.data().pid());
    os.sched.is_stopped() || os.process_slice_state(pid).is_some_and(|s| s.is_expired(os))
}

/// Cooperative yield hook for long-running in-fiber host code (`docs/arch.md` §4.5, §8.6; M2-06):
/// the AArch64 interpreter calls it each time its instruction budget runs out (`dyncall`).
pub(crate) fn host_yield_if_expired(
    caller: &mut Caller<'_, '_>,
) -> ExecResult<HostYieldOutcome> {
    if !host_slice_expired(caller) {
        return Ok(HostYieldOutcome::Continue);
    }
    host_yield_now(caller)
}

/// Unconditionally suspends the guest fiber and reports the resumed slice's `signal_pending` flag.
pub(crate) fn host_yield_now(
    caller: &mut Caller<'_, '_>,
) -> ExecResult<HostYieldOutcome> {
    let (os, pid) = (caller.data().os(), caller.data().pid());
    suspend_caller_fiber(caller)?;
    let signal_pending = os.process_slice_state(pid).is_some_and(|s| s.take_signal_pending());
    Ok(HostYieldOutcome::Yielded { signal_pending })
}

pub(crate) fn suspend_for_dlfcn(
    caller: &mut Caller<'_, '_>,
    os: &Os,
    (pid, tid): (i32, i32),
    mem: Memory,
    req: PendingDlfcn,
) -> ExecResult<i64> {
    os.set_pending_dlfcn(tid, req);
    suspend_caller_fiber(caller)?;
    let res = os.take_dlfcn_result(tid).unwrap_or(-1);
    finish_caller_return(caller, os, pid, tid, os.process_memory(pid).unwrap_or(mem), res)
}

fn apply_syscall_control(
    caller: &mut Caller<'_, '_>,
    os: &Os,
    pid: i32,
    tid: i32,
    mem: Memory,
    ctrl: SyscallControl,
) -> ExecResult<i64> {
    match ctrl {
        SyscallControl::Fork(req) => {
            {
                let mut kernel = lock_caller_kernel(os)?;
                if let Some(t) = kernel.threads.get_mut(&tid) {
                    t.fork_requested = Some(req);
                }
            }
            finish_caller_return(caller, os, pid, tid, mem, 0)
        }
        SyscallControl::Spawn(req) => {
            if let Err(e) = validate_exec_bytes(os, &req.image.wasm_bytes, &req.image.exe_path)? {
                {
                    let mut kernel = lock_caller_kernel(os)?;
                    kernel.release_fd_table(req.fds);
                }
                return finish_caller_return(caller, os, pid, tid, mem, e.to_syscall_ret());
            }
            let queued = {
                let mut kernel = lock_caller_kernel(os)?;
                if let Some(t) = kernel.threads.get_mut(&tid) {
                    t.spawn_requested = Some(*req);
                    Ok(())
                } else {
                    kernel.release_fd_table(req.fds);
                    Err(Errno::Esrch)
                }
            };
            if let Err(e) = queued {
                return finish_caller_return(caller, os, pid, tid, mem, e.to_syscall_ret());
            }
            suspend_caller_fiber(caller)?;
            let res = {
                let mut kernel = lock_caller_kernel(os)?;
                kernel
                    .threads
                    .get_mut(&tid)
                    .and_then(|t| t.spawn_result.take())
                    .unwrap_or_else(|| Errno::Eagain.to_syscall_ret())
            };
            let cur_mem = os.process_memory(pid).unwrap_or(mem);
            finish_caller_return(caller, os, pid, tid, cur_mem, res)
        }
        SyscallControl::CloneThread(req) => {
            let default_tid = i64::from(req.child_tid);
            if let Some(t) = lock_caller_kernel(os)?.threads.get_mut(&tid) {
                t.clone_thread_requested = Some(req);
            }
            suspend_caller_fiber(caller)?;
            let res = lock_caller_kernel(os)?
                .threads
                .get_mut(&tid)
                .and_then(|t| t.clone_result.take())
                .unwrap_or(default_tid);
            finish_caller_return(caller, os, pid, tid, os.process_memory(pid).unwrap_or(mem), res)
        }
        SyscallControl::Dlopen(req) => {
            if let Some(t) = lock_caller_kernel(os)?.threads.get_mut(&tid) {
                t.dlopen_requested = Some(req);
            }
            suspend_caller_fiber(caller)?;
            let res = lock_caller_kernel(os)?
                .threads
                .get_mut(&tid)
                .and_then(|t| t.dlopen_result.take())
                .unwrap_or(-1);
            finish_caller_return(caller, os, pid, tid, os.process_memory(pid).unwrap_or(mem), res)
        }
        SyscallControl::DlSym { handle, name, out_addr, err_buf, err_cap } => {
            let caller_modules = if handle == wasmos_kernel::dylink::RTLD_NEXT_HANDLE {
                caller.frames(ENGINE_BACKTRACE_MAX_FRAMES, 0).iter().filter_map(|frame| frame.module).collect()
            } else {
                Vec::new()
            };
            let req = PendingDlfcn::Sym { handle, name, out_addr, err_buf, err_cap, caller_modules };
            suspend_for_dlfcn(caller, os, (pid, tid), mem, req)
        }
        SyscallControl::DlClose { handle } => {
            suspend_for_dlfcn(caller, os, (pid, tid), mem, PendingDlfcn::Close { handle })
        }
        SyscallControl::DlAddr { addr, info_ptr } => {
            suspend_for_dlfcn(caller, os, (pid, tid), mem, PendingDlfcn::Addr { addr, info_ptr })
        }
        SyscallControl::MapCode { result, addr, offset, path } => {
            suspend_for_dlfcn(caller, os, (pid, tid), mem, PendingDlfcn::MapCode { result, addr, offset, path })
        }
        SyscallControl::GrowMemory { .. } => Ok(Errno::Enomem.to_syscall_ret()),
        SyscallControl::Yield => {
            let _ = host_yield_now(caller)?;
            let cur_mem = os.process_memory(pid).unwrap_or(mem);
            finish_caller_return(caller, os, pid, tid, cur_mem, 0)
        }
        SyscallControl::Exec(req) => {
            let queued = {
                let mut kernel = lock_caller_kernel(os)?;
                if let Some(t) = kernel.threads.get_mut(&tid) {
                    t.exec_requested = Some(*req);
                    Ok(())
                } else {
                    Err(Errno::Esrch)
                }
            };
            if let Err(e) = queued {
                return finish_caller_return(caller, os, pid, tid, mem, e.to_syscall_ret());
            }
            suspend_caller_fiber(caller)?;
            let res = {
                let mut kernel = lock_caller_kernel(os)?;
                kernel
                    .threads
                    .get_mut(&tid)
                    .and_then(|t| t.exec_result.take())
                    .unwrap_or_else(|| Errno::Enoexec.to_syscall_ret())
            };
            let cur_mem = os.process_memory(pid).unwrap_or(mem);
            finish_caller_return(caller, os, pid, tid, cur_mem, res)
        }
        SyscallControl::ExitThread { code } => {
            if let Some(t) = lock_caller_kernel(os)?.threads.get_mut(&tid) {
                t.thread_exit_code = Some(code);
            }
            Err(HostTrap::ControlUnwind.into())
        }
        SyscallControl::ExitGroup { code } => {
            if let Some(p) = lock_caller_kernel(os)?.processes.get_mut(&pid) {
                let _ = p.latch_group_exit((code & 0xff) << 8);
            }
            Err(HostTrap::ControlUnwind.into())
        }
        SyscallControl::TerminateSignal { sig } => {
            let bt = is_crash_signal(sig)
                .then(|| caller.frames(ENGINE_BACKTRACE_MAX_FRAMES, ENGINE_BACKTRACE_STACK_WORDS));
            let modules = bt.as_ref().map(|_| os.process_modules(pid)).unwrap_or_default();
            let exe_path = {
                let mut kernel = lock_caller_kernel(os)?;
                if let Some(p) = kernel.processes.get_mut(&pid) {
                    let _ = p.latch_group_exit(i32::from(sig));
                    Some(p.exe_path.clone())
                } else {
                    None
                }
            };
            if let (Some(bt), Some(exe_path)) = (bt, exe_path) {
                let report = build_crash_report_from_backtrace(
                    pid, tid, exe_path, sig, CrashReason::Signal, &bt, &modules,
                );
                lock_caller_kernel(os)?.crashes.push(report);
            }
            Err(HostTrap::ControlUnwind.into())
        }
        SyscallControl::OomKill(diag) => {
            os.trigger_oom_kill(*diag);
            Err(HostTrap::ControlUnwind.into())
        }
    }
}

/// The calling thread's `__stack_pointer`, or 0 if it has none.
fn thread_sp(caller: &Caller<'_, '_>) -> u64 {
    let (os, tid) = (caller.data().os(), caller.data().current_tid());
    os.thread_stack_pointer(tid)
        .and_then(|g| caller.global(g).ok())
        .and_then(|sp| sp.i64())
        .map_or(0, i64::cast_unsigned)
}

/// Executes any syscall via `docs/arch.md` §4.4 & §5.2 (`Done` / `Block` / `Control`). `sp` is
/// the caller's stack pointer for the one call that asks where its stack is, and 0 otherwise.
pub(crate) fn run_syscall(
    caller: &mut Caller<'_, '_>,
    sp: u64,
    handler: SyscallHandler,
    call_args: &[u64],
) -> ExecResult<i64> {
    let (os, pid, tid) = {
        let d = caller.data();
        (d.os(), d.pid(), d.current_tid())
    };
    if pid <= 0 {
        return Err(HostTrap::FaultSignal(SIGILL).into());
    }

    let mut first = true;
    loop {
        let mem = os
            .process_memory(pid)
            .ok_or_else(|| HostTrap::KernelBug(format!("missing active memory for pid {pid}")))?;

        let outcome = {
            let mut guest_mem = ProcMem::for_caller(caller, mem)?;
            let mut kernel = lock_caller_kernel(os)?;
            if first {
                begin_syscall(&mut kernel, tid);
                first = false;
            }
            let mut ctx = SyscallCtx::new(&mut kernel, pid, tid, sp, &mut guest_mem);
            run_handler_step(&mut ctx, |c| handler(c, call_args))
        };

        match outcome {
            SyscallOutcome::Done(v) => return Ok(v),
            SyscallOutcome::Block => suspend_caller_fiber(caller)?,
            SyscallOutcome::Control(SyscallControl::GrowMemory { delta_pages }) => {
                let old_pages = mem.size(caller.store())?;
                let next_state = match kernel_memory_grow(&*caller, mem, delta_pages) {
                    Ok(_) => SyscallBlockState::MemoryGrown {
                        base_addr: old_pages.saturating_mul(PAGE_SIZE),
                        pages: delta_pages,
                    },
                    Err(_) => SyscallBlockState::MemoryGrowFailed,
                };
                let mut kernel = lock_caller_kernel(os)?;
                if let Some(t) = kernel.threads.get_mut(&tid) {
                    t.block_state = next_state;
                }
            }
            SyscallOutcome::Control(ctrl) => {
                return apply_syscall_control(caller, os, pid, tid, mem, ctrl);
            }
        }
    }
}

/// The host functions of the `linux.SYS_*` imports: one of each for an engine, shared by every
/// process of every OS on it (`docs/arch.md` §3.4; `docs/arch-plan.md` M1-07). A store gets a
/// function of its own only for what a module of it imports.
pub(crate) struct Linker {
    syscalls: HashMap<&'static str, SharedFunc>,
}

impl Linker {
    /// What `import` is bound to in `store`, if it is one of the kernel's and of the type
    /// the kernel has it.
    pub(crate) fn try_get_by_import(&self, store: &wasmos_wasm_engine::Store, import: &ImportType) -> Option<Extern> {
        if import.module != LINUX_MODULE {
            return None;
        }
        let shared = self.syscalls.get(import.name.as_str())?;
        let ExternType::Func(wanted) = &import.ty else { return None };
        (shared.ty() == wanted).then(|| shared.in_store(store).ok()).flatten().map(Extern::Func)
    }
}

/// Builds the one set of host functions an [`Engine`] has. Nothing changes it afterwards.
pub(crate) fn build_shared_linker(engine: &Engine) -> Result<Linker, KernelBug> {
    let mut syscalls = HashMap::with_capacity(SYSCALL_SPECS.len());
    for spec in SYSCALL_SPECS {
        let func = syscall_import(engine, spec).map_err(KernelBug::Engine)?;
        syscalls.insert(spec.import_name, func);
    }
    Ok(Linker { syscalls })
}

#[derive(Clone, Copy)]
enum SyscallDispatchKind {
    Static(SyscallHandler),
    SigDeliver,
    Fallback,
    Backtrace,
    BacktraceSymbolize,
    ClockGettime(SyscallHandler),
    Gettimeofday,
}

/// Attempts the lock-free wall/monotonic clock fast path for `(dyn_nr, call_args)`.
pub(crate) fn try_fast_clock_syscall(
    caller: &Caller<'_, '_>,
    dyn_nr: u32,
    call_args: &[u64],
) -> Option<ExecResult<i64>> {
    try_fast_untyped_clock(caller.data(), dyn_nr, call_args)
}

/// The arguments of a call as the kernel takes them: each a 64-bit word, an `i32` extended
/// with its sign. They come as the engine's raw slots, with no value made of each.
fn raw_args(params: &[WasmScalar], slots: &[RawVal]) -> [u64; 8] {
    let mut raw = [0_u64; 8];
    for ((word, param), slot) in raw.iter_mut().zip(params).zip(slots) {
        *word = match param {
            WasmScalar::I32 => i64::from(slot.u32().cast_signed()).cast_unsigned(),
            WasmScalar::I64 => slot.u64(),
        };
    }
    raw
}

fn dispatch_syscall(
    caller: &mut Caller<'_, '_>,
    dispatch: SyscallDispatchKind,
    needs_sp: bool,
    raw: &[u64; 8],
) -> ExecResult<i64> {
    match dispatch {
        SyscallDispatchKind::Static(h) => {
            let sp = if needs_sp { thread_sp(caller) } else { 0 };
            run_syscall(caller, sp, h, raw)
        }
        SyscallDispatchKind::ClockGettime(h) => {
            let [clk_id, ptr, ..] = *raw;
            let clk = i32::try_from(clk_id.cast_signed()).unwrap_or(i32::MAX);
            match try_fast_clock_gettime(caller.data(), clk, ptr) {
                Some(res) => res,
                None => run_syscall(caller, 0, h, &[clk_id, ptr]),
            }
        }
        SyscallDispatchKind::Gettimeofday => fast_gettimeofday(caller.data(), raw.first().copied().unwrap_or(0)),
        SyscallDispatchKind::SigDeliver => {
            let (os, pid, _) = caller_task(caller);
            crate::sig_handler_type::sigdeliver(caller, &os, pid, raw)
        }
        SyscallDispatchKind::Fallback => {
            let dyn_nr = u32::try_from(raw.first().copied().unwrap_or(u64::MAX)).unwrap_or(u32::MAX);
            let call_args = raw.get(1..).unwrap_or(&[]);
            if let Some(res) = try_fast_untyped_clock(caller.data(), dyn_nr, call_args) {
                res
            } else {
                let sp = if dyn_nr == nr::SIGALTSTACK { thread_sp(caller) } else { 0 };
                run_syscall(caller, sp, lookup_nr_handler(dyn_nr), call_args)
            }
        }
        SyscallDispatchKind::Backtrace => {
            let task = caller_task(caller);
            crate::linker_backtrace::run_backtrace_import(caller, task, false, raw)
        }
        SyscallDispatchKind::BacktraceSymbolize => {
            let task = caller_task(caller);
            crate::linker_backtrace::run_backtrace_import(caller, task, true, raw)
        }
    }
}

/// The host function of one `linux.SYS_*` import of `SYSCALL_SPECS`. Its arguments are
/// integers and its result one `i64`, so it reads and writes the engine's slots itself.
fn syscall_import(engine: &Engine, spec: &'static wasmos_abi::syscalls::SyscallSpec) -> Result<SharedFunc, wasmos_wasm_engine::Error> {
    let params: Vec<ValType> = spec
        .params
        .iter()
        .map(|p| match p {
            WasmScalar::I32 => ValType::I32,
            WasmScalar::I64 => ValType::I64,
        })
        .collect();
    let func_ty = FuncType::new(params, [ValType::I64]);
    let dispatch = match spec.import_name {
        "SYS__syscall" => SyscallDispatchKind::Fallback,
        "SYS_sigdeliver" => SyscallDispatchKind::SigDeliver,
        "SYS_backtrace" => SyscallDispatchKind::Backtrace,
        "SYS_backtrace_symbolize" => SyscallDispatchKind::BacktraceSymbolize,
        "SYS_clock_gettime" => SyscallDispatchKind::ClockGettime(lookup_import_handler(spec.import_name, spec.nr)),
        "SYS_gettimeofday" => SyscallDispatchKind::Gettimeofday,
        _ => SyscallDispatchKind::Static(lookup_import_handler(spec.import_name, spec.nr)),
    };
    let needs_sp = spec.nr == Some(nr::SIGALTSTACK);
    let params = spec.params;
    SharedFunc::new_raw(engine, func_ty, move |caller, slots| {
        let raw = raw_args(params, slots);
        let mut caller = Caller::new(caller)?;
        let ret = dispatch_syscall(&mut caller, dispatch, needs_sp, &raw).map_err(|err| into_engine(&caller, err))?;
        if let Some(slot) = slots.first_mut() {
            slot.set_u64(ret.cast_unsigned());
        }
        Ok(())
    })
}
