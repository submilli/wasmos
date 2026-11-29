//! Wasmtime `Linker` registration for `linux.SYS_*` imports and safepoint signal-poll arming.
//!
//! Executes ported syscalls directly through the `docs/arch.md` §5.2 [`SyscallCtx`] seam
//! (`Done` / `Block` / `Control`), dropping all borrows of [`KernelState`] and [`SliceGuestMem`]
//! before any fiber suspension (Invariant I5).

use wasmos_abi::Errno;
use wasmos_abi::syscalls::{LINUX_MODULE, SYSCALL_SPECS, WasmScalar, nr};
use wasmos_kernel::mem::SliceGuestMem;
use wasmos_kernel::signal::SIGKILL;
use wasmos_kernel::signal::delivery::publish_pending_mem;
use wasmos_kernel::syscall::SuspendError;
use wasmos_kernel::syscall::dispatch::dispatch_syscall;
use wasmos_kernel::syscall::seam::{
    SyscallControl, SyscallCtx, SyscallOutcome, begin_syscall, finish_control_return,
    resolve_ported_call, run_syscall_step,
};
use wasmtime::{Caller, Engine, FuncType, Linker, Memory, Store, Val, ValType};

use crate::error::KernelError;
use crate::memory::{CallerSyscallEnv, with_store_kernel_and_mem};
use crate::state::StoreState;

fn val_to_raw_u64(v: &Val) -> u64 {
    match v {
        Val::I64(x) => u64::from_ne_bytes(x.to_ne_bytes()),
        Val::I32(x) => {
            let ext = i64::from(*x);
            u64::from_ne_bytes(ext.to_ne_bytes())
        }
        _ => 0,
    }
}

fn finish_caller_return(caller: &mut Caller<'_, StoreState>, mem: Memory, ret: i64) -> i64 {
    let (slice, state) = mem.data_and_store_mut(caller);
    let mut guest_mem = SliceGuestMem(slice);
    finish_control_return(&mut state.kernel, &mut guest_mem, ret)
}

fn apply_syscall_control(
    caller: &mut Caller<'_, StoreState>,
    mem: Memory,
    ctrl: SyscallControl,
) -> wasmtime::Result<i64> {
    match ctrl {
        SyscallControl::Fork(req) => {
            if let Ok(t) = caller.data_mut().kernel.active_thread_mut() {
                t.fork_requested = Some(req);
            }
            Ok(finish_caller_return(caller, mem, 0))
        }
        SyscallControl::Spawn(req) => {
            match caller.data_mut().kernel.active_thread_mut() {
                Ok(t) => t.spawn_requested = Some(*req),
                Err(e) => {
                    caller.data_mut().kernel.release_fd_table(req.fds);
                    return Ok(finish_caller_return(caller, mem, e.to_syscall_ret()));
                }
            }
            caller
                .suspend_fiber()
                .map_err(|_| wasmtime::Error::msg("fiber_suspended_err"))?;
            let res = caller
                .data_mut()
                .kernel
                .active_thread_mut()
                .ok()
                .and_then(|t| t.spawn_result.take())
                .unwrap_or_else(|| Errno::Eagain.to_syscall_ret());
            let cur_mem = caller.data().active_memory().unwrap_or(mem);
            Ok(finish_caller_return(caller, cur_mem, res))
        }
        SyscallControl::CloneThread(req) => {
            let child_tid = i64::from(req.child_tid);
            if let Ok(t) = caller.data_mut().kernel.active_thread_mut() {
                t.clone_thread_requested = Some(req);
            }
            caller
                .suspend_fiber()
                .map_err(|_| wasmtime::Error::msg("fiber_suspended_err"))?;
            let cur_mem = caller.data().active_memory().unwrap_or(mem);
            Ok(finish_caller_return(caller, cur_mem, child_tid))
        }
        SyscallControl::Dlopen(req) => {
            if let Ok(t) = caller.data_mut().kernel.active_thread_mut() {
                t.dlopen_requested = Some(req);
            }
            caller
                .suspend_fiber()
                .map_err(|_| wasmtime::Error::msg("fiber_suspended_err"))?;
            let res = caller
                .data_mut()
                .kernel
                .active_thread_mut()
                .ok()
                .and_then(|t| t.dlopen_result.take())
                .unwrap_or(-1);
            let cur_mem = caller.data().active_memory().unwrap_or(mem);
            Ok(finish_caller_return(caller, cur_mem, res))
        }
        SyscallControl::Yield => {
            caller
                .suspend_fiber()
                .map_err(|_| wasmtime::Error::msg("fiber_suspended_err"))?;
            let cur_mem = caller.data().active_memory().unwrap_or(mem);
            Ok(finish_caller_return(caller, cur_mem, 0))
        }
        SyscallControl::Exec(req) => {
            if let Ok(p) = caller.data_mut().kernel.active_proc_mut() {
                p.exec_requested = Some(req);
            }
            Err(wasmtime::Error::msg("process_exec"))
        }
        SyscallControl::ExitThread { code } => {
            if let Ok(t) = caller.data_mut().kernel.active_thread_mut() {
                t.thread_exit_code = Some(code);
            }
            Err(wasmtime::Error::msg("thread_exit"))
        }
        SyscallControl::ExitGroup { code } => {
            if let Ok(p) = caller.data_mut().kernel.active_proc_mut() {
                p.group_exit_status = Some((code & 0xff) << 8);
            }
            Err(wasmtime::Error::msg("process_exit_group"))
        }
        SyscallControl::TerminateSignal { sig } => {
            if let Ok(p) = caller.data_mut().kernel.active_proc_mut() {
                p.group_exit_status = Some(i32::from(sig));
            }
            let msg = if sig == SIGKILL {
                "process_killed"
            } else {
                "process_signal_terminated"
            };
            Err(wasmtime::Error::msg(msg))
        }
    }
}

/// Executes a ported syscall via `docs/arch.md` §5.2 (`Done` / `Block` / `Control`).
fn run_ported_syscall(
    caller: &mut Caller<'_, StoreState>,
    sys_nr: u32,
    call_args: &[u64],
) -> wasmtime::Result<i64> {
    let sp = if sys_nr == nr::SIGALTSTACK {
        let tid = caller.data().kernel.current_tid;
        let sp_opt = caller.data().vm.thread(tid).ok().map(|tv| tv.stack_pointer);
        sp_opt
            .and_then(|g| g.get(&mut *caller).i64())
            .map_or(0, |v| u64::from_ne_bytes(v.to_ne_bytes()))
    } else {
        0
    };

    let init_tid = caller.data().kernel.current_tid;
    begin_syscall(&mut caller.data_mut().kernel, init_tid);

    loop {
        let mem = caller
            .data()
            .active_memory()
            .map_err(|e| wasmtime::Error::msg(format!("missing active memory: {e:?}")))?;

        let outcome = {
            let (slice, state) = mem.data_and_store_mut(&mut *caller);
            let mut guest_mem = SliceGuestMem(slice);
            let mut ctx = SyscallCtx::from_active(&mut state.kernel, sp, &mut guest_mem);
            run_syscall_step(&mut ctx, sys_nr, call_args)
        };

        match outcome {
            SyscallOutcome::Done(v) => return Ok(v),
            SyscallOutcome::Block => {
                caller
                    .suspend_fiber()
                    .map_err(|_| wasmtime::Error::msg("fiber_suspended_err"))?;
            }
            SyscallOutcome::Control(ctrl) => {
                return apply_syscall_control(caller, mem, ctrl);
            }
        }
    }
}

/// Registers every `linux.SYS_*` import from `SYSCALL_SPECS` onto `linker`.
pub(crate) fn register_syscalls(linker: &mut Linker<StoreState>) -> Result<(), KernelError> {
    let engine = linker.engine().clone();
    for spec in SYSCALL_SPECS {
        let params: Vec<ValType> = spec
            .params
            .iter()
            .map(|p| match p {
                WasmScalar::I32 => ValType::I32,
                WasmScalar::I64 => ValType::I64,
            })
            .collect();
        let func_ty = FuncType::new(&engine, params, [ValType::I64]);
        let nr_opt = spec.nr;
        let import_name = spec.import_name;

        linker.func_new(
            LINUX_MODULE,
            import_name,
            func_ty,
            move |mut caller, args, results| {
                let mut raw = [0_u64; 8];
                for (slot, val) in raw.iter_mut().zip(args.iter()) {
                    *slot = val_to_raw_u64(val);
                }
                let ret = if let Some((sys_nr, call_args)) =
                    resolve_ported_call(import_name, nr_opt, &raw)
                {
                    run_ported_syscall(&mut caller, sys_nr, call_args)?
                } else {
                    let mut env = CallerSyscallEnv::new(&mut caller);
                    dispatch_syscall(&mut env, import_name, nr_opt, &raw).map_err(
                        |SuspendError::Terminated(reason)| wasmtime::Error::msg(reason),
                    )?
                };
                if let Some(slot) = results.first_mut() {
                    *slot = Val::I64(ret);
                }
                Ok(())
            },
        )?;
    }
    Ok(())
}

/// Publishes `signal_pending` before stepping `tid`'s fiber and arms an engine-safepoint poll
/// on `store` when an unmasked handled signal is deliverable while `STATE_RUNNING` (`M0-20`).
pub(crate) fn prepare_step(engine: &Engine, store: &mut Store<StoreState>, tid: i32) {
    let mem_opt = store
        .data()
        .kernel
        .threads
        .get(&tid)
        .and_then(|t| store.data().vm.processes.get(&t.pid))
        .map(|p| p.memory);

    let want_poll = if let Some(mem) = mem_opt {
        with_store_kernel_and_mem(store, mem, |kernel, slice_mem| {
            publish_pending_mem(kernel, slice_mem, tid)
        })
    } else {
        false
    };

    if want_poll {
        store.set_epoch_deadline(1);
        engine.increment_epoch();
        store.request_signal_poll();
    } else {
        store.clear_signal_poll();
        store.set_epoch_deadline(1);
    }
}
