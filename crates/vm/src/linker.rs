//! Wasmtime `Linker` registration for `linux.SYS_*` imports and safepoint signal-poll arming.
//!
//! Executes every syscall exclusively through the `docs/arch.md` §5.2 [`SyscallCtx`] seam
//! (`Done` / `Block` / `Control`), resolving handlers from the ABI-driven dispatch table and
//! dropping all borrows of [`KernelState`] and [`SliceGuestMem`] before any fiber suspension
//! or linear-memory growth (Invariants I4–I6).

#![forbid(unsafe_code)]

use wasmos_abi::syscalls::{LINUX_MODULE, SYSCALL_SPECS, WasmScalar, nr};
use wasmos_abi::{Errno, PAGE_SIZE};
use wasmos_kernel::mem::SliceGuestMem;
use wasmos_kernel::signal::delivery::publish_pending_mem;
use wasmos_kernel::syscall::dispatch::{
    SyscallHandler, lookup_import_handler, lookup_nr_handler,
};
use wasmos_kernel::syscall::seam::{
    SyscallBlockState, SyscallControl, SyscallCtx, SyscallOutcome, begin_syscall,
    finish_control_return, run_handler_step,
};
use wasmtime::{Caller, Engine, FuncType, Linker, Memory, Store, Val, ValType};

use crate::dylink::dlfcn::{vm_dladdr, vm_dlclose, vm_dlsym};
use crate::error::KernelBug;
use crate::fault::{HostTrap, VmError};
use crate::memory::{kernel_memory_grow_on_fiber, with_store_kernel_and_mem};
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

fn validate_exec_bytes(
    caller: &mut Caller<'_, StoreState>,
    exe_path: &str,
    wasm_bytes: &[u8],
) -> Result<Result<(), Errno>, HostTrap> {
    if caller.data().kernel.bin_bytes.contains_key(exe_path) {
        return Ok(Ok(()));
    }
    match caller.data_mut().vm.compile_cached(wasm_bytes) {
        Ok(_) => Ok(Ok(())),
        Err(VmError::Guest(fault)) => Ok(Err(fault.errno())),
        Err(VmError::Bug(bug)) => Err(HostTrap::KernelBug(bug.to_string())),
    }
}

fn suspend_caller_fiber(caller: &mut Caller<'_, StoreState>) -> wasmtime::Result<()> {
    caller
        .suspend_fiber()
        .map_err(|e| HostTrap::KernelBug(format!("suspend_fiber failed: {e:#}")).into())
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
            if let Err(e) = validate_exec_bytes(caller, &req.image.exe_path, &req.image.wasm_bytes)? {
                caller.data_mut().kernel.release_fd_table(req.fds);
                return Ok(finish_caller_return(caller, mem, e.to_syscall_ret()));
            }
            match caller.data_mut().kernel.active_thread_mut() {
                Ok(t) => t.spawn_requested = Some(*req),
                Err(e) => {
                    caller.data_mut().kernel.release_fd_table(req.fds);
                    return Ok(finish_caller_return(caller, mem, e.to_syscall_ret()));
                }
            }
            suspend_caller_fiber(caller)?;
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
            let default_tid = i64::from(req.child_tid);
            if let Ok(t) = caller.data_mut().kernel.active_thread_mut() {
                t.clone_thread_requested = Some(req);
            }
            suspend_caller_fiber(caller)?;
            let res = caller
                .data_mut()
                .kernel
                .active_thread_mut()
                .ok()
                .and_then(|t| t.clone_result.take())
                .unwrap_or(default_tid);
            let cur_mem = caller.data().active_memory().unwrap_or(mem);
            Ok(finish_caller_return(caller, cur_mem, res))
        }
        SyscallControl::Dlopen(req) => {
            if let Ok(t) = caller.data_mut().kernel.active_thread_mut() {
                t.dlopen_requested = Some(req);
            }
            suspend_caller_fiber(caller)?;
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
        SyscallControl::DlSym {
            handle,
            name,
            out_addr,
            err_buf,
            err_cap,
        } => {
            let res = vm_dlsym(caller, handle, &name, out_addr, err_buf, err_cap);
            let cur_mem = caller.data().active_memory().unwrap_or(mem);
            Ok(finish_caller_return(caller, cur_mem, res))
        }
        SyscallControl::DlClose { handle } => {
            let res = vm_dlclose(caller, handle);
            Ok(finish_caller_return(caller, mem, res))
        }
        SyscallControl::DlAddr { addr, info_ptr } => {
            let res = vm_dladdr(caller, addr, info_ptr);
            let cur_mem = caller.data().active_memory().unwrap_or(mem);
            Ok(finish_caller_return(caller, cur_mem, res))
        }
        SyscallControl::GrowMemory { .. } => Ok(Errno::Enomem.to_syscall_ret()),
        SyscallControl::Yield => {
            suspend_caller_fiber(caller)?;
            let cur_mem = caller.data().active_memory().unwrap_or(mem);
            Ok(finish_caller_return(caller, cur_mem, 0))
        }
        SyscallControl::Exec(req) => {
            if let Err(e) = validate_exec_bytes(caller, &req.exe_path, &req.wasm_bytes)? {
                return Ok(finish_caller_return(caller, mem, e.to_syscall_ret()));
            }
            if let Ok(p) = caller.data_mut().kernel.active_proc_mut() {
                p.exec_requested = Some(req);
            }
            Err(HostTrap::ControlUnwind.into())
        }
        SyscallControl::ExitThread { code } => {
            if let Ok(t) = caller.data_mut().kernel.active_thread_mut() {
                t.thread_exit_code = Some(code);
            }
            Err(HostTrap::ControlUnwind.into())
        }
        SyscallControl::ExitGroup { code } => {
            if let Ok(p) = caller.data_mut().kernel.active_proc_mut() {
                p.group_exit_status = Some((code & 0xff) << 8);
            }
            Err(HostTrap::ControlUnwind.into())
        }
        SyscallControl::TerminateSignal { sig } => {
            if let Ok(p) = caller.data_mut().kernel.active_proc_mut() {
                p.group_exit_status = Some(i32::from(sig));
            }
            Err(HostTrap::ControlUnwind.into())
        }
    }
}

/// Executes any syscall via `docs/arch.md` §5.2 (`Done` / `Block` / `Control`).
fn run_syscall(
    caller: &mut Caller<'_, StoreState>,
    needs_sp: bool,
    handler: SyscallHandler,
    call_args: &[u64],
) -> wasmtime::Result<i64> {
    let sp = if needs_sp {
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
            .map_err(|e| HostTrap::KernelBug(format!("missing active memory: {e:?}")))?;

        let outcome = {
            let (slice, state) = mem.data_and_store_mut(&mut *caller);
            let mut guest_mem = SliceGuestMem(slice);
            let mut ctx = SyscallCtx::from_active(&mut state.kernel, sp, &mut guest_mem);
            run_handler_step(&mut ctx, |c| handler(c, call_args))
        };

        match outcome {
            SyscallOutcome::Done(v) => return Ok(v),
            SyscallOutcome::Block => suspend_caller_fiber(caller)?,
            SyscallOutcome::Control(SyscallControl::GrowMemory { delta_pages }) => {
                let old_pages = mem.size(&*caller);
                let next_state = match kernel_memory_grow_on_fiber(caller, mem, delta_pages) {
                    Ok(_) => SyscallBlockState::MemoryGrown {
                        base_addr: old_pages.saturating_mul(PAGE_SIZE),
                        pages: delta_pages,
                    },
                    Err(_) => SyscallBlockState::MemoryGrowFailed,
                };
                let tid = caller.data().kernel.current_tid;
                if let Some(t) = caller.data_mut().kernel.threads.get_mut(&tid) {
                    t.block_state = next_state;
                }
            }
            SyscallOutcome::Control(ctrl) => {
                return apply_syscall_control(caller, mem, ctrl);
            }
        }
    }
}

/// Registers every `linux.SYS_*` import from `SYSCALL_SPECS` onto `linker`.
pub(crate) fn register_syscalls(linker: &mut Linker<StoreState>) -> Result<(), KernelBug> {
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
        let is_fallback = spec.import_name == "SYS__syscall";
        let bound_handler = if is_fallback {
            None
        } else {
            Some(lookup_import_handler(spec.import_name, spec.nr))
        };
        let static_needs_sp = spec.nr == Some(nr::SIGALTSTACK);

        linker
            .func_new(
                LINUX_MODULE,
                spec.import_name,
                func_ty,
                move |mut caller, args, results| {
                    let mut raw = [0_u64; 8];
                    for (slot, val) in raw.iter_mut().zip(args.iter()) {
                        *slot = val_to_raw_u64(val);
                    }
                    let ret = if let Some(handler) = bound_handler {
                        run_syscall(&mut caller, static_needs_sp, handler, &raw)?
                    } else {
                        let dyn_nr = u32::try_from(raw[0]).unwrap_or(u32::MAX);
                        let sub_args = raw.get(1..).unwrap_or(&[]);
                        let handler = lookup_nr_handler(dyn_nr);
                        run_syscall(&mut caller, dyn_nr == nr::SIGALTSTACK, handler, sub_args)?
                    };
                    if let Some(slot) = results.first_mut() {
                        *slot = Val::I64(ret);
                    }
                    Ok(())
                },
            )
            .map_err(KernelBug::Engine)?;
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
