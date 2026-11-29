//! Wasmtime `Linker` registration for `linux.SYS_*` imports and safepoint signal-poll arming.

use wasmos_abi::syscalls::{LINUX_MODULE, SYSCALL_SPECS, WasmScalar};
use wasmos_kernel::signal::delivery::publish_pending_mem;
use wasmos_kernel::syscall::SuspendError;
use wasmos_kernel::syscall::dispatch::dispatch_syscall;
use wasmtime::{Engine, FuncType, Linker, Store, Val, ValType};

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
                let mut env = CallerSyscallEnv::new(&mut caller);
                let ret = dispatch_syscall(&mut env, import_name, nr_opt, &raw).map_err(
                    |SuspendError::Terminated(reason)| wasmtime::Error::msg(reason),
                )?;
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
