//! The shim around `libc.so`'s `dlclose` in a dynamically linked process.

#![forbid(unsafe_code)]

use wasmos_kernel::signal::SIGILL;
use wasmos_kernel::syscall::seam::begin_syscall;
use wasmos_wasm_engine::{Func, FuncType, Val, ValType};

use crate::fault::HostTrap;
use crate::linker::{caller_task, lock_caller_kernel, suspend_for_dlfcn, val_to_raw_u64};
use crate::os_instance::PendingDlfcn;
use crate::proc_store::{Store, host_func};

/// Wraps `libc.so`'s `dlclose` when `libc.so` does not import `linux.SYS_dlclose` directly:
/// validates `handle` against loaded `dylink.0` modules (`0` on valid handle) and delegates
/// invalid handles to `libc`'s `stub_invalid_handle` so musl populates thread-local `dlerror()`.
pub(crate) fn make_libc_dlclose_shim(store: &Store, orig_dlclose: Func) -> Func {
    let Ok(fty) = orig_dlclose.ty(store) else { return orig_dlclose };
    if fty != FuncType::new([ValType::I64], [ValType::I32]) {
        return orig_dlclose;
    }
    let shim = host_func(store, fty, move |caller, args, results| {
        let handle_u64 = args.first().map_or(0, val_to_raw_u64);
        let handle = i64::from_ne_bytes(handle_u64.to_ne_bytes());
        let (os, pid, tid) = caller_task(caller);
        if pid <= 0 {
            return Err(HostTrap::FaultSignal(SIGILL).into());
        }
        let mem = os
            .process_memory(pid)
            .ok_or_else(|| HostTrap::KernelBug(format!("missing active memory for pid {pid}")))?;
        begin_syscall(&mut *lock_caller_kernel(&os)?, tid);
        let ret = suspend_for_dlfcn(caller, &os, (pid, tid), mem, PendingDlfcn::Close { handle })?;
        if ret == 0 {
            if let Some(slot) = results.first_mut() {
                *slot = Val::I32(0);
            }
            return Ok(());
        }
        let out = caller.call(orig_dlclose, args)?;
        for (slot, value) in results.iter_mut().zip(out) {
            *slot = value;
        }
        Ok(())
    });
    shim.unwrap_or(orig_dlclose)
}
