//! Process and thread teardown (`finish_single_thread`, `finish_process`) and lifecycle re-exports.
//!
//! Upholds `docs/arch.md` §3.3 & Invariant I8: exiting the last thread of a process drops its
//! [`ProcessVm`] and `wasmtime::Store` immediately while leaving only the engine-free
//! [`ZombieChild`] record in [`wasmos_kernel::state::KernelState`] until reaped.

#![forbid(unsafe_code)]

pub(crate) mod exec_spawn;
pub(crate) mod fork;
pub(crate) mod threads;

use wasmos_kernel::mem::GuestMemory;
use wasmos_kernel::mm::insert_free_vma;
use wasmos_kernel::state::{ThreadEntry, ZombieChild};
use wasmos_kernel::sync::walk_robust_list;
use wasmos_kernel::syscall::mm::flush_shared_mmaps_range_mem;
use wasmos_kernel::syscall::seam::SyscallBlockState;
use wasmtime::{ExternType, Instance, Module, Mutability, Store, Val};

pub(crate) use self::exec_spawn::{exec_replace_process, spawn_new_process};
use crate::error::KernelBug;
use crate::memory::{FORK_FRAME_BUF_BYTES, with_os_kernel_and_mem};
use crate::os::Os;
use crate::process_vm::{PostStep, ProcessVm};
use crate::state::StoreData;

/// Store-independent scalar snapshot of a mutable exported Wasm global across `fork()`.
#[derive(Clone, Copy)]
pub(super) enum SavedGlobalVal {
    I32(i32),
    I64(i64),
    F32(u32),
    F64(u64),
    V128(u128),
}

impl SavedGlobalVal {
    fn from_val(val: Val) -> Option<Self> {
        match val {
            Val::I32(v) => Some(Self::I32(v)),
            Val::I64(v) => Some(Self::I64(v)),
            Val::F32(v) => Some(Self::F32(v)),
            Val::F64(v) => Some(Self::F64(v)),
            Val::V128(v) => Some(Self::V128(v.as_u128())),
            _ => None,
        }
    }

    fn to_val(self) -> Val {
        match self {
            Self::I32(v) => Val::I32(v),
            Self::I64(v) => Val::I64(v),
            Self::F32(v) => Val::F32(v),
            Self::F64(v) => Val::F64(v),
            Self::V128(v) => Val::V128(v.into()),
        }
    }
}

pub(super) fn snapshot_mutable_globals(
    store: &mut Store<StoreData>,
    module: &Module,
    instance: &Instance,
) -> Vec<(String, SavedGlobalVal)> {
    let mut out = Vec::new();
    for exp in module.exports() {
        let name = exp.name();
        if matches!(name, "__stack_pointer" | "__tls_base" | "__kernel_block") {
            continue;
        }
        if matches!(exp.ty(), ExternType::Global(gt) if gt.mutability() == Mutability::Var) {
            if let Some(g) = instance.get_global(&mut *store, name) {
                if let Some(saved) = SavedGlobalVal::from_val(g.get(&mut *store)) {
                    out.push((name.to_string(), saved));
                }
            }
        }
    }
    out
}

pub(super) fn restore_mutable_globals(
    store: &mut Store<StoreData>,
    instance: &Instance,
    globals: &[(String, SavedGlobalVal)],
) -> Result<(), KernelBug> {
    for (name, val) in globals {
        if let Some(g) = instance.get_global(&mut *store, name) {
            g.set(&mut *store, val.to_val())
                .map_err(KernelBug::Engine)?;
        }
    }
    Ok(())
}

pub(super) fn build_thread_entry(
    tid: i32,
    pid: i32,
    kb_addr: u64,
    frame_buf_addr: Option<u64>,
    extra_tls_vma: Option<(u64, u64)>,
    sig_blocked: u64,
    clear_child_tid: u64,
) -> ThreadEntry {
    ThreadEntry {
        tid,
        pid,
        kb_addr,
        frame_buf_addr,
        extra_tls_vma,
        sig_blocked,
        sig_pending: 0,
        clear_child_tid,
        robust_list_head: 0,
        wait_reason: None,
        block_state: SyscallBlockState::Fresh,
        thread_exit_code: None,
        fork_requested: None,
        clone_thread_requested: None,
        clone_result: None,
        dlopen_requested: None,
        dlopen_result: None,
        spawn_requested: None,
        spawn_result: None,
        exec_requested: None,
        exec_result: None,
    }
}

pub(super) fn remove_kernel_threads(os: &Os, pid: i32, tids: &[i32]) -> Result<(), KernelBug> {
    let mut k = os.lock_kernel()?;
    k.run_queue.retain(|t| !tids.contains(t));
    k.futex_waiters.retain(|w| !tids.contains(&w.tid));
    k.sig2.forget_process(pid);
    for &tid in tids {
        k.sig2.forget_thread(tid);
        k.threads.remove(&tid);
    }
    Ok(())
}

/// Removes `pid` from [`wasmos_kernel::state::KernelState`], closes descriptors, reparents
/// children to PID 1, records [`ZombieChild`], and wakes `wait4` after its [`ProcessVm`] has
/// already been dropped.
pub(super) fn finish_kernel_process(
    os: &Os,
    pid: i32,
    wait_status: i32,
) -> Result<PostStep, KernelBug> {
    let removed_proc = os.lock_kernel()?.processes.remove(&pid);
    let Some(proc_entry) = removed_proc else {
        return Ok(PostStep::ProcessExited {
            pid1_exited: pid == 1,
        });
    };
    remove_kernel_threads(os, pid, &proc_entry.threads)?;

    let mut k = os.lock_kernel()?;
    k.release_all_locks_for_pid(pid);
    k.release_fd_table(proc_entry.fds);
    for child in k.processes.values_mut() {
        if child.ppid == pid {
            child.ppid = 1;
        }
    }
    k.zombies.insert(
        pid,
        ZombieChild {
            ppid: proc_entry.ppid,
            pgid: proc_entry.pgid,
            wait_status,
        },
    );
    k.wake_wait4_parent(proc_entry.ppid);
    Ok(PostStep::ProcessExited {
        pid1_exited: pid == 1,
    })
}

/// Terminates a single thread (`SYS_exit` or returning from thread entry).
pub(crate) fn finish_single_thread(
    os: &Os,
    mut proc_vm: Box<ProcessVm>,
    tid: i32,
    exit_code: i32,
) -> Result<PostStep, KernelBug> {
    let removed_thread = {
        let mut k = os.lock_kernel()?;
        k.run_queue.retain(|&t| t != tid);
        k.futex_waiters.retain(|w| w.tid != tid);
        k.sig2.forget_thread(tid);
        k.threads.remove(&tid)
    };
    proc_vm.abort_and_remove_thread(tid);
    let Some(thread_entry) = removed_thread else {
        return Ok(PostStep::Keep(proc_vm));
    };

    let pid = thread_entry.pid;
    let mem = proc_vm.memory;
    let proc_info = {
        let mut k = os.lock_kernel()?;
        k.processes.get_mut(&pid).map(|p| {
            p.threads.retain(|&t| t != tid);
            (p.mem_id, p.threads.is_empty())
        })
    };
    let Some((mem_id, is_last_thread)) = proc_info else {
        return Ok(PostStep::Keep(proc_vm));
    };

    with_os_kernel_and_mem(os, &mut proc_vm.store, mem, |kernel, slice_mem| {
        walk_robust_list(kernel, slice_mem, mem_id, tid, thread_entry.robust_list_head);
    })?;

    if is_last_thread {
        return finish_process(os, proc_vm, (exit_code & 0xff) << 8);
    }

    {
        let mut k = os.lock_kernel()?;
        if let Some(p) = k.processes.get_mut(&pid) {
            if let Some(fb_addr) = thread_entry.frame_buf_addr {
                insert_free_vma(&mut p.free_vmas, fb_addr, FORK_FRAME_BUF_BYTES);
            }
            if let Some((vma_addr, vma_len)) = thread_entry.extra_tls_vma {
                insert_free_vma(&mut p.free_vmas, vma_addr, vma_len);
            }
        }
    }

    if thread_entry.clear_child_tid != 0 {
        with_os_kernel_and_mem(os, &mut proc_vm.store, mem, |kernel, slice_mem| {
            if slice_mem.write_u32(thread_entry.clear_child_tid, 0).is_ok() {
                let _ = kernel.futex_wake((mem_id, thread_entry.clear_child_tid), u32::MAX, 1);
            }
        })?;
    }
    Ok(PostStep::Keep(proc_vm))
}

/// Tears down process `pid`, flushing `MAP_SHARED` mappings, dropping its [`ProcessVm`] and
/// `wasmtime::Store`, closing open file descriptors, reparenting children to PID 1, and waking
/// `wait4` (`docs/arch.md` §3.3).
pub(crate) fn finish_process(
    os: &Os,
    mut proc_vm: Box<ProcessVm>,
    wait_status: i32,
) -> Result<PostStep, KernelBug> {
    let pid = proc_vm.pid;
    let mem = proc_vm.memory;
    with_os_kernel_and_mem(os, &mut proc_vm.store, mem, |kernel, slice_mem| {
        let _ = flush_shared_mmaps_range_mem(kernel, slice_mem, pid, None);
    })?;
    drop(proc_vm);
    finish_kernel_process(os, pid, wait_status)
}
