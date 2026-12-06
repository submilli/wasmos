//! Process and thread teardown (`finish_single_thread`, `finish_process`) and lifecycle re-exports.
//!
//! Upholds `docs/arch.md` §3.3 & Invariant I8: exiting the last thread of a process drops its
//! [`ProcessVm`] and `wasmtime::Store` immediately while leaving only the engine-free
//! [`ZombieChild`] record in [`wasmos_kernel::state::KernelState`] until reaped.

#![forbid(unsafe_code)]

pub(crate) mod exec_spawn;
pub(crate) mod fork;
mod fork_mem;
pub(crate) mod threads;

use wasmos_kernel::cputime::exit_usage_for_proc;
use wasmos_kernel::mem::GuestMemory;
use wasmos_kernel::state::ThreadEntry;
use wasmos_kernel::syscall::mm::{BindMmapTeardownPlan, take_bind_shared_mmap_teardown};
use wasmtime::{ExternType, Instance, Module, Mutability, Store, Val};

pub(crate) use self::exec_spawn::{exec_replace_process, spawn_new_process};
use crate::error::{KernelBug, OsOutcome};
use crate::memory::{
    FORK_FRAME_BUF_BYTES, WASM_PAGE_SIZE, free_kernel_vma, with_os_kernel_and_mem,
};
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
    tls_vmas: Vec<(u64, u64)>,
    sig_blocked: u64,
    clear_child_tid: u64,
) -> ThreadEntry {
    let mut entry = ThreadEntry::new(tid, pid, kb_addr);
    entry.frame_buf_addr = frame_buf_addr;
    entry.tls_vmas = tls_vmas;
    entry.sig_blocked = sig_blocked;
    entry.clear_child_tid = clear_child_tid;
    entry
}

/// Removes `pid` from [`wasmos_kernel::state::KernelState`] and [`crate::run_queue::OsRunQueue`],
/// closes descriptors, reparents children to PID 1, records [`ZombieChild`], and wakes `wait4`
/// after its [`ProcessVm`] has already been dropped.
pub(crate) fn finish_kernel_process(
    os: &Os,
    pid: i32,
    wait_status: i32,
) -> Result<PostStep, KernelBug> {
    let is_pid1 = pid == 1;
    let pid1_outcome = is_pid1.then(|| OsOutcome::from_wait_status(wait_status));
    let stray_vm = {
        let mut k = os.lock_kernel()?;
        k.flush_process_active_cpu_slice(pid);
        let Some(proc_entry) = k.processes.remove(&pid) else {
            let stray = os.sched.finish_exited_process(pid, pid1_outcome);
            drop(k);
            drop(stray);
            return Ok(PostStep::ProcessExited {
                pid1_exited: is_pid1,
            });
        };
        let exit_usage = exit_usage_for_proc(&proc_entry);
        let shown = proc_entry.exited();
        k.proc_run_queue.retain(|&p| p != pid);
        for &tid in &proc_entry.threads {
            let _ = k.mark_thread_dead(tid);
            k.sig2.forget_thread(tid);
        }
        k.sig2.forget_process(pid);
        k.forget_process_timers(pid);
        k.release_all_locks_for_pid(pid);
        k.release_fd_table(proc_entry.fds);
        if proc_entry.sid == pid {
            k.pty_disassociate_session(pid, true);
        }

        let mut reparented_to_init = false;
        for child in k.processes.values_mut() {
            if child.ppid == pid {
                child.ppid = 1;
                reparented_to_init = true;
            }
        }
        for z in k.zombies.values_mut() {
            if z.ppid == pid {
                z.ppid = 1;
                reparented_to_init = true;
            }
        }
        k.record_child_exit_with_usage(
            pid,
            proc_entry.ppid,
            proc_entry.pgid,
            wait_status,
            exit_usage,
            reparented_to_init,
        );
        if let Some(zombie) = k.zombies.get_mut(&pid) {
            zombie.shown = shown;
        }
        os.sched.finish_exited_process(pid, pid1_outcome)
    };
    drop(stray_vm);
    Ok(PostStep::ProcessExited {
        pid1_exited: is_pid1,
    })
}

/// Terminates a single thread (`SYS_exit` or returning from thread entry).
pub(crate) async fn finish_single_thread(
    os: &Os,
    mut proc_vm: Box<ProcessVm>,
    tid: i32,
    exit_code: i32,
) -> Result<PostStep, KernelBug> {
    let mem = proc_vm.memory;
    let exited = with_os_kernel_and_mem(os, &mut proc_vm.store, mem, |kernel, slice_mem| {
        let (pid, mem_id, robust_head) = kernel.threads.get(&tid).and_then(|t| {
            let p = kernel.processes.get(&t.pid)?;
            Some((t.pid, p.mem_id, t.robust_list_head))
        })?;
        kernel.exit_thread_futex_state(slice_mem, mem_id, tid, robust_head);
        kernel.sig2.forget_thread(tid);
        let thread_entry = kernel.mark_thread_dead(tid)?;
        let group_exit = match kernel.processes.get_mut(&pid) {
            Some(p) => {
                p.threads.retain(|&t| t != tid);
                if p.threads.is_empty() {
                    Some(p.latch_group_exit((exit_code & 0xff) << 8))
                } else {
                    p.group_exit_status
                }
            }
            None => Some((exit_code & 0xff) << 8),
        };
        Some((thread_entry, pid, mem_id, group_exit))
    })?;
    proc_vm.abort_and_remove_thread(tid);
    let Some((thread_entry, pid, mem_id, group_exit)) = exited else {
        return Ok(PostStep::Keep(proc_vm));
    };

    if let Some(wstatus) = group_exit {
        return finish_process(os, proc_vm, wstatus).await;
    }

    if thread_entry.kb_addr != 0 {
        free_kernel_vma(os, &mut proc_vm.store, mem, pid, thread_entry.kb_addr, WASM_PAGE_SIZE)?;
    }
    if let Some(fb_addr) = thread_entry.frame_buf_addr {
        free_kernel_vma(os, &mut proc_vm.store, mem, pid, fb_addr, FORK_FRAME_BUF_BYTES)?;
    }
    for (vma_addr, vma_len) in thread_entry.tls_vmas {
        free_kernel_vma(os, &mut proc_vm.store, mem, pid, vma_addr, vma_len)?;
    }

    let post_group_exit = with_os_kernel_and_mem(os, &mut proc_vm.store, mem, |kernel, slice_mem| {
        let ctid = thread_entry.clear_child_tid;
        if ctid != 0 && slice_mem.write_u32(ctid, 0).is_ok() && (ctid & 3) == 0 {
            let _ = kernel.futex_wake((mem_id, ctid), u32::MAX, 1);
        }
        let _ = kernel.retarget_process_signals_on_thread_exit(pid);
        kernel.processes.get(&pid).and_then(|p| p.group_exit_status)
    })?;
    if let Some(wstatus) = post_group_exit {
        return finish_process(os, proc_vm, wstatus).await;
    }
    Ok(PostStep::Keep(proc_vm))
}

/// Tears down process `pid`, flushing `MAP_SHARED` mappings (offloading host bind-mount writes),
/// dropping its [`ProcessVm`] and `wasmtime::Store`, closing open file descriptors, reparenting
/// children to PID 1, and waking `wait4` (`docs/arch.md` §3.3).
pub(crate) async fn finish_process(
    os: &Os,
    mut proc_vm: Box<ProcessVm>,
    wait_status: i32,
) -> Result<PostStep, KernelBug> {
    let pid = proc_vm.pid;
    let mem = proc_vm.memory;
    let (final_status, mut teardown) =
        with_os_kernel_and_mem(os, &mut proc_vm.store, mem, |kernel, slice_mem| {
            let latched = kernel
                .processes
                .get_mut(&pid)
                .map_or(wait_status, |p| p.latch_group_exit(wait_status));
            if let Some((mem_id, tasks)) = kernel.processes.get(&pid).map(|p| {
                let tasks: Vec<(i32, u64)> = p
                    .threads
                    .iter()
                    .filter_map(|&tid| kernel.threads.get(&tid).map(|t| (tid, t.robust_list_head)))
                    .collect();
                (p.mem_id, tasks)
            }) {
                for (tid, robust_head) in tasks {
                    kernel.exit_thread_futex_state(slice_mem, mem_id, tid, robust_head);
                }
            }
            (latched, take_bind_shared_mmap_teardown(kernel, slice_mem, pid))
        })?;
    if let Some(prev_exec_sig) = proc_vm.take_pending_exec_teardown_done() {
        match &mut teardown {
            Some(plan) => plan.push_inflight_wait(prev_exec_sig),
            None => teardown = Some(BindMmapTeardownPlan::wait_only(prev_exec_sig)),
        }
    }
    if let Some(plan) = teardown {
        return crate::teardown::offload_process_exit_teardown(proc_vm, plan, final_status);
    }
    drop(proc_vm);
    finish_kernel_process(os, pid, final_status)
}
