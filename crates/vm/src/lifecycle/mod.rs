//! Process and thread teardown (`finish_single_thread`, `finish_process`) and lifecycle re-exports.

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
use wasmtime::Store;

pub(crate) use self::exec_spawn::{exec_replace_process, spawn_new_process};
use crate::error::KernelBug;
use crate::memory::{FORK_FRAME_BUF_BYTES, recycle_memory_slot, with_os_kernel_and_mem};
use crate::os::Os;
use crate::state::{StoreData, VmState};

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
    }
}

pub(super) fn abort_and_remove_threads(
    os: &Os,
    vm: &mut VmState,
    store: &mut Store<StoreData>,
    pid: i32,
    tids: &[i32],
) -> Result<(), KernelBug> {
    {
        let mut k = os.lock_kernel()?;
        k.run_queue.retain(|t| !tids.contains(t));
        k.futex_waiters.retain(|w| !tids.contains(&w.tid));
        k.sig2.forget_process(pid);
        for &tid in tids {
            k.sig2.forget_thread(tid);
            k.threads.remove(&tid);
        }
    }
    for &tid in tids {
        if let Some(fid) = vm.remove_thread(os, tid).and_then(|mut tv| tv.fiber_id.take()) {
            store.abort_task_fiber(fid);
        }
    }
    Ok(())
}

/// Terminates a single thread (`SYS_exit` or returning from thread entry).
/// Returns `Ok(true)` if this was the last thread in the process (triggering `finish_process`).
pub(crate) async fn finish_single_thread(
    os: &Os,
    vm: &mut VmState,
    store: &mut Store<StoreData>,
    tid: i32,
    exit_code: i32,
) -> Result<bool, KernelBug> {
    let removed_thread = {
        let mut k = os.lock_kernel()?;
        k.run_queue.retain(|&t| t != tid);
        k.futex_waiters.retain(|w| w.tid != tid);
        k.sig2.forget_thread(tid);
        k.threads.remove(&tid)
    };
    let removed_fiber = vm.remove_thread(os, tid).and_then(|mut tv| tv.fiber_id.take());
    if let Some(fid) = removed_fiber {
        store.abort_task_fiber(fid);
    }
    let Some(thread_entry) = removed_thread else {
        return Ok(false);
    };

    let pid = thread_entry.pid;
    let Some(mem) = vm.get_proc(pid).map(|vp| vp.memory) else {
        return Ok(false);
    };
    let proc_info = {
        let mut k = os.lock_kernel()?;
        k.processes.get_mut(&pid).map(|p| {
            p.threads.retain(|&t| t != tid);
            (p.mem_id, p.threads.is_empty())
        })
    };
    let Some((mem_id, is_last_thread)) = proc_info else {
        return Ok(false);
    };

    with_os_kernel_and_mem(os, store, mem, |kernel, slice_mem| {
        walk_robust_list(kernel, slice_mem, mem_id, tid, thread_entry.robust_list_head);
    })?;

    if is_last_thread {
        finish_process(os, vm, store, pid, (exit_code & 0xff) << 8).await?;
        return Ok(true);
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
        with_os_kernel_and_mem(os, store, mem, |kernel, slice_mem| {
            if slice_mem.write_u32(thread_entry.clear_child_tid, 0).is_ok() {
                let _ = kernel.futex_wake((mem_id, thread_entry.clear_child_tid), u32::MAX, 1);
            }
        })?;
    }
    Ok(false)
}

/// Tears down process `pid`, flushing `MAP_SHARED` mappings, recycling its `Memory` slot,
/// closing open file descriptors, reparenting children to PID 1, and waking `wait4`.
pub(crate) async fn finish_process(
    os: &Os,
    vm: &mut VmState,
    store: &mut Store<StoreData>,
    pid: i32,
    wait_status: i32,
) -> Result<(), KernelBug> {
    if let Some(mem) = vm.get_proc(pid).map(|vp| vp.memory) {
        with_os_kernel_and_mem(os, store, mem, |kernel, slice_mem| {
            let _ = flush_shared_mmaps_range_mem(kernel, slice_mem, pid, None);
        })?;
    }

    let removed_proc = os.lock_kernel()?.processes.remove(&pid);
    let removed_vm = vm.remove_process(os, pid);
    let Some(proc_entry) = removed_proc else {
        return Ok(());
    };
    abort_and_remove_threads(os, vm, store, pid, &proc_entry.threads)?;
    if let Some(proc_vm) = removed_vm {
        recycle_memory_slot(vm, store, proc_vm.memory).await?;
    }

    let mut k = os.lock_kernel()?;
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
    Ok(())
}
