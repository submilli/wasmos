//! Process and thread lifecycle transitions (`execve`, `SYS_spawn`, thread exit, process exit).

#![forbid(unsafe_code)]

pub(crate) mod fork;
pub(crate) mod threads;

use std::collections::BTreeMap;
use std::sync::Arc;

use wasmos_kernel::mem::GuestMemory;
use wasmos_kernel::mm::insert_free_vma;
use wasmos_kernel::state::{
    ExecRequest, KernelState, ProcessEntry, SpawnPgid, SpawnRequest, SpawnSid, ThreadEntry,
    ZombieChild,
};
use wasmos_kernel::sync::walk_robust_list;
use wasmos_kernel::syscall::mm::flush_shared_mmaps_range_mem;
use wasmos_kernel::syscall::seam::SyscallBlockState;
use wasmtime::{Linker, Module, Store, TypedFunc};

use crate::error::{GuestFault, KernelBug};
use crate::fault::{StepControl, VmError, VmResult, classify_resource_error};
use crate::loader::{SpawnedImage, spawn_fresh_image};
use crate::memory::{FORK_FRAME_BUF_BYTES, recycle_memory_slot, with_store_kernel_and_mem};
use crate::state::{ProcessVm, StoreState, ThreadVm};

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

fn abort_and_remove_threads(store: &mut Store<StoreState>, pid: i32, tids: &[i32]) {
    let mut fibers_to_abort = Vec::new();
    {
        let s = store.data_mut();
        s.kernel.run_queue.retain(|t| !tids.contains(t));
        s.kernel.futex_waiters.retain(|w| !tids.contains(&w.tid));
        s.kernel.sig2.forget_process(pid);
        for &tid in tids {
            s.kernel.sig2.forget_thread(tid);
            s.kernel.threads.remove(&tid);
            if let Some(fid) = s.vm.threads.remove(&tid).and_then(|mut tv| tv.fiber_id.take()) {
                fibers_to_abort.push(fid);
            }
        }
    }
    for fid in fibers_to_abort {
        store.abort_task_fiber(fid);
    }
}

async fn load_and_lookup_start(
    linker: &mut Linker<StoreState>,
    store: &mut Store<StoreState>,
    image: &ExecRequest,
    cwd: &str,
    module: &Module,
) -> VmResult<(SpawnedImage, TypedFunc<(), ()>)> {
    let argv_refs: Vec<&str> = image.argv.iter().map(String::as_str).collect();
    let env_refs: Vec<&str> = image.env.iter().map(String::as_str).collect();
    let spawned = spawn_fresh_image(
        linker,
        store,
        &image.exe_path,
        cwd,
        Arc::clone(&image.wasm_bytes),
        module,
        &argv_refs,
        &env_refs,
    )
    .await?;
    match spawned.instance.get_typed_func::<(), ()>(&mut *store, "_start") {
        Ok(start_fn) => Ok((spawned, start_fn)),
        Err(_) => {
            recycle_memory_slot(store, spawned.memory).await?;
            Err(GuestFault::missing_export("_start").into())
        }
    }
}

async fn kill_faulted_exec(
    store: &mut Store<StoreState>,
    pid: i32,
    fault: &GuestFault,
) -> Result<StepControl, KernelBug> {
    let sig = fault.termination_signal();
    finish_process(store, pid, i32::from(sig)).await?;
    Ok(if pid == 1 {
        StepControl::ExitPid1
    } else {
        StepControl::Continue
    })
}

/// Replaces `pid`'s address space, threads, and Wasm instance(s) with `req` (`SYS_execve`).
pub(crate) async fn exec_replace_process(
    linker: &mut Linker<StoreState>,
    store: &mut Store<StoreState>,
    pid: i32,
    req: ExecRequest,
) -> Result<StepControl, KernelBug> {
    let (old_mem, old_tids, cur_cwd, mod_res) = {
        let s = store.data_mut();
        let old_mem = s
            .vm
            .processes
            .remove(&pid)
            .map(|vp| vp.memory)
            .ok_or(KernelBug::Invariant("missing process VM on execve"))?;
        let p = s
            .kernel
            .processes
            .get(&pid)
            .ok_or(KernelBug::Invariant("missing process on execve"))?;
        let (old_tids, cur_cwd) = (p.threads.clone(), p.cwd.clone());
        let mod_res =
            s.vm.resolve_compiled_module(&s.kernel.bin_bytes, &req.exe_path, &req.wasm_bytes);
        (old_mem, old_tids, cur_cwd, mod_res)
    };

    with_store_kernel_and_mem(store, old_mem, |kernel, slice_mem| {
        let _ = flush_shared_mmaps_range_mem(kernel, slice_mem, pid, None);
    });
    abort_and_remove_threads(store, pid, &old_tids);
    recycle_memory_slot(store, old_mem).await?;

    let new_module = match mod_res {
        Ok(m) => m,
        Err(VmError::Bug(bug)) => return Err(bug),
        Err(VmError::Guest(fault)) => return kill_faulted_exec(store, pid, &fault).await,
    };

    let (spawned, start_fn) =
        match load_and_lookup_start(linker, store, &req, &cur_cwd, &new_module).await {
            Ok(v) => v,
            Err(VmError::Bug(bug)) => return Err(bug),
            Err(VmError::Guest(fault)) => return kill_faulted_exec(store, pid, &fault).await,
        };
    let new_fiber = match store.spawn_task_fiber(start_fn, ()) {
        Ok(fid) => fid,
        Err(e) => {
            recycle_memory_slot(store, spawned.memory).await?;
            return match classify_resource_error(e) {
                VmError::Bug(bug) => Err(bug),
                VmError::Guest(fault) => kill_faulted_exec(store, pid, &fault).await,
            };
        }
    };

    let is_dynamic = spawned.dyn_state.is_some();
    let state = store.data_mut();
    let new_mem_id = state.kernel.alloc_mem_id();
    let cloexec_fds: Vec<(i32, u64)> = state
        .kernel
        .processes
        .get(&pid)
        .ok_or(KernelBug::Invariant("missing process on execve commit"))?
        .fds
        .iter()
        .filter(|(_, e)| e.cloexec)
        .map(|(&fd, e)| (fd, e.ofd_id))
        .collect();
    for &(_, ofd_id) in &cloexec_fds {
        state.kernel.release_ofd(ofd_id);
    }
    state
        .kernel
        .threads
        .insert(pid, build_thread_entry(pid, pid, spawned.kb_addr, None, None, 0, 0));
    state.vm.threads.insert(
        pid,
        ThreadVm {
            fiber_id: Some(new_fiber),
            entry_boot_ptr: None,
            tls_base: spawned.tls_base,
            stack_pointer: spawned.stack_pointer,
            saved_sp: spawned.saved_sp,
            dso_tls_bases: spawned.dso_tls_bases,
        },
    );
    let p = state
        .kernel
        .processes
        .get_mut(&pid)
        .ok_or(KernelBug::Invariant("missing process on execve commit"))?;
    for (fd, _) in cloexec_fds {
        p.fds.remove(&fd);
    }
    p.exe_path = req.exe_path;
    p.argv = req.argv;
    p.env = req.env;
    p.wasm_bytes = req.wasm_bytes;
    p.is_dynamic = is_dynamic;
    p.mem_id = new_mem_id;
    p.brk_pos = spawned.brk_start;
    p.free_vmas.clear();
    p.mmap_tails.clear();
    p.shared_mmaps.clear();
    p.sig_actions.reset_on_exec();
    p.threads = vec![pid];
    p.group_exit_status = None;
    p.exec_requested = None;
    state.vm.processes.insert(
        pid,
        ProcessVm {
            module: new_module,
            memory: spawned.memory,
            dyn_state: spawned.dyn_state,
        },
    );
    state.kernel.enqueue_runnable(pid);
    Ok(StepControl::Continue)
}

/// Finishes a `SYS_spawn` (`docs/abi.md` §9): loads the image prepared by `sys_spawn` into a
/// new process, and resumes `parent_tid` with the child's PID or a negative errno.
pub(crate) async fn spawn_new_process(
    linker: &mut Linker<StoreState>,
    store: &mut Store<StoreState>,
    parent_pid: i32,
    parent_tid: i32,
    req: SpawnRequest,
) -> Result<(), KernelBug> {
    let finish = |k: &mut KernelState, ret: i64| {
        if let Some(t) = k.threads.get_mut(&parent_tid) {
            t.spawn_result = Some(ret);
        }
        k.enqueue_runnable(parent_tid);
    };
    let SpawnRequest {
        image,
        fds,
        cwd,
        umask,
        sig_actions,
        sig_blocked,
        pgid,
        sid,
    } = req;

    let module_res = {
        let s = store.data_mut();
        s.vm.resolve_compiled_module(&s.kernel.bin_bytes, &image.exe_path, &image.wasm_bytes)
    };
    let module = match module_res {
        Ok(m) => m,
        Err(VmError::Bug(bug)) => {
            store.data_mut().kernel.release_fd_table(fds);
            return Err(bug);
        }
        Err(VmError::Guest(fault)) => {
            let k = &mut store.data_mut().kernel;
            k.release_fd_table(fds);
            finish(k, fault.errno().to_syscall_ret());
            return Ok(());
        }
    };

    let (spawned, start_fn) = match load_and_lookup_start(linker, store, &image, &cwd, &module).await
    {
        Ok(v) => v,
        Err(VmError::Bug(bug)) => {
            store.data_mut().kernel.release_fd_table(fds);
            return Err(bug);
        }
        Err(VmError::Guest(fault)) => {
            let k = &mut store.data_mut().kernel;
            k.release_fd_table(fds);
            finish(k, fault.errno().to_syscall_ret());
            return Ok(());
        }
    };
    let fiber = match store.spawn_task_fiber(start_fn, ()) {
        Ok(fid) => fid,
        Err(e) => {
            recycle_memory_slot(store, spawned.memory).await?;
            return match classify_resource_error(e) {
                VmError::Bug(bug) => {
                    store.data_mut().kernel.release_fd_table(fds);
                    Err(bug)
                }
                VmError::Guest(fault) => {
                    let k = &mut store.data_mut().kernel;
                    k.release_fd_table(fds);
                    finish(k, fault.errno().to_syscall_ret());
                    Ok(())
                }
            };
        }
    };

    let is_dynamic = spawned.dyn_state.is_some();
    let s = store.data_mut();
    let child = s.kernel.alloc_task_id();
    let mem_id = s.kernel.alloc_mem_id();
    s.kernel.threads.insert(
        child,
        build_thread_entry(child, child, spawned.kb_addr, None, None, sig_blocked, 0),
    );
    s.vm.threads.insert(
        child,
        ThreadVm {
            fiber_id: Some(fiber),
            entry_boot_ptr: None,
            tls_base: spawned.tls_base,
            stack_pointer: spawned.stack_pointer,
            saved_sp: spawned.saved_sp,
            dso_tls_bases: spawned.dso_tls_bases,
        },
    );
    s.kernel.processes.insert(
        child,
        ProcessEntry {
            pid: child,
            ppid: parent_pid,
            pgid: match pgid {
                SpawnPgid::Group(g) => g,
                SpawnPgid::Own => child,
            },
            sid: match sid {
                SpawnSid::Session(id) => id,
                SpawnSid::New => child,
            },
            exe_path: image.exe_path,
            argv: image.argv,
            env: image.env,
            wasm_bytes: image.wasm_bytes,
            is_dynamic,
            mem_id,
            brk_pos: spawned.brk_start,
            free_vmas: BTreeMap::new(),
            mmap_tails: BTreeMap::new(),
            shared_mmaps: BTreeMap::new(),
            fds,
            cwd,
            umask,
            sig_actions,
            sig_pending: 0,
            stopped: false,
            stop_report: None,
            continue_report: false,
            threads: vec![child],
            group_exit_status: None,
            exec_requested: None,
        },
    );
    s.vm.processes.insert(
        child,
        ProcessVm {
            module,
            memory: spawned.memory,
            dyn_state: spawned.dyn_state,
        },
    );
    finish(&mut s.kernel, i64::from(child));
    s.kernel.enqueue_runnable(child);
    Ok(())
}

/// Terminates a single thread (`SYS_exit` or returning from thread entry).
/// Returns `Ok(true)` if this was the last thread in the process (triggering `finish_process`).
pub(crate) async fn finish_single_thread(
    store: &mut Store<StoreState>,
    tid: i32,
    exit_code: i32,
) -> Result<bool, KernelBug> {
    let (removed_thread, removed_fiber) = {
        let s = store.data_mut();
        s.kernel.run_queue.retain(|&t| t != tid);
        s.kernel.futex_waiters.retain(|w| w.tid != tid);
        s.kernel.sig2.forget_thread(tid);
        let fid = s.vm.threads.remove(&tid).and_then(|mut tv| tv.fiber_id.take());
        (s.kernel.threads.remove(&tid), fid)
    };
    let Some(thread_entry) = removed_thread else {
        return Ok(false);
    };
    if let Some(fid) = removed_fiber {
        store.abort_task_fiber(fid);
    }

    let pid = thread_entry.pid;
    let proc_info = {
        let s = store.data_mut();
        let mem_opt = s.vm.processes.get(&pid).map(|vp| vp.memory);
        let k_opt = s.kernel.processes.get_mut(&pid).map(|p| {
            p.threads.retain(|&t| t != tid);
            (p.mem_id, p.threads.is_empty())
        });
        mem_opt
            .zip(k_opt)
            .map(|(mem, (mem_id, is_last))| (mem, mem_id, is_last))
    };
    let Some((mem, mem_id, is_last_thread)) = proc_info else {
        return Ok(false);
    };

    with_store_kernel_and_mem(store, mem, |kernel, slice_mem| {
        walk_robust_list(kernel, slice_mem, mem_id, tid, thread_entry.robust_list_head);
    });

    if is_last_thread {
        finish_process(store, pid, (exit_code & 0xff) << 8).await?;
        return Ok(true);
    }

    if let Some(p) = store.data_mut().kernel.processes.get_mut(&pid) {
        if let Some(fb_addr) = thread_entry.frame_buf_addr {
            insert_free_vma(&mut p.free_vmas, fb_addr, FORK_FRAME_BUF_BYTES);
        }
        if let Some((vma_addr, vma_len)) = thread_entry.extra_tls_vma {
            insert_free_vma(&mut p.free_vmas, vma_addr, vma_len);
        }
    }

    if thread_entry.clear_child_tid != 0 {
        with_store_kernel_and_mem(store, mem, |kernel, slice_mem| {
            if slice_mem.write_u32(thread_entry.clear_child_tid, 0).is_ok() {
                let _ = kernel.futex_wake((mem_id, thread_entry.clear_child_tid), u32::MAX, 1);
            }
        });
    }
    Ok(false)
}

/// Tears down process `pid`, flushing `MAP_SHARED` mappings, recycling its `Memory` slot,
/// closing open file descriptors, reparenting children to PID 1, and waking `wait4`.
pub(crate) async fn finish_process(
    store: &mut Store<StoreState>,
    pid: i32,
    wait_status: i32,
) -> Result<(), KernelBug> {
    if let Some(mem) = store.data().vm.processes.get(&pid).map(|vp| vp.memory) {
        with_store_kernel_and_mem(store, mem, |kernel, slice_mem| {
            let _ = flush_shared_mmaps_range_mem(kernel, slice_mem, pid, None);
        });
    }

    let (removed_proc, removed_vm) = {
        let s = store.data_mut();
        (s.kernel.processes.remove(&pid), s.vm.processes.remove(&pid))
    };
    let Some(proc_entry) = removed_proc else {
        return Ok(());
    };
    abort_and_remove_threads(store, pid, &proc_entry.threads);
    if let Some(proc_vm) = removed_vm {
        recycle_memory_slot(store, proc_vm.memory).await?;
    }

    let k = &mut store.data_mut().kernel;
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
