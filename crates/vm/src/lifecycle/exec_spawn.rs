//! Process image replacement (`SYS_execve`) and direct process creation (`SYS_spawn`),
//! constructing a dedicated `wasmtime::Store` inside a new [`ProcessVm`] (`docs/arch.md` §3.3,
//! §7.3; `docs/arch-plan.md` M1-08, M1-10).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use wasmos_kernel::event::WaitQueue;
use wasmos_kernel::state::{
    ExecRequest, KernelState, ProcRunState, ProcessEntry, SpawnPgid, SpawnRequest, SpawnSid,
};
use wasmos_kernel::syscall::mm::flush_shared_mmaps_range_mem;

use super::build_thread_entry;
use crate::error::{GuestFault, KernelBug};
use crate::fault::VmError;
use crate::loader::spawn_image_into_new_store;
use crate::memory::with_os_kernel_and_mem;
use crate::os::Os;
use crate::process_vm::{PostStep, ProcessVm};

fn finish_exec_error(
    os: &Os,
    caller_tid: i32,
    fault: &GuestFault,
    old_proc_vm: Box<ProcessVm>,
) -> Result<PostStep, KernelBug> {
    let mut k = os.lock_kernel()?;
    if let Some(t) = k.threads.get_mut(&caller_tid) {
        t.exec_result = Some(fault.errno().to_syscall_ret());
    }
    k.enqueue_runnable(caller_tid);
    Ok(PostStep::Keep(old_proc_vm))
}

/// Replaces `old_proc_vm` with a brand-new [`ProcessVm`] owning a fresh `Store` (`SYS_execve`),
/// building the entire replacement VM *before* tearing down the old one (`docs/arch.md` §3.3, §7.3;
/// `docs/arch-plan.md` M1-10).
///
/// Any guest-caused failure (bad binary, missing exports/DSOs, trapping relocations, oversized
/// argument list, or memory budget exhaustion) drops the partially constructed `Store`, leaves
/// `old_proc_vm` and all kernel process/thread state untouched, and resumes `caller_tid` with
/// `-errno`. On success, `old_proc_vm` is flushed and dropped, the new VM is swapped in, and the
/// calling thread's signal mask and pending signals are preserved.
pub(crate) async fn exec_replace_process(
    os: &Arc<Os>,
    mut old_proc_vm: Box<ProcessVm>,
    caller_tid: i32,
    req: ExecRequest,
) -> Result<PostStep, KernelBug> {
    let pid = old_proc_vm.pid;
    let cur_cwd = {
        let k = os.lock_kernel()?;
        k.processes
            .get(&pid)
            .ok_or(KernelBug::Invariant("missing process on execve"))?
            .cwd
            .clone()
    };

    // 1. Construct the new VM completely while `old_proc_vm` remains intact.
    let new_module = match os.resolve_compiled_module(&req.exe_path, &req.wasm_bytes) {
        Ok(m) => m,
        Err(VmError::Bug(bug)) => return Err(bug),
        Err(VmError::Guest(fault)) => {
            return finish_exec_error(os, caller_tid, &fault, old_proc_vm);
        }
    };

    let argv_refs: Vec<&str> = req.argv.iter().map(String::as_str).collect();
    let env_refs: Vec<&str> = req.env.iter().map(String::as_str).collect();
    let prepared = match spawn_image_into_new_store(
        os,
        pid,
        &req.exe_path,
        &cur_cwd,
        Arc::clone(&req.wasm_bytes),
        &new_module,
        &argv_refs,
        &env_refs,
    )
    .await
    {
        Ok(v) => v,
        Err(VmError::Bug(bug)) => return Err(bug),
        Err(VmError::Guest(fault)) => {
            return finish_exec_error(os, caller_tid, &fault, old_proc_vm);
        }
    };

    // 2. Point of no return: flush and drop the old VM before registering the new VM's handles so
    //    `ProcessVm::drop` never clears `pid`'s newly registered `stack_pointer` or `memory`.
    let is_dynamic = prepared.spawned.dyn_state.is_some();
    let (kb_addr, brk_start) = (prepared.spawned.kb_addr, prepared.spawned.brk_start);
    let old_mem = old_proc_vm.memory;
    with_os_kernel_and_mem(os, &mut old_proc_vm.store, old_mem, |kernel, slice_mem| {
        let _ = flush_shared_mmaps_range_mem(kernel, slice_mem, pid, None);
    })?;
    drop(old_proc_vm);
    let new_proc_vm = prepared.into_process_vm(os, pid, new_module);

    // 3. Commit kernel state atomically, preserving signal mask & pending signals (`arch.md` §7.3).
    let mut k = os.lock_kernel()?;
    let (old_tids, cloexec_fds) = {
        let p = k
            .processes
            .get(&pid)
            .ok_or(KernelBug::Invariant("missing process on execve commit"))?;
        let cloexec: Vec<(i32, u64)> = p
            .fds
            .iter()
            .filter(|(_, e)| e.cloexec)
            .map(|(&fd, e)| (fd, e.ofd_id))
            .collect();
        (p.threads.clone(), cloexec)
    };
    let (caller_sig_blocked, caller_sig_pending) = k
        .threads
        .get(&caller_tid)
        .map_or((0, 0), |t| (t.sig_blocked, t.sig_pending));

    k.sig2.prepare_exec(pid, &old_tids, caller_tid);
    for &old_tid in &old_tids {
        let _ = k.mark_thread_dead(old_tid);
    }
    for &(_, ofd_id) in &cloexec_fds {
        k.release_ofd(ofd_id);
    }

    let new_mem_id = k.alloc_mem_id();
    let mut main_thread = build_thread_entry(pid, pid, kb_addr, None, None, caller_sig_blocked, 0);
    main_thread.sig_pending = caller_sig_pending;
    k.threads.insert(pid, main_thread);

    let p = k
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
    p.brk_pos = brk_start;
    p.free_vmas.clear();
    p.mmap_tails.clear();
    p.shared_mmaps.clear();
    p.sig_actions.reset_on_exec();
    p.threads = vec![pid];
    p.runnable_threads.clear();
    p.group_exit_status = None;
    k.enqueue_runnable(pid);
    Ok(PostStep::Keep(new_proc_vm))
}

fn finish_spawn_caller(k: &mut KernelState, parent_tid: i32, ret: i64) {
    if let Some(t) = k.threads.get_mut(&parent_tid) {
        t.spawn_result = Some(ret);
    }
    k.enqueue_runnable(parent_tid);
}

/// Finishes a `SYS_spawn` (`docs/abi.md` §9): builds a fresh [`ProcessVm`] with its own
/// `wasmtime::Store`, registers it in [`crate::run_queue::OsRunQueue`] before queueing it under
/// the kernel lock, and resumes `parent_tid` with the child's PID or a negative errno.
pub(crate) async fn spawn_new_process(
    os: &Arc<Os>,
    parent_pid: i32,
    parent_tid: i32,
    req: SpawnRequest,
) -> Result<(), KernelBug> {
    let SpawnRequest {
        image,
        fds,
        rlim_nofile,
        cwd,
        umask,
        sig_actions,
        sig_blocked,
        pgid,
        sid,
    } = req;

    let module = match os.resolve_compiled_module(&image.exe_path, &image.wasm_bytes) {
        Ok(m) => m,
        Err(VmError::Bug(bug)) => {
            os.lock_kernel()?.release_fd_table(fds);
            return Err(bug);
        }
        Err(VmError::Guest(fault)) => {
            let mut k = os.lock_kernel()?;
            k.release_fd_table(fds);
            finish_spawn_caller(&mut k, parent_tid, fault.errno().to_syscall_ret());
            return Ok(());
        }
    };

    let argv_refs: Vec<&str> = image.argv.iter().map(String::as_str).collect();
    let env_refs: Vec<&str> = image.env.iter().map(String::as_str).collect();
    let prepared = match spawn_image_into_new_store(
        os,
        parent_pid,
        &image.exe_path,
        &cwd,
        Arc::clone(&image.wasm_bytes),
        &module,
        &argv_refs,
        &env_refs,
    )
    .await
    {
        Ok(v) => v,
        Err(VmError::Bug(bug)) => {
            os.lock_kernel()?.release_fd_table(fds);
            return Err(bug);
        }
        Err(VmError::Guest(fault)) => {
            let mut k = os.lock_kernel()?;
            k.release_fd_table(fds);
            finish_spawn_caller(&mut k, parent_tid, fault.errno().to_syscall_ret());
            return Ok(());
        }
    };

    let is_dynamic = prepared.spawned.dyn_state.is_some();
    let (kb_addr, brk_start) = (prepared.spawned.kb_addr, prepared.spawned.brk_start);
    let (child, mem_id) = {
        let mut k = os.lock_kernel()?;
        (k.alloc_task_id(), k.alloc_mem_id())
    };
    let child_vm = prepared.into_process_vm(os, child, module);

    let displaced = {
        let mut k = os.lock_kernel()?;
        let displaced = os.sched.insert_parked(child_vm);
        k.threads.insert(
            child,
            build_thread_entry(child, child, kb_addr, None, None, sig_blocked, 0),
        );
        k.processes.insert(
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
                brk_pos: brk_start,
                free_vmas: BTreeMap::new(),
                mmap_tails: BTreeMap::new(),
                shared_mmaps: BTreeMap::new(),
                fds,
                rlim_nofile,
                cwd,
                umask,
                sig_actions,
                sig_pending: 0,
                stopped: false,
                stop_report: None,
                continue_report: false,
                threads: vec![child],
                run_state: ProcRunState::Parked,
                runnable_threads: VecDeque::new(),
                child_wq: WaitQueue::new(),
                group_exit_status: None,
            },
        );
        finish_spawn_caller(&mut k, parent_tid, i64::from(child));
        k.enqueue_runnable(child);
        displaced
    };
    drop(displaced);
    Ok(())
}
