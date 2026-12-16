//! Process image replacement (`SYS_execve`) and direct process creation (`SYS_spawn`),
//! constructing a dedicated `wasmtime::Store` inside a new [`ProcessVm`] (`docs/arch.md` §3.3,
//! §7.3; `docs/arch-plan.md` M1-08, M1-10).

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use wasmos_abi::linux::POLLIN;
use wasmos_kernel::cputime::ProcessCpuTime;
use wasmos_kernel::event::WaitQueue;
use wasmos_kernel::oom::OomDiagnosis;
use wasmos_kernel::state::{
    ExecRequest, KernelState, ProcRunState, ProcessEntry, SpawnPgid, SpawnRequest, SpawnSid,
};
use wasmos_kernel::syscall::mm::{BindMmapTeardownPlan, take_bind_shared_mmap_teardown};
use wasmos_kernel::vfs::OpDoneSignal;

use super::build_thread_entry;
use crate::error::{GuestFault, KernelBug};
use crate::fault::VmError;
use crate::loader::spawn_image_into_new_store;
use crate::memory::with_os_kernel_and_mem;
use crate::os::Os;
use crate::process_vm::{PostStep, ProcessVm};
use crate::teardown::{ExecTeardownGuard, spawn_exec_old_vm_teardown};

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

fn finish_exec_oom(os: &Os, diag: OomDiagnosis, old_proc_vm: Box<ProcessVm>) -> PostStep {
    os.trigger_oom_kill(diag);
    drop(old_proc_vm);
    PostStep::ProcessExited { main_exited: true }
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

    // 1. Construct the new VM completely while `old_proc_vm` remains intact.
    let (new_module, new_header) = match os.compile_cached_arc(&req.wasm_bytes) {
        Ok(v) => v,
        Err(VmError::Bug(bug)) => return Err(bug),
        Err(VmError::OomKill(diag)) => return Ok(finish_exec_oom(os, *diag, old_proc_vm)),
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
        &req.cwd,
        Arc::clone(&req.wasm_bytes),
        &new_module,
        new_header,
        &argv_refs,
        &env_refs,
        &req.preloaded_dsos,
    )
    .await
    {
        Ok(v) => v,
        Err(VmError::Bug(bug)) => return Err(bug),
        Err(VmError::OomKill(diag)) => return Ok(finish_exec_oom(os, *diag, old_proc_vm)),
        Err(VmError::Guest(fault)) => {
            return finish_exec_error(os, caller_tid, &fault, old_proc_vm);
        }
    };

    // 2. Point of no return: flush/detach and drop the old VM before registering the new VM's
    //    handles so `ProcessVm::drop` never clears `pid`'s newly registered `stack_pointer`/`memory`.
    let is_dynamic = prepared.spawned.dyn_state.is_some();
    let new_loaded_dsos = prepared.loaded_dso_pairs();
    let new_fork_info = prepared.spawned.fork_info.clone();
    let kb_addr = prepared.spawned.thread_ctx.kb_addr();
    let old_mem = old_proc_vm.memory;
    let mut teardown =
        with_os_kernel_and_mem(os, &mut old_proc_vm.store, old_mem, |kernel, slice_mem| {
            if let Some((mem_id, tasks)) = kernel.processes.get(&pid).map(|p| {
                let tasks: Vec<(i32, u64)> = p
                    .threads
                    .iter()
                    .filter_map(|&tid| kernel.threads.get(&tid).map(|t| (tid, t.robust_list_head)))
                    .collect();
                (p.mem_id, tasks)
            }) {
                for &(tid, _) in &tasks {
                    kernel.cleanup_thread_wait(tid);
                }
                for (tid, robust_head) in tasks {
                    kernel.exit_thread_futex_state(slice_mem, mem_id, tid, robust_head);
                }
            }
            take_bind_shared_mmap_teardown(kernel, slice_mem, pid)
        })?;
    if let Some(prev_exec_sig) = old_proc_vm.take_pending_exec_teardown_done() {
        match &mut teardown {
            Some(plan) => plan.push_inflight_wait(prev_exec_sig),
            None => teardown = Some(BindMmapTeardownPlan::wait_only(prev_exec_sig)),
        }
    }
    let pending_old_teardown = match teardown {
        Some(plan) => {
            old_proc_vm.detach_from_os();
            let wq = WaitQueue::with_wake_queue(os.net_wakes().clone());
            let done = Arc::new(AtomicBool::new(false));
            let done_sig = OpDoneSignal::new();
            // Enter guard BEFORE `insert_parked` removes `pid` from `running` so no sibling vCPU
            // can observe `running_count == 0 && inflight_teardowns == 0` (`IdleDeadlock`).
            let guard = ExecTeardownGuard::enter(
                Arc::clone(os),
                wq.clone(),
                Arc::clone(&done),
                done_sig.clone(),
            );
            Some((old_proc_vm, plan, wq, done, done_sig, guard))
        }
        None => {
            drop(old_proc_vm);
            None
        }
    };
    let (mut new_proc_vm, new_mm) = prepared.into_process_vm(os, pid, new_module);
    if let Some((_, _, ref wq, ref done, ref done_sig, _)) = pending_old_teardown {
        new_proc_vm.set_exec_teardown_barrier(wq.clone(), Arc::clone(done), done_sig.clone());
    }

    // 3. Commit kernel state atomically, preserving signal mask & pending signals (`arch.md` §7.3).
    let commit_res: Result<Result<Box<ProcessVm>, Option<Box<ProcessVm>>>, KernelBug> = (|| {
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
        k.flush_process_active_cpu_slice(pid);
        // The thread that called `execve` goes on as the new image's only one, with its charge.
        let (caller_sig_blocked, caller_sig_pending, caller_cpu_user_ns, caller_cpu_sys_ns, charge) =
            k.threads.get_mut(&caller_tid).map_or_else(
                || (0, wasmos_kernel::signal::SigPending::default(), 0, 0, None),
                |t| {
                    (
                        t.sig_blocked,
                        std::mem::take(&mut t.sig_pending),
                        t.cpu.user_ns,
                        t.cpu.sys_ns,
                        t.charge.take(),
                    )
                },
            );

        k.sig2.prepare_exec(pid, &old_tids, caller_tid);
        k.clear_posix_timers_for_exec(pid);
        for &old_tid in &old_tids {
            let _ = k.mark_thread_dead(old_tid);
        }
        for &(_, ofd_id) in &cloexec_fds {
            k.release_ofd(ofd_id);
        }

        let new_mem_id = k.alloc_mem_id();
        let mut main_thread =
            build_thread_entry(pid, pid, kb_addr, None, Vec::new(), caller_sig_blocked, 0);
        main_thread.sig_pending = caller_sig_pending;
        main_thread.charge = charge;
        main_thread.cpu.user_ns = caller_cpu_user_ns;
        main_thread.cpu.sys_ns = caller_cpu_sys_ns;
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
        p.wasm_budget = req.wasm_budget;
        p.charge = req.charge;
        p.is_dynamic = is_dynamic;
        p.loaded_dsos = new_loaded_dsos;
        os.note_fork_info(pid, &new_fork_info);
        p.fork_info = new_fork_info;
        p.mem_id = new_mem_id;
        p.mm = new_mm;
        p.sig_actions.reset_on_exec();
        p.threads = vec![pid];
        p.runnable_threads.clear();
        p.group_exit_status = None;
        if let Some((_, _, ref wq, _, _, _)) = pending_old_teardown {
            p.run_state = ProcRunState::Parked;
            k.block_thread(pid, &[(wq.clone(), POLLIN)], None);
            Ok(Err(os.sched.insert_parked(new_proc_vm)))
        } else {
            k.enqueue_runnable(pid);
            Ok(Ok(new_proc_vm))
        }
    })();
    let displaced = match commit_res {
        Ok(d) => d,
        Err(bug) => {
            if let Some((old_vm, _, _, _, _, guard)) = pending_old_teardown {
                drop(old_vm);
                guard.abort();
            }
            return Err(bug);
        }
    };
    match (displaced, pending_old_teardown) {
        (Ok(vm), _) => Ok(PostStep::Keep(vm)),
        (Err(disp), Some((old_vm, plan, _, _, _, guard))) => {
            drop(disp);
            spawn_exec_old_vm_teardown(os, old_vm, plan, guard);
            Ok(PostStep::Detached)
        }
        (Err(disp), None) => {
            drop(disp);
            Ok(PostStep::Detached)
        }
    }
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
        rlimits,
        cwd,
        umask,
        sig_actions,
        sig_blocked,
        pgid,
        sid,
        ctty,
    } = req;

    let (module, header) = match os.compile_cached_arc(&image.wasm_bytes) {
        Ok(v) => v,
        Err(VmError::Bug(bug)) => {
            os.lock_kernel()?.release_fd_table(fds);
            return Err(bug);
        }
        Err(VmError::OomKill(diag)) => {
            os.lock_kernel()?.release_fd_table(fds);
            os.trigger_oom_kill(*diag);
            return Ok(());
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
        header,
        &argv_refs,
        &env_refs,
        &image.preloaded_dsos,
    )
    .await
    {
        Ok(v) => v,
        Err(VmError::Bug(bug)) => {
            os.lock_kernel()?.release_fd_table(fds);
            return Err(bug);
        }
        Err(VmError::OomKill(diag)) => {
            os.lock_kernel()?.release_fd_table(fds);
            os.trigger_oom_kill(*diag);
            return Ok(());
        }
        Err(VmError::Guest(fault)) => {
            let mut k = os.lock_kernel()?;
            k.release_fd_table(fds);
            finish_spawn_caller(&mut k, parent_tid, fault.errno().to_syscall_ret());
            return Ok(());
        }
    };

    let is_dynamic = prepared.spawned.dyn_state.is_some();
    let child_loaded_dsos = prepared.loaded_dso_pairs();
    let child_fork_info = prepared.spawned.fork_info.clone();
    let kb_addr = prepared.spawned.thread_ctx.kb_addr();
    let (child, mem_id) = {
        let mut k = os.lock_kernel()?;
        (k.alloc_task_id(), k.alloc_mem_id())
    };
    let (child_vm, child_mm) = prepared.into_process_vm(os, child, module);

    let commit_res = {
        let mut k = os.lock_kernel()?;
        match k.admit_task(parent_pid) {
            Err(errno) => {
                k.release_fd_table(fds);
                finish_spawn_caller(&mut k, parent_tid, errno.to_syscall_ret());
                Err(child_vm)
            }
            Ok(thread_charge) => {
                let displaced = os.sched.insert_parked(child_vm);
                let mut thread =
                    build_thread_entry(child, child, kb_addr, None, Vec::new(), sig_blocked, 0);
                thread.charge = Some(thread_charge);
                k.threads.insert(child, thread);
                if let Some(alt) = k.sig2.alt_stack_after_exec(parent_tid) {
                    k.sig2.alt_stacks.insert(child, alt);
                }
                let (started, oom_score_adj) =
                    (k.clock.monotonic_elapsed(), k.processes.get(&parent_pid).map_or(0, |p| p.oom_score_adj));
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
                        wasm_budget: image.wasm_budget,
                        charge: image.charge,
                        is_dynamic,
                        loaded_dsos: child_loaded_dsos,
                        fork_info: child_fork_info,
                        mem_id,
                        mm: child_mm,
                        fds,
                        rlimits,
                        cwd,
                        umask,
                        sig_actions,
                        sig_pending: wasmos_kernel::signal::SigPending::default(),
                        stopped: false,
                        stop_report: None,
                        continue_report: false,
                        threads: vec![child],
                        run_state: ProcRunState::Parked,
                        runnable_threads: VecDeque::new(),
                        child_wq: WaitQueue::new(),
                        group_exit_status: None,
                        child_subreaper: false,
                        dyncall_counts: wasmos_kernel::dyncall_counts::DyncallCounts::default(),
                        cpu: ProcessCpuTime::started_at(started),
                        oom_score_adj,
                    },
                );
                if let Some(idx) = ctty {
                    let _ = k.pty_acquire_ctty(idx, child, child);
                }
                finish_spawn_caller(&mut k, parent_tid, i64::from(child));
                k.enqueue_runnable(child);
                Ok(displaced)
            }
        }
    };
    match commit_res {
        Ok(displaced) => drop(displaced),
        Err(rejected_child) => drop(rejected_child),
    }
    Ok(())
}
