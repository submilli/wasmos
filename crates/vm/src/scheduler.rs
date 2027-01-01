//! Parallel vCPU loops iterating over [`Os`]'s [`crate::run_queue::OsRunQueue`] of per-process
//! [`ProcessVm`]s on [`crate::Host`]'s worker pool (`docs/arch.md` §3.3, §3.5, §4.1–§4.4, §4.7;
//! `docs/arch-plan.md` M1-08, M2-01, M2-02, M2-03).
//!
//! Upholds `docs/arch.md` §3.5, §4.2, §4.3 & §4.4:
//! - An [`Os`] configured with `N` vCPUs spawns `N` [`vcpu_loop`] tasks onto [`crate::Host`]'s
//!   shared multi-threaded worker pool; at most `N` [`ProcessVm`]s execute simultaneously, and
//!   threads of a single process never execute in parallel because a [`ProcessVm`] is owned by
//!   value on at most one vCPU at a time.
//! - Every scheduler and lifecycle function inside the run loop returns
//!   `Result<StepControl, KernelBug>` (via [`PostStep`]) — guest traps, uncaught exceptions, bad
//!   `execve`s, and budget refusals are resolved per process and can never escape the scheduler.
//! - [`Os::lock_kernel`] is acquired only in bounded synchronous blocks and never held while guest
//!   Wasm runs or across any `.await` point (Invariant I5).

#![forbid(unsafe_code)]

use std::future::Future;
use std::sync::Arc;

use tokio::task::JoinSet;
use wasmos_kernel::crash::{CrashReason, CrashReport, signal_name};
use wasmos_kernel::signal::{
    DefaultSignalAction, SIG_DFL, SIGKILL, SIGSTOP, default_action, sig_bit,
};
use wasmos_kernel::state::KernelState;
use wasmtime::FiberStep;

use crate::crash::build_crash_report_from_error;
use crate::dylink::dlfcn::{handle_dlfcn_request, handle_dlopen_request};
use crate::epoch::{IDLE_EPOCH_DEADLINE, prepare_step};
use crate::error::KernelBug;
use crate::fault::{
    StepControl, VmError, classify_wasm_exec_error, clear_pending_wasm_exception,
    take_if_kernel_bug,
};
use crate::state::take_store_oom_kill;
use crate::lifecycle::fork::clone_forked_process;
use crate::lifecycle::threads::spawn_cloned_thread;
use crate::lifecycle::{
    exec_replace_process, finish_process, finish_single_thread, spawn_new_process,
};
use crate::os::Os;
use crate::os_task::{OsTask, join_bug};
use crate::process_vm::{ChargedFiber, PostStep, ProcessVm};
use crate::run_queue::{VcpuTaskGuard, VcpuTracker};
use crate::thread_ctx::{activate_thread_before_step, save_thread_after_step};

fn check_preemptive_signal(
    k: &mut KernelState,
    pid: i32,
    tid: i32,
    sig_blocked: u64,
) -> Option<(u8, bool)> {
    let defer_stop = k.has_inflight_fs_op(tid);
    let combined = k.threads.get(&tid).map_or(0, |t| t.sig_pending.mask())
        | k.processes.get(&pid).map_or(0, |p| p.sig_pending.mask());
    let deliverable = combined & !sig_blocked;
    let mut chosen: Option<(u8, bool)> = None;
    if (combined & sig_bit(SIGKILL)) != 0 {
        chosen = Some((SIGKILL, true));
    } else if !defer_stop && (combined & sig_bit(SIGSTOP)) != 0 {
        chosen = Some((SIGSTOP, false));
    } else if deliverable != 0 {
        let mut rem = deliverable;
        while rem != 0 {
            let Ok(cand) = u8::try_from(rem.trailing_zeros().saturating_add(1)) else {
                break;
            };
            rem &= !sig_bit(cand);
            let act = k.signal_action(pid, cand);
            if act.handler == SIG_DFL {
                match default_action(cand) {
                    DefaultSignalAction::Terminate => {
                        chosen = Some((cand, true));
                        break;
                    }
                    DefaultSignalAction::Stop if !defer_stop => {
                        chosen = Some((cand, false));
                        break;
                    }
                    _ => {}
                }
            }
        }
    }
    if let Some((sig, false)) = chosen {
        if let Some(t) = k.threads.get_mut(&tid) {
            t.sig_pending.flush_mask(sig_bit(sig));
        }
        if let Some(p) = k.processes.get_mut(&pid) {
            p.sig_pending.flush_mask(sig_bit(sig));
        }
        k.stop_process(pid, sig);
    }
    chosen
}

async fn step_process_vm(
    os: &Arc<Os>,
    proc_vm: Box<ProcessVm>,
    tid: i32,
) -> Result<StepControl, KernelBug> {
    match run_process_vm_step(os, proc_vm, tid).await? {
        PostStep::Keep(proc_vm) => {
            os.after_step(proc_vm, tid)?;
            Ok(StepControl::Continue)
        }
        PostStep::Detached => Ok(StepControl::Continue),
        PostStep::ProcessExited { main_exited } => {
            if main_exited {
                os.sched.shutdown();
                os.bump_epoch_for_shutdown();
                Ok(StepControl::ExitMain)
            } else {
                Ok(StepControl::Continue)
            }
        }
    }
}

async fn run_process_vm_step(
    os: &Arc<Os>,
    mut proc_vm: Box<ProcessVm>,
    tid: i32,
) -> Result<PostStep, KernelBug> {
    if os.sched.is_stopped() {
        drop(proc_vm);
        return Ok(PostStep::ProcessExited { main_exited: true });
    }
    let pid = proc_vm.pid;
    let (latched_exit, sig_choice) = {
        let mut k = os.lock_kernel()?;
        if let Some(wstatus) = k.processes.get(&pid).and_then(|p| p.group_exit_status) {
            (Some(wstatus), None)
        } else {
            let Some(sig_blocked) = k
                .threads
                .get(&tid)
                .filter(|t| t.pid == pid)
                .map(|t| t.sig_blocked)
            else {
                return Ok(PostStep::Keep(proc_vm));
            };
            if k.processes
                .get(&pid)
                .is_none_or(|p| p.stopped && !k.has_inflight_fs_op(tid))
            {
                return Ok(PostStep::Keep(proc_vm));
            }
            (None, check_preemptive_signal(&mut k, pid, tid, sig_blocked))
        }
    };
    if let Some(wstatus) = latched_exit {
        return finish_process(os, proc_vm, wstatus).await;
    }
    if let Some((sig, is_fatal)) = sig_choice {
        if is_fatal {
            return finish_process(os, proc_vm, i32::from(sig)).await;
        }
        return Ok(PostStep::Keep(proc_vm));
    }
    if let Some((wq, done)) = proc_vm.poll_exec_teardown_barrier() {
        let mut k = os.lock_kernel()?;
        k.block_thread(tid, &[(wq, wasmos_abi::linux::POLLIN)], None);
        if done.load(std::sync::atomic::Ordering::Acquire) {
            k.wake_thread(tid);
        }
        return Ok(PostStep::Keep(proc_vm));
    }

    let Some(fiber_id) = proc_vm
        .get_thread(tid)
        .and_then(|tv| tv.fiber.as_ref().map(ChargedFiber::id))
    else {
        return Ok(PostStep::Keep(proc_vm));
    };
    match activate_thread_before_step(os, &mut proc_vm, tid).await {
        Ok(()) => {}
        Err(VmError::Bug(bug)) => return Err(bug),
        Err(VmError::OomKill(diag)) => {
            os.trigger_oom_kill(*diag);
            drop(proc_vm);
            return Ok(PostStep::ProcessExited { main_exited: true });
        }
        Err(VmError::Guest(fault)) => {
            let sig = fault.termination_signal();
            {
                let mut k = os.lock_kernel()?;
                let exe_path = k.processes.get(&pid).map(|p| p.exe_path.clone()).unwrap_or_default();
                k.crashes.push(CrashReport {
                    pid,
                    tid,
                    exe_path,
                    signal: sig,
                    signal_name: signal_name(sig),
                    reason: CrashReason::Other(fault.message().to_string()),
                    fault_address: None,
                    frames: Vec::new(),
                    truncated_frames: false,
                });
            }
            return finish_process(os, proc_vm, i32::from(sig)).await;
        }
    }
    proc_vm.store.data_mut().set_active_task(pid, tid);
    let safepoint_guard = prepare_step(os, &mut proc_vm, tid)?;
    if os.sched.is_stopped() {
        drop(safepoint_guard);
        proc_vm.store.clear_signal_poll();
        proc_vm.store.set_epoch_deadline(IDLE_EPOCH_DEADLINE);
        drop(proc_vm);
        return Ok(PostStep::ProcessExited { main_exited: true });
    }
    let step_res = proc_vm.store.step_task_fiber(fiber_id).await;
    drop(safepoint_guard);
    proc_vm.store.clear_signal_poll();
    proc_vm.store.set_epoch_deadline(IDLE_EPOCH_DEADLINE);
    save_thread_after_step(&mut proc_vm, tid);
    handle_post_step(os, proc_vm, tid, step_res).await
}

async fn handle_post_step(
    os: &Arc<Os>,
    mut proc_vm: Box<ProcessVm>,
    tid: i32,
    step_res: wasmtime::Result<FiberStep>,
) -> Result<PostStep, KernelBug> {
    let pid = proc_vm.pid;
    if step_res.is_err() {
        clear_pending_wasm_exception(&mut proc_vm.store);
    }
    let step_res = match step_res {
        Ok(step) => Ok(step),
        Err(err) => Err(take_if_kernel_bug(err)?),
    };
    if os.sched.is_stopped() {
        drop(proc_vm);
        return Ok(PostStep::ProcessExited { main_exited: true });
    }
    if step_res.is_err() {
        if let Some(diag) = take_store_oom_kill(&mut proc_vm.store) {
            os.trigger_oom_kill(diag);
            drop(proc_vm);
            return Ok(PostStep::ProcessExited { main_exited: true });
        }
    }

    let mut completed_fiber = if matches!(step_res, Ok(FiberStep::Completed) | Err(_)) {
        proc_vm.get_thread_mut(tid).and_then(|tv| tv.fiber.take())
    } else {
        None
    };
    let dlfcn_req = os.take_pending_dlfcn(tid);
    let (group_exit, thread_exit, exec_req, dlopen_req, clone_req, fork_req, spawn_req) = {
        let mut k = os.lock_kernel()?;
        k.end_thread_cpu_slice(tid);
        k.enforce_cpu_rlimit(pid);
        let g_exit = k.processes.get(&pid).and_then(|p| p.group_exit_status);
        let (t_exit, e_req, dl_req, c_req, f_req, s_req) = k.threads.get_mut(&tid).map_or(
            (None, None, None, None, None, None),
            |t| {
                let f = match &step_res {
                    Ok(FiberStep::Completed) => t.fork_requested.take(),
                    Err(_) => {
                        t.fork_requested = None;
                        None
                    }
                    Ok(FiberStep::Suspended) => None,
                };
                (
                    t.thread_exit_code.take(),
                    t.exec_requested.take(),
                    t.dlopen_requested.take(),
                    t.clone_thread_requested.take(),
                    f,
                    t.spawn_requested.take(),
                )
            },
        );
        (g_exit, t_exit, e_req, dl_req, c_req, f_req, s_req)
    };
    if fork_req.is_none() && step_res.is_ok() {
        completed_fiber = None;
    }

    if let Some(req) = spawn_req {
        if step_res.is_ok() && group_exit.is_none() && thread_exit.is_none() && exec_req.is_none() {
            spawn_new_process(os, pid, tid, req).await?;
            if os.sched.is_stopped() {
                drop(proc_vm);
                return Ok(PostStep::ProcessExited { main_exited: true });
            }
            return Ok(PostStep::Keep(proc_vm));
        }
        os.lock_kernel()?.release_fd_table(req.fds);
    }
    if let Some(wstatus) = group_exit {
        return finish_process(os, proc_vm, wstatus).await;
    }
    if let Some(code) = thread_exit {
        return finish_single_thread(os, proc_vm, tid, code).await;
    }
    if let Some(req) = exec_req {
        if step_res.is_ok() {
            return exec_replace_process(os, proc_vm, tid, req).await;
        }
    }
    if let Some(dl_req) = dlopen_req {
        if step_res.is_ok() {
            return handle_dlopen_request(os, proc_vm, tid, dl_req).await;
        }
    }
    if let Some(df_req) = dlfcn_req {
        if step_res.is_ok() {
            handle_dlfcn_request(os, &mut proc_vm, tid, df_req).await?;
            if os.sched.is_stopped() {
                drop(proc_vm);
                return Ok(PostStep::ProcessExited { main_exited: true });
            }
            return Ok(PostStep::Keep(proc_vm));
        }
    }
    if let Some(c_req) = clone_req {
        if step_res.is_ok() {
            return spawn_cloned_thread(os, proc_vm, tid, c_req).await;
        }
    }
    if let Some(f_req) = fork_req {
        let guard = completed_fiber.map(ChargedFiber::into_guard);
        return clone_forked_process(os, proc_vm, tid, f_req, guard).await;
    }

    match step_res {
        Ok(FiberStep::Suspended) => Ok(PostStep::Keep(proc_vm)),
        Ok(FiberStep::Completed) => finish_single_thread(os, proc_vm, tid, 0).await,
        Err(err) => {
            let (diagnosed_sig, diagnosed_addr) = match crate::a64_fault::try_deliver(
                os,
                &mut proc_vm,
                tid,
                &err,
                completed_fiber.take().map(ChargedFiber::into_guard),
            )? {
                crate::a64_fault::FaultOutcome::Delivered => return Ok(PostStep::Keep(proc_vm)),
                crate::a64_fault::FaultOutcome::Unhandled { signal, fault_address } => {
                    (signal, fault_address)
                }
            };
            let exe_path = os
                .lock_kernel()?
                .processes
                .get(&pid)
                .map(|p| p.exe_path.clone())
                .unwrap_or_default();
            let modules = os.process_modules(pid);
            let draft = build_crash_report_from_error(pid, tid, exe_path, 0, &err, &modules);
            let classified_sig = classify_wasm_exec_error(&mut proc_vm.store, err)?;
            let sig = diagnosed_sig.unwrap_or(classified_sig);
            let reason = if diagnosed_sig == Some(wasmos_kernel::signal::SIGBUS)
                && classified_sig != wasmos_kernel::signal::SIGBUS
            {
                wasmos_kernel::crash::CrashReason::HeapMisaligned
            } else {
                draft.reason
            };
            let report = CrashReport {
                signal: sig,
                signal_name: signal_name(sig),
                reason,
                fault_address: diagnosed_addr.or(draft.fault_address),
                ..draft
            };
            os.lock_kernel()?.crashes.push(report);
            finish_process(os, proc_vm, i32::from(sig)).await
        }
    }
}

/// Single vCPU scheduling loop over [`Os`]'s [`crate::run_queue::OsRunQueue`]
/// (`docs/arch.md` §4.2; `docs/arch-plan.md` M2-02, M2-03).
pub(crate) async fn vcpu_loop(os: Arc<Os>) -> Result<(), KernelBug> {
    let res: Result<(), KernelBug> = async {
        let mut last_pid_tid: Option<(i32, i32)> = None;
        loop {
            let Some((proc_vm, tid)) = os.sched.next(&os).await? else {
                return Ok(());
            };
            let pid = proc_vm.pid;
            os.record_context_switch(last_pid_tid, pid, tid);
            last_pid_tid = Some((pid, tid));
            let step_res = {
                let _step_guard = crate::metrics::VcpuStepGuard::enter(os.metrics());
                step_process_vm(&os, proc_vm, tid).await?
            };
            if matches!(step_res, StepControl::ExitMain) {
                return Ok(());
            }
            tokio::task::yield_now().await;
        }
    }
    .await;
    if res.is_err() {
        os.sched.shutdown();
        os.bump_epoch_for_shutdown();
    }
    res
}

struct OsActiveVcpuGuard(Arc<Os>);

impl Drop for OsActiveVcpuGuard {
    fn drop(&mut self) {
        self.0.note_vcpu_stopped();
    }
}

/// One vCPU of an OS as a task of the worker pool. Its guards drop in this order once the loop
/// and any `ProcessVm` it had checked out are gone: the first decrements `active_vcpus` and
/// releases the task's `Arc<Os>`, the second signals the [`VcpuTracker`].
type VcpuTask = OsTask<Result<(), KernelBug>, (OsActiveVcpuGuard, VcpuTaskGuard)>;

fn vcpu_task(os: &Arc<Os>, tracker: &Arc<VcpuTracker>) -> VcpuTask {
    os.note_vcpu_started();
    let guards = (OsActiveVcpuGuard(Arc::clone(os)), tracker.enter());
    OsTask::new("a vCPU", os.fault(), vcpu_loop(Arc::clone(os)), guards)
}

const _: fn(Arc<Os>, Arc<VcpuTracker>) = |os, tracker| {
    fn assert_send<F: Future + Send + 'static>(_: &F) {}
    assert_send(&vcpu_loop(Arc::clone(&os)));
    assert_send(&vcpu_task(&os, &tracker));
};

/// Spawns the per-OS timer/host-event tasks plus `os.vcpu_count()` parallel [`vcpu_loop`] tasks
/// onto [`crate::Host`]'s worker pool and awaits completion (`docs/arch.md` §4.1, §4.2, §4.6;
/// `docs/arch-plan.md` M2-03, M2-04).
///
/// Each task is an [`OsTask`]: a panic in one is recorded as the OS's fault, which ends the OS,
/// and the task's result here is `None` (`docs/arch.md` §13.3).
pub(crate) async fn run_vcpu_loops(os: &Arc<Os>, tracker: &Arc<VcpuTracker>) -> Result<(), KernelBug> {
    let mut join_set = JoinSet::new();
    crate::events::spawn_os_event_tasks(os, tracker, &mut join_set);
    let handle = os.host.worker_pool();
    for _ in 0..os.vcpu_count() {
        join_set.spawn_on(vcpu_task(os, tracker), handle);
    }

    while let Some(joined) = join_set.join_next().await {
        let bug = match joined {
            Ok(Some(Ok(()))) => continue,
            Ok(Some(Err(bug))) => bug,
            Ok(None) => KernelBug::Panic(os.fault().reason().unwrap_or_default()),
            Err(err) => join_bug("a task of the OS", "a task of the OS was cancelled", err),
        };
        os.sched.shutdown();
        os.bump_epoch_for_shutdown();
        join_set.abort_all();
        while join_set.join_next().await.is_some() {}
        return Err(bug);
    }
    Ok(())
}
