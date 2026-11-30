//! 1-vCPU cooperative & 2ms-epoch-preemptive scheduler iterating over per-process [`ProcessVm`]s
//! (`docs/arch.md` §3.3, §3.5, §4.2, §4.4, §4.7; `docs/arch-plan.md` M1-08).
//!
//! Upholds `docs/arch.md` §3.5 & §4.4:
//! - Every scheduler and lifecycle function inside the run loop returns
//!   `Result<StepControl, KernelBug>` (via [`PostStep`]) — guest traps, uncaught exceptions, bad
//!   `execve`s, and budget refusals are resolved per process and can never escape the scheduler.
//! - Each live process executes inside its own `wasmtime::Store<StoreData>` owned by [`ProcessVm`].
//! - [`Os::lock_kernel`] is acquired only in bounded synchronous blocks and never held while guest
//!   Wasm runs or across any `.await` point (Invariant I5).

#![forbid(unsafe_code)]

use std::sync::Arc;

use wasmos_kernel::signal::{
    DefaultSignalAction, SIG_DFL, SIGKILL, SIGSTOP, default_action, sig_bit,
};
use wasmos_kernel::state::KernelState;
use wasmos_kernel::vfs::normalize_lexical;
use wasmtime::FiberStep;

use crate::dylink::dlfcn::{handle_dlfcn_request, handle_dlopen_request};
use crate::dylink::{activate_thread_before_step, save_thread_after_step};
use crate::error::{KernelBug, KernelError, RunOutput};
use crate::fault::{
    StepControl, VmError, classify_wasm_exec_error, clear_pending_wasm_exception,
    take_if_kernel_bug,
};
use crate::lifecycle::fork::clone_forked_process;
use crate::lifecycle::threads::spawn_cloned_thread;
use crate::lifecycle::{
    exec_replace_process, finish_process, finish_single_thread, spawn_new_process,
};
use crate::linker::prepare_step;
use crate::loader::spawn_image_into_new_store;
use crate::os::{Os, WasmOs};
use crate::process_vm::{PostStep, ProcessVm, VmState};
use crate::session::{
    SessionBootstrap, SessionInit, build_os, collect_run_output, drain_nonblocking_events,
    register_pid1, wait_for_wakeup,
};
use crate::state::EpochRunGuard;

fn check_preemptive_signal(
    k: &mut KernelState,
    pid: i32,
    tid: i32,
    sig_blocked: u64,
) -> Option<(u8, bool)> {
    let combined = k.threads.get(&tid).map_or(0, |t| t.sig_pending)
        | k.processes.get(&pid).map_or(0, |p| p.sig_pending);
    let deliverable = combined & !sig_blocked;
    let mut chosen: Option<(u8, bool)> = None;
    if (combined & sig_bit(SIGKILL)) != 0 {
        chosen = Some((SIGKILL, true));
    } else if (combined & sig_bit(SIGSTOP)) != 0 {
        chosen = Some((SIGSTOP, false));
    } else if deliverable != 0 {
        let mut rem = deliverable;
        while rem != 0 {
            let Ok(cand) = u8::try_from(rem.trailing_zeros().saturating_add(1)) else {
                break;
            };
            rem &= !sig_bit(cand);
            let act = k
                .processes
                .get(&pid)
                .and_then(|p| p.sig_actions.get(cand))
                .unwrap_or_default();
            if act.handler == SIG_DFL {
                match default_action(cand) {
                    DefaultSignalAction::Terminate => {
                        chosen = Some((cand, true));
                        break;
                    }
                    DefaultSignalAction::Stop => {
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
            t.sig_pending &= !sig_bit(sig);
        }
        if let Some(p) = k.processes.get_mut(&pid) {
            p.sig_pending &= !sig_bit(sig);
            p.stopped = true;
            p.stop_report = Some(sig);
            let ppid = p.ppid;
            k.wake_wait4_parent(ppid);
        }
    }
    chosen
}

/// Selects the next queued [`ProcessVm`] and its next runnable `tid` in round-robin order
/// (`docs/arch.md` §4.2, §4.7; `docs/arch-plan.md` M1-08).
fn next_runnable_process_vm(
    os: &Os,
    vm: &mut VmState,
) -> Result<Option<(Box<ProcessVm>, i32)>, KernelBug> {
    let mut k = os.lock_kernel()?;
    vm.sync_from_kernel(&mut k);
    while let Some(pid) = vm.pop_next_pid() {
        let is_running_proc = k.processes.get(&pid).is_some_and(|p| !p.stopped);
        if !is_running_proc {
            if let Some(pvm) = vm.get_proc_mut(pid) {
                pvm.clear_runnable_threads();
            }
            continue;
        }
        let picked = vm.get_proc_mut(pid).and_then(|pvm| {
            while let Some(tid) = pvm.pick_thread() {
                let runnable = k
                    .threads
                    .get(&tid)
                    .is_some_and(|t| t.pid == pid && t.wait_reason.is_none());
                if runnable {
                    return Some(tid);
                }
            }
            None
        });
        if let Some(tid) = picked {
            if let Some(proc_vm) = vm.checkout_process(pid) {
                return Ok(Some((proc_vm, tid)));
            }
        }
    }
    Ok(None)
}

async fn step_process_vm(
    os: &Arc<Os>,
    vm: &mut VmState,
    proc_vm: Box<ProcessVm>,
    tid: i32,
) -> Result<StepControl, KernelBug> {
    match run_process_vm_step(os, vm, proc_vm, tid).await? {
        PostStep::Keep(proc_vm) => {
            vm.checkin_process(proc_vm);
            Ok(StepControl::Continue)
        }
        PostStep::ProcessExited { pid1_exited } => Ok(if pid1_exited {
            StepControl::ExitPid1
        } else {
            StepControl::Continue
        }),
    }
}

async fn run_process_vm_step(
    os: &Arc<Os>,
    vm: &mut VmState,
    mut proc_vm: Box<ProcessVm>,
    tid: i32,
) -> Result<PostStep, KernelBug> {
    let pid = proc_vm.pid;
    let sig_choice = {
        let mut k = os.lock_kernel()?;
        let Some(sig_blocked) = k
            .threads
            .get(&tid)
            .filter(|t| t.pid == pid)
            .map(|t| t.sig_blocked)
        else {
            return Ok(PostStep::Keep(proc_vm));
        };
        if !k.processes.get(&pid).is_some_and(|p| !p.stopped) {
            proc_vm.clear_runnable_threads();
            return Ok(PostStep::Keep(proc_vm));
        }
        check_preemptive_signal(&mut k, pid, tid, sig_blocked)
    };
    if let Some((sig, is_fatal)) = sig_choice {
        if is_fatal {
            return finish_process(os, proc_vm, i32::from(sig));
        }
        proc_vm.clear_runnable_threads();
        return Ok(PostStep::Keep(proc_vm));
    }

    let Some(fiber_id) = proc_vm.get_thread(tid).and_then(|tv| tv.fiber_id) else {
        return Ok(PostStep::Keep(proc_vm));
    };
    match activate_thread_before_step(os, &mut proc_vm, tid).await {
        Ok(()) => {}
        Err(VmError::Bug(bug)) => return Err(bug),
        Err(VmError::Guest(fault)) => {
            return finish_process(os, proc_vm, i32::from(fault.termination_signal()));
        }
    }
    proc_vm.store.data_mut().set_active_task(pid, tid);
    prepare_step(os, &mut proc_vm, tid)?;
    let step_res = proc_vm.store.step_task_fiber(fiber_id).await;
    proc_vm.store.clear_signal_poll();
    proc_vm.store.set_epoch_deadline(1_000_000);
    save_thread_after_step(&mut proc_vm, tid);
    handle_post_step(os, vm, proc_vm, tid, step_res).await
}

async fn handle_post_step(
    os: &Arc<Os>,
    vm: &mut VmState,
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

    if matches!(step_res, Ok(FiberStep::Completed) | Err(_)) {
        if let Some(tv) = proc_vm.get_thread_mut(tid) {
            tv.fiber_id = None;
        }
    }
    let dlfcn_req = os.take_pending_dlfcn(tid);
    let (group_exit, thread_exit, exec_req, dlopen_req, clone_req, fork_req, spawn_req) = {
        let mut k = os.lock_kernel()?;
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

    if let Some(req) = spawn_req {
        if step_res.is_ok() && group_exit.is_none() && thread_exit.is_none() && exec_req.is_none() {
            spawn_new_process(os, vm, pid, tid, req).await?;
            return Ok(PostStep::Keep(proc_vm));
        }
        os.lock_kernel()?.release_fd_table(req.fds);
    }
    if let Some(wstatus) = group_exit {
        return finish_process(os, proc_vm, wstatus);
    }
    if let Some(code) = thread_exit {
        return finish_single_thread(os, proc_vm, tid, code);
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
            return Ok(PostStep::Keep(proc_vm));
        }
    }
    if let Some(c_req) = clone_req {
        if step_res.is_ok() {
            return spawn_cloned_thread(os, proc_vm, tid, c_req).await;
        }
    }
    if let Some(f_req) = fork_req {
        return clone_forked_process(os, vm, proc_vm, tid, f_req).await;
    }

    match step_res {
        Ok(FiberStep::Suspended) => {
            let mut k = os.lock_kernel()?;
            let ok = k.threads.get(&tid).is_some_and(|t| {
                t.wait_reason.is_none() && k.processes.get(&t.pid).is_some_and(|p| !p.stopped)
            });
            if ok {
                k.enqueue_runnable(tid);
            }
            Ok(PostStep::Keep(proc_vm))
        }
        Ok(FiberStep::Completed) => finish_single_thread(os, proc_vm, tid, 0),
        Err(err) => {
            let sig = classify_wasm_exec_error(&mut proc_vm.store, err)?;
            finish_process(os, proc_vm, i32::from(sig))
        }
    }
}

impl WasmOs {
    pub(crate) async fn run_module_with_vfs(
        &self,
        mut init: SessionInit<'_>,
    ) -> Result<RunOutput, KernelError> {
        let _epoch_guard = EpochRunGuard::enter(Arc::clone(self.host.ticker()));

        let mut input_rx = init.input_rx.take();
        let SessionBootstrap {
            os,
            mut vm,
            mut net_wake_rx,
            root_fds,
        } = build_os(self, &mut init, input_rx.is_some());
        let (norm_exe, norm_cwd) = (
            normalize_lexical(init.exe_path),
            normalize_lexical(init.workdir),
        );
        let prepared_pid1 = spawn_image_into_new_store(
            &os,
            1,
            &norm_exe,
            &norm_cwd,
            Arc::clone(&init.wasm_bytes),
            &init.module,
            init.argv,
            init.env,
        )
        .await?;
        register_pid1(&os, &mut vm, &init, root_fds, prepared_pid1)?;

        loop {
            drain_nonblocking_events(&os, &mut input_rx, &mut net_wake_rx)?;
            if let Some((proc_vm, tid)) = next_runnable_process_vm(&os, &mut vm)? {
                if matches!(
                    step_process_vm(&os, &mut vm, proc_vm, tid).await?,
                    StepControl::ExitPid1
                ) {
                    break;
                }
                continue;
            }
            if os.lock_kernel()?.processes.is_empty() {
                break;
            }
            if !wait_for_wakeup(&os, &mut input_rx, &mut net_wake_rx).await? {
                break;
            }
        }
        Ok(collect_run_output(&os, &mut vm)?)
    }
}
