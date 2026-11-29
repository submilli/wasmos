//! 1-vCPU cooperative & 2ms-epoch-preemptive `wasmtime::Store` task-fiber scheduler.
//!
//! Upholds `docs/arch.md` §3.5 & §4.4:
//! - Every scheduler and lifecycle function inside the run loop returns
//!   `Result<StepControl, KernelBug>` — guest traps, uncaught exceptions, bad `execve`s, and budget
//!   refusals are resolved to signals or errnos per process and can never escape the scheduler.
//! - [`Os::lock_kernel`] is acquired only in bounded synchronous blocks and never held while guest
//!   Wasm runs or across any `.await` point (Invariant I5).

#![forbid(unsafe_code)]

use std::sync::Arc;

use wasmos_kernel::signal::{
    DefaultSignalAction, SIG_DFL, SIGKILL, SIGSTOP, default_action, sig_bit,
};
use wasmos_kernel::state::KernelState;
use wasmos_kernel::vfs::normalize_lexical;
use wasmtime::{FiberStep, Linker, Store};

use crate::dylink::dlfcn::{handle_dlfcn_request, handle_dlopen_request};
use crate::dylink::{activate_thread_before_step, save_thread_after_step};
use crate::error::{GuestFault, KernelBug, KernelError, RunOutput};
use crate::fault::{
    StepControl, VmError, classify_resource_error, classify_wasm_exec_error,
    clear_pending_wasm_exception, take_if_kernel_bug,
};
use crate::lifecycle::fork::clone_forked_process;
use crate::lifecycle::threads::spawn_cloned_thread;
use crate::lifecycle::{
    exec_replace_process, finish_process, finish_single_thread, spawn_new_process,
};
use crate::linker::{prepare_step, register_syscalls};
use crate::loader::spawn_fresh_image;
use crate::memory::recycle_memory_slot;
use crate::os::{Os, WasmOs};
use crate::session::{
    SessionBootstrap, SessionInit, build_os_and_store, collect_run_output,
    drain_nonblocking_events, register_pid1, wait_for_wakeup,
};
use crate::state::{EpochRunGuard, StoreData, VmState};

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

async fn step_runnable_thread(
    os: &Os,
    vm: &mut VmState,
    linker: &mut Linker<StoreData>,
    store: &mut Store<StoreData>,
    tid: i32,
) -> Result<StepControl, KernelBug> {
    let pre_step = {
        let mut k = os.lock_kernel()?;
        let Some((pid, sig_blocked)) = k.threads.get(&tid).map(|t| (t.pid, t.sig_blocked)) else {
            return Ok(StepControl::Continue);
        };
        if !k.processes.get(&pid).is_some_and(|p| !p.stopped) {
            return Ok(StepControl::Continue);
        }
        let sig_choice = check_preemptive_signal(&mut k, pid, tid, sig_blocked);
        (pid, sig_choice)
    };
    let (pid, sig_choice) = pre_step;
    if let Some((sig, is_fatal)) = sig_choice {
        if is_fatal {
            finish_process(os, vm, store, pid, i32::from(sig)).await?;
            if pid == 1 {
                return Ok(StepControl::ExitPid1);
            }
        }
        return Ok(StepControl::Continue);
    }

    let Some(fiber_id) = vm.get_thread(tid).and_then(|tv| tv.fiber_id) else {
        return Ok(StepControl::Continue);
    };
    match activate_thread_before_step(os, vm, store, pid, tid).await {
        Ok(()) => {}
        Err(VmError::Bug(bug)) => return Err(bug),
        Err(VmError::Guest(fault)) => {
            finish_process(os, vm, store, pid, i32::from(fault.termination_signal())).await?;
            return Ok(if pid == 1 {
                StepControl::ExitPid1
            } else {
                StepControl::Continue
            });
        }
    }
    store.data_mut().set_active_task(pid, tid);
    prepare_step(os, vm, store, pid, tid)?;
    let step_res = store.step_task_fiber(fiber_id).await;
    store.clear_signal_poll();
    store.set_epoch_deadline(1_000_000);
    save_thread_after_step(vm, store, pid, tid);
    handle_post_step(os, vm, linker, store, pid, tid, step_res).await
}

async fn handle_post_step(
    os: &Os,
    vm: &mut VmState,
    linker: &mut Linker<StoreData>,
    store: &mut Store<StoreData>,
    pid: i32,
    tid: i32,
    step_res: wasmtime::Result<FiberStep>,
) -> Result<StepControl, KernelBug> {
    if step_res.is_err() {
        clear_pending_wasm_exception(store);
    }
    let step_res = match step_res {
        Ok(step) => Ok(step),
        Err(err) => Err(take_if_kernel_bug(err)?),
    };

    if matches!(step_res, Ok(FiberStep::Completed) | Err(_)) {
        if let Some(tv) = vm.get_thread_mut(tid) {
            tv.fiber_id = None;
        }
    }
    let dlfcn_req = os.take_pending_dlfcn(tid);
    let (group_exit, thread_exit, exec_req, dlopen_req, clone_req, fork_req, spawn_req) = {
        let mut k = os.lock_kernel()?;
        let (g_exit, e_req) = k
            .processes
            .get_mut(&pid)
            .map_or((None, None), |p| (p.group_exit_status, p.exec_requested.take()));
        let (t_exit, dl_req, c_req, f_req, s_req) = k.threads.get_mut(&tid).map_or(
            (None, None, None, None, None),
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
            spawn_new_process(os, vm, linker, store, pid, tid, req).await?;
            return Ok(StepControl::Continue);
        }
        os.lock_kernel()?.release_fd_table(req.fds);
    }
    if let Some(wstatus) = group_exit {
        finish_process(os, vm, store, pid, wstatus).await?;
        return Ok(if pid == 1 { StepControl::ExitPid1 } else { StepControl::Continue });
    }
    if let Some(code) = thread_exit {
        let exited = finish_single_thread(os, vm, store, tid, code).await?;
        return Ok(if exited && pid == 1 { StepControl::ExitPid1 } else { StepControl::Continue });
    }
    if let Some(req) = exec_req {
        return exec_replace_process(os, vm, linker, store, pid, req).await;
    }
    if let Some(dl_req) = dlopen_req {
        if step_res.is_ok() {
            return handle_dlopen_request(os, vm, linker, store, pid, tid, dl_req).await;
        }
    }
    if let Some(df_req) = dlfcn_req {
        if step_res.is_ok() {
            return handle_dlfcn_request(os, vm, store, pid, tid, df_req).await;
        }
    }
    if let Some(c_req) = clone_req {
        if step_res.is_ok() {
            return spawn_cloned_thread(os, vm, linker, store, pid, tid, c_req).await;
        }
    }
    if let Some(f_req) = fork_req {
        return clone_forked_process(os, vm, linker, store, pid, tid, f_req).await;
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
            Ok(StepControl::Continue)
        }
        Ok(FiberStep::Completed) => {
            let exited = finish_single_thread(os, vm, store, tid, 0).await?;
            Ok(if exited && pid == 1 { StepControl::ExitPid1 } else { StepControl::Continue })
        }
        Err(err) => {
            let sig = classify_wasm_exec_error(store, err)?;
            finish_process(os, vm, store, pid, i32::from(sig)).await?;
            Ok(if pid == 1 { StepControl::ExitPid1 } else { StepControl::Continue })
        }
    }
}

impl WasmOs {
    pub(crate) async fn run_module_with_vfs(
        &self,
        mut init: SessionInit<'_>,
    ) -> Result<RunOutput, KernelError> {
        let _epoch_guard = EpochRunGuard::enter(Arc::clone(&self.ticker));
        let mut linker: Linker<StoreData> = Linker::new(&self.engine);
        register_syscalls(&mut linker)?;

        let mut input_rx = init.input_rx.take();
        let SessionBootstrap {
            os,
            mut vm,
            mut store,
            mut net_wake_rx,
            root_fds,
        } = build_os_and_store(self, &mut init, input_rx.is_some());
        let (norm_exe, norm_cwd) = (
            normalize_lexical(init.exe_path),
            normalize_lexical(init.workdir),
        );
        let spawned = spawn_fresh_image(
            &os,
            &mut vm,
            &mut linker,
            &mut store,
            1,
            &norm_exe,
            &norm_cwd,
            Arc::clone(&init.wasm_bytes),
            &init.module,
            init.argv,
            init.env,
        )
        .await?;
        let start_fn = match spawned.instance.get_typed_func::<(), ()>(&mut store, "_start") {
            Ok(f) => f,
            Err(_) => {
                recycle_memory_slot(&mut vm, &mut store, spawned.memory).await?;
                return Err(GuestFault::missing_export("_start").into());
            }
        };
        let root_fiber = match store.spawn_task_fiber(start_fn, ()) {
            Ok(fid) => fid,
            Err(e) => {
                recycle_memory_slot(&mut vm, &mut store, spawned.memory).await?;
                return Err(classify_resource_error(e).into());
            }
        };
        register_pid1(&os, &mut vm, &init, root_fds, spawned, root_fiber)?;

        loop {
            drain_nonblocking_events(&os, &mut input_rx, &mut net_wake_rx)?;
            let next_tid = {
                let mut k = os.lock_kernel()?;
                if k.processes.is_empty() {
                    break;
                }
                k.run_queue.pop_front()
            };
            if let Some(tid) = next_tid {
                if matches!(
                    step_runnable_thread(&os, &mut vm, &mut linker, &mut store, tid).await?,
                    StepControl::ExitPid1
                ) {
                    break;
                }
                continue;
            }
            if !wait_for_wakeup(&os, &mut input_rx, &mut net_wake_rx).await? {
                break;
            }
        }
        Ok(collect_run_output(&os, &mut vm, &mut store)?)
    }
}
