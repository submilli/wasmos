//! Exhaustive BFS model check of 2-vCPU job-control stop/continue (`SIGSTOP` & masked/unmasked
//! `SIGTSTP`), `SIGKILL`, thread/process exit, and parent `wait4(WUNTRACED)` races
//! (`docs/arch.md` §4.2, §4.3, §4.8, §10.2; `docs/arch-plan.md` M2-10).

use std::collections::{HashMap, VecDeque};
use std::time::Instant;

use wasmos_abi::linux::POLLIN;

use super::model_harness::{
    CanonState, ModelVmRunQueue, ReusableRig, VcpuSlot, assert_scheduler_invariants,
    snapshot_canon,
};
use crate::sched::ThreadState;
use crate::signal::{
    DefaultSignalAction, KSigAction, SIG_DFL, SIG_IGN, SIGCHLD, SIGCONT, SIGKILL, SIGSTOP,
    SIGTSTP, default_action, sig_bit,
};
use crate::state::KernelState;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LifeAct {
    StepNext(usize),
    FinishStep(usize),
    ParentWait4(usize),
    ChildBlockWq(usize),
    ChildExitThread(usize),
    FireWq,
    SendStopSig,
    SendCont,
    SendKill,
}

impl LifeAct {
    const fn is_scheduler_only(self) -> bool {
        matches!(self, Self::StepNext(_) | Self::FinishStep(_))
    }
}

fn check_preemptive_model(k: &mut KernelState, pid: i32, tid: i32) -> Option<(u8, bool)> {
    let sig_blocked = k.threads.get(&tid).map_or(0, |t| t.sig_blocked);
    let combined = k.threads.get(&tid).map_or(0, |t| t.sig_pending.mask())
        | k.processes.get(&pid).map_or(0, |p| p.sig_pending.mask());
    if (combined & sig_bit(SIGKILL)) != 0 {
        return Some((SIGKILL, true));
    }
    if (combined & sig_bit(SIGSTOP)) != 0 {
        k.stop_process(pid, SIGSTOP);
        return Some((SIGSTOP, false));
    }
    let deliverable = combined & !sig_blocked;
    if (deliverable & sig_bit(SIGTSTP)) != 0
        && k.signal_action(pid, SIGTSTP).handler == SIG_DFL
        && default_action(SIGTSTP) == DefaultSignalAction::Stop
    {
        if let Some(t) = k.threads.get_mut(&tid) {
            t.sig_pending.flush_mask(sig_bit(SIGTSTP));
        }
        if let Some(p) = k.processes.get_mut(&pid) {
            p.sig_pending.flush_mask(sig_bit(SIGTSTP));
        }
        k.stop_process(pid, SIGTSTP);
        return Some((SIGTSTP, false));
    }
    None
}

fn replay_lifecycle_trace(
    rig: &mut ReusableRig,
    stop_sig: u8,
    child_tids: &[i32],
    trace: &[LifeAct],
) {
    rig.reset_two_procs(child_tids);
    if stop_sig == SIGTSTP {
        if let Some(t20) = rig.k.threads.get_mut(&20) {
            t20.sig_blocked = sig_bit(SIGTSTP);
        }
        // In the 2-thread `SIGTSTP` pass, also exercise `SIGCHLD = SIG_IGN` auto-reaping on PID 1
        // while PID 1 blocks on `wq` alongside child threads `20` and `21`.
        let _ = rig.k.set_sigaction(
            1,
            SIGCHLD,
            KSigAction {
                handler: SIG_IGN,
                flags: 0,
                restorer: 0,
                mask: 0,
            },
        );
    }
    let wq = rig.wq.clone();

    for &act in trace {
        match act {
            LifeAct::StepNext(v) => {
                if let Ok(mut g) = rig.vm.lock() {
                    g.step_next(v, &mut rig.k);
                }
            }
            LifeAct::FinishStep(v) => {
                let slot = rig.vm.lock().ok().and_then(|g| g.vcpus.get(v).copied());
                if let Some(VcpuSlot::Running { pid, tid, .. }) = slot {
                    if let Some((sig, is_fatal)) = check_preemptive_model(&mut rig.k, pid, tid) {
                        if is_fatal {
                            let tids = rig
                                .k
                                .processes
                                .remove(&pid)
                                .map(|p| p.threads)
                                .unwrap_or_default();
                            rig.k.proc_run_queue.retain(|&p| p != pid);
                            for t in tids {
                                let _ = rig.k.mark_thread_dead(t);
                            }
                            rig.k.record_child_exit(pid, 1, pid, i32::from(sig), false);
                            if let Ok(mut g) = rig.vm.lock() {
                                g.finish_exited_process(v, pid);
                            }
                            continue;
                        }
                    }
                    if let Ok(mut g) = rig.vm.lock() {
                        g.checkin_after_step(v, pid, tid, &mut rig.k);
                    }
                }
            }
            LifeAct::ParentWait4(_v) => {
                if rig.k.zombies.remove(&2).is_some() {
                    // Reaped zombie immediately.
                } else if rig
                    .k
                    .processes
                    .get_mut(&2)
                    .and_then(|c| c.stop_report.take())
                    .is_some()
                {
                    // Reaped WUNTRACED stop report immediately.
                } else if rig.k.processes.contains_key(&2) {
                    if let Some(cwq) = rig.k.processes.get(&1).map(|p| p.child_wq.clone()) {
                        rig.k.block_thread(1, &[(cwq, POLLIN)], None);
                    }
                }
            }
            LifeAct::ChildBlockWq(v) => {
                let slot = rig.vm.lock().ok().and_then(|g| g.vcpus.get(v).copied());
                if let Some(VcpuSlot::Running { tid, .. }) = slot {
                    rig.k.block_thread(tid, &[(wq.clone(), POLLIN)], None);
                }
            }
            LifeAct::ChildExitThread(v) => {
                let slot = rig.vm.lock().ok().and_then(|g| g.vcpus.get(v).copied());
                if let Some(VcpuSlot::Running { pid: 2, tid, .. }) = slot {
                    let _ = rig.k.mark_thread_dead(tid);
                    let empty = if let Some(p2) = rig.k.processes.get_mut(&2) {
                        p2.threads.retain(|&t| t != tid);
                        p2.threads.is_empty()
                    } else {
                        true
                    };
                    if empty {
                        let _ = rig.k.processes.remove(&2);
                        rig.k.proc_run_queue.retain(|&p| p != 2);
                        rig.k.record_child_exit(2, 1, 2, 0, false);
                        if let Ok(mut g) = rig.vm.lock() {
                            g.finish_exited_process(v, 2);
                        }
                    } else {
                        let _ = rig.k.retarget_process_signals_on_thread_exit(2);
                        if let Ok(mut g) = rig.vm.lock() {
                            g.checkin_after_step(v, 2, tid, &mut rig.k);
                        }
                    }
                }
            }
            LifeAct::FireWq => {
                let _ = rig.k.notify_wq(&wq, POLLIN);
            }
            LifeAct::SendStopSig => {
                rig.k.send_signal_to_pid(2, stop_sig);
                if let Ok(mut g) = rig.vm.lock() {
                    g.notify_if_idle();
                }
            }
            LifeAct::SendCont => {
                rig.k.send_signal_to_pid(2, SIGCONT);
                if let Ok(mut g) = rig.vm.lock() {
                    g.notify_if_idle();
                }
            }
            LifeAct::SendKill => {
                rig.k.send_signal_to_pid(2, SIGKILL);
                if let Ok(mut g) = rig.vm.lock() {
                    g.notify_if_idle();
                }
            }
        }
    }
}

fn enabled_lifecycle_actions(rig: &ReusableRig, vm: &ModelVmRunQueue, stop_sig: u8) -> Vec<LifeAct> {
    if vm.stopped {
        return Vec::new();
    }
    let mut acts = Vec::new();
    let both_idle = vm.vcpus == [VcpuSlot::Idle, VcpuSlot::Idle];
    for v in 0..2 {
        match vm.vcpus.get(v).copied().unwrap_or(VcpuSlot::Idle) {
            VcpuSlot::Idle => {
                // Symmetry reduction: when both vCPU slots are identically `Idle`, `StepNext(0)`
                // and `StepNext(1)` are isomorphic up to vCPU index swap.
                if !(both_idle && v == 1) {
                    acts.push(LifeAct::StepNext(v));
                }
            }
            VcpuSlot::Parked => {
                if vm.notify_permit {
                    acts.push(LifeAct::StepNext(v));
                }
            }
            VcpuSlot::Running { pid, tid, .. } => {
                acts.push(LifeAct::FinishStep(v));
                if rig
                    .k
                    .threads
                    .get(&tid)
                    .is_some_and(|t| t.state == ThreadState::Running)
                {
                    if pid == 1 {
                        if stop_sig == SIGSTOP
                            && (rig.k.processes.contains_key(&2) || rig.k.zombies.contains_key(&2))
                        {
                            acts.push(LifeAct::ParentWait4(v));
                        }
                    } else if pid == 2 {
                        acts.push(LifeAct::ChildBlockWq(v));
                        acts.push(LifeAct::ChildExitThread(v));
                    }
                }
            }
        }
    }
    if rig.wq.waiter_count() > 0 {
        acts.push(LifeAct::FireWq);
    }
    if let Some(p2) = rig.k.processes.get(&2) {
        if !p2.stopped && !p2.sig_pending.has(stop_sig) {
            acts.push(LifeAct::SendStopSig);
        }
        if p2.stopped {
            acts.push(LifeAct::SendCont);
        }
        if !p2.sig_pending.has(SIGKILL) {
            acts.push(LifeAct::SendKill);
        }
    }
    acts
}

fn run_lifecycle_bfs(stop_sig: u8, child_tids: &[i32]) -> (usize, usize) {
    let dl = Instant::now();
    let mut rig = ReusableRig::new();
    replay_lifecycle_trace(&mut rig, stop_sig, child_tids, &[]);
    let c0 = {
        let g = rig.vm.lock().unwrap_or_else(|e| panic!("{e}"));
        assert_scheduler_invariants(&rig.k, &g, &rig.wq, dl);
        snapshot_canon(&rig.k, &g, &rig.wq, rig.fkey)
    };

    let mut state_ids: HashMap<CanonState, usize> = HashMap::from([(c0.clone(), 0)]);
    let mut states: Vec<CanonState> = vec![c0];
    let mut edges: Vec<Vec<(LifeAct, usize)>> = vec![Vec::new()];
    let mut queue: VecDeque<(usize, Vec<LifeAct>)> = VecDeque::from([(0, Vec::new())]);
    let mut total_transitions = 0_usize;

    while let Some((sid, trace)) = queue.pop_front() {
        replay_lifecycle_trace(&mut rig, stop_sig, child_tids, &trace);
        let acts = {
            let g = rig.vm.lock().unwrap_or_else(|e| panic!("{e}"));
            enabled_lifecycle_actions(&rig, &g, stop_sig)
        };
        for act in acts {
            let mut next_trace = trace.clone();
            next_trace.push(act);
            replay_lifecycle_trace(&mut rig, stop_sig, child_tids, &next_trace);
            let nc = {
                let ng = rig.vm.lock().unwrap_or_else(|e| panic!("{e}"));
                assert_scheduler_invariants(&rig.k, &ng, &rig.wq, dl);
                snapshot_canon(&rig.k, &ng, &rig.wq, rig.fkey)
            };
            total_transitions = total_transitions.saturating_add(1);
            let dst_id = match state_ids.get(&nc).copied() {
                Some(existing) => existing,
                None => {
                    let id = states.len();
                    state_ids.insert(nc.clone(), id);
                    states.push(nc);
                    edges.push(Vec::new());
                    queue.push_back((id, next_trace));
                    id
                }
            };
            if let Some(adj) = edges.get_mut(sid) {
                adj.push((act, dst_id));
            }
        }
    }

    // Prove Liveness L2 (`SIGKILL` termination): from EVERY state reached by `SendKill`,
    // reverse-BFS over pure scheduler edges (`StepNext`, `FinishStep`) proves PID 2 ALWAYS
    // terminates (`!procs.contains(2)`).
    let mut rev_sched: Vec<Vec<usize>> = vec![Vec::new(); states.len()];
    for (u, adj) in edges.iter().enumerate() {
        for &(act, v) in adj {
            if act.is_scheduler_only() {
                if let Some(r) = rev_sched.get_mut(v) {
                    r.push(u);
                }
            }
        }
    }
    let mut can_kill_finish = vec![false; states.len()];
    let mut rbfs = VecDeque::new();
    for (sid, st) in states.iter().enumerate() {
        if !st.procs.iter().any(|p| p.pid == 2) {
            if let Some(slot) = can_kill_finish.get_mut(sid) {
                *slot = true;
            }
            rbfs.push_back(sid);
        }
    }
    while let Some(cur) = rbfs.pop_front() {
        if let Some(preds) = rev_sched.get(cur) {
            for &p in preds {
                if can_kill_finish.get(p) == Some(&false) {
                    if let Some(slot) = can_kill_finish.get_mut(p) {
                        *slot = true;
                    }
                    rbfs.push_back(p);
                }
            }
        }
    }
    for (u, adj) in edges.iter().enumerate() {
        for &(act, v) in adj {
            if act == LifeAct::SendKill {
                assert!(
                    can_kill_finish.get(v) == Some(&true),
                    "SendKill ({u}->{v}, sig={stop_sig}) cannot reach PID 2 exit under pure scheduler steps"
                );
            }
        }
    }

    (states.len(), total_transitions)
}

#[test]
fn bfs_model_check_stop_cont_kill_exit_and_wait4_across_two_vcpus() {
    let (s_stop, t_stop) = run_lifecycle_bfs(SIGSTOP, &[20]);
    assert!(s_stop >= 200 && t_stop >= 600);

    // Multi-threaded child (`tid 20` masks `SIGTSTP`, `tid 21` unmasks `SIGTSTP`): exercises
    // sibling signal retargeting on thread exit and cross-thread default-stop delivery at checkin.
    let (s_tstp, t_tstp) = run_lifecycle_bfs(SIGTSTP, &[20, 21]);
    assert!(s_tstp >= 400 && t_tstp >= 1_200);
}
