//! Exhaustive BFS model check of 2-vCPU wait/wake orderings, two-phase prepare/commit,
//! `woken_while_running` between handler unlock and step check-in, futex queues, and timers
//! (`docs/arch.md` §4.2, §4.3, §4.6, §4.8; `docs/arch-plan.md` M2-10).

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use wasmos_abi::linux::POLLIN;

use super::model_harness::{
    CanonState, ModelVmRunQueue, ReusableRig, VcpuSlot, assert_scheduler_invariants,
    snapshot_canon,
};
use crate::sched::ThreadState;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WaitAct {
    StepNext(usize),
    PreemptYield(usize),
    BlockWq(usize),
    BlockFutex(usize),
    PrepareTwoPhase(usize),
    CommitTwoPhase(usize),
    FinishStep(usize),
    FireWq,
    FireFutex,
    FireTimer,
}

impl WaitAct {
    const fn is_scheduler_only(self) -> bool {
        matches!(
            self,
            Self::StepNext(_) | Self::PreemptYield(_) | Self::CommitTwoPhase(_) | Self::FinishStep(_)
        )
    }

    const fn is_wake(self) -> bool {
        matches!(self, Self::FireWq | Self::FireFutex | Self::FireTimer)
    }
}

fn replay_wait_trace(rig: &mut ReusableRig, dl: Instant, trace: &[WaitAct]) {
    rig.reset_two_procs(&[20, 21]);
    let wq = rig.wq.clone();
    let fkey = rig.fkey;

    for &act in trace {
        match act {
            WaitAct::StepNext(v) => {
                if let Ok(mut g) = rig.vm.lock() {
                    g.step_next(v, &mut rig.k);
                }
            }
            WaitAct::PreemptYield(v) | WaitAct::FinishStep(v) => {
                let slot = rig.vm.lock().ok().and_then(|g| g.vcpus.get(v).copied());
                if let Some(VcpuSlot::Running { pid, tid, .. }) = slot {
                    if let Ok(mut g) = rig.vm.lock() {
                        g.checkin_after_step(v, pid, tid, &mut rig.k);
                    }
                }
            }
            WaitAct::BlockWq(v) => {
                let slot = rig.vm.lock().ok().and_then(|g| g.vcpus.get(v).copied());
                if let Some(VcpuSlot::Running { tid, .. }) = slot {
                    rig.k.block_thread(tid, &[(wq.clone(), POLLIN)], None);
                }
            }
            WaitAct::BlockFutex(v) => {
                let slot = rig.vm.lock().ok().and_then(|g| g.vcpus.get(v).copied());
                if let Some(VcpuSlot::Running { tid, .. }) = slot {
                    rig.k.block_thread_futex(tid, fkey, u32::MAX, Some(dl));
                }
            }
            WaitAct::PrepareTwoPhase(v) => {
                let slot = rig.vm.lock().ok().and_then(|g| g.vcpus.get(v).copied());
                if let Some(VcpuSlot::Running { pid, tid, .. }) = slot {
                    rig.k.prepare_thread_wait(tid, &[(wq.clone(), POLLIN)], Some(dl));
                    if let Ok(mut g) = rig.vm.lock() {
                        if let Some(s) = g.vcpus.get_mut(v) {
                            *s = VcpuSlot::Running {
                                pid,
                                tid,
                                phase1_prepared: true,
                            };
                        }
                    }
                }
            }
            WaitAct::CommitTwoPhase(v) => {
                let slot = rig.vm.lock().ok().and_then(|g| g.vcpus.get(v).copied());
                if let Some(VcpuSlot::Running { pid, tid, .. }) = slot {
                    let _ = rig.k.commit_thread_wait(tid);
                    if let Ok(mut g) = rig.vm.lock() {
                        if let Some(s) = g.vcpus.get_mut(v) {
                            *s = VcpuSlot::Running {
                                pid,
                                tid,
                                phase1_prepared: false,
                            };
                        }
                    }
                }
            }
            WaitAct::FireWq => {
                let _ = rig.k.notify_wq(&wq, POLLIN);
            }
            WaitAct::FireFutex => {
                let _ = rig.k.futex_wake(fkey, u32::MAX, 1);
            }
            WaitAct::FireTimer => {
                let _ = rig.k.wake_expired_timers(dl);
                if let Ok(mut g) = rig.vm.lock() {
                    if rig.k.earliest_deadline().is_none() {
                        g.notify_if_idle();
                    }
                }
            }
        }
    }
}

fn enabled_wait_actions(rig: &ReusableRig, vm: &ModelVmRunQueue) -> Vec<WaitAct> {
    if vm.stopped {
        return Vec::new();
    }
    let mut acts = Vec::new();
    for v in 0..2 {
        match vm.vcpus.get(v).copied().unwrap_or(VcpuSlot::Idle) {
            VcpuSlot::Idle => acts.push(WaitAct::StepNext(v)),
            VcpuSlot::Parked => {
                if vm.notify_permit {
                    acts.push(WaitAct::StepNext(v));
                }
            }
            VcpuSlot::Running {
                phase1_prepared: true,
                ..
            } => acts.push(WaitAct::CommitTwoPhase(v)),
            VcpuSlot::Running {
                pid,
                tid,
                phase1_prepared: false,
            } => {
                if rig
                    .k
                    .threads
                    .get(&tid)
                    .is_some_and(|t| t.state == ThreadState::Running)
                {
                    acts.push(WaitAct::PreemptYield(v));
                    acts.push(WaitAct::BlockWq(v));
                    if pid == 1 {
                        acts.push(WaitAct::PrepareTwoPhase(v));
                    } else {
                        acts.push(WaitAct::BlockFutex(v));
                    }
                } else {
                    acts.push(WaitAct::FinishStep(v));
                }
            }
        }
    }
    if rig.wq.waiter_count() > 0 {
        acts.push(WaitAct::FireWq);
    }
    if rig.k.futex_queues.key_waiter_count(rig.fkey) > 0 {
        acts.push(WaitAct::FireFutex);
    }
    if !rig.k.timers.is_empty() {
        acts.push(WaitAct::FireTimer);
    }
    acts
}

#[test]
fn bfs_model_check_wait_wake_two_phase_and_timers_across_two_vcpus() {
    let t0 = Instant::now();
    let dl = t0.checked_add(Duration::from_millis(10)).unwrap_or(t0);
    let mut rig = ReusableRig::new();
    replay_wait_trace(&mut rig, dl, &[]);
    let c0 = {
        let g = rig.vm.lock().unwrap_or_else(|e| panic!("{e}"));
        assert_scheduler_invariants(&rig.k, &g, &rig.wq, dl);
        snapshot_canon(&rig.k, &g, &rig.wq, rig.fkey)
    };

    let mut state_ids: HashMap<CanonState, usize> = HashMap::from([(c0.clone(), 0)]);
    let mut states: Vec<CanonState> = vec![c0];
    let mut edges: Vec<Vec<(WaitAct, usize)>> = vec![Vec::new()];
    let mut queue: VecDeque<(usize, Vec<WaitAct>)> = VecDeque::from([(0, Vec::new())]);
    let mut total_transitions = 0_usize;

    while let Some((sid, trace)) = queue.pop_front() {
        replay_wait_trace(&mut rig, dl, &trace);
        let acts = {
            let g = rig.vm.lock().unwrap_or_else(|e| panic!("{e}"));
            enabled_wait_actions(&rig, &g)
        };
        for act in acts {
            let mut next_trace = trace.clone();
            next_trace.push(act);
            replay_wait_trace(&mut rig, dl, &next_trace);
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

    assert!(
        states.len() >= 200 && total_transitions >= 600,
        "expected rich 2-vCPU state space, got {} states / {} transitions",
        states.len(),
        total_transitions
    );

    // Liveness L1 (No Lost Wakeup) over the closed reachable state graph:
    // Reverse-BFS over pure scheduler edges (`StepNext`, `PreemptYield`, `CommitTwoPhase`,
    // `FinishStep`) proves every thread woken by `FireWq` / `FireFutex` / `FireTimer` can reach
    // `ThreadState::Running` without requiring any further external wakeup.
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
    for target_tid in [1_i32, 20, 21] {
        let mut can_run = vec![false; states.len()];
        let mut rbfs = VecDeque::new();
        for (sid, st) in states.iter().enumerate() {
            if st.threads.iter().any(|t| t.tid == target_tid && t.state == 0) {
                if let Some(slot) = can_run.get_mut(sid) {
                    *slot = true;
                }
                rbfs.push_back(sid);
            }
        }
        while let Some(cur) = rbfs.pop_front() {
            if let Some(preds) = rev_sched.get(cur) {
                for &p in preds {
                    if can_run.get(p) == Some(&false) {
                        if let Some(slot) = can_run.get_mut(p) {
                            *slot = true;
                        }
                        rbfs.push_back(p);
                    }
                }
            }
        }
        for (u, adj) in edges.iter().enumerate() {
            for &(act, v) in adj {
                if !act.is_wake() {
                    continue;
                }
                let post = states.get(v).unwrap_or_else(|| panic!("missing state {v}"));
                let is_woken = post
                    .threads
                    .iter()
                    .any(|t| t.tid == target_tid && (t.state == 1 || t.woken_while_running));
                if is_woken {
                    assert!(
                        can_run.get(v) == Some(&true),
                        "lost wakeup on tid={target_tid} across {act:?} ({u} -> {v})"
                    );
                }
            }
        }
    }
}
