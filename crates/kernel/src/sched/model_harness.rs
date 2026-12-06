//! Shared state-machine harness, canonical state fingerprinter, fast [`KernelState`] reset, and
//! safety invariant oracle (S1–S7) for exhaustive 2-vCPU scheduler model checking (`M2-10`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use crate::event::WaitQueue;
use crate::sched::timer::TimerHeap;
use crate::sched::{ProcRunState, ThreadState, VmSchedHook};
use crate::signal::{SigPending, SignalActions};
use crate::state::tests::test_kernel_state;
use crate::state::{FutexKey, KernelState, ProcessEntry, ThreadEntry};
use crate::sync::FutexTable;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum VcpuSlot {
    Idle,
    Parked,
    Running { pid: i32, tid: i32, phase1_prepared: bool },
}

/// Exact model of `OsRunQueueInner` + `tokio::sync::Notify` (`notify_one` binary permit / parked
/// vCPU FIFO wakeup and `notify_waiters` broadcast) driven via [`VmSchedHook`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ModelVmRunQueue {
    pub(super) parked: BTreeSet<i32>,
    pub(super) queued_order: VecDeque<i32>,
    pub(super) running: BTreeSet<i32>,
    pub(super) vcpus: [VcpuSlot; 2],
    pub(super) parked_fifo: VecDeque<usize>,
    pub(super) notify_permit: bool,
    pub(super) deadlocked: bool,
    pub(super) stopped: bool,
}

impl ModelVmRunQueue {
    pub(super) fn reset(&mut self, pids: &[i32]) {
        self.parked.clear();
        self.parked.extend(pids.iter().copied());
        self.queued_order.clear();
        self.running.clear();
        self.vcpus = [VcpuSlot::Idle; 2];
        self.parked_fifo.clear();
        self.notify_permit = false;
        self.deadlocked = false;
        self.stopped = false;
    }

    pub(super) fn new(pids: &[i32]) -> Self {
        Self {
            parked: pids.iter().copied().collect(),
            queued_order: VecDeque::new(),
            running: BTreeSet::new(),
            vcpus: [VcpuSlot::Idle; 2],
            parked_fifo: VecDeque::new(),
            notify_permit: false,
            deadlocked: false,
            stopped: false,
        }
    }

    pub(super) fn notify_one(&mut self) {
        while let Some(v) = self.parked_fifo.pop_front() {
            if self.vcpus.get(v) == Some(&VcpuSlot::Parked) {
                if let Some(slot) = self.vcpus.get_mut(v) {
                    *slot = VcpuSlot::Idle;
                }
                return;
            }
        }
        self.notify_permit = true;
    }

    pub(super) fn notify_waiters(&mut self) {
        while let Some(v) = self.parked_fifo.pop_front() {
            if self.vcpus.get(v) == Some(&VcpuSlot::Parked) {
                if let Some(slot) = self.vcpus.get_mut(v) {
                    *slot = VcpuSlot::Idle;
                }
            }
        }
    }

    pub(super) fn notify_if_idle(&mut self) {
        if !self.stopped && self.running.is_empty() && self.queued_order.is_empty() {
            self.notify_one();
        }
    }

    pub(super) fn on_queued_locked(&mut self, pid: i32) {
        if self.parked.remove(&pid) {
            if !self.queued_order.contains(&pid) {
                self.queued_order.push_back(pid);
            }
            self.notify_one();
        }
    }

    pub(super) fn on_unqueued_to_parked_locked(&mut self, pid: i32) {
        let had = self.queued_order.contains(&pid);
        self.queued_order.retain(|&q| q != pid);
        if had {
            self.parked.insert(pid);
        }
        if self.running.is_empty() && self.queued_order.is_empty() {
            self.notify_one();
        }
    }

    pub(super) fn step_next(&mut self, vcpu: usize, k: &mut KernelState) {
        if self.stopped {
            return;
        }
        if let Some((pid, tid)) = k.pop_next_runnable_step() {
            if self.queued_order.front() == Some(&pid) {
                self.queued_order.pop_front();
            } else {
                self.queued_order.retain(|&q| q != pid);
            }
            self.parked.remove(&pid);
            self.running.insert(pid);
            if !self.queued_order.is_empty() {
                self.notify_one();
            }
            if let Some(slot) = self.vcpus.get_mut(vcpu) {
                *slot = VcpuSlot::Running { pid, tid, phase1_prepared: false };
            }
            return;
        }
        if k.processes.is_empty() {
            self.stopped = true;
            self.notify_waiters();
            return;
        }
        if k.earliest_deadline().is_some() || !self.running.is_empty() {
            if self.notify_permit {
                self.notify_permit = false;
            } else {
                if let Some(slot) = self.vcpus.get_mut(vcpu) {
                    *slot = VcpuSlot::Parked;
                }
                if !self.parked_fifo.contains(&vcpu) {
                    self.parked_fifo.push_back(vcpu);
                }
            }
        } else {
            self.deadlocked = true;
            self.stopped = true;
            self.notify_waiters();
        }
    }

    pub(super) fn checkin_after_step(&mut self, vcpu: usize, pid: i32, tid: i32, k: &mut KernelState) {
        k.finish_process_step(pid, tid);
        let new_state = k
            .processes
            .get(&pid)
            .map_or(ProcRunState::Parked, |p| p.run_state);
        self.running.remove(&pid);
        match new_state {
            ProcRunState::Queued => {
                if !self.queued_order.contains(&pid) {
                    self.queued_order.push_back(pid);
                }
                self.notify_one();
            }
            ProcRunState::Parked | ProcRunState::Running { .. } => {
                self.queued_order.retain(|&q| q != pid);
                self.parked.insert(pid);
            }
        }
        if let Some(slot) = self.vcpus.get_mut(vcpu) {
            *slot = VcpuSlot::Idle;
        }
    }

    pub(super) fn finish_exited_process(&mut self, vcpu: usize, pid: i32) {
        self.running.remove(&pid);
        self.queued_order.retain(|&q| q != pid);
        self.parked.remove(&pid);
        if pid == 1 {
            self.stopped = true;
            self.notify_waiters();
        } else if self.running.is_empty() && self.queued_order.is_empty() {
            self.notify_one();
        }
        if let Some(slot) = self.vcpus.get_mut(vcpu) {
            *slot = VcpuSlot::Idle;
        }
    }
}

pub(super) struct SharedHook(pub(super) Arc<Mutex<ModelVmRunQueue>>);

impl VmSchedHook for SharedHook {
    fn on_queued(&self, pid: i32) {
        if let Ok(mut g) = self.0.lock() {
            g.on_queued_locked(pid);
        }
    }

    fn on_unqueued_to_parked(&self, pid: i32) {
        if let Ok(mut g) = self.0.lock() {
            g.on_unqueued_to_parked_locked(pid);
        }
    }
}

/// Reusable test rig avoiding repeated `Vfs`/`NetSubsystem`/`AddressSpace` allocations per BFS step.
pub(super) struct ReusableRig {
    pub(super) k: KernelState,
    pub(super) vm: Arc<Mutex<ModelVmRunQueue>>,
    pub(super) wq: WaitQueue,
    pub(super) fkey: FutexKey,
    template_wasm: Arc<[u8]>,
}

impl ReusableRig {
    pub(super) fn new() -> Self {
        let mut k = test_kernel_state();
        k.vcpu_count = 2;
        let vm = Arc::new(Mutex::new(ModelVmRunQueue::new(&[1, 2])));
        k.sched_hook = Some(Arc::new(SharedHook(Arc::clone(&vm))));
        Self {
            k,
            vm,
            wq: WaitQueue::new(),
            fkey: (2, 0x2_0100),
            template_wasm: Arc::from(&b"\0asm\x01\0\0\0"[..]),
        }
    }

    pub(super) fn reset_two_procs(&mut self, child_tids: &[i32]) {
        self.wq = WaitQueue::new();
        self.k.processes.clear();
        self.k.threads.clear();
        self.k.proc_run_queue.clear();
        self.k.zombies.clear();
        self.k.timers = TimerHeap::new();
        self.k.futex_queues = FutexTable::new();
        if let Ok(mut g) = self.vm.lock() {
            g.reset(&[1, 2]);
        }
        self.insert_proc(1, 0, &[1]);
        self.insert_proc(2, 1, child_tids);
    }

    fn insert_proc(&mut self, pid: i32, ppid: i32, tids: &[i32]) {
        for (i, &tid) in tids.iter().enumerate() {
            let kb = u64::try_from(pid).unwrap_or(1).saturating_mul(0x1_0000)
                .saturating_add(u64::try_from(i).unwrap_or(0).saturating_mul(0x1000));
            self.k.threads.insert(tid, ThreadEntry::new(tid, pid, kb));
        }
        self.k.processes.insert(
            pid,
            ProcessEntry {
                pid, ppid, pgid: pid, sid: pid,
                exe_path: String::new(), argv: Vec::new(), env: Vec::new(),
                wasm_bytes: Arc::clone(&self.template_wasm), wasm_budget: None,
                is_dynamic: false, loaded_dsos: Vec::new(),
                fork_info: crate::fork_policy::ProcessForkInfo::default_instrumented(""),
                mem_id: u64::try_from(pid).unwrap_or(1),
                mm: crate::mm::AddressSpace::new_flat(0x4_0000, wasmos_abi::DEFAULT_TASK_SIZE),
                fds: BTreeMap::new(),
                rlim_nofile: ProcessEntry::DEFAULT_RLIMIT_NOFILE,
                rlim_nproc: ProcessEntry::DEFAULT_RLIMIT_NPROC,
                rlim_sigpending: ProcessEntry::DEFAULT_RLIMIT_SIGPENDING,
                cwd: String::new(), umask: 0o022,
                sig_actions: SignalActions::default(), sig_pending: SigPending::default(),
                stopped: false, stop_report: None, continue_report: false,
                threads: tids.to_vec(), run_state: ProcRunState::Parked,
                runnable_threads: VecDeque::new(), child_wq: WaitQueue::new(),
                group_exit_status: None,
                child_subreaper: false,
                oom_score_adj: 0,
                dyncall_counts: crate::dyncall_counts::DyncallCounts::default(),
                cpu: crate::cputime::ProcessCpuTime::default(),
            },
        );
        for &tid in tids {
            self.k.enqueue_runnable(tid);
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct CanonProc {
    pub(super) pid: i32,
    pub(super) run_state: (u8, bool),
    pub(super) stopped: bool,
    pub(super) stop_report: Option<u8>,
    pub(super) continue_report: bool,
    pub(super) runnable_threads: Vec<i32>,
    pub(super) sig_pending: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct CanonThread {
    pub(super) tid: i32,
    pub(super) pid: i32,
    pub(super) state: u8,
    pub(super) woken_while_running: bool,
    pub(super) wq_len: usize,
    pub(super) has_deadline: bool,
    pub(super) has_futex: bool,
    pub(super) sig_pending: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct CanonState {
    pub(super) procs: Vec<CanonProc>,
    pub(super) proc_run_queue: Vec<i32>,
    pub(super) threads: Vec<CanonThread>,
    pub(super) zombies: Vec<(i32, i32)>,
    pub(super) wq_waiters: usize,
    pub(super) child_wq_waiters: usize,
    pub(super) timer_len: usize,
    pub(super) futex_waiters: usize,
    pub(super) vm_parked: Vec<i32>,
    pub(super) vm_queued: Vec<i32>,
    pub(super) vm_running: Vec<i32>,
    pub(super) vcpus: [VcpuSlot; 2],
    pub(super) parked_fifo: Vec<usize>,
    pub(super) notify_permit: bool,
    pub(super) deadlocked: bool,
    pub(super) stopped: bool,
}

pub(super) fn snapshot_canon(
    k: &KernelState,
    vm: &ModelVmRunQueue,
    wq: &WaitQueue,
    fkey: FutexKey,
) -> CanonState {
    let procs = k
        .processes
        .values()
        .map(|p| CanonProc {
            pid: p.pid,
            run_state: match p.run_state {
                ProcRunState::Parked => (0, false),
                ProcRunState::Queued => (1, false),
                ProcRunState::Running { woken_while_running } => (2, woken_while_running),
            },
            stopped: p.stopped,
            stop_report: p.stop_report,
            continue_report: p.continue_report,
            runnable_threads: p.runnable_threads.iter().copied().collect(),
            sig_pending: p.sig_pending.mask(),
        })
        .collect();
    let threads = k
        .threads
        .values()
        .map(|t| CanonThread {
            tid: t.tid,
            pid: t.pid,
            state: match t.state {
                ThreadState::Running => 0,
                ThreadState::Runnable => 1,
                ThreadState::Blocked => 2,
                ThreadState::Stopped => 3,
                ThreadState::Dead => 4,
            },
            woken_while_running: t.woken_while_running,
            wq_len: t.wait_queues.len(),
            has_deadline: t.wait_deadline.is_some(),
            has_futex: t.wait_futex_key.is_some(),
            sig_pending: t.sig_pending.mask(),
        })
        .collect();
    let child_wq_waiters = k.processes.get(&1).map_or(0, |p| p.child_wq.waiter_count());
    CanonState {
        procs,
        proc_run_queue: k.proc_run_queue.iter().copied().collect(),
        threads,
        zombies: k.zombies.iter().map(|(&p, z)| (p, z.wait_status)).collect(),
        wq_waiters: wq.waiter_count(),
        child_wq_waiters,
        timer_len: k.timers.len(),
        futex_waiters: k.futex_queues.key_waiter_count(fkey),
        vm_parked: vm.parked.iter().copied().collect(),
        vm_queued: vm.queued_order.iter().copied().collect(),
        vm_running: vm.running.iter().copied().collect(),
        vcpus: vm.vcpus,
        parked_fifo: vm.parked_fifo.iter().copied().collect(),
        notify_permit: vm.notify_permit,
        deadlocked: vm.deadlocked,
        stopped: vm.stopped,
    }
}

/// Verifies safety invariants S1–S7 on every reachable state (`docs/arch.md` §4.2, §4.3, §4.8).
pub(super) fn assert_scheduler_invariants(
    k: &KernelState,
    vm: &ModelVmRunQueue,
    wq: &WaitQueue,
    dl: Instant,
) {
    let live_pids: BTreeSet<i32> = k.processes.keys().copied().collect();
    let queued_set: BTreeSet<i32> = vm.queued_order.iter().copied().collect();
    let krq_set: BTreeSet<i32> = k.proc_run_queue.iter().copied().collect();
    assert_eq!(queued_set.len(), vm.queued_order.len(), "duplicate in OsRunQueue::queued_order");
    assert_eq!(krq_set.len(), k.proc_run_queue.len(), "duplicate in KernelState::proc_run_queue");
    assert!(vm.parked.is_disjoint(&queued_set) && vm.parked.is_disjoint(&vm.running));
    assert!(queued_set.is_disjoint(&vm.running) && queued_set == krq_set);
    let union: BTreeSet<i32> = vm.parked.iter().chain(&queued_set).chain(&vm.running).copied().collect();
    assert_eq!(union, live_pids);

    let mut running_from_vcpus = BTreeMap::new();
    for slot in vm.vcpus {
        if let VcpuSlot::Running { pid, tid, phase1_prepared } = slot {
            assert!(running_from_vcpus.insert(pid, (tid, phase1_prepared)).is_none());
        }
    }
    assert_eq!(running_from_vcpus.keys().copied().collect::<BTreeSet<_>>(), vm.running);

    for (&pid, p) in &k.processes {
        let rt_set: BTreeSet<i32> = p.runnable_threads.iter().copied().collect();
        assert_eq!(rt_set.len(), p.runnable_threads.len());
        let running_threads: Vec<i32> = p
            .threads
            .iter()
            .copied()
            .filter(|t| k.threads.get(t).is_some_and(|te| te.state == ThreadState::Running))
            .collect();
        assert!(running_threads.len() <= 1);
        if let Some(&rtid) = running_threads.first() {
            assert_eq!(running_from_vcpus.get(&pid).map(|&(t, _)| t), Some(rtid));
        }
        match p.run_state {
            ProcRunState::Parked => {
                assert!(vm.parked.contains(&pid) && !k.proc_run_queue.contains(&pid));
                for &tid in &p.threads {
                    if let Some(te) = k.threads.get(&tid) {
                        assert!(!matches!(te.state, ThreadState::Runnable | ThreadState::Running));
                    }
                }
            }
            ProcRunState::Queued => {
                assert!(queued_set.contains(&pid) && k.proc_run_queue.contains(&pid));
            }
            ProcRunState::Running { .. } => {
                assert!(vm.running.contains(&pid) && !k.proc_run_queue.contains(&pid));
            }
        }
        if p.stopped && !matches!(p.run_state, ProcRunState::Running { .. }) {
            assert_eq!(p.run_state, ProcRunState::Parked);
            for &tid in &p.threads {
                if let Some(te) = k.threads.get(&tid) {
                    assert!(matches!(te.state, ThreadState::Stopped | ThreadState::Blocked));
                }
            }
        }
    }

    if k.earliest_deadline().is_some() {
        let has_unstopped_timer = k.processes.values().any(|p| {
            !p.stopped
                && p.threads
                    .iter()
                    .any(|tid| k.threads.get(tid).is_some_and(|t| t.wait_deadline == Some(dl)))
        });
        assert!(has_unstopped_timer);
    }

    let mut owned_threads = 0_usize;
    for p in k.processes.values() {
        for &tid in &p.threads {
            owned_threads = owned_threads.saturating_add(1);
            if let Some(t) = k.threads.get(&tid) {
                let in_phase1 = running_from_vcpus
                    .get(&t.pid)
                    .is_some_and(|&(rtid, prep)| rtid == tid && prep);
                if t.state != ThreadState::Blocked && !in_phase1 {
                    assert!(
                        t.wait_queues.is_empty()
                            && t.wait_deadline.is_none()
                            && t.wait_futex_key.is_none()
                            && !wq.has_thread_waiter(tid)
                            && k.processes.get(&1).is_none_or(|p1| !p1.child_wq.has_thread_waiter(tid))
                    );
                }
            }
        }
    }
    assert_eq!(owned_threads, k.threads.len());

    if !vm.stopped && !vm.queued_order.is_empty() {
        let all_parked = vm.vcpus.iter().all(|&s| s == VcpuSlot::Parked);
        assert!(!(all_parked && !vm.notify_permit), "stranded queued VM with parked vCPUs");
    }

    if vm.deadlocked {
        assert!(vm.running.is_empty() && vm.queued_order.is_empty() && k.earliest_deadline().is_none());
        for p in k.processes.values() {
            for &tid in &p.threads {
                if let Some(t) = k.threads.get(&tid) {
                    assert!(matches!(t.state, ThreadState::Blocked | ThreadState::Stopped));
                }
            }
        }
    }
}
