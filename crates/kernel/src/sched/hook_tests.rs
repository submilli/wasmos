//! Unit tests for `VmSchedHook` (`on_queued`, `on_unqueued_to_parked`) across every
//! `Parked` <-> `Queued` <-> `Running` state transition (`docs/arch-plan.md` M2-02).

use std::sync::{Arc, Mutex};

use wasmos_abi::linux::POLLIN;

use super::{ProcRunState, VmSchedHook};
use crate::event::WaitQueue;
use crate::signal::{SIGCONT, SIGSTOP};
use crate::state::tests::{insert_test_proc_and_thread, test_kernel_state};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HookEvent {
    Queued(i32),
    UnqueuedToParked(i32),
}

#[derive(Default)]
struct RecordingHook {
    events: Mutex<Vec<HookEvent>>,
}

impl RecordingHook {
    fn take(&self) -> Vec<HookEvent> {
        self.events
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default()
    }
}

impl VmSchedHook for RecordingHook {
    fn on_queued(&self, pid: i32) {
        if let Ok(mut g) = self.events.lock() {
            g.push(HookEvent::Queued(pid));
        }
    }

    fn on_unqueued_to_parked(&self, pid: i32) {
        if let Ok(mut g) = self.events.lock() {
            g.push(HookEvent::UnqueuedToParked(pid));
        }
    }
}

#[test]
fn sched_hook_fires_exact_parked_queued_transitions_without_duplicates() {
    let mut k = test_kernel_state();
    let hook = Arc::new(RecordingHook::default());
    k.sched_hook = Some(Arc::clone(&hook) as Arc<dyn VmSchedHook>);

    // 1. Registering PID 1 and PID 2 fires `Queued(1)` and `Queued(2)` once each.
    insert_test_proc_and_thread(&mut k, 1, 1, 0x1_0000);
    insert_test_proc_and_thread(&mut k, 2, 20, 0x2_0000);
    insert_test_proc_and_thread(&mut k, 2, 21, 0x2_1000);
    assert_eq!(
        hook.take(),
        vec![HookEvent::Queued(1), HookEvent::Queued(2)]
    );

    // Re-enqueuing an already-`Queued` thread must NOT emit a duplicate `Queued`.
    k.enqueue_runnable(20);
    assert!(hook.take().is_empty());

    // 2. Stopping `Queued` PID 2 emits `UnqueuedToParked(2)`; `SIGCONT` emits `Queued(2)`.
    k.stop_process(2, SIGSTOP);
    assert_eq!(k.processes.get(&2).map(|p| p.run_state), Some(ProcRunState::Parked));
    assert_eq!(hook.take(), vec![HookEvent::UnqueuedToParked(2)]);

    k.send_signal_to_pid(2, SIGCONT);
    assert_eq!(k.processes.get(&2).map(|p| p.run_state), Some(ProcRunState::Queued));
    assert_eq!(hook.take(), vec![HookEvent::Queued(2)]);

    // 3. Checking out PID 1 (`Queued -> Running`) and waking it while `Running` sets
    //    `woken_while_running` without emitting `on_queued` prematurely.
    let wq = WaitQueue::new();
    assert_eq!(k.pop_next_runnable_step(), Some((1, 1)));
    assert!(hook.take().is_empty());
    k.block_thread(1, &[(wq.clone(), POLLIN)], None);
    assert_eq!(k.notify_wq(&wq, POLLIN), 1);
    assert!(
        hook.take().is_empty(),
        "wake while Running must flag woken_while_running without calling on_queued"
    );
    k.finish_process_step(1, 1);
    assert_eq!(k.processes.get(&1).map(|p| p.run_state), Some(ProcRunState::Queued));

    // 4. `proc_run_queue` is now `[2, 1]` in FIFO round-robin order. Killing all threads of
    //    `Queued` PID 2 before `pop_next_runnable_step` parks PID 2 via `UnqueuedToParked(2)`
    //    and pops PID 1 next!
    let _ = k.mark_thread_dead(20);
    let _ = k.mark_thread_dead(21);
    assert_eq!(k.pop_next_runnable_step(), Some((1, 1)));
    assert_eq!(k.processes.get(&2).map(|p| p.run_state), Some(ProcRunState::Parked));
    assert_eq!(hook.take(), vec![HookEvent::UnqueuedToParked(2)]);

    // 5. Parking PID 1 on `wq` (`Running -> Parked`), then waking via `wq` emits `Queued(1)`.
    k.block_thread(1, &[(wq.clone(), POLLIN)], None);
    k.finish_process_step(1, 1);
    assert_eq!(k.processes.get(&1).map(|p| p.run_state), Some(ProcRunState::Parked));
    assert!(hook.take().is_empty());

    assert_eq!(k.notify_wq(&wq, POLLIN), 1);
    assert_eq!(hook.take(), vec![HookEvent::Queued(1)]);
}
