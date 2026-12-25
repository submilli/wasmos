//! Hardware safepoint page coordination between the host's [`crate::epoch::EpochTicker`] and
//! active guest steps running arm64 native own code (`docs/arch.md` §8.17).
//!
//! Each process's `hostmem` [`Reservation`] keeps one host page immediately below its linear
//! memory base (`[mem - host_page, mem)`). Own code executes a single load (`ldur xzr, [mem, #-8]`)
//! at every preemption check point:
//! - When disarmed (`PROT_READ`), the load hits L1D cache with zero branches or register pressure.
//! - When armed (`PROT_NONE`) — either upfront because a signal poll was requested or by the epoch
//!   ticker when the current time slice reaches its exact `Store` deadline — the load faults and
//!   the trap handler redirects PC straight to the site's `Stub::Poll`, which calls `Helper::Poll`
//!   (`__a64_poll` -> `new_epoch`).
//! - Whenever `new_epoch` updates the `Store`'s epoch deadline (e.g. after a requested signal poll
//!   continues without suspending), the Store's deadline hook disarms the safepoint page and
//!   installs the new deadline under the per-process safepoint lock, serializing against the ticker
//!   so a stale `PROT_NONE` never persists past a deadline refresh.

#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use wasmos_hostmem::Reservation;

struct SafepointState {
    active: bool,
    deadline: u64,
}

/// Per-process safepoint page handle owned by [`crate::process_vm::ProcessVm`] and shared with
/// its `Store` epoch-deadline hook and (only during `step_task_fiber`) the host's
/// [`SafepointRegistry`].
pub(crate) struct ActiveSafepoint {
    reservation: Arc<Reservation>,
    /// Lock-free hint of the active deadline (`u64::MAX` when inactive) so the epoch ticker avoids
    /// locking slots whose slice has not expired.
    deadline_hint: AtomicU64,
    state: Mutex<SafepointState>,
}

impl ActiveSafepoint {
    #[must_use]
    pub(crate) fn new(reservation: Arc<Reservation>) -> Self {
        Self {
            reservation,
            deadline_hint: AtomicU64::new(u64::MAX),
            state: Mutex::new(SafepointState { active: false, deadline: u64::MAX }),
        }
    }

    fn begin_step(&self, deadline: u64, want_poll: bool, epoch_counter: &AtomicU64) {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        st.active = true;
        st.deadline = deadline;
        self.deadline_hint.store(deadline, Ordering::Release);
        let now = epoch_counter.load(Ordering::Acquire);
        let arm = want_poll || now >= deadline;
        let _ = self.reservation.set_safepoint(arm);
    }

    fn arm_if_expired(&self, current_epoch: u64) {
        let st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if st.active && current_epoch >= st.deadline {
            let _ = self.reservation.set_safepoint(true);
        }
    }

    fn end_step(&self) {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        st.active = false;
        st.deadline = u64::MAX;
        self.deadline_hint.store(u64::MAX, Ordering::Release);
    }

    /// Invoked from Wasmtime's `new_epoch` hook immediately after `store.set_epoch_deadline(delta)`.
    pub(crate) fn on_deadline_updated(&self, new_deadline: u64, epoch_counter: &AtomicU64) {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if !st.active {
            return;
        }
        st.deadline = new_deadline;
        self.deadline_hint.store(new_deadline, Ordering::Release);
        let now = epoch_counter.load(Ordering::Acquire);
        let _ = self.reservation.set_safepoint(now >= new_deadline);
    }
}

/// Host-wide registry of currently executing steps that use hardware safepoint polls.
///
/// Bounded by the number of active vCPUs (typically 1–8). Never holds its list lock while calling
/// `mprotect` or acquiring a slot's mutex.
#[derive(Default)]
pub(crate) struct SafepointRegistry {
    slots: Mutex<Vec<Arc<ActiveSafepoint>>>,
}

impl SafepointRegistry {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self { slots: Mutex::new(Vec::new()) }
    }

    /// Arms every active safepoint whose deadline has been reached by `current_epoch`.
    pub(crate) fn arm_expired(&self, current_epoch: u64) {
        let expired: Vec<Arc<ActiveSafepoint>> = {
            let slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
            let mut out = Vec::new();
            for slot in slots.iter() {
                if slot.deadline_hint.load(Ordering::Acquire) <= current_epoch {
                    out.push(Arc::clone(slot));
                }
            }
            out
        };
        for slot in expired {
            slot.arm_if_expired(current_epoch);
        }
    }

    /// Arms or disarms `slot`'s safepoint page for the upcoming `step_task_fiber` and registers it
    /// with this registry until the returned [`SafepointStepGuard`] drops.
    pub(crate) fn enter_step(
        self: &Arc<Self>,
        slot: &Arc<ActiveSafepoint>,
        deadline: u64,
        want_poll: bool,
        epoch_counter: &AtomicU64,
    ) -> SafepointStepGuard {
        slot.begin_step(deadline, want_poll, epoch_counter);
        {
            let mut slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
            slots.push(Arc::clone(slot));
        }
        // Close the race window if the ticker advanced past `deadline` before registration.
        let now = epoch_counter.load(Ordering::Acquire);
        if now >= deadline {
            slot.arm_if_expired(now);
        }
        SafepointStepGuard {
            registry: Arc::clone(self),
            slot: Arc::clone(slot),
        }
    }
}

/// RAII guard keeping an [`ActiveSafepoint`] registered for the duration of one `step_task_fiber`.
pub(crate) struct SafepointStepGuard {
    registry: Arc<SafepointRegistry>,
    slot: Arc<ActiveSafepoint>,
}

impl Drop for SafepointStepGuard {
    fn drop(&mut self) {
        {
            let mut slots = self
                .registry
                .slots
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(pos) = slots.iter().position(|s| Arc::ptr_eq(s, &self.slot)) {
                slots.swap_remove(pos);
            }
        }
        self.slot.end_step();
    }
}
