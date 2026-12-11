//! `epoll` instances: the registrations, which are charged to the OS's budget, and the ready
//! list a [`WaitQueue`] pushes to (`docs/arch.md` §4.3, §6.3).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use wasmos_abi::Errno;

use super::WaitQueue;
use crate::budget::{BudgetGuard, MemoryBudget};
use crate::charge::EPOLL_ENTRY_BYTES;

/// Shared ready-list queue inside an [`EpollInstance`] pushed to by [`WaitQueue::notify`].
///
/// It holds a key at most once and only while the key is queued, so it is never longer than
/// the instance's registrations, which are charged; removing a registration removes its key.
#[derive(Default)]
pub struct EpollReadyState {
    /// The queued keys in the order they became ready.
    queue: BTreeMap<u64, (i32, u64)>,
    /// Where each queued key is in `queue`.
    queued: BTreeMap<(i32, u64), u64>,
    next_seq: u64,
}

impl EpollReadyState {
    /// Queues `key` unless it is queued already.
    pub fn push_unique(&mut self, key: (i32, u64)) {
        if !self.queued.contains_key(&key) {
            let seq = self.next_seq;
            self.next_seq = self.next_seq.saturating_add(1);
            self.queued.insert(key, seq);
            self.queue.insert(seq, key);
        }
    }

    /// Takes every queued key, the one ready longest first.
    pub fn take_all(&mut self) -> Vec<(i32, u64)> {
        self.queued.clear();
        std::mem::take(&mut self.queue).into_values().collect()
    }

    /// Forgets `key`, queued or not.
    pub fn remove(&mut self, key: (i32, u64)) {
        if let Some(seq) = self.queued.remove(&key) {
            self.queue.remove(&seq);
        }
    }

    /// The queued keys, the one ready longest first.
    #[must_use]
    pub fn keys(&self) -> Vec<(i32, u64)> {
        self.queue.values().copied().collect()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.queue.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }
}

/// Registration entry in an [`EpollInstance`].
#[derive(Clone)]
pub struct EpollReg {
    pub events: u32,
    pub data: u64,
    pub edge_triggered: bool,
    pub oneshot: bool,
    pub disabled: bool,
    pub wait_queue: WaitQueue,
}

/// Kernel `epoll` instance with gVisor-style O(1) `ready_state` queue and own [`WaitQueue`].
pub struct EpollInstance {
    pub id: u64,
    regs: BTreeMap<(i32, u64), EpollReg>,
    /// What the registrations are charged, [`EPOLL_ENTRY_BYTES`] each. `None` in an instance
    /// made without a budget (tests of the wait queues).
    charge: Option<BudgetGuard>,
    pub ready_state: Arc<Mutex<EpollReadyState>>,
    pub wq: WaitQueue,
}

impl EpollInstance {
    #[must_use]
    pub fn new(id: u64) -> Self {
        Self::with_wq(id, WaitQueue::new())
    }

    #[must_use]
    pub fn with_wq(id: u64, wq: WaitQueue) -> Self {
        Self {
            id,
            regs: BTreeMap::new(),
            charge: None,
            ready_state: Arc::new(Mutex::new(EpollReadyState::default())),
            wq,
        }
    }

    /// An instance whose registrations are charged to `budget`.
    #[must_use]
    pub fn charged(id: u64, wq: WaitQueue, budget: &Arc<MemoryBudget>) -> Self {
        Self { charge: Some(budget.reservation()), ..Self::with_wq(id, wq) }
    }

    /// The registrations, by `(fd, open file description)`.
    #[must_use]
    pub const fn regs(&self) -> &BTreeMap<(i32, u64), EpollReg> {
        &self.regs
    }

    pub fn reg_mut(&mut self, key: (i32, u64)) -> Option<&mut EpollReg> {
        self.regs.get_mut(&key)
    }

    /// Adds the registration `key`, or replaces it. A new one is charged first: on `ENOMEM`
    /// nothing changed.
    pub fn set_reg(&mut self, key: (i32, u64), reg: EpollReg) -> Result<(), Errno> {
        if !self.regs.contains_key(&key) {
            if let Some(charge) = &mut self.charge {
                charge.try_grow(EPOLL_ENTRY_BYTES)?;
            }
        }
        self.regs.insert(key, reg);
        Ok(())
    }

    /// Removes the registration `key`: its subscription to what it watched first, so nothing
    /// queues the key again, then its place in the ready list and what it was charged.
    pub fn remove_reg(&mut self, key: (i32, u64)) -> Option<EpollReg> {
        let reg = self.regs.remove(&key)?;
        reg.wait_queue.unsubscribe(self.id, key);
        if let Ok(mut rs) = self.ready_state.lock() {
            rs.remove(key);
        }
        if let Some(charge) = &mut self.charge {
            charge.shrink(EPOLL_ENTRY_BYTES);
        }
        Some(reg)
    }

    /// Drops every registration of the open file description `ofd_id`, which has closed.
    pub fn forget_ofd(&mut self, ofd_id: u64) {
        let keys: Vec<(i32, u64)> =
            self.regs.keys().copied().filter(|&(_, reg_ofd)| reg_ofd == ofd_id).collect();
        for key in keys {
            let _ = self.remove_reg(key);
        }
    }

    /// Unsubscribes every registration, when the instance itself closes.
    pub fn unsubscribe_all(&self) {
        for (&key, reg) in &self.regs {
            reg.wait_queue.unsubscribe(self.id, key);
        }
    }

    pub fn enqueue_key(&self, key: (i32, u64)) {
        if let Ok(mut rs) = self.ready_state.lock() {
            rs.push_unique(key);
        }
    }

    #[must_use]
    pub fn has_potentially_ready(&self) -> bool {
        self.ready_state
            .lock()
            .is_ok_and(|rs| !rs.is_empty())
    }
}
