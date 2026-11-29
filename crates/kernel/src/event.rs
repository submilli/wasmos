//! Kernel event notification primitives (`WaitQueue`, O(1) ready-list `EpollInstance`, `EventFdState`).
//!
//! Extracted from `net` so pipes, TTYs, eventfds, and sockets share a common event layer without
//! false coupling to networking (`docs/arch.md` §4.3, SOLID Single Responsibility Principle).

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

use wasmos_abi::linux::{POLLERR, POLLHUP};

/// Shared ready-list queue inside an `EpollInstance` pushed to by `WaitQueue::notify`.
#[derive(Default)]
pub struct EpollReadyState {
    pub queue: VecDeque<(i32, u64)>,
    pub queued_set: BTreeMap<(i32, u64), bool>,
}

#[derive(Clone)]
struct EpollWaiterLink {
    epoll_id: u64,
    key: (i32, u64),
    mask: u32,
    ready_state: Arc<Mutex<EpollReadyState>>,
}

/// Attached to every watchable open file description (`Socket`, `Pipe`, `Tty`, `EventFd`).
#[derive(Clone, Default)]
pub struct WaitQueue {
    waiters: Arc<Mutex<Vec<EpollWaiterLink>>>,
}

impl WaitQueue {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn subscribe(
        &self,
        epoll_id: u64,
        key: (i32, u64),
        mask: u32,
        ready_state: Arc<Mutex<EpollReadyState>>,
    ) {
        if let Ok(mut list) = self.waiters.lock() {
            list.retain(|w| !(w.epoll_id == epoll_id && w.key == key));
            list.push(EpollWaiterLink {
                epoll_id,
                key,
                mask: mask | POLLERR | POLLHUP,
                ready_state,
            });
        }
    }

    pub fn unsubscribe(&self, epoll_id: u64, key: (i32, u64)) {
        if let Ok(mut list) = self.waiters.lock() {
            list.retain(|w| !(w.epoll_id == epoll_id && w.key == key));
        }
    }

    /// Pushes matching watchers onto their `Epoll` O(1) `ready_list`.
    pub fn notify(&self, events: u32) {
        let Ok(list) = self.waiters.lock() else {
            return;
        };
        for w in list.iter() {
            if (w.mask & events) != 0 {
                if let Ok(mut rs) = w.ready_state.lock() {
                    if !rs.queued_set.get(&w.key).copied().unwrap_or(false) {
                        rs.queued_set.insert(w.key, true);
                        rs.queue.push_back(w.key);
                    }
                }
            }
        }
    }
}

/// Registration entry in an `EpollInstance`.
#[derive(Clone)]
pub struct EpollReg {
    pub events: u32,
    pub data: u64,
    pub edge_triggered: bool,
    pub oneshot: bool,
    pub disabled: bool,
    pub wait_queue: WaitQueue,
}

/// Kernel `epoll` instance with gVisor-style O(1) `ready_state` queue.
pub struct EpollInstance {
    pub id: u64,
    pub regs: BTreeMap<(i32, u64), EpollReg>,
    pub ready_state: Arc<Mutex<EpollReadyState>>,
}

impl EpollInstance {
    #[must_use]
    pub fn new(id: u64) -> Self {
        Self {
            id,
            regs: BTreeMap::new(),
            ready_state: Arc::new(Mutex::new(EpollReadyState::default())),
        }
    }

    pub fn enqueue_key(&self, key: (i32, u64)) {
        if let Ok(mut rs) = self.ready_state.lock() {
            if !rs.queued_set.get(&key).copied().unwrap_or(false) {
                rs.queued_set.insert(key, true);
                rs.queue.push_back(key);
            }
        }
    }

    #[must_use]
    pub fn has_potentially_ready(&self) -> bool {
        self.ready_state
            .lock()
            .is_ok_and(|rs| !rs.queue.is_empty())
    }
}

/// Kernel `eventfd` file description.
pub struct EventFdState {
    pub counter: u64,
    pub semaphore: bool,
    pub wq: WaitQueue,
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use wasmos_abi::linux::{POLLIN, POLLOUT};

    use super::*;

    #[test]
    fn wait_queue_deduplicates_ready_keys_and_unsubscribes_cleanly() {
        let ep = EpollInstance::new(1);
        let wq = WaitQueue::new();
        wq.subscribe(1, (5, 42), POLLIN, Arc::clone(&ep.ready_state));

        wq.notify(POLLOUT);
        assert!(!ep.has_potentially_ready());

        wq.notify(POLLIN);
        wq.notify(POLLIN);
        assert_eq!(ep.ready_state.lock().map(|rs| rs.queue.len()).ok(), Some(1));

        wq.unsubscribe(1, (5, 42));
        if let Ok(mut rs) = ep.ready_state.lock() {
            rs.queue.clear();
            rs.queued_set.clear();
        }
        wq.notify(POLLIN);
        assert!(!ep.has_potentially_ready());
    }
}
