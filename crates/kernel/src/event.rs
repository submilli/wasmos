//! Kernel per-object wait queues (`WaitQueue`), O(1) ready-list `EpollInstance`,
//! `NetWakeQueue`, and `EventFdState` (`docs/arch.md` §4.3; `docs/arch-plan.md` M2-01).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::Notify;
use wasmos_abi::linux::{EPOLLRDNORM, POLLERR, POLLHUP, POLLIN, POLLNVAL};

const MAX_EPOLL_WAKE_DEPTH: usize = 8;

/// Shared ready-list queue inside an [`EpollInstance`] pushed to by [`WaitQueue::notify`].
#[derive(Default)]
pub struct EpollReadyState {
    pub queue: VecDeque<(i32, u64)>,
    pub queued_set: BTreeMap<(i32, u64), bool>,
}

impl EpollReadyState {
    fn push_unique(&mut self, key: (i32, u64)) {
        if !self.queued_set.get(&key).copied().unwrap_or(false) {
            self.queued_set.insert(key, true);
            self.queue.push_back(key);
        }
    }
}

/// Queue of asynchronous or in-store socket [`WaitQueue`] readiness notifications to be
/// drained and dispatched to blocked threads under the per-OS kernel lock (`docs/arch.md` §4.3).
#[derive(Clone, Default)]
pub struct NetWakeQueue {
    pending: Arc<Mutex<VecDeque<(WaitQueue, u32)>>>,
    notify: Arc<Notify>,
    push_count: Arc<AtomicU64>,
}

impl NetWakeQueue {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&self, wq: WaitQueue, events: u32) {
        self.push_count.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut q) = self.pending.lock() {
            if let Some(last) = q.back_mut() {
                if last.0.same(&wq) {
                    last.1 |= events;
                    drop(q);
                    self.notify.notify_one();
                    return;
                }
            }
            q.push_back((wq, events));
        }
        self.notify.notify_one();
    }

    /// Returns the total number of per-object readiness notifications pushed to this queue.
    #[must_use]
    pub fn push_count(&self) -> u64 {
        self.push_count.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn drain(&self) -> Vec<(WaitQueue, u32)> {
        let Ok(mut q) = self.pending.lock() else {
            return Vec::new();
        };
        q.drain(..).collect()
    }

    /// Returns `true` if there is at least one queued wakeup not yet drained under the kernel lock.
    #[must_use]
    pub fn has_pending(&self) -> bool {
        self.pending.lock().is_ok_and(|q| !q.is_empty())
    }

    #[must_use]
    pub fn notify_handle(&self) -> &Arc<Notify> {
        &self.notify
    }
}

struct ThreadWaiter {
    tid: i32,
    mask: u32,
}

#[derive(Clone)]
struct EpollWaiterLink {
    epoll_id: u64,
    key: (i32, u64),
    mask: u32,
    ready_state: Arc<Mutex<EpollReadyState>>,
    epoll_wq: Option<WaitQueue>,
}

#[derive(Default)]
struct WaitQueueInner {
    epoll_waiters: Vec<EpollWaiterLink>,
    thread_waiters: Vec<ThreadWaiter>,
}

#[derive(Default)]
struct WaitQueueShared {
    inner: Mutex<WaitQueueInner>,
    wake_queue: Option<NetWakeQueue>,
}

/// Per-object wait queue attached to watchable kernel objects (`Pipe`, `Socket`, `Tty`,
/// `EventFd`, `Epoll`, child-exit, advisory file locks) (`docs/arch.md` §4.3).
#[derive(Clone, Default)]
pub struct WaitQueue {
    shared: Arc<WaitQueueShared>,
}

impl std::fmt::Debug for WaitQueue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WaitQueue")
            .field("waiters", &self.waiter_count())
            .finish()
    }
}

impl WaitQueue {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_wake_queue(wake_queue: NetWakeQueue) -> Self {
        Self {
            shared: Arc::new(WaitQueueShared {
                inner: Mutex::new(WaitQueueInner::default()),
                wake_queue: Some(wake_queue),
            }),
        }
    }

    /// Creates a distinct [`WaitQueue`] sharing the same optional [`NetWakeQueue`] sink.
    #[must_use]
    pub fn new_sibling(&self) -> Self {
        match &self.shared.wake_queue {
            Some(wq) => Self::with_wake_queue(wq.clone()),
            None => Self::new(),
        }
    }

    /// Returns `true` if `self` and `other` refer to the exact same kernel [`WaitQueue`].
    #[must_use]
    pub fn same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.shared, &other.shared)
    }

    /// Registers `tid` as waiting for `mask` (plus implicit error/hangup events) on this queue.
    pub fn register_thread(&self, tid: i32, mask: u32) {
        let eff_mask = mask | POLLERR | POLLHUP | POLLNVAL;
        if let Ok(mut guard) = self.shared.inner.lock() {
            if let Some(existing) = guard.thread_waiters.iter_mut().find(|w| w.tid == tid) {
                existing.mask |= eff_mask;
            } else {
                guard.thread_waiters.push(ThreadWaiter { tid, mask: eff_mask });
            }
        }
    }

    /// Removes `tid` from this wait queue if present.
    pub fn unregister_thread(&self, tid: i32) {
        if let Ok(mut guard) = self.shared.inner.lock() {
            guard.thread_waiters.retain(|w| w.tid != tid);
        }
    }

    /// Returns `true` if `tid` is directly registered on this [`WaitQueue`].
    #[must_use]
    pub fn has_thread_waiter(&self, tid: i32) -> bool {
        self.shared
            .inner
            .lock()
            .is_ok_and(|g| g.thread_waiters.iter().any(|w| w.tid == tid))
    }

    /// Returns the number of threads directly registered on this [`WaitQueue`].
    #[must_use]
    pub fn waiter_count(&self) -> usize {
        self.shared
            .inner
            .lock()
            .map_or(0, |g| g.thread_waiters.len())
    }

    /// Returns `true` if any direct thread waiter (or thread waiting on a subscribed `epoll`)
    /// satisfies `pred`, without scanning global thread tables.
    pub fn any_waiter(&self, pred: impl Fn(i32) -> bool) -> bool {
        let mut work = VecDeque::from([(self.clone(), 0_usize)]);
        while let Some((cur, depth)) = work.pop_front() {
            let child_wqs: Vec<WaitQueue> = {
                let Ok(g) = cur.shared.inner.lock() else {
                    continue;
                };
                if g.thread_waiters.iter().any(|w| pred(w.tid)) {
                    return true;
                }
                if depth >= MAX_EPOLL_WAKE_DEPTH {
                    Vec::new()
                } else {
                    g.epoll_waiters
                        .iter()
                        .filter_map(|e| e.epoll_wq.clone())
                        .collect()
                }
            };
            let next_depth = depth.saturating_add(1);
            for c in child_wqs {
                work.push_back((c, next_depth));
            }
        }
        false
    }

    pub fn subscribe(
        &self,
        epoll_id: u64,
        key: (i32, u64),
        mask: u32,
        ready_state: Arc<Mutex<EpollReadyState>>,
    ) {
        self.subscribe_inner(epoll_id, key, mask, ready_state, None);
    }

    pub fn subscribe_epoll(
        &self,
        epoll_id: u64,
        key: (i32, u64),
        mask: u32,
        ready_state: Arc<Mutex<EpollReadyState>>,
        epoll_wq: WaitQueue,
    ) {
        self.subscribe_inner(epoll_id, key, mask, ready_state, Some(epoll_wq));
    }

    fn subscribe_inner(
        &self,
        epoll_id: u64,
        key: (i32, u64),
        mask: u32,
        ready_state: Arc<Mutex<EpollReadyState>>,
        epoll_wq: Option<WaitQueue>,
    ) {
        if let Ok(mut guard) = self.shared.inner.lock() {
            guard
                .epoll_waiters
                .retain(|w| !(w.epoll_id == epoll_id && w.key == key));
            guard.epoll_waiters.push(EpollWaiterLink {
                epoll_id,
                key,
                mask: mask | POLLERR | POLLHUP,
                ready_state,
                epoll_wq,
            });
        }
    }

    pub fn unsubscribe(&self, epoll_id: u64, key: (i32, u64)) {
        if let Ok(mut guard) = self.shared.inner.lock() {
            guard
                .epoll_waiters
                .retain(|w| !(w.epoll_id == epoll_id && w.key == key));
        }
    }

    /// Pushes matching watchers onto their `Epoll` O(1) `ready_list` and, if attached to a
    /// [`NetWakeQueue`], records `(self, events)` so thread wakeups run under the kernel lock.
    pub fn notify(&self, events: u32) {
        if let Ok(guard) = self.shared.inner.lock() {
            for w in &guard.epoll_waiters {
                if (w.mask & events) != 0 {
                    if let Ok(mut rs) = w.ready_state.lock() {
                        rs.push_unique(w.key);
                    }
                }
            }
        }
        if let Some(wq_sink) = &self.shared.wake_queue {
            wq_sink.push(self.clone(), events);
        }
    }

    /// Updates subscribed `epoll` ready lists and drains all matching thread `tid`s (including
    /// threads waiting on subscribed `epoll` instances) in FIFO order.
    #[must_use]
    pub fn notify_and_take_threads(&self, events: u32) -> Vec<i32> {
        let mut woken = Vec::new();
        let mut work = VecDeque::from([(self.clone(), events, 0_usize)]);
        while let Some((cur, cur_events, depth)) = work.pop_front() {
            let cascaded = {
                let Ok(mut guard) = cur.shared.inner.lock() else {
                    continue;
                };
                let mut kept = Vec::with_capacity(guard.thread_waiters.len());
                for w in guard.thread_waiters.drain(..) {
                    if (w.mask & cur_events) != 0 {
                        if !woken.contains(&w.tid) {
                            woken.push(w.tid);
                        }
                    } else {
                        kept.push(w);
                    }
                }
                guard.thread_waiters = kept;

                let mut next_epolls = Vec::new();
                for ew in &guard.epoll_waiters {
                    if (ew.mask & cur_events) != 0 {
                        if let Ok(mut rs) = ew.ready_state.lock() {
                            rs.push_unique(ew.key);
                        }
                        if depth < MAX_EPOLL_WAKE_DEPTH {
                            if let Some(ep_wq) = &ew.epoll_wq {
                                next_epolls.push(ep_wq.clone());
                            }
                        }
                    }
                }
                next_epolls
            };
            let next_depth = depth.saturating_add(1);
            for ep_wq in cascaded {
                work.push_back((ep_wq, POLLIN | EPOLLRDNORM, next_depth));
            }
        }
        woken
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
    pub regs: BTreeMap<(i32, u64), EpollReg>,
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
            ready_state: Arc::new(Mutex::new(EpollReadyState::default())),
            wq,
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
    fn wait_queue_deduplicates_ready_keys_and_cascades_thread_wakeups_to_epoll() {
        let ep = EpollInstance::new(1);
        let wq = WaitQueue::new();
        wq.subscribe_epoll(1, (5, 42), POLLIN, Arc::clone(&ep.ready_state), ep.wq.clone());
        wq.register_thread(10, POLLIN);
        wq.register_thread(11, POLLOUT);
        ep.wq.register_thread(20, POLLIN);

        assert_eq!(wq.notify_and_take_threads(POLLOUT), vec![11]);
        assert!(!ep.has_potentially_ready());
        assert!(ep.wq.has_thread_waiter(20));

        assert_eq!(wq.notify_and_take_threads(POLLIN), vec![10, 20]);
        assert_eq!(ep.ready_state.lock().map(|rs| rs.queue.len()).ok(), Some(1));
        assert_eq!(wq.waiter_count(), 0);
        assert_eq!(ep.wq.waiter_count(), 0);

        wq.unsubscribe(1, (5, 42));
        if let Ok(mut rs) = ep.ready_state.lock() {
            rs.queue.clear();
            rs.queued_set.clear();
        }
        wq.notify(POLLIN);
        assert!(!ep.has_potentially_ready());
    }
}
