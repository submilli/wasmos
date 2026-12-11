//! The connections a listening socket holds until the guest accepts them.
//!
//! The queue is bounded by the backlog the guest gave `listen`, whoever connects. The accept
//! loop of a host listener takes a connection from the host only while the queue is shorter
//! than that (`host_notify::spawn_accept_loop`), so a peer outside the OS waits in the host's
//! own queue. A `connect` from inside the OS finds the queue full and waits for room, or gets
//! `EAGAIN` on a non-blocking socket ([`AcceptQueue::has_room`], [`AcceptQueue::wake_when_room`]).

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use tokio::sync::Notify;
use wasmos_abi::linux::{EPOLLWRNORM, POLLOUT};

use crate::budget::BudgetGuard;
use crate::event::WaitQueue;

use super::host_net::HostTcpStream;
use super::in_store::InStorePendingAccept;

/// The longest backlog `listen` gives, Linux's default `net.core.somaxconn`.
pub(super) const SOMAXCONN: usize = 4096;

pub(super) enum PendingAccept {
    InStore(InStorePendingAccept),
    Host {
        stream: Arc<dyn HostTcpStream>,
        local: SocketAddr,
        peer: SocketAddr,
        charge: BudgetGuard,
    },
}

#[derive(Default)]
struct Pending {
    queue: VecDeque<PendingAccept>,
    /// The listener is gone: what arrives now is dropped.
    closed: bool,
    /// Sockets inside the OS whose `connect` found the queue full, each once: they are woken
    /// when there is room, or when the listener closes.
    blocked: Vec<WaitQueue>,
}

impl Pending {
    fn wake_blocked(&mut self) {
        for wq in self.blocked.drain(..) {
            wq.notify(POLLOUT | EPOLLWRNORM);
        }
    }
}

pub(super) struct AcceptQueue {
    pending: Mutex<Pending>,
    /// How many connections the queue holds before a host listener stops accepting.
    limit: AtomicUsize,
    room: Notify,
}

/// The queue length `listen(fd, backlog)` asks for. As on Linux a negative backlog is the
/// longest there is, and the queue holds one connection more than the number given.
fn limit_of(backlog: i32) -> usize {
    usize::try_from(backlog).map_or(SOMAXCONN, |b| b.min(SOMAXCONN)).saturating_add(1)
}

impl AcceptQueue {
    pub(super) fn new(backlog: i32) -> Arc<Self> {
        Arc::new(Self {
            pending: Mutex::new(Pending::default()),
            limit: AtomicUsize::new(limit_of(backlog)),
            room: Notify::new(),
        })
    }

    /// A later `listen` on the same socket changes the backlog.
    pub(super) fn set_backlog(&self, backlog: i32) {
        self.limit.store(limit_of(backlog), Ordering::Release);
        self.room.notify_waiters();
        self.pending.lock().unwrap_or_else(PoisonError::into_inner).wake_blocked();
    }

    /// Whether a connection from inside the OS may be queued now. `false` once the listener
    /// has closed.
    pub(super) fn has_room(&self) -> bool {
        let guard = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        !guard.closed && guard.queue.len() < self.limit.load(Ordering::Acquire)
    }

    /// Whether the listener has closed.
    pub(super) fn is_closed(&self) -> bool {
        self.pending.lock().unwrap_or_else(PoisonError::into_inner).closed
    }

    /// Has `wq` notified once the queue has room or the listener is gone.
    pub(super) fn wake_when_room(&self, wq: &WaitQueue) {
        let mut guard = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        if !guard.blocked.iter().any(|w| w.same(wq)) {
            guard.blocked.push(wq.clone());
        }
    }

    /// The backlog a host listener is opened with.
    pub(super) fn host_backlog(&self) -> u32 {
        u32::try_from(self.limit.load(Ordering::Acquire)).unwrap_or(u32::MAX)
    }

    fn len(&self) -> usize {
        self.pending.lock().unwrap_or_else(PoisonError::into_inner).queue.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Queues a connection, or closes it if the listener is gone.
    pub(super) fn push(&self, pending: PendingAccept) {
        let mut guard = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.closed {
            drop(guard);
            drop(pending);
        } else {
            guard.queue.push_back(pending);
        }
    }

    /// Closes every connection nobody accepted, now and from now on. The accept loops hold
    /// the queue until they have stopped, which is after the listener's `close` returns; what
    /// the queue holds and what that is charged must not wait for them.
    pub(super) fn close(&self) {
        let dropped = {
            let mut guard = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
            guard.closed = true;
            guard.wake_blocked();
            std::mem::take(&mut guard.queue)
        };
        drop(dropped);
    }

    pub(super) fn pop(&self) -> Option<PendingAccept> {
        let popped = {
            let mut guard = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
            let popped = guard.queue.pop_front();
            if popped.is_some() {
                guard.wake_blocked();
            }
            popped
        };
        if popped.is_some() {
            self.room.notify_waiters();
        }
        popped
    }

    /// Returns once the queue is shorter than the backlog.
    pub(super) async fn wait_for_room(&self) {
        loop {
            let room = self.room.notified();
            tokio::pin!(room);
            room.as_mut().enable();
            if self.len() < self.limit.load(Ordering::Acquire) {
                return;
            }
            room.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backlog_follows_linux() {
        assert_eq!(limit_of(0), 1);
        assert_eq!(limit_of(16), 17);
        assert_eq!(limit_of(-1), SOMAXCONN.saturating_add(1));
        assert_eq!(limit_of(i32::MAX), SOMAXCONN.saturating_add(1));
    }
}
