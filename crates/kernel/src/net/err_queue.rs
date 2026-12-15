//! [`ErrQueue`]: what a datagram socket (UDP or an ICMP echo socket of `SOCK_DGRAM`) keeps of
//! the ICMP errors about what it sent, as Linux keeps it (`docs/arch.md` §12.6).
//!
//! - A socket that asked for errors (`IP_RECVERR`) queues each one, for
//!   `recvmsg(MSG_ERRQUEUE)`, and has it as its pending error as well.
//! - A connected socket that did not ask has a "hard" error as its pending error
//!   (`IcmpError::errno`): a datagram to a port with no socket ends in `ECONNREFUSED`.
//! - Anything else is dropped.
//!
//! The pending error is what the next send, read or `SO_ERROR` reports, once. Taking an error
//! off the queue makes the next one queued the pending error, or none. The queue holds at most
//! [`MAX_QUEUED_ERRORS`], each charged to the OS until it is taken; one more is lost, as one
//! the budget has no room for is.

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use wasmos_abi::Errno;

use crate::budget::{BudgetGuard, MemoryBudget};

use super::host_net::IcmpError;

/// Most errors a socket holds untaken.
pub(super) const MAX_QUEUED_ERRORS: usize = 64;
/// What a queued error is charged beyond the bytes it returns.
const QUEUED_ERROR_OVERHEAD: u64 = 128;

/// An error as `recvmsg(MSG_ERRQUEUE)` reads it: the error, its errno, the bytes read as
/// data (what the error quotes of the datagram) and the address read as its name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct QueuedError {
    pub(super) err: IcmpError,
    pub(super) errno: Errno,
    pub(super) data: Vec<u8>,
    pub(super) name: SocketAddr,
}

struct Inner {
    queue: VecDeque<QueuedError>,
    charge: BudgetGuard,
    pending: Option<Errno>,
}

pub(super) struct ErrQueue {
    inner: Mutex<Inner>,
}

fn cost(e: &QueuedError) -> u64 {
    u64::try_from(e.data.len()).unwrap_or(u64::MAX).saturating_add(QUEUED_ERROR_OVERHEAD)
}

impl ErrQueue {
    pub(super) fn new(budget: &Arc<MemoryBudget>) -> Self {
        Self { inner: Mutex::new(Inner { queue: VecDeque::new(), charge: budget.reservation(), pending: None }) }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes in an error about a datagram the socket sent: `data` and `name` are what the
    /// queue would return for it. Whether the socket has something new to report.
    pub(super) fn report(&self, err: &IcmpError, (data, name): (Vec<u8>, SocketAddr), recverr: bool, connected: bool) -> bool {
        let Some((errno, hard)) = err.errno() else { return false };
        let mut inner = self.lock();
        if recverr {
            let queued = QueuedError { err: err.clone(), errno, data, name };
            if inner.queue.len() < MAX_QUEUED_ERRORS && inner.charge.try_grow(cost(&queued)).is_ok() {
                inner.queue.push_back(queued);
            }
        } else if !(connected && hard) {
            return false;
        }
        inner.pending = Some(errno);
        true
    }

    /// The pending error, taken.
    pub(super) fn take_pending(&self) -> Option<Errno> {
        self.lock().pending.take()
    }

    /// The oldest queued error, taken unless `peek`.
    pub(super) fn pop(&self, peek: bool) -> Option<QueuedError> {
        let mut inner = self.lock();
        if peek {
            return inner.queue.front().cloned();
        }
        let taken = inner.queue.pop_front()?;
        inner.charge.shrink(cost(&taken));
        inner.pending = inner.queue.front().map(|next| next.errno);
        Some(taken)
    }

    /// Whether `poll` shows `POLLERR`: an error is pending or queued.
    pub(super) fn any(&self) -> bool {
        let inner = self.lock();
        inner.pending.is_some() || !inner.queue.is_empty()
    }
}
