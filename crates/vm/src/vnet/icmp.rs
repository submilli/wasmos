//! The time to live of a member's datagrams and the ICMP errors they bring back on a virtual
//! network (`docs/arch.md` §12.8), which carries no packets: the switch says what a router
//! would.
//!
//! A member is one hop from another and from the gateway: anything with a time to live
//! reaches it, and a port nobody has there is Port Unreachable from that address. A datagram
//! beyond the subnet leaves through the gateway, the first hop: with a time to live of 1 it
//! goes no further and the gateway says Time Exceeded, and otherwise the host's socket sends
//! it with one less, so the routers beyond answer as they would a host. Their errors pass
//! through, as the host's socket keeps them, except one that claims to come from the subnet:
//! nothing outside is a member.

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};

use wasmos_abi::Errno;
use wasmos_kernel::budget::{BudgetGuard, MemoryBudget};
use wasmos_kernel::net::IcmpError;

use super::pipe::{bytes_u64, lock};
use super::subnet::Subnet;

/// The time to live a socket starts with, as Linux's.
const DEFAULT_TTL: u8 = 64;
/// Most errors a socket keeps untaken; one more is lost.
const KEPT: usize = 64;
/// What a kept error costs beyond what it quotes.
const ERROR_OVERHEAD: u64 = 128;

struct Kept {
    queue: VecDeque<IcmpError>,
    /// What is kept, in the budget of the member whose socket this is.
    charge: BudgetGuard,
}

/// A member socket's time to live and the errors it keeps.
pub(super) struct Hops {
    ttl: AtomicU8,
    /// The time to live the host's socket behind the gateway was given; 0 for none.
    outside_ttl: AtomicU8,
    /// Whether the kernel asked for the errors: until then none is kept.
    watching: AtomicBool,
    kept: Mutex<Kept>,
}

impl Hops {
    pub(super) fn new(budget: &Arc<MemoryBudget>, watching: bool) -> Self {
        let kept = Kept { queue: VecDeque::new(), charge: budget.reservation() };
        Self {
            ttl: AtomicU8::new(DEFAULT_TTL),
            outside_ttl: AtomicU8::new(0),
            watching: AtomicBool::new(watching),
            kept: Mutex::new(kept),
        }
    }

    pub(super) fn set_ttl(&self, ttl: u8) {
        self.ttl.store(ttl, Ordering::Relaxed);
    }

    pub(super) fn watch(&self) {
        self.watching.store(true, Ordering::Relaxed);
    }

    pub(super) fn watching(&self) -> bool {
        self.watching.load(Ordering::Relaxed)
    }

    /// The host's socket behind the gateway is a new one, which has the host's time to live.
    pub(super) fn new_outside(&self) {
        self.outside_ttl.store(0, Ordering::Relaxed);
    }

    /// Whether a datagram beyond the subnet goes no further than the gateway, its time to
    /// live run out there: then the gateway says so, `expired`, which is kept. The host is
    /// asked for nothing.
    pub(super) fn dies_at_gateway(&self, expired: impl FnOnce() -> IcmpError) -> bool {
        if self.ttl.load(Ordering::Relaxed) > 1 {
            return false;
        }
        self.keep(expired());
        true
    }

    /// Gives the host's socket behind the gateway, through `set`, the time to live one less
    /// than the member's, when it does not have it yet.
    pub(super) fn leave(&self, set: impl FnOnce(u8) -> Result<(), Errno>) -> Result<(), Errno> {
        let left = self.ttl.load(Ordering::Relaxed).saturating_sub(1).max(1);
        if self.outside_ttl.load(Ordering::Relaxed) != left {
            set(left)?;
            self.outside_ttl.store(left, Ordering::Relaxed);
        }
        Ok(())
    }

    /// Keeps `err` for the kernel if it asked. Whether it is kept: one the queue or the
    /// member's budget has no room for is lost, as on any network.
    pub(super) fn keep(&self, err: IcmpError) -> bool {
        if !self.watching() {
            return false;
        }
        let mut kept = lock(&self.kept);
        let cost = bytes_u64(err.payload.len()).saturating_add(ERROR_OVERHEAD);
        if kept.queue.len() >= KEPT || kept.charge.try_grow(cost).is_err() {
            return false;
        }
        kept.queue.push_back(err);
        true
    }

    pub(super) fn take(&self) -> Option<IcmpError> {
        let mut kept = lock(&self.kept);
        let err = kept.queue.pop_front()?;
        kept.charge.shrink(bytes_u64(err.payload.len()).saturating_add(ERROR_OVERHEAD));
        Some(err)
    }

    pub(super) fn any(&self) -> bool {
        !lock(&self.kept).queue.is_empty()
    }
}

/// The next error of the host's socket behind the gateway, `take`, that the member may see.
pub(super) fn from_outside(subnet: &Subnet, mut take: impl FnMut() -> Result<IcmpError, Errno>) -> Result<IcmpError, Errno> {
    loop {
        let err = take()?;
        let from = err.from.to_canonical();
        if subnet.inside(from).is_none() {
            return Ok(IcmpError { from, ..err });
        }
    }
}
