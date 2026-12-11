//! The queue of datagrams a socket inside the OS has yet to read: Unix datagram sockets and
//! loopback UDP (`docs/arch.md` §12.6). It holds at most [`MAX_IN_STORE_DGRAMS`], each charged
//! to the OS while it waits.

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use wasmos_abi::linux::{EPOLLRDNORM, POLLIN};
use wasmos_abi::Errno;

use crate::budget::{BudgetGuard, MemoryBudget};
use crate::event::WaitQueue;

use super::addr::GuestSockAddr;
use super::SocketRecvOutcome;

/// The datagrams a socket holds unread. One more to a UDP socket is dropped; the sender of
/// one more to a Unix socket waits.
pub(super) const MAX_IN_STORE_DGRAMS: usize = 256;

pub(super) struct InStoreDatagram {
    payload: Vec<u8>,
    sender: GuestSockAddr,
    rights_ofds: Vec<u64>,
    _guard: BudgetGuard,
}

#[derive(Default)]
pub(super) struct InStoreDgramQueue {
    packets: VecDeque<InStoreDatagram>,
    wq: WaitQueue,
}

impl InStoreDgramQueue {
    pub(super) fn new_shared(wq: WaitQueue) -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(Self { packets: VecDeque::new(), wq }))
    }

    pub(super) fn enqueue(
        queue: &Arc<Mutex<Self>>,
        budget: &Arc<MemoryBudget>,
        data: &[u8],
        sender: GuestSockAddr,
        rights_ofds: Vec<u64>,
    ) -> Result<bool, Errno> {
        let reserve_bytes = u64::try_from(data.len().saturating_add(64)).unwrap_or(u64::MAX);
        let guard = budget.try_reserve(reserve_bytes).map_err(|_| Errno::Enobufs)?;
        let dst_wq = {
            let mut q = queue.lock().map_err(|_| Errno::Eio)?;
            if q.packets.len() >= MAX_IN_STORE_DGRAMS {
                return Ok(false);
            }
            q.packets.push_back(InStoreDatagram {
                payload: data.to_vec(),
                sender,
                rights_ofds,
                _guard: guard,
            });
            q.wq.clone()
        };
        dst_wq.notify(POLLIN | EPOLLRDNORM);
        Ok(true)
    }

    pub(super) fn try_recv(
        queue: &Arc<Mutex<Self>>,
        max_len: usize,
        peek: bool,
    ) -> SocketRecvOutcome {
        let mut q = queue.lock().ok()?;
        if peek {
            let f = q.packets.front()?;
            let out = f.payload.get(..f.payload.len().min(max_len)).unwrap_or(&[]).to_vec();
            Some((out, Some(f.sender.clone()), f.rights_ofds.clone(), f.payload.len() > max_len))
        } else {
            let p = q.packets.pop_front()?;
            let out = p.payload.get(..p.payload.len().min(max_len)).unwrap_or(&[]).to_vec();
            Some((out, Some(p.sender), p.rights_ofds, p.payload.len() > max_len))
        }
    }

    pub(super) fn has_packets(queue: &Arc<Mutex<Self>>) -> bool {
        queue.lock().is_ok_and(|q| !q.packets.is_empty())
    }

    pub(super) fn readable_len(queue: &Arc<Mutex<Self>>) -> usize {
        queue.lock().ok().and_then(|q| q.packets.front().map(|p| p.payload.len())).unwrap_or(0)
    }

    pub(super) fn drain_orphaned_rights(queue: &Arc<Mutex<Self>>) -> Vec<u64> {
        let mut out = Vec::new();
        if let Ok(mut q) = queue.lock() {
            while let Some(pkt) = q.packets.pop_front() {
                out.extend(pkt.rights_ofds);
            }
        }
        out
    }
}
