//! A member's echo socket on a virtual network (`ping`).
//!
//! The network carries no packets, so nobody is asked: an echo to the gateway or to a member
//! is answered by the switch, as that member's kernel would answer it, and an echo to an
//! address of the subnet nobody has gets nothing back. Replies wait in a queue of at most
//! [`QUEUE_REPLIES`] and [`QUEUE_BYTES`], charged to the member that sent the requests. An echo beyond the subnet
//! goes out from a socket of the host the gateway opens when the first one leaves, and a
//! reply there that claims a source inside the subnet is dropped. Its time to live and the
//! errors it brings back are `icmp.rs`.

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use tokio::sync::Notify;
use wasmos_abi::Errno;
use wasmos_kernel::budget::{BudgetGuard, MemoryBudget};
use wasmos_kernel::net::{EchoReply, HostEchoSocket, HostFuture, HostInterest, HostReady, IcmpError};

use super::icmp::{self, Hops};
use super::pipe::{bytes_u64, lock};
use super::switch::Switch;

/// Most replies on the network a socket holds unread; one more is lost.
const QUEUE_REPLIES: usize = 64;
/// Most bytes they are charged together.
const QUEUE_BYTES: u64 = 262_144;
/// What a queued reply costs beyond its payload.
const REPLY_OVERHEAD: u64 = 64;

struct Rx {
    queue: VecDeque<(Ipv4Addr, u16, Vec<u8>)>,
    /// What is queued, in the budget of the member whose socket this is.
    charge: BudgetGuard,
}

#[derive(Default)]
struct Outside {
    sock: Option<Arc<dyn HostEchoSocket>>,
    /// Its last send found the host without room.
    blocked: bool,
}

pub(super) struct VEchoSocket {
    switch: Arc<Switch>,
    rx: Mutex<Rx>,
    changed: Notify,
    outside: Mutex<Outside>,
    /// The kernel reads every error of an echo socket: they are kept from the start.
    hops: Hops,
}

async fn outside_ready(sock: Option<&Arc<dyn HostEchoSocket>>, interest: HostInterest) -> Result<HostReady, Errno> {
    match sock {
        Some(sock) if interest.read || interest.write || interest.error => sock.ready(interest).await,
        _ => std::future::pending().await,
    }
}

impl VEchoSocket {
    pub(super) fn new(switch: Arc<Switch>, budget: &Arc<MemoryBudget>) -> Self {
        let rx = Rx { queue: VecDeque::new(), charge: budget.reservation() };
        let hops = Hops::new(budget, true);
        Self { switch, rx: Mutex::new(rx), changed: Notify::new(), outside: Mutex::new(Outside::default()), hops }
    }

    /// Queues the reply of `from`. One the queue or the member's budget has no room for is
    /// lost, as on any network.
    fn answer(&self, from: Ipv4Addr, seq: u16, payload: &[u8]) {
        {
            let mut rx = lock(&self.rx);
            let cost = bytes_u64(payload.len()).saturating_add(REPLY_OVERHEAD);
            if rx.queue.len() >= QUEUE_REPLIES
                || rx.charge.bytes().saturating_add(cost) > QUEUE_BYTES
                || rx.charge.try_grow(cost).is_err()
            {
                return;
            }
            rx.queue.push_back((from, seq, payload.to_vec()));
        }
        self.changed.notify_waiters();
    }

    fn take(&self, buf: &mut [u8], peek: bool) -> Option<EchoReply> {
        let mut rx = lock(&self.rx);
        let (from, seq, payload) = rx.queue.front()?;
        let reply = EchoReply { from: IpAddr::V4(*from), seq: *seq, len: buf.len().min(payload.len()) };
        if let (Some(dst), Some(src)) = (buf.get_mut(..reply.len), payload.get(..reply.len)) {
            dst.copy_from_slice(src);
        }
        if !peek {
            let cost = bytes_u64(payload.len()).saturating_add(REPLY_OVERHEAD);
            rx.queue.pop_front();
            rx.charge.shrink(cost);
        }
        Some(reply)
    }

    /// The host's echo socket behind the gateway, opened the first time it is needed.
    fn outside(&self) -> Result<Arc<dyn HostEchoSocket>, Errno> {
        if let Some(sock) = lock(&self.outside).sock.clone() {
            return Ok(sock);
        }
        let sock = self.switch.outside().open_echo(false)?;
        self.hops.new_outside();
        lock(&self.outside).sock = Some(Arc::clone(&sock));
        // Whoever waits on this socket now waits on the host's as well.
        self.changed.notify_waiters();
        Ok(sock)
    }

    fn take_outside(&self, buf: &mut [u8], peek: bool) -> Result<EchoReply, Errno> {
        let Some(sock) = lock(&self.outside).sock.clone() else { return Err(Errno::Eagain) };
        loop {
            let reply = sock.try_recv_echo(buf, peek)?;
            if self.switch.subnet().inside(reply.from).is_none() {
                return Ok(reply);
            }
            if peek {
                let _ = sock.try_recv_echo(&mut [0_u8; 1], false);
            }
        }
    }
}

impl HostEchoSocket for VEchoSocket {
    fn try_send_echo(&self, to: IpAddr, seq: u16, payload: &[u8]) -> Result<usize, Errno> {
        // The network is IPv4, and so is what a member reaches through its gateway.
        let IpAddr::V4(_) = to.to_canonical() else { return Err(Errno::Enetunreach) };
        if let Some(member) = self.switch.subnet().inside(to.to_canonical()) {
            if self.switch.answers_echo(member) {
                self.answer(member, seq, payload);
            }
            return Ok(payload.len());
        }
        let (to, gateway) = (to.to_canonical(), IpAddr::V4(self.switch.subnet().gateway()));
        if self.hops.dies_at_gateway(|| IcmpError::time_exceeded(gateway, SocketAddr::new(to, 0), seq, payload)) {
            self.changed.notify_waiters();
            return Ok(payload.len());
        }
        let sock = self.outside()?;
        self.hops.leave(|ttl| sock.set_ttl(ttl))?;
        let sent = sock.try_send_echo(to, seq, payload);
        if sent == Err(Errno::Eagain) {
            lock(&self.outside).blocked = true;
        }
        sent
    }

    fn try_recv_echo(&self, buf: &mut [u8], peek: bool) -> Result<EchoReply, Errno> {
        match self.take(buf, peek) {
            Some(reply) => Ok(reply),
            None => self.take_outside(buf, peek),
        }
    }

    fn take_error(&self) -> Option<Errno> {
        lock(&self.outside).sock.as_ref()?.take_error()
    }

    fn set_ttl(&self, ttl: u8) -> Result<(), Errno> {
        self.hops.set_ttl(ttl);
        Ok(())
    }

    fn try_recv_error(&self) -> Result<IcmpError, Errno> {
        if let Some(err) = self.hops.take() {
            return Ok(err);
        }
        let sock = lock(&self.outside).sock.clone().ok_or(Errno::Eagain)?;
        icmp::from_outside(self.switch.subnet(), || sock.try_recv_error())
    }

    fn ready(&self, interest: HostInterest) -> HostFuture<'_, Result<HostReady, Errno>> {
        Box::pin(async move {
            loop {
                let changed = self.changed.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                let queued = !lock(&self.rx).queue.is_empty();
                let (sock, blocked) = {
                    let outside = lock(&self.outside);
                    (outside.sock.clone(), outside.blocked)
                };
                let error = interest.error && self.hops.any();
                if (interest.read && queued) || (interest.write && !blocked) || error {
                    return Ok(HostReady { readable: queued, writable: !blocked, error, ..HostReady::default() });
                }
                // A send waits only while the host's socket had no room.
                let wait = HostInterest { write: interest.write && blocked, ..interest };
                tokio::select! {
                    () = &mut changed => {}
                    res = outside_ready(sock.as_ref(), wait) => match res {
                        Ok(ready) => {
                            if ready.writable {
                                lock(&self.outside).blocked = false;
                            }
                            return Ok(HostReady { readable: ready.readable || queued, ..ready });
                        }
                        // A host socket that failed is given up; the next request opens another.
                        Err(_) => *lock(&self.outside) = Outside::default(),
                    }
                }
            }
        })
    }
}
