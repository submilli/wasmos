//! The sockets of [`MemHostNet`](super::MemHostNet): a TCP connection as two byte queues, a
//! listener as a queue of connections, a UDP socket as a queue of datagrams, an echo socket
//! as a queue of replies.

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::Notify;
use wasmos_abi::Errno;

use super::host_net::{
    AcceptedTcp, EchoReply, HostEchoSocket, HostFuture, HostInterest, HostReady, HostTcpListener, HostTcpStream,
    HostUdpSocket, IcmpError,
};
use super::mem_host_net::MemHostNet;

/// How much one direction of an in-memory connection holds before a write would block.
pub(super) const MEM_STREAM_CAPACITY: usize = 65_536;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Counts the sockets of a [`MemHostNet`] that are open: one per handle the kernel holds.
pub(super) struct Live(pub(super) Arc<AtomicUsize>);

impl Live {
    pub(super) fn new(count: &Arc<AtomicUsize>) -> Self {
        count.fetch_add(1, Ordering::AcqRel);
        Self(Arc::clone(count))
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Default)]
struct Pipe {
    bytes: VecDeque<u8>,
    /// The writing end will send no more.
    finished: bool,
}

/// Both directions of one connection. The guest's end reads `to_guest` and writes `to_peer`.
#[derive(Default)]
struct Wire {
    to_guest: Mutex<Pipe>,
    to_peer: Mutex<Pipe>,
    changed: Notify,
    nodelay: Mutex<bool>,
    linger_zero: AtomicBool,
}

/// The guest's end of an in-memory TCP connection.
pub(super) struct MemTcpStream {
    wire: Arc<Wire>,
    local: SocketAddr,
    peer: SocketAddr,
    _live: Live,
}

/// The far end of an in-memory TCP connection, held by the test.
pub struct MemTcpPeer {
    wire: Arc<Wire>,
    /// The address the guest's end of the connection has.
    pub guest_addr: SocketAddr,
}

pub(super) fn tcp_pair(local: SocketAddr, peer: SocketAddr, live: Live) -> (Arc<MemTcpStream>, MemTcpPeer) {
    let wire = Arc::new(Wire::default());
    let stream = Arc::new(MemTcpStream { wire: Arc::clone(&wire), local, peer, _live: live });
    (stream, MemTcpPeer { wire, guest_addr: local })
}

impl Drop for MemTcpStream {
    fn drop(&mut self) {
        lock(&self.wire.to_peer).finished = true;
        self.wire.changed.notify_waiters();
    }
}

impl MemTcpPeer {
    /// Sends `data` to the guest, whatever is already waiting there.
    pub fn write(&self, data: &[u8]) {
        lock(&self.wire.to_guest).bytes.extend(data);
        self.wire.changed.notify_waiters();
    }

    /// Takes everything the guest has sent so far.
    #[must_use]
    pub fn read_all(&self) -> Vec<u8> {
        let taken: Vec<u8> = lock(&self.wire.to_peer).bytes.drain(..).collect();
        self.wire.changed.notify_waiters();
        taken
    }

    /// Ends what this end sends: the guest reads the end of the stream.
    pub fn finish(&self) {
        lock(&self.wire.to_guest).finished = true;
        self.wire.changed.notify_waiters();
    }

    /// Whether the guest closed its end, or shut down its sending side.
    #[must_use]
    pub fn guest_finished(&self) -> bool {
        lock(&self.wire.to_peer).finished
    }

    /// Whether the guest's end has `TCP_NODELAY` set.
    #[must_use]
    pub fn nodelay(&self) -> bool {
        *lock(&self.wire.nodelay)
    }

    /// Whether the guest's end has `SO_LINGER` with zero timeout set.
    #[must_use]
    pub fn linger_zero(&self) -> bool {
        self.wire.linger_zero.load(Ordering::Acquire)
    }
}

impl MemTcpStream {
    fn state(&self) -> HostReady {
        let rx = lock(&self.wire.to_guest);
        let tx = lock(&self.wire.to_peer);
        HostReady {
            readable: !rx.bytes.is_empty() || rx.finished,
            read_closed: rx.finished,
            writable: tx.bytes.len() < MEM_STREAM_CAPACITY,
            write_closed: tx.finished,
            error: false,
        }
    }
}

impl HostTcpStream for MemTcpStream {
    fn local_addr(&self) -> Option<SocketAddr> {
        Some(self.local)
    }

    fn peer_addr(&self) -> Option<SocketAddr> {
        Some(self.peer)
    }

    fn try_read(&self, buf: &mut [u8], peek: bool) -> Result<usize, Errno> {
        let mut rx = lock(&self.wire.to_guest);
        if rx.bytes.is_empty() {
            return if rx.finished { Ok(0) } else { Err(Errno::Eagain) };
        }
        let n = buf.len().min(rx.bytes.len());
        for (dst, src) in buf.iter_mut().zip(rx.bytes.iter()) {
            *dst = *src;
        }
        if !peek {
            rx.bytes.drain(..n);
        }
        Ok(n)
    }

    fn try_write(&self, data: &[u8]) -> Result<usize, Errno> {
        let mut tx = lock(&self.wire.to_peer);
        if tx.finished {
            return Err(Errno::Epipe);
        }
        let room = MEM_STREAM_CAPACITY.saturating_sub(tx.bytes.len());
        if room == 0 {
            return Err(Errno::Eagain);
        }
        let n = room.min(data.len());
        tx.bytes.extend(data.iter().take(n));
        Ok(n)
    }

    fn shutdown(&self, read: bool, write: bool) -> Result<(), Errno> {
        if read {
            lock(&self.wire.to_guest).finished = true;
        }
        if write {
            lock(&self.wire.to_peer).finished = true;
        }
        self.wire.changed.notify_waiters();
        Ok(())
    }

    fn set_nodelay(&self, nodelay: bool) {
        *lock(&self.wire.nodelay) = nodelay;
    }

    fn set_linger_zero(&self, abort: bool) {
        self.wire.linger_zero.store(abort, Ordering::Release);
    }

    fn take_error(&self) -> Option<Errno> {
        None
    }

    fn ready(&self, interest: HostInterest) -> HostFuture<'_, Result<HostReady, Errno>> {
        Box::pin(async move {
            loop {
                let changed = self.wire.changed.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                let now = self.state();
                if (interest.read && now.readable) || (interest.write && (now.writable || now.write_closed)) {
                    return Ok(now);
                }
                changed.await;
            }
        })
    }
}

/// A listener the guest opened on an address of the in-memory host.
pub(super) struct MemTcpListener {
    pub(super) at: SocketAddr,
    pub(super) pending: Mutex<VecDeque<(Arc<MemTcpStream>, SocketAddr)>>,
    pub(super) arrived: Notify,
    pub(super) net: MemHostNet,
    pub(super) _live: Live,
}

impl Drop for MemTcpListener {
    fn drop(&mut self) {
        self.net.forget_listener(self.at);
    }
}

impl HostTcpListener for MemTcpListener {
    fn local_addr(&self) -> Option<SocketAddr> {
        Some(self.at)
    }

    fn accept(&self) -> HostFuture<'_, Result<AcceptedTcp, Errno>> {
        Box::pin(async move {
            loop {
                let arrived = self.arrived.notified();
                tokio::pin!(arrived);
                arrived.as_mut().enable();
                if let Some((stream, peer)) = lock(&self.pending).pop_front() {
                    let stream: Arc<dyn HostTcpStream> = stream;
                    return Ok((stream, peer));
                }
                arrived.await;
            }
        })
    }
}

/// A UDP socket the guest has on an address of the in-memory host.
pub(super) struct MemUdpSocket {
    pub(super) at: SocketAddr,
    pub(super) received: Mutex<VecDeque<(SocketAddr, Vec<u8>)>>,
    pub(super) arrived: Notify,
    pub(super) net: MemHostNet,
    pub(super) icmp: MemIcmp,
    pub(super) _live: Live,
}

/// What a socket of the in-memory host keeps of ICMP: its time to live and its errors.
pub(super) struct MemIcmp {
    ttl: AtomicU8,
    watching: AtomicBool,
    errors: Mutex<VecDeque<IcmpError>>,
}

impl MemIcmp {
    pub(super) fn new(watching: bool) -> Self {
        Self { ttl: AtomicU8::new(64), watching: AtomicBool::new(watching), errors: Mutex::new(VecDeque::new()) }
    }

    fn ttl(&self) -> u8 {
        self.ttl.load(Ordering::Acquire)
    }

    /// Keeps `err`, if the socket keeps errors. Whether it did.
    fn keep(&self, err: Option<IcmpError>) -> bool {
        match err {
            Some(err) if self.watching.load(Ordering::Acquire) => {
                lock(&self.errors).push_back(err);
                true
            }
            _ => false,
        }
    }

    fn take(&self) -> Result<IcmpError, Errno> {
        lock(&self.errors).pop_front().ok_or(Errno::Eagain)
    }

    fn waiting(&self) -> bool {
        !lock(&self.errors).is_empty()
    }
}

impl Drop for MemUdpSocket {
    fn drop(&mut self) {
        self.net.forget_udp(self.at);
    }
}

impl HostUdpSocket for MemUdpSocket {
    fn local_addr(&self) -> Option<SocketAddr> {
        Some(self.at)
    }

    fn try_recv_from(&self, buf: &mut [u8], peek: bool) -> Result<(usize, SocketAddr), Errno> {
        let mut rx = lock(&self.received);
        let Some((src, data)) = rx.front() else {
            return Err(Errno::Eagain);
        };
        let (src, n) = (*src, buf.len().min(data.len()));
        for (dst, byte) in buf.iter_mut().zip(data.iter()) {
            *dst = *byte;
        }
        if !peek {
            rx.pop_front();
        }
        Ok((n, src))
    }

    fn try_send_to(&self, data: &[u8], to: SocketAddr) -> Result<usize, Errno> {
        if self.net.take_busy_send() {
            return Err(Errno::Eagain);
        }
        self.net.record_datagram(self.at, to, data);
        if self.icmp.keep(self.net.error_for(to, self.icmp.ttl(), None, data)) {
            self.arrived.notify_waiters();
        }
        Ok(data.len())
    }

    fn take_error(&self) -> Option<Errno> {
        None
    }

    fn set_ttl(&self, ttl: u8) -> Result<(), Errno> {
        self.icmp.ttl.store(ttl, Ordering::Release);
        Ok(())
    }

    fn watch_errors(&self) -> Result<(), Errno> {
        self.icmp.watching.store(true, Ordering::Release);
        Ok(())
    }

    fn try_recv_error(&self) -> Result<IcmpError, Errno> {
        self.icmp.take()
    }

    fn ready(&self, interest: HostInterest) -> HostFuture<'_, Result<HostReady, Errno>> {
        Box::pin(async move {
            loop {
                let arrived = self.arrived.notified();
                tokio::pin!(arrived);
                arrived.as_mut().enable();
                let readable = !lock(&self.received).is_empty();
                let error = self.icmp.waiting();
                if interest.write || (interest.read && readable) || (interest.error && error) {
                    return Ok(HostReady { readable, writable: true, error, ..HostReady::default() });
                }
                arrived.await;
            }
        })
    }
}

/// An echo socket of the in-memory host. A request to an address that answers echo
/// ([`MemHostNet::answer_echo`]) is answered at once.
pub(super) struct MemEchoSocket {
    replies: Mutex<VecDeque<(IpAddr, u16, Vec<u8>)>>,
    arrived: Notify,
    net: MemHostNet,
    icmp: MemIcmp,
    _live: Live,
}

impl MemEchoSocket {
    pub(super) fn new(net: MemHostNet, live: Live) -> Self {
        Self { replies: Mutex::new(VecDeque::new()), arrived: Notify::new(), net, icmp: MemIcmp::new(true), _live: live }
    }
}

impl HostEchoSocket for MemEchoSocket {
    fn try_send_echo(&self, to: IpAddr, seq: u16, payload: &[u8]) -> Result<usize, Errno> {
        if self.net.take_busy_send() {
            return Err(Errno::Eagain);
        }
        let answers = self.net.record_echo(to);
        if self.icmp.keep(self.net.error_for(SocketAddr::new(to, 0), self.icmp.ttl(), Some(seq), payload)) {
            self.arrived.notify_waiters();
        } else if answers {
            lock(&self.replies).push_back((to, seq, payload.to_vec()));
            self.arrived.notify_waiters();
        }
        Ok(payload.len())
    }

    fn set_ttl(&self, ttl: u8) -> Result<(), Errno> {
        self.icmp.ttl.store(ttl, Ordering::Release);
        Ok(())
    }

    fn try_recv_error(&self) -> Result<IcmpError, Errno> {
        self.icmp.take()
    }

    fn try_recv_echo(&self, buf: &mut [u8], peek: bool) -> Result<EchoReply, Errno> {
        let mut replies = lock(&self.replies);
        let Some((from, seq, payload)) = replies.front() else {
            return Err(Errno::Eagain);
        };
        let reply = EchoReply { from: *from, seq: *seq, len: buf.len().min(payload.len()) };
        for (dst, byte) in buf.iter_mut().zip(payload.iter()) {
            *dst = *byte;
        }
        if !peek {
            replies.pop_front();
        }
        Ok(reply)
    }

    fn take_error(&self) -> Option<Errno> {
        None
    }

    fn ready(&self, interest: HostInterest) -> HostFuture<'_, Result<HostReady, Errno>> {
        Box::pin(async move {
            loop {
                let arrived = self.arrived.notified();
                tokio::pin!(arrived);
                arrived.as_mut().enable();
                let readable = !lock(&self.replies).is_empty();
                let error = self.icmp.waiting();
                if interest.write || (interest.read && readable) || (interest.error && error) {
                    return Ok(HostReady { readable, writable: true, error, ..HostReady::default() });
                }
                arrived.await;
            }
        })
    }
}
