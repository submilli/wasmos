//! A TCP connection between two ends on a virtual network: two bounded byte queues in
//! memory, each charged to the OS that will read it.
//!
//! An end is a [`HostTcpStream`], so the kernel holds it as it holds a socket of the host:
//! it reads and writes without waiting and a task of its own awaits [`HostTcpStream::ready`].

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::Notify;
use wasmos_abi::Errno;
use wasmos_kernel::budget::{BudgetGuard, MemoryBudget};
use wasmos_kernel::net::{HostFuture, HostInterest, HostReady, HostTcpStream};

/// How much one direction of a connection holds before a write waits: what a stream
/// inside one OS holds.
pub(super) const PIPE_CAPACITY: usize = 262_144;

/// A queue that was emptied gives its memory back when it had grown past this.
const KEEP_CAPACITY: usize = 65_536;

pub(super) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(super) fn bytes_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// One direction of a connection.
struct Half {
    bytes: VecDeque<u8>,
    /// The bytes queued, in the budget of the OS that reads them.
    charge: BudgetGuard,
    /// The writer will send no more.
    finished: bool,
    /// The reader closed its end: a write fails.
    abandoned: bool,
    /// The reader shut down reading: what is written is dropped.
    discard: bool,
    /// The reader's budget had no room for the last write. It is taken up again when the
    /// reader has read.
    starved: bool,
    /// Pending error (`ECONNRESET`) reported once to `try_read` or `take_error`.
    pending_error: Option<Errno>,
}

impl Half {
    fn new(reader: &Arc<MemoryBudget>) -> Self {
        Self {
            bytes: VecDeque::new(),
            charge: reader.reservation(),
            finished: false,
            abandoned: false,
            discard: false,
            starved: false,
            pending_error: None,
        }
    }

    fn write(&mut self, data: &[u8]) -> Result<usize, Errno> {
        if self.finished || self.abandoned {
            return Err(Errno::Epipe);
        }
        if self.discard {
            return Ok(data.len());
        }
        let n = PIPE_CAPACITY.saturating_sub(self.bytes.len()).min(data.len());
        if n == 0 {
            return if data.is_empty() { Ok(0) } else { Err(Errno::Eagain) };
        }
        if self.charge.try_grow(bytes_u64(n)).is_err() {
            // The reader's OS is out of memory. With bytes queued the writer waits for the
            // reader to take them; with none there is nothing to wait for.
            if self.bytes.is_empty() {
                return Err(Errno::Enobufs);
            }
            self.starved = true;
            return Err(Errno::Eagain);
        }
        if self.bytes.try_reserve(n).is_err() {
            self.charge.shrink(bytes_u64(n));
            return Err(Errno::Enobufs);
        }
        self.bytes.extend(data.iter().take(n));
        Ok(n)
    }

    fn read(&mut self, buf: &mut [u8], peek: bool) -> Result<usize, Errno> {
        if self.discard {
            return Ok(0);
        }
        if self.bytes.is_empty() {
            if let Some(err) = if peek { self.pending_error } else { self.pending_error.take() } {
                return Err(err);
            }
            return if self.finished { Ok(0) } else { Err(Errno::Eagain) };
        }
        let (front, back) = self.bytes.as_slices();
        let a = front.len().min(buf.len());
        if let (Some(dst), Some(src)) = (buf.get_mut(..a), front.get(..a)) {
            dst.copy_from_slice(src);
        }
        let b = back.len().min(buf.len().saturating_sub(a));
        if let (Some(dst), Some(src)) = (buf.get_mut(a..a.saturating_add(b)), back.get(..b)) {
            dst.copy_from_slice(src);
        }
        let n = a.saturating_add(b);
        if !peek {
            self.bytes.drain(..n);
            self.charge.shrink(bytes_u64(n));
            self.starved = false;
            if self.bytes.is_empty() && self.bytes.capacity() > KEEP_CAPACITY {
                self.bytes = VecDeque::new();
            }
        }
        Ok(n)
    }

    /// The reader is gone, and what it had not read with it. Returns whether any unread
    /// bytes were discarded.
    fn abandon(&mut self) -> bool {
        let had_unread = !self.bytes.is_empty();
        self.abandoned = true;
        self.bytes = VecDeque::new();
        self.charge.shrink(u64::MAX);
        had_unread
    }

    /// The writer aborted the connection: discard unread bytes and record `ECONNRESET`.
    fn reset(&mut self) {
        self.finished = true;
        self.pending_error = Some(Errno::Econnreset);
        self.bytes = VecDeque::new();
        self.charge.shrink(u64::MAX);
    }
}

struct Wire {
    a_to_b: Mutex<Half>,
    b_to_a: Mutex<Half>,
    changed: Notify,
}

/// One end of a connection on the network.
pub(super) struct PipeEnd {
    wire: Arc<Wire>,
    is_a: bool,
    local: SocketAddr,
    peer: SocketAddr,
    linger_zero: AtomicBool,
}

/// A connection between `a` and `b`, each an address and the budget of whoever reads there.
pub(super) fn pipe(
    a: (SocketAddr, &Arc<MemoryBudget>),
    b: (SocketAddr, &Arc<MemoryBudget>),
) -> (PipeEnd, PipeEnd) {
    let wire = Arc::new(Wire {
        a_to_b: Mutex::new(Half::new(b.1)),
        b_to_a: Mutex::new(Half::new(a.1)),
        changed: Notify::new(),
    });
    let end_a = PipeEnd { wire: Arc::clone(&wire), is_a: true, local: a.0, peer: b.0, linger_zero: AtomicBool::new(false) };
    let end_b = PipeEnd { wire, is_a: false, local: b.0, peer: a.0, linger_zero: AtomicBool::new(false) };
    (end_a, end_b)
}

impl PipeEnd {
    /// What this end reads.
    fn rx(&self) -> &Mutex<Half> {
        if self.is_a { &self.wire.b_to_a } else { &self.wire.a_to_b }
    }

    /// What this end writes.
    fn tx(&self) -> &Mutex<Half> {
        if self.is_a { &self.wire.a_to_b } else { &self.wire.b_to_a }
    }

    /// The two directions are locked one after the other, never together: the other end
    /// takes them in the opposite order.
    fn state(&self) -> HostReady {
        let (readable, read_closed, error) = {
            let rx = lock(self.rx());
            let ended = rx.finished || rx.discard;
            let error = rx.pending_error.is_some();
            (!rx.bytes.is_empty() || ended || error, ended, error)
        };
        let tx = lock(self.tx());
        let write_closed = tx.finished || tx.abandoned;
        HostReady {
            readable,
            read_closed,
            writable: !write_closed && !tx.starved && (tx.discard || tx.bytes.len() < PIPE_CAPACITY),
            write_closed,
            error,
        }
    }
}

impl PipeEnd {
    /// Resolves when the other end has been closed: not when it has only sent everything.
    pub(super) async fn peer_closed(&self) {
        loop {
            let changed = self.wire.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if lock(self.tx()).abandoned {
                return;
            }
            changed.await;
        }
    }
}

impl Drop for PipeEnd {
    fn drop(&mut self) {
        let has_unread = lock(self.rx()).abandon();
        let reset = has_unread || self.linger_zero.load(Ordering::Acquire);
        {
            let mut tx = lock(self.tx());
            tx.finished = true;
            if reset {
                tx.reset();
            }
        }
        self.wire.changed.notify_waiters();
    }
}

impl HostTcpStream for PipeEnd {
    fn local_addr(&self) -> Option<SocketAddr> {
        Some(self.local)
    }

    fn peer_addr(&self) -> Option<SocketAddr> {
        Some(self.peer)
    }

    fn try_read(&self, buf: &mut [u8], peek: bool) -> Result<usize, Errno> {
        let n = lock(self.rx()).read(buf, peek)?;
        if n > 0 && !peek {
            self.wire.changed.notify_waiters();
        }
        Ok(n)
    }

    fn try_write(&self, data: &[u8]) -> Result<usize, Errno> {
        let n = lock(self.tx()).write(data)?;
        if n > 0 {
            self.wire.changed.notify_waiters();
        }
        Ok(n)
    }

    fn shutdown(&self, read: bool, write: bool) -> Result<(), Errno> {
        if read {
            let mut rx = lock(self.rx());
            rx.discard = true;
            rx.bytes = VecDeque::new();
            rx.charge.shrink(u64::MAX);
        }
        if write {
            lock(self.tx()).finished = true;
        }
        self.wire.changed.notify_waiters();
        Ok(())
    }

    fn set_nodelay(&self, _nodelay: bool) {}

    fn set_linger_zero(&self, abort: bool) {
        self.linger_zero.store(abort, Ordering::Release);
    }

    fn take_error(&self) -> Option<Errno> {
        lock(self.rx()).pending_error.take()
    }

    fn ready(&self, interest: HostInterest) -> HostFuture<'_, Result<HostReady, Errno>> {
        Box::pin(async move {
            loop {
                let changed = self.wire.changed.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                let now = self.state();
                if now.error
                    || (interest.read && now.readable)
                    || (interest.write && (now.writable || now.write_closed))
                {
                    return Ok(now);
                }
                changed.await;
            }
        })
    }
}
