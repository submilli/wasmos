//! A member's listening TCP port on a virtual network: the connections other ends have made
//! to it and the member has not taken yet, at most as many as its backlog.

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::net::{SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex};

use tokio::sync::Notify;
use wasmos_abi::Errno;
use wasmos_kernel::budget::MemoryBudget;
use wasmos_kernel::net::{AcceptedTcp, HostFuture, HostTcpListener, HostTcpStream};

use super::pipe::{PipeEnd, lock, pipe};
use super::switch::Switch;

struct Pending {
    queue: VecDeque<(PipeEnd, SocketAddr)>,
    /// The member closed the listener.
    closed: bool,
}

/// What the switch knows of a listener: where connections to its address go.
pub(super) struct ListenerCore {
    at: SocketAddrV4,
    backlog: usize,
    /// The listening OS's budget, which is charged for what its connections receive.
    budget: Arc<MemoryBudget>,
    pending: Mutex<Pending>,
    changed: Notify,
}

impl ListenerCore {
    pub(super) fn new(at: SocketAddrV4, backlog: u32, budget: Arc<MemoryBudget>) -> Arc<Self> {
        Arc::new(Self {
            at,
            backlog: usize::try_from(backlog).unwrap_or(usize::MAX).max(1),
            budget,
            pending: Mutex::new(Pending { queue: VecDeque::new(), closed: false }),
            changed: Notify::new(),
        })
    }

    /// The budget of the OS that listens.
    pub(super) const fn budget(&self) -> &Arc<MemoryBudget> {
        &self.budget
    }

    /// Connects `from` to the listener and returns `from`'s end. A full backlog is waited
    /// for, as a connection waits in a host's; a listener that closes meanwhile refuses.
    /// `reader` is the budget of whoever reads at `from`.
    pub(super) async fn connect(&self, from: SocketAddr, reader: &Arc<MemoryBudget>) -> Result<PipeEnd, Errno> {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            {
                let mut pending = lock(&self.pending);
                if pending.closed {
                    return Err(Errno::Econnrefused);
                }
                if pending.queue.len() < self.backlog {
                    let (client, server) = pipe((from, reader), (SocketAddr::V4(self.at), &self.budget));
                    pending.queue.push_back((server, from));
                    drop(pending);
                    self.changed.notify_waiters();
                    return Ok(client);
                }
            }
            changed.await;
        }
    }

    fn close(&self) {
        let waiting = {
            let mut pending = lock(&self.pending);
            pending.closed = true;
            std::mem::take(&mut pending.queue)
        };
        // Outside the lock: an end that is dropped wakes its peer.
        drop(waiting);
        self.changed.notify_waiters();
    }
}

/// The listener as the member's kernel holds it. Dropping it takes the port off the network.
pub(super) struct VListener {
    core: Arc<ListenerCore>,
    switch: Arc<Switch>,
}

impl VListener {
    pub(super) fn new(core: Arc<ListenerCore>, switch: Arc<Switch>) -> Self {
        Self { core, switch }
    }
}

impl Drop for VListener {
    fn drop(&mut self) {
        self.switch.forget_listener(self.core.at, &self.core);
        self.core.close();
    }
}

impl HostTcpListener for VListener {
    fn local_addr(&self) -> Option<SocketAddr> {
        Some(SocketAddr::V4(self.core.at))
    }

    fn accept(&self) -> HostFuture<'_, Result<AcceptedTcp, Errno>> {
        Box::pin(async move {
            loop {
                let changed = self.core.changed.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                let next = lock(&self.core.pending).queue.pop_front();
                if let Some((end, peer)) = next {
                    // There is room for a connection that was waiting.
                    self.core.changed.notify_waiters();
                    let stream: Arc<dyn HostTcpStream> = Arc::new(end);
                    return Ok((stream, peer));
                }
                changed.await;
            }
        })
    }
}
