//! The tasks that wait on host sockets for the kernel: readiness of a connected TCP socket and
//! of a datagram socket (UDP or ICMP echo), and a listener's accept loop.
//!
//! Each is owned by the OS's [`SocketTaskRegistry`] and ends when its [`SocketTaskHandle`] is
//! dropped. A notifier waits only while a direction is armed ([`NotifierArm`]), so a socket
//! nobody is waiting on costs nothing (`docs/arch-plan.md` M2-05).

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    EPOLLRDHUP, EPOLLRDNORM, EPOLLWRNORM, POLLERR, POLLHUP, POLLIN, POLLOUT,
};

use crate::budget::MemoryBudget;
use crate::event::WaitQueue;

use super::accept_queue::{AcceptQueue, PendingAccept};
use super::host_net::{
    HostEchoSocket, HostFuture, HostInterest, HostReady, HostTcpListener, HostTcpStream, HostUdpSocket,
};
use super::tasks::{ARM_ERROR, ARM_READ, ARM_WRITE, NotifierArm, SocketTaskHandle, SocketTaskRegistry};

/// What every host socket an OS holds is charged to its memory budget: the kernel's own
/// state for it and the task that waits on it. The socket's buffers are the host kernel's.
pub(super) const HOST_SOCKET_CHARGE: u64 = 4096;

/// The directions of `mask` that `r` satisfies, and the poll bits to report for them.
fn map_ready(mask: u8, r: HostReady) -> (u8, u32) {
    let mut disarm = 0_u8;
    let mut bits = 0_u32;
    if (mask & ARM_READ) != 0 && (r.readable || r.read_closed) {
        disarm |= ARM_READ;
        bits |= POLLIN | EPOLLRDNORM;
        if r.read_closed {
            bits |= EPOLLRDHUP;
        }
    }
    if (mask & ARM_WRITE) != 0 && (r.writable || r.write_closed) {
        disarm |= ARM_WRITE;
        bits |= POLLOUT | EPOLLWRNORM;
        if r.write_closed {
            bits |= POLLERR | POLLHUP;
        }
    }
    if r.error {
        disarm |= mask;
        bits |= POLLERR | POLLHUP;
    }
    if disarm == 0 {
        disarm = mask;
    }
    (disarm, bits)
}

pub(super) fn spawn_tcp_notifier(
    stream: Arc<dyn HostTcpStream>,
    arm: Arc<NotifierArm>,
    cached: Arc<Mutex<u32>>,
    wq: WaitQueue,
    tasks: &SocketTaskRegistry,
) -> Result<SocketTaskHandle, Errno> {
    tasks
        .spawn(async move {
            loop {
                let arm_fut = arm.notify_handle().notified();
                tokio::pin!(arm_fut);
                arm_fut.as_mut().enable();

                let mask = arm.load();
                let interest = HostInterest {
                    read: (mask & ARM_READ) != 0,
                    write: (mask & ARM_WRITE) != 0,
                    error: false,
                };
                if !interest.read && !interest.write {
                    arm_fut.await;
                    continue;
                }

                tokio::select! {
                    () = arm_fut => continue,
                    res = stream.ready(interest) => {
                        let Ok(r) = res else { break };
                        let (disarm, bits) = map_ready(mask, r);
                        arm.disarm(disarm);
                        if bits != 0 {
                            if let Ok(mut c) = cached.lock() {
                                *c |= bits;
                            }
                            wq.notify(bits);
                        }
                    }
                }
            }
        })
        .ok_or(Errno::Eio)
}

/// A host datagram socket a notifier waits on.
pub(super) trait DgramReady: Send + Sync {
    fn wait_ready(&self, interest: HostInterest) -> HostFuture<'_, Result<HostReady, Errno>>;
}

impl DgramReady for dyn HostUdpSocket {
    fn wait_ready(&self, interest: HostInterest) -> HostFuture<'_, Result<HostReady, Errno>> {
        self.ready(interest)
    }
}

impl DgramReady for dyn HostEchoSocket {
    fn wait_ready(&self, interest: HostInterest) -> HostFuture<'_, Result<HostReady, Errno>> {
        self.ready(interest)
    }
}

/// What a datagram socket's readiness reports: as [`map_ready`], but an error is an ICMP error
/// the socket kept, `POLLERR` alone, and ends the wait for every direction.
fn map_dgram_ready(mask: u8, r: HostReady) -> (u8, u32) {
    let (disarm, bits) = map_ready(mask, HostReady { error: false, ..r });
    if r.error { (mask, (bits & !(POLLHUP | POLLERR)) | POLLERR) } else { (disarm, bits) }
}

/// Who else a datagram socket's readiness wakes: the raw ICMP sockets of the OS, which read
/// what the socket's errors (and an echo socket's replies) are. `forward` are the poll bits
/// that wake them.
pub(super) struct AlsoWake {
    pub(super) wq: WaitQueue,
    pub(super) forward: u32,
}

pub(super) fn spawn_dgram_notifier<S: DgramReady + ?Sized + 'static>(
    sock: Arc<S>,
    arm: Arc<NotifierArm>,
    wq: WaitQueue,
    also: Option<AlsoWake>,
    tasks: &SocketTaskRegistry,
) -> Result<SocketTaskHandle, Errno> {
    tasks
        .spawn(async move {
            loop {
                let arm_fut = arm.notify_handle().notified();
                tokio::pin!(arm_fut);
                arm_fut.as_mut().enable();

                let mask = arm.load();
                let interest = HostInterest {
                    read: (mask & ARM_READ) != 0,
                    write: (mask & ARM_WRITE) != 0,
                    error: (mask & ARM_ERROR) != 0,
                };
                if !interest.read && !interest.write && !interest.error {
                    arm_fut.await;
                    continue;
                }

                tokio::select! {
                    () = arm_fut => continue,
                    res = sock.wait_ready(interest) => {
                        let Ok(r) = res else { break };
                        let (disarm, bits) = map_dgram_ready(mask, r);
                        arm.disarm(disarm);
                        if bits != 0 {
                            wq.notify(bits);
                        }
                        if let Some(also) = also.as_ref().filter(|a| (bits & a.forward) != 0) {
                            also.wq.notify(POLLIN | EPOLLRDNORM);
                        }
                    }
                }
            }
        })
        .ok_or(Errno::Eio)
}

/// Accepts connections from `listener` into `queue` for as long as the queue has room: a peer
/// cannot make the kernel hold more connections than the guest's backlog. What the queue has
/// no room for waits in the host's own backlog, which the host bounds. Each connection
/// taken is charged to `budget` until the guest closes it; one the budget cannot hold is
/// closed.
pub(super) fn spawn_accept_loop(
    listener: Arc<dyn HostTcpListener>,
    bind_addr: SocketAddr,
    queue: Arc<AcceptQueue>,
    budget: Arc<MemoryBudget>,
    listener_wq: WaitQueue,
    tasks: &SocketTaskRegistry,
) -> Result<SocketTaskHandle, Errno> {
    tasks
        .spawn(async move {
            loop {
                queue.wait_for_room().await;
                let Ok((stream, peer)) = listener.accept().await else { break };
                let Ok(charge) = budget.try_reserve(HOST_SOCKET_CHARGE) else { continue };
                let local = stream.local_addr().unwrap_or(bind_addr);
                queue.push(PendingAccept::Host { stream, local, peer, charge });
                listener_wq.notify(POLLIN | EPOLLRDNORM);
            }
        })
        .ok_or(Errno::Eio)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readiness_maps_only_to_the_armed_directions() {
        let readable = HostReady { readable: true, ..HostReady::default() };
        assert_eq!(map_ready(ARM_READ, readable), (ARM_READ, POLLIN | EPOLLRDNORM));
        // Readiness nobody armed for reports nothing, and ends the wait that produced it.
        assert_eq!(map_ready(ARM_WRITE, readable), (ARM_WRITE, 0));

        let closed = HostReady { read_closed: true, ..HostReady::default() };
        assert_eq!(map_ready(ARM_READ, closed), (ARM_READ, POLLIN | EPOLLRDNORM | EPOLLRDHUP));

        let both = HostReady { readable: true, writable: true, ..HostReady::default() };
        assert_eq!(
            map_ready(ARM_READ | ARM_WRITE, both),
            (ARM_READ | ARM_WRITE, POLLIN | EPOLLRDNORM | POLLOUT | EPOLLWRNORM)
        );

        let failed = HostReady { error: true, ..HostReady::default() };
        assert_eq!(map_ready(ARM_READ, failed), (ARM_READ, POLLERR | POLLHUP));
    }

    #[test]
    fn a_datagram_sockets_error_is_pollerr_and_ends_every_wait() {
        let kept = HostReady { error: true, ..HostReady::default() };
        assert_eq!(map_dgram_ready(ARM_ERROR, kept), (ARM_ERROR, POLLERR));
        assert_eq!(map_dgram_ready(ARM_READ | ARM_ERROR, kept), (ARM_READ | ARM_ERROR, POLLERR));
        let both = HostReady { readable: true, error: true, ..HostReady::default() };
        assert_eq!(map_dgram_ready(ARM_READ, both), (ARM_READ, POLLIN | EPOLLRDNORM | POLLERR));
        let readable = HostReady { readable: true, ..HostReady::default() };
        assert_eq!(map_dgram_ready(ARM_ERROR, readable), (ARM_ERROR, 0));
    }
}
