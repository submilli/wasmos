//! A UDP socket of the host behind a guest datagram socket: a [`HostUdpSocket`] the OS's
//! [`HostNet`] bound, read and written without waiting, with a task that reports when a
//! datagram has arrived.
//!
//! A socket the guest only sends from takes back datagrams only from sources the policy lets
//! it send to; anything else is dropped as it is read, as a firewall that tracks nothing
//! would. A socket bound where the embedder published a port, or where the policy let the
//! guest bind, takes datagrams from anyone (`docs/arch.md` §12.6).

#![forbid(unsafe_code)]

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::Arc;

use wasmos_abi::Errno;
use wasmos_abi::linux::{EPOLLRDNORM, POLLIN, POLLPRI};

use crate::budget::{BudgetGuard, MemoryBudget};
use crate::event::WaitQueue;

use super::host_net::{HostNet, HostUdpSocket};
use super::host_notify::{HOST_SOCKET_CHARGE, spawn_dgram_notifier};
use super::tasks::{ARM_READ, ARM_WRITE, NotifierArm, SocketTaskHandle, SocketTaskRegistry};

/// Most datagrams one call drops for their source before it lets go of the kernel lock.
const MAX_DROPS_PER_CALL: usize = 64;

/// The largest UDP payload.
const MAX_DATAGRAM: usize = 65_536;

/// What a host socket is made with: the capability, who owns its task, and what pays for it.
pub(super) struct HostSockEnv<'a> {
    pub(super) host_net: &'a dyn HostNet,
    pub(super) tasks: &'a SocketTaskRegistry,
    pub(super) budget: &'a Arc<MemoryBudget>,
}

impl HostSockEnv<'_> {
    /// Charges one host socket to the OS, before the host is asked for it.
    pub(super) fn charge(&self) -> Result<BudgetGuard, Errno> {
        self.budget.try_reserve(HOST_SOCKET_CHARGE).map_err(|_| Errno::Enobufs)
    }
}

pub(super) struct HostUdp {
    sock: Arc<dyn HostUdpSocket>,
    pub(super) local_addr: SocketAddr,
    arm: Arc<NotifierArm>,
    /// Takes datagrams from any source.
    open: bool,
    _read_task: SocketTaskHandle,
    _charge: BudgetGuard,
}

impl HostUdp {
    pub(super) fn bind_new(
        env: &HostSockEnv<'_>,
        bind_addr: SocketAddr,
        open: bool,
        wq: WaitQueue,
    ) -> Result<Self, Errno> {
        let charge = env.charge()?;
        let sock = env.host_net.bind_udp(bind_addr)?;
        let local_addr = sock.local_addr().unwrap_or(bind_addr);
        let arm = Arc::new(NotifierArm::new(0));
        let read_task = spawn_dgram_notifier(Arc::clone(&sock), Arc::clone(&arm), wq, env.tasks)?;
        Ok(Self { sock, local_addr, arm, open, _read_task: read_task, _charge: charge })
    }

    /// Sends `data` to `target`. If there is no socket yet, it is bound at `from`, or to any
    /// free port when the caller names no address.
    pub(super) fn send_or_lazy_bind(
        slot: &mut Option<Self>,
        env: &HostSockEnv<'_>,
        data: &[u8],
        (from, target): (Option<SocketAddr>, SocketAddr),
        wq: WaitQueue,
    ) -> Result<Option<usize>, Errno> {
        if slot.is_none() {
            let any = match target {
                SocketAddr::V6(_) => SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0)),
                SocketAddr::V4(_) => SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
            };
            *slot = Some(Self::bind_new(env, from.unwrap_or(any), false, wq)?);
        }
        let Some(hu) = slot.as_ref() else {
            return Err(Errno::Eio);
        };
        match hu.sock.try_send_to(data, target) {
            Ok(n) => Ok(Some(n)),
            // The sender sleeps on `POLLOUT`: the notifier wakes it when the host has room.
            Err(Errno::Eagain) => {
                hu.arm.arm(ARM_WRITE);
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    pub(super) fn arm_interest(&self, mask: u32) {
        if (mask & (POLLIN | EPOLLRDNORM | POLLPRI)) != 0 || mask == 0 {
            self.arm.arm(ARM_READ);
        }
    }

    pub(super) fn take_so_error(&self) -> i32 {
        self.sock.take_error().map_or(0, |e| e as i32)
    }

    /// Takes a datagram this socket may not have off the head of the host's queue.
    fn discard_head(&self) {
        let mut sink = [0_u8; 1];
        let _ = self.sock.try_recv_from(&mut sink, false);
    }

    /// Whether a datagram the guest may have is waiting, dropping the ones before it that it
    /// may not.
    pub(super) fn has_readable_packet(&self, admit: &dyn Fn(SocketAddr) -> bool) -> bool {
        let mut probe = [0_u8; 1];
        for _ in 0..MAX_DROPS_PER_CALL {
            match self.sock.try_recv_from(&mut probe, true) {
                Ok((_, src)) if self.open || admit(src) => return true,
                Ok(_) => self.discard_head(),
                Err(Errno::Eagain) => return false,
                Err(_) => return true,
            }
        }
        self.arm.arm(ARM_READ);
        false
    }

    pub(super) fn readable_len(&self, admit: &dyn Fn(SocketAddr) -> bool) -> usize {
        if !self.has_readable_packet(admit) {
            return 0;
        }
        let mut buf = [0_u8; 8192];
        self.sock.try_recv_from(&mut buf, true).map_or(0, |(n, _)| n)
    }

    /// The next datagram the guest may have: its first `max_len` bytes, its source, and
    /// whether it was longer. `admit` says whether a source may send to a socket that is not
    /// open to all.
    pub(super) fn try_recv_from(
        &self,
        max_len: usize,
        peek: bool,
        admit: &dyn Fn(SocketAddr) -> bool,
    ) -> Result<Option<(Vec<u8>, SocketAddr, bool)>, Errno> {
        let mut buf = vec![0_u8; MAX_DATAGRAM];
        for _ in 0..MAX_DROPS_PER_CALL {
            match self.sock.try_recv_from(&mut buf, peek) {
                Ok((n, src)) if self.open || admit(src) => {
                    let truncated = n > max_len;
                    buf.truncate(n.min(max_len));
                    return Ok(Some((buf, src, truncated)));
                }
                // Dropped. A peek left it at the head, so it has to be taken off.
                Ok(_) if peek => self.discard_head(),
                Ok(_) => {}
                Err(Errno::Eagain) => {
                    self.arm.arm(ARM_READ);
                    return Ok(None);
                }
                Err(e) => return Err(e),
            }
        }
        // More may be waiting: the notifier finds the socket readable and wakes the reader
        // again.
        self.arm.arm(ARM_READ);
        Ok(None)
    }
}
