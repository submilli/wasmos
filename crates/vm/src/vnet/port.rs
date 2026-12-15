//! A member's port on a virtual network: the [`HostNet`] its kernel is given.
//!
//! The kernel asks it for every socket that leaves the OS. An address of the subnet is
//! answered by the switch, echo (`ping`) included; anything else is the gateway's business,
//! which asks the host's network behind it and reports the member's own address in place of
//! the host's.

#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;

use wasmos_abi::Errno;
use wasmos_kernel::budget::MemoryBudget;
use wasmos_kernel::net::{
    ConnectTcpFuture, HostEchoSocket, HostFuture, HostInterest, HostNet, HostReady, HostTcpListener, HostTcpStream,
    HostUdpSocket, IcmpError,
};

use super::echo::VEchoSocket;
use super::icmp;
use super::listener::VListener;
use super::switch::Switch;
use super::udp::VUdpSocket;

const DNS_PORT: u16 = 53;

/// The resolvers outside the network the gateway may ask for this member: those its own
/// policy lets it reach, by protocol.
#[derive(Default)]
pub(super) struct MemberDns {
    pub(super) udp: Vec<SocketAddr>,
    pub(super) tcp: Vec<SocketAddr>,
}

pub(super) struct Port {
    switch: Arc<Switch>,
    addr: Ipv4Addr,
    /// The member's budget, charged for what its sockets hold unread.
    budget: Arc<MemoryBudget>,
    dns: Arc<MemberDns>,
}

impl Port {
    pub(super) fn new(switch: Arc<Switch>, addr: Ipv4Addr, budget: Arc<MemoryBudget>, dns: MemberDns) -> Self {
        Self { switch, addr, budget, dns: Arc::new(dns) }
    }

    /// A connection through the gateway to `to`, outside the network. The guest sees
    /// `seen_peer` as its peer when the gateway stands in for it.
    fn through_gateway(&self, to: SocketAddr, seen_peer: Option<SocketAddr>) -> Result<ConnectTcpFuture, Errno> {
        let connecting = self.switch.outside().connect_tcp(to)?;
        let own = self.addr;
        Ok(Box::pin(async move {
            let inner = connecting.await?;
            let stream: Arc<dyn HostTcpStream> = Arc::new(NatStream::new(inner, own, seen_peer));
            Ok(stream)
        }))
    }
}

impl Drop for Port {
    fn drop(&mut self) {
        self.switch.leave(self.addr);
    }
}

impl HostNet for Port {
    fn connect_tcp(&self, to: SocketAddr) -> Result<ConnectTcpFuture, Errno> {
        let to = SocketAddr::new(to.ip().to_canonical(), to.port());
        let Some(member) = self.switch.subnet().inside(to.ip()) else {
            // The network is IPv4, and so is what a member reaches through its gateway.
            return if to.is_ipv4() { self.through_gateway(to, None) } else { Err(Errno::Enetunreach) };
        };
        if member == self.switch.subnet().gateway() {
            // The gateway listens for name queries only, and passes them on.
            return match self.dns.tcp.first() {
                Some(resolver) if to.port() == DNS_PORT => self.through_gateway(*resolver, Some(to)),
                _ => Err(Errno::Econnrefused),
            };
        }
        // Nobody at the address, or nobody listening at the port: refused, here.
        let listener = self.switch.listener(member, to.port()).ok_or(Errno::Econnrefused)?;
        let from = SocketAddr::new(IpAddr::V4(self.addr), self.switch.ephemeral(self.addr));
        let budget = Arc::clone(&self.budget);
        Ok(Box::pin(async move {
            let stream: Arc<dyn HostTcpStream> = Arc::new(listener.connect(from, &budget).await?);
            Ok(stream)
        }))
    }

    fn listen_tcp(&self, at: SocketAddr, backlog: u32) -> Result<Arc<dyn HostTcpListener>, Errno> {
        match self.switch.subnet().inside(at.ip()) {
            Some(own) if own == self.addr => {
                let core = self.switch.add_listener(SocketAddrV4::new(own, at.port()), backlog, &self.budget)?;
                Ok(Arc::new(VListener::new(core, Arc::clone(&self.switch))))
            }
            Some(_) => Err(Errno::Eaddrnotavail),
            // An address of the host the OS's own configuration publishes a port at.
            None => self.switch.outside().listen_tcp(at, backlog),
        }
    }

    fn bind_udp(&self, at: SocketAddr) -> Result<Arc<dyn HostUdpSocket>, Errno> {
        match self.switch.subnet().inside(at.ip()) {
            Some(own) if own == self.addr => {
                let core = self.switch.add_udp(SocketAddrV4::new(own, at.port()), &self.budget)?;
                Ok(Arc::new(VUdpSocket::new(core, Arc::clone(&self.switch), Arc::clone(&self.dns), &self.budget)))
            }
            Some(_) => Err(Errno::Eaddrnotavail),
            None => {
                let inner = self.switch.outside().bind_udp(at)?;
                Ok(Arc::new(PublishedUdp { inner, switch: Arc::clone(&self.switch) }))
            }
        }
    }

    fn open_echo(&self, ipv6: bool) -> Result<Arc<dyn HostEchoSocket>, Errno> {
        if ipv6 {
            return Err(Errno::Enetunreach);
        }
        Ok(Arc::new(VEchoSocket::new(Arc::clone(&self.switch), &self.budget)))
    }

    fn is_host_address(&self, ip: IpAddr) -> bool {
        self.switch.outside().is_host_address(ip)
    }
}

/// A connection the gateway made for a member. It is a socket of the host; the member sees
/// its own address on it, not the host's.
struct NatStream {
    inner: Arc<dyn HostTcpStream>,
    local: Option<SocketAddr>,
    peer: Option<SocketAddr>,
}

impl NatStream {
    fn new(inner: Arc<dyn HostTcpStream>, own: Ipv4Addr, seen_peer: Option<SocketAddr>) -> Self {
        let peer = seen_peer.or_else(|| inner.peer_addr());
        let local = inner.local_addr().map(|host| SocketAddr::new(IpAddr::V4(own), host.port()));
        Self { inner, local, peer }
    }
}

impl HostTcpStream for NatStream {
    fn local_addr(&self) -> Option<SocketAddr> {
        self.local
    }

    fn peer_addr(&self) -> Option<SocketAddr> {
        self.peer
    }

    fn try_read(&self, buf: &mut [u8], peek: bool) -> Result<usize, Errno> {
        self.inner.try_read(buf, peek)
    }

    fn try_write(&self, data: &[u8]) -> Result<usize, Errno> {
        self.inner.try_write(data)
    }

    fn shutdown(&self, read: bool, write: bool) -> Result<(), Errno> {
        self.inner.shutdown(read, write)
    }

    fn set_nodelay(&self, nodelay: bool) {
        self.inner.set_nodelay(nodelay);
    }

    fn set_linger_zero(&self, abort: bool) {
        self.inner.set_linger_zero(abort);
    }

    fn take_error(&self) -> Option<Errno> {
        self.inner.take_error()
    }

    fn ready(&self, interest: HostInterest) -> HostFuture<'_, Result<HostReady, Errno>> {
        self.inner.ready(interest)
    }
}

/// A datagram socket at an address of the host the OS's own configuration publishes. It
/// talks to the outside only: what it sends to the subnet is lost, and nothing outside is
/// taken for a member.
struct PublishedUdp {
    inner: Arc<dyn HostUdpSocket>,
    switch: Arc<Switch>,
}

impl HostUdpSocket for PublishedUdp {
    fn local_addr(&self) -> Option<SocketAddr> {
        self.inner.local_addr()
    }

    fn try_recv_from(&self, buf: &mut [u8], peek: bool) -> Result<(usize, SocketAddr), Errno> {
        loop {
            let (n, from) = self.inner.try_recv_from(buf, peek)?;
            if self.switch.subnet().inside(from.ip()).is_none() {
                return Ok((n, from));
            }
            if peek {
                let _ = self.inner.try_recv_from(&mut [0_u8; 1], false);
            }
        }
    }

    fn try_send_to(&self, data: &[u8], to: SocketAddr) -> Result<usize, Errno> {
        if self.switch.subnet().inside(to.ip()).is_some() {
            return Ok(data.len());
        }
        self.inner.try_send_to(data, to)
    }

    fn take_error(&self) -> Option<Errno> {
        self.inner.take_error()
    }

    fn set_ttl(&self, ttl: u8) -> Result<(), Errno> {
        self.inner.set_ttl(ttl)
    }

    fn watch_errors(&self) -> Result<(), Errno> {
        self.inner.watch_errors()
    }

    fn try_recv_error(&self) -> Result<IcmpError, Errno> {
        icmp::from_outside(self.switch.subnet(), || self.inner.try_recv_error())
    }

    fn ready(&self, interest: HostInterest) -> HostFuture<'_, Result<HostReady, Errno>> {
        self.inner.ready(interest)
    }
}
