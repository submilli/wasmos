//! The way into a virtual network from outside it: a connection the embedder makes to a
//! member ([`Network::dial`]), and addresses of the host the network publishes a member's
//! port at ([`Network::publish`]). Both arrive at the member from the gateway.

#![forbid(unsafe_code)]

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Weak};

use wasmos_abi::Errno;
use wasmos_kernel::net::{HostInterest, HostTcpListener, HostTcpStream};

use super::Network;
use super::pipe::PipeEnd;
use super::switch::Switch;

/// How many connections to a published address the host holds before the network has
/// taken them.
const PUBLISH_BACKLOG: u32 = 128;

/// How much of a published connection the gateway holds in each direction.
const PUMP_BYTES: usize = 16_384;

/// A connection to a member, from the gateway.
pub struct Connection {
    stream: Arc<dyn HostTcpStream>,
}

impl Connection {
    /// The gateway's address on this connection, which the member sees as its peer.
    #[must_use]
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.stream.local_addr()
    }

    /// The member's address.
    #[must_use]
    pub fn peer_addr(&self) -> Option<SocketAddr> {
        self.stream.peer_addr()
    }

    /// Reads what the member sent into `buf`, waiting for some. `Ok(0)` is the end of what
    /// it sends.
    pub async fn recv(&self, buf: &mut [u8]) -> Result<usize, Errno> {
        loop {
            match self.stream.try_read(buf, false) {
                Err(Errno::Eagain) => drop(self.stream.ready(HostInterest::READ).await?),
                done => return done,
            }
        }
    }

    /// Reads until the member has sent everything it will.
    pub async fn recv_to_end(&self) -> Result<Vec<u8>, Errno> {
        let mut all = Vec::new();
        let mut buf = vec![0_u8; PUMP_BYTES];
        loop {
            let n = self.recv(&mut buf).await?;
            if n == 0 {
                return Ok(all);
            }
            all.extend_from_slice(buf.get(..n).unwrap_or(&[]));
        }
    }

    /// Sends all of `data` to the member, waiting while it has no room.
    pub async fn send_all(&self, data: &[u8]) -> Result<(), Errno> {
        if send_all(self.stream.as_ref(), data).await { Ok(()) } else { Err(Errno::Epipe) }
    }

    /// Ends what this end sends: the member reads the end of the stream.
    pub fn finish(&self) {
        let _ = self.stream.shutdown(false, true);
    }
}

/// Writes all of `data` to `to`; `false` when the connection failed first.
async fn send_all(to: &dyn HostTcpStream, mut data: &[u8]) -> bool {
    while !data.is_empty() {
        match to.try_write(data) {
            Ok(0) => return false,
            Ok(n) => data = data.get(n..).unwrap_or(&[]),
            Err(Errno::Eagain) => {
                if to.ready(HostInterest::WRITE).await.is_err() {
                    return false;
                }
            }
            Err(_) => return false,
        }
    }
    true
}

/// Carries what `from` sends to `to` until `from` has sent everything, and says so to `to`.
/// `false` when the connection failed.
async fn carry(from: &dyn HostTcpStream, to: &dyn HostTcpStream) -> bool {
    let mut buf = vec![0_u8; PUMP_BYTES];
    loop {
        match from.try_read(&mut buf, false) {
            Ok(0) => {
                let _ = to.shutdown(false, true);
                return true;
            }
            Ok(n) => {
                if !send_all(to, buf.get(..n).unwrap_or(&[])).await {
                    return false;
                }
            }
            Err(Errno::Eagain) => {
                if from.ready(HostInterest::READ).await.is_err() {
                    return false;
                }
            }
            Err(_) => return false,
        }
    }
}

/// Joins a connection of the host to one on the network until both directions have ended,
/// or either has failed. Both are closed when it returns. A member that closed its end is
/// sent nothing more: what it had still to send is carried out, and the connection ends.
async fn join_streams(outside: Arc<dyn HostTcpStream>, inside: PipeEnd) {
    let inbound = carry(outside.as_ref(), &inside);
    let outbound = carry(&inside, outside.as_ref());
    tokio::pin!(inbound, outbound);
    let _ended = tokio::select! {
        ok = &mut inbound => ok && outbound.await,
        ok = &mut outbound => ok && tokio::select! {
            ok = &mut inbound => ok,
            () = inside.peer_closed() => false,
        },
    };
}

/// The peer a member sees on a connection `peer` made to a published address: `peer`
/// itself when that is an IPv4 address from beyond this host, the gateway otherwise.
fn seen_peer(switch: &Switch, peer: SocketAddr) -> SocketAddr {
    let ip = peer.ip().to_canonical();
    let beyond = matches!(ip, IpAddr::V4(v4) if !v4.is_loopback() && !v4.is_unspecified())
        && switch.subnet().inside(ip).is_none()
        && !switch.outside().is_host_address(ip);
    if beyond { SocketAddr::new(ip, peer.port()) } else { switch.gateway_source() }
}

/// Accepts at a published address for as long as the network exists. A connection waits
/// in the host's backlog while the member's own is full, so a peer cannot make the network
/// hold more than the member agreed to.
async fn accept_published(listener: Arc<dyn HostTcpListener>, switch: Weak<Switch>, member: String, port: u16) {
    loop {
        let Ok((outside, peer)) = listener.accept().await else { break };
        let target = {
            let Some(switch) = switch.upgrade() else { break };
            switch.listener_of(&member, port).map(|l| (l, seen_peer(&switch, peer)))
        };
        // Nobody listens there now: the connection is closed.
        let Ok((target, from)) = target else { continue };
        let Ok(inside) = target.connect(from, target.budget()).await else { continue };
        tokio::spawn(join_streams(outside, inside));
    }
}

impl Network {
    /// Connects to port `port` of `member` (a name, an alias or an address) as the gateway.
    /// `EHOSTUNREACH` when the network has no such member, `ECONNREFUSED` when it does not
    /// listen there. While the member's backlog is full the connection waits.
    pub async fn dial(&self, member: &str, port: u16) -> Result<Connection, Errno> {
        let listener = self.switch.listener_of(member, port)?;
        let from = self.switch.gateway_source();
        let end = listener.connect(from, listener.budget()).await?;
        Ok(Connection { stream: Arc::new(end) })
    }

    /// Publishes port `port` of `member` at the host address `at`: connections there are
    /// carried to whichever member of that name listens at the port when they arrive, and
    /// closed when none does. Returns the address listened at, which says the port when
    /// `at` asked for any. The address stays published for as long as the network exists.
    pub fn publish(&self, at: SocketAddr, member: &str, port: u16) -> Result<SocketAddr, Errno> {
        // The host's sockets belong to a runtime: the Host's.
        let _in_runtime = self.runtime.enter();
        let listener = self.switch.outside().listen_tcp(at, PUBLISH_BACKLOG)?;
        let bound = listener.local_addr().unwrap_or(at);
        let accepting = accept_published(listener, Arc::downgrade(&self.switch), member.to_string(), port);
        self.switch.keep_task(self.runtime.spawn(accepting).abort_handle());
        Ok(bound)
    }
}
