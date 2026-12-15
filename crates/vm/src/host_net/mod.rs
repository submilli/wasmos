//! The host's network as a capability: [`TokioHostNet`], the sockets of the host behind an
//! OS's [`HostNet`] (`docs/arch.md` §5.4, §12.6).
//!
//! `wasmos-kernel` opens no socket. It decides from the OS's `NetPolicy` whether a
//! destination may be reached at all, and asks its `HostNet` for the socket only then. This
//! module is the host's answer: non-blocking sockets on the Host's Tokio runtime (TCP, UDP and
//! ICMP echo, `echo.rs`), read and written in place, with readiness reported through Tokio's
//! reactor. It also answers the one question about the network only the host can: whether an
//! address is the host's own (`local.rs`).
//!
//! Nothing here decides what a guest may reach. An embedder that wants to see or change
//! what leaves an OS wraps this in a `HostNet` of its own.

#![forbid(unsafe_code)]

#[cfg(unix)]
mod echo;
mod errno;
mod icmp_err;
mod local;
mod tcp;
mod udp;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use tokio::net::{TcpSocket, TcpStream};
use wasmos_abi::Errno;
use wasmos_kernel::net::{ConnectTcpFuture, HostEchoSocket, HostNet, HostTcpListener, HostTcpStream, HostUdpSocket};

use self::errno::io_errno;
use self::local::HostAddrs;
use self::tcp::{TokioTcpListener, TokioTcpStream};
use self::udp::TokioUdpSocket;

/// The host's network: real sockets, made on the Tokio runtime the caller is in. An OS has
/// one of its own by default (`OsConfig::host_net`).
#[derive(Default)]
pub struct TokioHostNet {
    host_addrs: HostAddrs,
}

impl TokioHostNet {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

/// A socket is registered with the reactor of the runtime it is made in. Outside one there is
/// no network.
fn in_runtime() -> Result<(), Errno> {
    tokio::runtime::Handle::try_current().map(|_| ()).map_err(|_| Errno::Enetdown)
}

impl HostNet for TokioHostNet {
    fn connect_tcp(&self, to: SocketAddr) -> Result<ConnectTcpFuture, Errno> {
        Ok(Box::pin(async move {
            let stream = TcpStream::connect(to).await.map_err(|e| io_errno(&e))?;
            let stream: Arc<dyn HostTcpStream> = Arc::new(TokioTcpStream::new(stream)?);
            Ok(stream)
        }))
    }

    fn listen_tcp(&self, at: SocketAddr, backlog: u32) -> Result<Arc<dyn HostTcpListener>, Errno> {
        in_runtime()?;
        let socket = match at {
            SocketAddr::V4(_) => TcpSocket::new_v4(),
            SocketAddr::V6(_) => TcpSocket::new_v6(),
        }
        .map_err(|e| io_errno(&e))?;
        // As `std` and Tokio bind a listener: a port in `TIME_WAIT` can be taken again. On
        // Windows the option means something else, taking a port that is in use.
        #[cfg(not(windows))]
        socket.set_reuseaddr(true).map_err(|e| io_errno(&e))?;
        socket.bind(at).map_err(|e| io_errno(&e))?;
        let listener = socket.listen(backlog.max(1)).map_err(|e| io_errno(&e))?;
        Ok(Arc::new(TokioTcpListener::new(listener)))
    }

    fn bind_udp(&self, at: SocketAddr) -> Result<Arc<dyn HostUdpSocket>, Errno> {
        in_runtime()?;
        let socket = std::net::UdpSocket::bind(at).map_err(|e| io_errno(&e))?;
        Ok(Arc::new(TokioUdpSocket::new(socket)?))
    }

    #[cfg(unix)]
    fn open_echo(&self, ipv6: bool) -> Result<Arc<dyn HostEchoSocket>, Errno> {
        in_runtime()?;
        Ok(Arc::new(echo::TokioEchoSocket::open(ipv6)?))
    }

    #[cfg(not(unix))]
    fn open_echo(&self, _ipv6: bool) -> Result<Arc<dyn HostEchoSocket>, Errno> {
        Err(Errno::Eopnotsupp)
    }

    fn is_host_address(&self, ip: IpAddr) -> bool {
        self.host_addrs.contains(ip)
    }
}

#[cfg(all(test, unix))]
mod icmp_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod wake_tests;
