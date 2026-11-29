//! Network isolation configuration, `-p` port-publish specifications, Linux `sockaddr`
//! and `sockopt` binary encoding/decoding, and OS `io::Error` -> [`Errno`] translation.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use wasmos_abi::linux::{
    AF_INET, AF_INET6, AF_UNIX, IPPROTO_IPV6, IPPROTO_TCP, IPV6_V6ONLY, SOCK_CLOEXEC, SOCK_DGRAM,
    SOCK_NONBLOCK, SOCK_SEQPACKET, SOCK_STREAM, SOL_SOCKET, SO_ACCEPTCONN, SO_DOMAIN, SO_PEERCRED,
    SO_PROTOCOL, SO_RCVBUF, SO_REUSEADDR, SO_REUSEPORT, SO_SNDBUF, SO_TYPE, TCP_FASTOPEN,
    TCP_FASTOPEN_CONNECT, TCP_NODELAY,
};
use wasmos_abi::Errno;

use crate::vfs::normalize_lexical;

/// Container network isolation mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NetworkMode {
    /// Default for library embeds: in-Store `AF_UNIX` and `127.0.0.1` / `::1` loopback only;
    /// external `AF_INET` / `AF_INET6` returns `EACCES`.
    #[default]
    Isolated,
    /// CLI `--network none`: identical to `Isolated` (`AF_UNIX` + in-Store loopback only).
    None,
    /// CLI default `--network bridge`: in-Store `AF_UNIX` + loopback, outbound host TCP/UDP,
    /// and explicit `-p host_port:guest_port` inbound port forwarding.
    Bridge,
    /// CLI `--network host`: guest `AF_INET`/`AF_INET6` sockets bind and connect directly on host.
    Host,
}

impl NetworkMode {
    #[must_use]
    pub const fn allows_external(self) -> bool {
        matches!(self, Self::Bridge | Self::Host)
    }
}

/// Published port rule (`-p [host_ip:]host_port:guest_port[/tcp|udp]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortMapping {
    pub host_ip: IpAddr,
    pub host_port: u16,
    pub guest_port: u16,
    pub udp: bool,
}

impl PortMapping {
    pub fn parse(spec: &str) -> Result<Self, String> {
        let (addr_part, udp) = if let Some(s) = spec.strip_suffix("/udp") {
            (s, true)
        } else if let Some(s) = spec.strip_suffix("/tcp") {
            (s, false)
        } else {
            (spec, false)
        };
        let parts: Vec<&str> = addr_part.split(':').collect();
        match parts.as_slice() {
            [hp, gp] => {
                let host_port = hp
                    .parse::<u16>()
                    .map_err(|_| format!("invalid host port in -p {spec}"))?;
                let guest_port = gp
                    .parse::<u16>()
                    .map_err(|_| format!("invalid container port in -p {spec}"))?;
                Ok(Self {
                    host_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    host_port,
                    guest_port,
                    udp,
                })
            }
            [hip, hp, gp] => {
                let host_ip = hip
                    .parse::<IpAddr>()
                    .map_err(|_| format!("invalid host IP in -p {spec}"))?;
                let host_port = hp
                    .parse::<u16>()
                    .map_err(|_| format!("invalid host port in -p {spec}"))?;
                let guest_port = gp
                    .parse::<u16>()
                    .map_err(|_| format!("invalid container port in -p {spec}"))?;
                Ok(Self {
                    host_ip,
                    host_port,
                    guest_port,
                    udp,
                })
            }
            _ => Err(format!(
                "invalid port publish spec '{spec}' (expected [host_ip:]host_port:container_port[/tcp|udp])"
            )),
        }
    }
}

/// Per-VM networking configuration.
#[derive(Clone, Debug, Default)]
pub struct NetworkConfig {
    pub mode: NetworkMode,
    pub published_ports: Vec<PortMapping>,
    pub dns_servers: Vec<IpAddr>,
}

impl NetworkConfig {
    #[must_use]
    pub(super) fn routes_in_store_loopback(&self, sa: SocketAddr) -> bool {
        self.mode != NetworkMode::Host && is_loopback_inet(sa)
    }

    #[must_use]
    pub(super) fn tcp_host_binds(&self, sa: SocketAddr) -> Vec<SocketAddr> {
        let mut out = Vec::new();
        if self.mode == NetworkMode::Host {
            out.push(sa);
        } else if self.mode == NetworkMode::Bridge && !is_loopback_inet(sa) {
            let guest_port = sa.port();
            for pm in &self.published_ports {
                if !pm.udp && pm.guest_port == guest_port {
                    out.push(SocketAddr::new(pm.host_ip, pm.host_port));
                }
            }
        }
        out
    }
}

/// Decoded guest socket address across `AF_UNIX`, `AF_INET`, and `AF_INET6`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum GuestSockAddr {
    UnixUnnamed,
    UnixPath(String),
    UnixAbstract(Vec<u8>),
    Inet(SocketAddr),
}

impl GuestSockAddr {
    pub fn decode(raw: &[u8], cwd: &str) -> Result<Self, Errno> {
        let fam_bytes: [u8; 2] = raw
            .get(0..2)
            .and_then(|s| s.try_into().ok())
            .ok_or(Errno::Einval)?;
        match u16::from_le_bytes(fam_bytes) {
            AF_UNIX => {
                if raw.len() <= 2 {
                    return Ok(Self::UnixUnnamed);
                }
                let sun_path = raw.get(2..).unwrap_or(&[]);
                if sun_path.first() == Some(&0) {
                    let abstract_name = sun_path.get(1..).unwrap_or(&[]);
                    return if abstract_name.is_empty() {
                        Ok(Self::UnixUnnamed)
                    } else {
                        Ok(Self::UnixAbstract(abstract_name.to_vec()))
                    };
                }
                let nul = sun_path
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(sun_path.len());
                let slice = sun_path.get(..nul).unwrap_or(&[]);
                if slice.is_empty() {
                    return Ok(Self::UnixUnnamed);
                }
                let s = String::from_utf8(slice.to_vec()).map_err(|_| Errno::Einval)?;
                let full = if s.starts_with('/') {
                    normalize_lexical(&s)
                } else {
                    normalize_lexical(&format!("{cwd}/{s}"))
                };
                Ok(Self::UnixPath(full))
            }
            AF_INET => {
                if raw.len() < 16 {
                    return Err(Errno::Einval);
                }
                let port = u16::from_be_bytes(
                    raw.get(2..4)
                        .and_then(|s| s.try_into().ok())
                        .ok_or(Errno::Einval)?,
                );
                let ip_octets: [u8; 4] = raw
                    .get(4..8)
                    .and_then(|s| s.try_into().ok())
                    .ok_or(Errno::Einval)?;
                Ok(Self::Inet(SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::from(ip_octets),
                    port,
                ))))
            }
            AF_INET6 => {
                if raw.len() < 28 {
                    return Err(Errno::Einval);
                }
                let port = u16::from_be_bytes(
                    raw.get(2..4)
                        .and_then(|s| s.try_into().ok())
                        .ok_or(Errno::Einval)?,
                );
                let flowinfo = u32::from_le_bytes(
                    raw.get(4..8)
                        .and_then(|s| s.try_into().ok())
                        .ok_or(Errno::Einval)?,
                );
                let ip_octets: [u8; 16] = raw
                    .get(8..24)
                    .and_then(|s| s.try_into().ok())
                    .ok_or(Errno::Einval)?;
                let scope_id = u32::from_le_bytes(
                    raw.get(24..28)
                        .and_then(|s| s.try_into().ok())
                        .ok_or(Errno::Einval)?,
                );
                Ok(Self::Inet(SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::from(ip_octets),
                    port,
                    flowinfo,
                    scope_id,
                ))))
            }
            _ => Err(Errno::Eafnosupport),
        }
    }

    #[must_use]
    pub fn encode_for_family(&self, sock_family: u16) -> Vec<u8> {
        match self {
            Self::UnixUnnamed => AF_UNIX.to_le_bytes().to_vec(),
            Self::UnixPath(p) => {
                let mut out = Vec::with_capacity(2_usize.saturating_add(p.len()).saturating_add(1));
                out.extend_from_slice(&AF_UNIX.to_le_bytes());
                out.extend_from_slice(p.as_bytes());
                out.push(0);
                out
            }
            Self::UnixAbstract(bytes) => {
                let mut out = Vec::with_capacity(3_usize.saturating_add(bytes.len()));
                out.extend_from_slice(&AF_UNIX.to_le_bytes());
                out.push(0);
                out.extend_from_slice(bytes);
                out
            }
            Self::Inet(SocketAddr::V4(v4)) if sock_family == AF_INET6 => {
                let mapped = v4.ip().to_ipv6_mapped();
                let mut out = vec![0_u8; 28];
                if let Some(s) = out.get_mut(0..2) {
                    s.copy_from_slice(&AF_INET6.to_le_bytes());
                }
                if let Some(s) = out.get_mut(2..4) {
                    s.copy_from_slice(&v4.port().to_be_bytes());
                }
                if let Some(s) = out.get_mut(8..24) {
                    s.copy_from_slice(&mapped.octets());
                }
                out
            }
            Self::Inet(SocketAddr::V4(v4)) => {
                let mut out = vec![0_u8; 16];
                if let Some(s) = out.get_mut(0..2) {
                    s.copy_from_slice(&AF_INET.to_le_bytes());
                }
                if let Some(s) = out.get_mut(2..4) {
                    s.copy_from_slice(&v4.port().to_be_bytes());
                }
                if let Some(s) = out.get_mut(4..8) {
                    s.copy_from_slice(&v4.ip().octets());
                }
                out
            }
            Self::Inet(SocketAddr::V6(v6)) => {
                let mut out = vec![0_u8; 28];
                if let Some(s) = out.get_mut(0..2) {
                    s.copy_from_slice(&AF_INET6.to_le_bytes());
                }
                if let Some(s) = out.get_mut(2..4) {
                    s.copy_from_slice(&v6.port().to_be_bytes());
                }
                if let Some(s) = out.get_mut(4..8) {
                    s.copy_from_slice(&v6.flowinfo().to_le_bytes());
                }
                if let Some(s) = out.get_mut(8..24) {
                    s.copy_from_slice(&v6.ip().octets());
                }
                if let Some(s) = out.get_mut(24..28) {
                    s.copy_from_slice(&v6.scope_id().to_le_bytes());
                }
                out
            }
        }
    }

    #[must_use]
    pub(super) fn unspecified_for_domain(domain: u16, port: u16) -> Self {
        match domain {
            AF_UNIX => Self::UnixUnnamed,
            AF_INET6 => Self::Inet(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::UNSPECIFIED,
                port,
                0,
                0,
            ))),
            _ => Self::Inet(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::UNSPECIFIED,
                port,
            ))),
        }
    }
}

pub(super) fn decode_socket_open(
    domain: i32,
    raw_type: i32,
    unix_only: bool,
) -> Result<(u16, i32, bool, bool), Errno> {
    let dom = u16::try_from(domain).map_err(|_| Errno::Eafnosupport)?;
    if unix_only && dom != AF_UNIX {
        return Err(Errno::Eopnotsupp);
    }
    if !matches!(dom, AF_UNIX | AF_INET | AF_INET6) {
        return Err(Errno::Eafnosupport);
    }
    let nonblock = (raw_type & SOCK_NONBLOCK) != 0;
    let cloexec = (raw_type & SOCK_CLOEXEC) != 0;
    let base_type = raw_type & !(SOCK_NONBLOCK | SOCK_CLOEXEC);
    if !matches!(base_type, SOCK_STREAM | SOCK_DGRAM | SOCK_SEQPACKET) {
        return Err(Errno::Eprotonosupport);
    }
    Ok((dom, base_type, nonblock, cloexec))
}

pub(super) fn apply_setsockopt_flags(
    level: i32,
    optname: i32,
    optval: &[u8],
    flags: (&mut bool, &mut bool, &mut bool),
) -> Result<Option<bool>, Errno> {
    let flag = optval
        .get(..4)
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
        .map_or(0, i32::from_le_bytes)
        != 0;
    match (level, optname) {
        (IPPROTO_TCP, TCP_FASTOPEN | TCP_FASTOPEN_CONNECT) => Err(Errno::Enoprotoopt),
        (IPPROTO_TCP, TCP_NODELAY) => {
            *flags.0 = flag;
            Ok(Some(flag))
        }
        (IPPROTO_IPV6, IPV6_V6ONLY) => {
            *flags.1 = flag;
            Ok(None)
        }
        (SOL_SOCKET, SO_REUSEADDR | SO_REUSEPORT) => {
            *flags.2 = flag;
            Ok(None)
        }
        _ => Ok(None),
    }
}

#[must_use]
pub(super) fn encode_getsockopt_val(
    level: i32,
    optname: i32,
    caller_pid: i32,
    meta: (u16, i32, i32, bool, bool, bool, bool),
) -> Vec<u8> {
    let (domain, sock_type, protocol, is_listening, reuse_addr, ipv6_v6only, tcp_nodelay) = meta;
    let val_i32 = |v: i32| v.to_le_bytes().to_vec();
    match (level, optname) {
        (SOL_SOCKET, SO_TYPE) => val_i32(sock_type),
        (SOL_SOCKET, SO_DOMAIN) => val_i32(i32::from(domain)),
        (SOL_SOCKET, SO_PROTOCOL) => val_i32(protocol),
        (SOL_SOCKET, SO_ACCEPTCONN) => val_i32(i32::from(is_listening)),
        (SOL_SOCKET, SO_REUSEADDR) => val_i32(i32::from(reuse_addr)),
        (SOL_SOCKET, SO_SNDBUF | SO_RCVBUF) => val_i32(262_144),
        (SOL_SOCKET, SO_PEERCRED) => {
            let mut ucred = Vec::with_capacity(12);
            ucred.extend_from_slice(&caller_pid.to_le_bytes());
            ucred.extend_from_slice(&0_u32.to_le_bytes());
            ucred.extend_from_slice(&0_u32.to_le_bytes());
            ucred
        }
        (IPPROTO_IPV6, IPV6_V6ONLY) => val_i32(i32::from(ipv6_v6only)),
        (IPPROTO_TCP, TCP_NODELAY) => val_i32(i32::from(tcp_nodelay)),
        _ => val_i32(0),
    }
}

#[must_use]
pub(super) fn normalize_dual_stack_target(addr: SocketAddr, ipv6_v6only: bool) -> SocketAddr {
    if let SocketAddr::V6(v6) = addr {
        if !ipv6_v6only {
            if let Some(v4) = v6.ip().to_ipv4_mapped() {
                return SocketAddr::V4(SocketAddrV4::new(v4, v6.port()));
            }
        }
    }
    addr
}

#[must_use]
pub(super) fn is_loopback_inet(addr: SocketAddr) -> bool {
    match addr.ip() {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

#[must_use]
pub(super) fn io_err_to_errno(err: &io::Error) -> Errno {
    if let Some(raw) = err.raw_os_error() {
        match raw {
            1 => return Errno::Eperm,
            13 => return Errno::Eacces,
            22 => return Errno::Einval,
            32 => return Errno::Epipe,
            35 | 11 => return Errno::Eagain,
            36 | 115 => return Errno::Einprogress,
            47 | 97 => return Errno::Eafnosupport,
            48 | 98 => return Errno::Eaddrinuse,
            49 | 99 => return Errno::Eaddrnotavail,
            50 | 51 | 100 | 101 => return Errno::Enetunreach,
            53 | 103 => return Errno::Econnaborted,
            54 | 104 => return Errno::Econnreset,
            56 | 106 => return Errno::Eisconn,
            57 | 107 => return Errno::Enotconn,
            60 | 110 => return Errno::Etimedout,
            61 | 111 => return Errno::Econnrefused,
            64 | 65 | 112 | 113 => return Errno::Ehostunreach,
            _ => {}
        }
    }
    match err.kind() {
        io::ErrorKind::ConnectionRefused => Errno::Econnrefused,
        io::ErrorKind::ConnectionReset => Errno::Econnreset,
        io::ErrorKind::ConnectionAborted => Errno::Econnaborted,
        io::ErrorKind::NotConnected => Errno::Enotconn,
        io::ErrorKind::AddrInUse => Errno::Eaddrinuse,
        io::ErrorKind::AddrNotAvailable => Errno::Eaddrnotavail,
        io::ErrorKind::BrokenPipe => Errno::Epipe,
        io::ErrorKind::TimedOut => Errno::Etimedout,
        io::ErrorKind::WouldBlock => Errno::Eagain,
        io::ErrorKind::PermissionDenied => Errno::Eacces,
        io::ErrorKind::InvalidInput => Errno::Einval,
        _ => Errno::Eio,
    }
}
