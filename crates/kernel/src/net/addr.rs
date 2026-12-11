//! The network configuration of an OS, `-p` port-publish specifications, and Linux `sockaddr`
//! and `sockopt` binary encoding/decoding.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use wasmos_abi::linux::{
    AF_INET, AF_INET6, AF_NETLINK, AF_UNIX, IPPROTO_IPV6, IPPROTO_TCP, IPV6_V6ONLY, SOCK_CLOEXEC,
    SOCK_DGRAM, SOCK_NONBLOCK, SOCK_RAW, SOCK_SEQPACKET, SOCK_STREAM, SOL_SOCKET, SO_ACCEPTCONN,
    SO_DOMAIN, SO_PEERCRED, SO_PROTOCOL, SO_RCVBUF, SO_REUSEADDR, SO_REUSEPORT, SO_SNDBUF, SO_TYPE,
    TCP_FASTOPEN, TCP_FASTOPEN_CONNECT, TCP_NODELAY,
};
use wasmos_abi::Errno;
use wasmos_abi::wire::{SockAddrIn, SockAddrIn6, UCred};

use crate::vfs::normalize_lexical;

use super::policy::NetPolicy;

/// Whose network a guest's `AF_INET` and `AF_INET6` sockets are on (`docs/arch.md` §12.6).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NetNamespace {
    /// The OS has a network of its own. Loopback and the unspecified address are the OS's
    /// and never leave it; a socket reaches the host only for a destination the policy
    /// allows, and is reached from outside only through a published port.
    #[default]
    Own,
    /// The guest's sockets are the host's (`wasmos run --network host`): `bind` takes an
    /// address and port of the host and the host's loopback is the guest's. The policy is
    /// still asked for every `connect`, datagram, `listen` and `bind`.
    Host,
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

/// The network of one OS: whose namespace its sockets are in, what of the host's network
/// they may reach, and where the host listens for it.
///
/// The default is a network of the OS's own that reaches nothing of the host.
#[derive(Clone, Debug, Default)]
pub struct NetworkConfig {
    pub namespace: NetNamespace,
    /// What the guest may reach, and in the host's namespace where it may listen.
    pub policy: NetPolicy,
    /// Host addresses that forward to a port of the guest. Each is a grant of its own: the
    /// policy is not asked about them.
    pub published_ports: Vec<PortMapping>,
    /// Name servers written to `/etc/resolv.conf`. They are destinations like any other, so
    /// the policy has to allow them.
    pub dns_servers: Vec<IpAddr>,
}

impl NetworkConfig {
    /// Whether a connection or datagram to `sa` ends inside the OS: in a namespace of its own
    /// the loopback addresses do, and the unspecified address, which Linux takes for "this
    /// machine".
    #[must_use]
    pub(super) fn stays_in_os(&self, sa: SocketAddr) -> bool {
        self.namespace != NetNamespace::Host && is_own_inet(sa)
    }

    /// The host addresses a guest listener at `sa` listens on, and whether the policy has to
    /// allow each: in the host's namespace `sa` itself, which it does; in the OS's own the
    /// addresses published for `sa`'s port.
    #[must_use]
    pub(super) fn tcp_host_binds(&self, sa: SocketAddr, ipv6_v6only: bool) -> (Vec<SocketAddr>, bool) {
        let mut out = Vec::new();
        if self.namespace == NetNamespace::Host {
            out.push(sa);
            return (out, true);
        }
        if !sa.ip().to_canonical().is_loopback() {
            let guest_port = sa.port();
            for pm in &self.published_ports {
                if !pm.udp && pm.guest_port == guest_port {
                    let family_matches = match (sa.is_ipv6(), pm.host_ip.is_ipv6()) {
                        (false, false) | (true, true) => true,
                        (true, false) => !ipv6_v6only,
                        (false, true) => false,
                    };
                    if family_matches {
                        out.push(SocketAddr::new(pm.host_ip, pm.host_port));
                    }
                }
            }
        }
        (out, false)
    }
}

/// Decoded guest socket address across `AF_UNIX`, `AF_INET`, `AF_INET6`, and `AF_NETLINK`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum GuestSockAddr {
    UnixUnnamed,
    UnixPath(String),
    UnixAbstract(Vec<u8>),
    Inet(SocketAddr),
    Netlink { pid: u32, groups: u32 },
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
                let sin = SockAddrIn::decode(raw).map_err(|_| Errno::Einval)?;
                Ok(Self::Inet(SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::from(sin.addr),
                    sin.port(),
                ))))
            }
            AF_INET6 => {
                let sin6 = SockAddrIn6::decode(raw).map_err(|_| Errno::Einval)?;
                Ok(Self::Inet(SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::from(sin6.addr),
                    sin6.port(),
                    sin6.flowinfo,
                    sin6.scope_id,
                ))))
            }
            AF_NETLINK => {
                let pid = raw
                    .get(4..8)
                    .and_then(|s| <[u8; 4]>::try_from(s).ok())
                    .map(u32::from_le_bytes)
                    .ok_or(Errno::Einval)?;
                let groups = raw
                    .get(8..12)
                    .and_then(|s| <[u8; 4]>::try_from(s).ok())
                    .map(u32::from_le_bytes)
                    .ok_or(Errno::Einval)?;
                Ok(Self::Netlink { pid, groups })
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
                SockAddrIn6 {
                    family: AF_INET6,
                    port_be: v4.port().to_be(),
                    flowinfo: 0,
                    addr: v4.ip().to_ipv6_mapped().octets(),
                    scope_id: 0,
                }
                .encode()
                .to_vec()
            }
            Self::Inet(SocketAddr::V4(v4)) => {
                SockAddrIn::new(v4.port(), v4.ip().octets()).encode().to_vec()
            }
            Self::Inet(SocketAddr::V6(v6)) => SockAddrIn6 {
                family: AF_INET6,
                port_be: v6.port().to_be(),
                flowinfo: v6.flowinfo(),
                addr: v6.ip().octets(),
                scope_id: v6.scope_id(),
            }
            .encode()
            .to_vec(),
            Self::Netlink { pid, groups } => {
                let mut out = Vec::with_capacity(12);
                out.extend_from_slice(&AF_NETLINK.to_le_bytes());
                out.extend_from_slice(&0_u16.to_le_bytes());
                out.extend_from_slice(&pid.to_le_bytes());
                out.extend_from_slice(&groups.to_le_bytes());
                out
            }
        }
    }

    #[must_use]
    pub(super) fn unspecified_for_domain(domain: u16, port: u16) -> Self {
        match domain {
            AF_UNIX => Self::UnixUnnamed,
            AF_NETLINK => Self::Netlink { pid: 0, groups: 0 },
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
    if !matches!(dom, AF_UNIX | AF_INET | AF_INET6 | AF_NETLINK) {
        return Err(Errno::Eafnosupport);
    }
    let nonblock = (raw_type & SOCK_NONBLOCK) != 0;
    let cloexec = (raw_type & SOCK_CLOEXEC) != 0;
    let base_type = raw_type & !(SOCK_NONBLOCK | SOCK_CLOEXEC);
    let valid_type = if dom == AF_NETLINK {
        matches!(base_type, SOCK_RAW | SOCK_DGRAM)
    } else {
        matches!(base_type, SOCK_STREAM | SOCK_DGRAM | SOCK_SEQPACKET)
    };
    if !valid_type {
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
        (SOL_SOCKET, SO_PEERCRED) => UCred {
            pid: caller_pid,
            uid: 0,
            gid: 0,
        }
        .encode()
        .to_vec(),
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

/// Whether `addr` is the machine a socket is on: loopback or unspecified, also as an
/// IPv4-mapped IPv6 address.
#[must_use]
pub(super) fn is_own_inet(addr: SocketAddr) -> bool {
    let ip = addr.ip().to_canonical();
    ip.is_loopback() || ip.is_unspecified()
}
