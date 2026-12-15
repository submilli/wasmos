//! What of the host's network an OS may reach: [`NetPolicy`] (`docs/arch.md` §12.6).
//!
//! A policy is a list of rules, read from the first to the last. The first rule that matches a
//! socket operation decides it, and an operation no rule matches is refused: a policy with no
//! rules, [`NetPolicy::deny_all`], is the default. The kernel asks before every operation
//! that would reach the host, with the address the operation is about to use, so there is no
//! name to resolve between the check and the use.
//!
//! An outbound operation (`connect`, a datagram sent) is matched by its destination. An
//! inbound one (`listen` or `bind` on an address of the host, in the host's namespace) is
//! matched by the host address and port it asks for. Loopback and Unix sockets inside the OS
//! never get here: they do not reach the host.

#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::host_net::HostNet;

/// Which way a socket operation goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetDirection {
    /// The guest reaches out: a TCP `connect`, a datagram sent.
    Outbound,
    /// The guest waits on an address of the host: a TCP `listen`, a UDP `bind`.
    Inbound,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetProto {
    Tcp,
    Udp,
    /// ICMP echo (`ping`), over IPv4 or IPv6. It has no ports: a rule about some ports only
    /// is not about it.
    Icmp,
}

/// A block of addresses: an address and how many of its leading bits count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpNet {
    addr: IpAddr,
    prefix: u8,
}

fn bits_of(ip: IpAddr) -> (u128, u8) {
    match ip {
        IpAddr::V4(v4) => (u128::from(u32::from(v4)), 32),
        IpAddr::V6(v6) => (u128::from(v6), 128),
    }
}

/// The `prefix` leading bits of an address `width` bits wide.
fn prefix_mask(width: u8, prefix: u8) -> u128 {
    let rest = u32::from(width.saturating_sub(prefix));
    let all = if width == 32 { u128::from(u32::MAX) } else { u128::MAX };
    all.checked_shr(rest).and_then(|v| v.checked_shl(rest)).unwrap_or(0)
}

impl IpNet {
    /// The block of `prefix` leading bits around `addr`; `None` when the address has fewer
    /// bits than that. Bits of `addr` after the prefix are dropped.
    #[must_use]
    pub fn new(addr: IpAddr, prefix: u8) -> Option<Self> {
        let (bits, width) = bits_of(addr);
        if prefix > width {
            return None;
        }
        let masked = bits & prefix_mask(width, prefix);
        let addr = match addr {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::from(u32::try_from(masked).ok()?)),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::from(masked)),
        };
        Some(Self { addr, prefix })
    }

    /// The block that is `addr` alone.
    #[must_use]
    pub const fn single(addr: IpAddr) -> Self {
        let prefix = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        Self { addr, prefix }
    }

    #[must_use]
    pub const fn addr(&self) -> IpAddr {
        self.addr
    }

    #[must_use]
    pub const fn prefix(&self) -> u8 {
        self.prefix
    }

    /// Whether `ip` is in the block. An IPv4 block holds no IPv6 address and the reverse;
    /// [`NetPolicy::allows`] turns an IPv4-mapped IPv6 address into its IPv4 one first.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        let (net, width) = bits_of(self.addr);
        let (bits, ip_width) = bits_of(ip);
        width == ip_width && bits & prefix_mask(width, self.prefix) == net
    }
}

/// The addresses a rule is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetTarget {
    /// Every address.
    Any,
    /// The addresses of one block.
    Net(IpNet),
    /// The host itself: its loopback, the unspecified address (a connection to `0.0.0.0` ends
    /// at the machine it was made on), and every address assigned to one of its interfaces,
    /// which is asked of [`HostNet::is_host_address`] when a rule needs to know.
    ///
    /// A multicast or broadcast address is not one of them, though the host receives what is
    /// sent there: allowing the host must not allow its whole link. [`NetPolicy::external`]
    /// refuses those by block; a policy written by hand that refuses the host should too.
    Host,
}

/// One rule of a [`NetPolicy`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetRule {
    /// Whether an operation the rule matches is allowed or refused.
    pub allow: bool,
    pub direction: NetDirection,
    /// The protocol the rule is about; `None` is every one.
    pub proto: Option<NetProto>,
    pub target: NetTarget,
    /// The ports the rule is about, first and last.
    pub ports: (u16, u16),
}

impl NetRule {
    /// Allows outbound traffic of every protocol to every port of `target`.
    #[must_use]
    pub const fn allow(target: NetTarget) -> Self {
        Self { allow: true, direction: NetDirection::Outbound, proto: None, target, ports: (0, u16::MAX) }
    }

    /// Refuses outbound traffic of every protocol to every port of `target`.
    #[must_use]
    pub const fn deny(target: NetTarget) -> Self {
        Self { allow: false, ..Self::allow(target) }
    }

    /// The same rule for sockets that wait on an address of the host.
    #[must_use]
    pub const fn inbound(self) -> Self {
        Self { direction: NetDirection::Inbound, ..self }
    }

    /// The same rule for one protocol.
    #[must_use]
    pub const fn proto(self, proto: NetProto) -> Self {
        Self { proto: Some(proto), ..self }
    }

    /// The same rule for the ports `first..=last`.
    #[must_use]
    pub const fn ports(self, first: u16, last: u16) -> Self {
        Self { ports: (first, last), ..self }
    }

    fn is_about(&self, direction: NetDirection, proto: NetProto, port: u16) -> bool {
        let ports = if proto == NetProto::Icmp {
            self.ports == (0, u16::MAX)
        } else {
            (self.ports.0..=self.ports.1).contains(&port)
        };
        self.direction == direction && self.proto.is_none_or(|p| p == proto) && ports
    }
}

/// Whether `ip` is the host's without asking it: loopback or unspecified.
fn is_host_scoped(ip: IpAddr) -> bool {
    ip.is_loopback() || ip.is_unspecified()
}

/// The rules that decide which of the host's network an OS reaches, first match first,
/// nothing allowed that no rule allows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetPolicy {
    rules: Vec<NetRule>,
}

impl NetPolicy {
    /// Nothing of the host's network: the default.
    #[must_use]
    pub const fn deny_all() -> Self {
        Self { rules: Vec::new() }
    }

    /// Everything, the host itself included, both ways.
    #[must_use]
    pub fn allow_all() -> Self {
        Self::new(vec![NetRule::allow(NetTarget::Any), NetRule::allow(NetTarget::Any).inbound()])
    }

    /// Every destination outside this host: outbound traffic to any address but the host's
    /// own, link-local ones (`169.254.0.0/16`, `fe80::/10`: what is only on the host's link,
    /// a cloud's metadata service among it), and multicast and broadcast, which the host
    /// itself receives. Nothing inbound.
    #[must_use]
    pub fn external() -> Self {
        let blocks: [(IpAddr, u8); 5] = [
            (IpAddr::V4(Ipv4Addr::new(169, 254, 0, 0)), 16),
            (IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0)), 10),
            (IpAddr::V4(Ipv4Addr::new(224, 0, 0, 0)), 4),
            (IpAddr::V6(Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0)), 8),
            (IpAddr::V4(Ipv4Addr::BROADCAST), 32),
        ];
        let mut rules: Vec<NetRule> = blocks
            .into_iter()
            .filter_map(|(addr, prefix)| IpNet::new(addr, prefix))
            .map(|net| NetRule::deny(NetTarget::Net(net)))
            .collect();
        rules.push(NetRule::deny(NetTarget::Host));
        rules.push(NetRule::allow(NetTarget::Any));
        Self { rules }
    }

    /// The policy made of `rules`, the first of which is asked first.
    #[must_use]
    pub const fn new(rules: Vec<NetRule>) -> Self {
        Self { rules }
    }

    /// This policy with the rules of `rest` after its own: `rest` decides what no rule here
    /// does.
    #[must_use]
    pub fn then(mut self, rest: Self) -> Self {
        self.rules.extend(rest.rules);
        self
    }

    #[must_use]
    pub fn rules(&self) -> &[NetRule] {
        &self.rules
    }

    /// Whether any rule allows outbound traffic, so the OS has a use for name servers.
    #[must_use]
    pub fn has_outbound(&self) -> bool {
        self.rules.iter().any(|r| r.allow && r.direction == NetDirection::Outbound)
    }

    /// Whether the operation may go ahead: `addr` is the destination of an outbound one and
    /// the host address asked for by an inbound one; the port of an ICMP one is not looked at. `host` is asked whether the address is
    /// the host's own only if a [`NetTarget::Host`] rule is reached, and once.
    #[must_use]
    pub fn allows(&self, direction: NetDirection, proto: NetProto, addr: SocketAddr, host: &dyn HostNet) -> bool {
        // `::ffff:a.b.c.d` on a dual-stack socket is the IPv4 address `a.b.c.d` on the wire.
        let ip = addr.ip().to_canonical();
        let mut is_host = None;
        for rule in &self.rules {
            if !rule.is_about(direction, proto, addr.port()) {
                continue;
            }
            let hit = match rule.target {
                NetTarget::Any => true,
                NetTarget::Net(net) => net.contains(ip),
                NetTarget::Host => {
                    *is_host.get_or_insert_with(|| is_host_scoped(ip) || host.is_host_address(ip))
                }
            };
            if hit {
                return rule.allow;
            }
        }
        false
    }
}
