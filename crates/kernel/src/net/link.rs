//! [`NetLink`]: an OS's place on a virtual network (`docs/arch.md` §12.6).
//!
//! An OS in a namespace of its own can be a member of a network the embedder made: it has an
//! address there, the other members have addresses in the same subnet, and one address is the
//! gateway. To the kernel these are plain values. What answers at the other members'
//! addresses is the OS's [`HostNet`](super::HostNet), which the embedder gave it for that
//! network; the kernel only knows which addresses are its own (they stay inside the OS),
//! which are on the link (membership is the grant, the policy is not asked), and what the
//! guest reads about the interface.

#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// The name of the interface a link shows as.
pub const LINK_NAME: &str = "eth0";
/// Its interface index; loopback is 1.
pub const LINK_INDEX: u32 = 2;
/// Its MTU, as an Ethernet interface has it. Nothing is cut to it: a datagram between members
/// travels whole.
pub const LINK_MTU: u32 = 1500;

/// The address an OS has on a network, the size of the subnet and the gateway's address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetLink {
    addr: Ipv4Addr,
    prefix: u8,
    gateway: Ipv4Addr,
}

fn mask_of(prefix: u8) -> u32 {
    u32::MAX.checked_shl(u32::from(32_u8.saturating_sub(prefix))).unwrap_or(0)
}

impl NetLink {
    /// `None` unless `addr` and `gateway` are two addresses of one subnet of `prefix` bits
    /// that has room for members (`prefix` at most 30), neither the subnet's own address nor
    /// its broadcast address.
    #[must_use]
    pub fn new(addr: Ipv4Addr, prefix: u8, gateway: Ipv4Addr) -> Option<Self> {
        if prefix == 0 || prefix > 30 || addr == gateway {
            return None;
        }
        let link = Self { addr, prefix, gateway };
        let usable = |ip: Ipv4Addr| link.contains_v4(ip) && ip != link.network() && ip != link.broadcast();
        (usable(addr) && usable(gateway)).then_some(link)
    }

    #[must_use]
    pub const fn addr(&self) -> Ipv4Addr {
        self.addr
    }

    #[must_use]
    pub const fn prefix(&self) -> u8 {
        self.prefix
    }

    #[must_use]
    pub const fn gateway(&self) -> Ipv4Addr {
        self.gateway
    }

    #[must_use]
    pub fn netmask(&self) -> Ipv4Addr {
        Ipv4Addr::from(mask_of(self.prefix))
    }

    /// The subnet's own address: its first.
    #[must_use]
    pub fn network(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.addr) & mask_of(self.prefix))
    }

    /// The subnet's broadcast address: its last.
    #[must_use]
    pub fn broadcast(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.addr) | !mask_of(self.prefix))
    }

    /// The interface's hardware address. Nothing is sent to it; it is made from the address
    /// so that two members never show the same one.
    #[must_use]
    pub fn mac(&self) -> [u8; 6] {
        let [a, b, c, d] = self.addr.octets();
        [0x02, 0x42, a, b, c, d]
    }

    fn contains_v4(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & mask_of(self.prefix) == u32::from(self.network())
    }

    /// Whether `ip` is the OS's own address on the network, also written as an IPv4-mapped
    /// IPv6 address.
    #[must_use]
    pub fn is_own(&self, ip: IpAddr) -> bool {
        ip.to_canonical() == IpAddr::V4(self.addr)
    }

    /// Whether `ip` is in the network's subnet: a member's address, the gateway's, or one
    /// nobody has.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip.to_canonical() {
            IpAddr::V4(v4) => self.contains_v4(v4),
            IpAddr::V6(_) => false,
        }
    }

    /// The OS's address with `port`: where it is reached on the network.
    #[must_use]
    pub fn at(&self, port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(self.addr), port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link() -> Option<NetLink> {
        NetLink::new(Ipv4Addr::new(10, 42, 0, 4), 24, Ipv4Addr::new(10, 42, 0, 1))
    }

    #[test]
    fn a_link_knows_its_subnet() {
        let Some(l) = link() else { return assert!(link().is_some()) };
        assert_eq!(l.netmask(), Ipv4Addr::new(255, 255, 255, 0));
        assert_eq!(l.network(), Ipv4Addr::new(10, 42, 0, 0));
        assert_eq!(l.broadcast(), Ipv4Addr::new(10, 42, 0, 255));
        assert_eq!(l.mac(), [0x02, 0x42, 10, 42, 0, 4]);
        assert!(l.is_own("10.42.0.4".parse().unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))));
        assert!(l.is_own("::ffff:10.42.0.4".parse().unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))));
        assert!(!l.is_own(IpAddr::V4(Ipv4Addr::new(10, 42, 0, 5))));
        assert!(l.contains(IpAddr::V4(Ipv4Addr::new(10, 42, 0, 200))));
        assert!(l.contains("::ffff:10.42.0.1".parse().unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))));
        assert!(!l.contains(IpAddr::V4(Ipv4Addr::new(10, 42, 1, 1))));
        assert!(!l.contains("fd00::1".parse().unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))));
    }

    #[test]
    fn a_link_needs_two_usable_addresses_of_one_subnet() {
        let ip = Ipv4Addr::new;
        assert!(NetLink::new(ip(10, 42, 0, 4), 24, ip(10, 42, 0, 4)).is_none(), "the gateway's own");
        assert!(NetLink::new(ip(10, 42, 0, 4), 24, ip(10, 42, 1, 1)).is_none(), "another subnet");
        assert!(NetLink::new(ip(10, 42, 0, 0), 24, ip(10, 42, 0, 1)).is_none(), "the subnet's address");
        assert!(NetLink::new(ip(10, 42, 0, 255), 24, ip(10, 42, 0, 1)).is_none(), "broadcast");
        assert!(NetLink::new(ip(10, 42, 0, 2), 31, ip(10, 42, 0, 3)).is_none(), "no room");
        assert!(NetLink::new(ip(10, 42, 0, 2), 0, ip(10, 42, 0, 1)).is_none());
        assert!(NetLink::new(ip(10, 42, 0, 2), 30, ip(10, 42, 0, 1)).is_some());
    }
}
