//! The addresses of a virtual network: one IPv4 subnet, whose first address is the gateway's.

#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr};

/// An IPv4 subnet of at least four addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Subnet {
    base: u32,
    prefix: u8,
}

impl Subnet {
    /// The subnet `addr` is in with a prefix of `prefix` bits (8 to 30).
    pub(super) fn new(addr: Ipv4Addr, prefix: u8) -> Option<Self> {
        if !(8..=30).contains(&prefix) {
            return None;
        }
        let unmasked = Self { base: 0, prefix };
        Some(Self { base: u32::from(addr) & unmasked.mask(), prefix })
    }

    fn mask(&self) -> u32 {
        let host_bits = 32_u32.saturating_sub(u32::from(self.prefix));
        u32::MAX.checked_shl(host_bits).unwrap_or(0)
    }

    pub(super) const fn prefix(&self) -> u8 {
        self.prefix
    }

    pub(super) fn network(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.base)
    }

    /// The gateway: the first address of the subnet.
    pub(super) fn gateway(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.base | 1)
    }

    fn broadcast(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.base | !self.mask())
    }

    /// `ip` as an address of the subnet, if it is one. An IPv4-mapped IPv6 address is its
    /// IPv4 one.
    pub(super) fn inside(&self, ip: IpAddr) -> Option<Ipv4Addr> {
        match ip.to_canonical() {
            IpAddr::V4(v4) if u32::from(v4) & self.mask() == self.base => Some(v4),
            _ => None,
        }
    }

    /// Whether a member can have `ip`: it is in the subnet and is not the network's address,
    /// the gateway's or the broadcast address.
    pub(super) fn can_hold(&self, ip: Ipv4Addr) -> bool {
        self.inside(IpAddr::V4(ip)).is_some()
            && ip != self.network()
            && ip != self.gateway()
            && ip != self.broadcast()
    }

    /// Every address a member can have, lowest first.
    pub(super) fn member_addresses(&self) -> impl Iterator<Item = Ipv4Addr> + '_ {
        let last = !self.mask();
        (2..last).map(move |n| Ipv4Addr::from(self.base | n))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_subnet_has_a_gateway_and_addresses_for_members() {
        let net = Subnet::new(Ipv4Addr::new(10, 42, 0, 77), 24);
        let Some(net) = net else { return assert!(net.is_some()) };
        assert_eq!(net.network(), Ipv4Addr::new(10, 42, 0, 0));
        assert_eq!(net.gateway(), Ipv4Addr::new(10, 42, 0, 1));
        assert_eq!(net.member_addresses().next(), Some(Ipv4Addr::new(10, 42, 0, 2)));
        assert_eq!(net.member_addresses().last(), Some(Ipv4Addr::new(10, 42, 0, 254)));
        assert_eq!(net.inside("::ffff:10.42.0.9".parse().unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))), Some(Ipv4Addr::new(10, 42, 0, 9)));
        assert_eq!(net.inside(IpAddr::V4(Ipv4Addr::new(10, 42, 1, 9))), None);
        for taken in [[10, 42, 0, 0], [10, 42, 0, 1], [10, 42, 0, 255], [10, 43, 0, 5]] {
            assert!(!net.can_hold(Ipv4Addr::from(taken)), "{taken:?}");
        }
        assert!(net.can_hold(Ipv4Addr::new(10, 42, 0, 254)));

        // The smallest network has room for one member.
        let small = Subnet::new(Ipv4Addr::new(192, 168, 7, 4), 30);
        assert_eq!(small.map(|s| s.member_addresses().collect::<Vec<_>>()), Some(vec![Ipv4Addr::new(192, 168, 7, 6)]));
        assert_eq!(Subnet::new(Ipv4Addr::new(10, 0, 0, 0), 31), None);
        assert_eq!(Subnet::new(Ipv4Addr::new(10, 0, 0, 0), 7), None);
    }
}
