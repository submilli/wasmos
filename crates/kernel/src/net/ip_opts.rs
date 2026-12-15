//! [`IpOpts`]: the IP options of an Internet socket the kernel keeps and acts on: the time to
//! live of what it sends (`IP_TTL`), the IPv6 hop limit (`IPV6_UNICAST_HOPS`), and whether it
//! wants the ICMP errors about what it sent (`IP_RECVERR`, `IPV6_RECVERR`) (`docs/arch.md`
//! §12.6). They are applied to the socket's host socket, now and when it is made.

#![forbid(unsafe_code)]

use wasmos_abi::Errno;
use wasmos_abi::linux::{IP_RECVERR, IP_TTL, IPPROTO_IP, IPPROTO_IPV6, IPV6_RECVERR, IPV6_UNICAST_HOPS};

/// The time to live Linux gives what a socket sends (`net.ipv4.ip_default_ttl`), and the
/// IPv6 hop limit.
pub(super) const DEFAULT_TTL: u8 = 64;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct IpOpts {
    /// `IP_TTL`; `None` for the default.
    ttl: Option<u8>,
    /// `IPV6_UNICAST_HOPS`; `None` for the default.
    hops: Option<u8>,
    /// `IP_RECVERR` or `IPV6_RECVERR`, which are one switch here.
    pub(super) recverr: bool,
}

/// The integer `optval` holds: an `int`, or one byte as Linux takes for `IP_TTL` and
/// `IP_RECVERR` given less.
fn int_of(optval: &[u8]) -> Result<i32, Errno> {
    match optval {
        [a, b, c, d, ..] => Ok(i32::from_le_bytes([*a, *b, *c, *d])),
        [a] => Ok(i32::from(*a)),
        _ => Err(Errno::Einval),
    }
}

impl IpOpts {
    /// The time to live, or the hop limit for IPv6, of what the socket sends.
    pub(super) fn ttl(&self, v6: bool) -> u8 {
        if v6 { self.hops } else { self.ttl }.unwrap_or(DEFAULT_TTL)
    }

    /// Whether the socket's host socket has to keep ICMP errors: the guest asked for them, or
    /// it sets the time to live itself, which is what a trace does.
    pub(super) const fn wants_errors(&self) -> bool {
        self.recverr || self.ttl.is_some() || self.hops.is_some()
    }

    /// `setsockopt` of one of these options: `Ok(false)` for any other.
    pub(super) fn set(&mut self, level: i32, optname: i32, optval: &[u8]) -> Result<bool, Errno> {
        match (level, optname) {
            (IPPROTO_IP, IP_TTL) => {
                self.ttl = match int_of(optval)? {
                    -1 => None,
                    v => Some(u8::try_from(v).ok().filter(|&t| t != 0).ok_or(Errno::Einval)?),
                };
            }
            (IPPROTO_IPV6, IPV6_UNICAST_HOPS) => {
                self.hops = match int_of(optval)? {
                    -1 => None,
                    v => Some(u8::try_from(v).map_err(|_| Errno::Einval)?),
                };
            }
            (IPPROTO_IP, IP_RECVERR) | (IPPROTO_IPV6, IPV6_RECVERR) => self.recverr = int_of(optval)? != 0,
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// `getsockopt` of one of these options; `None` for any other.
    pub(super) fn get(&self, level: i32, optname: i32) -> Option<i32> {
        match (level, optname) {
            (IPPROTO_IP, IP_TTL) => Some(i32::from(self.ttl(false))),
            (IPPROTO_IPV6, IPV6_UNICAST_HOPS) => Some(i32::from(self.ttl(true))),
            (IPPROTO_IP, IP_RECVERR) | (IPPROTO_IPV6, IPV6_RECVERR) => Some(i32::from(self.recverr)),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_are_kept_as_linux_keeps_them() {
        let mut ip = IpOpts::default();
        assert_eq!(ip.get(IPPROTO_IP, IP_TTL), Some(64));
        assert!(!ip.wants_errors());
        assert_eq!(ip.set(IPPROTO_IP, IP_TTL, &5_i32.to_le_bytes()), Ok(true));
        assert_eq!((ip.ttl(false), ip.ttl(true)), (5, 64));
        assert!(ip.wants_errors(), "a socket that sets its time to live is tracing");
        assert_eq!(ip.set(IPPROTO_IP, IP_TTL, &0_i32.to_le_bytes()), Err(Errno::Einval));
        assert_eq!(ip.set(IPPROTO_IP, IP_TTL, &256_i32.to_le_bytes()), Err(Errno::Einval));
        assert_eq!(ip.set(IPPROTO_IP, IP_TTL, &[7]), Ok(true), "one byte is taken as well");
        assert_eq!(ip.set(IPPROTO_IP, IP_TTL, &(-1_i32).to_le_bytes()), Ok(true));
        assert_eq!(ip.get(IPPROTO_IP, IP_TTL), Some(64), "-1 is the default again");
        assert_eq!(ip.set(IPPROTO_IPV6, IPV6_UNICAST_HOPS, &0_i32.to_le_bytes()), Ok(true));
        assert_eq!(ip.get(IPPROTO_IPV6, IPV6_UNICAST_HOPS), Some(0));
        assert_eq!(ip.set(IPPROTO_IPV6, IPV6_RECVERR, &1_i32.to_le_bytes()), Ok(true));
        assert_eq!(ip.get(IPPROTO_IP, IP_RECVERR), Some(1));
        assert_eq!(ip.set(IPPROTO_IP, 99, &[1]), Ok(false));
        assert_eq!(ip.set(IPPROTO_IP, IP_TTL, &[]), Err(Errno::Einval));
    }
}
