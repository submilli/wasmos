//! IP protocols and the options of the IP layers (`linux/in.h`, `linux/in6.h`,
//! `linux/errqueue.h`).

pub const IPPROTO_IP: i32 = 0;
pub const IPPROTO_ICMP: i32 = 1;
pub const IPPROTO_TCP: i32 = 6;
pub const IPPROTO_UDP: i32 = 17;
pub const IPPROTO_IPV6: i32 = 41;
pub const IPPROTO_ICMPV6: i32 = 58;

pub const IP_TTL: i32 = 2;
pub const IP_RECVERR: i32 = 11;
pub const IPV6_UNICAST_HOPS: i32 = 16;
pub const IPV6_RECVERR: i32 = 25;
pub const IPV6_V6ONLY: i32 = 26;

/// `ee_origin` of a `sock_extended_err` that reports an ICMP or ICMPv6 message.
pub const SO_EE_ORIGIN_ICMP: u8 = 2;
pub const SO_EE_ORIGIN_ICMP6: u8 = 3;
