//! What `NETLINK_ROUTE` says about an OS's link to a network: the interface, its address and
//! the two routes through it (`link.rs`; `docs/arch.md` §12.6).

#![forbid(unsafe_code)]

use wasmos_abi::linux::AF_INET;

use super::link::{LINK_INDEX, LINK_MTU, LINK_NAME, NetLink};
use super::netlink::{finish_nlmsg, push_rtattr};

const RTM_NEWLINK: u16 = 16;
const RTM_NEWADDR: u16 = 20;
const RTM_NEWROUTE: u16 = 24;

const ARPHRD_ETHER: u16 = 1;
/// `IFF_UP | IFF_BROADCAST | IFF_RUNNING | IFF_MULTICAST | IFF_LOWER_UP`.
const IFF_LINK_FLAGS: u32 = 0x0001_1043;

const IFLA_ADDRESS: u16 = 1;
const IFLA_BROADCAST: u16 = 2;
const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_QDISC: u16 = 6;
const IFLA_TXQLEN: u16 = 13;

const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFA_LABEL: u16 = 3;
const IFA_BROADCAST: u16 = 4;
const IFA_F_PERMANENT: u8 = 0x80;

const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_PREFSRC: u16 = 7;
const RTA_TABLE: u16 = 15;
const RT_TABLE_MAIN: u8 = 254;
const RTPROT_KERNEL: u8 = 2;
const RTPROT_BOOT: u8 = 3;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RT_SCOPE_LINK: u8 = 253;
const RTN_UNICAST: u8 = 1;

fn name_z() -> Vec<u8> {
    let mut name = LINK_NAME.as_bytes().to_vec();
    name.push(0);
    name
}

fn af_inet() -> u8 {
    u8::try_from(AF_INET).unwrap_or(2)
}

/// `RTM_NEWLINK` for the interface.
pub(super) fn newlink(link: &NetLink, flags: u16, seq: u32, pid: u32) -> Vec<u8> {
    let mut body = Vec::with_capacity(72);
    body.push(0); // ifi_family = AF_UNSPEC
    body.push(0); // __ifi_pad
    body.extend_from_slice(&ARPHRD_ETHER.to_le_bytes());
    body.extend_from_slice(&LINK_INDEX.to_le_bytes());
    body.extend_from_slice(&IFF_LINK_FLAGS.to_le_bytes());
    body.extend_from_slice(&0_u32.to_le_bytes()); // ifi_change
    push_rtattr(&mut body, IFLA_IFNAME, &name_z());
    push_rtattr(&mut body, IFLA_MTU, &LINK_MTU.to_le_bytes());
    push_rtattr(&mut body, IFLA_QDISC, b"noqueue\0");
    push_rtattr(&mut body, IFLA_TXQLEN, &1000_u32.to_le_bytes());
    push_rtattr(&mut body, IFLA_ADDRESS, &link.mac());
    push_rtattr(&mut body, IFLA_BROADCAST, &[0xff_u8; 6]);
    finish_nlmsg(RTM_NEWLINK, flags, seq, pid, &body)
}

/// `RTM_NEWADDR` for the OS's address on the network.
pub(super) fn newaddr(link: &NetLink, flags: u16, seq: u32, pid: u32) -> Vec<u8> {
    let mut body = Vec::with_capacity(48);
    body.push(af_inet());
    body.push(link.prefix());
    body.push(IFA_F_PERMANENT);
    body.push(RT_SCOPE_UNIVERSE);
    body.extend_from_slice(&LINK_INDEX.to_le_bytes());
    push_rtattr(&mut body, IFA_ADDRESS, &link.addr().octets());
    push_rtattr(&mut body, IFA_LOCAL, &link.addr().octets());
    push_rtattr(&mut body, IFA_BROADCAST, &link.broadcast().octets());
    push_rtattr(&mut body, IFA_LABEL, &name_z());
    finish_nlmsg(RTM_NEWADDR, flags, seq, pid, &body)
}

/// One `RTM_NEWROUTE` of the main table, out of the interface.
fn newroute(dst_len: u8, protocol: u8, scope: u8, attrs: &[(u16, [u8; 4])], (flags, seq, pid): (u16, u32, u32)) -> Vec<u8> {
    let mut body = Vec::with_capacity(52);
    body.push(af_inet());
    body.push(dst_len);
    body.push(0); // rtm_src_len
    body.push(0); // rtm_tos
    body.push(RT_TABLE_MAIN);
    body.push(protocol);
    body.push(scope);
    body.push(RTN_UNICAST);
    body.extend_from_slice(&0_u32.to_le_bytes()); // rtm_flags
    push_rtattr(&mut body, RTA_TABLE, &u32::from(RT_TABLE_MAIN).to_le_bytes());
    for (rta, value) in attrs {
        push_rtattr(&mut body, *rta, value);
    }
    push_rtattr(&mut body, RTA_OIF, &LINK_INDEX.to_le_bytes());
    finish_nlmsg(RTM_NEWROUTE, flags, seq, pid, &body)
}

/// The routes of an OS on a network: everything through the gateway, and the subnet itself
/// on the link.
pub(super) fn routes(link: &NetLink, flags: u16, seq: u32, pid: u32) -> [Vec<u8>; 2] {
    let default = [(RTA_GATEWAY, link.gateway().octets())];
    let subnet = [(RTA_DST, link.network().octets()), (RTA_PREFSRC, link.addr().octets())];
    [
        newroute(0, RTPROT_BOOT, RT_SCOPE_UNIVERSE, &default, (flags, seq, pid)),
        newroute(link.prefix(), RTPROT_KERNEL, RT_SCOPE_LINK, &subnet, (flags, seq, pid)),
    ]
}
