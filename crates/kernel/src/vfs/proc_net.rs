//! `/proc/net/dev` and `/proc/net/route`: the interfaces and routes of the OS, which are
//! loopback and, for an OS on a network, its link (`docs/arch.md` §12.6, §12.7).

#![forbid(unsafe_code)]

use std::fmt::Write as _;

use crate::net::{LINK_NAME, NetLink};

const DEV_HEADER: &str = "Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n";
const DEV_COUNTERS: &str = "       0       0    0    0    0     0          0         0        0       0    0    0    0     0       0          0";
const ROUTE_HEADER: &str = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n";

/// `RTF_UP`, and `RTF_UP | RTF_GATEWAY`.
const RTF_UP: u16 = 0x1;
const RTF_UP_GATEWAY: u16 = 0x3;

/// An address as `/proc/net/route` prints it: the bytes in network order read as a
/// little-endian number, in hexadecimal.
fn route_hex(ip: std::net::Ipv4Addr) -> String {
    format!("{:08X}", u32::from_le_bytes(ip.octets()))
}

/// `/proc/net/dev`. The kernel counts no traffic: every counter is zero.
pub(super) fn dev(link: Option<&NetLink>) -> Vec<u8> {
    let mut out = String::from(DEV_HEADER);
    let _ = writeln!(out, "{:>6}:{DEV_COUNTERS}", "lo");
    if link.is_some() {
        let _ = writeln!(out, "{LINK_NAME:>6}:{DEV_COUNTERS}");
    }
    out.into_bytes()
}

/// `/proc/net/route`: everything through the gateway, and the subnet on the link.
pub(super) fn route(link: Option<&NetLink>) -> Vec<u8> {
    let mut out = String::from(ROUTE_HEADER);
    if let Some(link) = link {
        let zero = route_hex(std::net::Ipv4Addr::UNSPECIFIED);
        let _ = writeln!(
            out,
            "{LINK_NAME}\t{zero}\t{}\t{RTF_UP_GATEWAY:04X}\t0\t0\t0\t{zero}\t0\t0\t0",
            route_hex(link.gateway())
        );
        let _ = writeln!(
            out,
            "{LINK_NAME}\t{}\t{zero}\t{RTF_UP:04X}\t0\t0\t0\t{}\t0\t0\t0",
            route_hex(link.network()),
            route_hex(link.netmask())
        );
    }
    out.into_bytes()
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn an_os_on_no_network_has_loopback_and_no_route() {
        let text = String::from_utf8_lossy(&dev(None)).into_owned();
        assert!(text.contains("    lo:"));
        assert!(!text.contains(LINK_NAME));
        assert_eq!(route(None), ROUTE_HEADER.as_bytes());
    }

    #[test]
    fn a_link_shows_as_an_interface_with_two_routes() {
        let link = NetLink::new(Ipv4Addr::new(10, 42, 0, 4), 24, Ipv4Addr::new(10, 42, 0, 1));
        let text = String::from_utf8_lossy(&dev(link.as_ref())).into_owned();
        assert!(text.contains("  eth0:"));
        let routes = String::from_utf8_lossy(&route(link.as_ref())).into_owned();
        let lines: Vec<&str> = routes.lines().skip(1).collect();
        assert_eq!(
            lines,
            [
                "eth0\t00000000\t01002A0A\t0003\t0\t0\t0\t00000000\t0\t0\t0",
                "eth0\t00002A0A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0",
            ]
        );
    }
}
