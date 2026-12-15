//! The text form of a [`NetRule`]'s destination, as `wasmos run --net-allow` takes it.
//!
//! ```text
//! DEST[:PORT[-PORT]][/tcp|/udp|/icmp]
//! ```
//!
//! `DEST` is `any`, `host` (this host itself), an address or a block: `10.0.0.5`,
//! `10.0.0.0/8`, `2001:db8::/32`. An IPv6 destination with ports is written in brackets,
//! `[2001:db8::1]:443`. `/icmp` is echo (`ping`), which has no ports.

#![forbid(unsafe_code)]

use std::net::IpAddr;

use super::policy::{IpNet, NetProto, NetRule, NetTarget};

impl IpNet {
    /// Parses `addr` or `addr/prefix`.
    pub fn parse(text: &str) -> Result<Self, String> {
        let (addr_text, prefix_text) = match text.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (text, None),
        };
        let addr = addr_text.parse::<IpAddr>().map_err(|_| format!("invalid address `{addr_text}`"))?;
        let Some(prefix_text) = prefix_text else {
            return Ok(Self::single(addr));
        };
        let prefix = prefix_text.parse::<u8>().map_err(|_| format!("invalid prefix length `{prefix_text}`"))?;
        Self::new(addr, prefix).ok_or_else(|| format!("prefix length {prefix} is too long for `{addr_text}`"))
    }
}

fn parse_target(text: &str) -> Result<NetTarget, String> {
    match text {
        "any" | "*" => Ok(NetTarget::Any),
        "host" => Ok(NetTarget::Host),
        _ => IpNet::parse(text).map(NetTarget::Net),
    }
}

fn parse_ports(text: &str) -> Result<(u16, u16), String> {
    let port = |t: &str| t.parse::<u16>().map_err(|_| format!("invalid port `{t}`"));
    let (first, last) = match text.split_once('-') {
        Some((a, b)) => (port(a)?, port(b)?),
        None => {
            let p = port(text)?;
            (p, p)
        }
    };
    if first > last {
        return Err(format!("port range `{text}` is empty"));
    }
    Ok((first, last))
}

/// Splits `DEST[:PORTS]` into its two parts.
fn split_ports(text: &str) -> Result<(&str, Option<&str>), String> {
    if let Some(bracketed) = text.strip_prefix('[') {
        let (dest, after) = bracketed.split_once(']').ok_or_else(|| format!("missing `]` in `{text}`"))?;
        return match after.strip_prefix(':') {
            Some(ports) => Ok((dest, Some(ports))),
            None if after.is_empty() => Ok((dest, None)),
            None => Err(format!("unexpected `{after}` after `]` in `{text}`")),
        };
    }
    // More than one colon is an IPv6 address without brackets, so without ports.
    if text.matches(':').count() > 1 {
        return Ok((text, None));
    }
    Ok(match text.split_once(':') {
        Some((dest, ports)) => (dest, Some(ports)),
        None => (text, None),
    })
}

impl NetRule {
    /// Parses the destination of an outbound rule that allows (`allow`) or refuses what it
    /// matches.
    pub fn parse(spec: &str, allow: bool) -> Result<Self, String> {
        let (rest, proto) = if let Some(r) = spec.strip_suffix("/tcp") {
            (r, Some(NetProto::Tcp))
        } else if let Some(r) = spec.strip_suffix("/udp") {
            (r, Some(NetProto::Udp))
        } else if let Some(r) = spec.strip_suffix("/icmp") {
            (r, Some(NetProto::Icmp))
        } else {
            (spec, None)
        };
        let fail = |why: String| format!("invalid network rule `{spec}`: {why}");
        let (dest, ports) = split_ports(rest).map_err(fail)?;
        let target = parse_target(dest).map_err(fail)?;
        let mut rule = if allow { Self::allow(target) } else { Self::deny(target) };
        if let Some(ports) = ports {
            if proto == Some(NetProto::Icmp) {
                return Err(fail("ICMP has no ports".to_string()));
            }
            let (first, last) = parse_ports(ports).map_err(fail)?;
            rule = rule.ports(first, last);
        }
        rule.proto = proto;
        Ok(rule)
    }
}
