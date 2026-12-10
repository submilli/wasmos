//! The network of `wasmos run`: `--network`, `--net-allow`, `--net-deny`, `-p` and `--dns` as
//! the OS's [`NetworkConfig`] (`docs/arch.md` §12.6).

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use wasmos_vm::{
    HostNet, NetDirection, NetNamespace, NetPolicy, NetProto, NetRule, NetworkConfig, PortMapping,
};

use crate::args::RunArgs;

/// The name servers used when the host's are none the guest may reach.
const PUBLIC_DNS: [IpAddr; 2] = [IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))];

/// The policy of `--network <mode>` with the rules of the command line before it: every
/// `--net-deny`, then every `--net-allow`, then what the mode itself gives.
///
/// - `bridge` (the default): every destination outside this host ([`NetPolicy::external`]).
/// - `none`: nothing.
/// - `host`: everything, in the host's own namespace.
fn namespace_and_policy(
    mode: &str,
    allow: &[String],
    deny: &[String],
) -> Result<(NetNamespace, NetPolicy), String> {
    let (namespace, of_mode) = match mode {
        "bridge" | "default" => (NetNamespace::Own, NetPolicy::external()),
        "none" | "isolated" => (NetNamespace::Own, NetPolicy::deny_all()),
        "host" => (NetNamespace::Host, NetPolicy::allow_all()),
        other => {
            return Err(format!(
                "unsupported --network mode `{other}` (expected `bridge`, `host`, or `none`)"
            ))
        }
    };
    let mut rules = Vec::with_capacity(allow.len().saturating_add(deny.len()));
    for spec in deny {
        rules.push(NetRule::parse(spec, false)?);
    }
    for spec in allow {
        rules.push(NetRule::parse(spec, true)?);
    }
    Ok((namespace, NetPolicy::new(rules).then(of_mode)))
}

/// The name servers of the host's `/etc/resolv.conf`.
fn host_name_servers() -> Vec<IpAddr> {
    let Ok(text) = fs::read_to_string("/etc/resolv.conf") else {
        return Vec::new();
    };
    text.lines()
        .filter_map(|line| line.trim().strip_prefix("nameserver"))
        .filter_map(|rest| rest.split_whitespace().next())
        .filter_map(|tok| tok.parse::<IpAddr>().ok())
        .collect()
}

/// The name servers the guest is given: `--dns` as written, or else the host's own that the
/// policy lets the guest reach (a resolver on the host's loopback is not one, outside
/// `--network host`), or else public ones.
fn name_servers(
    explicit: &[String],
    discovered: Vec<IpAddr>,
    policy: &NetPolicy,
    host_net: &dyn HostNet,
) -> Result<Vec<IpAddr>, String> {
    if !explicit.is_empty() {
        return explicit
            .iter()
            .map(|d| d.parse::<IpAddr>().map_err(|_| format!("invalid --dns IP `{d}`")))
            .collect();
    }
    if !policy.has_outbound() {
        return Ok(Vec::new());
    }
    let reachable = |ip: &IpAddr| {
        policy.allows(NetDirection::Outbound, NetProto::Udp, SocketAddr::new(*ip, 53), host_net)
    };
    let mut servers: Vec<IpAddr> = discovered.into_iter().filter(reachable).collect();
    if servers.is_empty() {
        servers.extend(PUBLIC_DNS);
    }
    Ok(servers)
}

/// The network `args` ask for. `host_net` is asked which addresses are the host's own.
pub(crate) fn network_config(args: &RunArgs, host_net: &dyn HostNet) -> Result<NetworkConfig, String> {
    let (namespace, policy) = namespace_and_policy(&args.network, &args.net_allow, &args.net_deny)?;
    let mut published_ports = Vec::with_capacity(args.publish.len());
    for p in &args.publish {
        published_ports.push(PortMapping::parse(p)?);
    }
    let dns_servers = name_servers(&args.dns, host_name_servers(), &policy, host_net)?;
    Ok(NetworkConfig { namespace, policy, published_ports, dns_servers })
}

#[cfg(test)]
#[path = "network_tests.rs"]
mod tests;
