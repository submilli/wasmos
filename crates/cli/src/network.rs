//! The network of `wasmos run`: `--network`, `--net-allow`, `--net-deny`, `-p` and `--dns` as
//! the OS's [`NetworkConfig`] and, for `bridge`, a virtual network the OS is the one member
//! of (`docs/arch.md` §12.6, §12.8).

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use wasmos_vm::{
    Attachment, Host, HostNet, NetDirection, NetNamespace, NetPolicy, NetProto, NetRule, NetworkConfig,
    NetworkSpec, PortMapping,
};

use crate::args::RunArgs;

/// The name servers used when the host's are none the guest may reach.
const PUBLIC_DNS: [IpAddr; 2] = [IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))];

/// The policy of `--network <mode>` with the rules of the command line before it: every
/// `--net-deny`, then every `--net-allow`, then what the mode itself gives.
///
/// - `bridge` (the default): every destination outside this host ([`NetPolicy::external`]),
///   from a network of the OS's own behind a gateway.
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

/// The network `wasmos run` gives its OS.
pub(crate) struct RunNetwork {
    /// The OS's own part: its namespace, its policy and, outside `bridge`, its name servers
    /// and published ports.
    pub(crate) config: NetworkConfig,
    /// `bridge`: the network the OS is the one member of.
    bridge: Option<Bridge>,
}

/// What the gateway of a `bridge` network is given.
struct Bridge {
    /// The resolvers it relays name queries to.
    dns: Vec<IpAddr>,
    /// The TCP ports it publishes. A UDP port stays with the OS, which publishes it itself.
    publish: Vec<PortMapping>,
}

/// The network `args` ask for. `host_net` is asked which addresses are the host's own.
pub(crate) fn network_config(args: &RunArgs, host_net: &dyn HostNet) -> Result<RunNetwork, String> {
    let (namespace, policy) = namespace_and_policy(&args.network, &args.net_allow, &args.net_deny)?;
    let mut published_ports = Vec::with_capacity(args.publish.len());
    for p in &args.publish {
        published_ports.push(PortMapping::parse(p)?);
    }
    let dns_servers = name_servers(&args.dns, host_name_servers(), &policy, host_net)?;
    if !matches!(args.network.as_str(), "bridge" | "default") {
        let config = NetworkConfig { namespace, policy, published_ports, dns_servers, link: None };
        return Ok(RunNetwork { config, bridge: None });
    }
    let (udp, publish) = published_ports.into_iter().partition(|p| p.udp);
    let config = NetworkConfig { namespace, policy, published_ports: udp, dns_servers: Vec::new(), link: None };
    Ok(RunNetwork { config, bridge: Some(Bridge { dns: dns_servers, publish }) })
}

impl RunNetwork {
    /// Creates the network of `bridge` on `host`, with `host_net` behind its gateway, and
    /// publishes its ports. Returns the place of the OS called `name` on it; `None` in the
    /// other modes, where the OS is on no network.
    pub(crate) fn attach(
        &mut self,
        host: &Arc<Host>,
        host_net: Arc<dyn HostNet>,
        name: &str,
    ) -> Result<Option<Attachment>, String> {
        let Some(bridge) = self.bridge.take() else { return Ok(None) };
        let spec = NetworkSpec { dns: bridge.dns, host_net, ..NetworkSpec::default() };
        let network = host.create_network(spec).map_err(|e| e.to_string())?;
        for p in bridge.publish {
            let at = SocketAddr::new(p.host_ip, p.host_port);
            network
                .publish(at, name, p.guest_port)
                .map_err(|errno| format!("cannot publish port {} at {at}: {errno:?}", p.guest_port))?;
        }
        Ok(Some(Attachment::new(&network, name)))
    }
}

#[cfg(test)]
#[path = "network_tests.rs"]
mod tests;
