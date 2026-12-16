//! Network configuration builder for `wasmos-ffi`, matching `wasmos-daemon` (`None`, `Bridge`,
//! `Host`, and `Named` virtual networks).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use wasmos_daemon::NetModeSpec;
use wasmos_vm::{
    Attachment, Host, HostNet, NetDirection, NetNamespace, NetPolicy, NetProto, NetRule, Network,
    NetworkConfig, NetworkSpec, PortMapping, TokioHostNet,
};

use crate::error::FfiError;
use crate::protocol::FfiOsSpec;

const PUBLIC_DNS: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
    IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
];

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

fn resolve_dns_servers(
    explicit: &[String],
    policy: &NetPolicy,
    host_net: &dyn HostNet,
) -> Result<Vec<IpAddr>, FfiError> {
    if !explicit.is_empty() {
        return explicit
            .iter()
            .map(|d| {
                d.parse::<IpAddr>()
                    .map_err(|_| FfiError::invalid_config(format!("invalid DNS IP `{d}`")))
            })
            .collect();
    }
    if !policy.has_outbound() {
        return Ok(Vec::new());
    }
    let reachable = |ip: &IpAddr| {
        policy.allows(
            NetDirection::Outbound,
            NetProto::Udp,
            SocketAddr::new(*ip, 53),
            host_net,
        )
    };
    let mut servers: Vec<IpAddr> = host_name_servers().into_iter().filter(reachable).collect();
    if servers.is_empty() {
        servers.extend(PUBLIC_DNS);
    }
    Ok(servers)
}

fn build_policy(
    mode: &NetModeSpec,
    allow: &[String],
    deny: &[String],
) -> Result<(NetNamespace, NetPolicy), FfiError> {
    let (ns, preset) = match mode {
        NetModeSpec::Bridge | NetModeSpec::Named { .. } => {
            (NetNamespace::Own, NetPolicy::external())
        }
        NetModeSpec::None => (NetNamespace::Own, NetPolicy::deny_all()),
        NetModeSpec::Host => (NetNamespace::Host, NetPolicy::allow_all()),
    };
    let mut rules = Vec::with_capacity(allow.len().saturating_add(deny.len()));
    for spec in deny {
        let rule = NetRule::parse(spec, false).map_err(FfiError::invalid_config)?;
        rules.push(rule);
    }
    for spec in allow {
        let rule = NetRule::parse(spec, true).map_err(FfiError::invalid_config)?;
        rules.push(rule);
    }
    Ok((ns, NetPolicy::new(rules).then(preset)))
}

pub(crate) struct PreparedFfiNetwork {
    pub(crate) config: NetworkConfig,
    pub(crate) host_net: Arc<dyn HostNet>,
    pub(crate) attachment: Option<Attachment>,
}

pub(crate) fn prepare_ffi_network(
    host: &Arc<Host>,
    named_networks: &BTreeMap<String, Network>,
    spec: &FfiOsSpec,
) -> Result<PreparedFfiNetwork, FfiError> {
    let host_net: Arc<dyn HostNet> = Arc::new(TokioHostNet::new());
    let (namespace, policy) = build_policy(&spec.net_mode, &spec.net_allow, &spec.net_deny)?;
    let mut published_ports = Vec::with_capacity(spec.publish.len());
    for raw in &spec.publish {
        let pm = PortMapping::parse(raw).map_err(FfiError::invalid_config)?;
        published_ports.push(pm);
    }
    let dns_servers = resolve_dns_servers(&spec.dns, &policy, host_net.as_ref())?;
    let member_name = spec.name.as_deref().unwrap_or(&spec.hostname);

    match &spec.net_mode {
        NetModeSpec::None | NetModeSpec::Host => Ok(PreparedFfiNetwork {
            config: NetworkConfig {
                namespace,
                policy,
                published_ports,
                dns_servers,
                link: None,
            },
            host_net,
            attachment: None,
        }),
        NetModeSpec::Bridge => {
            let (udp, tcp): (Vec<_>, Vec<_>) = published_ports.into_iter().partition(|p| p.udp);
            let net = host
                .create_network(NetworkSpec {
                    dns: dns_servers,
                    host_net: Arc::clone(&host_net),
                    ..NetworkSpec::default()
                })
                .map_err(|e| FfiError::from_kernel_error(&e))?;
            for p in tcp {
                let at = SocketAddr::new(p.host_ip, p.host_port);
                net.publish(at, member_name, p.guest_port).map_err(|errno| {
                    FfiError::conflict(format!(
                        "cannot publish port {} at {at}: {errno:?}",
                        p.guest_port
                    ))
                })?;
            }
            Ok(PreparedFfiNetwork {
                config: NetworkConfig {
                    namespace,
                    policy,
                    published_ports: udp,
                    dns_servers: Vec::new(),
                    link: None,
                },
                host_net,
                attachment: Some(Attachment::new(&net, member_name)),
            })
        }
        NetModeSpec::Named { network, aliases } => {
            let Some(net) = named_networks.get(network) else {
                return Err(FfiError::not_found(format!(
                    "virtual network `{network}` does not exist"
                )));
            };
            let (udp, tcp): (Vec<_>, Vec<_>) = published_ports.into_iter().partition(|p| p.udp);
            for p in tcp {
                let at = SocketAddr::new(p.host_ip, p.host_port);
                net.publish(at, member_name, p.guest_port).map_err(|errno| {
                    FfiError::conflict(format!(
                        "cannot publish port {} at {at}: {errno:?}",
                        p.guest_port
                    ))
                })?;
            }
            let mut att = Attachment::new(net, member_name);
            att.aliases.clone_from(aliases);
            Ok(PreparedFfiNetwork {
                config: NetworkConfig {
                    namespace,
                    policy,
                    published_ports: udp,
                    dns_servers: spec.dns.is_empty().then(Vec::new).unwrap_or(dns_servers),
                    link: None,
                },
                host_net,
                attachment: Some(att),
            })
        }
    }
}
