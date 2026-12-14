//! Translates [`CreateSpec`] network settings into [`NetworkConfig`] and virtual [`Attachment`]s
//! (`docs/arch.md` §12.6, §12.8).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use wasmos_vm::{
    Attachment, Host, HostNet, NetDirection, NetNamespace, NetPolicy, NetProto, NetRule, Network,
    NetworkConfig, NetworkSpec, PortMapping, TokioHostNet,
};

use crate::error::{DaemonError, ErrorCode};
use crate::protocol::{CreateSpec, NetModeSpec};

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
) -> Result<Vec<IpAddr>, DaemonError> {
    if !explicit.is_empty() {
        return explicit
            .iter()
            .map(|d| {
                d.parse::<IpAddr>().map_err(|_| {
                    DaemonError::remote(ErrorCode::InvalidConfig, format!("invalid DNS IP `{d}`"))
                })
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
) -> Result<(NetNamespace, NetPolicy), DaemonError> {
    let (ns, preset) = match mode {
        NetModeSpec::Bridge | NetModeSpec::Named { .. } => {
            (NetNamespace::Own, NetPolicy::external())
        }
        NetModeSpec::None => (NetNamespace::Own, NetPolicy::deny_all()),
        NetModeSpec::Host => (NetNamespace::Host, NetPolicy::allow_all()),
    };
    let mut rules = Vec::with_capacity(allow.len().saturating_add(deny.len()));
    for spec in deny {
        let rule = NetRule::parse(spec, false)
            .map_err(|e| DaemonError::remote(ErrorCode::InvalidConfig, e))?;
        rules.push(rule);
    }
    for spec in allow {
        let rule = NetRule::parse(spec, true)
            .map_err(|e| DaemonError::remote(ErrorCode::InvalidConfig, e))?;
        rules.push(rule);
    }
    Ok((ns, NetPolicy::new(rules).then(preset)))
}

/// Prepared network configuration and optional virtual network attachment for `Host::create_os`.
pub(crate) struct PreparedNetwork {
    pub(crate) config: NetworkConfig,
    pub(crate) host_net: Arc<dyn HostNet>,
    pub(crate) attachment: Option<Attachment>,
}

pub(crate) fn prepare_network(
    host: &Arc<Host>,
    named_networks: &BTreeMap<String, Network>,
    spec: &CreateSpec,
) -> Result<PreparedNetwork, DaemonError> {
    let host_net: Arc<dyn HostNet> = Arc::new(TokioHostNet::new());
    let (namespace, policy) = build_policy(&spec.net_mode, &spec.net_allow, &spec.net_deny)?;
    let mut published_ports = Vec::with_capacity(spec.publish.len());
    for raw in &spec.publish {
        let pm = PortMapping::parse(raw)
            .map_err(|e| DaemonError::remote(ErrorCode::InvalidConfig, e))?;
        published_ports.push(pm);
    }
    let dns_servers = resolve_dns_servers(&spec.dns, &policy, host_net.as_ref())?;
    let member_name = spec.name.as_deref().unwrap_or(&spec.hostname);

    match &spec.net_mode {
        NetModeSpec::None | NetModeSpec::Host => Ok(PreparedNetwork {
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
                .map_err(|e| DaemonError::from_kernel_error(&e))?;
            for p in tcp {
                let at = SocketAddr::new(p.host_ip, p.host_port);
                net.publish(at, member_name, p.guest_port).map_err(|errno| {
                    DaemonError::remote(
                        ErrorCode::Conflict,
                        format!("cannot publish port {} at {at}: {errno:?}", p.guest_port),
                    )
                })?;
            }
            Ok(PreparedNetwork {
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
                return Err(DaemonError::remote(
                    ErrorCode::NotFound,
                    format!("virtual network `{network}` does not exist"),
                ));
            };
            let (udp, tcp): (Vec<_>, Vec<_>) = published_ports.into_iter().partition(|p| p.udp);
            for p in tcp {
                let at = SocketAddr::new(p.host_ip, p.host_port);
                net.publish(at, member_name, p.guest_port).map_err(|errno| {
                    DaemonError::remote(
                        ErrorCode::Conflict,
                        format!("cannot publish port {} at {at}: {errno:?}", p.guest_port),
                    )
                })?;
            }
            let mut att = Attachment::new(net, member_name);
            att.aliases.clone_from(aliases);
            Ok(PreparedNetwork {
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
