//! `--network`, `--net-allow`, `--net-deny` and `--dns` as a policy.

#![allow(clippy::panic)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use wasmos_kernel::net::MemHostNet;
use wasmos_vm::{NetDirection, NetNamespace, NetPolicy, NetProto};

use clap::Parser;

use super::{name_servers, namespace_and_policy, network_config, RunNetwork, PUBLIC_DNS};
use crate::args::{Cli, Commands};

const HOST_LAN_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20));

fn host() -> MemHostNet {
    let net = MemHostNet::new();
    net.add_host_address(HOST_LAN_IP);
    net
}

fn policy(mode: &str, allow: &[&str], deny: &[&str]) -> (NetNamespace, NetPolicy) {
    let strs = |v: &[&str]| v.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
    namespace_and_policy(mode, &strs(allow), &strs(deny)).unwrap_or_else(|e| panic!("{mode}: {e}"))
}

fn tcp(p: &NetPolicy, addr: &str) -> bool {
    let addr: SocketAddr = addr.parse().unwrap_or_else(|e| panic!("{addr}: {e}"));
    p.allows(NetDirection::Outbound, NetProto::Tcp, addr, &host())
}

#[test]
fn bridge_reaches_the_outside_but_not_the_host() {
    let (ns, p) = policy("bridge", &[], &[]);
    assert_eq!(ns, NetNamespace::Own);
    assert!(tcp(&p, "93.184.216.34:443"));
    assert!(tcp(&p, "10.1.2.3:5432"), "another machine of a private network is outside");
    assert!(!tcp(&p, "192.168.1.20:22"), "the host's own address");
    assert!(!tcp(&p, "169.254.169.254:80"), "a link-local metadata service");
    assert!(!tcp(&p, "[::ffff:192.168.1.20]:22"), "the host's address, IPv4-mapped");
}

#[test]
fn none_reaches_only_what_is_allowed_and_host_everything() {
    let (_, none) = policy("none", &[], &[]);
    assert!(!tcp(&none, "93.184.216.34:443"));
    assert!(!none.has_outbound());

    let (_, one) = policy("none", &["10.0.0.5:5432/tcp"], &[]);
    assert!(tcp(&one, "10.0.0.5:5432"));
    assert!(!tcp(&one, "10.0.0.5:5433"));
    assert!(!tcp(&one, "10.0.0.6:5432"));

    let (ns, all) = policy("host", &[], &[]);
    assert_eq!(ns, NetNamespace::Host);
    assert!(tcp(&all, "127.0.0.1:22"));
    assert!(all.allows(NetDirection::Inbound, NetProto::Tcp, SocketAddr::from(([0, 0, 0, 0], 8080)), &host()));
}

#[test]
fn rules_of_the_command_line_come_first_and_deny_before_allow() {
    // The host's own database, and nothing else of the host.
    let (_, p) = policy("bridge", &["host:5432"], &[]);
    assert!(tcp(&p, "192.168.1.20:5432"));
    assert!(!tcp(&p, "192.168.1.20:22"));

    let (_, p) = policy("bridge", &["10.0.0.0/8"], &["10.0.0.0/8:22"]);
    assert!(tcp(&p, "10.9.9.9:80"));
    assert!(!tcp(&p, "10.9.9.9:22"), "a deny is read before every allow");

    let (_, p) = policy("host", &[], &["host"]);
    assert!(!tcp(&p, "127.0.0.1:22"));
    assert!(tcp(&p, "93.184.216.34:443"));

    assert!(namespace_and_policy("bridge", &["10.0.0.0/40".to_string()], &[]).is_err());
    assert!(namespace_and_policy("overlay", &[], &[]).is_err());
}

#[test]
fn name_servers_are_ones_the_guest_can_reach() {
    let lan: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
    let stub: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 53));
    let servers = |mode: &str, explicit: &[String], found: Vec<IpAddr>| {
        let (_, p) = policy(mode, &[], &[]);
        name_servers(explicit, found, &p, &host()).unwrap_or_else(|e| panic!("{e}"))
    };

    // A resolver on the host's loopback, or on the host's own address, is not reachable from
    // an OS with a network of its own; one on the LAN is.
    assert_eq!(servers("bridge", &[], vec![stub, HOST_LAN_IP, lan]), vec![lan]);
    assert_eq!(servers("bridge", &[], vec![stub]), PUBLIC_DNS.to_vec());
    assert_eq!(servers("host", &[], vec![stub]), vec![stub]);
    assert_eq!(servers("none", &[], vec![lan]), Vec::<IpAddr>::new());
    assert_eq!(servers("bridge", &["9.9.9.9".to_string()], vec![lan]), vec![IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))]);

    let (_, p) = policy("bridge", &[], &[]);
    assert!(name_servers(&["nine".to_string()], Vec::new(), &p, &host()).is_err());
}

fn run_network(flags: &[&str]) -> RunNetwork {
    let argv = ["wasmos", "run"].iter().chain(flags).chain(&["image"]).copied();
    let Ok(Cli { command: Commands::Run(args), .. }) = Cli::try_parse_from(argv) else {
        panic!("{flags:?} is no `run` command");
    };
    network_config(&args, &host()).unwrap_or_else(|e| panic!("{flags:?}: {e}"))
}

#[test]
fn bridge_is_a_network_of_one_member_and_the_other_modes_are_none() {
    // The gateway has the resolvers and publishes the TCP ports; the OS keeps its policy
    // and the UDP ports, and is told no name server but the gateway.
    let net = run_network(&["--dns", "9.9.9.9", "-p", "8080:80", "-p", "127.0.0.1:5353:53/udp"]);
    let Some(bridge) = &net.bridge else { panic!("`bridge` is the default") };
    assert_eq!(bridge.dns, vec![IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))]);
    assert_eq!(bridge.publish.iter().map(|p| (p.host_port, p.guest_port, p.udp)).collect::<Vec<_>>(), [(8080, 80, false)]);
    let own: Vec<_> = net.config.published_ports.iter().map(|p| (p.host_port, p.guest_port, p.udp)).collect();
    assert_eq!(own, [(5353, 53, true)]);
    assert_eq!(net.config.dns_servers, Vec::<IpAddr>::new());
    assert_eq!(net.config.namespace, NetNamespace::Own);
    assert!(net.config.policy.has_outbound());

    // On no network everything is the OS's own, as before.
    for mode in ["none", "host"] {
        let net = run_network(&["--network", mode, "--dns", "9.9.9.9", "-p", "8080:80"]);
        assert!(net.bridge.is_none(), "{mode}");
        assert_eq!(net.config.published_ports.len(), 1, "{mode}");
        assert_eq!(net.config.dns_servers, vec![IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))], "{mode}");
    }
}
