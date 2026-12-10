//! M7-05, end to end: a guest program, the host's real sockets, and servers that listen on
//! this machine. A guest cannot reach a destination the policy does not allow, the host's own
//! addresses included, and the server it was kept from sees nothing arrive.

#![allow(clippy::panic)]

mod support;

use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::time::Duration;

use support::{
    Arg, BaseImage, Errno, NetNamespace, NetPolicy, NetworkConfig, WasmProg, decode_i64s, linux,
    run_wasm_with_env,
};
use wasmos_vm::{IpNet, NetProto, NetRule, NetTarget};

fn sockaddr_in(to: SocketAddr) -> [u8; 16] {
    let IpAddr::V4(ip) = to.ip() else { panic!("{to} is not IPv4") };
    let mut out = [0_u8; 16];
    let fields = [
        (0_usize, linux::AF_INET.to_le_bytes().to_vec()),
        (2, to.port().to_be_bytes().to_vec()),
        (4, ip.octets().to_vec()),
    ];
    for (at, bytes) in fields {
        if let Some(slot) = out.get_mut(at..at.saturating_add(bytes.len())) {
            slot.copy_from_slice(&bytes);
        }
    }
    out
}

/// What the guest did with one destination: the result of `connect` on a TCP socket (after
/// which it writes `hello` if it is connected) and of `sendto` on a UDP socket.
#[derive(Debug, PartialEq, Eq)]
struct Tried {
    tcp_connect: i64,
    udp_sendto: i64,
}

/// Runs a guest that tries each destination in turn, under `net`.
fn guest_tries(net: NetworkConfig, destinations: &[SocketAddr]) -> Vec<Tried> {
    let mut p = WasmProg::new();
    let msg = p.data(b"hello");
    for to in destinations {
        let sa = p.data(&sockaddr_in(*to));
        let tcp = p.local_i64();
        p.sys("SYS_socket", &[Arg::I32(i32::from(linux::AF_INET)), Arg::I32(linux::SOCK_STREAM), Arg::I32(0)]);
        p.local_set(tcp);
        let _ = p.record_sys("SYS_connect", &[Arg::WrapLocalI64(tcp), Arg::I64(sa), Arg::I32(16)]);
        p.sys("SYS_write", &[Arg::WrapLocalI64(tcp), Arg::I64(msg), Arg::I64(5)]);
        p.drop_top();
        p.sys("SYS_close", &[Arg::WrapLocalI64(tcp)]);
        p.drop_top();

        let udp = p.local_i64();
        p.sys("SYS_socket", &[Arg::I32(i32::from(linux::AF_INET)), Arg::I32(linux::SOCK_DGRAM), Arg::I32(0)]);
        p.local_set(udp);
        let _ = p.record_sys(
            "SYS_sendto",
            &[Arg::WrapLocalI64(udp), Arg::I64(msg), Arg::I64(5), Arg::I32(0), Arg::I64(sa), Arg::I32(16)],
        );
        p.sys("SYS_close", &[Arg::WrapLocalI64(udp)]);
        p.drop_top();
    }
    let out = run_wasm_with_env(&p.finish(), BaseImage::new(), Vec::new(), net, vec!["/bin/test".to_string()], Vec::new());
    assert_eq!(out.exit_code, 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let rets = decode_i64s(&out.stdout);
    assert_eq!(rets.len(), destinations.len().saturating_mul(2));
    rets.as_chunks::<2>().0.iter().map(|&[tcp_connect, udp_sendto]| Tried { tcp_connect, udp_sendto }).collect()
}

/// A TCP server and a UDP server of this machine, on one address and the same port.
struct Servers {
    tcp: TcpListener,
    udp: UdpSocket,
    at: SocketAddr,
}

impl Servers {
    fn at(ip: IpAddr) -> Self {
        // A port free for both protocols: bind TCP to any, then UDP to the same.
        for _ in 0..64 {
            let tcp = TcpListener::bind((ip, 0)).unwrap_or_else(|e| panic!("listen on {ip}: {e}"));
            let at = tcp.local_addr().unwrap_or_else(|e| panic!("local_addr: {e}"));
            if let Ok(udp) = UdpSocket::bind(at) {
                tcp.set_nonblocking(true).unwrap_or_else(|e| panic!("nonblocking: {e}"));
                udp.set_read_timeout(Some(Duration::from_millis(50))).unwrap_or_else(|e| panic!("timeout: {e}"));
                return Self { tcp, udp, at };
            }
        }
        panic!("no port free for TCP and UDP on {ip}");
    }

    /// What reached the TCP server: the bytes of the one connection made to it, if any.
    fn tcp_got(&self) -> Option<Vec<u8>> {
        // A connection the guest made and closed is in the queue by the time the OS has ended;
        // one that is still on its way is given a moment.
        for _ in 0..20 {
            if let Ok((mut conn, _)) = self.tcp.accept() {
                conn.set_nonblocking(false).unwrap_or_else(|e| panic!("blocking: {e}"));
                conn.set_read_timeout(Some(Duration::from_secs(2))).unwrap_or_else(|e| panic!("timeout: {e}"));
                let mut got = Vec::new();
                let _ = conn.read_to_end(&mut got);
                return Some(got);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        None
    }

    fn udp_got(&self) -> Option<Vec<u8>> {
        let mut buf = [0_u8; 64];
        let (n, _) = self.udp.recv_from(&mut buf).ok()?;
        buf.get(..n).map(<[u8]>::to_vec)
    }

    fn assert_untouched(&self, what: &str) {
        assert_eq!(self.tcp_got(), None, "a TCP connection reached {what} at {}", self.at);
        assert_eq!(self.udp_got(), None, "a datagram reached {what} at {}", self.at);
    }
}

/// An address of this machine on its network, if it has one (`None` on a machine with only
/// loopback). Connecting a UDP socket sends nothing; it only picks the source address.
fn interface_address() -> Option<IpAddr> {
    let probe = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    probe.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).ok()?;
    let ip = probe.local_addr().ok()?.ip();
    (ip.is_ipv4() && !ip.is_loopback() && !ip.is_unspecified()).then_some(ip)
}

const EACCES: fn() -> i64 = || Errno::Eacces.to_syscall_ret();

fn refused_by_policy() -> Tried {
    Tried { tcp_connect: EACCES(), udp_sendto: EACCES() }
}

#[test]
fn by_default_a_guest_reaches_nothing_of_the_host() {
    let loopback = Servers::at(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let mut destinations = vec![loopback.at, SocketAddr::from((Ipv4Addr::UNSPECIFIED, loopback.at.port()))];
    let lan = interface_address().map(Servers::at);
    destinations.extend(lan.as_ref().map(|s| s.at));
    destinations.push(SocketAddr::from(([192, 0, 2, 1], 80)));

    let tried = guest_tries(NetworkConfig::default(), &destinations);
    // Loopback and the unspecified address are the guest OS's own: nothing listens there
    // inside it, and a datagram to nobody is sent and lost, as on Linux.
    let own = Tried { tcp_connect: Errno::Econnrefused.to_syscall_ret(), udp_sendto: 5 };
    assert_eq!(tried.first(), Some(&own));
    assert_eq!(tried.get(1), Some(&own));
    // Everything else is refused by the policy.
    for (to, got) in destinations.iter().zip(&tried).skip(2) {
        assert_eq!(got, &refused_by_policy(), "{to}");
    }
    loopback.assert_untouched("the host's loopback");
    if let Some(lan) = &lan {
        lan.assert_untouched("the host's own address");
    }
}

#[test]
fn a_guest_that_reaches_the_internet_still_cannot_reach_its_host() {
    let loopback = Servers::at(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let Some(lan) = interface_address().map(Servers::at) else {
        eprintln!("skipped: this machine has no address but loopback");
        return;
    };
    // What `wasmos run --network bridge` gives: every destination but the host.
    let net = NetworkConfig { policy: NetPolicy::external(), ..NetworkConfig::default() };
    let tried = guest_tries(net, &[lan.at, loopback.at]);
    assert_eq!(tried.first(), Some(&refused_by_policy()), "the host's address {}", lan.at);
    assert_eq!(tried.get(1).map(|t| t.tcp_connect), Some(Errno::Econnrefused.to_syscall_ret()));
    lan.assert_untouched("the host's own address");
    loopback.assert_untouched("the host's loopback");

    // With a rule for that one port of the host, both protocols get through, to that port.
    let other = Servers::at(lan.at.ip());
    let rule = NetRule::allow(NetTarget::Host).ports(lan.at.port(), lan.at.port());
    let net = NetworkConfig { policy: NetPolicy::new(vec![rule]).then(NetPolicy::external()), ..NetworkConfig::default() };
    let tried = guest_tries(net, &[lan.at, other.at]);
    assert_eq!(tried, vec![Tried { tcp_connect: 0, udp_sendto: 5 }, refused_by_policy()]);
    assert_eq!(lan.tcp_got(), Some(b"hello".to_vec()));
    assert_eq!(lan.udp_got(), Some(b"hello".to_vec()));
    other.assert_untouched("a port of the host no rule allows");
}

#[test]
fn in_the_hosts_namespace_the_policy_decides_about_loopback_too() {
    let allowed = Servers::at(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let refused = Servers::at(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let unspecified = SocketAddr::from((Ipv4Addr::UNSPECIFIED, refused.at.port()));

    // No rule: the host's namespace gives nothing by itself.
    let net = NetworkConfig { namespace: NetNamespace::Host, ..NetworkConfig::default() };
    let tried = guest_tries(net, &[allowed.at, refused.at, unspecified]);
    assert_eq!(tried, vec![refused_by_policy(), refused_by_policy(), refused_by_policy()]);
    allowed.assert_untouched("the host's loopback");
    refused.assert_untouched("the host's loopback");

    // One destination, one protocol.
    let rule = NetRule::allow(NetTarget::Net(IpNet::single(allowed.at.ip())))
        .ports(allowed.at.port(), allowed.at.port())
        .proto(NetProto::Tcp);
    let net = NetworkConfig {
        namespace: NetNamespace::Host,
        policy: NetPolicy::new(vec![rule]),
        ..NetworkConfig::default()
    };
    let tried = guest_tries(net, &[allowed.at, refused.at, unspecified]);
    assert_eq!(
        tried,
        vec![Tried { tcp_connect: 0, udp_sendto: EACCES() }, refused_by_policy(), refused_by_policy()]
    );
    assert_eq!(allowed.tcp_got(), Some(b"hello".to_vec()));
    assert_eq!(allowed.udp_got(), None);
    refused.assert_untouched("a port no rule allows");
}
