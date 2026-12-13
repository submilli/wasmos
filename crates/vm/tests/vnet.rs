//! SUB-2565, end to end: several OSes of one Host on a virtual network (`docs/arch.md`
//! §12.8). Guest programs find each other by name, connect and exchange datagrams through
//! the switch, are reached from outside through the gateway, and none of what passes
//! between them is asked of the host's network.

#![allow(clippy::panic)]

mod support;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use support::{Arg, Errno, Host, LeakCheck, OsConfig, WasmProg, linux, new_host, start_os, test_runtime, wasm_config};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use wasmos_kernel::net::MemHostNet;
use wasmos_vm::{Attachment, Network, NetworkSpec, RunOutput};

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

fn sa(text: &str) -> SocketAddr {
    text.parse().unwrap_or_else(|e| panic!("{text}: {e}"))
}

/// The address in a `sockaddr_in` a guest wrote out.
fn addr_of(raw: &[u8]) -> SocketAddr {
    let port = u16::from_be_bytes([raw.get(2).copied().unwrap_or(0), raw.get(3).copied().unwrap_or(0)]);
    let ip = <[u8; 4]>::try_from(raw.get(4..8).unwrap_or(&[])).unwrap_or_default();
    SocketAddr::new(Ipv4Addr::from(ip).into(), port)
}

/// Takes the next `n` bytes of what a guest wrote.
fn take<'a>(out: &mut &'a [u8], n: usize) -> &'a [u8] {
    let (head, rest) = out.split_at_checked(n).unwrap_or_else(|| panic!("output ends early: {out:?}"));
    *out = rest;
    head
}

fn take_i64(out: &mut &[u8]) -> i64 {
    i64::from_le_bytes(<[u8; 8]>::try_from(take(out, 8)).unwrap_or_default())
}

fn socket(p: &mut WasmProg, sock_type: i32) -> u32 {
    let fd = p.local_i64();
    p.sys("SYS_socket", &[Arg::I32(i32::from(linux::AF_INET)), Arg::I32(sock_type), Arg::I32(0)]);
    p.local_set(fd);
    fd
}

fn close(p: &mut WasmProg, fd: u32) {
    p.sys("SYS_close", &[Arg::WrapLocalI64(fd)]);
    p.drop_top();
}

/// A server on every address of its OS at `port`: it takes `conns` connections one after
/// the other, reads five bytes from each and answers `reply`. For each it writes out the
/// peer's address, what `read` returned and the bytes.
fn tcp_server(port: u16, reply: &[u8], conns: usize) -> Vec<u8> {
    let mut p = WasmProg::new();
    let at = p.data(&sockaddr_in(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port))));
    let (peer, buf) = (p.scratch(16), p.scratch(16));
    let len = p.data(&16_u32.to_le_bytes());
    let reply_at = p.data(reply);
    let reply_len = i64::try_from(reply.len()).unwrap_or(0);
    let s = socket(&mut p, linux::SOCK_STREAM);
    let _ = p.record_sys("SYS_bind", &[Arg::WrapLocalI64(s), Arg::I64(at), Arg::I32(16)]);
    let _ = p.record_sys("SYS_listen", &[Arg::WrapLocalI64(s), Arg::I32(8)]);
    for _ in 0..conns {
        p.store_i32_at(len, 16);
        let c = p.local_i64();
        p.sys("SYS_accept4", &[Arg::WrapLocalI64(s), Arg::I64(peer), Arg::I64(len), Arg::I32(0)]);
        p.local_set(c);
        p.write_stdout(peer, 16);
        let _ = p.record_sys("SYS_read", &[Arg::WrapLocalI64(c), Arg::I64(buf), Arg::I64(5)]);
        p.write_stdout(buf, 5);
        p.sys("SYS_write", &[Arg::WrapLocalI64(c), Arg::I64(reply_at), Arg::I64(reply_len)]);
        p.drop_top();
        close(&mut p, c);
    }
    p.finish()
}

/// What a [`tcp_server`] wrote for one connection: its peer and the bytes it read.
fn served(out: &mut &[u8]) -> (SocketAddr, Vec<u8>) {
    let peer = addr_of(take(out, 16));
    assert_eq!(take_i64(out), 5, "read");
    (peer, take(out, 5).to_vec())
}

/// A client that connects to each of `targets`, sends `hello` and reads the answer. For
/// each it writes out what `connect` returned, its own address on the connection, what
/// `read` returned and 16 bytes of the answer.
fn tcp_client(p: &mut WasmProg, targets: &[SocketAddr]) {
    let msg = p.data(b"hello");
    let (local, buf) = (p.scratch(16), p.scratch(16));
    let len = p.data(&16_u32.to_le_bytes());
    for to in targets {
        let to = p.data(&sockaddr_in(*to));
        let s = socket(p, linux::SOCK_STREAM);
        let _ = p.record_sys("SYS_connect", &[Arg::WrapLocalI64(s), Arg::I64(to), Arg::I32(16)]);
        p.store_i32_at(len, 16);
        p.sys("SYS_getsockname", &[Arg::WrapLocalI64(s), Arg::I64(local), Arg::I64(len)]);
        p.drop_top();
        p.write_stdout(local, 16);
        p.sys("SYS_write", &[Arg::WrapLocalI64(s), Arg::I64(msg), Arg::I64(5)]);
        p.drop_top();
        p.store_i64_at(buf, 0);
        p.store_i64_at(buf.saturating_add(8), 0);
        let _ = p.record_sys("SYS_read", &[Arg::WrapLocalI64(s), Arg::I64(buf), Arg::I64(16)]);
        p.write_stdout(buf, 16);
        close(p, s);
    }
}

/// What a [`tcp_client`] wrote for one target.
#[derive(Debug, PartialEq, Eq)]
struct Called {
    connect: i64,
    local: SocketAddr,
    answer: Vec<u8>,
}

fn called(out: &mut &[u8]) -> Called {
    let (connect, local, read) = (take_i64(out), addr_of(take(out, 16)), take_i64(out));
    let answer = take(out, 16).get(..usize::try_from(read).unwrap_or(0)).unwrap_or(&[]).to_vec();
    Called { connect, local, answer }
}

/// A DNS query for the address of `name`.
fn name_query(name: &str) -> Vec<u8> {
    let mut msg = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        msg.push(u8::try_from(label.len()).unwrap_or(0));
        msg.extend_from_slice(label.as_bytes());
    }
    msg.extend_from_slice(&[0, 0, 1, 0, 1]);
    msg
}

/// A network whose gateway has `mem` behind it, in place of the host's sockets.
fn network(host: &Arc<Host>, mem: &MemHostNet) -> Network {
    let spec = NetworkSpec { host_net: Arc::new(mem.clone()), ..NetworkSpec::default() };
    host.create_network(spec).unwrap_or_else(|e| panic!("create_network: {e}"))
}

/// The configuration of a member called `name` that runs `wasm`.
fn member(net: &Network, name: &str, wasm: &[u8]) -> OsConfig {
    OsConfig { network: Some(Attachment::new(net, name)), ..wasm_config(wasm, &[], &[], b"") }
}

/// Waits until the member called `name` has what `ready` asks for on the network.
async fn until(net: &Network, name: &str, ready: impl Fn(&wasmos_vm::MemberInfo) -> bool) {
    let waited = tokio::time::timeout(Duration::from_secs(60), async {
        while !net.members().iter().any(|m| m.name == name && ready(m)) {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await;
    assert!(waited.is_ok(), "`{name}` never got there: {:?}", net.members());
}

fn ended_well(name: &str, out: &RunOutput) {
    assert_eq!(out.exit_code, 0, "{name}: {:?}, stderr: {}", out.outcome, String::from_utf8_lossy(&out.stderr));
}

#[test]
fn three_oses_on_one_network_find_and_reach_each_other() {
    test_runtime().block_on(async {
        let host = new_host();
        let mem = MemHostNet::new();
        let net = network(&host, &mem);
        let db = start_os(&host, member(&net, "db", &tcp_server(5432, b"db-ok", 1))).await;
        let cache = start_os(&host, member(&net, "cache", &tcp_server(6379, b"cache-ok", 1))).await;
        until(&net, "db", |m| m.tcp_listeners == [5432]).await;
        until(&net, "cache", |m| m.tcp_listeners == [6379]).await;

        // The app asks the gateway where `db` is, then calls both by address, and tries an
        // address of the subnet nobody has and one outside it.
        let mut p = WasmProg::new();
        let query = name_query("db");
        let (query_at, query_len) = (p.data(&query), i64::try_from(query.len()).unwrap_or(0));
        let gateway = p.data(&sockaddr_in(sa("10.42.0.1:53")));
        let answer = p.scratch(64);
        let udp = socket(&mut p, linux::SOCK_DGRAM);
        let _ = p.record_sys(
            "SYS_sendto",
            &[Arg::WrapLocalI64(udp), Arg::I64(query_at), Arg::I64(query_len), Arg::I32(0), Arg::I64(gateway), Arg::I32(16)],
        );
        let _ = p.record_sys(
            "SYS_recvfrom",
            &[Arg::WrapLocalI64(udp), Arg::I64(answer), Arg::I64(64), Arg::I32(0), Arg::I64(0), Arg::I64(0)],
        );
        p.write_stdout(answer, 64);
        tcp_client(&mut p, &[sa("10.42.0.2:5432"), sa("10.42.0.3:6379"), sa("10.42.0.99:80"), sa("93.184.216.34:443")]);
        let app = start_os(&host, member(&net, "app", &p.finish())).await;

        let names: Vec<_> = net.members().into_iter().map(|m| (m.name, m.address)).collect();
        let at = |d: u8| Ipv4Addr::new(10, 42, 0, d);
        assert_eq!(names, [("db".to_string(), at(2)), ("cache".to_string(), at(3)), ("app".to_string(), at(4))]);
        let leaks = [LeakCheck::of(&db), LeakCheck::of(&cache), LeakCheck::of(&app)];
        let (db, cache, app) = (db.wait().await, cache.wait().await, app.wait().await);
        for (name, out) in [("db", &db), ("cache", &cache), ("app", &app)] {
            ended_well(name, out);
        }

        let mut out = app.stdout.as_slice();
        // The gateway's answer: the query, then one address record for `db`.
        let reply_len = query.len().saturating_add(16);
        assert_eq!(take_i64(&mut out), i64::try_from(query.len()).unwrap_or(0), "sendto");
        assert_eq!(take_i64(&mut out), i64::try_from(reply_len).unwrap_or(0), "recvfrom");
        let reply = take(&mut out, 64);
        assert_eq!(reply.get(..2), query.get(..2));
        assert_eq!(reply.get(reply_len.saturating_sub(4)..reply_len), Some(&[10, 42, 0, 2][..]), "`db` is 10.42.0.2");

        let (to_db, to_cache, to_nobody, outside) = (called(&mut out), called(&mut out), called(&mut out), called(&mut out));
        assert_eq!((to_db.connect, to_db.answer.as_slice()), (0, &b"db-ok"[..]));
        assert_eq!((to_cache.connect, to_cache.answer.as_slice()), (0, &b"cache-ok"[..]));
        assert_eq!(to_db.local.ip(), at(4), "the app has its address on the network, not the host's");
        assert_eq!(to_nobody.connect, Errno::Econnrefused.to_syscall_ret());
        assert_eq!(outside.connect, Errno::Eacces.to_syscall_ret(), "its policy still decides beyond the network");

        // Each server saw the app, by its address on the network.
        for (name, served_by) in [("db", &db), ("cache", &cache)] {
            let mut out = served_by.stdout.as_slice();
            assert_eq!((take_i64(&mut out), take_i64(&mut out)), (0, 0), "{name}: bind and listen");
            let (peer, got) = served(&mut out);
            assert_eq!((peer.ip(), got.as_slice()), (IpAddr::V4(at(4)), &b"hello"[..]), "{name}");
        }
        assert_eq!(to_db.local, served(&mut db.stdout.get(16..).unwrap_or(&[])).0, "both ends agree on the port");

        // None of it was the host's business, and an OS that ended has left the network.
        assert_eq!(mem.reached(), Vec::new());
        assert_eq!(net.members(), Vec::new());
        for leak in &leaks {
            leak.assert_released();
        }
    });
}

#[test]
fn members_exchange_datagrams() {
    test_runtime().block_on(async {
        let host = new_host();
        let mem = MemHostNet::new();
        let net = network(&host, &mem);

        // An echo server: it answers one datagram to whoever sent it.
        let mut p = WasmProg::new();
        let at = p.data(&sockaddr_in(sa("0.0.0.0:7000")));
        let (buf, src) = (p.scratch(16), p.scratch(16));
        let len = p.data(&16_u32.to_le_bytes());
        let s = socket(&mut p, linux::SOCK_DGRAM);
        let _ = p.record_sys("SYS_bind", &[Arg::WrapLocalI64(s), Arg::I64(at), Arg::I32(16)]);
        let got = p.record_sys(
            "SYS_recvfrom",
            &[Arg::WrapLocalI64(s), Arg::I64(buf), Arg::I64(16), Arg::I32(0), Arg::I64(src), Arg::I64(len)],
        );
        p.write_stdout(src, 16);
        let _ = p.record_sys(
            "SYS_sendto",
            &[Arg::WrapLocalI64(s), Arg::I64(buf), Arg::LocalI64(got), Arg::I32(0), Arg::I64(src), Arg::I32(16)],
        );
        let echo = start_os(&host, member(&net, "echo", &p.finish())).await;
        until(&net, "echo", |m| m.udp_ports == [7000]).await;

        let mut p = WasmProg::new();
        let to = p.data(&sockaddr_in(sa("10.42.0.2:7000")));
        let msg = p.data(b"ping!");
        let (buf, src, own) = (p.scratch(16), p.scratch(16), p.scratch(16));
        let len = p.data(&16_u32.to_le_bytes());
        let s = socket(&mut p, linux::SOCK_DGRAM);
        let _ = p.record_sys(
            "SYS_sendto",
            &[Arg::WrapLocalI64(s), Arg::I64(msg), Arg::I64(5), Arg::I32(0), Arg::I64(to), Arg::I32(16)],
        );
        let _ = p.record_sys(
            "SYS_recvfrom",
            &[Arg::WrapLocalI64(s), Arg::I64(buf), Arg::I64(16), Arg::I32(0), Arg::I64(src), Arg::I64(len)],
        );
        p.write_stdout(buf, 5);
        p.write_stdout(src, 16);
        p.store_i32_at(len, 16);
        p.sys("SYS_getsockname", &[Arg::WrapLocalI64(s), Arg::I64(own), Arg::I64(len)]);
        p.drop_top();
        p.write_stdout(own, 16);
        let sender = start_os(&host, member(&net, "sender", &p.finish())).await;

        let (echo, sender) = (echo.wait().await, sender.wait().await);
        ended_well("echo", &echo);
        ended_well("sender", &sender);
        let mut out = sender.stdout.as_slice();
        assert_eq!((take_i64(&mut out), take_i64(&mut out)), (5, 5), "sendto and recvfrom");
        assert_eq!(take(&mut out, 5), b"ping!");
        assert_eq!(addr_of(take(&mut out, 16)), sa("10.42.0.2:7000"), "the answer comes from the server");
        let own = addr_of(take(&mut out, 16));

        let mut out = echo.stdout.as_slice();
        assert_eq!((take_i64(&mut out), take_i64(&mut out)), (0, 5), "bind and recvfrom");
        let seen = addr_of(take(&mut out, 16));
        assert_eq!(seen.ip(), IpAddr::V4(Ipv4Addr::new(10, 42, 0, 3)), "the sender, by its address on the network");
        assert_eq!(seen.port(), own.port(), "and by the port its own socket has");
        assert_eq!(take_i64(&mut out), 5, "sendto");
        assert_eq!(mem.reached(), Vec::new(), "no datagram between members reaches the host");
    });
}

#[test]
fn a_member_is_reached_from_outside_through_the_gateway() {
    test_runtime().block_on(async {
        let host = new_host();
        // The host's real sockets: the published address is one of this machine's.
        let net = host.create_network(NetworkSpec::default()).unwrap_or_else(|e| panic!("create_network: {e}"));
        let at = net.publish(sa("127.0.0.1:0"), "web", 80).unwrap_or_else(|e| panic!("publish: {e:?}"));
        assert_ne!(at.port(), 0);
        assert_eq!(net.dial("web", 80).await.err(), Some(Errno::Ehostunreach), "no such member yet");

        let web = start_os(&host, member(&net, "web", &tcp_server(80, b"web-ok", 2))).await;
        until(&net, "web", |m| m.tcp_listeners == [80]).await;

        // A client of this machine, at the published address.
        let mut client = tokio::net::TcpStream::connect(at).await.unwrap_or_else(|e| panic!("connect {at}: {e}"));
        client.write_all(b"hello").await.unwrap_or_else(|e| panic!("write: {e}"));
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).await.unwrap_or_else(|e| panic!("read: {e}"));
        assert_eq!(answer, b"web-ok");

        // The embedder itself, with no address of the host involved.
        let conn = net.dial("web", 80).await.unwrap_or_else(|e| panic!("dial: {e:?}"));
        conn.send_all(b"HELLO").await.unwrap_or_else(|e| panic!("write: {e:?}"));
        assert_eq!(conn.recv_to_end().await, Ok(b"web-ok".to_vec()));

        let out = web.wait().await;
        ended_well("web", &out);
        let mut out = out.stdout.as_slice();
        assert_eq!((take_i64(&mut out), take_i64(&mut out)), (0, 0), "bind and listen");
        // Both arrive from the gateway: the member never sees an address of the host.
        for sent in [&b"hello"[..], b"HELLO"] {
            let (peer, got) = served(&mut out);
            assert_eq!((peer.ip(), got.as_slice()), (IpAddr::V4(net.gateway()), sent));
        }
        // The member is gone: the published address takes a connection and closes it.
        let mut late = tokio::net::TcpStream::connect(at).await.unwrap_or_else(|e| panic!("connect {at}: {e}"));
        let mut nothing = Vec::new();
        let _ = late.read_to_end(&mut nothing).await;
        assert_eq!(nothing, b"");
    });
}

#[test]
fn a_guest_sees_its_place_on_the_network() {
    test_runtime().block_on(async {
        let host = new_host();
        let net = network(&host, &MemHostNet::new());
        let _first = host.create_os(member(&net, "db", &WasmProg::new().finish())).unwrap_or_else(|e| panic!("{e}"));

        // The guest writes out four files, each as its length and 512 bytes.
        let files = ["/etc/hostname", "/etc/resolv.conf", "/etc/hosts", "/proc/net/route"];
        let mut p = WasmProg::new();
        let buf = p.scratch(512);
        for file in files {
            let path = p.cstr(file);
            let fd = p.local_i64();
            p.sys("SYS_openat", &[Arg::I32(linux::AT_FDCWD), Arg::I64(path), Arg::I32(linux::O_RDONLY), Arg::I32(0)]);
            p.local_set(fd);
            let _ = p.record_sys("SYS_read", &[Arg::WrapLocalI64(fd), Arg::I64(buf), Arg::I64(512)]);
            p.write_stdout(buf, 512);
            close(&mut p, fd);
        }
        let attachment = Attachment { aliases: vec!["api".into()], ..Attachment::new(&net, "app") };
        let config = OsConfig { network: Some(attachment), ..wasm_config(&p.finish(), &[], &[], b"") };
        let out = start_os(&host, config).await.wait().await;
        ended_well("app", &out);

        let mut out = out.stdout.as_slice();
        let mut text = || {
            let len = usize::try_from(take_i64(&mut out)).unwrap_or_else(|_| panic!("read failed"));
            String::from_utf8_lossy(take(&mut out, 512).get(..len).unwrap_or(&[])).into_owned()
        };
        // Its name on the network is its host name, and the gateway is its name server,
        // though its policy lets it reach nothing outside.
        assert_eq!(text(), "app\n");
        assert!(text().ends_with("nameserver 10.42.0.1\n"));
        assert!(text().ends_with("10.42.0.3\tapp api\n"));
        let routes = text();
        assert_eq!(
            routes.lines().skip(1).collect::<Vec<_>>(),
            [
                "eth0\t00000000\t01002A0A\t0003\t0\t0\t0\t00000000\t0\t0\t0",
                "eth0\t00002A0A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0",
            ],
            "everything through the gateway, the subnet on the link"
        );

        // An OS on no network has no such interface and no route.
        assert!(host.create_os(OsConfig { hostname: "-".into(), ..OsConfig::default() }).is_err());
        let bad = Attachment::new(&net, "not a name");
        assert!(host.create_os(OsConfig { network: Some(bad), ..OsConfig::default() }).is_err());
        assert_eq!(net.members().len(), 1, "an OS that was refused did not join");
    });
}
