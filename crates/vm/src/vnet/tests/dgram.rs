//! Datagrams on a virtual network: between members, the gateway's name server, and out
//! through the gateway.

use wasmos_kernel::net::{HostUdpSocket, MemNetOp};

use super::super::dns::tests::query;
use super::*;

const A: u16 = 1;
const AAAA: u16 = 28;
const PTR: u16 = 12;

fn recv(sock: &dyn HostUdpSocket) -> Option<(Vec<u8>, SocketAddr)> {
    let mut buf = vec![0_u8; 2048];
    let (n, from) = sock.try_recv_from(&mut buf, false).ok()?;
    buf.truncate(n);
    Some((buf, from))
}

/// The rcode, the number of answers and the IPv4 addresses in a reply to `asked`.
fn reply_to(asked: &[u8], reply: &[u8]) -> (u8, u8, Vec<[u8; 4]>) {
    assert_eq!(reply.get(..2), asked.get(..2), "the id of the query");
    let rcode = reply.get(3).map_or(0xff, |b| b & 0x0f);
    let count = reply.get(7).copied().unwrap_or(0);
    let records = reply.get(asked.len()..).unwrap_or(&[]);
    let addrs = records.as_chunks::<16>().0.iter().filter_map(|r| <[u8; 4]>::try_from(r.get(12..)?).ok()).collect();
    (rcode, count, addrs)
}

fn ask(sock: &dyn HostUdpSocket, msg: &[u8]) -> Option<(Vec<u8>, SocketAddr)> {
    assert_eq!(sock.try_send_to(msg, sa("10.42.0.1:53")), Ok(msg.len()));
    recv(sock)
}

#[tokio::test]
async fn members_send_each_other_datagrams_that_never_leave_the_network() {
    let (net, mem) = network();
    let (db, app) = (join(&net, "db"), join(&net, "app"));
    let server = ok("bind", db.port.bind_udp(db.at(5353)));
    let client = ok("bind", app.port.bind_udp(app.at(0)));
    let from = client.local_addr().unwrap_or_else(|| panic!("no address"));
    assert_eq!(from.ip(), app.addr);
    assert!(from.port() >= 49_152, "port 0 is any free port");

    assert_eq!(server.try_recv_from(&mut [0; 8], false), Err(Errno::Eagain));
    let mut waiting = server.ready(HostInterest::READ);
    assert!(still_waiting(&mut waiting).await);
    assert_eq!(client.try_send_to(b"hello", db.at(5353)), Ok(5));
    assert!(ok("ready", within("datagram", waiting).await).readable);
    let mut peeked = [0_u8; 3];
    assert_eq!(server.try_recv_from(&mut peeked, true), Ok((3, from)));
    assert_eq!(recv(server.as_ref()), Some((b"hello".to_vec(), from)));
    assert_eq!(server.try_send_to(b"world", from), Ok(5));
    assert_eq!(recv(client.as_ref()), Some((b"world".to_vec(), db.at(5353))));

    // What nobody takes is lost on the network: no member, no socket, the gateway, the
    // broadcast address.
    for nobody in ["10.42.0.99:9", "10.42.0.2:9", "10.42.0.1:9", "10.42.0.255:9", "[::ffff:10.42.0.99]:9"] {
        assert_eq!(client.try_send_to(b"lost", sa(nobody)), Ok(4), "{nobody}");
    }
    assert_eq!(client.try_send_to(&vec![0; 70_000], db.at(5353)), Err(Errno::Emsgsize));
    assert_eq!(recv(server.as_ref()), None);
    assert_eq!(mem.reached(), Vec::new());
}

#[tokio::test]
async fn a_sockets_queue_is_bounded_and_charged_to_its_os() {
    let (net, _mem) = network();
    let db = ok("db", join_as(&net, Attachment::new(&net, "db"), &NetworkConfig::default(), 50_000));
    let app = join(&net, "app");
    let server = ok("bind", db.port.bind_udp(db.at(5353)));
    let client = ok("bind", app.port.bind_udp(app.at(4000)));

    assert_eq!(client.try_send_to(&[1; 1000], db.at(5353)), Ok(1000));
    assert_eq!(db.budget.used(), 1064, "the payload and what a queued datagram costs");
    // What the budget has no room for is lost, and the budget stays where it was.
    assert_eq!(client.try_send_to(&[2; 60_000], db.at(5353)), Ok(60_000));
    assert_eq!(db.budget.used(), 1064);
    // So is what arrives at a full queue: the sender is never made to wait.
    for _ in 0..600 {
        assert_eq!(client.try_send_to(b"x", db.at(5353)), Ok(1));
    }
    assert_eq!(db.budget.used(), 1064 + 255 * 65);
    assert_eq!(recv(server.as_ref()).map(|d| d.0.len()), Some(1000));
    assert_eq!(db.budget.used(), 255 * 65);
    drop(server);
    assert_eq!((db.budget.used(), app.budget.used()), (0, 0));
}

#[tokio::test]
async fn the_gateway_answers_for_the_names_of_the_network() {
    let (net, mem) = network();
    let _db = join(&net, "db");
    let _replica = ok("alias", join_as(
        &net,
        Attachment { aliases: vec!["replica".into()], ..Attachment::new(&net, "db") },
        &NetworkConfig::default(),
        1 << 20,
    ));
    let app = join(&net, "app");
    let sock = ok("bind", app.port.bind_udp(app.at(0)));
    let gateway = sa("10.42.0.1:53");
    let answer = |name: &str, qtype: u16| {
        let msg = query(0x4242, name, qtype);
        let (reply, from) = ask(sock.as_ref(), &msg).unwrap_or_else(|| panic!("no answer for {name}"));
        assert_eq!(from, gateway, "{name}");
        reply_to(&msg, &reply)
    };

    // A name is all the members that have it; an alias is its own member.
    assert_eq!(answer("db", A), (0, 2, vec![[10, 42, 0, 2], [10, 42, 0, 3]]));
    assert_eq!(answer("DB", A), (0, 2, vec![[10, 42, 0, 2], [10, 42, 0, 3]]));
    assert_eq!(answer("replica", A), (0, 1, vec![[10, 42, 0, 3]]));
    assert_eq!(answer("app", A), (0, 1, vec![[10, 42, 0, 4]]));
    // The name exists and has no IPv6 address: no error, no record.
    assert_eq!(answer("db", AAAA), (0, 0, Vec::new()));
    // Addresses of the subnet have the names of their members.
    assert_eq!(answer("3.0.42.10.in-addr.arpa", PTR).0, 0);
    assert_eq!(answer("1.0.42.10.in-addr.arpa", PTR).1, 1);
    assert_eq!(answer("99.0.42.10.in-addr.arpa", PTR), (3, 0, Vec::new()));

    // A member that reaches nothing outside has no resolver: other names do not exist,
    // and the host is not asked.
    assert_eq!(answer("example.com", A), (3, 0, Vec::new()));
    // What is no query is not answered.
    assert_eq!(ask(sock.as_ref(), b"\x00\x01garbage"), None);
    assert_eq!(mem.reached(), Vec::new());
}

#[tokio::test]
async fn other_names_are_relayed_to_the_resolvers_the_member_may_reach() {
    let (net, mem) = network();
    let app = join_open(&net, "app");
    let sock = ok("bind", app.port.bind_udp(app.at(0)));
    let (first, second) = (sa("1.1.1.1:53"), sa("8.8.8.8:53"));

    let msg = query(7, "example.com", A);
    assert_eq!(ask(sock.as_ref(), &msg), None, "the answer is a resolver's to give");
    let sent = mem.sent();
    let Some((relay, to, data)) = sent.first() else { panic!("nothing relayed") };
    assert_eq!((*to, data), (first, &msg), "the query as it was asked");
    assert!(relay.ip().is_unspecified(), "from a socket of the gateway's, not the member's address");

    // The resolver's answer comes from the gateway. Nobody else's is one.
    let mut waiting = sock.ready(HostInterest::READ);
    assert!(still_waiting(&mut waiting).await);
    assert!(mem.send_udp_to_guest(sa("203.0.113.9:53"), *relay, b"forged"));
    assert!(mem.send_udp_to_guest(first, *relay, b"the answer"));
    assert!(ok("ready", within("answer", waiting).await).readable);
    assert_eq!(recv(sock.as_ref()), Some((b"the answer".to_vec(), sa("10.42.0.1:53"))));
    assert_eq!(recv(sock.as_ref()), None);

    // The same query again goes to the next resolver; a new one starts with the first.
    assert_eq!(ask(sock.as_ref(), &msg), None);
    assert_eq!(ask(sock.as_ref(), &query(8, "example.org", AAAA)), None);
    assert_eq!(ask(sock.as_ref(), &msg), None);
    assert_eq!(mem.sent().iter().map(|d| d.1).collect::<Vec<_>>(), [first, second, first, first]);

    // A member's own resolvers take the place of the network's, as far as its policy
    // allows them: a resolver on this host is none for a member that may not reach the host.
    let own = NetworkConfig {
        policy: NetPolicy::external(),
        dns_servers: vec![sa("127.0.0.53:0").ip(), sa("9.9.9.9:0").ip()],
        ..NetworkConfig::default()
    };
    let picky = ok("picky", join_as(&net, Attachment::new(&net, "picky"), &own, 1 << 20));
    let sock = ok("bind", picky.port.bind_udp(picky.at(0)));
    assert_eq!(ask(sock.as_ref(), &msg), None);
    assert_eq!(mem.sent().last().map(|d| d.1), Some(sa("9.9.9.9:53")));
}

#[tokio::test]
async fn datagrams_beyond_the_network_leave_through_a_socket_of_the_gateway() {
    let (net, mem) = network();
    let app = join_open(&net, "app");
    let sock = ok("bind", app.port.bind_udp(app.at(4000)));
    assert_eq!(mem.reached(), Vec::new(), "a socket costs the host nothing until it sends outside");

    assert_eq!(sock.try_send_to(b"ntp", sa("93.184.216.34:123")), Ok(3));
    assert_eq!(sock.try_send_to(b"again", sa("[::ffff:93.184.216.34]:123")), Ok(5));
    // The network is IPv4: an IPv6 address is beyond the gateway's reach for a member.
    assert_eq!(sock.try_send_to(b"ntp6", sa("[2001:db8::1]:123")), Err(Errno::Enetunreach));
    let binds: Vec<_> = mem.reached().into_iter().filter(|op| matches!(op, MemNetOp::BindUdp(_))).collect();
    assert_eq!(binds, [MemNetOp::BindUdp(sa("0.0.0.0:0"))], "one socket of the host, however many destinations");
    let sent = mem.sent();
    assert_eq!(sent.iter().map(|d| d.1).collect::<Vec<_>>(), [sa("93.184.216.34:123"), sa("93.184.216.34:123")]);
    assert_eq!(sock.local_addr(), Some(app.at(4000)), "the member still sees its own address");

    // Answers come back as they are. Nothing outside is taken for a member.
    let outside = sent.first().map(|d| d.0).unwrap_or_else(|| panic!("nothing sent"));
    assert!(mem.send_udp_to_guest(sa("10.42.0.2:5353"), outside, b"spoofed"));
    assert!(mem.send_udp_to_guest(sa("93.184.216.34:123"), outside, b"time"));
    let mut peeked = [0_u8; 16];
    assert_eq!(sock.try_recv_from(&mut peeked, true), Ok((4, sa("93.184.216.34:123"))));
    assert_eq!(recv(sock.as_ref()), Some((b"time".to_vec(), sa("93.184.216.34:123"))));
    assert_eq!(recv(sock.as_ref()), None);

    // A send the host has no room for waits for that socket, and only for it.
    mem.busy_udp_sends(1);
    assert_eq!(sock.try_send_to(b"later", sa("93.184.216.34:123")), Err(Errno::Eagain));
    assert!(ok("ready", within("room", sock.ready(HostInterest::WRITE)).await).writable);
    assert_eq!(sock.try_send_to(b"later", sa("93.184.216.34:123")), Ok(5));

    let before = mem.open_sockets();
    drop(sock);
    assert_eq!(mem.open_sockets(), before - 1, "the gateway's socket goes with the member's");
}

#[tokio::test]
async fn a_port_the_os_publishes_itself_is_a_socket_of_the_host_for_the_outside_only() {
    let (net, mem) = network();
    let (db, app) = (join(&net, "db"), join(&net, "app"));
    let _server = ok("bind", db.port.bind_udp(db.at(5300)));

    // What the OS's own configuration publishes is asked of the host as it is.
    let at = sa("0.0.0.0:15300");
    let published = ok("bind", app.port.bind_udp(at));
    let listener = ok("listen", app.port.listen_tcp(sa("0.0.0.0:18080"), 8));
    assert_eq!(mem.reached(), vec![MemNetOp::BindUdp(at), MemNetOp::Listen(sa("0.0.0.0:18080"))]);
    assert_eq!((published.local_addr(), listener.local_addr()), (Some(at), Some(sa("0.0.0.0:18080"))));

    // It hears the outside and answers it. It is no way onto the network or off it: a
    // datagram for the subnet is lost, and nothing outside is taken for a member.
    assert!(mem.send_udp_to_guest(sa("10.42.0.2:5300"), at, b"spoofed"));
    assert!(mem.send_udp_to_guest(sa("203.0.113.7:4000"), at, b"query"));
    assert_eq!(recv(published.as_ref()), Some((b"query".to_vec(), sa("203.0.113.7:4000"))));
    assert_eq!(recv(published.as_ref()), None);
    assert_eq!(published.try_send_to(b"answer", sa("203.0.113.7:4000")), Ok(6));
    assert_eq!(published.try_send_to(b"inside", db.at(5300)), Ok(6));
    assert_eq!(mem.sent(), vec![(at, sa("203.0.113.7:4000"), b"answer".to_vec())]);
}
