//! TCP on a virtual network: between members, out through the gateway, and in through it.

use wasmos_kernel::net::{HostTcpListener, MemNetOp};

use super::super::pipe::PIPE_CAPACITY;
use super::*;

async fn accept(listener: &dyn HostTcpListener) -> (Arc<dyn HostTcpStream>, SocketAddr) {
    ok("accept", within("accept", listener.accept()).await)
}

#[tokio::test]
async fn members_connect_to_each_other_in_memory() {
    let (net, mem) = network();
    let (db, app) = (join(&net, "db"), join(&net, "app"));
    let listener = ok("listen", db.port.listen_tcp(db.at(5432), 8));

    let client = ok("connect", connect(&app, db.at(5432)).await);
    let (server, peer) = accept(listener.as_ref()).await;
    // Each sees the other's address on the network, and its own.
    assert_eq!(peer.ip(), app.addr);
    assert!(peer.port() >= 49_152);
    assert_eq!((client.local_addr(), client.peer_addr()), (Some(peer), Some(db.at(5432))));
    assert_eq!((server.local_addr(), server.peer_addr()), (Some(db.at(5432)), Some(peer)));

    assert_eq!(client.try_write(b"select 1"), Ok(8));
    let mut peeked = [0_u8; 6];
    assert_eq!(server.try_read(&mut peeked, true), Ok(6));
    assert_eq!(ok("read", read_some(server.as_ref(), 64).await), b"select 1");
    assert_eq!(server.try_read(&mut peeked, false), Err(Errno::Eagain));
    assert_eq!(server.try_write(b"1"), Ok(1));
    assert_eq!(ok("read", read_some(client.as_ref(), 64).await), b"1");

    // One direction ends and the other goes on; then the end is closed.
    assert_eq!(client.shutdown(false, true), Ok(()));
    assert_eq!(client.try_write(b"more"), Err(Errno::Epipe));
    assert_eq!(ok("eof", read_some(server.as_ref(), 64).await), b"");
    assert_eq!(server.try_write(b"bye"), Ok(3));
    assert_eq!(ok("read", read_some(client.as_ref(), 64).await), b"bye");
    drop(client);
    let ready = ok("ready", within("closed", server.ready(HostInterest::WRITE)).await);
    assert!(ready.write_closed);
    assert_eq!(server.try_write(b"late"), Err(Errno::Epipe));
    assert_eq!(mem.reached(), Vec::new(), "a connection between members never reaches the host");
}

#[tokio::test]
async fn an_address_of_the_subnet_nobody_listens_at_is_refused_on_the_network() {
    let (net, mem) = network();
    let (db, app) = (join(&net, "db"), join_open(&net, "app"));
    let listener = ok("listen", db.port.listen_tcp(db.at(5432), 8));
    let nobody = [
        db.at(80),                 // a member, another port
        sa("10.42.0.99:5432"),     // no member
        sa("10.42.0.1:80"),        // the gateway
        sa("10.42.0.255:5432"),    // the broadcast address
        sa("[::ffff:10.42.0.99]:5432"),
    ];
    for target in nobody {
        assert_eq!(refused(connect(&app, target).await), Some(Errno::Econnrefused), "{target}");
    }
    // A listener that closes refuses what was waiting for it and what comes after.
    let waiting = ok("connect", connect(&app, db.at(5432)).await);
    drop(listener);
    assert_eq!(ok("eof", read_some(waiting.as_ref(), 8).await), b"");
    assert_eq!(refused(connect(&app, db.at(5432)).await), Some(Errno::Econnrefused));
    assert_eq!(mem.reached(), Vec::new());
}

#[tokio::test]
async fn a_listeners_backlog_bounds_the_connections_nobody_accepted() {
    let (net, _mem) = network();
    let (db, app) = (join(&net, "db"), join(&net, "app"));
    let listener = ok("listen", db.port.listen_tcp(db.at(5432), 2));
    let first = ok("connect", connect(&app, db.at(5432)).await);
    let second = ok("connect", connect(&app, db.at(5432)).await);

    // The third waits, as it would in a host's backlog, until one is accepted.
    let mut third = ok("connect", app.port.connect_tcp(db.at(5432)));
    assert!(still_waiting(&mut third).await);
    let (_server, _) = accept(listener.as_ref()).await;
    let third = ok("connect", within("room", third).await);
    drop((first, second, third));
}

#[tokio::test]
async fn what_a_connection_holds_is_charged_to_the_os_that_reads_it() {
    let (net, _mem) = network();
    let (db, app) = (join(&net, "db"), join(&net, "app"));
    let listener = ok("listen", db.port.listen_tcp(db.at(5432), 8));
    let client = ok("connect", connect(&app, db.at(5432)).await);
    let (server, _) = accept(listener.as_ref()).await;
    assert_eq!((db.budget.used(), app.budget.used()), (0, 0), "an idle connection holds nothing");

    // The reader's budget pays, and a direction holds no more than its capacity.
    let chunk = vec![7_u8; 100_000];
    assert_eq!(client.try_write(&chunk), Ok(100_000));
    assert_eq!((db.budget.used(), app.budget.used()), (100_000, 0));
    assert_eq!(client.try_write(&chunk), Ok(100_000));
    assert_eq!(client.try_write(&chunk), Ok(PIPE_CAPACITY - 200_000));
    assert_eq!(client.try_write(&chunk), Err(Errno::Eagain));
    assert_eq!(db.budget.used(), PIPE_CAPACITY as u64);
    let mut blocked = client.ready(HostInterest::WRITE);
    assert!(still_waiting(&mut blocked).await);
    assert_eq!(ok("read", read_some(server.as_ref(), 50_000).await).len(), 50_000);
    assert!(ok("ready", within("room", blocked).await).writable);
    assert_eq!(db.budget.used(), PIPE_CAPACITY as u64 - 50_000);

    // Closing the reader's end gives back what it had not read.
    drop(server);
    assert_eq!(db.budget.used(), 0);
    assert_eq!(client.try_write(&chunk), Err(Errno::Epipe));
}

#[tokio::test]
async fn a_reader_without_memory_refuses_and_its_budget_stays_where_it_was() {
    let (net, _mem) = network();
    let db = ok("db", join_as(&net, Attachment::new(&net, "db"), &NetworkConfig::default(), 10_000));
    let app = join(&net, "app");
    let listener = ok("listen", db.port.listen_tcp(db.at(5432), 8));
    let client = ok("connect", connect(&app, db.at(5432)).await);
    let (server, _) = accept(listener.as_ref()).await;

    // With nothing queued there is nothing to wait for: the write fails.
    assert_eq!(client.try_write(&[1_u8; 20_000]), Err(Errno::Enobufs));
    assert_eq!(db.budget.used(), 0);
    // With bytes queued the writer waits for the reader to take them.
    assert_eq!(client.try_write(&[1_u8; 8_000]), Ok(8_000));
    assert_eq!(client.try_write(&[1_u8; 8_000]), Err(Errno::Eagain));
    assert_eq!(db.budget.used(), 8_000);
    let mut starved = client.ready(HostInterest::WRITE);
    assert!(still_waiting(&mut starved).await, "a write that would be refused again is not woken");
    assert_eq!(ok("read", read_some(server.as_ref(), 8_000).await).len(), 8_000);
    assert!(ok("ready", within("room", starved).await).writable);
    assert_eq!(client.try_write(&[1_u8; 8_000]), Ok(8_000));
}

#[tokio::test]
async fn a_connection_beyond_the_network_is_the_gateways_and_shows_the_members_address() {
    let (net, mem) = network();
    let app = join_open(&net, "app");
    mem.serve_tcp(sa("93.184.216.34:443"));
    let stream = ok("connect", connect(&app, sa("93.184.216.34:443")).await);
    assert_eq!(mem.reached(), vec![MemNetOp::Connect(sa("93.184.216.34:443"))]);
    assert_eq!(stream.local_addr().map(|a| a.ip()), Some(app.addr.into()), "not an address of the host");
    assert_eq!(stream.peer_addr(), Some(sa("93.184.216.34:443")));
    let server = mem.accept_tcp(sa("93.184.216.34:443")).unwrap_or_else(|| panic!("no connection"));
    assert_eq!(stream.try_write(b"GET /"), Ok(5));
    assert_eq!(server.read_all(), b"GET /");

    assert_eq!(refused(connect(&app, sa("[2001:db8::1]:443")).await), Some(Errno::Enetunreach), "the network is IPv4");

    // A name query over TCP is passed to a resolver the member may reach; a member that
    // may reach none has no gateway to ask.
    mem.serve_tcp(sa("1.1.1.1:53"));
    let dns = ok("dns", connect(&app, sa("10.42.0.1:53")).await);
    assert_eq!(dns.peer_addr(), Some(sa("10.42.0.1:53")));
    assert!(mem.accept_tcp(sa("1.1.1.1:53")).is_some());
    let closed = join(&net, "closed");
    assert_eq!(refused(connect(&closed, sa("10.42.0.1:53")).await), Some(Errno::Econnrefused));
}

#[tokio::test]
async fn the_embedder_dials_a_member_through_the_gateway() {
    let (net, mem) = network();
    let db = join(&net, "db");
    let replica = ok("alias", join_as(
        &net,
        Attachment { aliases: vec!["replica".into()], ..Attachment::new(&net, "db") },
        &NetworkConfig::default(),
        1 << 20,
    ));
    assert_eq!(refused(net.dial("nobody", 5432).await.map(|_| ())), Some(Errno::Ehostunreach));
    assert_eq!(refused(net.dial("db", 5432).await.map(|_| ())), Some(Errno::Econnrefused));

    // Two members are called `db`; the one that listens is dialled.
    let listener = ok("listen", replica.port.listen_tcp(replica.at(5432), 8));
    for name in ["db", "DB", "replica", "10.42.0.3"] {
        let conn = ok(name, within("dial", net.dial(name, 5432)).await);
        let (server, peer) = accept(listener.as_ref()).await;
        assert_eq!(peer.ip(), net.gateway(), "{name}: the member sees the gateway");
        assert_eq!((conn.local_addr(), conn.peer_addr()), (Some(peer), Some(replica.at(5432))));
        ok("write", conn.send_all(b"ping").await);
        conn.finish();
        assert_eq!(ok("read", read_some(server.as_ref(), 8).await), b"ping");
        assert_eq!(server.try_write(b"pong"), Ok(4));
        drop(server);
        assert_eq!(ok("read", within("reply", conn.recv_to_end()).await), b"pong");
    }
    // Both directions of a dialled connection are the member's to pay for.
    let conn = ok("dial", net.dial("replica", 5432).await);
    let (server, _) = accept(listener.as_ref()).await;
    assert_eq!(server.try_write(&[0_u8; 1000]), Ok(1000));
    ok("write", conn.send_all(&[0_u8; 500]).await);
    assert_eq!((replica.budget.used(), db.budget.used()), (1500, 0));
    assert_eq!(mem.reached(), Vec::new());
}

#[tokio::test]
async fn a_published_address_leads_to_the_member_that_listens() {
    let (net, mem) = network();
    let web = join(&net, "web");
    let at = sa("0.0.0.0:18080");
    assert_eq!(net.publish(at, "web", 80), Ok(at));
    assert_eq!(mem.reached(), vec![MemNetOp::Listen(at)]);
    assert_eq!(refused(net.publish(at, "web", 81)), Some(Errno::Eaddrinuse));

    // Nobody listens yet: the connection is taken and closed.
    let early = mem.connect_to_guest(sa("203.0.113.7:5000"), at).unwrap_or_else(|| panic!("not published"));
    within("closed", async {
        while !early.guest_finished() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await;

    let listener = ok("listen", web.port.listen_tcp(web.at(80), 8));
    let outside = mem.connect_to_guest(sa("203.0.113.7:5001"), at).unwrap_or_else(|| panic!("not published"));
    let (server, peer) = accept(listener.as_ref()).await;
    assert_eq!(peer, sa("203.0.113.7:5001"), "a peer beyond the host is seen as itself");
    outside.write(b"GET / HTTP/1.0\r\n\r\n");
    assert_eq!(ok("read", read_some(server.as_ref(), 64).await), b"GET / HTTP/1.0\r\n\r\n");
    assert_eq!(server.try_write(b"200 OK"), Ok(6));
    drop(server);
    within("reply", async {
        let mut got = Vec::new();
        while got != b"200 OK" || !outside.guest_finished() {
            got.extend(outside.read_all());
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await;

    // A peer on this host is the gateway to the member.
    let local = mem.connect_to_guest(sa("127.0.0.1:6000"), at).unwrap_or_else(|| panic!("not published"));
    let (server, peer) = accept(listener.as_ref()).await;
    assert_eq!(peer.ip(), net.gateway());
    // Each end closes, and the gateway's part of the connection goes with them.
    local.finish();
    drop(server);

    // The address is the network's: it is given up when the network is gone.
    drop((listener, web, net));
    within("unpublished", async {
        while mem.open_sockets() > 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await;
}

#[tokio::test]
async fn close_with_unread_data_resets_peer_between_members() {
    let (net, _mem) = network();
    let (db, app) = (join(&net, "db"), join(&net, "app"));
    let listener = ok("listen", db.port.listen_tcp(db.at(5432), 8));

    // Close with unread data discards queued bytes for the peer and delivers ECONNRESET once.
    let client = ok("connect", connect(&app, db.at(5432)).await);
    let (server, _) = accept(listener.as_ref()).await;
    assert_eq!(client.try_write(b"unread-by-db"), Ok(12));
    assert_eq!(server.try_write(b"queued-for-app"), Ok(14));
    assert_eq!((db.budget.used(), app.budget.used()), (12, 14));
    drop(server);
    assert_eq!((db.budget.used(), app.budget.used()), (0, 0), "reset frees both sides' queued bytes");

    let ready = ok("ready", within("reset", client.ready(HostInterest::READ)).await);
    assert!(ready.error && ready.read_closed && ready.write_closed);
    let mut buf = [0_u8; 32];
    assert_eq!(client.try_read(&mut buf, true), Err(Errno::Econnreset), "peek must report without clearing");
    assert_eq!(client.try_read(&mut buf, false), Err(Errno::Econnreset));
    assert_eq!(client.try_read(&mut buf, false), Ok(0));
    assert_eq!(client.take_error(), None);
    assert_eq!(client.try_write(b"late"), Err(Errno::Epipe));

    // SO_ERROR (take_error) reports ECONNRESET once and clears it.
    let client2 = ok("connect2", connect(&app, db.at(5432)).await);
    let (server2, _) = accept(listener.as_ref()).await;
    assert_eq!(client2.try_write(b"unread"), Ok(6));
    drop(server2);
    assert_eq!(client2.take_error(), Some(Errno::Econnreset));
    assert_eq!(client2.take_error(), None);
    assert_eq!(client2.try_read(&mut buf, false), Ok(0));
}

#[tokio::test]
async fn so_linger_zero_resets_between_members_while_clean_close_gives_eof() {
    let (net, _mem) = network();
    let (db, app) = (join(&net, "db"), join(&net, "app"));
    let listener = ok("listen", db.port.listen_tcp(db.at(5432), 8));

    // Linger zero resets even with nothing unread, discarding queued data.
    let client = ok("connect", connect(&app, db.at(5432)).await);
    let (server, _) = accept(listener.as_ref()).await;
    assert_eq!(server.try_write(b"discard-me"), Ok(10));
    server.set_linger_zero(true);
    drop(server);
    assert_eq!(app.budget.used(), 0);

    let ready = ok("ready", within("linger-reset", client.ready(HostInterest::READ)).await);
    assert!(ready.error);
    let mut buf = [0_u8; 32];
    assert_eq!(client.try_read(&mut buf, false), Err(Errno::Econnreset));
    assert_eq!(client.try_read(&mut buf, false), Ok(0));
    assert_eq!(client.try_write(b"late"), Err(Errno::Epipe));

    // Clean close with nothing unread keeps queued data and ends with EOF.
    let client2 = ok("connect2", connect(&app, db.at(5432)).await);
    let (server2, _) = accept(listener.as_ref()).await;
    assert_eq!(server2.try_write(b"keep-me"), Ok(7));
    drop(server2);
    let ready2 = ok("ready2", within("clean-close", client2.ready(HostInterest::READ)).await);
    assert!(!ready2.error);
    assert_eq!(client2.take_error(), None);
    assert_eq!(ok("read", read_some(client2.as_ref(), 32).await), b"keep-me");
    assert_eq!(ok("eof", read_some(client2.as_ref(), 32).await), b"");
}

#[tokio::test]
async fn kernel_sockets_deliver_vnet_resets_and_so_linger_zero() {
    use wasmos_abi::linux::{AF_INET, POLLERR, POLLHUP, SOCK_STREAM, SOL_SOCKET, SO_ERROR, SO_LINGER};
    use wasmos_abi::wire::Linger;
    use wasmos_kernel::net::{GuestSockAddr, NetSubsystem, NetWakeQueue};

    let (net, _mem) = network();
    let cfg_db = NetworkConfig::default();
    let cfg_app = NetworkConfig::default();
    let db_budget = MemoryBudget::new(1 << 20);
    let app_budget = MemoryBudget::new(1 << 20);
    let db_j = ok("db", Attachment::new(&net, "db").join(&cfg_db, &db_budget).map_err(|e| e.to_string()));
    let app_j = ok("app", Attachment::new(&net, "app").join(&cfg_app, &app_budget).map_err(|e| e.to_string()));
    let mut db_net = NetSubsystem::with_host_net(
        NetworkConfig { link: Some(db_j.link), ..cfg_db },
        db_budget,
        NetWakeQueue::new(),
        db_j.port,
    );
    let mut app_net = NetSubsystem::with_host_net(
        NetworkConfig { link: Some(app_j.link), ..cfg_app },
        app_budget,
        NetWakeQueue::new(),
        app_j.port,
    );

    let srv = ok("srv", db_net.create_socket(i32::from(AF_INET), SOCK_STREAM, 0)).0;
    let at = GuestSockAddr::Inet(db_j.link.at(8080));
    ok("bind", db_net.bind_socket(srv, at.clone()));
    ok("listen", db_net.listen_socket(srv, 8));

    let cli = ok("cli", app_net.create_socket(i32::from(AF_INET), SOCK_STREAM, 0)).0;
    assert_eq!(app_net.start_or_poll_connect(cli, &at), Ok(false));
    let acc = within("connect+accept", async {
        let mut accepted = None;
        loop {
            if accepted.is_none() {
                if let Ok(Some((id, _, _, _))) = db_net.try_accept(srv, 0) {
                    accepted = Some(id);
                }
            }
            if app_net.start_or_poll_connect(cli, &at) == Ok(true) {
                if let Some(id) = accepted {
                    return id;
                }
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await;

    // Server sets SO_LINGER {1, 0}, queues data, and closes with nothing unread.
    let abort = Linger { l_onoff: 1, l_linger: 0 }.encode();
    ok("setsockopt", db_net.setsockopt(acc, SOL_SOCKET, SO_LINGER, &abort));
    assert_eq!(db_net.try_send_socket(acc, b"discard", None, Vec::new()), Ok(Some(7)));
    let _ = db_net.close_socket(acc);

    // Wait for the aborted notifier task to drop its Arc<PipeEnd>.
    within("poll-reset", async {
        while (app_net.poll_socket(cli) & (POLLERR | POLLHUP)) != (POLLERR | POLLHUP) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await;

    let so_err = ok("so_error", app_net.getsockopt(cli, SOL_SOCKET, SO_ERROR, 1));
    assert_eq!(so_err, (Errno::Econnreset as i32).to_le_bytes().to_vec());
    assert_eq!(app_net.try_send_socket(cli, b"x", None, Vec::new()), Err(Errno::Epipe));
    let _ = app_net.close_socket(cli);
    let _ = db_net.close_socket(srv);
}
