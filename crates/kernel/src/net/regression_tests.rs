use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::Arc;

use wasmos_abi::linux::{
    AF_INET, AF_INET6, AF_UNIX, IPPROTO_IPV6, IPV6_V6ONLY, POLLOUT, SOCK_STREAM, SOL_SOCKET,
    SO_REUSEADDR,
};
use wasmos_abi::Errno;

use crate::budget::MemoryBudget;
use crate::event::NetWakeQueue;

use super::{GuestSockAddr, MemHostNet, NetSubsystem, NetworkConfig, PortMapping};

#[test]
fn active_listener_rejects_duplicate_bind_even_with_reuseaddr() {
    let budget = MemoryBudget::new(8 << 20);
    let mut net = NetSubsystem::new(NetworkConfig::default(), budget, NetWakeQueue::new());
    let addr = GuestSockAddr::Inet(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)));

    let (s1, _, _) = net
        .create_socket(i32::from(AF_INET), SOCK_STREAM, 0)
        .unwrap_or((0, false, false));
    assert_eq!(
        net.setsockopt(s1, SOL_SOCKET, SO_REUSEADDR, &1_i32.to_le_bytes()),
        Ok(())
    );
    assert!(net.bind_socket(s1, addr).is_ok());
    assert_eq!(net.listen_socket(s1, 16), Ok(()));
    let bound_res = net.getsockname(s1);
    assert!(bound_res.is_ok(), "getsockname failed: {bound_res:?}");
    let Ok((_, bound1)) = bound_res else { return };

    let (s2, _, _) = net
        .create_socket(i32::from(AF_INET), SOCK_STREAM, 0)
        .unwrap_or((0, false, false));
    assert_eq!(
        net.setsockopt(s2, SOL_SOCKET, SO_REUSEADDR, &1_i32.to_le_bytes()),
        Ok(())
    );
    assert_eq!(net.bind_socket(s2, bound1.clone()), Err(Errno::Eaddrinuse));

    assert!(net.close_socket(s1).is_empty());
    assert!(net.bind_socket(s2, bound1).is_ok());
    assert_eq!(net.listen_socket(s2, 16), Ok(()));
}

#[test]
fn in_store_stream_enforces_buffer_backpressure_and_wakes_on_read() {
    let budget = MemoryBudget::new(8 << 20);
    let mut net = NetSubsystem::new(NetworkConfig::default(), budget, NetWakeQueue::new());
    let (a, b, _, _) = net
        .create_socketpair(i32::from(AF_UNIX), SOCK_STREAM, 0)
        .unwrap_or((0, 0, false, false));
    let big = vec![0xab_u8; 512 * 1024];
    let first = net.try_send_socket(a, &big, None, Vec::new());
    assert!(
        matches!(first, Ok(Some(n)) if n > 0 && n < big.len()),
        "expected bounded write, got {first:?}"
    );
    assert_eq!(net.try_send_socket(a, b"x", None, Vec::new()), Ok(None));
    assert_eq!(net.poll_socket(a) & POLLOUT, 0);
    assert!(matches!(
        net.try_recv_socket(b, 64 * 1024, 0),
        Ok(Some((data, _, _, _))) if data.len() == 64 * 1024
    ));
    assert_ne!(net.poll_socket(a) & POLLOUT, 0);
    assert_eq!(net.try_send_socket(a, b"x", None, Vec::new()), Ok(Some(1)));
}

#[test]
fn scm_rights_stays_aligned_to_stream_offset_across_plain_sends() {
    let budget = MemoryBudget::new(8 << 20);
    let mut net = NetSubsystem::new(NetworkConfig::default(), budget, NetWakeQueue::new());
    let (a, b, _, _) = net
        .create_socketpair(i32::from(AF_UNIX), SOCK_STREAM, 0)
        .unwrap_or((0, 0, false, false));

    // Plain write (e.g. forkserver HMAC handshake) followed by SCM_RIGHTS message,
    // followed by a second SCM_RIGHTS message.
    assert_eq!(net.try_send_socket(a, b"auth-header", None, Vec::new()), Ok(Some(11)));
    assert_eq!(net.try_send_socket(a, b"X", None, vec![101, 102]), Ok(Some(1)));
    assert_eq!(net.try_send_socket(a, b"Y", None, vec![201]), Ok(Some(1)));

    // Reading more than 11 bytes must stop at the SCM_RIGHTS boundary and not steal fds.
    assert_eq!(
        net.try_recv_socket(b, 64, 0),
        Ok(Some((b"auth-header".to_vec(), Some(GuestSockAddr::UnixUnnamed), Vec::new(), false)))
    );
    // Next read lands on the first SCM_RIGHTS message and stops before the second.
    assert_eq!(
        net.try_recv_socket(b, 64, 0),
        Ok(Some((b"X".to_vec(), Some(GuestSockAddr::UnixUnnamed), vec![101, 102], false)))
    );
    // Final read delivers the second SCM_RIGHTS message cleanly.
    assert_eq!(
        net.try_recv_socket(b, 64, 0),
        Ok(Some((b"Y".to_vec(), Some(GuestSockAddr::UnixUnnamed), vec![201], false)))
    );
}

#[tokio::test]
async fn ipv6_v6only_and_ipv4_listeners_coexist_on_same_port() {
    let budget = MemoryBudget::new(8 << 20);
    let mem = MemHostNet::new();
    let mut cfg = NetworkConfig::default();
    let pm = PortMapping::parse("127.0.0.1:15432:5432");
    assert!(pm.is_ok(), "port mapping parse failed: {pm:?}");
    if let Ok(mapping) = pm {
        cfg.published_ports.push(mapping);
    }
    let mut net = NetSubsystem::with_host_net(cfg, budget, NetWakeQueue::new(), Arc::new(mem.clone()));

    // Bind [::]:5432 with IPV6_V6ONLY = 1 (as PostgreSQL does when listen_addresses='*').
    let (v6, _, _) = net.create_socket(i32::from(AF_INET6), SOCK_STREAM, 0).unwrap_or((0, false, false));
    assert_eq!(net.setsockopt(v6, IPPROTO_IPV6, IPV6_V6ONLY, &1_i32.to_le_bytes()), Ok(()));
    let addr6 = GuestSockAddr::Inet(SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 5432, 0, 0)));
    assert_eq!(net.bind_socket(v6, addr6), Ok(None));
    assert_eq!(net.listen_socket(v6, 16), Ok(()));
    assert!(mem.reached().is_empty(), "v6only listener must not steal IPv4 published port");

    // Bind 0.0.0.0:5432 on the same port — must succeed and take the IPv4 published port.
    let (v4, _, _) = net.create_socket(i32::from(AF_INET), SOCK_STREAM, 0).unwrap_or((0, false, false));
    let addr4 = GuestSockAddr::Inet(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 5432)));
    assert_eq!(net.bind_socket(v4, addr4), Ok(None));
    assert_eq!(net.listen_socket(v4, 16), Ok(()));
    assert_eq!(mem.reached().len(), 1);

    // IPv4 client connects to the IPv4 listener and reports an IPv4 peer address.
    let (c4, _, _) = net.create_socket(i32::from(AF_INET), SOCK_STREAM, 0).unwrap_or((0, false, false));
    let dst4 = GuestSockAddr::Inet(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 5432)));
    assert_eq!(net.start_or_poll_connect(c4, &dst4), Ok(true));
    let acc4 = net.try_accept(v4, 0);
    assert!(
        matches!(acc4, Ok(Some((_, GuestSockAddr::Inet(SocketAddr::V4(p)), _, _))) if *p.ip() == Ipv4Addr::LOCALHOST),
        "expected IPv4 accept on v4 listener, got {acc4:?}"
    );
    assert_eq!(net.try_accept(v6, 0), Ok(None));

    // IPv6 client connects to the IPv6 listener.
    let (c6, _, _) = net.create_socket(i32::from(AF_INET6), SOCK_STREAM, 0).unwrap_or((0, false, false));
    let dst6 = GuestSockAddr::Inet(SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 5432, 0, 0)));
    assert_eq!(net.start_or_poll_connect(c6, &dst6), Ok(true));
    let acc6 = net.try_accept(v6, 0);
    assert!(
        matches!(acc6, Ok(Some((_, GuestSockAddr::Inet(SocketAddr::V6(p)), _, _))) if *p.ip() == Ipv6Addr::LOCALHOST),
        "expected IPv6 accept on v6 listener, got {acc6:?}"
    );

    // Dual-stack IPv6 (IPV6_V6ONLY = 0) on another port conflicts with IPv4 and accepts IPv4 connects.
    let (ds, _, _) = net.create_socket(i32::from(AF_INET6), SOCK_STREAM, 0).unwrap_or((0, false, false));
    let ds_addr = GuestSockAddr::Inet(SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 5433, 0, 0)));
    assert_eq!(net.bind_socket(ds, ds_addr), Ok(None));
    assert_eq!(net.listen_socket(ds, 16), Ok(()));
    let (dup4, _, _) = net.create_socket(i32::from(AF_INET), SOCK_STREAM, 0).unwrap_or((0, false, false));
    let dup4_addr = GuestSockAddr::Inet(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 5433)));
    assert_eq!(net.bind_socket(dup4, dup4_addr), Err(Errno::Eaddrinuse));
    let (c4_ds, _, _) = net.create_socket(i32::from(AF_INET), SOCK_STREAM, 0).unwrap_or((0, false, false));
    let dst4_ds = GuestSockAddr::Inet(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 5433)));
    assert_eq!(net.start_or_poll_connect(c4_ds, &dst4_ds), Ok(true));
    assert!(matches!(net.try_accept(ds, 0), Ok(Some(_))));
}
