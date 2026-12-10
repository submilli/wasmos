use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

use wasmos_abi::linux::{AF_INET, AF_UNIX, POLLOUT, SOCK_STREAM, SOL_SOCKET, SO_REUSEADDR};
use wasmos_abi::Errno;

use crate::budget::MemoryBudget;
use crate::event::NetWakeQueue;

use super::{GuestSockAddr, NetSubsystem, NetworkConfig};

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
