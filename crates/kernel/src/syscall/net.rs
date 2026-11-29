//! Engine-free socket and networking syscalls (`socket`, `socketpair`, `bind`, `listen`,
//! `accept`, `accept4`, `connect`, `getsockname`, `getpeername`, `setsockopt`, `getsockopt`,
//! `shutdown`, plus re-exported `sendto`/`recvfrom`/`sendmsg`/`recvmsg`/`sendmmsg`/`recvmmsg`).

#[path = "net_msg.rs"]
mod msg;
pub use msg::*;

use wasmos_abi::Errno;
use wasmos_abi::linux::{AF_INET, O_NONBLOCK, O_RDWR, SOCK_CLOEXEC, SOCK_NONBLOCK};

use crate::fd::{FdEntry, OpenFileKind, alloc_lowest_fd};
use crate::mem::GuestMemory;
use crate::net::GuestSockAddr;
use crate::state::{KernelState, WaitReason};

use super::{SuspendError, SyscallEnv, check_and_deliver_signals};

/// Resolves `fd` in the active process to `(sock_id, is_nonblocking)`.
pub fn lookup_socket_fd(kernel: &KernelState, fd: i32) -> Result<(u64, bool), Errno> {
    let p = kernel.active_proc()?;
    let entry = p.fds.get(&fd).ok_or(Errno::Ebadf)?;
    let ofd = kernel.open_files.get(&entry.ofd_id).ok_or(Errno::Ebadf)?;
    match ofd.kind {
        OpenFileKind::Socket(sock_id) => Ok((sock_id, (ofd.status_flags & O_NONBLOCK) != 0)),
        _ => Err(Errno::Enotsock),
    }
}

/// Writes a truncated-to-fit `sockaddr` (or `getsockopt` value) and updates `*addrlen_ptr`.
pub fn write_sockaddr_out(
    mem: &mut dyn GuestMemory,
    addr_ptr: u64,
    addrlen_ptr: u64,
    encoded: &[u8],
) -> Result<(), Errno> {
    if addrlen_ptr == 0 {
        return Ok(());
    }
    let max_len = mem.read_u32(addrlen_ptr)?;
    if addr_ptr != 0 && max_len > 0 {
        let take = usize::try_from(max_len).unwrap_or(0).min(encoded.len());
        if let Some(slice) = encoded.get(..take) {
            mem.write_bytes(addr_ptr, slice)?;
        }
    }
    let actual_len = u32::try_from(encoded.len()).unwrap_or(0);
    mem.write_u32(addrlen_ptr, actual_len)
}

fn install_socket_fd(
    kernel: &mut KernelState,
    sock_id: u64,
    nonblock: bool,
    cloexec: bool,
) -> Result<(i32, u64), Errno> {
    let status = if nonblock { O_RDWR | O_NONBLOCK } else { O_RDWR };
    let ofd_id = kernel.alloc_ofd(OpenFileKind::Socket(sock_id), status);
    let res = kernel.active_proc_mut().and_then(|p| {
        let fd = alloc_lowest_fd(&p.fds, 0)?;
        p.fds.insert(fd, FdEntry { ofd_id, cloexec });
        Ok(fd)
    });
    match res {
        Ok(fd) => Ok((fd, ofd_id)),
        Err(e) => {
            kernel.release_ofd(ofd_id);
            Err(e)
        }
    }
}

/// `SYS_socket` (`nr = 198`).
pub fn sys_socket(
    env: &mut dyn SyscallEnv,
    domain: i32,
    sock_type: i32,
    protocol: i32,
) -> Result<i64, Errno> {
    let kernel = env.kernel_mut();
    let _ = kernel.active_proc()?;
    let (sock_id, nonblock, cloexec) = kernel.net.create_socket(domain, sock_type, protocol)?;
    let (fd, _) = install_socket_fd(kernel, sock_id, nonblock, cloexec)?;
    Ok(i64::from(fd))
}

/// `SYS_socketpair` (`nr = 199`).
pub fn sys_socketpair(
    env: &mut dyn SyscallEnv,
    domain: i32,
    sock_type: i32,
    protocol: i32,
    sv_ptr: u64,
) -> Result<i64, Errno> {
    let (fd_a, fd_b, ofd_a, ofd_b) = {
        let kernel = env.kernel_mut();
        let _ = kernel.active_proc()?;
        let (id_a, id_b, nonblock, cloexec) =
            kernel.net.create_socketpair(domain, sock_type, protocol)?;
        let (fd_a, ofd_a) = match install_socket_fd(kernel, id_a, nonblock, cloexec) {
            Ok(v) => v,
            Err(e) => {
                let _ = kernel.net.close_socket(id_b);
                return Err(e);
            }
        };
        let (fd_b, ofd_b) = match install_socket_fd(kernel, id_b, nonblock, cloexec) {
            Ok(v) => v,
            Err(e) => {
                if let Ok(p) = kernel.active_proc_mut() {
                    p.fds.remove(&fd_a);
                }
                kernel.release_ofd(ofd_a);
                return Err(e);
            }
        };
        (fd_a, fd_b, ofd_a, ofd_b)
    };
    let mut pair = [0_u8; 8];
    if let Some(s) = pair.get_mut(0..4) { s.copy_from_slice(&fd_a.to_le_bytes()); }
    if let Some(s) = pair.get_mut(4..8) { s.copy_from_slice(&fd_b.to_le_bytes()); }
    if let Err(e) = env.write_bytes(sv_ptr, &pair) {
        let kernel = env.kernel_mut();
        if let Ok(p) = kernel.active_proc_mut() {
            p.fds.remove(&fd_a);
            p.fds.remove(&fd_b);
        }
        kernel.release_ofd(ofd_a);
        kernel.release_ofd(ofd_b);
        return Err(e);
    }
    Ok(0)
}

/// `SYS_bind` (`nr = 200`).
pub fn sys_bind(env: &mut dyn SyscallEnv, fd: i32, addr_ptr: u64, addrlen: i32) -> Result<i64, Errno> {
    if !(2..=128).contains(&addrlen) {
        return Err(Errno::Einval);
    }
    let (sock_id, cwd, umask) = {
        let k = env.kernel();
        let (sock_id, _) = lookup_socket_fd(k, fd)?;
        let p = k.active_proc()?;
        (sock_id, p.cwd.clone(), p.umask)
    };
    let raw = env.read_bytes(addr_ptr, u64::try_from(addrlen).unwrap_or(0))?;
    let parsed = GuestSockAddr::decode(&raw, &cwd)?;
    let k = env.kernel_mut();
    if let GuestSockAddr::UnixPath(ref path) = parsed {
        k.vfs.create_unix_socket(path, 0o777 & !umask)?;
    }
    let _ = k.net.bind_socket(sock_id, parsed)?;
    Ok(0)
}

/// `SYS_listen` (`nr = 201`).
pub fn sys_listen(env: &mut dyn SyscallEnv, fd: i32, _backlog: i32) -> Result<i64, Errno> {
    let (sock_id, _) = lookup_socket_fd(env.kernel(), fd)?;
    env.kernel_mut().net.listen_socket(sock_id)?;
    Ok(0)
}

/// `SYS_accept` (`nr = 202`).
pub fn sys_accept(
    env: &mut dyn SyscallEnv,
    fd: i32,
    addr_ptr: u64,
    addrlen_ptr: u64,
) -> Result<Result<i64, Errno>, SuspendError> {
    sys_accept4(env, fd, addr_ptr, addrlen_ptr, 0)
}

/// `SYS_accept4` (`nr = 242`).
pub fn sys_accept4(
    env: &mut dyn SyscallEnv,
    fd: i32,
    addr_ptr: u64,
    addrlen_ptr: u64,
    flags: i32,
) -> Result<Result<i64, Errno>, SuspendError> {
    if (flags & !(SOCK_NONBLOCK | SOCK_CLOEXEC)) != 0 {
        return Ok(Err(Errno::Einval));
    }
    loop {
        if check_and_deliver_signals(env, true, false)? {
            return Ok(Err(Errno::Eintr));
        }
        let (sock_id, listener_nonblock, sock_family) = {
            let k = env.kernel();
            let (sid, nb) = match lookup_socket_fd(k, fd) {
                Ok(v) => v,
                Err(e) => return Ok(Err(e)),
            };
            (sid, nb, k.net.sockets.get(&sid).map_or(AF_INET, |e| e.domain))
        };

        match env.kernel_mut().net.try_accept(sock_id, flags) {
            Ok(Some((new_sock_id, peer_addr, child_nb, child_cloexec))) => {
                let (new_fd, _) =
                    match install_socket_fd(env.kernel_mut(), new_sock_id, child_nb, child_cloexec)
                    {
                        Ok(v) => v,
                        Err(e) => return Ok(Err(e)),
                    };
                if addr_ptr != 0 && addrlen_ptr != 0 {
                    let encoded = peer_addr.encode_for_family(sock_family);
                    if let Err(e) = write_sockaddr_out(env, addr_ptr, addrlen_ptr, &encoded) {
                        return Ok(Err(e));
                    }
                }
                return Ok(Ok(i64::from(new_fd)));
            }
            Ok(None) => {
                if listener_nonblock {
                    return Ok(Err(Errno::Eagain));
                }
                env.kernel_mut().set_active_wait(WaitReason::NetIo);
                env.suspend()?;
            }
            Err(e) => return Ok(Err(e)),
        }
    }
}

/// `SYS_connect` (`nr = 203`).
pub fn sys_connect(
    env: &mut dyn SyscallEnv,
    fd: i32,
    addr_ptr: u64,
    addrlen: i32,
) -> Result<Result<i64, Errno>, SuspendError> {
    if !(2..=128).contains(&addrlen) {
        return Ok(Err(Errno::Einval));
    }
    let setup = (|| -> Result<_, Errno> {
        let k = env.kernel();
        let (sid, nb) = lookup_socket_fd(k, fd)?;
        let cwd = k.active_proc()?.cwd.clone();
        let raw = env.read_bytes(addr_ptr, u64::try_from(addrlen).unwrap_or(0))?;
        Ok((sid, nb, GuestSockAddr::decode(&raw, &cwd)?))
    })();
    let (sock_id, nonblock, target) = match setup {
        Ok(v) => v,
        Err(e) => return Ok(Err(e)),
    };

    loop {
        match env.kernel_mut().net.start_or_poll_connect(sock_id, &target) {
            Ok(true) => return Ok(Ok(0)),
            Ok(false) => {
                if nonblock {
                    return Ok(Err(Errno::Einprogress));
                }
                if check_and_deliver_signals(env, true, false)? {
                    return Ok(Err(Errno::Eintr));
                }
                env.kernel_mut().set_active_wait(WaitReason::NetIo);
                env.suspend()?;
            }
            Err(e) => return Ok(Err(e)),
        }
    }
}

fn getsockname_inner(
    env: &mut dyn SyscallEnv,
    fd: i32,
    addr_ptr: u64,
    addrlen_ptr: u64,
    peer: bool,
) -> Result<i64, Errno> {
    let (sock_id, _) = lookup_socket_fd(env.kernel(), fd)?;
    let (fam, addr) = if peer {
        env.kernel().net.getpeername(sock_id)?
    } else {
        env.kernel().net.getsockname(sock_id)?
    };
    let encoded = addr.encode_for_family(fam);
    write_sockaddr_out(env, addr_ptr, addrlen_ptr, &encoded)?;
    Ok(0)
}

/// `SYS_getsockname` (`nr = 204`).
pub fn sys_getsockname(env: &mut dyn SyscallEnv, fd: i32, addr_ptr: u64, addrlen_ptr: u64) -> Result<i64, Errno> {
    getsockname_inner(env, fd, addr_ptr, addrlen_ptr, false)
}

/// `SYS_getpeername` (`nr = 205`).
pub fn sys_getpeername(env: &mut dyn SyscallEnv, fd: i32, addr_ptr: u64, addrlen_ptr: u64) -> Result<i64, Errno> {
    getsockname_inner(env, fd, addr_ptr, addrlen_ptr, true)
}

/// `SYS_setsockopt` (`nr = 208`).
pub fn sys_setsockopt(
    env: &mut dyn SyscallEnv,
    fd: i32,
    level: i32,
    optname: i32,
    optval_ptr: u64,
    optlen: i32,
) -> Result<i64, Errno> {
    let (sock_id, _) = lookup_socket_fd(env.kernel(), fd)?;
    let raw = if optval_ptr != 0 && optlen > 0 {
        env.read_bytes(optval_ptr, u64::try_from(optlen.min(256)).unwrap_or(0))?
    } else {
        Vec::new()
    };
    env.kernel_mut().net.setsockopt(sock_id, level, optname, &raw)?;
    Ok(0)
}

/// `SYS_getsockopt` (`nr = 209`).
pub fn sys_getsockopt(
    env: &mut dyn SyscallEnv,
    fd: i32,
    level: i32,
    optname: i32,
    optval_ptr: u64,
    optlen_ptr: u64,
) -> Result<i64, Errno> {
    let (sock_id, _) = lookup_socket_fd(env.kernel(), fd)?;
    let caller_pid = env.kernel().current_pid;
    let val = env.kernel().net.getsockopt(sock_id, level, optname, caller_pid)?;
    write_sockaddr_out(env, optval_ptr, optlen_ptr, &val)?;
    Ok(0)
}

/// `SYS_shutdown` (`nr = 210`).
pub fn sys_shutdown(env: &mut dyn SyscallEnv, fd: i32, how: i32) -> Result<i64, Errno> {
    let (sock_id, _) = lookup_socket_fd(env.kernel(), fd)?;
    env.kernel_mut().net.shutdown_socket(sock_id, how)?;
    Ok(0)
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

    use wasmos_abi::linux::{
        AF_UNIX, IPPROTO_TCP, MSG_CMSG_CLOEXEC, MSG_NOSIGNAL, SHUT_WR, SO_REUSEADDR, SOCK_STREAM,
        SOL_SOCKET, TCP_NODELAY,
    };
    use wasmos_abi::wire::IoVec;

    use super::*;
    use crate::syscall::TestSyscallEnv;

    fn write_msghdr(env: &mut TestSyscallEnv, addr: u64, iov: u64, iovlen: i32, ctrl: u64, clen: u32) {
        let mut h = [0_u8; 56];
        if let Some(s) = h.get_mut(16..24) { s.copy_from_slice(&iov.to_le_bytes()); }
        if let Some(s) = h.get_mut(24..28) { s.copy_from_slice(&iovlen.to_le_bytes()); }
        if let Some(s) = h.get_mut(32..40) { s.copy_from_slice(&ctrl.to_le_bytes()); }
        if let Some(s) = h.get_mut(40..44) { s.copy_from_slice(&clen.to_le_bytes()); }
        assert_eq!(env.write_bytes(addr, &h), Ok(()));
    }

    #[test]
    fn unix_socketpair_passes_scm_rights_and_mmsg_batches() {
        let mut env = TestSyscallEnv::new();
        assert_eq!(sys_socketpair(&mut env, i32::from(AF_UNIX), SOCK_STREAM, 0, 0x2000), Ok(0));
        let (Ok(fd_a), Ok(fd_b)) = (env.read_i32(0x2000), env.read_i32(0x2004)) else {
            panic!("failed reading socketpair fds");
        };

        // Pass stdout (fd 1) across `fd_a -> fd_b` via `SCM_RIGHTS` in `sendmsg` / `recvmsg`.
        assert_eq!(env.write_bytes(0x2100, b"hi!"), Ok(()));
        assert_eq!(env.write_bytes(0x2120, &IoVec { iov_base: 0x2100, iov_len: 3 }.encode()), Ok(()));
        let mut cmsg = [0_u8; 24];
        if let Some(s) = cmsg.get_mut(0..4) { s.copy_from_slice(&20_u32.to_le_bytes()); }
        if let Some(s) = cmsg.get_mut(8..12) { s.copy_from_slice(&SOL_SOCKET.to_le_bytes()); }
        if let Some(s) = cmsg.get_mut(12..16) { s.copy_from_slice(&1_i32.to_le_bytes()); }
        if let Some(s) = cmsg.get_mut(16..20) { s.copy_from_slice(&1_i32.to_le_bytes()); }
        assert_eq!(env.write_bytes(0x2200, &cmsg), Ok(()));
        write_msghdr(&mut env, 0x2300, 0x2120, 1, 0x2200, 24);
        assert_eq!(sys_sendmsg(&mut env, fd_a, 0x2300, 0), Ok(Ok(3)));

        assert_eq!(env.write_bytes(0x2420, &IoVec { iov_base: 0x2400, iov_len: 8 }.encode()), Ok(()));
        write_msghdr(&mut env, 0x2500, 0x2420, 1, 0x2600, 24);
        assert_eq!(sys_recvmsg(&mut env, fd_b, 0x2500, MSG_CMSG_CLOEXEC), Ok(Ok(3)));
        assert_eq!(env.read_bytes(0x2400, 3), Ok(b"hi!".to_vec()));
        let Ok(received_fd) = env.read_i32(0x2610) else { panic!("missing cmsg fd") };
        assert!(received_fd >= 5);
        assert!(env.kernel.active_proc().is_ok_and(|p| p.fds.get(&received_fd).is_some_and(|e| e.cloexec)));

        // Exercise `sendmmsg` / `recvmmsg` (2-message `mmsghdr` vector).
        assert_eq!(env.write_bytes(0x2700, b"one!two!"), Ok(()));
        assert_eq!(env.write_bytes(0x2720, &IoVec { iov_base: 0x2700, iov_len: 4 }.encode()), Ok(()));
        assert_eq!(env.write_bytes(0x2730, &IoVec { iov_base: 0x2704, iov_len: 4 }.encode()), Ok(()));
        write_msghdr(&mut env, 0x2800, 0x2720, 1, 0, 0);
        write_msghdr(&mut env, 0x2840, 0x2730, 1, 0, 0);
        assert_eq!(sys_sendmmsg(&mut env, fd_a, 0x2800, 2, 0), Ok(Ok(2)));

        assert_eq!(env.write_bytes(0x2920, &IoVec { iov_base: 0x2900, iov_len: 8 }.encode()), Ok(()));
        write_msghdr(&mut env, 0x2a00, 0x2920, 1, 0, 0);
        assert_eq!(sys_recvmmsg(&mut env, fd_b, 0x2a00, 1, 0), Ok(Ok(1)));
        assert_eq!(env.read_bytes(0x2900, 8), Ok(b"one!two!".to_vec()));
        assert_eq!(env.read_u32(0x2a38), Ok(8));
    }

    #[test]
    fn in_store_loopback_tcp_lifecycle_operates_without_host_sockets() {
        let mut env = TestSyscallEnv::new();
        let Ok(srv_i64) = sys_socket(&mut env, i32::from(AF_INET), SOCK_STREAM | SOCK_NONBLOCK, 0) else {
            panic!("server socket failed");
        };
        let srv_fd = i32::try_from(srv_i64).unwrap_or(-1);
        assert_eq!(env.write_i32(0x3000, 1), Ok(()));
        assert_eq!(sys_setsockopt(&mut env, srv_fd, SOL_SOCKET, SO_REUSEADDR, 0x3000, 4), Ok(0));
        assert_eq!(sys_setsockopt(&mut env, srv_fd, IPPROTO_TCP, TCP_NODELAY, 0x3000, 4), Ok(0));
        assert_eq!(env.write_u32(0x3010, 4), Ok(()));
        assert_eq!(sys_getsockopt(&mut env, srv_fd, SOL_SOCKET, SO_REUSEADDR, 0x3020, 0x3010), Ok(0));
        assert_eq!(env.read_i32(0x3020), Ok(1));

        let bind_sa = GuestSockAddr::Inet(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 18_080)));
        let raw_sa = bind_sa.encode_for_family(AF_INET);
        assert_eq!(env.write_bytes(0x3100, &raw_sa), Ok(()));
        assert_eq!(sys_bind(&mut env, srv_fd, 0x3100, 16), Ok(0));
        assert_eq!(sys_listen(&mut env, srv_fd, 16), Ok(0));
        assert_eq!(sys_accept(&mut env, srv_fd, 0, 0), Ok(Err(Errno::Eagain)));

        let Ok(cli_i64) = sys_socket(&mut env, i32::from(AF_INET), SOCK_STREAM, 0) else {
            panic!("client socket failed");
        };
        let cli_fd = i32::try_from(cli_i64).unwrap_or(-1);
        assert_eq!(sys_connect(&mut env, cli_fd, 0x3100, 16), Ok(Ok(0)));

        assert_eq!(env.write_u32(0x3200, 16), Ok(()));
        let Ok(Ok(acc_i64)) = sys_accept4(&mut env, srv_fd, 0x3210, 0x3200, SOCK_CLOEXEC) else {
            panic!("accept4 failed");
        };
        let acc_fd = i32::try_from(acc_i64).unwrap_or(-1);

        assert_eq!(env.write_u32(0x3300, 16), Ok(()));
        assert_eq!(sys_getsockname(&mut env, acc_fd, 0x3310, 0x3300), Ok(0));
        assert_eq!(env.write_u32(0x3340, 16), Ok(()));
        assert_eq!(sys_getpeername(&mut env, cli_fd, 0x3350, 0x3340), Ok(0));
        assert_eq!(env.read_bytes(0x3350, 16), Ok(raw_sa));

        assert_eq!(env.write_bytes(0x3400, b"ping-loopback"), Ok(()));
        assert_eq!(sys_sendto(&mut env, cli_fd, 0x3400, 13, 0, 0, 0), Ok(Ok(13)));
        assert_eq!(sys_recvfrom(&mut env, acc_fd, 0x3500, 64, 0, 0, 0), Ok(Ok(13)));
        assert_eq!(env.read_bytes(0x3500, 13), Ok(b"ping-loopback".to_vec()));

        assert_eq!(sys_shutdown(&mut env, cli_fd, SHUT_WR), Ok(0));
        assert_eq!(sys_recvfrom(&mut env, acc_fd, 0x3500, 64, 0, 0, 0), Ok(Ok(0)));
        assert_eq!(sys_sendto(&mut env, cli_fd, 0x3400, 4, MSG_NOSIGNAL, 0, 0), Ok(Err(Errno::Epipe)));
    }
}
