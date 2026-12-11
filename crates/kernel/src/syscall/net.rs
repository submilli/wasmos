//! Engine-free socket and networking syscalls (`socket`, `socketpair`, `bind`, `listen`,
//! `accept`, `accept4`, `connect`, `getsockname`, `getpeername`, `setsockopt`, `getsockopt`,
//! `shutdown`, plus re-exported `sendto`/`recvfrom`/`sendmsg`/`recvmsg`/`sendmmsg`/`recvmmsg`).

#![forbid(unsafe_code)]

#[path = "net_msg.rs"]
mod msg;
pub use msg::*;

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    AF_INET, EPOLLRDNORM, EPOLLWRNORM, O_NONBLOCK, O_RDWR, POLLIN, POLLOUT, SOCK_CLOEXEC,
    SOCK_NONBLOCK,
};

use super::seam::{SyscallCtx, SyscallOutcome};
use crate::fd::{FdEntry, OpenFileKind};
use crate::mem::GuestMem;
use crate::net::{ConnectStep, GuestSockAddr};
use crate::state::KernelState;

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
    mem: &mut dyn GuestMem,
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
            mem.copy_out(addr_ptr, slice)?;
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
    let ofd_id = kernel.alloc_ofd(OpenFileKind::Socket(sock_id), status)?;
    match kernel.alloc_proc_fd(0).and_then(|fd| {
        kernel.active_proc_mut()?.fds.insert(fd, FdEntry { ofd_id, cloexec });
        Ok(fd)
    }) {
        Ok(fd) => Ok((fd, ofd_id)),
        Err(e) => { kernel.release_ofd(ofd_id); Err(e) }
    }
}

/// `SYS_socket` (`nr = 198`).
pub fn sys_socket(
    ctx: &mut SyscallCtx<'_>,
    domain: i32,
    sock_type: i32,
    protocol: i32,
) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        let _ = ctx.kernel.active_proc()?;
        let (sock_id, nonblock, cloexec) = ctx.kernel.net.create_socket(domain, sock_type, protocol)?;
        let (fd, _) = install_socket_fd(ctx.kernel, sock_id, nonblock, cloexec)?;
        Ok(i64::from(fd))
    })();
    res.into()
}

/// `SYS_socketpair` (`nr = 199`).
pub fn sys_socketpair(
    ctx: &mut SyscallCtx<'_>,
    domain: i32,
    sock_type: i32,
    protocol: i32,
    sv_ptr: u64,
) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        let _ = ctx.kernel.active_proc()?;
        let (id_a, id_b, nonblock, cloexec) =
            ctx.kernel.net.create_socketpair(domain, sock_type, protocol)?;
        let (fd_a, ofd_a) = match install_socket_fd(ctx.kernel, id_a, nonblock, cloexec) {
            Ok(v) => v,
            Err(e) => {
                let _ = ctx.kernel.net.close_socket(id_b);
                return Err(e);
            }
        };
        let (fd_b, ofd_b) = match install_socket_fd(ctx.kernel, id_b, nonblock, cloexec) {
            Ok(v) => v,
            Err(e) => {
                if let Ok(p) = ctx.kernel.active_proc_mut() {
                    p.fds.remove(&fd_a);
                }
                ctx.kernel.release_ofd(ofd_a);
                return Err(e);
            }
        };
        let mut pair = [0_u8; 8];
        if let Some(s) = pair.get_mut(0..4) { s.copy_from_slice(&fd_a.to_le_bytes()); }
        if let Some(s) = pair.get_mut(4..8) { s.copy_from_slice(&fd_b.to_le_bytes()); }
        if let Err(e) = ctx.mem.copy_out(sv_ptr, &pair) {
            if let Ok(p) = ctx.kernel.active_proc_mut() {
                p.fds.remove(&fd_a);
                p.fds.remove(&fd_b);
            }
            ctx.kernel.release_ofd(ofd_a);
            ctx.kernel.release_ofd(ofd_b);
            return Err(e);
        }
        Ok(0)
    })();
    res.into()
}

/// `SYS_bind` (`nr = 200`).
pub fn sys_bind(ctx: &mut SyscallCtx<'_>, fd: i32, addr_ptr: u64, addrlen: i32) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        if !(2..=128).contains(&addrlen) {
            return Err(Errno::Einval);
        }
        let (sock_id, cwd, umask) = {
            let (sock_id, _) = lookup_socket_fd(ctx.kernel, fd)?;
            let p = ctx.kernel.active_proc()?;
            (sock_id, p.cwd.clone(), p.umask)
        };
        let raw = ctx.mem.read_bytes(addr_ptr, u64::try_from(addrlen).unwrap_or(0))?;
        let parsed = GuestSockAddr::decode(&raw, &cwd)?;
        if let GuestSockAddr::UnixPath(ref path) = parsed {
            ctx.kernel.vfs.create_unix_socket(path, 0o777 & !umask)?;
            ctx.kernel.fsn_changed(path, crate::inotify::hooks::FsChange::Create { dir: false }, None);
        }
        let _ = ctx.kernel.net.bind_socket(sock_id, parsed)?;
        Ok(0)
    })();
    res.into()
}

/// `SYS_listen` (`nr = 201`).
pub fn sys_listen(ctx: &mut SyscallCtx<'_>, fd: i32, backlog: i32) -> SyscallOutcome {
    lookup_socket_fd(ctx.kernel, fd)
        .and_then(|(sock_id, _)| ctx.kernel.net.listen_socket(sock_id, backlog))
        .map(|()| 0)
        .into()
}

/// `SYS_accept` (`nr = 202`).
pub fn sys_accept(
    ctx: &mut SyscallCtx<'_>,
    fd: i32,
    addr_ptr: u64,
    addrlen_ptr: u64,
) -> SyscallOutcome {
    sys_accept4(ctx, fd, addr_ptr, addrlen_ptr, 0)
}

/// `SYS_accept4` (`nr = 242`).
pub fn sys_accept4(
    ctx: &mut SyscallCtx<'_>,
    fd: i32,
    addr_ptr: u64,
    addrlen_ptr: u64,
    flags: i32,
) -> SyscallOutcome {
    if (flags & !(SOCK_NONBLOCK | SOCK_CLOEXEC)) != 0 {
        return SyscallOutcome::err(Errno::Einval);
    }
    if let Some(sig_out) = ctx.check_signals_for_wait(true) {
        return sig_out;
    }
    let (sock_id, listener_nonblock, sock_family) = {
        let (sid, nb) = match lookup_socket_fd(ctx.kernel, fd) {
            Ok(v) => v,
            Err(e) => return SyscallOutcome::err(e),
        };
        (sid, nb, ctx.kernel.net.sockets.get(&sid).map_or(AF_INET, |e| e.domain))
    };

    match ctx.kernel.net.try_accept(sock_id, flags) {
        Ok(Some((new_sock_id, peer_addr, child_nb, child_cloexec))) => {
            let (new_fd, _) = match install_socket_fd(ctx.kernel, new_sock_id, child_nb, child_cloexec) {
                Ok(v) => v,
                Err(e) => return SyscallOutcome::err(e),
            };
            if addr_ptr != 0 && addrlen_ptr != 0 {
                let encoded = peer_addr.encode_for_family(sock_family);
                if let Err(e) = write_sockaddr_out(ctx.mem, addr_ptr, addrlen_ptr, &encoded) {
                    return SyscallOutcome::err(e);
                }
            }
            SyscallOutcome::ok(i64::from(new_fd))
        }
        Ok(None) => {
            if listener_nonblock {
                return SyscallOutcome::err(Errno::Eagain);
            }
            let Some(wq) = ctx.kernel.net.socket_wq(sock_id) else {
                return SyscallOutcome::err(Errno::Ebadf);
            };
            ctx.block_on_wq(&wq, POLLIN | EPOLLRDNORM)
        }
        Err(e) => SyscallOutcome::err(e),
    }
}

/// `SYS_connect` (`nr = 203`).
pub fn sys_connect(ctx: &mut SyscallCtx<'_>, fd: i32, addr_ptr: u64, addrlen: i32) -> SyscallOutcome {
    if !(2..=128).contains(&addrlen) {
        return SyscallOutcome::err(Errno::Einval);
    }
    let setup = (|| -> Result<_, Errno> {
        let (sid, nb) = lookup_socket_fd(ctx.kernel, fd)?;
        let cwd = ctx.kernel.active_proc()?.cwd.clone();
        let raw = ctx.mem.read_bytes(addr_ptr, u64::try_from(addrlen).unwrap_or(0))?;
        Ok((sid, nb, GuestSockAddr::decode(&raw, &cwd)?))
    })();
    let (sock_id, nonblock, target) = match setup {
        Ok(v) => v,
        Err(e) => return SyscallOutcome::err(e),
    };

    match ctx.kernel.net.connect_step(sock_id, &target) {
        Ok(ConnectStep::Connected) => SyscallOutcome::ok(0),
        // A full backlog inside the OS: `EAGAIN` as Linux's `AF_UNIX` gives, or wait for room.
        Ok(ConnectStep::BacklogFull) if nonblock => SyscallOutcome::err(Errno::Eagain),
        Ok(_) if nonblock => SyscallOutcome::err(Errno::Einprogress),
        Ok(_) => {
            if let Some(sig_out) = ctx.check_signals_for_wait(true) {
                return sig_out;
            }
            let Some(wq) = ctx.kernel.net.socket_wq(sock_id) else {
                return SyscallOutcome::err(Errno::Ebadf);
            };
            ctx.block_on_wq(&wq, POLLOUT | EPOLLWRNORM | POLLIN)
        }
        Err(e) => SyscallOutcome::err(e),
    }
}

fn getsockname_inner(
    ctx: &mut SyscallCtx<'_>,
    fd: i32,
    addr_ptr: u64,
    addrlen_ptr: u64,
    peer: bool,
) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        let (sock_id, _) = lookup_socket_fd(ctx.kernel, fd)?;
        let (fam, addr) = if peer {
            ctx.kernel.net.getpeername(sock_id)?
        } else {
            ctx.kernel.net.getsockname(sock_id)?
        };
        let encoded = addr.encode_for_family(fam);
        write_sockaddr_out(ctx.mem, addr_ptr, addrlen_ptr, &encoded)?;
        Ok(0)
    })();
    res.into()
}

/// `SYS_getsockname` (`nr = 204`).
pub fn sys_getsockname(
    ctx: &mut SyscallCtx<'_>,
    fd: i32,
    addr_ptr: u64,
    addrlen_ptr: u64,
) -> SyscallOutcome {
    getsockname_inner(ctx, fd, addr_ptr, addrlen_ptr, false)
}

/// `SYS_getpeername` (`nr = 205`).
pub fn sys_getpeername(
    ctx: &mut SyscallCtx<'_>,
    fd: i32,
    addr_ptr: u64,
    addrlen_ptr: u64,
) -> SyscallOutcome {
    getsockname_inner(ctx, fd, addr_ptr, addrlen_ptr, true)
}

/// `SYS_setsockopt` (`nr = 208`).
pub fn sys_setsockopt(
    ctx: &mut SyscallCtx<'_>,
    fd: i32,
    level: i32,
    optname: i32,
    optval_ptr: u64,
    optlen: i32,
) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        let (sock_id, _) = lookup_socket_fd(ctx.kernel, fd)?;
        let raw = if optval_ptr != 0 && optlen > 0 {
            ctx.mem.read_bytes(optval_ptr, u64::try_from(optlen.min(256)).unwrap_or(0))?
        } else {
            Vec::new()
        };
        ctx.kernel.net.setsockopt(sock_id, level, optname, &raw)?;
        Ok(0)
    })();
    res.into()
}

/// `SYS_getsockopt` (`nr = 209`).
pub fn sys_getsockopt(
    ctx: &mut SyscallCtx<'_>,
    fd: i32,
    level: i32,
    optname: i32,
    optval_ptr: u64,
    optlen_ptr: u64,
) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        let (sock_id, _) = lookup_socket_fd(ctx.kernel, fd)?;
        let val = ctx.kernel.net.getsockopt(sock_id, level, optname, ctx.pid)?;
        write_sockaddr_out(ctx.mem, optval_ptr, optlen_ptr, &val)?;
        Ok(0)
    })();
    res.into()
}

/// `SYS_shutdown` (`nr = 210`).
pub fn sys_shutdown(ctx: &mut SyscallCtx<'_>, fd: i32, how: i32) -> SyscallOutcome {
    lookup_socket_fd(ctx.kernel, fd)
        .and_then(|(sock_id, _)| ctx.kernel.net.shutdown_socket(sock_id, how))
        .map(|()| 0)
        .into()
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

    use wasmos_abi::linux::{
        AF_UNIX, IPPROTO_TCP, MSG_CMSG_CLOEXEC, MSG_NOSIGNAL, SCM_RIGHTS, SHUT_WR, SO_REUSEADDR,
        SOCK_STREAM, SOL_SOCKET, TCP_NODELAY,
    };
    use wasmos_abi::wire::{CMsgHdr, IoVec, MMsgHdr, MsgHdr};

    use super::*;
    use crate::mem::GuestMemExt;
    use crate::syscall::SyscallHarness;

    #[test]
    fn unix_socketpair_passes_scm_rights_and_mmsg_batches() {
        let mut h = SyscallHarness::new();
        let sv_ptr = h.alloc(16);
        assert_eq!(h.call(|c| sys_socketpair(c, i32::from(AF_UNIX), SOCK_STREAM, 0, sv_ptr)), SyscallOutcome::ok(0));
        let (Ok(fd_a), Ok(fd_b)) = (h.mem.read_i32(sv_ptr), h.mem.read_i32(sv_ptr.saturating_add(4))) else {
            panic!("failed reading socketpair fds");
        };

        let tx_data = h.alloc(16);
        let tx_iov = h.alloc(16);
        let tx_cmsg = h.alloc(32);
        let tx_msg = h.alloc(64);
        assert_eq!(h.mem.write_bytes(tx_data, b"hi!"), Ok(()));
        assert_eq!(h.mem.write_struct(tx_iov, &IoVec { iov_base: tx_data, iov_len: 3 }), Ok(()));
        assert_eq!(
            h.mem.write_struct(tx_cmsg, &CMsgHdr { cmsg_len: 20, cmsg_level: SOL_SOCKET, cmsg_type: SCM_RIGHTS }),
            Ok(())
        );
        assert_eq!(h.mem.write_i32(tx_cmsg.saturating_add(16), 1), Ok(()));
        assert_eq!(
            h.mem.write_struct(
                tx_msg,
                &MsgHdr { msg_iov: tx_iov, msg_iovlen: 1, msg_control: tx_cmsg, msg_controllen: 24, ..MsgHdr::default() }
            ),
            Ok(())
        );
        assert_eq!(h.call(|c| sys_sendmsg(c, fd_a, tx_msg, 0)), SyscallOutcome::ok(3));

        let rx_data = h.alloc(16);
        let rx_iov = h.alloc(16);
        let rx_cmsg = h.alloc(32);
        let rx_msg = h.alloc(64);
        assert_eq!(h.mem.write_struct(rx_iov, &IoVec { iov_base: rx_data, iov_len: 8 }), Ok(()));
        assert_eq!(
            h.mem.write_struct(
                rx_msg,
                &MsgHdr { msg_iov: rx_iov, msg_iovlen: 1, msg_control: rx_cmsg, msg_controllen: 24, ..MsgHdr::default() }
            ),
            Ok(())
        );
        assert_eq!(h.call(|c| sys_recvmsg(c, fd_b, rx_msg, MSG_CMSG_CLOEXEC)), SyscallOutcome::ok(3));
        assert_eq!(h.mem.read_bytes(rx_data, 3), Ok(b"hi!".to_vec()));
        let Ok(received_fd) = h.mem.read_i32(rx_cmsg.saturating_add(16)) else { panic!("missing cmsg fd") };
        assert!(received_fd >= 5);
        assert!(h.kernel.active_proc().is_ok_and(|p| p.fds.get(&received_fd).is_some_and(|e| e.cloexec)));

        let batch_data = h.alloc(16);
        let batch_iov1 = h.alloc(16);
        let batch_iov2 = h.alloc(16);
        let batch_mmsg = h.alloc(128);
        assert_eq!(h.mem.write_bytes(batch_data, b"one!two!"), Ok(()));
        assert_eq!(h.mem.write_struct(batch_iov1, &IoVec { iov_base: batch_data, iov_len: 4 }), Ok(()));
        assert_eq!(h.mem.write_struct(batch_iov2, &IoVec { iov_base: batch_data.saturating_add(4), iov_len: 4 }), Ok(()));
        assert_eq!(
            h.mem.write_struct(batch_mmsg, &MMsgHdr { msg_hdr: MsgHdr { msg_iov: batch_iov1, msg_iovlen: 1, ..MsgHdr::default() }, msg_len: 0 }),
            Ok(())
        );
        assert_eq!(
            h.mem.write_struct(batch_mmsg.saturating_add(64), &MMsgHdr { msg_hdr: MsgHdr { msg_iov: batch_iov2, msg_iovlen: 1, ..MsgHdr::default() }, msg_len: 0 }),
            Ok(())
        );
        assert_eq!(h.call(|c| sys_sendmmsg(c, fd_a, batch_mmsg, 2, 0)), SyscallOutcome::ok(2));

        let rbatch_data = h.alloc(16);
        let rbatch_iov = h.alloc(16);
        let rbatch_mmsg = h.alloc(64);
        assert_eq!(h.mem.write_struct(rbatch_iov, &IoVec { iov_base: rbatch_data, iov_len: 8 }), Ok(()));
        assert_eq!(
            h.mem.write_struct(rbatch_mmsg, &MMsgHdr { msg_hdr: MsgHdr { msg_iov: rbatch_iov, msg_iovlen: 1, ..MsgHdr::default() }, msg_len: 0 }),
            Ok(())
        );
        assert_eq!(h.call(|c| sys_recvmmsg(c, fd_b, rbatch_mmsg, 1, 0)), SyscallOutcome::ok(1));
        assert_eq!(h.mem.read_bytes(rbatch_data, 8), Ok(b"one!two!".to_vec()));
        assert_eq!(h.mem.read_struct::<MMsgHdr>(rbatch_mmsg).map(|m| m.msg_len), Ok(8));
    }

    #[test]
    fn in_store_loopback_tcp_lifecycle_operates_without_host_sockets() {
        let mut h = SyscallHarness::new();
        let SyscallOutcome::Done(srv_i64) = h.call(|c| sys_socket(c, i32::from(AF_INET), SOCK_STREAM | SOCK_NONBLOCK, 0)) else {
            panic!("server socket failed");
        };
        let srv_fd = i32::try_from(srv_i64).unwrap_or(-1);
        let opt_in = h.alloc(16);
        let opt_len = h.alloc(16);
        let opt_out = h.alloc(16);
        assert_eq!(h.mem.write_i32(opt_in, 1), Ok(()));
        assert_eq!(h.call(|c| sys_setsockopt(c, srv_fd, SOL_SOCKET, SO_REUSEADDR, opt_in, 4)), SyscallOutcome::ok(0));
        assert_eq!(h.call(|c| sys_setsockopt(c, srv_fd, IPPROTO_TCP, TCP_NODELAY, opt_in, 4)), SyscallOutcome::ok(0));
        assert_eq!(h.mem.write_u32(opt_len, 4), Ok(()));
        assert_eq!(h.call(|c| sys_getsockopt(c, srv_fd, SOL_SOCKET, SO_REUSEADDR, opt_out, opt_len)), SyscallOutcome::ok(0));
        assert_eq!(h.mem.read_i32(opt_out), Ok(1));

        let bind_sa = GuestSockAddr::Inet(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 18_080)));
        let raw_sa = bind_sa.encode_for_family(AF_INET);
        let sa_ptr = h.alloc(32);
        assert_eq!(h.mem.write_bytes(sa_ptr, &raw_sa), Ok(()));
        assert_eq!(h.call(|c| sys_bind(c, srv_fd, sa_ptr, 16)), SyscallOutcome::ok(0));
        assert_eq!(h.call(|c| sys_listen(c, srv_fd, 16)), SyscallOutcome::ok(0));
        assert_eq!(h.call(|c| sys_accept(c, srv_fd, 0, 0)), SyscallOutcome::err(Errno::Eagain));

        let SyscallOutcome::Done(cli_i64) = h.call(|c| sys_socket(c, i32::from(AF_INET), SOCK_STREAM, 0)) else {
            panic!("client socket failed");
        };
        let cli_fd = i32::try_from(cli_i64).unwrap_or(-1);
        assert_eq!(h.call(|c| sys_connect(c, cli_fd, sa_ptr, 16)), SyscallOutcome::ok(0));

        let acc_len = h.alloc(16);
        let acc_sa = h.alloc(32);
        assert_eq!(h.mem.write_u32(acc_len, 16), Ok(()));
        let SyscallOutcome::Done(acc_i64) = h.call(|c| sys_accept4(c, srv_fd, acc_sa, acc_len, SOCK_CLOEXEC)) else {
            panic!("accept4 failed");
        };
        let acc_fd = i32::try_from(acc_i64).unwrap_or(-1);

        let sn_len = h.alloc(16);
        let sn_sa = h.alloc(32);
        let pn_len = h.alloc(16);
        let pn_sa = h.alloc(32);
        assert_eq!(h.mem.write_u32(sn_len, 16), Ok(()));
        assert_eq!(h.call(|c| sys_getsockname(c, acc_fd, sn_sa, sn_len)), SyscallOutcome::ok(0));
        assert_eq!(h.mem.write_u32(pn_len, 16), Ok(()));
        assert_eq!(h.call(|c| sys_getpeername(c, cli_fd, pn_sa, pn_len)), SyscallOutcome::ok(0));
        assert_eq!(h.mem.read_bytes(pn_sa, 16), Ok(raw_sa));

        let tx_ptr = h.alloc(32);
        let rx_ptr = h.alloc(64);
        assert_eq!(h.mem.write_bytes(tx_ptr, b"ping-loopback"), Ok(()));
        assert_eq!(h.call(|c| sys_sendto(c, cli_fd, tx_ptr, 13, 0, 0, 0)), SyscallOutcome::ok(13));
        assert_eq!(h.call(|c| sys_recvfrom(c, acc_fd, rx_ptr, 64, 0, 0, 0)), SyscallOutcome::ok(13));
        assert_eq!(h.mem.read_bytes(rx_ptr, 13), Ok(b"ping-loopback".to_vec()));

        assert_eq!(h.call(|c| sys_shutdown(c, cli_fd, SHUT_WR)), SyscallOutcome::ok(0));
        assert_eq!(h.call(|c| sys_recvfrom(c, acc_fd, rx_ptr, 64, 0, 0, 0)), SyscallOutcome::ok(0));
        assert_eq!(h.call(|c| sys_sendto(c, cli_fd, tx_ptr, 4, MSG_NOSIGNAL, 0, 0)), SyscallOutcome::err(Errno::Epipe));
    }
}
