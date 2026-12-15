//! Engine-free socket data & message transfer syscalls (`sendto`, `recvfrom`, `sendmsg`,
//! `recvmsg`, `sendmmsg`, `recvmmsg`) and `SCM_RIGHTS` descriptor passing (`AF_UNIX`).
//!
//! Uses typed `wasmos_abi::wire::{MsgHdr, CMsgHdr, MMsgHdr, IoVec}` layouts over [`SyscallCtx`].

#![forbid(unsafe_code)]

#[path = "net_errqueue.rs"]
mod errqueue;

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    AF_INET, EPOLLRDHUP, EPOLLRDNORM, EPOLLWRNORM, MSG_CMSG_CLOEXEC, MSG_CTRUNC, MSG_DONTWAIT,
    MSG_ERRQUEUE, MSG_NOSIGNAL, MSG_PEEK, MSG_TRUNC, POLLIN, POLLOUT, SCM_RIGHTS, SOL_SOCKET,
};
use wasmos_abi::wire::{CMsgHdr, IoVec, MMsgHdr, MsgHdr};

use super::{lookup_socket_fd, write_sockaddr_out};
use crate::fd::FdEntry;
use crate::net::GuestSockAddr;
use crate::signal::SIGPIPE;
use crate::state::KernelState;
use crate::syscall::seam::{SyscallBlockState, SyscallCtx, SyscallOutcome};

fn release_ofds(kernel: &mut KernelState, ofds: &[u64]) {
    for &ofd_id in ofds {
        kernel.release_ofd(ofd_id);
    }
}

fn lookup_sock_and_family(kernel: &KernelState, fd: i32) -> Result<(u64, bool, u16), Errno> {
    let (sid, nb) = lookup_socket_fd(kernel, fd)?;
    Ok((sid, nb, kernel.net.sockets.get(&sid).map_or(AF_INET, |e| e.domain)))
}

fn lookup_sock_and_cwd(kernel: &KernelState, fd: i32) -> Result<(u64, bool, String), Errno> {
    let (sid, nb) = lookup_socket_fd(kernel, fd)?;
    Ok((sid, nb, kernel.active_proc()?.cwd.clone()))
}

fn maybe_sigpipe(ctx: &mut SyscallCtx<'_>, flags: i32) {
    if (flags & MSG_NOSIGNAL) == 0 {
        ctx.kernel.send_signal_to_tid_info(
            ctx.tid,
            SIGPIPE,
            crate::signal::user_siginfo(SIGPIPE, ctx.pid, false),
        );
    }
}

fn read_opt_dest(
    ctx: &SyscallCtx<'_>,
    ptr: u64,
    len: i32,
    cwd: &str,
) -> Result<Option<GuestSockAddr>, Errno> {
    if ptr == 0 || len < 2 {
        return Ok(None);
    }
    let raw = ctx.mem.read_bytes(ptr, u64::try_from(len.min(128)).unwrap_or(0))?;
    GuestSockAddr::decode(&raw, cwd).map(Some)
}

fn read_msghdr(ctx: &SyscallCtx<'_>, msg_ptr: u64) -> Result<MsgHdr, Errno> {
    let hdr = ctx.read_struct::<MsgHdr>(msg_ptr)?;
    if !(0..=1_024).contains(&hdr.msg_iovlen) {
        return Err(Errno::Emsgsize);
    }
    Ok(hdr)
}

fn read_iovecs(ctx: &SyscallCtx<'_>, iov_ptr: u64, iovlen: i32) -> Result<Vec<IoVec>, Errno> {
    let cnt = u64::try_from(iovlen).unwrap_or(0);
    let stride = u64::try_from(IoVec::BYTES).unwrap_or(16);
    let mut out = Vec::with_capacity(usize::try_from(cnt).unwrap_or(0));
    for i in 0..cnt {
        let ea = iov_ptr.checked_add(i.saturating_mul(stride)).ok_or(Errno::Efault)?;
        out.push(ctx.read_struct::<IoVec>(ea)?);
    }
    Ok(out)
}

fn parse_scm_rights(ctx: &mut SyscallCtx<'_>, ctrl_ptr: u64, ctrllen: u32) -> Result<Vec<u64>, Errno> {
    if ctrl_ptr == 0 || ctrllen < u32::try_from(CMsgHdr::BYTES).unwrap_or(16) {
        return Ok(Vec::new());
    }
    let ctrl = ctx.mem.read_bytes(ctrl_ptr, u64::from(ctrllen.min(4_096)))?;
    let mut rights_ofds = Vec::new();
    let mut off = 0_usize;
    while off.saturating_add(CMsgHdr::BYTES) <= ctrl.len() {
        let Some(hdr_slice) = ctrl.get(off..off.saturating_add(CMsgHdr::BYTES)) else {
            break;
        };
        let Ok(ch) = CMsgHdr::decode(hdr_slice) else {
            break;
        };
        let cmsg_len = usize::try_from(ch.cmsg_len).unwrap_or(0);
        if cmsg_len < CMsgHdr::BYTES || off.saturating_add(cmsg_len) > ctrl.len() {
            break;
        }
        if (ch.cmsg_level, ch.cmsg_type) == (SOL_SOCKET, SCM_RIGHTS) {
            let data = ctrl
                .get(off.saturating_add(CMsgHdr::BYTES)..off.saturating_add(cmsg_len))
                .unwrap_or(&[]);
            for &arr in data.as_chunks::<4>().0 {
                let passed_fd = i32::from_le_bytes(arr);
                let ofd_res = ctx
                    .kernel
                    .active_proc()
                    .and_then(|p| p.fds.get(&passed_fd).map(|e| e.ofd_id).ok_or(Errno::Ebadf));
                let Ok(ofd_id) = ofd_res else {
                    release_ofds(ctx.kernel, &rights_ofds);
                    return Err(Errno::Ebadf);
                };
                // A descriptor in flight is a reference like one in a table, and charged so.
                if let Err(e) = ctx.kernel.retain_ofd(ofd_id) {
                    release_ofds(ctx.kernel, &rights_ofds);
                    return Err(e);
                }
                rights_ofds.push(ofd_id);
            }
        }
        off = off.saturating_add((cmsg_len.saturating_add(7)) & !7_usize);
    }
    Ok(rights_ofds)
}

fn write_recv_scm_rights(
    ctx: &mut SyscallCtx<'_>,
    msg_ptr: u64,
    hdr: &MsgHdr,
    flags: i32,
    rights_ofds: Vec<u64>,
    msg_flags_out: &mut i32,
) {
    // A peek leaves the message its references and takes new ones for the descriptors it
    // installs; one the budget cannot hold is left out.
    let rights_ofds: Vec<u64> = if (flags & MSG_PEEK) != 0 {
        rights_ofds.into_iter().filter(|&ofd_id| ctx.kernel.retain_ofd(ofd_id).is_ok()).collect()
    } else {
        rights_ofds
    };
    let cloexec = (flags & MSG_CMSG_CLOEXEC) != 0;
    if !rights_ofds.is_empty() && hdr.msg_control != 0 && hdr.msg_controllen >= 20 {
        let mut installed = Vec::with_capacity(rights_ofds.len());
        for ofd_id in rights_ofds {
            if let Ok(nfd) = ctx.kernel.alloc_proc_fd(0) {
                if let Ok(p) = ctx.kernel.active_proc_mut() {
                    p.fds.insert(nfd, FdEntry { ofd_id, cloexec });
                    installed.push(nfd);
                    continue;
                }
            }
            ctx.kernel.release_ofd(ofd_id);
        }
        let cmsg_len = CMsgHdr::BYTES.saturating_add(installed.len().saturating_mul(4));
        let aligned_len = (cmsg_len.saturating_add(7)) & !7_usize;
        if aligned_len <= usize::try_from(hdr.msg_controllen).unwrap_or(0) {
            let mut cbuf = vec![0_u8; aligned_len];
            let ch = CMsgHdr {
                cmsg_len: u32::try_from(cmsg_len).unwrap_or(0),
                cmsg_level: SOL_SOCKET,
                cmsg_type: SCM_RIGHTS,
            };
            if let Some(dst) = cbuf.get_mut(..CMsgHdr::BYTES) {
                dst.copy_from_slice(&ch.encode());
            }
            for (idx, &nfd) in installed.iter().enumerate() {
                let off = CMsgHdr::BYTES.saturating_add(idx.saturating_mul(4));
                if let Some(s) = cbuf.get_mut(off..off.saturating_add(4)) {
                    s.copy_from_slice(&nfd.to_le_bytes());
                }
            }
            let _ = ctx.mem.copy_out(hdr.msg_control, &cbuf);
            let _ = ctx.mem.write_u32(
                msg_ptr.saturating_add(MsgHdr::CONTROLLEN_OFFSET),
                u32::try_from(aligned_len).unwrap_or(0),
            );
            return;
        }
        *msg_flags_out |= MSG_CTRUNC;
    } else {
        release_ofds(ctx.kernel, &rights_ofds);
    }
    let _ = ctx.mem.write_u32(msg_ptr.saturating_add(MsgHdr::CONTROLLEN_OFFSET), 0);
}

/// `SYS_sendto` (`nr = 206`).
#[allow(clippy::too_many_arguments)]
pub fn sys_sendto(
    ctx: &mut SyscallCtx<'_>,
    fd: i32,
    buf_ptr: u64,
    len: u64,
    flags: i32,
    dest_ptr: u64,
    addrlen: i32,
) -> SyscallOutcome {
    let setup = (|| -> Result<_, Errno> {
        let (sid, nb, cwd) = lookup_sock_and_cwd(ctx.kernel, fd)?;
        Ok((sid, nb, ctx.mem.read_bytes(buf_ptr, len)?, read_opt_dest(ctx, dest_ptr, addrlen, &cwd)?))
    })();
    let (sock_id, sock_nb, payload, dest_opt) = match setup {
        Ok(v) => v,
        Err(e) => return SyscallOutcome::err(e),
    };

    let nonblock = sock_nb || (flags & MSG_DONTWAIT) != 0;
    let mut sent_total = match ctx.block_state() {
        SyscallBlockState::PartialTransfer { transferred } => transferred,
        _ => 0,
    };

    loop {
        if let Some(sig_out) = ctx.check_signals_for_wait(true) {
            return if sent_total > 0 && matches!(sig_out, SyscallOutcome::Done(_)) {
                SyscallOutcome::ok(i64::try_from(sent_total).unwrap_or(0))
            } else {
                sig_out
            };
        }
        let rem = payload.get(sent_total..).unwrap_or(&[]);
        match ctx.kernel.net.try_send_socket(sock_id, rem, dest_opt.clone(), Vec::new()) {
            Ok(Some(n)) => {
                sent_total = sent_total.saturating_add(n);
                if sent_total >= payload.len() || dest_opt.is_some() || nonblock {
                    return SyscallOutcome::ok(i64::try_from(sent_total).unwrap_or(0));
                }
            }
            Ok(None) => {
                if sent_total > 0 {
                    return SyscallOutcome::ok(i64::try_from(sent_total).unwrap_or(0));
                }
                if nonblock {
                    return SyscallOutcome::err(Errno::Eagain);
                }
                let Some(wq) = ctx.kernel.net.socket_wq(sock_id) else {
                    return SyscallOutcome::err(Errno::Ebadf);
                };
                ctx.set_block_state(SyscallBlockState::PartialTransfer { transferred: sent_total });
                return ctx.block_on_wq(&wq, POLLOUT | EPOLLWRNORM);
            }
            Err(Errno::Epipe) => {
                maybe_sigpipe(ctx, flags);
                return SyscallOutcome::err(Errno::Epipe);
            }
            Err(e) => return SyscallOutcome::err(e),
        }
    }
}

/// `SYS_recvfrom` (`nr = 207`).
#[allow(clippy::too_many_arguments)]
pub fn sys_recvfrom(
    ctx: &mut SyscallCtx<'_>,
    fd: i32,
    buf_ptr: u64,
    len: u64,
    flags: i32,
    src_ptr: u64,
    addrlen_ptr: u64,
) -> SyscallOutcome {
    if let Some(sig_out) = ctx.check_signals_for_wait(true) {
        return sig_out;
    }
    let max_len = usize::try_from(len).unwrap_or(usize::MAX).min(1 << 20);
    let (sock_id, sock_nb, sock_family) = match lookup_sock_and_family(ctx.kernel, fd) {
        Ok(v) => v,
        Err(e) => return SyscallOutcome::err(e),
    };
    match ctx.kernel.net.try_recv_socket(sock_id, max_len, flags) {
        Ok(Some((bytes, src_opt, orphaned_ofds, _truncated))) => {
            release_ofds(ctx.kernel, &orphaned_ofds);
            if let Err(e) = ctx.mem.copy_out(buf_ptr, &bytes) {
                return SyscallOutcome::err(e);
            }
            if src_ptr != 0 && addrlen_ptr != 0 {
                let res = if let Some(src) = src_opt {
                    let enc = src.encode_for_family(sock_family);
                    write_sockaddr_out(ctx.mem, src_ptr, addrlen_ptr, &enc)
                } else {
                    ctx.mem.write_u32(addrlen_ptr, 0)
                };
                if let Err(e) = res {
                    return SyscallOutcome::err(e);
                }
            }
            SyscallOutcome::ok(i64::try_from(bytes.len()).unwrap_or(0))
        }
        Ok(None) => {
            if sock_nb || (flags & MSG_DONTWAIT) != 0 {
                return SyscallOutcome::err(Errno::Eagain);
            }
            let Some(wq) = ctx.kernel.net.socket_wq(sock_id) else {
                return SyscallOutcome::err(Errno::Ebadf);
            };
            ctx.block_on_wq(&wq, POLLIN | EPOLLRDNORM | EPOLLRDHUP)
        }
        Err(e) => SyscallOutcome::err(e),
    }
}

/// `SYS_sendmsg` (`nr = 211`).
pub fn sys_sendmsg(ctx: &mut SyscallCtx<'_>, fd: i32, msg_ptr: u64, flags: i32) -> SyscallOutcome {
    if let Some(sig_out) = ctx.check_signals_for_wait(true) {
        return sig_out;
    }
    let setup = (|| -> Result<_, Errno> {
        let (sid, nb, cwd) = lookup_sock_and_cwd(ctx.kernel, fd)?;
        let hdr = read_msghdr(ctx, msg_ptr)?;
        let dest = read_opt_dest(ctx, hdr.msg_name, i32::from_ne_bytes(hdr.msg_namelen.to_ne_bytes()), &cwd)?;
        let mut payload = Vec::new();
        for iov in read_iovecs(ctx, hdr.msg_iov, hdr.msg_iovlen)? {
            if iov.iov_len > 0 {
                payload.extend_from_slice(&ctx.mem.read_bytes(iov.iov_base, iov.iov_len)?);
            }
        }
        Ok((sid, nb, dest, payload, parse_scm_rights(ctx, hdr.msg_control, hdr.msg_controllen)?))
    })();
    let (sock_id, sock_nb, dest_opt, payload, rights_ofds) = match setup {
        Ok(v) => v,
        Err(e) => return SyscallOutcome::err(e),
    };

    let nonblock = sock_nb || (flags & MSG_DONTWAIT) != 0;
    match ctx.kernel.net.try_send_socket(sock_id, &payload, dest_opt, rights_ofds.clone()) {
        Ok(Some(n)) => SyscallOutcome::ok(i64::try_from(n).unwrap_or(0)),
        Ok(None) => {
            // Release retained OFDs before blocking or returning EAGAIN; re-parsed on wakeup.
            release_ofds(ctx.kernel, &rights_ofds);
            if nonblock {
                return SyscallOutcome::err(Errno::Eagain);
            }
            let Some(wq) = ctx.kernel.net.socket_wq(sock_id) else {
                return SyscallOutcome::err(Errno::Ebadf);
            };
            ctx.block_on_wq(&wq, POLLOUT | EPOLLWRNORM)
        }
        Err(e) => {
            release_ofds(ctx.kernel, &rights_ofds);
            if e == Errno::Epipe {
                maybe_sigpipe(ctx, flags);
            }
            SyscallOutcome::err(e)
        }
    }
}

/// `SYS_recvmsg` (`nr = 212`).
pub fn sys_recvmsg(ctx: &mut SyscallCtx<'_>, fd: i32, msg_ptr: u64, flags: i32) -> SyscallOutcome {
    if let Some(sig_out) = ctx.check_signals_for_wait(true) {
        return sig_out;
    }
    let setup = (|| -> Result<_, Errno> {
        let hdr = read_msghdr(ctx, msg_ptr)?;
        let mut iovs = Vec::new();
        let mut total_cap = 0_usize;
        for iov in read_iovecs(ctx, hdr.msg_iov, hdr.msg_iovlen)? {
            let l = usize::try_from(iov.iov_len).unwrap_or(0).min(1 << 20);
            total_cap = total_cap.saturating_add(l);
            iovs.push((iov.iov_base, l));
        }
        Ok((hdr, iovs, total_cap))
    })();
    let (hdr, iovs, total_cap) = match setup {
        Ok(v) => v,
        Err(e) => return SyscallOutcome::err(e),
    };
    if (flags & MSG_ERRQUEUE) != 0 {
        return errqueue::recv_errqueue(ctx, fd, msg_ptr, &hdr, &iovs, flags);
    }

    let (sock_id, sock_nb, sock_family) = match lookup_sock_and_family(ctx.kernel, fd) {
        Ok(v) => v,
        Err(e) => return SyscallOutcome::err(e),
    };
    match ctx.kernel.net.try_recv_socket(sock_id, total_cap, flags) {
        Ok(Some((bytes, src_opt, rights_ofds, truncated))) => {
            let mut pos = 0_usize;
            for &(base, l_usize) in &iovs {
                let take = (bytes.len().saturating_sub(pos)).min(l_usize);
                if let Some(chunk) = bytes.get(pos..pos.saturating_add(take)).filter(|c| !c.is_empty()) {
                    if let Err(e) = ctx.mem.copy_out(base, chunk) {
                        release_ofds(ctx.kernel, &rights_ofds);
                        return SyscallOutcome::err(e);
                    }
                    pos = pos.saturating_add(take);
                }
            }
            if hdr.msg_name != 0 && hdr.msg_namelen > 0 {
                let written = if let Some(src) = src_opt {
                    let enc = src.encode_for_family(sock_family);
                    if let Some(s) = enc.get(..usize::try_from(hdr.msg_namelen).unwrap_or(0).min(enc.len())) {
                        let _ = ctx.mem.copy_out(hdr.msg_name, s);
                    }
                    u32::try_from(enc.len()).unwrap_or(0)
                } else {
                    0
                };
                let _ = ctx.mem.write_u32(msg_ptr.saturating_add(MsgHdr::NAMELEN_OFFSET), written);
            }
            let mut msg_flags_out = if truncated { MSG_TRUNC } else { 0 };
            write_recv_scm_rights(ctx, msg_ptr, &hdr, flags, rights_ofds, &mut msg_flags_out);
            let _ = ctx.mem.write_i32(msg_ptr.saturating_add(MsgHdr::FLAGS_OFFSET), msg_flags_out);
            SyscallOutcome::ok(i64::try_from(bytes.len()).unwrap_or(0))
        }
        Ok(None) if sock_nb || (flags & MSG_DONTWAIT) != 0 => SyscallOutcome::err(Errno::Eagain),
        Ok(None) => {
            let Some(wq) = ctx.kernel.net.socket_wq(sock_id) else {
                return SyscallOutcome::err(Errno::Ebadf);
            };
            ctx.block_on_wq(&wq, POLLIN | EPOLLRDNORM | EPOLLRDHUP)
        }
        Err(e) => SyscallOutcome::err(e),
    }
}

fn run_mmsg_batch(
    ctx: &mut SyscallCtx<'_>,
    fd: i32,
    msgvec_ptr: u64,
    vlen: i32,
    flags: i32,
    is_send: bool,
) -> SyscallOutcome {
    if vlen <= 0 {
        return SyscallOutcome::ok(0);
    }
    let stride = u64::try_from(MMsgHdr::BYTES).unwrap_or(64);
    let mut done = 0_i64;
    for i in 0..u64::try_from(vlen.min(1_024)).unwrap_or(0) {
        let Some(entry_ptr) = msgvec_ptr.checked_add(i.saturating_mul(stride)) else {
            return SyscallOutcome::err(Errno::Efault);
        };
        let eff_flags = if i > 0 { flags | MSG_DONTWAIT } else { flags };
        let res = if is_send {
            sys_sendmsg(ctx, fd, entry_ptr, eff_flags)
        } else {
            sys_recvmsg(ctx, fd, entry_ptr, eff_flags)
        };
        match res {
            SyscallOutcome::Done(n) if n >= 0 => {
                let _ = ctx.mem.write_u32(
                    entry_ptr.saturating_add(MMsgHdr::MSG_LEN_OFFSET),
                    u32::try_from(n).unwrap_or(0),
                );
                done = done.saturating_add(1);
            }
            SyscallOutcome::Done(err_ret) => {
                return if done > 0 { SyscallOutcome::ok(done) } else { SyscallOutcome::Done(err_ret) };
            }
            SyscallOutcome::Block => {
                return if done > 0 { SyscallOutcome::ok(done) } else { SyscallOutcome::Block };
            }
            SyscallOutcome::Control(ctrl) => return SyscallOutcome::Control(ctrl),
        }
    }
    SyscallOutcome::ok(done)
}

/// `SYS_sendmmsg` (`nr = 269`).
pub fn sys_sendmmsg(
    ctx: &mut SyscallCtx<'_>,
    fd: i32,
    msgvec_ptr: u64,
    vlen: i32,
    flags: i32,
) -> SyscallOutcome {
    run_mmsg_batch(ctx, fd, msgvec_ptr, vlen, flags, true)
}

/// `SYS_recvmmsg` (`nr = 243`).
pub fn sys_recvmmsg(
    ctx: &mut SyscallCtx<'_>,
    fd: i32,
    msgvec_ptr: u64,
    vlen: i32,
    flags: i32,
) -> SyscallOutcome {
    run_mmsg_batch(ctx, fd, msgvec_ptr, vlen, flags, false)
}
