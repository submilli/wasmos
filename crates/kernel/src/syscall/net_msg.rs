//! Engine-free socket data & message transfer syscalls (`sendto`, `recvfrom`, `sendmsg`,
//! `recvmsg`, `sendmmsg`, `recvmmsg`) and `SCM_RIGHTS` descriptor passing (`AF_UNIX`).

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    AF_INET, MSG_CMSG_CLOEXEC, MSG_DONTWAIT, MSG_NOSIGNAL, MSG_PEEK, MSG_TRUNC, SOL_SOCKET,
};
use wasmos_abi::wire::IoVec;

use crate::fd::{FdEntry, alloc_lowest_fd};
use crate::net::GuestSockAddr;
use crate::signal::SIGPIPE;
use crate::state::{KernelState, WaitReason};

use super::{lookup_socket_fd, write_sockaddr_out};
use crate::syscall::{SuspendError, SyscallEnv, check_and_deliver_signals};

const SCM_RIGHTS: i32 = 1;
const MSG_CTRUNC: i32 = 0x0008;
const MSGHDR_BYTES: u64 = 56;
const MMSGHDR_BYTES: u64 = 64;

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

fn maybe_sigpipe(env: &mut dyn SyscallEnv, flags: i32) {
    if (flags & MSG_NOSIGNAL) == 0 {
        let cur = env.kernel().current_pid;
        env.kernel_mut().send_signal_to_pid(cur, SIGPIPE);
    }
}

fn read_opt_dest(env: &dyn SyscallEnv, ptr: u64, len: i32, cwd: &str) -> Result<Option<GuestSockAddr>, Errno> {
    if ptr == 0 || len < 2 {
        return Ok(None);
    }
    let raw = env.read_bytes(ptr, u64::try_from(len.min(128)).unwrap_or(0))?;
    GuestSockAddr::decode(&raw, cwd).map(Some)
}

fn u32_le(buf: &[u8], off: usize) -> u32 {
    buf.get(off..off.saturating_add(4))
        .and_then(|s| <[u8; 4]>::try_from(s).ok())
        .map_or(0, u32::from_le_bytes)
}

fn i32_le(buf: &[u8], off: usize) -> i32 {
    i32::from_ne_bytes(u32_le(buf, off).to_ne_bytes())
}

fn u64_le(buf: &[u8], off: usize) -> u64 {
    buf.get(off..off.saturating_add(8))
        .and_then(|s| <[u8; 8]>::try_from(s).ok())
        .map_or(0, u64::from_le_bytes)
}

struct MsgHdr {
    name_ptr: u64,
    namelen: u32,
    iov_ptr: u64,
    iovlen: i32,
    ctrl_ptr: u64,
    ctrllen: u32,
}

fn read_msghdr(env: &dyn SyscallEnv, msg_ptr: u64) -> Result<MsgHdr, Errno> {
    let hdr = env.read_bytes(msg_ptr, MSGHDR_BYTES)?;
    let iovlen = i32_le(&hdr, 24);
    if !(0..=1_024).contains(&iovlen) {
        return Err(Errno::Emsgsize);
    }
    Ok(MsgHdr {
        name_ptr: u64_le(&hdr, 0),
        namelen: u32_le(&hdr, 8),
        iov_ptr: u64_le(&hdr, 16),
        iovlen,
        ctrl_ptr: u64_le(&hdr, 32),
        ctrllen: u32_le(&hdr, 40),
    })
}

fn read_iovecs(env: &dyn SyscallEnv, iov_ptr: u64, iovlen: i32) -> Result<Vec<IoVec>, Errno> {
    let cnt = u64::try_from(iovlen).unwrap_or(0);
    let mut out = Vec::with_capacity(usize::try_from(cnt).unwrap_or(0));
    for i in 0..cnt {
        let ea = iov_ptr.checked_add(i.saturating_mul(16)).ok_or(Errno::Efault)?;
        out.push(IoVec::decode(&env.read_bytes(ea, 16)?)?);
    }
    Ok(out)
}

fn parse_scm_rights(env: &mut dyn SyscallEnv, ctrl_ptr: u64, ctrllen: u32) -> Result<Vec<u64>, Errno> {
    if ctrl_ptr == 0 || ctrllen < 16 {
        return Ok(Vec::new());
    }
    let ctrl = env.read_bytes(ctrl_ptr, u64::from(ctrllen.min(4_096)))?;
    let mut rights_ofds = Vec::new();
    let mut off = 0_usize;
    while off.saturating_add(16) <= ctrl.len() {
        let cmsg_len = usize::try_from(u32_le(&ctrl, off)).unwrap_or(0);
        if cmsg_len < 16 || off.saturating_add(cmsg_len) > ctrl.len() {
            break;
        }
        if (i32_le(&ctrl, off.saturating_add(8)), i32_le(&ctrl, off.saturating_add(12)))
            == (SOL_SOCKET, SCM_RIGHTS)
        {
            let data = ctrl.get(off.saturating_add(16)..off.saturating_add(cmsg_len)).unwrap_or(&[]);
            for &arr in data.as_chunks::<4>().0 {
                let passed_fd = i32::from_le_bytes(arr);
                let ofd_res = env
                    .kernel()
                    .active_proc()
                    .and_then(|p| p.fds.get(&passed_fd).map(|e| e.ofd_id).ok_or(Errno::Ebadf));
                let Ok(ofd_id) = ofd_res else {
                    release_ofds(env.kernel_mut(), &rights_ofds);
                    return Err(Errno::Ebadf);
                };
                env.kernel_mut().retain_ofd(ofd_id);
                rights_ofds.push(ofd_id);
            }
        }
        off = off.saturating_add((cmsg_len.saturating_add(7)) & !7_usize);
    }
    Ok(rights_ofds)
}

fn write_recv_scm_rights(
    env: &mut dyn SyscallEnv,
    msg_ptr: u64,
    hdr: &MsgHdr,
    flags: i32,
    rights_ofds: Vec<u64>,
    msg_flags_out: &mut i32,
) {
    if (flags & MSG_PEEK) != 0 {
        for &ofd_id in &rights_ofds {
            env.kernel_mut().retain_ofd(ofd_id);
        }
    }
    let cloexec = (flags & MSG_CMSG_CLOEXEC) != 0;
    if !rights_ofds.is_empty() && hdr.ctrl_ptr != 0 && hdr.ctrllen >= 20 {
        let mut installed = Vec::with_capacity(rights_ofds.len());
        for ofd_id in rights_ofds {
            if let Ok(p) = env.kernel_mut().active_proc_mut() {
                if let Ok(nfd) = alloc_lowest_fd(&p.fds, 0) {
                    p.fds.insert(nfd, FdEntry { ofd_id, cloexec });
                    installed.push(nfd);
                    continue;
                }
            }
            env.kernel_mut().release_ofd(ofd_id);
        }
        let cmsg_len = 16_usize.saturating_add(installed.len().saturating_mul(4));
        let aligned_len = (cmsg_len.saturating_add(7)) & !7_usize;
        if aligned_len <= usize::try_from(hdr.ctrllen).unwrap_or(0) {
            let mut cbuf = vec![0_u8; aligned_len];
            let len_u32 = u32::try_from(cmsg_len).unwrap_or(0);
            if let Some(s) = cbuf.get_mut(0..4) { s.copy_from_slice(&len_u32.to_le_bytes()); }
            if let Some(s) = cbuf.get_mut(8..12) { s.copy_from_slice(&SOL_SOCKET.to_le_bytes()); }
            if let Some(s) = cbuf.get_mut(12..16) { s.copy_from_slice(&SCM_RIGHTS.to_le_bytes()); }
            for (idx, &nfd) in installed.iter().enumerate() {
                let off = 16_usize.saturating_add(idx.saturating_mul(4));
                if let Some(s) = cbuf.get_mut(off..off.saturating_add(4)) {
                    s.copy_from_slice(&nfd.to_le_bytes());
                }
            }
            let _ = env.write_bytes(hdr.ctrl_ptr, &cbuf);
            let _ = env.write_u32(msg_ptr.saturating_add(40), u32::try_from(aligned_len).unwrap_or(0));
            return;
        }
        *msg_flags_out |= MSG_CTRUNC;
    } else {
        release_ofds(env.kernel_mut(), &rights_ofds);
    }
    let _ = env.write_u32(msg_ptr.saturating_add(40), 0);
}

/// `SYS_sendto` (`nr = 206`).
#[allow(clippy::too_many_arguments)]
pub fn sys_sendto(
    env: &mut dyn SyscallEnv,
    fd: i32,
    buf_ptr: u64,
    len: u64,
    flags: i32,
    dest_ptr: u64,
    addrlen: i32,
) -> Result<Result<i64, Errno>, SuspendError> {
    let setup = (|| -> Result<_, Errno> {
        let (sid, nb, cwd) = lookup_sock_and_cwd(env.kernel(), fd)?;
        Ok((sid, nb, env.read_bytes(buf_ptr, len)?, read_opt_dest(env, dest_ptr, addrlen, &cwd)?))
    })();
    let (sock_id, sock_nb, payload, dest_opt) = match setup {
        Ok(v) => v,
        Err(e) => return Ok(Err(e)),
    };

    let nonblock = sock_nb || (flags & MSG_DONTWAIT) != 0;
    let mut sent_total = 0_usize;
    loop {
        if check_and_deliver_signals(env, true, false)? {
            return if sent_total > 0 {
                Ok(Ok(i64::try_from(sent_total).unwrap_or(0)))
            } else {
                Ok(Err(Errno::Eintr))
            };
        }
        let rem = payload.get(sent_total..).unwrap_or(&[]);
        match env.kernel_mut().net.try_send_socket(sock_id, rem, dest_opt.clone(), Vec::new()) {
            Ok(Some(n)) => {
                sent_total = sent_total.saturating_add(n);
                if sent_total >= payload.len() || dest_opt.is_some() || nonblock {
                    return Ok(Ok(i64::try_from(sent_total).unwrap_or(0)));
                }
            }
            Ok(None) => {
                if sent_total > 0 {
                    return Ok(Ok(i64::try_from(sent_total).unwrap_or(0)));
                }
                if nonblock {
                    return Ok(Err(Errno::Eagain));
                }
                env.kernel_mut().set_active_wait(WaitReason::NetIo);
                env.suspend()?;
            }
            Err(Errno::Epipe) => {
                maybe_sigpipe(env, flags);
                return Ok(Err(Errno::Epipe));
            }
            Err(e) => return Ok(Err(e)),
        }
    }
}

/// `SYS_recvfrom` (`nr = 207`).
pub fn sys_recvfrom(
    env: &mut dyn SyscallEnv,
    fd: i32,
    buf_ptr: u64,
    len: u64,
    flags: i32,
    src_ptr: u64,
    addrlen_ptr: u64,
) -> Result<Result<i64, Errno>, SuspendError> {
    let max_len = usize::try_from(len).unwrap_or(usize::MAX).min(1 << 20);
    loop {
        if check_and_deliver_signals(env, true, false)? {
            return Ok(Err(Errno::Eintr));
        }
        let (sock_id, sock_nb, sock_family) = match lookup_sock_and_family(env.kernel(), fd) {
            Ok(v) => v,
            Err(e) => return Ok(Err(e)),
        };
        match env.kernel_mut().net.try_recv_socket(sock_id, max_len, flags) {
            Ok(Some((bytes, src_opt, orphaned_ofds, _truncated))) => {
                release_ofds(env.kernel_mut(), &orphaned_ofds);
                if let Err(e) = env.write_bytes(buf_ptr, &bytes) {
                    return Ok(Err(e));
                }
                if src_ptr != 0 && addrlen_ptr != 0 {
                    let res = if let Some(src) = src_opt {
                        let enc = src.encode_for_family(sock_family);
                        write_sockaddr_out(env, src_ptr, addrlen_ptr, &enc)
                    } else {
                        env.write_u32(addrlen_ptr, 0)
                    };
                    if let Err(e) = res {
                        return Ok(Err(e));
                    }
                }
                return Ok(Ok(i64::try_from(bytes.len()).unwrap_or(0)));
            }
            Ok(None) => {
                if sock_nb || (flags & MSG_DONTWAIT) != 0 {
                    return Ok(Err(Errno::Eagain));
                }
                env.kernel_mut().set_active_wait(WaitReason::NetIo);
                env.suspend()?;
            }
            Err(e) => return Ok(Err(e)),
        }
    }
}

/// `SYS_sendmsg` (`nr = 211`).
pub fn sys_sendmsg(
    env: &mut dyn SyscallEnv,
    fd: i32,
    msg_ptr: u64,
    flags: i32,
) -> Result<Result<i64, Errno>, SuspendError> {
    let setup = (|| -> Result<_, Errno> {
        let (sid, nb, cwd) = lookup_sock_and_cwd(env.kernel(), fd)?;
        let hdr = read_msghdr(env, msg_ptr)?;
        let dest = read_opt_dest(env, hdr.name_ptr, i32::from_ne_bytes(hdr.namelen.to_ne_bytes()), &cwd)?;
        let mut payload = Vec::new();
        for iov in read_iovecs(env, hdr.iov_ptr, hdr.iovlen)? {
            if iov.iov_len > 0 {
                payload.extend_from_slice(&env.read_bytes(iov.iov_base, iov.iov_len)?);
            }
        }
        Ok((sid, nb, dest, payload, parse_scm_rights(env, hdr.ctrl_ptr, hdr.ctrllen)?))
    })();
    let (sock_id, sock_nb, dest_opt, payload, rights_ofds) = match setup {
        Ok(v) => v,
        Err(e) => return Ok(Err(e)),
    };

    let nonblock = sock_nb || (flags & MSG_DONTWAIT) != 0;
    loop {
        match check_and_deliver_signals(env, true, false) {
            Ok(true) => {
                release_ofds(env.kernel_mut(), &rights_ofds);
                return Ok(Err(Errno::Eintr));
            }
            Ok(false) => {}
            Err(term) => {
                release_ofds(env.kernel_mut(), &rights_ofds);
                return Err(term);
            }
        }
        match env.kernel_mut().net.try_send_socket(sock_id, &payload, dest_opt.clone(), rights_ofds.clone()) {
            Ok(Some(n)) => return Ok(Ok(i64::try_from(n).unwrap_or(0))),
            Ok(None) => {
                if nonblock {
                    release_ofds(env.kernel_mut(), &rights_ofds);
                    return Ok(Err(Errno::Eagain));
                }
                env.kernel_mut().set_active_wait(WaitReason::NetIo);
                if let Err(term) = env.suspend() {
                    release_ofds(env.kernel_mut(), &rights_ofds);
                    return Err(term);
                }
            }
            Err(e) => {
                release_ofds(env.kernel_mut(), &rights_ofds);
                if e == Errno::Epipe {
                    maybe_sigpipe(env, flags);
                }
                return Ok(Err(e));
            }
        }
    }
}

/// `SYS_recvmsg` (`nr = 212`).
pub fn sys_recvmsg(env: &mut dyn SyscallEnv, fd: i32, msg_ptr: u64, flags: i32) -> Result<Result<i64, Errno>, SuspendError> {
    let setup = (|| -> Result<_, Errno> {
        let hdr = read_msghdr(env, msg_ptr)?;
        let mut iovs = Vec::new();
        let mut total_cap = 0_usize;
        for iov in read_iovecs(env, hdr.iov_ptr, hdr.iovlen)? {
            let l = usize::try_from(iov.iov_len).unwrap_or(0).min(1 << 20);
            total_cap = total_cap.saturating_add(l);
            iovs.push((iov.iov_base, l));
        }
        Ok((hdr, iovs, total_cap))
    })();
    let (hdr, iovs, total_cap) = match setup {
        Ok(v) => v,
        Err(e) => return Ok(Err(e)),
    };

    loop {
        if check_and_deliver_signals(env, true, false)? {
            return Ok(Err(Errno::Eintr));
        }
        let (sock_id, sock_nb, sock_family) = match lookup_sock_and_family(env.kernel(), fd) {
            Ok(v) => v,
            Err(e) => return Ok(Err(e)),
        };
        match env.kernel_mut().net.try_recv_socket(sock_id, total_cap, flags) {
            Ok(Some((bytes, src_opt, rights_ofds, truncated))) => {
                let mut pos = 0_usize;
                for &(base, l_usize) in &iovs {
                    let take = (bytes.len().saturating_sub(pos)).min(l_usize);
                    if let Some(chunk) = bytes.get(pos..pos.saturating_add(take)).filter(|c| !c.is_empty()) {
                        if let Err(e) = env.write_bytes(base, chunk) {
                            release_ofds(env.kernel_mut(), &rights_ofds);
                            return Ok(Err(e));
                        }
                        pos = pos.saturating_add(take);
                    }
                }
                if hdr.name_ptr != 0 && hdr.namelen > 0 {
                    let written = if let Some(src) = src_opt {
                        let enc = src.encode_for_family(sock_family);
                        if let Some(s) = enc.get(..usize::try_from(hdr.namelen).unwrap_or(0).min(enc.len())) {
                            let _ = env.write_bytes(hdr.name_ptr, s);
                        }
                        u32::try_from(enc.len()).unwrap_or(0)
                    } else {
                        0
                    };
                    let _ = env.write_u32(msg_ptr.saturating_add(8), written);
                }
                let mut msg_flags_out = if truncated { MSG_TRUNC } else { 0 };
                write_recv_scm_rights(env, msg_ptr, &hdr, flags, rights_ofds, &mut msg_flags_out);
                let _ = env.write_i32(msg_ptr.saturating_add(48), msg_flags_out);
                return Ok(Ok(i64::try_from(bytes.len()).unwrap_or(0)));
            }
            Ok(None) if sock_nb || (flags & MSG_DONTWAIT) != 0 => return Ok(Err(Errno::Eagain)),
            Ok(None) => {
                env.kernel_mut().set_active_wait(WaitReason::NetIo);
                env.suspend()?;
            }
            Err(e) => return Ok(Err(e)),
        }
    }
}

fn run_mmsg_batch(env: &mut dyn SyscallEnv, fd: i32, msgvec_ptr: u64, vlen: i32, flags: i32, is_send: bool) -> Result<Result<i64, Errno>, SuspendError> {
    if vlen <= 0 {
        return Ok(Ok(0));
    }
    let mut done = 0_i64;
    for i in 0..u64::try_from(vlen.min(1_024)).unwrap_or(0) {
        let Some(entry_ptr) = msgvec_ptr.checked_add(i.saturating_mul(MMSGHDR_BYTES)) else {
            return Ok(Err(Errno::Efault));
        };
        let eff_flags = if i > 0 { flags | MSG_DONTWAIT } else { flags };
        let res = if is_send { sys_sendmsg(env, fd, entry_ptr, eff_flags)? } else { sys_recvmsg(env, fd, entry_ptr, eff_flags)? };
        match res {
            Ok(n) => {
                let _ = env.write_u32(entry_ptr.saturating_add(MSGHDR_BYTES), u32::try_from(n.max(0)).unwrap_or(0));
                done = done.saturating_add(1);
            }
            Err(e) => return if done > 0 { Ok(Ok(done)) } else { Ok(Err(e)) },
        }
    }
    Ok(Ok(done))
}

/// `SYS_sendmmsg` (`nr = 269`).
pub fn sys_sendmmsg(env: &mut dyn SyscallEnv, fd: i32, msgvec_ptr: u64, vlen: i32, flags: i32) -> Result<Result<i64, Errno>, SuspendError> {
    run_mmsg_batch(env, fd, msgvec_ptr, vlen, flags, true)
}

/// `SYS_recvmmsg` (`nr = 243`).
pub fn sys_recvmmsg(env: &mut dyn SyscallEnv, fd: i32, msgvec_ptr: u64, vlen: i32, flags: i32) -> Result<Result<i64, Errno>, SuspendError> {
    run_mmsg_batch(env, fd, msgvec_ptr, vlen, flags, false)
}
