//! `recvmsg(MSG_ERRQUEUE)`: the oldest ICMP error a socket that asked for them (`IP_RECVERR`)
//! queued (`docs/arch.md` §12.6), as Linux returns it. The data is what the error quotes of
//! the datagram, the name where that datagram was going, and the control message an
//! `IP_RECVERR` (`IPV6_RECVERR`) of a `sock_extended_err` and the address of who sent the
//! error. It never waits: a socket with no error queued is `EAGAIN`.

#![forbid(unsafe_code)]

use wasmos_abi::linux::{AF_INET, MSG_CTRUNC, MSG_ERRQUEUE, MSG_PEEK, MSG_TRUNC};
use wasmos_abi::wire::{CMsgHdr, MsgHdr};

use super::lookup_socket_fd;
use crate::syscall::seam::{SyscallCtx, SyscallOutcome};

/// Reads the error into the buffers `iovs` and the header `hdr` at `msg_ptr` describes.
pub(super) fn recv_errqueue(ctx: &mut SyscallCtx<'_>, fd: i32, msg_ptr: u64, hdr: &MsgHdr, iovs: &[(u64, usize)], flags: i32) -> SyscallOutcome {
    let read = lookup_socket_fd(ctx.kernel, fd).and_then(|(sock_id, _)| {
        let family = ctx.kernel.net.sockets.get(&sock_id).map_or(AF_INET, |e| e.domain);
        Ok((family, ctx.kernel.net.recv_error(sock_id, (flags & MSG_PEEK) != 0)?))
    });
    let (family, read) = match read {
        Ok(v) => v,
        Err(e) => return SyscallOutcome::err(e),
    };
    let mut copied = 0_usize;
    for &(base, cap) in iovs {
        let take = read.data.len().saturating_sub(copied).min(cap);
        let Some(chunk) = read.data.get(copied..copied.saturating_add(take)).filter(|c| !c.is_empty()) else { break };
        if let Err(e) = ctx.mem.copy_out(base, chunk) {
            return SyscallOutcome::err(e);
        }
        copied = copied.saturating_add(take);
    }
    let mut msg_flags = MSG_ERRQUEUE;
    if copied < read.data.len() {
        msg_flags |= MSG_TRUNC;
    }
    if hdr.msg_name != 0 && hdr.msg_namelen > 0 {
        let name = read.name.encode_for_family(family);
        let room = usize::try_from(hdr.msg_namelen).unwrap_or(0).min(name.len());
        if let Some(part) = name.get(..room) {
            let _ = ctx.mem.copy_out(hdr.msg_name, part);
        }
        let _ = ctx.mem.write_u32(msg_ptr.saturating_add(MsgHdr::NAMELEN_OFFSET), u32::try_from(name.len()).unwrap_or(0));
    }
    let cmsg_len = CMsgHdr::BYTES.saturating_add(read.cmsg.len());
    let aligned = cmsg_len.saturating_add(7) & !7_usize;
    let mut control_written = 0_usize;
    if hdr.msg_control != 0 && usize::try_from(hdr.msg_controllen).unwrap_or(0) >= aligned {
        let mut cbuf = vec![0_u8; aligned];
        let head = CMsgHdr { cmsg_len: u32::try_from(cmsg_len).unwrap_or(0), cmsg_level: read.level, cmsg_type: read.kind };
        if let Some(dst) = cbuf.get_mut(..CMsgHdr::BYTES) {
            dst.copy_from_slice(&head.encode());
        }
        if let Some(dst) = cbuf.get_mut(CMsgHdr::BYTES..cmsg_len) {
            dst.copy_from_slice(&read.cmsg);
        }
        if let Err(e) = ctx.mem.copy_out(hdr.msg_control, &cbuf) {
            return SyscallOutcome::err(e);
        }
        control_written = aligned;
    } else {
        msg_flags |= MSG_CTRUNC;
    }
    let _ = ctx.mem.write_u32(msg_ptr.saturating_add(MsgHdr::CONTROLLEN_OFFSET), u32::try_from(control_written).unwrap_or(0));
    let _ = ctx.mem.write_i32(msg_ptr.saturating_add(MsgHdr::FLAGS_OFFSET), msg_flags);
    SyscallOutcome::ok(i64::try_from(copied).unwrap_or(0))
}
