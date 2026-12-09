//! `msgsnd`, `msgrcv` and `msgctl` (`docs/abi.md` §17.3; `docs/arch-plan.md` M6-10).
//!
//! A message is `long mtype` (8 bytes) followed by its text. A full queue blocks `msgsnd` and
//! an empty one `msgrcv` on the queue's wait queue, which every change notifies; neither call
//! restarts after a signal handler (`EINTR`), as in Linux.

#![forbid(unsafe_code)]

use wasmos_abi::linux::{
    IPC_INFO, IPC_NOWAIT, IPC_RMID, IPC_SET, IPC_STAT, MSG_COPY, MSG_EXCEPT, MSG_INFO,
    MSG_NOERROR, MSG_STAT, MSG_STAT_ANY, MSGMAX, MSGMNB, MSGMNI, POLLIN,
};
use wasmos_abi::wire::{MsgInfo, MsqidDs};
use wasmos_abi::Errno;

use super::ipc::{creds, ctl_cmd, gone, now_secs};
use crate::mem::GuestMemExt;
use super::seam::{SyscallBlockState, SyscallCtx, SyscallOutcome};
use crate::ipc::{IPC_READ, IPC_WRITE, Message, MsgSelect};

/// Budget charged per queued message besides its text.
const MSG_HEADER_BYTES: u64 = 48;
/// Bytes of `long mtype` before the text.
const MTYPE_BYTES: u64 = 8;

fn wait(ctx: &mut SyscallCtx<'_>, msqid: i32) -> SyscallOutcome {
    if let Some(out) = ctx.check_signals_for_wait(false) {
        return out;
    }
    let Ok(q) = ctx.kernel.ipc.msg.get(msqid) else {
        return SyscallOutcome::err(Errno::Eidrm);
    };
    let wq = q.wq.clone();
    ctx.set_block_state(SyscallBlockState::MsgWait { msqid });
    ctx.block_on_wq(&wq, POLLIN)
}

fn wake(ctx: &mut SyscallCtx<'_>, msqid: i32) {
    if let Ok(q) = ctx.kernel.ipc.msg.get(msqid) {
        let wq = q.wq.clone();
        let _ = ctx.kernel.notify_wq(&wq, POLLIN);
    }
}

/// `msgsnd(msqid, msgp, msgsz, msgflg)`.
pub fn sys_msgsnd(ctx: &mut SyscallCtx<'_>, msqid: i32, msgp: u64, msgsz: i64, flags: i32) -> SyscallOutcome {
    let Ok(len) = u64::try_from(msgsz) else {
        return SyscallOutcome::err(Errno::Einval);
    };
    if len > MSGMAX || msqid < 0 {
        return SyscallOutcome::err(Errno::Einval);
    }
    let mtype = match ctx.mem.read_i64(msgp) {
        Ok(t) if t < 1 => return SyscallOutcome::err(Errno::Einval),
        Ok(t) => t,
        Err(e) => return SyscallOutcome::err(e),
    };
    let (uid, gid) = creds();
    match ctx.kernel.ipc.msg.get(msqid) {
        Ok(q) if !q.perm.permits(uid, gid, IPC_WRITE) => return SyscallOutcome::err(Errno::Eacces),
        Ok(q) if !q.has_room(len) => {
            if flags & IPC_NOWAIT != 0 {
                return SyscallOutcome::err(Errno::Eagain);
            }
            return wait(ctx, msqid);
        }
        Ok(_) => {}
        Err(_) => return SyscallOutcome::err(gone(ctx, msqid)),
    }
    let text = match ctx.mem.read_bytes(msgp.saturating_add(MTYPE_BYTES), len) {
        Ok(t) => t,
        Err(e) => return SyscallOutcome::err(e),
    };
    let charge = match ctx.kernel.budget.try_reserve(len.saturating_add(MSG_HEADER_BYTES)) {
        Ok(c) => c,
        Err(e) => return SyscallOutcome::err(e),
    };
    let now = now_secs(ctx.kernel);
    let pid = ctx.pid;
    if let Ok(q) = ctx.kernel.ipc.msg.get_mut(msqid) {
        q.push(Message { mtype, text, charge }, pid, now);
    }
    wake(ctx, msqid);
    SyscallOutcome::ok(0)
}

/// `msgrcv(msqid, msgp, msgsz, msgtyp, msgflg)`.
pub fn sys_msgrcv(
    ctx: &mut SyscallCtx<'_>,
    msqid: i32,
    msgp: u64,
    msgsz: i64,
    msgtyp: i64,
    flags: i32,
) -> SyscallOutcome {
    let Ok(cap) = u64::try_from(msgsz) else {
        return SyscallOutcome::err(Errno::Einval);
    };
    let copy = flags & MSG_COPY != 0;
    if msqid < 0 || (copy && (flags & IPC_NOWAIT == 0 || flags & MSG_EXCEPT != 0)) {
        return SyscallOutcome::err(Errno::Einval);
    }
    let select = MsgSelect::new(msgtyp, flags & MSG_EXCEPT != 0, copy);
    let (uid, gid) = creds();
    let found = match ctx.kernel.ipc.msg.get(msqid) {
        Ok(q) if !q.perm.permits(uid, gid, IPC_READ) => return SyscallOutcome::err(Errno::Eacces),
        Ok(q) => q.find(select).and_then(|pos| Some((pos, q.messages.get(pos)?))),
        Err(_) => return SyscallOutcome::err(gone(ctx, msqid)),
    };
    let Some((pos, msg)) = found else {
        if flags & IPC_NOWAIT != 0 {
            return SyscallOutcome::err(Errno::Enomsg);
        }
        return wait(ctx, msqid);
    };
    let len = u64::try_from(msg.text.len()).unwrap_or(u64::MAX);
    if len > cap && flags & MSG_NOERROR == 0 {
        return SyscallOutcome::err(Errno::E2big);
    }
    let n = usize::try_from(len.min(cap)).unwrap_or(0);
    let mtype = msg.mtype;
    let text = msg.text.get(..n).unwrap_or_default().to_vec();
    if let Err(e) = ctx
        .mem
        .write_i64(msgp, mtype)
        .and_then(|()| ctx.mem.write_bytes(msgp.saturating_add(MTYPE_BYTES), &text))
    {
        return SyscallOutcome::err(e);
    }
    if !copy {
        let now = now_secs(ctx.kernel);
        let pid = ctx.pid;
        if let Ok(q) = ctx.kernel.ipc.msg.get_mut(msqid) {
            drop(q.take(pos, pid, now));
        }
        wake(ctx, msqid);
    }
    SyscallOutcome::ok(i64::try_from(n).unwrap_or(0))
}

/// `msgctl(msqid, cmd, buf)`.
pub fn sys_msgctl(ctx: &mut SyscallCtx<'_>, msqid: i32, cmd: i32, buf: u64) -> SyscallOutcome {
    let cmd = ctl_cmd(cmd);
    if cmd < 0 || msqid < 0 {
        return SyscallOutcome::err(Errno::Einval);
    }
    msgctl(ctx, msqid, cmd, buf).into()
}

fn msgctl(ctx: &mut SyscallCtx<'_>, msqid: i32, cmd: i32, buf: u64) -> Result<i64, Errno> {
    let (uid, gid) = creds();
    let msg = &ctx.kernel.ipc.msg;
    match cmd {
        IPC_INFO | MSG_INFO => {
            let to_i32 = |v: u64| i32::try_from(v).unwrap_or(i32::MAX);
            let mut info = MsgInfo {
                msgpool: to_i32(MSGMNI.saturating_mul(MSGMNB) / 1024),
                msgmap: to_i32(MSGMNB),
                msgmax: to_i32(MSGMAX),
                msgmnb: to_i32(MSGMNB),
                msgmni: to_i32(MSGMNI),
                msgssz: 16,
                msgtql: to_i32(MSGMNB),
                msgseg: u16::MAX,
            };
            if cmd == MSG_INFO {
                info.msgpool = i32::try_from(msg.used()).unwrap_or(i32::MAX);
                info.msgmap = to_i32(msg.iter().map(|(_, q)| q.qnum()).sum());
                info.msgtql = to_i32(msg.iter().map(|(_, q)| q.cbytes).sum());
            }
            ctx.mem.write_struct(buf, &info)?;
            Ok(i64::from(msg.max_index()))
        }
        MSG_STAT | MSG_STAT_ANY => {
            let (id, q) = msg.by_index(msqid)?;
            if cmd == MSG_STAT && !q.perm.permits(uid, gid, IPC_READ) {
                return Err(Errno::Eacces);
            }
            ctx.mem.write_struct(buf, &q.to_wire())?;
            Ok(i64::from(id))
        }
        IPC_STAT => {
            let q = msg.get(msqid)?;
            if !q.perm.permits(uid, gid, IPC_READ) {
                return Err(Errno::Eacces);
            }
            ctx.mem.write_struct(buf, &q.to_wire())?;
            Ok(0)
        }
        IPC_SET => {
            let new: MsqidDs = ctx.mem.read_struct(buf)?;
            let now = now_secs(ctx.kernel);
            let q = ctx.kernel.ipc.msg.get_mut(msqid)?;
            if !q.perm.may_change(uid) {
                return Err(Errno::Eperm);
            }
            q.perm.set_from(&new.perm);
            q.qbytes = new.qbytes;
            q.ctime = now;
            wake(ctx, msqid);
            Ok(0)
        }
        IPC_RMID => {
            if !msg.get(msqid)?.perm.may_change(uid) {
                return Err(Errno::Eperm);
            }
            let q = ctx.kernel.ipc.msg.remove(msqid)?;
            let _ = ctx.kernel.notify_wq(&q.wq, POLLIN);
            Ok(0)
        }
        _ => Err(Errno::Einval),
    }
}
