//! System V IPC system calls: what the three kinds share, their `*get` calls, and the dispatch
//! entries (`docs/abi.md` §17; `docs/arch-plan.md` M6-10). Each kind's other calls are in
//! `ipc_shm.rs`, `ipc_msg.rs` and `ipc_sem.rs`.

#![forbid(unsafe_code)]

use wasmos_abi::linux::{IPC_64, POLLIN, SEMMNS, SEMMSL, SHMALL, SHMMAX, SHMMIN, SHMMNI};
use wasmos_abi::syscalls::nr;
use wasmos_abi::{Errno, PAGE_SIZE};

use super::dispatch::SyscallHandler;
use super::seam::{SyscallBlockState, SyscallCtx, SyscallOutcome};
use super::{arg_i32, arg_i64, arg_u64, ipc_msg, ipc_sem, ipc_shm};
use crate::ipc::{IpcGet, IpcPermState, MsgQueue, SemSet, ShmSegment};
use crate::mm::page_align_up;
use crate::state::KernelState;

/// Budget charged for a semaphore set besides its semaphores, and per semaphore.
const SEM_SET_BYTES: u64 = 256;
const SEM_BYTES: u64 = 8;

pub(super) const IPC_ENTRIES: &[(u32, SyscallHandler)] = &[
    (nr::SHMGET, |c, a| sys_shmget(c, arg_i32(a, 0), arg_u64(a, 1), arg_i32(a, 2))),
    (nr::SHMAT, |c, a| ipc_shm::sys_shmat(c, arg_i32(a, 0), arg_u64(a, 1), arg_i32(a, 2))),
    (nr::SHMDT, |c, a| ipc_shm::sys_shmdt(c, arg_u64(a, 0))),
    (nr::SHMCTL, |c, a| ipc_shm::sys_shmctl(c, arg_i32(a, 0), arg_i32(a, 1), arg_u64(a, 2))),
    (nr::MSGGET, |c, a| sys_msgget(c, arg_i32(a, 0), arg_i32(a, 1))),
    (nr::MSGSND, |c, a| ipc_msg::sys_msgsnd(c, arg_i32(a, 0), arg_u64(a, 1), arg_i64(a, 2), arg_i32(a, 3))),
    (nr::MSGRCV, |c, a| ipc_msg::sys_msgrcv(c, arg_i32(a, 0), arg_u64(a, 1), arg_i64(a, 2), arg_i64(a, 3), arg_i32(a, 4))),
    (nr::MSGCTL, |c, a| ipc_msg::sys_msgctl(c, arg_i32(a, 0), arg_i32(a, 1), arg_u64(a, 2))),
    (nr::SEMGET, |c, a| sys_semget(c, arg_i32(a, 0), arg_i32(a, 1), arg_i32(a, 2))),
    (nr::SEMOP, |c, a| ipc_sem::sys_semtimedop(c, arg_i32(a, 0), arg_u64(a, 1), arg_u64(a, 2), 0)),
    (nr::SEMTIMEDOP, |c, a| ipc_sem::sys_semtimedop(c, arg_i32(a, 0), arg_u64(a, 1), arg_u64(a, 2), arg_u64(a, 3))),
    (nr::SEMCTL, |c, a| ipc_sem::sys_semctl(c, arg_i32(a, 0), arg_i32(a, 1), arg_i32(a, 2), arg_u64(a, 3))),
];

/// The caller's effective user and group. Every process runs as root (`sys_getugid`).
pub(super) const fn creds() -> (u32, u32) {
    (0, 0)
}

/// Wall-clock seconds, for the `*_time` fields.
pub(super) fn now_secs(kernel: &KernelState) -> i64 {
    i64::try_from(kernel.clock.realtime().as_secs()).unwrap_or(i64::MAX)
}

/// A `*ctl` command without the `IPC_64` version bit a libc may add.
pub(super) const fn ctl_cmd(cmd: i32) -> i32 {
    cmd & !IPC_64
}

/// The error for an identifier that names nothing: `EIDRM` if the caller was waiting on it (it
/// was removed under the caller), else `EINVAL`.
pub(super) fn gone(ctx: &SyscallCtx<'_>, id: i32) -> Errno {
    match ctx.block_state() {
        SyscallBlockState::SemWait { semid, .. } if semid == id => Errno::Eidrm,
        SyscallBlockState::MsgWait { msqid } if msqid == id => Errno::Eidrm,
        _ => Errno::Einval,
    }
}

/// Drops the segments that were removed and are no longer mapped anywhere.
pub(super) fn prune_shm(kernel: &mut KernelState) {
    let gone: Vec<i32> = kernel.ipc.shm.iter().filter(|(_, s)| s.is_gone()).map(|(id, _)| id).collect();
    for id in gone {
        let _ = kernel.ipc.shm.remove(id);
    }
}

fn mode_of(flags: i32) -> u32 {
    u32::try_from(flags & 0o777).unwrap_or(0)
}

/// `shmget(key, size, shmflg)`.
pub fn sys_shmget(ctx: &mut SyscallCtx<'_>, key: i32, size: u64, flags: i32) -> SyscallOutcome {
    prune_shm(ctx.kernel);
    let (uid, gid) = creds();
    match ctx.kernel.ipc.shm.resolve(key, flags, uid, gid) {
        Ok(IpcGet::Existing(id)) => match ctx.kernel.ipc.shm.get(id) {
            Ok(seg) if size > seg.segsz => SyscallOutcome::err(Errno::Einval),
            Ok(_) => SyscallOutcome::ok(i64::from(id)),
            Err(e) => SyscallOutcome::err(e),
        },
        Ok(IpcGet::Create) => create_shm(ctx, key, size, flags).into(),
        Err(e) => SyscallOutcome::err(e),
    }
}

fn create_shm(ctx: &mut SyscallCtx<'_>, key: i32, size: u64, flags: i32) -> Result<i64, Errno> {
    if !(SHMMIN..=SHMMAX).contains(&size) {
        return Err(Errno::Einval);
    }
    let bytes = page_align_up(size).ok_or(Errno::Einval)?;
    let held: u64 = ctx.kernel.ipc.shm.iter().map(|(_, s)| s.resident_bytes()).sum();
    if held.saturating_add(bytes) / PAGE_SIZE > SHMALL {
        return Err(Errno::Enospc);
    }
    if u64::try_from(ctx.kernel.ipc.shm.used()).unwrap_or(u64::MAX) >= SHMMNI {
        return Err(Errno::Enospc);
    }
    let object = ctx.kernel.shm.create_stored(bytes, &ctx.kernel.budget)?;
    let (uid, gid) = creds();
    let now = now_secs(ctx.kernel);
    let seg = ShmSegment::new(IpcPermState::new(key, uid, gid, mode_of(flags)), size, object, now, ctx.pid);
    ctx.kernel.ipc.shm.insert(seg).map(i64::from)
}

/// `msgget(key, msgflg)`.
pub fn sys_msgget(ctx: &mut SyscallCtx<'_>, key: i32, flags: i32) -> SyscallOutcome {
    let (uid, gid) = creds();
    match ctx.kernel.ipc.msg.resolve(key, flags, uid, gid) {
        Ok(IpcGet::Existing(id)) => SyscallOutcome::ok(i64::from(id)),
        Ok(IpcGet::Create) => {
            let q = MsgQueue::new(IpcPermState::new(key, uid, gid, mode_of(flags)), now_secs(ctx.kernel));
            ctx.kernel.ipc.msg.insert(q).map(i64::from).into()
        }
        Err(e) => SyscallOutcome::err(e),
    }
}

/// `semget(key, nsems, semflg)`.
pub fn sys_semget(ctx: &mut SyscallCtx<'_>, key: i32, nsems: i32, flags: i32) -> SyscallOutcome {
    let Ok(nsems) = u64::try_from(nsems) else {
        return SyscallOutcome::err(Errno::Einval);
    };
    if nsems > SEMMSL {
        return SyscallOutcome::err(Errno::Einval);
    }
    let (uid, gid) = creds();
    match ctx.kernel.ipc.sem.resolve(key, flags, uid, gid) {
        Ok(IpcGet::Existing(id)) => match ctx.kernel.ipc.sem.get(id) {
            Ok(set) if nsems > set.nsems() => SyscallOutcome::err(Errno::Einval),
            Ok(_) => SyscallOutcome::ok(i64::from(id)),
            Err(e) => SyscallOutcome::err(e),
        },
        Ok(IpcGet::Create) => create_sem(ctx, key, nsems, flags).into(),
        Err(e) => SyscallOutcome::err(e),
    }
}

fn create_sem(ctx: &mut SyscallCtx<'_>, key: i32, nsems: u64, flags: i32) -> Result<i64, Errno> {
    if nsems == 0 {
        return Err(Errno::Einval);
    }
    let held: u64 = ctx.kernel.ipc.sem.iter().map(|(_, s)| s.nsems()).sum();
    if held.saturating_add(nsems) > SEMMNS {
        return Err(Errno::Enospc);
    }
    let charge = ctx
        .kernel
        .budget
        .try_reserve(nsems.saturating_mul(SEM_BYTES).saturating_add(SEM_SET_BYTES))?;
    let (uid, gid) = creds();
    let count = usize::try_from(nsems).map_err(|_| Errno::Einval)?;
    let perm = IpcPermState::new(key, uid, gid, mode_of(flags));
    let set = SemSet::new(perm, count, now_secs(ctx.kernel), charge)?;
    ctx.kernel.ipc.sem.insert(set).map(i64::from)
}

impl KernelState {
    /// What System V IPC does when process `pid` exits: its `SEM_UNDO` adjustments are applied,
    /// and whoever waits on a changed set is woken. Its attachments go with its VMAs.
    pub fn ipc_exit(&mut self, pid: i32) {
        let woken: Vec<_> = self
            .ipc
            .sem
            .iter_mut()
            .filter_map(|(_, set)| set.exit_undo(pid).then(|| set.wq.clone()))
            .collect();
        for wq in woken {
            let _ = self.notify_wq(&wq, POLLIN);
        }
        prune_shm(self);
    }
}
