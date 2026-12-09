//! `semop`, `semtimedop` and `semctl` (`docs/abi.md` §17.4; `docs/arch-plan.md` M6-10).
//!
//! A `semop` that cannot proceed waits on the set's wait queue and tries again, all of its
//! operations, whenever a value in the set changes. Its wait state says which semaphore it waits
//! on, which is what `GETNCNT` and `GETZCNT` count. It does not restart after a signal handler
//! (`EINTR`), and returns `EIDRM` if the set is removed meanwhile.

#![forbid(unsafe_code)]

use wasmos_abi::linux::{
    GETALL, GETNCNT, GETPID, GETVAL, GETZCNT, IPC_INFO, IPC_RMID, IPC_SET, IPC_STAT, POLLIN,
    SEM_INFO, SEM_STAT, SEM_STAT_ANY, SEMAEM, SEMMNI, SEMMNS, SEMMSL, SEMOPM, SEMVMX, SETALL,
    SETVAL,
};
use wasmos_abi::wire::{SemBuf, SemInfo, SemidDs, Timespec};
use wasmos_abi::Errno;

use super::ipc::{creds, ctl_cmd, gone, now_secs};
use crate::mem::GuestMemExt;
use super::seam::{SyscallBlockState, SyscallCtx, SyscallOutcome};
use crate::ipc::{IPC_READ, IPC_WRITE, SemOpOutcome};

fn read_ops(ctx: &SyscallCtx<'_>, sops: u64, nsops: u64) -> Result<Vec<SemBuf>, Errno> {
    let size = u64::try_from(SemBuf::BYTES).unwrap_or(6);
    let raw = ctx.mem.read_bytes(sops, nsops.saturating_mul(size))?;
    raw.as_chunks::<{ SemBuf::BYTES }>().0.iter().map(|c| SemBuf::decode(c)).collect()
}

fn wake(ctx: &mut SyscallCtx<'_>, wq: &crate::event::WaitQueue) {
    let _ = ctx.kernel.notify_wq(wq, POLLIN);
}

/// `semtimedop(semid, sops, nsops, timeout)`; `semop` is this with no timeout.
pub fn sys_semtimedop(ctx: &mut SyscallCtx<'_>, semid: i32, sops: u64, nsops: u64, timeout: u64) -> SyscallOutcome {
    if nsops == 0 || semid < 0 {
        return SyscallOutcome::err(Errno::Einval);
    }
    if nsops > SEMOPM {
        return SyscallOutcome::err(Errno::E2big);
    }
    let ops = match read_ops(ctx, sops, nsops) {
        Ok(ops) => ops,
        Err(e) => return SyscallOutcome::err(e),
    };
    let deadline = match ctx.block_state() {
        SyscallBlockState::SemWait { deadline, .. } => deadline,
        _ if timeout == 0 => None,
        _ => match ctx.mem.read_struct::<Timespec>(timeout).and_then(|ts| ts.to_duration()) {
            Ok(d) => Some(ctx.kernel.clock.deadline_after(d)),
            Err(e) => return SyscallOutcome::err(e),
        },
    };
    let (uid, gid) = creds();
    let now = now_secs(ctx.kernel);
    let pid = ctx.pid;
    let alter = ops.iter().any(|op| op.op != 0);
    let want = if alter { IPC_WRITE } else { IPC_READ };
    let outcome = match ctx.kernel.ipc.sem.get_mut(semid) {
        Ok(set) if ops.iter().any(|op| u64::from(op.num) >= set.nsems()) => Err(Errno::Efbig),
        Ok(set) if !set.perm.permits(uid, gid, want) => Err(Errno::Eacces),
        Ok(set) => set.apply(&ops, pid, now).map(|o| (o, set.wq.clone())),
        Err(_) => Err(gone(ctx, semid)),
    };
    match outcome {
        Ok((SemOpOutcome::Done { changed }, wq)) => {
            if changed {
                wake(ctx, &wq);
            }
            SyscallOutcome::ok(0)
        }
        Ok((SemOpOutcome::Wait { num, zero }, wq)) => {
            if deadline.is_some_and(|dl| ctx.kernel.clock.now_instant() >= dl) {
                return SyscallOutcome::err(Errno::Eagain);
            }
            if let Some(out) = ctx.check_signals_for_wait(false) {
                return out;
            }
            ctx.set_block_state(SyscallBlockState::SemWait { semid, sem_num: num, zero, deadline });
            ctx.block_on_wqs(&[(wq, POLLIN)], deadline)
        }
        Err(e) => SyscallOutcome::err(e),
    }
}

/// Threads blocked in `semop` on semaphore `num` of `semid`, waiting for zero (`zero`) or for
/// an increase.
fn waiters(ctx: &SyscallCtx<'_>, semid: i32, num: u16, zero: bool) -> i64 {
    let n = ctx
        .kernel
        .threads
        .values()
        .filter(|t| {
            matches!(t.block_state, SyscallBlockState::SemWait { semid: s, sem_num, zero: z, .. }
                if s == semid && sem_num == num && z == zero)
        })
        .count();
    i64::try_from(n).unwrap_or(i64::MAX)
}

/// `semctl(semid, semnum, cmd, arg)`. `arg` is the `union semun`: a value or a pointer.
pub fn sys_semctl(ctx: &mut SyscallCtx<'_>, semid: i32, semnum: i32, cmd: i32, arg: u64) -> SyscallOutcome {
    let cmd = ctl_cmd(cmd);
    if cmd < 0 || semid < 0 {
        return SyscallOutcome::err(Errno::Einval);
    }
    semctl(ctx, semid, semnum, cmd, arg).into()
}

fn semctl(ctx: &mut SyscallCtx<'_>, semid: i32, semnum: i32, cmd: i32, arg: u64) -> Result<i64, Errno> {
    let (uid, gid) = creds();
    let now = now_secs(ctx.kernel);
    let pid = ctx.pid;
    let sem = &ctx.kernel.ipc.sem;
    match cmd {
        IPC_INFO | SEM_INFO => {
            let to_i32 = |v: u64| i32::try_from(v).unwrap_or(i32::MAX);
            let mut info = SemInfo {
                semmap: to_i32(SEMMNS),
                semmni: to_i32(SEMMNI),
                semmns: to_i32(SEMMNS),
                semmnu: to_i32(SEMMNS),
                semmsl: to_i32(SEMMSL),
                semopm: to_i32(SEMOPM),
                semume: to_i32(SEMOPM),
                semusz: 20,
                semvmx: SEMVMX,
                semaem: SEMAEM,
            };
            if cmd == SEM_INFO {
                info.semusz = i32::try_from(sem.used()).unwrap_or(i32::MAX);
                info.semaem = to_i32(sem.iter().map(|(_, s)| s.nsems()).sum());
            }
            ctx.mem.write_struct(arg, &info)?;
            Ok(i64::from(sem.max_index()))
        }
        SEM_STAT | SEM_STAT_ANY => {
            let (id, set) = sem.by_index(semid)?;
            if cmd == SEM_STAT && !set.perm.permits(uid, gid, IPC_READ) {
                return Err(Errno::Eacces);
            }
            ctx.mem.write_struct(arg, &set.to_wire())?;
            Ok(i64::from(id))
        }
        IPC_RMID => {
            if !sem.get(semid)?.perm.may_change(uid) {
                return Err(Errno::Eperm);
            }
            let set = ctx.kernel.ipc.sem.remove(semid)?;
            wake(ctx, &set.wq);
            Ok(0)
        }
        IPC_SET => {
            let new: SemidDs = ctx.mem.read_struct(arg)?;
            let set = ctx.kernel.ipc.sem.get_mut(semid)?;
            if !set.perm.may_change(uid) {
                return Err(Errno::Eperm);
            }
            set.perm.set_from(&new.perm);
            set.ctime = now;
            Ok(0)
        }
        _ => {
            let set = sem.get(semid)?;
            let want = if matches!(cmd, SETVAL | SETALL) { IPC_WRITE } else { IPC_READ };
            if !set.perm.permits(uid, gid, want) {
                return Err(Errno::Eacces);
            }
            match cmd {
                IPC_STAT => ctx.mem.write_struct(arg, &set.to_wire()).map(|()| 0),
                GETALL => {
                    let raw: Vec<u8> = set
                        .sems
                        .iter()
                        .flat_map(|s| u16::try_from(s.val).unwrap_or(0).to_le_bytes())
                        .collect();
                    ctx.mem.write_bytes(arg, &raw).map(|()| 0)
                }
                SETALL => {
                    let raw = ctx.mem.read_bytes(arg, set.nsems().saturating_mul(2))?;
                    let vals: Vec<u16> =
                        raw.as_chunks::<2>().0.iter().map(|b| u16::from_le_bytes(*b)).collect();
                    let set = ctx.kernel.ipc.sem.get_mut(semid)?;
                    set.set_all(&vals, pid, now)?;
                    let wq = set.wq.clone();
                    wake(ctx, &wq);
                    Ok(0)
                }
                GETVAL | GETPID | GETNCNT | GETZCNT | SETVAL => {
                    let num = usize::try_from(semnum).map_err(|_| Errno::Einval)?;
                    let one = *set.sems.get(num).ok_or(Errno::Einval)?;
                    let num16 = u16::try_from(num).map_err(|_| Errno::Einval)?;
                    match cmd {
                        GETVAL => Ok(i64::from(one.val)),
                        GETPID => Ok(i64::from(one.pid)),
                        GETNCNT => Ok(waiters(ctx, semid, num16, false)),
                        GETZCNT => Ok(waiters(ctx, semid, num16, true)),
                        _ => {
                            // `union semun` holds an `int` here: its low 32 bits.
                            let low = u32::try_from(arg & u64::from(u32::MAX)).unwrap_or(0);
                            let val = i32::from_le_bytes(low.to_le_bytes());
                            let set = ctx.kernel.ipc.sem.get_mut(semid)?;
                            set.set_val(num, val, pid, now)?;
                            let wq = set.wq.clone();
                            wake(ctx, &wq);
                            Ok(0)
                        }
                    }
                }
                _ => Err(Errno::Einval),
            }
        }
    }
}
