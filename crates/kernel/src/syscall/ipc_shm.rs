//! `shmat`, `shmdt` and `shmctl` (`docs/abi.md` §17.2; `docs/arch-plan.md` M6-10).
//!
//! An attachment is a `MAP_SHARED` mapping of the segment's object, so `fork`, `execve`,
//! `mprotect`, `munmap`, `mremap` and futex keys treat it as they treat any shared mapping.
//! `SHMLBA` is the kernel page (64 KiB).

#![forbid(unsafe_code)]

use wasmos_abi::linux::{
    IPC_INFO, IPC_RMID, IPC_SET, IPC_STAT, MAP_FIXED, MAP_FIXED_NOREPLACE, MAP_SHARED, PROT_EXEC,
    PROT_READ, PROT_WRITE, SHM_EXEC, SHM_INFO, SHM_LOCK, SHM_RDONLY, SHM_REMAP, SHM_RND,
    SHM_STAT, SHM_STAT_ANY, SHM_UNLOCK, SHMALL, SHMMAX, SHMMIN, SHMMNI, SHMSEG,
};
use wasmos_abi::wire::{ShmInfo, ShmLimits, ShmidDs};
use wasmos_abi::{Errno, PAGE_SIZE};

use super::ipc::{creds, ctl_cmd, now_secs, prune_shm};
use super::mm::mm_attach::{Attach, attach_shared_object};
use crate::mem::GuestMemExt;
use super::seam::{SyscallCtx, SyscallOutcome};
use super::small_pages;
use crate::ipc::{IPC_READ, IPC_WRITE};
use crate::mm::{VmaBacking, page_align_down};

/// `shmat(shmid, shmaddr, shmflg)`.
pub fn sys_shmat(ctx: &mut SyscallCtx<'_>, shmid: i32, addr: u64, flags: i32) -> SyscallOutcome {
    prune_shm(ctx.kernel);
    let rdonly = flags & SHM_RDONLY != 0;
    let (uid, gid) = creds();
    let want = if rdonly { IPC_READ } else { IPC_READ | IPC_WRITE };
    let object = match ctx.kernel.ipc.shm.get(shmid) {
        Ok(seg) if !seg.perm.permits(uid, gid, want) => return SyscallOutcome::err(Errno::Eacces),
        Ok(seg) => match seg.object() {
            Some(obj) => obj,
            None => return SyscallOutcome::err(Errno::Einval),
        },
        Err(e) => return SyscallOutcome::err(e),
    };
    let mut at = addr;
    if !at.is_multiple_of(PAGE_SIZE) {
        if flags & SHM_RND == 0 {
            return SyscallOutcome::err(Errno::Einval);
        }
        at = page_align_down(at);
        if at == 0 && flags & SHM_REMAP != 0 {
            return SyscallOutcome::err(Errno::Einval);
        }
    }
    let mut prot = PROT_READ;
    if !rdonly {
        prot |= PROT_WRITE;
    }
    if flags & SHM_EXEC != 0 {
        prot |= PROT_EXEC;
    }
    let place = match (at, flags & SHM_REMAP != 0) {
        (0, _) => 0,
        (_, true) => MAP_FIXED,
        (_, false) => MAP_FIXED_NOREPLACE,
    };
    let len = object.size();
    let req = Attach { addr: at, len, prot, flags: MAP_SHARED | place, object, offset: 0, writable: !rdonly };
    let out = attach_shared_object(ctx, req);
    match out {
        SyscallOutcome::Done(ret) if ret == Errno::Eexist.to_syscall_ret() => SyscallOutcome::err(Errno::Einval),
        SyscallOutcome::Done(ret) if ret >= 0 => {
            let now = now_secs(ctx.kernel);
            if let Ok(seg) = ctx.kernel.ipc.shm.get_mut(shmid) {
                seg.atime = now;
                seg.lpid = ctx.pid;
            }
            out
        }
        other => other,
    }
}

/// The VMAs of the attachment at `addr`: those that map a segment's object at the offset of
/// their distance from `addr`, within the segment's size (Linux `shmdt`). Returns the segment
/// and the ranges.
fn attachment_at(ctx: &SyscallCtx<'_>, addr: u64) -> Result<(i32, Vec<(u64, u64)>), Errno> {
    let segments: Vec<(i32, u64)> = ctx
        .kernel
        .ipc
        .shm
        .iter()
        .filter_map(|(id, seg)| Some((id, seg.object_id()?)))
        .collect();
    let mm = &ctx.kernel.active_proc()?.mm;
    let mut found: Option<(i32, u64, u64)> = None;
    let mut ranges = Vec::new();
    for vma in mm.iter_vmas().filter(|v| v.end() > addr) {
        let VmaBacking::SharedObject { object, offset, .. } = &vma.backing else {
            continue;
        };
        let Some(dist) = vma.start.checked_sub(addr) else {
            continue;
        };
        if dist != *offset {
            continue;
        }
        match found {
            None => {
                let Some(&(id, _)) = segments.iter().find(|(_, oid)| *oid == object.id()) else {
                    continue;
                };
                found = Some((id, object.id(), addr.saturating_add(object.size())));
            }
            Some((_, oid, end)) => {
                if vma.start >= end {
                    break;
                }
                if oid != object.id() {
                    continue;
                }
            }
        }
        let end = found.map_or(vma.end(), |(_, _, end)| vma.end().min(end));
        ranges.push((vma.start, end.saturating_sub(vma.start)));
    }
    found.map(|(id, _, _)| (id, ranges)).ok_or(Errno::Einval)
}

/// `shmdt(shmaddr)`.
pub fn sys_shmdt(ctx: &mut SyscallCtx<'_>, addr: u64) -> SyscallOutcome {
    if !addr.is_multiple_of(PAGE_SIZE) {
        return SyscallOutcome::err(Errno::Einval);
    }
    let (shmid, ranges) = match attachment_at(ctx, addr) {
        Ok(v) => v,
        Err(e) => return SyscallOutcome::err(e),
    };
    for (start, len) in ranges {
        let out = small_pages::sys_munmap(ctx, start, len);
        if out != SyscallOutcome::ok(0) {
            return out;
        }
    }
    let now = now_secs(ctx.kernel);
    if let Ok(seg) = ctx.kernel.ipc.shm.get_mut(shmid) {
        seg.dtime = now;
        seg.lpid = ctx.pid;
    }
    prune_shm(ctx.kernel);
    SyscallOutcome::ok(0)
}

/// `shmctl(shmid, cmd, buf)`.
pub fn sys_shmctl(ctx: &mut SyscallCtx<'_>, shmid: i32, cmd: i32, buf: u64) -> SyscallOutcome {
    prune_shm(ctx.kernel);
    let cmd = ctl_cmd(cmd);
    if cmd < 0 || shmid < 0 {
        return SyscallOutcome::err(Errno::Einval);
    }
    shmctl(ctx, shmid, cmd, buf).into()
}

fn shmctl(ctx: &mut SyscallCtx<'_>, shmid: i32, cmd: i32, buf: u64) -> Result<i64, Errno> {
    let (uid, gid) = creds();
    let shm = &mut ctx.kernel.ipc.shm;
    match cmd {
        IPC_INFO => {
            let limits = ShmLimits { shmmax: SHMMAX, shmmin: SHMMIN, shmmni: SHMMNI, shmseg: SHMSEG, shmall: SHMALL };
            ctx.mem.write_struct(buf, &limits)?;
            Ok(i64::from(shm.max_index()))
        }
        SHM_INFO => {
            let pages: u64 = shm.iter().map(|(_, s)| s.resident_bytes() / PAGE_SIZE).sum();
            let used_ids = i32::try_from(shm.used()).unwrap_or(i32::MAX);
            let info = ShmInfo { used_ids, shm_tot: pages, shm_rss: pages, shm_swp: 0 };
            ctx.mem.write_struct(buf, &info)?;
            Ok(i64::from(shm.max_index()))
        }
        SHM_STAT | SHM_STAT_ANY => {
            let (id, seg) = shm.by_index(shmid)?;
            if cmd == SHM_STAT && !seg.perm.permits(uid, gid, IPC_READ) {
                return Err(Errno::Eacces);
            }
            ctx.mem.write_struct(buf, &seg.to_wire())?;
            Ok(i64::from(id))
        }
        IPC_STAT => {
            let seg = shm.get(shmid)?;
            if !seg.perm.permits(uid, gid, IPC_READ) {
                return Err(Errno::Eacces);
            }
            ctx.mem.write_struct(buf, &seg.to_wire())?;
            Ok(0)
        }
        IPC_SET => {
            let new: ShmidDs = ctx.mem.read_struct(buf)?;
            let now = now_secs(ctx.kernel);
            let seg = ctx.kernel.ipc.shm.get_mut(shmid)?;
            if !seg.perm.may_change(uid) {
                return Err(Errno::Eperm);
            }
            seg.perm.set_from(&new.perm);
            seg.ctime = now;
            Ok(0)
        }
        IPC_RMID => {
            if !shm.get(shmid)?.perm.may_change(uid) {
                return Err(Errno::Eperm);
            }
            shm.forget_key(shmid)?;
            shm.get_mut(shmid)?.mark_removed();
            prune_shm(ctx.kernel);
            Ok(0)
        }
        SHM_LOCK | SHM_UNLOCK => {
            let now = now_secs(ctx.kernel);
            let seg = ctx.kernel.ipc.shm.get_mut(shmid)?;
            seg.locked = cmd == SHM_LOCK;
            seg.ctime = now;
            Ok(0)
        }
        _ => Err(Errno::Einval),
    }
}
