//! Engine-free tests of System V shared memory (`shmget`, `shmat`, `shmdt`, `shmctl`) across two
//! processes (`docs/abi.md` §17.2; `docs/arch-plan.md` M6-10).

#![allow(clippy::panic)]

use wasmos_abi::linux::{
    IPC_CREAT, IPC_EXCL, IPC_INFO, IPC_PRIVATE, IPC_RMID, IPC_SET, IPC_STAT, PROT_READ,
    PROT_WRITE, SHM_DEST, SHM_INFO, SHM_RDONLY, SHM_REMAP, SHM_RND, SHM_STAT, SHMMAX,
};
use wasmos_abi::syscalls::nr;
use wasmos_abi::wire::{IpcPerm, ShmInfo, ShmLimits, ShmidDs};
use wasmos_abi::{Errno, PAGE_SIZE};

use super::ipc::sys_shmget;
use super::ipc_shm::{sys_shmat, sys_shmctl, sys_shmdt};
use super::mm::sys_mprotect;
use super::seam::{SyscallCtx, SyscallOutcome};
use super::SyscallHarness;
use crate::mem::{GuestMem, GuestMemExt, VecGuestMem};
use crate::state::tests::insert_test_proc_and_thread;

const P: u64 = PAGE_SIZE;

pub(super) fn ok(out: SyscallOutcome) -> i64 {
    match out {
        SyscallOutcome::Done(v) if v >= 0 => v,
        other => panic!("expected success, got {other:?}"),
    }
}

pub(super) fn id_of(out: SyscallOutcome) -> i32 {
    i32::try_from(ok(out)).unwrap_or(-1)
}

/// The harness (pid 1) and a second process, pid 2 with thread 20, and its memory.
pub(super) fn two_procs() -> (SyscallHarness, VecGuestMem) {
    let mut h = SyscallHarness::new();
    insert_test_proc_and_thread(&mut h.kernel, 2, 20, SyscallHarness::KB_ADDR);
    let mem2_id = h.kernel.alloc_mem_id();
    if let Some(p2) = h.kernel.processes.get_mut(&2) {
        p2.mem_id = mem2_id;
    }
    let _ = h.grow_scratch(4);
    (h, VecGuestMem::new(usize::try_from(8 * P).unwrap_or(0)))
}

/// Runs `f` as pid 2.
pub(super) fn as_p2<R>(h: &mut SyscallHarness, mem2: &mut VecGuestMem, f: impl FnOnce(&mut SyscallCtx<'_>) -> R) -> R {
    let mut ctx = SyscallCtx::new(&mut h.kernel, 2, 20, SyscallHarness::DEFAULT_SP, mem2);
    f(&mut ctx)
}

fn stat(h: &mut SyscallHarness, id: i32) -> ShmidDs {
    let buf = h.alloc(u64::try_from(ShmidDs::BYTES).unwrap_or(112));
    assert_eq!(h.call(|c| sys_shmctl(c, id, IPC_STAT, buf)), SyscallOutcome::ok(0));
    h.mem.read_struct(buf).unwrap_or_else(|e| panic!("ShmidDs: {e:?}"))
}

#[test]
fn shm_segment_is_shared_between_processes_and_reports_its_state() {
    let (mut h, mut mem2) = two_procs();
    let now = i64::try_from(h.kernel.clock.realtime().as_secs()).unwrap_or(0);
    let id = id_of(h.call(|c| sys_shmget(c, 0x68, 100, IPC_CREAT | IPC_EXCL | 0o666)));
    assert_eq!(h.call(|c| sys_shmget(c, 0x68, 100, IPC_CREAT | IPC_EXCL | 0o666)), SyscallOutcome::err(Errno::Eexist));
    assert_eq!(h.call(|c| sys_shmget(c, 0x68, 0, 0)), SyscallOutcome::ok(i64::from(id)));
    assert_eq!(h.call(|c| sys_shmget(c, 0x68, 101, 0)), SyscallOutcome::err(Errno::Einval), "larger than the segment");
    assert_eq!(h.call(|c| sys_shmget(c, 0x69, 100, 0)), SyscallOutcome::err(Errno::Enoent));
    assert_eq!(h.call(|c| sys_shmget(c, IPC_PRIVATE, 0, IPC_CREAT)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.call(|c| sys_shmget(c, IPC_PRIVATE, SHMMAX.saturating_add(1), 0)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.call(|c| sys_shmget(c, IPC_PRIVATE, 64 << 20, 0)), SyscallOutcome::err(Errno::Enomem), "past the budget");

    let ds = stat(&mut h, id);
    assert_eq!((ds.perm.key, ds.perm.cuid, ds.perm.mode & 0o777), (0x68, 0, 0o666));
    assert_eq!((ds.segsz, ds.cpid, ds.lpid, ds.nattch, ds.atime, ds.dtime, ds.ctime), (100, 1, 0, 0, 0, 0, now));

    // Attach in pid 1, write; attach read-only in pid 2 at another address, read.
    let a1 = u64::try_from(ok(h.call(|c| sys_shmat(c, id, 0, 0)))).unwrap_or(0);
    assert_eq!(h.mem.write_bytes(a1, b"test data\0"), Ok(()));
    let ds = stat(&mut h, id);
    assert_eq!((ds.nattch, ds.lpid, ds.atime), (1, 1, now));
    let a2 = u64::try_from(ok(as_p2(&mut h, &mut mem2, |c| sys_shmat(c, id, 0, SHM_RDONLY)))).unwrap_or(0);
    assert_eq!(mem2.read_bytes(a2, 10).as_deref(), Ok(&b"test data\0"[..]));
    assert_eq!(stat(&mut h, id).nattch, 2);
    assert_eq!(mem2.write_bytes(a2, b"x"), Err(Errno::Efault), "SHM_RDONLY");
    assert_eq!(
        as_p2(&mut h, &mut mem2, |c| sys_mprotect(c, a2, P, PROT_READ | PROT_WRITE)),
        SyscallOutcome::err(Errno::Eacces),
        "a read-only attachment never becomes writable"
    );
    assert_eq!(h.mem.write_bytes(a1.saturating_add(5), b"DATA"), Ok(()));
    assert_eq!(mem2.read_bytes(a2, 9).as_deref(), Ok(&b"test DATA"[..]));

    // `shmdt` needs the start of an attachment.
    assert_eq!(h.call(|c| sys_shmdt(c, a1.saturating_add(P))), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.call(|c| sys_shmdt(c, a1.saturating_add(1))), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.call(|c| sys_shmdt(c, a1)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_shmdt(c, a1)), SyscallOutcome::err(Errno::Einval));
    let ds = stat(&mut h, id);
    assert_eq!((ds.nattch, ds.dtime, ds.lpid), (1, now, 1));

    // `IPC_RMID` while pid 2 is attached: the key is gone, the segment stays until `shmdt`.
    assert_eq!(h.call(|c| sys_shmctl(c, id, IPC_RMID, 0)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_shmget(c, 0x68, 0, 0)), SyscallOutcome::err(Errno::Enoent));
    let ds = stat(&mut h, id);
    assert_eq!((ds.perm.key, ds.perm.mode & SHM_DEST, ds.nattch), (IPC_PRIVATE, SHM_DEST, 1));
    assert_eq!(mem2.read_bytes(a2, 4).as_deref(), Ok(&b"test"[..]));
    let fresh = id_of(h.call(|c| sys_shmget(c, 0x68, 100, IPC_CREAT | IPC_EXCL | 0o600)));
    assert_ne!(fresh, id);
    assert_eq!(as_p2(&mut h, &mut mem2, |c| sys_shmdt(c, a2)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_shmctl(c, id, IPC_STAT, 0)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.kernel.shm.live_bytes(), P, "the last detach freed the removed segment; the fresh one stays");
    assert_eq!(h.call(|c| sys_shmctl(c, fresh, IPC_RMID, 0)), SyscallOutcome::ok(0));
    assert_eq!(h.kernel.ipc.shm.used(), 0);
    assert_eq!(h.kernel.shm.live_bytes(), 0);
}

#[test]
fn shmat_places_rounds_and_refuses_overlap_and_shmctl_reports_limits() {
    let mut h = SyscallHarness::new();
    let _ = h.grow_scratch(4);
    let id = id_of(h.call(|c| sys_shmget(c, IPC_PRIVATE, 2 * P, IPC_CREAT | 0o600)));
    let at = 0x80 * P;
    assert_eq!(h.call(|c| sys_shmat(c, id, at.saturating_add(4096), 0)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.call(|c| sys_shmat(c, id, at.saturating_add(4096), SHM_RND)), SyscallOutcome::ok(i64::try_from(at).unwrap_or(0)));
    assert_eq!(h.call(|c| sys_shmat(c, id, at, 0)), SyscallOutcome::err(Errno::Einval), "overlap without SHM_REMAP");
    assert_eq!(h.call(|c| sys_shmat(c, id, at.saturating_add(P), SHM_REMAP)), SyscallOutcome::ok(i64::try_from(at.saturating_add(P)).unwrap_or(0)));
    assert_eq!(h.mem.write_u32(at.saturating_add(P), 7), Ok(()));
    assert_eq!(h.mem.read_u32(at), Ok(7), "both attachments map page 0 of the segment");
    assert_eq!(stat(&mut h, id).nattch, 2, "the second replaced the tail of the first");
    // `shmdt` takes the second attachment whole, then what is left of the first.
    assert_eq!(h.call(|c| sys_shmdt(c, at.saturating_add(P))), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_shmdt(c, at)), SyscallOutcome::ok(0));
    assert_eq!(stat(&mut h, id).nattch, 0);
    assert_eq!(h.call(|c| sys_shmat(c, id + 1, 0, 0)), SyscallOutcome::err(Errno::Einval));

    let buf = h.alloc(128);
    assert_eq!(h.call(|c| sys_shmctl(c, 0, IPC_INFO, buf)), SyscallOutcome::ok(0));
    let lim: ShmLimits = h.mem.read_struct(buf).unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!(lim.shmmax, SHMMAX);
    assert_eq!(h.call(|c| sys_shmctl(c, 0, SHM_INFO, buf)), SyscallOutcome::ok(0));
    let info: ShmInfo = h.mem.read_struct(buf).unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!((info.used_ids, info.shm_tot), (1, 2));
    assert_eq!(h.call(|c| sys_shmctl(c, 0, SHM_STAT, buf)), SyscallOutcome::ok(i64::from(id)));
    assert_eq!(h.call(|c| sys_shmctl(c, 1, SHM_STAT, buf)), SyscallOutcome::err(Errno::Einval));

    // `IPC_SET` changes the owner and the mode bits, nothing else.
    let mut ds = stat(&mut h, id);
    ds.perm = IpcPerm { uid: 5, gid: 6, mode: 0o1640, ..ds.perm };
    ds.segsz = 1;
    assert_eq!(h.mem.write_struct(buf, &ds), Ok(()));
    assert_eq!(h.call(|c| sys_shmctl(c, id, IPC_SET, buf)), SyscallOutcome::ok(0));
    let ds = stat(&mut h, id);
    assert_eq!((ds.perm.uid, ds.perm.gid, ds.perm.mode, ds.segsz), (5, 6, 0o640, 2 * P));
    assert_eq!(h.call(|c| sys_shmctl(c, id, 99, buf)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.call(|c| sys_shmctl(c, -1, IPC_STAT, buf)), SyscallOutcome::err(Errno::Einval));

    // The calls are in the dispatch table: no longer `ENOSYS`.
    assert_eq!(h.step_nr(nr::SHMCTL, &[u64::try_from(id).unwrap_or(0), u64::try_from(IPC_RMID).unwrap_or(0), 0]), SyscallOutcome::ok(0));
    assert_eq!(h.step_nr(nr::SHMDT, &[3]), SyscallOutcome::err(Errno::Einval));
}

#[test]
fn shm_attachment_survives_exit_of_the_creator_and_ipc_exit_prunes() {
    let (mut h, mut mem2) = two_procs();
    let id = id_of(as_p2(&mut h, &mut mem2, |c| sys_shmget(c, 0x77, P, IPC_CREAT | 0o600)));
    let a2 = u64::try_from(ok(as_p2(&mut h, &mut mem2, |c| sys_shmat(c, id, 0, 0)))).unwrap_or(0);
    assert_eq!(mem2.write_u64(a2, 0xfeed), Ok(()));
    assert_eq!(as_p2(&mut h, &mut mem2, |c| sys_shmctl(c, id, IPC_RMID, 0)), SyscallOutcome::ok(0));
    // pid 2 exits: its address space, and with it the last attachment, goes.
    h.kernel.ipc_exit(2);
    assert!(h.kernel.ipc.shm.get(id).is_ok(), "still attached");
    drop(h.kernel.processes.remove(&2));
    drop(mem2);
    h.kernel.ipc_exit(2);
    assert_eq!(h.kernel.ipc.shm.used(), 0);
    assert_eq!(h.kernel.shm.live_bytes(), 0);
}
