//! Engine-free tests of the System V IPC objects (`docs/arch-plan.md` M6-10).

#![allow(clippy::panic)]

use std::sync::Arc;

use wasmos_abi::Errno;
use wasmos_abi::linux::{IPC_CREAT, IPC_EXCL, IPC_NOWAIT, IPC_PRIVATE, SEM_UNDO, SEMVMX};
use wasmos_abi::wire::SemBuf;

use super::*;
use crate::budget::{BudgetGuard, MemoryBudget};

fn queue(key: i32) -> MsgQueue {
    MsgQueue::new(IpcPermState::new(key, 0, 0, 0o600), 1)
}

fn sem_set(n: usize) -> SemSet {
    SemSet::new(IpcPermState::new(1, 0, 0, 0o600), n, 1, BudgetGuard::zero(MemoryBudget::new(1 << 20)))
        .unwrap_or_else(|e| panic!("SemSet::new: {e:?}"))
}

fn op(num: u16, op: i16, flg: i16) -> SemBuf {
    SemBuf { num, op, flg }
}

#[test]
fn ids_carry_a_sequence_and_keys_resolve_until_removed() {
    let mut ids: IpcIds<MsgQueue> = IpcIds::new(2);
    let a = ids.insert(queue(7)).unwrap_or(-1);
    let b = ids.insert(queue(IPC_PRIVATE)).unwrap_or(-1);
    assert_eq!((a, b), (0, 32_769), "index 0 seq 0, then index 1 seq 1");
    assert_eq!(ids.insert(queue(9)).err(), Some(Errno::Enospc));
    assert_eq!(ids.find_key(7), Some(a));
    assert_eq!(ids.find_key(IPC_PRIVATE), None);
    assert_eq!(ids.max_index(), 1);

    // A stale identifier of the same slot is refused once the slot is reused.
    assert!(ids.remove(a).is_ok());
    assert_eq!(ids.find_key(7), None);
    let c = ids.insert(queue(7)).unwrap_or(-1);
    assert_eq!(c, 2 * 32_768, "slot 0 again, with the next sequence");
    assert_eq!(ids.get(a).err(), Some(Errno::Einval));
    assert!(ids.get(c).is_ok());
    assert_eq!(ids.by_index(0).map(|(id, _)| id), Ok(c));
    assert_eq!(ids.get(-1).err(), Some(Errno::Einval));

    // `resolve`: create, find, `EEXIST`, `ENOENT`.
    assert_eq!(ids.resolve(IPC_PRIVATE, 0, 0, 0), Ok(IpcGet::Create));
    assert_eq!(ids.resolve(7, 0, 0, 0), Ok(IpcGet::Existing(c)));
    assert_eq!(ids.resolve(7, IPC_CREAT | IPC_EXCL, 0, 0), Err(Errno::Eexist));
    assert_eq!(ids.resolve(8, 0, 0, 0), Err(Errno::Enoent));
    assert_eq!(ids.resolve(8, IPC_CREAT, 0, 0), Ok(IpcGet::Create));

    // `forget_key` keeps the object but hides its key.
    assert_eq!(ids.forget_key(c), Ok(()));
    assert_eq!(ids.find_key(7), None);
    assert_eq!(ids.get(c).map(|q| q.perm.key), Ok(IPC_PRIVATE));
}

#[test]
fn permissions_follow_owner_group_and_other_bits() {
    let perm = IpcPermState::new(1, 1000, 100, 0o640);
    assert!(perm.permits(0, 0, IPC_READ | IPC_WRITE), "root");
    assert!(perm.permits(1000, 5, IPC_READ | IPC_WRITE));
    assert!(perm.permits(7, 100, IPC_READ));
    assert!(!perm.permits(7, 100, IPC_WRITE));
    assert!(!perm.permits(7, 7, IPC_READ));
    assert!(perm.may_change(1000) && perm.may_change(0) && !perm.may_change(7));

    let mut ids: IpcIds<MsgQueue> = IpcIds::new(4);
    let mut q = queue(5);
    q.perm = IpcPermState::new(5, 1000, 100, 0o600);
    let id = ids.insert(q).unwrap_or(-1);
    assert_eq!(ids.resolve(5, 0o400, 7, 7), Err(Errno::Eacces));
    assert_eq!(ids.resolve(5, 0o600, 1000, 7), Ok(IpcGet::Existing(id)));
}

#[test]
fn msgrcv_selects_by_type_and_queue_limits_count_bytes_and_messages() {
    let budget = MemoryBudget::new(1 << 20);
    let mut q = queue(1);
    for (t, text) in [(3, "c"), (1, "a"), (2, "b"), (1, "a2")] {
        let charge = budget.try_reserve(8).unwrap_or_else(|e| panic!("{e:?}"));
        q.push(Message { mtype: t, text: text.as_bytes().to_vec(), charge }, 9, 5);
    }
    assert_eq!((q.qnum(), q.cbytes, q.lspid, q.stime), (4, 5, 9, 5));
    assert_eq!(budget.used(), 32);
    assert_eq!(q.find(MsgSelect::new(0, false, false)), Some(0));
    assert_eq!(q.find(MsgSelect::new(1, false, false)), Some(1));
    assert_eq!(q.find(MsgSelect::new(3, true, false)), Some(1), "first not of type 3");
    assert_eq!(q.find(MsgSelect::new(-2, false, false)), Some(1), "lowest type <= 2, first of them");
    assert_eq!(q.find(MsgSelect::new(i64::MIN, false, false)), Some(1));
    assert_eq!(q.find(MsgSelect::new(4, false, false)), None);
    assert_eq!(q.find(MsgSelect::new(3, false, true)), Some(3), "MSG_COPY takes a position");
    assert_eq!(q.find(MsgSelect::new(4, false, true)), None);

    let taken = q.take(1, 11, 6).map(|m| m.text);
    assert_eq!(taken.as_deref(), Some(&b"a"[..]));
    assert_eq!((q.qnum(), q.cbytes, q.lrpid, q.rtime), (3, 4, 11, 6));
    assert_eq!(budget.used(), 24, "a received message gives its charge back");

    q.qbytes = 6;
    assert!(q.has_room(2));
    assert!(!q.has_room(3), "bytes");
    q.qbytes = 3;
    assert!(!q.has_room(0), "messages count against msg_qbytes too");
}

#[test]
fn semop_is_all_or_nothing_and_reports_what_it_waits_for() {
    let mut set = sem_set(2);
    assert_eq!(set.apply(&[op(0, 2, 0)], 5, 10), Ok(SemOpOutcome::Done { changed: true }));
    assert_eq!((set.sems.first().map(|s| (s.val, s.pid)), set.otime), (Some((2, 5)), 10));

    // The second operation cannot proceed: nothing changes, not even the first.
    assert_eq!(set.apply(&[op(0, -1, 0), op(1, -1, 0)], 6, 11), Ok(SemOpOutcome::Wait { num: 1, zero: false }));
    assert_eq!(set.sems.first().map(|s| s.val), Some(2));
    assert_eq!(set.apply(&[op(0, 0, 0)], 6, 11), Ok(SemOpOutcome::Wait { num: 0, zero: true }));
    assert_eq!(set.apply(&[op(1, -1, IPC_NOWAIT as i16)], 6, 11), Err(Errno::Eagain));
    assert_eq!(set.apply(&[op(1, 0, 0)], 6, 11), Ok(SemOpOutcome::Done { changed: false }));
    assert_eq!(set.apply(&[op(0, -2, 0), op(0, 0, 0)], 6, 12), Ok(SemOpOutcome::Done { changed: true }));
    assert_eq!(set.sems.first().map(|s| s.val), Some(0));

    // Values stop at SEMVMX.
    assert_eq!(set.set_val(1, SEMVMX, 1, 13), Ok(()));
    assert_eq!(set.apply(&[op(1, 1, 0)], 6, 14), Err(Errno::Erange));
    assert_eq!(set.set_val(1, SEMVMX.saturating_add(1), 1, 13), Err(Errno::Erange));
    assert_eq!(set.set_val(2, 0, 1, 13), Err(Errno::Einval));
    assert_eq!(set.set_all(&[1, 2], 1, 15), Ok(()));
    assert_eq!(set.sems.iter().map(|s| s.val).collect::<Vec<_>>(), vec![1, 2]);
    assert_eq!(set.set_all(&[1], 1, 15), Err(Errno::Einval));
}


#[test]
fn sem_undo_is_applied_at_exit_clamped_and_cleared_by_setval() {
    let mut set = sem_set(2);
    assert_eq!(set.apply(&[op(0, 3, SEM_UNDO), op(1, 1, SEM_UNDO)], 7, 1), Ok(SemOpOutcome::Done { changed: true }));
    assert_eq!(set.undo.get(&7), Some(&vec![-3, -1]));
    // Another process takes two of semaphore 0; the exit of 7 then cannot go below zero.
    assert_eq!(set.apply(&[op(0, -2, 0)], 8, 2), Ok(SemOpOutcome::Done { changed: true }));
    assert!(set.exit_undo(7));
    assert_eq!(set.sems.iter().map(|s| s.val).collect::<Vec<_>>(), vec![0, 0]);
    assert!(!set.exit_undo(7), "applied once");

    assert_eq!(set.apply(&[op(1, 2, SEM_UNDO)], 9, 3), Ok(SemOpOutcome::Done { changed: true }));
    assert_eq!(set.set_val(1, 5, 1, 4), Ok(()));
    assert!(set.undo.is_empty(), "SETVAL forgets the adjustments of that semaphore");
    assert!(!set.exit_undo(9));
    assert_eq!(set.sems.get(1).map(|s| s.val), Some(5));

    // An operation and its undo that cancel leave no entry.
    assert_eq!(set.apply(&[op(0, 1, SEM_UNDO), op(0, -1, SEM_UNDO)], 9, 5), Ok(SemOpOutcome::Done { changed: true }));
    assert!(set.undo.is_empty());
}

#[test]
fn removed_segment_lives_while_attached() {
    let table = crate::mm::SharedObjectTable::in_memory();
    let budget: Arc<MemoryBudget> = MemoryBudget::new(1 << 20);
    let obj = table.create_stored(wasmos_abi::PAGE_SIZE, &budget).unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!(budget.used(), wasmos_abi::PAGE_SIZE);
    let mut seg = ShmSegment::new(IpcPermState::new(3, 0, 0, 0o600), 100, obj, 1, 4);
    assert_eq!(seg.nattch(), 0);
    let attachment = seg.object();
    assert_eq!(seg.nattch(), 1);
    seg.mark_removed();
    assert!(seg.is_removed() && !seg.is_gone());
    assert_eq!(seg.nattch(), 1);
    assert_eq!(seg.to_wire().perm.mode & wasmos_abi::linux::SHM_DEST, wasmos_abi::linux::SHM_DEST);
    drop(attachment);
    assert!(seg.is_gone());
    assert_eq!(seg.object(), None);
    assert_eq!(budget.used(), 0, "the last attachment gave the pages back");
    assert_eq!(
        table.create_stored(2 << 20, &budget).err(),
        Some(Errno::Enomem),
        "a segment past the budget is ENOMEM, not an OOM kill"
    );
}
