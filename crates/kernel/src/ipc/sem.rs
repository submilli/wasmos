//! A System V semaphore set (`docs/abi.md` §17.4).
//!
//! `semop` applies all of its operations or none. `SEM_UNDO` adjustments are kept per process
//! in the set and applied when the process exits; `fork` does not inherit them.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use wasmos_abi::Errno;
use wasmos_abi::linux::{IPC_NOWAIT, SEM_UNDO, SEMAEM, SEMVMX};
use wasmos_abi::wire::{SemBuf, SemidDs};

use super::{IpcObject, IpcPermState};
use crate::budget::BudgetGuard;
use crate::event::WaitQueue;

/// One semaphore: its value and the last process that changed it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sem {
    pub val: i32,
    pub pid: i32,
}

/// What a `semop` came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SemOpOutcome {
    /// Applied; `changed` says whether any value moved, which wakes waiters.
    Done { changed: bool },
    /// Cannot proceed yet: it waits on semaphore `num`, for zero or for a larger value.
    Wait { num: u16, zero: bool },
}

/// One semaphore set (`struct sem_array`).
#[derive(Debug)]
pub struct SemSet {
    pub perm: IpcPermState,
    pub sems: Vec<Sem>,
    pub otime: i64,
    pub ctime: i64,
    /// `SEM_UNDO` adjustments of each process, one per semaphore.
    pub undo: BTreeMap<i32, Vec<i32>>,
    /// `semop` callers waiting for a value to change.
    pub wq: WaitQueue,
    pub charge: BudgetGuard,
}

impl IpcObject for SemSet {
    fn perm(&self) -> &IpcPermState {
        &self.perm
    }
    fn perm_mut(&mut self) -> &mut IpcPermState {
        &mut self.perm
    }
}

impl SemSet {
    /// A set of `nsems` semaphores at zero. `charge` pays for them.
    pub fn new(perm: IpcPermState, nsems: usize, now: i64, charge: BudgetGuard) -> Result<Self, Errno> {
        let mut sems = Vec::new();
        sems.try_reserve_exact(nsems).map_err(|_| Errno::Enomem)?;
        sems.resize(nsems, Sem::default());
        Ok(Self { perm, sems, otime: 0, ctime: now, undo: BTreeMap::new(), wq: WaitQueue::new(), charge })
    }

    #[must_use]
    pub fn nsems(&self) -> u64 {
        u64::try_from(self.sems.len()).unwrap_or(u64::MAX)
    }

    /// Applies `ops` for process `pid`, all or none (Linux `perform_atomic_semop`).
    ///
    /// The caller has checked each `num` against the set. `ERANGE` for a value past `SEMVMX` or
    /// an adjustment past `SEMAEM`; `EAGAIN` where it would wait with `IPC_NOWAIT`.
    pub fn apply(&mut self, ops: &[SemBuf], pid: i32, now: i64) -> Result<SemOpOutcome, Errno> {
        let mut vals: Vec<i32> = self.sems.iter().map(|s| s.val).collect();
        let mut adj = self.undo.get(&pid).cloned().unwrap_or_default();
        let mut changed = false;
        for op in ops {
            let num = usize::from(op.num);
            let cur = *vals.get(num).ok_or(Errno::Efbig)?;
            let delta = i32::from(op.op);
            let next = cur.checked_add(delta).ok_or(Errno::Erange)?;
            let blocks = if delta == 0 { cur != 0 } else { next < 0 };
            if blocks {
                if i32::from(op.flg) & IPC_NOWAIT != 0 {
                    return Err(Errno::Eagain);
                }
                return Ok(SemOpOutcome::Wait { num: op.num, zero: delta == 0 });
            }
            if next > SEMVMX {
                return Err(Errno::Erange);
            }
            if op.flg & SEM_UNDO != 0 && delta != 0 {
                if adj.is_empty() {
                    adj.resize(self.sems.len(), 0);
                }
                let slot = adj.get_mut(num).ok_or(Errno::Efbig)?;
                let undo = slot.checked_sub(delta).ok_or(Errno::Erange)?;
                if !(-SEMAEM..=SEMAEM).contains(&undo) {
                    return Err(Errno::Erange);
                }
                *slot = undo;
            }
            if let Some(v) = vals.get_mut(num) {
                *v = next;
            }
            changed |= delta != 0;
        }
        for (sem, val) in self.sems.iter_mut().zip(vals) {
            sem.val = val;
        }
        for op in ops {
            if let Some(sem) = self.sems.get_mut(usize::from(op.num)) {
                sem.pid = pid;
            }
        }
        if adj.iter().any(|&a| a != 0) {
            self.undo.insert(pid, adj);
        } else {
            self.undo.remove(&pid);
        }
        self.otime = now;
        Ok(SemOpOutcome::Done { changed })
    }

    /// Sets semaphore `num` (`SETVAL`), forgetting every process's adjustment of it.
    pub fn set_val(&mut self, num: usize, val: i32, pid: i32, now: i64) -> Result<(), Errno> {
        if !(0..=SEMVMX).contains(&val) {
            return Err(Errno::Erange);
        }
        let sem = self.sems.get_mut(num).ok_or(Errno::Einval)?;
        sem.val = val;
        sem.pid = pid;
        for adj in self.undo.values_mut() {
            if let Some(a) = adj.get_mut(num) {
                *a = 0;
            }
        }
        self.undo.retain(|_, adj| adj.iter().any(|&a| a != 0));
        self.ctime = now;
        Ok(())
    }

    /// Sets every semaphore (`SETALL`), forgetting all adjustments.
    pub fn set_all(&mut self, vals: &[u16], pid: i32, now: i64) -> Result<(), Errno> {
        if vals.len() != self.sems.len() {
            return Err(Errno::Einval);
        }
        if vals.iter().any(|&v| i32::from(v) > SEMVMX) {
            return Err(Errno::Erange);
        }
        for (sem, &v) in self.sems.iter_mut().zip(vals) {
            sem.val = i32::from(v);
            sem.pid = pid;
        }
        self.undo.clear();
        self.ctime = now;
        Ok(())
    }

    /// Applies and forgets the adjustments of exiting process `pid`, keeping each value within
    /// `0..=SEMVMX` (Linux `exit_sem`). Returns whether any value changed.
    pub fn exit_undo(&mut self, pid: i32) -> bool {
        let Some(adj) = self.undo.remove(&pid) else {
            return false;
        };
        let mut changed = false;
        for (sem, a) in self.sems.iter_mut().zip(adj) {
            if a != 0 {
                sem.val = sem.val.saturating_add(a).clamp(0, SEMVMX);
                sem.pid = pid;
                changed = true;
            }
        }
        changed
    }

    /// The `IPC_STAT` view.
    #[must_use]
    pub fn to_wire(&self) -> SemidDs {
        SemidDs { perm: self.perm.to_wire(0), otime: self.otime, ctime: self.ctime, nsems: self.nsems() }
    }
}
