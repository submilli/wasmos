//! System V IPC objects of one OS: shared memory segments, message queues and semaphore sets
//! (`docs/abi.md` §17, `docs/arch.md` §11.1; `docs/arch-plan.md` M6-10).
//!
//! Each kind lives in an [`IpcIds`] table that hands out Linux-shaped identifiers
//! (`seq * 32768 + index`) and keeps the key lookup. The objects themselves are plain data;
//! the system calls over them are in `syscall/ipc_*.rs`.

#![forbid(unsafe_code)]

mod msg;
mod sem;
mod shm;

use std::collections::BTreeMap;

use wasmos_abi::Errno;
use wasmos_abi::linux::{IPC_PRIVATE, IPC_SEQ_MULTIPLIER, MSGMNI, SEMMNI, SHMMNI};
use wasmos_abi::wire::IpcPerm;

pub use self::msg::{Message, MsgQueue, MsgSelect};
pub use self::sem::{SemOpOutcome, SemSet};
pub use self::shm::ShmSegment;

/// Ownership and access mode of one IPC object (`struct kern_ipc_perm`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IpcPermState {
    pub key: i32,
    pub uid: u32,
    pub gid: u32,
    pub cuid: u32,
    pub cgid: u32,
    /// The low nine bits are the access mode; kind-specific flags sit above them.
    pub mode: u32,
    pub seq: u16,
}

/// Read permission, as in the `0o444` bits of a mode.
pub const IPC_READ: u32 = 0o4;
/// Write (alter) permission, as in the `0o222` bits of a mode.
pub const IPC_WRITE: u32 = 0o2;

impl IpcPermState {
    #[must_use]
    pub const fn new(key: i32, uid: u32, gid: u32, mode: u32) -> Self {
        Self { key, uid, gid, cuid: uid, cgid: gid, mode: mode & 0o777, seq: 0 }
    }

    /// Whether `(uid, gid)` may access the object for `want` (`IPC_READ | IPC_WRITE`).
    /// The superuser always may (`CAP_IPC_OWNER`).
    #[must_use]
    pub const fn permits(&self, uid: u32, gid: u32, want: u32) -> bool {
        if uid == 0 {
            return true;
        }
        let shift = if uid == self.uid || uid == self.cuid {
            6
        } else if gid == self.gid || gid == self.cgid {
            3
        } else {
            0
        };
        let granted = (self.mode >> shift) & 0o7;
        granted & want == want
    }

    /// Whether `uid` owns or created the object, or is the superuser (`IPC_SET`, `IPC_RMID`).
    #[must_use]
    pub const fn may_change(&self, uid: u32) -> bool {
        uid == 0 || uid == self.uid || uid == self.cuid
    }

    /// The `IPC_SET` part every kind shares: owner and access mode.
    pub fn set_from(&mut self, new: &IpcPerm) {
        self.uid = new.uid;
        self.gid = new.gid;
        self.mode = (self.mode & !0o777) | (new.mode & 0o777);
    }

    /// The wire form, with `extra_mode` bits added to the mode.
    #[must_use]
    pub const fn to_wire(&self, extra_mode: u32) -> IpcPerm {
        IpcPerm {
            key: self.key,
            uid: self.uid,
            gid: self.gid,
            cuid: self.cuid,
            cgid: self.cgid,
            mode: self.mode | extra_mode,
            seq: self.seq,
        }
    }
}

/// What every IPC object has: its permission block.
pub trait IpcObject {
    fn perm(&self) -> &IpcPermState;
    fn perm_mut(&mut self) -> &mut IpcPermState;
}

/// The objects of one kind, by identifier and by key (`struct ipc_ids`).
#[derive(Debug)]
pub struct IpcIds<T> {
    slots: Vec<Option<T>>,
    keys: BTreeMap<i32, usize>,
    used: usize,
    max: usize,
    next_seq: u16,
}

fn split_id(id: i32) -> Option<(usize, u16)> {
    if id < 0 {
        return None;
    }
    let idx = usize::try_from(id.checked_rem(IPC_SEQ_MULTIPLIER)?).ok()?;
    let seq = u16::try_from(id.checked_div(IPC_SEQ_MULTIPLIER)?).ok()?;
    Some((idx, seq))
}

fn build_id(idx: usize, seq: u16) -> Result<i32, Errno> {
    let idx = i32::try_from(idx).map_err(|_| Errno::Enospc)?;
    i32::from(seq)
        .checked_mul(IPC_SEQ_MULTIPLIER)
        .and_then(|v| v.checked_add(idx))
        .ok_or(Errno::Enospc)
}

impl<T: IpcObject> IpcIds<T> {
    #[must_use]
    pub fn new(max: u64) -> Self {
        let max = usize::try_from(max).unwrap_or(usize::MAX);
        let max = max.min(usize::try_from(IPC_SEQ_MULTIPLIER).unwrap_or(usize::MAX));
        Self { slots: Vec::new(), keys: BTreeMap::new(), used: 0, max, next_seq: 0 }
    }

    /// Number of live objects.
    #[must_use]
    pub const fn used(&self) -> usize {
        self.used
    }

    /// The highest index in use (what `*_INFO` returns), or 0.
    #[must_use]
    pub fn max_index(&self) -> i32 {
        self.slots
            .iter()
            .rposition(Option::is_some)
            .and_then(|i| i32::try_from(i).ok())
            .unwrap_or(0)
    }

    /// The identifier of the object created with `key` (never for `IPC_PRIVATE`).
    #[must_use]
    pub fn find_key(&self, key: i32) -> Option<i32> {
        if key == IPC_PRIVATE {
            return None;
        }
        let idx = *self.keys.get(&key)?;
        let obj = self.slots.get(idx)?.as_ref()?;
        build_id(idx, obj.perm().seq).ok()
    }

    /// The object `id` names, or `EINVAL` (also for an identifier of a removed object).
    pub fn get(&self, id: i32) -> Result<&T, Errno> {
        let (idx, seq) = split_id(id).ok_or(Errno::Einval)?;
        let obj = self.slots.get(idx).and_then(Option::as_ref).ok_or(Errno::Einval)?;
        if obj.perm().seq == seq { Ok(obj) } else { Err(Errno::Einval) }
    }

    /// See [`Self::get`].
    pub fn get_mut(&mut self, id: i32) -> Result<&mut T, Errno> {
        let (idx, seq) = split_id(id).ok_or(Errno::Einval)?;
        let obj = self.slots.get_mut(idx).and_then(Option::as_mut).ok_or(Errno::Einval)?;
        if obj.perm().seq == seq { Ok(obj) } else { Err(Errno::Einval) }
    }

    /// The object at table index `index` and its identifier (`*_STAT`).
    pub fn by_index(&self, index: i32) -> Result<(i32, &T), Errno> {
        let idx = usize::try_from(index).map_err(|_| Errno::Einval)?;
        let obj = self.slots.get(idx).and_then(Option::as_ref).ok_or(Errno::Einval)?;
        Ok((build_id(idx, obj.perm().seq)?, obj))
    }

    /// Adds `obj`, giving it a sequence number, and returns its identifier. `ENOSPC` when the
    /// table is full.
    pub fn insert(&mut self, mut obj: T) -> Result<i32, Errno> {
        if self.used >= self.max {
            return Err(Errno::Enospc);
        }
        let idx = match self.slots.iter().position(Option::is_none) {
            Some(i) => i,
            None => {
                self.slots.try_reserve(1).map_err(|_| Errno::Enomem)?;
                self.slots.push(None);
                self.slots.len().saturating_sub(1)
            }
        };
        let seq = self.next_seq;
        self.next_seq = seq.wrapping_add(1);
        obj.perm_mut().seq = seq;
        let key = obj.perm().key;
        let id = build_id(idx, seq)?;
        if key != IPC_PRIVATE {
            self.keys.insert(key, idx);
        }
        if let Some(slot) = self.slots.get_mut(idx) {
            *slot = Some(obj);
        }
        self.used = self.used.saturating_add(1);
        Ok(id)
    }

    /// Takes `id`'s key away, so that `*get` no longer finds the object, and marks its key
    /// `IPC_PRIVATE` (a shared memory segment marked for removal).
    pub fn forget_key(&mut self, id: i32) -> Result<(), Errno> {
        let obj = self.get_mut(id)?;
        let key = std::mem::replace(&mut obj.perm_mut().key, IPC_PRIVATE);
        if key != IPC_PRIVATE {
            self.keys.remove(&key);
        }
        Ok(())
    }

    /// Removes `id` and returns its object.
    pub fn remove(&mut self, id: i32) -> Result<T, Errno> {
        self.forget_key(id)?;
        let (idx, _) = split_id(id).ok_or(Errno::Einval)?;
        let obj = self.slots.get_mut(idx).and_then(Option::take).ok_or(Errno::Einval)?;
        self.used = self.used.saturating_sub(1);
        while self.slots.last().is_some_and(Option::is_none) {
            self.slots.pop();
        }
        Ok(obj)
    }

    /// Live objects with their identifiers.
    pub fn iter(&self) -> impl Iterator<Item = (i32, &T)> {
        self.slots.iter().enumerate().filter_map(|(idx, slot)| {
            let obj = slot.as_ref()?;
            Some((build_id(idx, obj.perm().seq).ok()?, obj))
        })
    }

    /// Live objects with their identifiers, mutably.
    pub fn iter_mut(&mut self) -> impl Iterator<Item = (i32, &mut T)> {
        self.slots.iter_mut().enumerate().filter_map(|(idx, slot)| {
            let obj = slot.as_mut()?;
            let id = build_id(idx, obj.perm().seq).ok()?;
            Some((id, obj))
        })
    }
}

/// The System V IPC namespace of one OS.
#[derive(Debug)]
pub struct SysvIpc {
    pub shm: IpcIds<ShmSegment>,
    pub msg: IpcIds<MsgQueue>,
    pub sem: IpcIds<SemSet>,
}

impl Default for SysvIpc {
    fn default() -> Self {
        Self {
            shm: IpcIds::new(SHMMNI),
            msg: IpcIds::new(MSGMNI),
            sem: IpcIds::new(SEMMNI),
        }
    }
}

/// How a `*get` call resolves `key`: an existing object, or one to create.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpcGet {
    Existing(i32),
    Create,
}

impl<T: IpcObject> IpcIds<T> {
    /// The common part of `shmget`, `msgget` and `semget` (Linux `ipcget`): `IPC_PRIVATE` and an
    /// unknown key with `IPC_CREAT` create; a known key with `IPC_CREAT | IPC_EXCL` is `EEXIST`;
    /// a known key needs the access its `flags` ask for; an unknown key without `IPC_CREAT` is
    /// `ENOENT`.
    pub fn resolve(&self, key: i32, flags: i32, uid: u32, gid: u32) -> Result<IpcGet, Errno> {
        use wasmos_abi::linux::{IPC_CREAT, IPC_EXCL};
        if key == IPC_PRIVATE {
            return Ok(IpcGet::Create);
        }
        let Some(id) = self.find_key(key) else {
            return if flags & IPC_CREAT != 0 { Ok(IpcGet::Create) } else { Err(Errno::Enoent) };
        };
        if flags & IPC_CREAT != 0 && flags & IPC_EXCL != 0 {
            return Err(Errno::Eexist);
        }
        let asked = u32::try_from(flags & 0o777).unwrap_or(0);
        let want = (asked | (asked >> 3) | (asked >> 6)) & 0o7;
        if !self.get(id)?.perm().permits(uid, gid, want) {
            return Err(Errno::Eacces);
        }
        Ok(IpcGet::Existing(id))
    }
}

#[cfg(test)]
mod tests;
