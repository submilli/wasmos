//! A System V shared memory segment: a shared object that outlives its attachments
//! (`docs/abi.md` §17.2).
//!
//! The segment table holds the object while the segment exists. `IPC_RMID` turns that into a
//! weak handle: the attachments, which are `SharedObject` VMAs, keep the pages until the last
//! one goes, and with them goes the object and its budget charge. The number of attachments is
//! the number of VMAs that hold the object, as in Linux, where splitting an attachment counts.

#![forbid(unsafe_code)]

use wasmos_abi::linux::{SHM_DEST, SHM_LOCKED};
use wasmos_abi::wire::ShmidDs;

use super::{IpcObject, IpcPermState};
use crate::mm::{SharedObjectRef, WeakSharedObjectRef};

#[derive(Debug)]
enum SegmentObject {
    Live(SharedObjectRef),
    Removed(WeakSharedObjectRef),
}

/// One shared memory segment (`struct shmid_kernel`).
#[derive(Debug)]
pub struct ShmSegment {
    pub perm: IpcPermState,
    /// The size asked for; the object is this rounded up to whole pages.
    pub segsz: u64,
    object: SegmentObject,
    pub atime: i64,
    pub dtime: i64,
    pub ctime: i64,
    pub cpid: i32,
    pub lpid: i32,
    pub locked: bool,
}

impl IpcObject for ShmSegment {
    fn perm(&self) -> &IpcPermState {
        &self.perm
    }
    fn perm_mut(&mut self) -> &mut IpcPermState {
        &mut self.perm
    }
}

impl ShmSegment {
    #[must_use]
    pub const fn new(perm: IpcPermState, segsz: u64, object: SharedObjectRef, now: i64, pid: i32) -> Self {
        Self {
            perm,
            segsz,
            object: SegmentObject::Live(object),
            atime: 0,
            dtime: 0,
            ctime: now,
            cpid: pid,
            lpid: 0,
            locked: false,
        }
    }

    /// The object, unless the segment was removed and its last attachment went.
    #[must_use]
    pub fn object(&self) -> Option<SharedObjectRef> {
        match &self.object {
            SegmentObject::Live(obj) => Some(obj.clone()),
            SegmentObject::Removed(weak) => weak.upgrade(),
        }
    }

    /// Whether the segment is marked for removal.
    #[must_use]
    pub const fn is_removed(&self) -> bool {
        matches!(self.object, SegmentObject::Removed(_))
    }

    /// Whether the segment was removed and nothing maps it any more.
    #[must_use]
    pub fn is_gone(&self) -> bool {
        match &self.object {
            SegmentObject::Live(_) => false,
            SegmentObject::Removed(weak) => weak.strong_count() == 0,
        }
    }

    /// The identifier of the object, while it exists.
    #[must_use]
    pub fn object_id(&self) -> Option<u64> {
        match &self.object {
            SegmentObject::Live(obj) => Some(obj.id()),
            SegmentObject::Removed(weak) => weak.upgrade().map(|o| o.id()),
        }
    }

    /// Bytes of host memory the segment holds (whole pages).
    #[must_use]
    pub fn resident_bytes(&self) -> u64 {
        self.object().map_or(0, |o| o.size())
    }

    /// Number of attachments: the VMAs that hold the object.
    #[must_use]
    pub fn nattch(&self) -> u64 {
        let (strong, own) = match &self.object {
            SegmentObject::Live(obj) => (obj.ref_count(), 1),
            SegmentObject::Removed(weak) => (weak.strong_count(), 0),
        };
        u64::try_from(strong.saturating_sub(own)).unwrap_or(0)
    }

    /// Marks the segment for removal: from now on only its attachments keep it.
    pub fn mark_removed(&mut self) {
        if let SegmentObject::Live(obj) = &self.object {
            self.object = SegmentObject::Removed(obj.downgrade());
        }
    }

    /// The `IPC_STAT` view.
    #[must_use]
    pub fn to_wire(&self) -> ShmidDs {
        let mut extra = 0;
        if self.is_removed() {
            extra |= SHM_DEST;
        }
        if self.locked {
            extra |= SHM_LOCKED;
        }
        ShmidDs {
            perm: self.perm.to_wire(extra),
            segsz: self.segsz,
            atime: self.atime,
            dtime: self.dtime,
            ctime: self.ctime,
            cpid: self.cpid,
            lpid: self.lpid,
            nattch: self.nattch(),
        }
    }
}
