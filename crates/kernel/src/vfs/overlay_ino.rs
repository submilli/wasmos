//! Direct inode-addressed operations on [`OverlayTmpFs`] (`docs/arch.md` §11.5; M6-04, M6-05).

#![forbid(unsafe_code)]

use std::sync::Arc;

use wasmos_abi::linux::{
    F_SEAL_EXEC, F_SEAL_FUTURE_WRITE, F_SEAL_GROW, F_SEAL_SEAL, F_SEAL_SHRINK, F_SEAL_WRITE,
};
use wasmos_abi::wire::KStat;
use wasmos_abi::{Errno, PAGE_SIZE};

use super::OverlayTmpFs;
use crate::mm::{SharedObjectError, SharedObjectRef, SharedObjectTable, page_align_up};
use crate::vfs::inode::{FileContent, Ino, Inode, InodeKind};

/// Snapshot of a regular tmpfs inode's backing state prior to `MAP_SHARED` planning (`M6-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InodeSharedInfo {
    pub logical_len: u64,
    pub existing_backing_size: u64,
    pub existing_charged_bytes: u64,
    pub already_mapped: bool,
    pub seals: u32,
}

fn map_stored_grow_err(err: Errno) -> Errno {
    if err == Errno::Enomem { Errno::Enospc } else { err }
}

impl OverlayTmpFs {
    pub fn stat_ino(&self, ino: Ino) -> Result<KStat, Errno> {
        self.inodes.get(&ino).map(Inode::to_kstat).ok_or(Errno::Enoent)
    }

    pub fn set_times_ino(
        &mut self,
        ino: Ino,
        atime: Option<(i64, i64)>,
        mtime: Option<(i64, i64)>,
    ) -> Result<(), Errno> {
        let node = self.inodes.get_mut(&ino).ok_or(Errno::Enoent)?;
        if let Some(ts) = atime {
            node.atime = ts;
        }
        if let Some(ts) = mtime {
            node.mtime = ts;
        }
        Ok(())
    }

    pub fn touch_atime_ino(&mut self, ino: Ino) {
        let now = self.now();
        if let Some(node) = self.inodes.get_mut(&ino) {
            node.atime = now;
        }
    }

    /// Inspects `ino` before planning a `MAP_SHARED` mapping (`docs/arch.md` §11.5; M6-05).
    pub fn shared_mapping_info_ino(&self, ino: Ino) -> Result<InodeSharedInfo, Errno> {
        let node = self.inodes.get(&ino).ok_or(Errno::Enoent)?;
        let seals = node.seals.unwrap_or(0);
        match &node.kind {
            InodeKind::File { content } => Ok(match content {
                FileContent::Shared(arc) => InodeSharedInfo {
                    logical_len: u64::try_from(arc.len()).unwrap_or(u64::MAX),
                    existing_backing_size: 0,
                    existing_charged_bytes: 0,
                    already_mapped: false,
                    seals,
                },
                FileContent::Owned(bv) => InodeSharedInfo {
                    logical_len: u64::try_from(bv.len()).unwrap_or(u64::MAX),
                    existing_backing_size: 0,
                    existing_charged_bytes: bv.charged_bytes(),
                    already_mapped: false,
                    seals,
                },
                FileContent::Mapped { object, logical_len } => InodeSharedInfo {
                    logical_len: *logical_len,
                    existing_backing_size: object.size(),
                    existing_charged_bytes: object.charged_bytes(),
                    already_mapped: true,
                    seals,
                },
            }),
            InodeKind::Dir { .. } => Err(Errno::Eacces),
            _ => Err(Errno::Einval),
        }
    }

    pub fn get_seals_ino(&self, ino: Ino) -> Result<u32, Errno> {
        self.inodes.get(&ino).and_then(|n| n.seals).ok_or(Errno::Einval)
    }

    pub fn add_seals_ino(&mut self, ino: Ino, seals: u32) -> Result<(), Errno> {
        let node = self.inodes.get_mut(&ino).ok_or(Errno::Enoent)?;
        let cur = node.seals.as_mut().ok_or(Errno::Einval)?;
        if (*cur & F_SEAL_SEAL) != 0 {
            return Err(Errno::Eperm);
        }
        *cur |= seals;
        Ok(())
    }

    #[must_use]
    pub fn shared_object_id_ino(&self, ino: Ino) -> Option<u64> {
        match &self.inodes.get(&ino)?.kind {
            InodeKind::File { content: FileContent::Mapped { object, .. } } => Some(object.id()),
            _ => None,
        }
    }

    pub fn read_shared_ino(&self, ino: Ino) -> Result<Arc<[u8]>, Errno> {
        let node = self.inodes.get(&ino).ok_or(Errno::Enoent)?;
        match &node.kind {
            InodeKind::File { content } => content.read_shared(),
            InodeKind::Dir { .. } => Err(Errno::Eisdir),
            _ => Err(Errno::Einval),
        }
    }

    /// Promotes regular tmpfs inode `ino` to [`FileContent::Mapped`] on its first `MAP_SHARED`
    /// mapping, or monotonically grows its existing shared object to at least `min_backing_size`
    /// (`docs/arch.md` I7, I10, §11.5; M6-05).
    #[allow(clippy::too_many_arguments)]
    pub fn ensure_shared_object_ino(
        &mut self,
        ino: Ino,
        min_backing_size: u64,
        shm: &SharedObjectTable,
        commit_policy: bool,
        request_total_bytes: u64,
        update_atime: bool,
    ) -> Result<SharedObjectRef, SharedObjectError> {
        let budget = Arc::clone(&self.budget);
        let now = update_atime.then(|| self.now());
        let node = self
            .inodes
            .get_mut(&ino)
            .ok_or(SharedObjectError::Host(Errno::Enoent))?;
        let InodeKind::File { content } = &mut node.kind else {
            let err = if node.is_dir() { Errno::Eacces } else { Errno::Einval };
            return Err(SharedObjectError::Host(err));
        };

        let obj = match content {
            FileContent::Mapped { object, .. } => {
                if min_backing_size > object.size() {
                    if commit_policy {
                        object.grow(min_backing_size, Some(&budget), request_total_bytes)?;
                    } else {
                        object
                            .grow_stored(min_backing_size, Some(&budget))
                            .map_err(SharedObjectError::Host)?;
                    }
                }
                object.clone()
            }
            FileContent::Shared(_) | FileContent::Owned(_) => {
                let logical_len = content.len_u64();
                let file_pages = page_align_up(logical_len)
                    .ok_or(SharedObjectError::Host(Errno::Enomem))?;
                let target_size = min_backing_size.max(file_pages).max(PAGE_SIZE);
                let (initial_slice, existing_charged) = match &*content {
                    FileContent::Shared(arc) => (arc.as_ref(), 0_u64),
                    FileContent::Owned(bv) => (bv.as_slice(), bv.charged_bytes()),
                    FileContent::Mapped { .. } => return Err(SharedObjectError::Host(Errno::Eio)),
                };
                let pending = shm.prepare_file_promotion(
                    target_size,
                    initial_slice,
                    existing_charged,
                    &budget,
                    commit_policy,
                    request_total_bytes,
                )?;
                let old = std::mem::replace(content, FileContent::Shared(Arc::from([])));
                let prev_guard = match old {
                    FileContent::Owned(bv) => Some(bv.into_guard()),
                    _ => None,
                };
                let obj = shm.finish_file_promotion(pending, prev_guard);
                *content = FileContent::Mapped { object: obj.clone(), logical_len };
                obj
            }
        };

        if let Some(ts) = now {
            node.atime = ts;
        }
        Ok(obj)
    }

    pub fn read_ino_at(
        &mut self,
        ino: Ino,
        offset: u64,
        max_len: usize,
        update_atime: bool,
    ) -> Result<Vec<u8>, Errno> {
        let now = update_atime.then(|| self.now());
        let node = self.inodes.get_mut(&ino).ok_or(Errno::Enoent)?;
        let out = match &node.kind {
            InodeKind::File { content } => content.read_range(offset, max_len)?,
            InodeKind::Dir { .. } => return Err(Errno::Eisdir),
            _ => return Err(Errno::Einval),
        };
        if let Some(ts) = now.filter(|_| max_len > 0) {
            node.atime = ts;
        }
        Ok(out)
    }

    pub fn write_ino_at(
        &mut self,
        ino: Ino,
        offset: u64,
        data: &[u8],
        append: bool,
    ) -> Result<(usize, u64), Errno> {
        let data_len_u64 = u64::try_from(data.len()).map_err(|_| Errno::Efbig)?;
        let budget = Arc::clone(&self.budget);
        let now = self.now();
        let node = self.inodes.get_mut(&ino).ok_or(Errno::Enoent)?;
        let seals = node.seals.unwrap_or(0);
        if (seals & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE)) != 0 {
            return Err(Errno::Eperm);
        }
        let InodeKind::File { content } = &mut node.kind else {
            return Err(if node.is_dir() { Errno::Eisdir } else { Errno::Einval });
        };
        let cur_len_u64 = content.len_u64();
        let pos_u64 = if append { cur_len_u64 } else { offset };
        let end_u64 = pos_u64.checked_add(data_len_u64).ok_or(Errno::Efbig)?;
        if !data.is_empty() && end_u64 > cur_len_u64 && (seals & F_SEAL_GROW) != 0 {
            return Err(Errno::Eperm);
        }
        if end_u64 > budget.limit() {
            return Err(Errno::Enospc);
        }
        if data.is_empty() {
            return Ok((0, pos_u64));
        }

        if let FileContent::Mapped { object, logical_len } = content {
            let needed_backing = page_align_up(end_u64).ok_or(Errno::Efbig)?;
            if needed_backing > budget.limit() {
                return Err(Errno::Enospc);
            }
            let old_backing = object.size();
            if needed_backing > old_backing {
                object
                    .grow_stored(needed_backing, Some(&budget))
                    .map_err(map_stored_grow_err)?;
            }
            let hole_end = pos_u64.min(old_backing);
            if hole_end > *logical_len {
                object.zero_range(*logical_len, hole_end.saturating_sub(*logical_len))?;
            }
            object.write_at(pos_u64, data)?;
            if end_u64 > *logical_len {
                *logical_len = end_u64;
            }
            node.mtime = now;
            return Ok((data.len(), end_u64));
        }

        let pos = usize::try_from(pos_u64).map_err(|_| Errno::Enospc)?;
        let end = usize::try_from(end_u64).map_err(|_| Errno::Enospc)?;

        let bv = content.make_owned(&budget)?;
        let new_end = if pos == bv.len() {
            bv.try_extend_from_slice(data).map_err(|_| Errno::Enospc)?;
            u64::try_from(bv.len()).unwrap_or(0)
        } else {
            if end > bv.len() {
                bv.try_resize_zeroed(end).map_err(|_| Errno::Enospc)?;
            }
            if let Some(dst) = bv.as_mut_slice().get_mut(pos..end) {
                dst.copy_from_slice(data);
            }
            end_u64
        };
        node.mtime = now;
        Ok((data.len(), new_end))
    }

    pub fn truncate_ino(&mut self, ino: Ino, length: u64) -> Result<(), Errno> {
        if length > self.budget.limit() {
            return Err(Errno::Enospc);
        }
        let budget = Arc::clone(&self.budget);
        let now = self.now();
        let node = self.inodes.get_mut(&ino).ok_or(Errno::Enoent)?;
        let seals = node.seals.unwrap_or(0);
        let InodeKind::File { content } = &mut node.kind else {
            return Err(Errno::Eisdir);
        };
        let old_len_check = content.len_u64();
        if length < old_len_check && (seals & F_SEAL_SHRINK) != 0 {
            return Err(Errno::Eperm);
        }
        if length > old_len_check && (seals & F_SEAL_GROW) != 0 {
            return Err(Errno::Eperm);
        }
        match content {
            FileContent::Mapped { object, logical_len } => {
                let old_len = *logical_len;
                if length > old_len {
                    let needed_backing = page_align_up(length).ok_or(Errno::Efbig)?;
                    if needed_backing > budget.limit() {
                        return Err(Errno::Enospc);
                    }
                    let old_backing = object.size();
                    if needed_backing > old_backing {
                        object
                            .grow_stored(needed_backing, Some(&budget))
                            .map_err(map_stored_grow_err)?;
                    }
                    let dirty_tail_end = length.min(old_backing);
                    if dirty_tail_end > old_len {
                        object.zero_range(old_len, dirty_tail_end.saturating_sub(old_len))?;
                    }
                    *logical_len = length;
                } else if length < old_len {
                    // Never shrink the host backing object (docs/arch.md I10, §11.4): zero the
                    // truncated tail so both `read` and mapped aliases observe zeros.
                    object.zero_range(length, old_len.saturating_sub(length))?;
                    *logical_len = length;
                }
            }
            FileContent::Owned(bv) => {
                let new_len = usize::try_from(length).map_err(|_| Errno::Enospc)?;
                bv.try_resize_zeroed(new_len).map_err(|_| Errno::Enospc)?;
            }
            FileContent::Shared(arc) => {
                let new_len = usize::try_from(length).map_err(|_| Errno::Enospc)?;
                let mut bv = budget.alloc_zeroed_vec(new_len).map_err(|_| Errno::Enospc)?;
                let copy_len = arc.len().min(new_len);
                if let (Some(src), Some(dst)) =
                    (arc.get(..copy_len), bv.as_mut_slice().get_mut(..copy_len))
                {
                    dst.copy_from_slice(src);
                }
                *content = FileContent::Owned(bv);
            }
        }
        node.mtime = now;
        Ok(())
    }

    pub fn allocate_ino(&mut self, ino: Ino, end: u64) -> Result<(), Errno> {
        let size = u64::try_from(self.stat_ino(ino)?.size).unwrap_or(0);
        if end <= size {
            return Ok(());
        }
        self.truncate_ino(ino, end)
    }

    pub fn chmod_ino(&mut self, ino: Ino, new_mode: u32) -> Result<(), Errno> {
        let node = self.inodes.get_mut(&ino).ok_or(Errno::Enoent)?;
        if node.seals.is_some_and(|s| (s & F_SEAL_EXEC) != 0) {
            return Err(Errno::Eperm);
        }
        if !node.is_symlink() {
            node.mode = new_mode & 0o7777;
        }
        Ok(())
    }
}
