//! Direct inode-addressed operations on [`OverlayTmpFs`] (`docs/arch.md` §11.5; M6-04).

#![forbid(unsafe_code)]

use std::sync::Arc;

use wasmos_abi::Errno;
use wasmos_abi::wire::KStat;

use super::OverlayTmpFs;
use crate::vfs::inode::{FileContent, Ino, Inode, InodeKind};
use crate::vfs::path::read_slice_at;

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
            InodeKind::File { content } => read_slice_at(content.as_slice(), offset, max_len),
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
        let InodeKind::File { content } = &mut node.kind else {
            return Err(if node.is_dir() { Errno::Eisdir } else { Errno::Einval });
        };
        let cur_len_u64 = u64::try_from(content.len()).map_err(|_| Errno::Efbig)?;
        let pos_u64 = if append { cur_len_u64 } else { offset };
        let end_u64 = pos_u64.checked_add(data_len_u64).ok_or(Errno::Efbig)?;
        if end_u64 > budget.limit() {
            return Err(Errno::Enospc);
        }
        if data.is_empty() {
            return Ok((0, pos_u64));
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
        let new_len = usize::try_from(length).map_err(|_| Errno::Enospc)?;
        let budget = Arc::clone(&self.budget);
        let now = self.now();
        let node = self.inodes.get_mut(&ino).ok_or(Errno::Enoent)?;
        let InodeKind::File { content } = &mut node.kind else {
            return Err(Errno::Eisdir);
        };
        match content {
            FileContent::Owned(bv) => bv.try_resize_zeroed(new_len).map_err(|_| Errno::Enospc)?,
            FileContent::Shared(arc) => {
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
        if !node.is_symlink() {
            node.mode = new_mode & 0o7777;
        }
        Ok(())
    }
}
