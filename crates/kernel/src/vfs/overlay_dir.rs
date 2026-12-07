//! Directory listings (`readdir`, `direct_children`) and name-based `getdents64` directory
//! cursors on [`super::OverlayTmpFs`] (`docs/arch-plan.md` M6-04).

#![forbid(unsafe_code)]

use std::ops::Bound;

use wasmos_abi::Errno;
use wasmos_abi::linux::DT_DIR;
use wasmos_abi::wire::DirEntry;

use super::OverlayTmpFs;
use super::super::inode::{DirCursor, DirCursorState, Ino, Inode, InodeKind, ROOT_INO};

/// Appends one 8-byte-aligned Linux `struct linux_dirent64` record to `out` if it fits in
/// `max_bytes`, returning `Ok(true)` when written or `Ok(false)` when `out` has no room left.
fn push_dirent64(
    out: &mut Vec<u8>,
    max_bytes: usize,
    ino: u64,
    next_off: i64,
    dtype: u8,
    name: &str,
) -> bool {
    let name_bytes = name.as_bytes();
    let reclen = 19_usize.saturating_add(name_bytes.len()).saturating_add(8) & !7_usize;
    let Ok(reclen_u16) = u16::try_from(reclen) else {
        return false;
    };
    if out.len().saturating_add(reclen) > max_bytes {
        return false;
    }
    out.extend_from_slice(&ino.to_le_bytes());
    out.extend_from_slice(&next_off.to_le_bytes());
    out.extend_from_slice(&reclen_u16.to_le_bytes());
    out.push(dtype);
    out.extend_from_slice(name_bytes);
    let pad = reclen.saturating_sub(19_usize.saturating_add(name_bytes.len()));
    out.resize(out.len().saturating_add(pad), 0);
    true
}

impl OverlayTmpFs {
    /// Lists `"."`, `".."`, and all direct children of `dir_path` from its directory inode's
    /// `entries` map (`O(children)`).
    pub fn readdir(&self, dir_path: &str) -> Result<Vec<DirEntry>, Errno> {
        let dir_ino = self.lookup_ino(dir_path).ok_or(Errno::Enoent)?;
        self.readdir_ino(dir_ino)
    }

    pub fn readdir_ino(&self, dir_ino: Ino) -> Result<Vec<DirEntry>, Errno> {
        let dir_node = self.inodes.get(&dir_ino).ok_or(Errno::Enoent)?;
        let InodeKind::Dir { self_dentry, entries } = &dir_node.kind else {
            return Err(Errno::Enotdir);
        };
        if dir_node.nlink == 0 {
            return Ok(Vec::new());
        }
        let parent_ino = self.dentries.get(self_dentry).map_or(ROOT_INO, |d| d.parent);
        let mut out = Vec::with_capacity(entries.len().saturating_add(2));
        out.push(DirEntry { ino: dir_ino, dtype: DT_DIR, name: ".".to_string() });
        out.push(DirEntry { ino: parent_ino, dtype: DT_DIR, name: "..".to_string() });
        for (name, d_id) in entries {
            let Some(child_ino) = self.dentries.get(d_id).map(|d| d.ino) else { continue };
            let Some(child) = self.inodes.get(&child_ino) else { continue };
            out.push(DirEntry { ino: child_ino, dtype: child.dtype(), name: name.clone() });
        }
        Ok(out)
    }

    /// Direct children of `dir_path` (excluding `"."` and `".."`), used to merge overlay nodes
    /// created beneath `/dev`.
    #[must_use]
    pub(crate) fn direct_children(&self, dir_path: &str) -> Vec<DirEntry> {
        let Some(dir_ino) = self.lookup_ino(dir_path) else {
            return Vec::new();
        };
        let Some(Inode { kind: InodeKind::Dir { entries, .. }, nlink, .. }) =
            self.inodes.get(&dir_ino)
        else {
            return Vec::new();
        };
        if *nlink == 0 {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(entries.len());
        for (name, d_id) in entries {
            let Some(child_ino) = self.dentries.get(d_id).map(|d| d.ino) else { continue };
            let Some(child) = self.inodes.get(&child_ino) else { continue };
            out.push(DirEntry { ino: child_ino, dtype: child.dtype(), name: name.clone() });
        }
        out
    }

    /// Streams `linux_dirent64` bytes up to `max_bytes` directly from `dir_ino` using name-based
    /// [`DirCursorState`] (`O(1)` cursor memory, surviving concurrent `unlink`s during `rm -r`).
    pub fn read_dir_cursor(
        &mut self,
        dir_ino: Ino,
        state: &mut DirCursorState,
        max_bytes: usize,
        update_atime: bool,
    ) -> Result<Vec<u8>, Errno> {
        let (out, had_pending) = {
            let dir_node = self.inodes.get(&dir_ino).ok_or(Errno::Enoent)?;
            let InodeKind::Dir { self_dentry, entries } = &dir_node.kind else {
                return Err(Errno::Enotdir);
            };
            if dir_node.nlink == 0 || state.cursor == DirCursor::End {
                return Ok(Vec::new());
            }
            let parent_ino = self.dentries.get(self_dentry).map_or(ROOT_INO, |d| d.parent);
            let mut out = Vec::new();
            let mut had_pending = false;

            if state.cursor == DirCursor::Dot {
                had_pending = true;
                if !push_dirent64(&mut out, max_bytes, dir_ino, 1, DT_DIR, ".") {
                    return Err(Errno::Einval);
                }
                state.cursor = DirCursor::DotDot;
                state.pos = 1;
            }

            if state.cursor == DirCursor::DotDot {
                had_pending = true;
                if !push_dirent64(&mut out, max_bytes, parent_ino, 2, DT_DIR, "..") {
                    if out.is_empty() {
                        return Err(Errno::Einval);
                    }
                    // Buffer held "." only; touch atime and return before Children.
                    if update_atime {
                        self.touch_atime_ino(dir_ino);
                    }
                    return Ok(out);
                }
                state.cursor = DirCursor::Children;
                state.pos = 2;
            }

            let prev_name = match &state.cursor {
                DirCursor::After(prev) => Some(prev.clone()),
                _ => None,
            };
            let iter = match prev_name.as_deref() {
                Some(prev) => entries.range::<str, _>((Bound::Excluded(prev), Bound::Unbounded)),
                None => entries.range::<str, _>((Bound::Unbounded, Bound::Unbounded)),
            };
            let mut buffer_full = false;
            for (name, d_id) in iter {
                let Some(child_ino) = self.dentries.get(d_id).map(|d| d.ino) else { continue };
                let Some(child) = self.inodes.get(&child_ino) else { continue };
                had_pending = true;
                let next_pos = state.pos.saturating_add(1).max(3);
                let next_off = i64::try_from(next_pos).unwrap_or(i64::MAX);
                if !push_dirent64(&mut out, max_bytes, child_ino, next_off, child.dtype(), name) {
                    buffer_full = true;
                    break;
                }
                state.record_child(next_pos, name);
            }
            if !buffer_full {
                state.cursor = DirCursor::End;
            }
            (out, had_pending)
        };
        if out.is_empty() && had_pending {
            return Err(Errno::Einval);
        }
        if !out.is_empty() && update_atime {
            self.touch_atime_ino(dir_ino);
        }
        Ok(out)
    }

    /// Positions `state` for `lseek(dirfd, target_off, SEEK_SET)` (`rewinddir` / `seekdir`).
    pub fn seek_dir_cursor(&self, dir_ino: Ino, state: &mut DirCursorState, target_off: u64) {
        match target_off {
            0 => state.rewind(),
            1 => {
                state.cursor = DirCursor::DotDot;
                state.pos = 1;
            }
            2 => {
                state.cursor = DirCursor::Children;
                state.pos = 2;
            }
            off => {
                if let Some(saved) = state.lookup_tell(off).map(str::to_string) {
                    state.cursor = DirCursor::After(saved);
                    state.pos = off;
                    return;
                }
                let child_idx = usize::try_from(off.saturating_sub(3)).unwrap_or(usize::MAX);
                let found = self.inodes.get(&dir_ino).and_then(|n| match &n.kind {
                    InodeKind::Dir { entries, .. } => entries.keys().nth(child_idx).cloned(),
                    _ => None,
                });
                state.cursor = match found {
                    Some(name) => DirCursor::After(name),
                    None => DirCursor::End,
                };
                state.pos = off;
            }
        }
    }
}
