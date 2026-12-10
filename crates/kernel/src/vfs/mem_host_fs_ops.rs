//! [`HostDir`] and [`HostFile`] over a [`MemHostFs`]: the handles a mount and its open
//! descriptions hold, and the rules of `link` and `rename`.

#![forbid(unsafe_code)]

use std::any::Any;
use std::collections::BTreeMap;
use std::sync::Arc;

use wasmos_abi::Errno;

use super::host_fs::{
    HostAccess, HostDir, HostEntryKind, HostFile, HostFileMapping, HostMetadata, is_entry_name,
};
use super::mem_host_fs::{Content, MemHostFs, State};
use super::overlay::RenameMode;

const OWNER_WRITE: u32 = 0o200;
const OWNER_SEARCH: u32 = 0o100;

impl State {
    /// Makes `name` in `dir` another name of `ino`.
    pub(super) fn link(&mut self, ino: u64, dir: u64, name: &str) -> Result<(), Errno> {
        if self.get(ino)?.entries().is_some() {
            return Err(Errno::Eperm);
        }
        let parent = self.get(dir)?;
        if parent.entries().ok_or(Errno::Enotdir)?.contains_key(name) {
            return Err(Errno::Eexist);
        }
        if let Some(entries) = self.get_mut(dir)?.entries_mut() {
            entries.insert(name.to_string(), ino);
        }
        let inode = self.get_mut(ino)?;
        inode.nlink = inode.nlink.saturating_add(1);
        self.touch(dir);
        Ok(())
    }

    /// Whether the directory `dir` is `ancestor` or lies under it.
    fn is_under(&self, dir: u64, ancestor: u64) -> bool {
        if dir == ancestor {
            return true;
        }
        let children = self.inodes.get(&ancestor).and_then(|i| i.entries());
        children.is_some_and(|e| e.values().any(|&child| self.is_under(dir, child)))
    }

    fn set_name(&mut self, dir: u64, name: &str, ino: u64) -> Result<(), Errno> {
        let entries = self.get_mut(dir)?.entries_mut().ok_or(Errno::Enotdir)?;
        entries.insert(name.to_string(), ino);
        self.touch(dir);
        Ok(())
    }

    /// A directory entry moved between two directories takes its link to its parent along.
    fn move_dir_link(&mut self, ino: u64, from: u64, to: u64) -> Result<(), Errno> {
        if from != to && self.get(ino)?.entries().is_some() {
            let old = self.get_mut(from)?;
            old.nlink = old.nlink.saturating_sub(1);
            let new = self.get_mut(to)?;
            new.nlink = new.nlink.saturating_add(1);
        }
        Ok(())
    }

    pub(super) fn rename(
        &mut self,
        from_dir: u64,
        from: &str,
        to_dir: u64,
        to: &str,
        mode: RenameMode,
    ) -> Result<(), Errno> {
        let src = self.child(from_dir, from)?;
        let dst = match self.child(to_dir, to) {
            Ok(ino) => Some(ino),
            Err(Errno::Enoent) => None,
            Err(e) => return Err(e),
        };
        let src_is_dir = self.get(src)?.entries().is_some();
        if src_is_dir && self.is_under(to_dir, src) {
            return Err(Errno::Einval);
        }
        match (mode, dst) {
            (RenameMode::NoReplace, Some(_)) => Err(Errno::Eexist),
            (RenameMode::Exchange, None) => Err(Errno::Enoent),
            (RenameMode::Exchange, Some(dst)) => {
                if self.get(dst)?.entries().is_some() && self.is_under(from_dir, dst) {
                    return Err(Errno::Einval);
                }
                self.set_name(from_dir, from, dst)?;
                self.set_name(to_dir, to, src)?;
                self.move_dir_link(src, from_dir, to_dir)?;
                self.move_dir_link(dst, to_dir, from_dir)
            }
            (_, Some(dst)) if dst == src => Ok(()),
            (_, dst) => {
                if let Some(dst) = dst {
                    let target = self.get(dst)?;
                    match (src_is_dir, target.entries()) {
                        (true, None) => return Err(Errno::Enotdir),
                        (false, Some(_)) => return Err(Errno::Eisdir),
                        (true, Some(entries)) if !entries.is_empty() => return Err(Errno::Enotempty),
                        _ => {}
                    }
                    self.drop_name(to_dir, to)?;
                }
                if let Some(entries) = self.get_mut(from_dir)?.entries_mut() {
                    entries.remove(from);
                }
                self.touch(from_dir);
                self.set_name(to_dir, to, src)?;
                self.move_dir_link(src, from_dir, to_dir)
            }
        }
    }
}

/// An open directory of a [`MemHostFs`].
#[derive(Debug)]
pub(super) struct MemDir {
    fs: Arc<MemHostFs>,
    ino: u64,
}

impl MemDir {
    pub(super) const fn new(fs: Arc<MemHostFs>, ino: u64) -> Self {
        Self { fs, ino }
    }

    /// Checks `name` and that this directory may be searched, and for `change` written.
    fn check(&self, state: &State, name: &str, change: bool) -> Result<(), Errno> {
        if !is_entry_name(name) {
            return Err(Errno::Einval);
        }
        let need = if change { OWNER_WRITE | OWNER_SEARCH } else { OWNER_SEARCH };
        if state.get(self.ino)?.mode & need != need {
            return Err(Errno::Eacces);
        }
        Ok(())
    }

    /// `other` as a directory of the same filesystem.
    fn same_fs<'a>(&self, other: &'a dyn HostDir) -> Result<&'a Self, Errno> {
        let other = other.as_any().downcast_ref::<Self>().ok_or(Errno::Exdev)?;
        if Arc::ptr_eq(&self.fs, &other.fs) { Ok(other) } else { Err(Errno::Exdev) }
    }
}

impl HostDir for MemDir {
    fn metadata(&self) -> Result<HostMetadata, Errno> {
        self.fs.state().metadata(self.ino)
    }

    fn set_mode(&self, mode: u32) -> Result<(), Errno> {
        self.fs.state().get_mut(self.ino)?.mode = mode & 0o7777;
        Ok(())
    }

    fn lookup(&self, name: &str) -> Result<HostMetadata, Errno> {
        let state = self.fs.state();
        self.check(&state, name, false)?;
        state.metadata(state.child(self.ino, name)?)
    }

    fn open_dir(&self, name: &str) -> Result<Arc<dyn HostDir>, Errno> {
        let state = self.fs.state();
        self.check(&state, name, false)?;
        let ino = state.child(self.ino, name)?;
        if state.get(ino)?.entries().is_none() {
            return Err(Errno::Enotdir);
        }
        Ok(Arc::new(Self::new(Arc::clone(&self.fs), ino)))
    }

    fn open_file(&self, name: &str, access: HostAccess) -> Result<Arc<dyn HostFile>, Errno> {
        let state = self.fs.state();
        self.check(&state, name, false)?;
        let ino = state.child(self.ino, name)?;
        match state.get(ino)?.kind() {
            HostEntryKind::Dir => Err(Errno::Eisdir),
            HostEntryKind::Symlink => Err(Errno::Eloop),
            HostEntryKind::File | HostEntryKind::Other => {
                Ok(Arc::new(MemFile { fs: Arc::clone(&self.fs), ino, access }))
            }
        }
    }

    fn create_file(
        &self,
        name: &str,
        mode: u32,
        access: HostAccess,
    ) -> Result<Arc<dyn HostFile>, Errno> {
        let mut state = self.fs.state();
        self.check(&state, name, true)?;
        let ino = state.create(self.ino, name, Content::File(Vec::new()), mode)?;
        Ok(Arc::new(MemFile { fs: Arc::clone(&self.fs), ino, access }))
    }

    fn mkdir(&self, name: &str, mode: u32) -> Result<(), Errno> {
        let mut state = self.fs.state();
        self.check(&state, name, true)?;
        state.create(self.ino, name, Content::Dir(BTreeMap::new()), mode).map(|_| ())
    }

    fn set_mode_of(&self, name: &str, mode: u32) -> Result<(), Errno> {
        let mut state = self.fs.state();
        self.check(&state, name, false)?;
        let ino = state.child(self.ino, name)?;
        state.get_mut(ino)?.mode = mode & 0o7777;
        Ok(())
    }

    fn unlink(&self, name: &str, remove_dir: bool) -> Result<(), Errno> {
        let mut state = self.fs.state();
        self.check(&state, name, true)?;
        let ino = state.child(self.ino, name)?;
        match (remove_dir, state.get(ino)?.entries()) {
            (true, None) => return Err(Errno::Enotdir),
            (false, Some(_)) => return Err(Errno::Eisdir),
            (true, Some(entries)) if !entries.is_empty() => return Err(Errno::Enotempty),
            _ => {}
        }
        state.drop_name(self.ino, name)
    }

    fn rename(
        &self,
        name: &str,
        to: &dyn HostDir,
        to_name: &str,
        mode: RenameMode,
    ) -> Result<(), Errno> {
        let to = self.same_fs(to)?;
        let mut state = self.fs.state();
        self.check(&state, name, true)?;
        to.check(&state, to_name, true)?;
        state.rename(self.ino, name, to.ino, to_name, mode)
    }

    fn hard_link(&self, name: &str, to: &dyn HostDir, to_name: &str) -> Result<(), Errno> {
        let to = self.same_fs(to)?;
        let mut state = self.fs.state();
        self.check(&state, name, false)?;
        to.check(&state, to_name, true)?;
        let ino = state.child(self.ino, name)?;
        state.link(ino, to.ino, to_name)
    }

    fn symlink(&self, target: &str, name: &str) -> Result<(), Errno> {
        let mut state = self.fs.state();
        self.check(&state, name, true)?;
        state.create(self.ino, name, Content::Symlink(target.to_string()), 0o777).map(|_| ())
    }

    fn readlink(&self, name: &str) -> Result<String, Errno> {
        let state = self.fs.state();
        self.check(&state, name, false)?;
        match &state.get(state.child(self.ino, name)?)?.content {
            Content::Symlink(target) => Ok(target.clone()),
            _ => Err(Errno::Einval),
        }
    }

    fn read_dir(&self, visit: &mut dyn FnMut(&str, HostEntryKind) -> bool) -> Result<(), Errno> {
        // Listed outside the lock: `visit` may call back into the filesystem.
        let listing: Vec<(String, HostEntryKind)> = {
            let state = self.fs.state();
            let entries = state.get(self.ino)?.entries().ok_or(Errno::Enotdir)?;
            let kind = |ino: &u64| state.get(*ino).map_or(HostEntryKind::Other, |i| i.kind());
            entries.iter().map(|(name, ino)| (name.clone(), kind(ino))).collect()
        };
        for (name, kind) in listing {
            if !visit(&name, kind) {
                break;
            }
        }
        Ok(())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// An open file of a [`MemHostFs`]: the inode, whatever its names do.
#[derive(Debug)]
struct MemFile {
    fs: Arc<MemHostFs>,
    ino: u64,
    access: HostAccess,
}

impl MemFile {
    fn readable(&self) -> Result<(), Errno> {
        if self.access.read { Ok(()) } else { Err(Errno::Ebadf) }
    }

    fn writable(&self) -> Result<(), Errno> {
        if self.access.write { Ok(()) } else { Err(Errno::Ebadf) }
    }
}

impl HostFile for MemFile {
    fn metadata(&self) -> Result<HostMetadata, Errno> {
        self.fs.state().metadata(self.ino)
    }

    fn read_at(&self, offset: u64, max_len: usize) -> Result<Vec<u8>, Errno> {
        self.readable()?;
        let state = self.fs.state();
        let Content::File(data) = &state.get(self.ino)?.content else {
            return Ok(Vec::new());
        };
        let start = usize::try_from(offset).unwrap_or(usize::MAX).min(data.len());
        let end = start.saturating_add(max_len).min(data.len());
        Ok(data.get(start..end).unwrap_or(&[]).to_vec())
    }

    fn read_all(&self, max_bytes: u64) -> Result<Vec<u8>, Errno> {
        self.readable()?;
        let state = self.fs.state();
        let Content::File(data) = &state.get(self.ino)?.content else {
            return Ok(Vec::new());
        };
        if u64::try_from(data.len()).unwrap_or(u64::MAX) > max_bytes {
            return Err(Errno::Enomem);
        }
        Ok(data.clone())
    }

    fn write_at(
        &self,
        offset: u64,
        data: &[u8],
        append: bool,
        max_end: u64,
    ) -> Result<(usize, u64), Errno> {
        self.writable()?;
        let mut state = self.fs.state();
        let Content::File(content) = &mut state.get_mut(self.ino)?.content else {
            return Err(Errno::Einval);
        };
        let start = if append { content.len() } else { usize::try_from(offset).map_err(|_| Errno::Efbig)? };
        let end = start.checked_add(data.len()).ok_or(Errno::Efbig)?;
        let new_end = u64::try_from(end).map_err(|_| Errno::Efbig)?;
        if new_end > max_end {
            return Err(Errno::Enospc);
        }
        if content.len() < end {
            content.resize(end, 0);
        }
        content.get_mut(start..end).ok_or(Errno::Eio)?.copy_from_slice(data);
        state.touch(self.ino);
        Ok((data.len(), new_end))
    }

    fn set_len(&self, length: u64) -> Result<(), Errno> {
        self.writable()?;
        let mut state = self.fs.state();
        let inode = state.get_mut(self.ino)?;
        let mapped = inode.mapped > 0;
        let Content::File(content) = &mut inode.content else {
            return Err(Errno::Einval);
        };
        if mapped && length < u64::try_from(content.len()).unwrap_or(u64::MAX) {
            return Err(Errno::Etxtbsy);
        }
        content.resize(usize::try_from(length).map_err(|_| Errno::Efbig)?, 0);
        state.touch(self.ino);
        Ok(())
    }

    fn mapping(&self, writable: bool) -> Result<Option<HostFileMapping>, Errno> {
        super::mem_host_fs_map::mapping(&self.fs, self.ino, writable && self.access.write)
    }

    fn set_mode(&self, mode: u32) -> Result<(), Errno> {
        self.fs.state().get_mut(self.ino)?.mode = mode & 0o7777;
        Ok(())
    }
}
