//! [`MemHostFs`]: a host filesystem held in memory, for tests of host mounts without a host.
//!
//! It behaves as the host's does behind [`HostDir`] and [`HostFile`]: files are inodes with
//! link counts, so hard links share content and identity, a file opened and then unlinked
//! lives until its handles go, and a rename replaces atomically. It keeps permission bits
//! and refuses what the host refuses the guest: looking into a directory without its owner's
//! `x` bit, and changing the entries of one without `w`. Files open whatever their mode, as
//! they do for the guest on the host (`docs/arch.md` §12.5).
//!
//! Tests reach into it by path, relative to its root, with the methods on [`MemHostFs`];
//! those follow no symlink and check no permission.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use wasmos_abi::Errno;

use super::host_fs::{HostDir, HostEntryKind, HostMetadata};
use super::mem_host_fs_map::{MemMapper, Mapper};
use super::mem_host_fs_ops::MemDir;

/// `st_dev` of every file in a [`MemHostFs`].
pub(super) const MEM_DEV: u64 = 0x6d65_6d66;
const ROOT_INO: u64 = 2;
const EPOCH_SEC: i64 = 1_700_000_000;

#[derive(Clone, Debug)]
pub(super) enum Content {
    File(Vec<u8>),
    Dir(BTreeMap<String, u64>),
    Symlink(String),
    Other,
}

#[derive(Clone, Debug)]
pub(super) struct Inode {
    pub(super) content: Content,
    pub(super) mode: u32,
    /// Names that refer to the inode; at 0 only open handles do.
    pub(super) nlink: u64,
    /// When it last changed, in ticks of the filesystem's own counter.
    pub(super) mtime: u64,
    /// Mappings that hold the file: it does not get shorter while there is one.
    pub(super) mapped: usize,
}

impl Inode {
    pub(super) const fn kind(&self) -> HostEntryKind {
        match self.content {
            Content::File(_) => HostEntryKind::File,
            Content::Dir(_) => HostEntryKind::Dir,
            Content::Symlink(_) => HostEntryKind::Symlink,
            Content::Other => HostEntryKind::Other,
        }
    }

    pub(super) const fn entries(&self) -> Option<&BTreeMap<String, u64>> {
        match &self.content {
            Content::Dir(entries) => Some(entries),
            _ => None,
        }
    }

    pub(super) fn entries_mut(&mut self) -> Option<&mut BTreeMap<String, u64>> {
        match &mut self.content {
            Content::Dir(entries) => Some(entries),
            _ => None,
        }
    }
}

/// The inode table. Inodes are never reused, and one whose last name and handle are gone
/// stays in the table: a test's filesystem is small and short-lived.
#[derive(Debug)]
pub(super) struct State {
    pub(super) inodes: BTreeMap<u64, Inode>,
    next_ino: u64,
    ticks: u64,
}

impl State {
    pub(super) fn get(&self, ino: u64) -> Result<&Inode, Errno> {
        self.inodes.get(&ino).ok_or(Errno::Enoent)
    }

    pub(super) fn get_mut(&mut self, ino: u64) -> Result<&mut Inode, Errno> {
        self.inodes.get_mut(&ino).ok_or(Errno::Enoent)
    }

    /// Marks `ino` changed now.
    pub(super) fn touch(&mut self, ino: u64) {
        self.ticks = self.ticks.saturating_add(1);
        let now = self.ticks;
        if let Some(inode) = self.inodes.get_mut(&ino) {
            inode.mtime = now;
        }
    }

    pub(super) fn child(&self, dir: u64, name: &str) -> Result<u64, Errno> {
        let entries = self.get(dir)?.entries().ok_or(Errno::Enotdir)?;
        entries.get(name).copied().ok_or(Errno::Enoent)
    }

    /// Makes a new inode with one name, `name` in `dir`. `EEXIST` if the name is taken,
    /// `ENOENT` if the directory has been removed.
    pub(super) fn create(
        &mut self,
        dir: u64,
        name: &str,
        content: Content,
        mode: u32,
    ) -> Result<u64, Errno> {
        let parent = self.get(dir)?;
        if parent.nlink == 0 {
            return Err(Errno::Enoent);
        }
        if parent.entries().ok_or(Errno::Enotdir)?.contains_key(name) {
            return Err(Errno::Eexist);
        }
        let ino = self.next_ino;
        self.next_ino = self.next_ino.saturating_add(1);
        let is_dir = matches!(content, Content::Dir(_));
        let nlink = if is_dir { 2 } else { 1 };
        let inode = Inode { content, mode: mode & 0o7777, nlink, mtime: 0, mapped: 0 };
        self.inodes.insert(ino, inode);
        self.touch(ino);
        if let Some(entries) = self.get_mut(dir)?.entries_mut() {
            entries.insert(name.to_string(), ino);
        }
        if is_dir {
            let parent = self.get_mut(dir)?;
            parent.nlink = parent.nlink.saturating_add(1);
        }
        self.touch(dir);
        Ok(ino)
    }

    /// Takes the name `name` out of `dir` and one link off the inode it referred to.
    pub(super) fn drop_name(&mut self, dir: u64, name: &str) -> Result<(), Errno> {
        let ino = self.child(dir, name)?;
        if let Some(entries) = self.get_mut(dir)?.entries_mut() {
            entries.remove(name);
        }
        let inode = self.get_mut(ino)?;
        let was_dir = inode.entries().is_some();
        inode.nlink = if was_dir { 0 } else { inode.nlink.saturating_sub(1) };
        if was_dir {
            let parent = self.get_mut(dir)?;
            parent.nlink = parent.nlink.saturating_sub(1);
        }
        self.touch(dir);
        Ok(())
    }

    pub(super) fn metadata(&self, ino: u64) -> Result<HostMetadata, Errno> {
        let inode = self.get(ino)?;
        let len = match &inode.content {
            Content::File(data) => data.len(),
            Content::Symlink(target) => target.len(),
            Content::Dir(_) | Content::Other => 0,
        };
        Ok(HostMetadata {
            kind: inode.kind(),
            len: u64::try_from(len).unwrap_or(u64::MAX),
            mtime_sec: EPOCH_SEC.saturating_add(i64::try_from(inode.mtime).unwrap_or(0)),
            mtime_nsec: 0,
            dev: MEM_DEV,
            ino,
            nlink: inode.nlink,
            mode: inode.mode,
        })
    }

    /// The inode at `path` under the root, following nothing.
    fn walk(&self, path: &str) -> Result<u64, Errno> {
        let mut ino = ROOT_INO;
        for name in path.split('/').filter(|s| !s.is_empty()) {
            ino = self.child(ino, name)?;
        }
        Ok(ino)
    }

    /// The directory that holds the last component of `path`, and that component.
    fn walk_parent<'p>(&self, path: &'p str) -> Result<(u64, &'p str), Errno> {
        let trimmed = path.trim_matches('/');
        let (dir, name) = trimmed.rsplit_once('/').unwrap_or(("", trimmed));
        if name.is_empty() {
            return Err(Errno::Einval);
        }
        Ok((self.walk(dir)?, name))
    }
}

/// A filesystem in memory. Cloning the `Arc` shares it.
#[derive(Debug)]
pub struct MemHostFs {
    state: Mutex<State>,
    mapper: Mutex<Mapper>,
}

impl MemHostFs {
    /// An empty filesystem: a root directory with mode `0755`.
    #[must_use]
    pub fn new() -> Arc<Self> {
        let content = Content::Dir(BTreeMap::new());
        let root = Inode { content, mode: 0o755, nlink: 2, mtime: 0, mapped: 0 };
        let state = State { inodes: BTreeMap::from([(ROOT_INO, root)]), next_ino: 3, ticks: 0 };
        Arc::new(Self { state: Mutex::new(state), mapper: Mutex::default() })
    }

    /// Lets files be mapped shared: `mapper` makes the host file a mapping is of.
    pub fn map_files_with(&self, mapper: MemMapper) {
        *self.mapper.lock().unwrap_or_else(PoisonError::into_inner) = Mapper(Some(mapper));
    }

    pub(super) fn mapper(&self) -> Option<MemMapper> {
        self.mapper.lock().unwrap_or_else(PoisonError::into_inner).0.clone()
    }

    pub(super) fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The root directory, as the capability a mount is rooted at.
    #[must_use]
    pub fn root(self: &Arc<Self>) -> Arc<dyn HostDir> {
        Arc::new(MemDir::new(Arc::clone(self), ROOT_INO))
    }

    /// The directory at `path`, to root a mount at a subtree.
    pub fn dir(self: &Arc<Self>, path: &str) -> Result<Arc<dyn HostDir>, Errno> {
        let ino = self.state().walk(path)?;
        if self.state().get(ino)?.entries().is_none() {
            return Err(Errno::Enotdir);
        }
        Ok(Arc::new(MemDir::new(Arc::clone(self), ino)))
    }

    /// Makes the directory `path` and every missing one above it, each `0755`.
    pub fn mkdir_all(&self, path: &str) -> Result<(), Errno> {
        let mut state = self.state();
        let mut ino = ROOT_INO;
        for name in path.split('/').filter(|s| !s.is_empty()) {
            ino = match state.child(ino, name) {
                Ok(found) => found,
                Err(Errno::Enoent) => state.create(ino, name, Content::Dir(BTreeMap::new()), 0o755)?,
                Err(e) => return Err(e),
            };
        }
        Ok(())
    }

    fn put(&self, path: &str, content: Content, mode: u32) -> Result<(), Errno> {
        if let Some((parent, _)) = path.trim_matches('/').rsplit_once('/') {
            self.mkdir_all(parent)?;
        }
        let mut state = self.state();
        let (dir, name) = state.walk_parent(path)?;
        state.create(dir, name, content, mode).map(|_| ())
    }

    /// Writes the file `path` (`0644` if new) with `data`, making the directories above it.
    /// An existing file keeps its inode and mode, as a host process writing it would leave it.
    pub fn write(&self, path: &str, data: &[u8]) -> Result<(), Errno> {
        let existing = self.state().walk(path);
        match existing {
            Ok(ino) => {
                let mut state = self.state();
                match &mut state.get_mut(ino)?.content {
                    Content::File(old) => *old = data.to_vec(),
                    _ => return Err(Errno::Eisdir),
                }
                state.touch(ino);
                Ok(())
            }
            Err(_) => self.put(path, Content::File(data.to_vec()), 0o644),
        }
    }

    /// The content of the file at `path`.
    #[must_use]
    pub fn read(&self, path: &str) -> Option<Vec<u8>> {
        let state = self.state();
        match &state.get(state.walk(path).ok()?).ok()?.content {
            Content::File(data) => Some(data.clone()),
            _ => None,
        }
    }

    /// Makes the symlink `path` to `target`.
    pub fn symlink(&self, target: &str, path: &str) -> Result<(), Errno> {
        self.put(path, Content::Symlink(target.to_string()), 0o777)
    }

    /// Makes `path` something that is neither file, directory nor symlink (a socket, say).
    pub fn put_other(&self, path: &str) -> Result<(), Errno> {
        self.put(path, Content::Other, 0o644)
    }

    /// Makes `new` another name of the file at `old`.
    pub fn hard_link(&self, old: &str, new: &str) -> Result<(), Errno> {
        let mut state = self.state();
        let ino = state.walk(old)?;
        let (dir, name) = state.walk_parent(new)?;
        state.link(ino, dir, name)
    }

    /// Removes `path` and, if it is a directory, everything in it.
    pub fn remove_all(&self, path: &str) -> Result<(), Errno> {
        let state = self.state();
        let (dir, name) = state.walk_parent(path)?;
        let ino = state.child(dir, name)?;
        let children: Vec<String> =
            state.get(ino)?.entries().map(|e| e.keys().cloned().collect()).unwrap_or_default();
        drop(state);
        for child in children {
            self.remove_all(&format!("{path}/{child}"))?;
        }
        self.state().drop_name(dir, name)
    }

    /// Renames `old` to `new`, replacing what is there, as a host process would.
    pub fn rename(&self, old: &str, new: &str) -> Result<(), Errno> {
        let mut state = self.state();
        let (from_dir, from) = state.walk_parent(old)?;
        let (to_dir, to) = state.walk_parent(new)?;
        state.rename(from_dir, from, to_dir, to, super::overlay::RenameMode::Replace)
    }

    /// Sets the permission bits of `path`.
    pub fn set_mode(&self, path: &str, mode: u32) -> Result<(), Errno> {
        let mut state = self.state();
        let ino = state.walk(path)?;
        state.get_mut(ino)?.mode = mode & 0o7777;
        Ok(())
    }

    /// `lstat` of `path`.
    #[must_use]
    pub fn metadata(&self, path: &str) -> Option<HostMetadata> {
        let state = self.state();
        state.metadata(state.walk(path).ok()?).ok()
    }

    /// The permission bits of `path`.
    #[must_use]
    pub fn mode(&self, path: &str) -> Option<u32> {
        self.metadata(path).map(|m| m.mode)
    }

    #[must_use]
    pub fn exists(&self, path: &str) -> bool {
        self.metadata(path).is_some()
    }

    /// The target of the symlink at `path`.
    #[must_use]
    pub fn read_link(&self, path: &str) -> Option<String> {
        let state = self.state();
        match &state.get(state.walk(path).ok()?).ok()?.content {
            Content::Symlink(target) => Some(target.clone()),
            _ => None,
        }
    }

    /// The names in the directory `path`, sorted.
    #[must_use]
    pub fn list(&self, path: &str) -> Vec<String> {
        let state = self.state();
        let entries = state.walk(path).ok().and_then(|ino| state.get(ino).ok()?.entries().cloned());
        entries.map(|e| e.into_keys().collect()).unwrap_or_default()
    }
}
