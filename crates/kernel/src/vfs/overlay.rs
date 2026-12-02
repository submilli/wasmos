//! Per-VM Copy-on-Write (`MemoryBudget`) overlay filesystem (`OverlayTmpFs`).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    DT_DIR, DT_FIFO, DT_LNK, DT_REG, DT_SOCK, S_IFDIR, S_IFIFO, S_IFLNK, S_IFREG, S_IFSOCK,
};
use wasmos_abi::wire::{DirEntry, KStat};

use super::base::{BaseEntry, BaseImage};
use super::path::{read_slice_at, split_parent};
use crate::budget::{BudgetedVec, MemoryBudget};
use crate::clock::{Clock, HostClock};

const DEFAULT_MTIME: i64 = 1_700_000_000;

pub(crate) enum FileContent {
    Shared(Arc<[u8]>),
    Owned(BudgetedVec),
}

impl FileContent {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Shared(arc) => arc,
            Self::Owned(vec) => vec.as_slice(),
        }
    }

    fn len(&self) -> usize {
        self.as_slice().len()
    }

    fn make_owned(&mut self, budget: &Arc<MemoryBudget>) -> Result<&mut BudgetedVec, Errno> {
        if let Self::Shared(arc) = self {
            let mut bv = BudgetedVec::new(Arc::clone(budget));
            bv.try_extend_from_slice(arc).map_err(|_| Errno::Enospc)?;
            *self = Self::Owned(bv);
        }
        match self {
            Self::Owned(bv) => Ok(bv),
            Self::Shared(_) => Err(Errno::Eio),
        }
    }
}

pub(crate) enum VfsNode {
    Dir { ino: u64, mode: u32, uid: u32, gid: u32 },
    File { ino: u64, mode: u32, uid: u32, gid: u32, content: FileContent },
    Symlink { ino: u64, target: String },
    Socket { ino: u64, mode: u32 },
    Fifo { ino: u64, mode: u32, pipe_id: u32 },
}

struct InodeEntry {
    nlink: u32,
    atime_sec: i64,
    atime_nsec: i64,
    mtime_sec: i64,
    mtime_nsec: i64,
    node: VfsNode,
}

/// Budgeted Copy-on-Write in-memory overlay filesystem seeded from an immutable [`BaseImage`].
pub struct OverlayTmpFs {
    budget: Arc<MemoryBudget>,
    clock: Arc<dyn Clock>,
    paths: BTreeMap<String, u64>,
    inodes: BTreeMap<u64, InodeEntry>,
    dropped_fifos: Vec<u32>,
    next_ino: u64,
}

impl OverlayTmpFs {
    #[must_use]
    pub fn from_base_image(base: &BaseImage, budget: Arc<MemoryBudget>) -> Self {
        let mut fs = Self {
            budget, clock: Arc::new(HostClock::new()),
            paths: BTreeMap::new(), inodes: BTreeMap::new(), dropped_fifos: Vec::new(), next_ino: 100,
        };
        for (path, entry) in base.iter() {
            let ino = fs.alloc_ino();
            let (mtime, node) = match entry {
                BaseEntry::Dir { mode, uid, gid, mtime } => (*mtime, VfsNode::Dir { ino, mode: *mode, uid: *uid, gid: *gid }),
                BaseEntry::File { mode, uid, gid, mtime, data } => {
                    (*mtime, VfsNode::File { ino, mode: *mode, uid: *uid, gid: *gid, content: FileContent::Shared(Arc::clone(data)) })
                }
                BaseEntry::Symlink { target, mtime } => (*mtime, VfsNode::Symlink { ino, target: target.clone() }),
            };
            fs.insert_fresh(path.to_string(), ino, (mtime, 0), node);
        }
        for dir in ["/", "/dev", "/dev/pts", "/proc", "/sys", "/tmp"] {
            if !fs.paths.contains_key(dir) {
                let ino = fs.alloc_ino();
                let mode = if dir == "/tmp" { 0o1777 } else { 0o755 };
                fs.insert_fresh(dir.to_string(), ino, (DEFAULT_MTIME, 0), VfsNode::Dir { ino, mode, uid: 0, gid: 0 });
            }
        }
        fs
    }

    pub fn set_clock(&mut self, clock: Arc<dyn Clock>) { self.clock = clock; }

    fn now(&self) -> (i64, i64) {
        let d = self.clock.realtime();
        (i64::try_from(d.as_secs()).unwrap_or(i64::MAX), i64::from(d.subsec_nanos()))
    }

    fn alloc_ino(&mut self) -> u64 {
        let ino = self.next_ino;
        self.next_ino = self.next_ino.saturating_add(1);
        ino
    }

    fn insert_fresh(&mut self, path: String, ino: u64, (sec, nsec): (i64, i64), node: VfsNode) {
        self.inodes.insert(ino, InodeEntry { nlink: 1, atime_sec: sec, atime_nsec: nsec, mtime_sec: sec, mtime_nsec: nsec, node });
        if let Some(old_ino) = self.paths.insert(path, ino) { self.dec_nlink(old_ino); }
    }

    fn dec_nlink(&mut self, ino: u64) {
        let dead = self.inodes.get_mut(&ino).is_some_and(|e| {
            e.nlink = e.nlink.saturating_sub(1);
            e.nlink == 0
        });
        if dead && !self.paths.contains_key(&format!("/.unlinked/{ino}")) {
            if let Some(InodeEntry { node: VfsNode::Fifo { pipe_id, .. }, .. }) = self.inodes.remove(&ino) {
                self.dropped_fifos.push(pipe_id);
            }
        }
    }

    pub fn drain_dropped_fifos(&mut self) -> Vec<u32> { std::mem::take(&mut self.dropped_fifos) }
    #[must_use] pub fn fifo_pipe_id(&self, norm_path: &str) -> Option<u32> {
        match self.node(norm_path)? { VfsNode::Fifo { pipe_id, .. } => Some(*pipe_id), _ => None }
    }

    fn entry(&self, norm_path: &str) -> Option<&InodeEntry> { self.inodes.get(self.paths.get(norm_path)?) }
    fn entry_mut(&mut self, norm_path: &str) -> Option<&mut InodeEntry> { self.inodes.get_mut(self.paths.get(norm_path)?) }
    fn node(&self, norm_path: &str) -> Option<&VfsNode> { self.entry(norm_path).map(|e| &e.node) }

    fn require_parent_dir(&self, norm_path: &str, root_err: Errno, non_dir_err: Errno) -> Result<(), Errno> {
        let (parent, _) = split_parent(norm_path).ok_or(root_err)?;
        match self.node(parent) {
            Some(VfsNode::Dir { .. }) => Ok(()),
            Some(_) => Err(non_dir_err),
            None => Err(Errno::Enoent),
        }
    }

    #[must_use] pub fn budget_limit(&self) -> u64 { self.budget.limit() }
    #[must_use]
    pub fn owned_bytes(&self) -> u64 {
        self.inodes.values().fold(0_u64, |acc, entry| match &entry.node {
            VfsNode::File { content: FileContent::Owned(bv), .. } => {
                acc.saturating_add(u64::try_from(bv.len()).unwrap_or(0))
            }
            _ => acc,
        })
    }
    #[must_use] pub fn contains(&self, norm_path: &str) -> bool { self.paths.contains_key(norm_path) }
    #[must_use] pub fn is_non_dir(&self, norm_path: &str) -> bool { self.node(norm_path).is_some_and(|n| !matches!(n, VfsNode::Dir { .. })) }

    #[must_use]
    pub fn symlink_target(&self, norm_path: &str) -> Option<String> {
        match self.node(norm_path)? { VfsNode::Symlink { target, .. } => Some(target.clone()), _ => None }
    }

    pub fn ensure_dir_chain(&mut self, norm_path: &str) {
        let mut cur = String::new();
        for seg in norm_path.split('/').filter(|s| !s.is_empty()) {
            cur.push('/');
            cur.push_str(seg);
            if !self.paths.contains_key(&cur) {
                let ino = self.alloc_ino();
                self.insert_fresh(cur.clone(), ino, (DEFAULT_MTIME, 0), VfsNode::Dir { ino, mode: 0o755, uid: 0, gid: 0 });
            }
        }
    }

    pub fn stat(&self, norm_path: &str) -> Result<KStat, Errno> {
        let entry = self.entry(norm_path).ok_or(Errno::Enoent)?;
        let mut st = match &entry.node {
            VfsNode::Dir { ino, mode, uid, gid } => {
                let mut s = KStat::synthetic(*ino, S_IFDIR | *mode, 4096, 0, entry.mtime_sec);
                s.uid = *uid;
                s.gid = *gid;
                s
            }
            VfsNode::File { ino, mode, uid, gid, content } => {
                let sz = u64::try_from(content.len()).unwrap_or(0);
                let mut s = KStat::synthetic(*ino, S_IFREG | *mode, sz, 0, entry.mtime_sec);
                s.nlink = entry.nlink;
                s.uid = *uid;
                s.gid = *gid;
                s
            }
            VfsNode::Symlink { ino, target } => {
                let sz = u64::try_from(target.len()).unwrap_or(0);
                let mut s = KStat::synthetic(*ino, S_IFLNK | 0o777, sz, 0, entry.mtime_sec);
                s.nlink = entry.nlink;
                s
            }
            VfsNode::Socket { ino, mode } => {
                let mut s = KStat::synthetic(*ino, S_IFSOCK | *mode, 0, 0, entry.mtime_sec);
                s.nlink = entry.nlink;
                s
            }
            VfsNode::Fifo { ino, mode, .. } => {
                let mut s = KStat::synthetic(*ino, S_IFIFO | *mode, 0, 0, entry.mtime_sec);
                s.nlink = entry.nlink;
                s
            }
        };
        st.atime_sec = entry.atime_sec;
        st.atime_nsec = entry.atime_nsec;
        st.mtime_nsec = entry.mtime_nsec;
        Ok(st)
    }

    pub fn set_times(&mut self, norm_path: &str, atime: Option<(i64, i64)>, mtime: Option<(i64, i64)>) -> Result<(), Errno> {
        let entry = self.entry_mut(norm_path).ok_or(Errno::Enoent)?;
        if let Some((sec, nsec)) = atime { (entry.atime_sec, entry.atime_nsec) = (sec, nsec); }
        if let Some((sec, nsec)) = mtime { (entry.mtime_sec, entry.mtime_nsec) = (sec, nsec); }
        Ok(())
    }

    pub fn readlink(&self, norm_path: &str) -> Result<String, Errno> {
        match self.node(norm_path).ok_or(Errno::Enoent)? {
            VfsNode::Symlink { target, .. } => Ok(target.clone()),
            _ => Err(Errno::Einval),
        }
    }

    pub fn read_all(&self, norm_path: &str) -> Result<Vec<u8>, Errno> {
        match self.node(norm_path).ok_or(Errno::Enoent)? {
            VfsNode::File { content, .. } => Ok(content.as_slice().to_vec()),
            VfsNode::Dir { .. } => Err(Errno::Eisdir),
            _ => Err(Errno::Einval),
        }
    }

    /// Zero-copy read for immutable base-image files; clones into an `Arc<[u8]>` for CoW files.
    pub fn read_shared(&self, norm_path: &str) -> Result<Arc<[u8]>, Errno> {
        match self.node(norm_path).ok_or(Errno::Enoent)? {
            VfsNode::File { content: FileContent::Shared(arc), .. } => Ok(Arc::clone(arc)),
            VfsNode::File { content, .. } => Ok(Arc::from(content.as_slice())),
            VfsNode::Dir { .. } => Err(Errno::Eisdir),
            _ => Err(Errno::Einval),
        }
    }

    pub fn read_at(&self, norm_path: &str, offset: u64, max_len: usize) -> Result<Vec<u8>, Errno> {
        match self.node(norm_path).ok_or(Errno::Enoent)? {
            VfsNode::File { content, .. } => Ok(read_slice_at(content.as_slice(), offset, max_len)),
            VfsNode::Dir { .. } => Err(Errno::Eisdir),
            _ => Err(Errno::Einval),
        }
    }

    pub fn ensure_file(&mut self, norm_path: &str, mode: u32, truncate: bool, exclusive: bool) -> Result<(), Errno> {
        let budget = Arc::clone(&self.budget);
        let now = self.now();
        if let Some(entry) = self.entry_mut(norm_path) {
            if exclusive {
                return Err(Errno::Eexist);
            }
            return match &mut entry.node {
                VfsNode::Dir { .. } => Err(Errno::Eisdir),
                VfsNode::File { content, .. } => {
                    if truncate {
                        *content = FileContent::Owned(BudgetedVec::new(budget));
                        (entry.mtime_sec, entry.mtime_nsec) = now;
                    }
                    Ok(())
                }
                VfsNode::Socket { .. } => Err(Errno::Enxio),
                VfsNode::Fifo { .. } => Ok(()),
                VfsNode::Symlink { .. } => Err(Errno::Eloop),
            };
        }
        self.require_parent_dir(norm_path, Errno::Einval, Errno::Enotdir)?;
        let ino = self.alloc_ino();
        let content = FileContent::Owned(BudgetedVec::new(budget));
        self.insert_fresh(
            norm_path.to_string(),
            ino,
            now,
            VfsNode::File { ino, mode: mode & 0o7777, uid: 0, gid: 0, content },
        );
        Ok(())
    }

    pub fn write_at(&mut self, norm_path: &str, offset: u64, data: &[u8], append: bool) -> Result<(usize, u64), Errno> {
        let data_len_u64 = u64::try_from(data.len()).map_err(|_| Errno::Efbig)?;
        let budget = Arc::clone(&self.budget);
        let now = self.now();
        let exists = self.paths.contains_key(norm_path);
        let Some(entry) = self.entry_mut(norm_path) else {
            return Err(Errno::Enoent);
        };
        let VfsNode::File { content, .. } = &mut entry.node else {
            return if exists { Err(Errno::Eisdir) } else { Err(Errno::Enoent) };
        };
        let cur_len_u64 = u64::try_from(content.len()).map_err(|_| Errno::Efbig)?;
        let pos_u64 = if append { cur_len_u64 } else { offset };
        let end_u64 = pos_u64.checked_add(data_len_u64).ok_or(Errno::Efbig)?;
        if end_u64 > budget.limit() {
            return Err(Errno::Enospc);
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
        (entry.mtime_sec, entry.mtime_nsec) = now;
        Ok((data.len(), new_end))
    }

    pub fn truncate_file(&mut self, norm_path: &str, length: u64) -> Result<(), Errno> {
        if length > self.budget.limit() {
            return Err(Errno::Enospc);
        }
        let new_len = usize::try_from(length).map_err(|_| Errno::Enospc)?;
        let budget = Arc::clone(&self.budget);
        let now = self.now();
        let entry = self.entry_mut(norm_path).ok_or(Errno::Enoent)?;
        let VfsNode::File { content, .. } = &mut entry.node else {
            return Err(Errno::Eisdir);
        };
        match content {
            FileContent::Owned(bv) => bv.try_resize_zeroed(new_len).map_err(|_| Errno::Enospc)?,
            FileContent::Shared(arc) => {
                let mut bv = budget.alloc_zeroed_vec(new_len).map_err(|_| Errno::Enospc)?;
                let copy_len = arc.len().min(new_len);
                if let (Some(src), Some(dst)) = (arc.get(..copy_len), bv.as_mut_slice().get_mut(..copy_len)) {
                    dst.copy_from_slice(src);
                }
                *content = FileContent::Owned(bv);
            }
        }
        (entry.mtime_sec, entry.mtime_nsec) = now;
        Ok(())
    }

    pub fn mkdir(&mut self, norm_path: &str, mode: u32) -> Result<(), Errno> {
        if self.paths.contains_key(norm_path) {
            return Err(Errno::Eexist);
        }
        self.require_parent_dir(norm_path, Errno::Eexist, Errno::Enotdir)?;
        let ino = self.alloc_ino();
        let now = self.now();
        self.insert_fresh(norm_path.to_string(), ino, now, VfsNode::Dir { ino, mode: mode & 0o7777, uid: 0, gid: 0 });
        Ok(())
    }

    pub fn link(&mut self, old_norm: &str, new_norm: &str) -> Result<(), Errno> {
        let ino = *self.paths.get(old_norm).ok_or(Errno::Enoent)?;
        if matches!(self.inodes.get(&ino).map(|e| &e.node), Some(VfsNode::Dir { .. })) {
            return Err(Errno::Eperm);
        }
        if self.paths.contains_key(new_norm) {
            return Err(Errno::Eexist);
        }
        self.require_parent_dir(new_norm, Errno::Eexist, Errno::Enotdir)?;
        let entry = self.inodes.get_mut(&ino).ok_or(Errno::Enoent)?;
        entry.nlink = entry.nlink.checked_add(1).ok_or(Errno::Emlink)?;
        self.paths.insert(new_norm.to_string(), ino);
        Ok(())
    }

    pub fn unlink(&mut self, norm_path: &str, remove_dir: bool) -> Result<(), Errno> {
        match self.node(norm_path).ok_or(Errno::Enoent)? {
            VfsNode::Dir { .. } => {
                if !remove_dir {
                    return Err(Errno::Eisdir);
                }
                let prefix = format!("{norm_path}/");
                if self.paths.keys().any(|k| k.starts_with(&prefix)) {
                    return Err(Errno::Enotempty);
                }
            }
            _ if remove_dir => return Err(Errno::Enotdir),
            _ => {}
        }
        if let Some(ino) = self.paths.remove(norm_path) {
            self.dec_nlink(ino);
        }
        Ok(())
    }

    /// Moves an open regular file to `/.unlinked/<ino>` until its last open descriptor closes.
    pub fn move_to_unlinked(&mut self, norm_path: &str) -> Result<String, Errno> {
        let ino = match self.node(norm_path).ok_or(Errno::Enoent)? {
            VfsNode::File { ino, .. } => *ino,
            VfsNode::Dir { .. } => return Err(Errno::Eisdir),
            _ => {
                if let Some(id) = self.paths.remove(norm_path) {
                    self.dec_nlink(id);
                }
                return Err(Errno::Einval);
            }
        };
        self.paths.remove(norm_path).ok_or(Errno::Enoent)?;
        let hidden = format!("/.unlinked/{ino}");
        self.paths.insert(hidden.clone(), ino);
        if let Some(entry) = self.inodes.get_mut(&ino) {
            entry.nlink = entry.nlink.saturating_sub(1);
        }
        Ok(hidden)
    }

    /// Purges a hidden `/.unlinked/<ino>` node once its last open file description closes.
    pub fn purge_unlinked(&mut self, hidden_path: &str) {
        if hidden_path.starts_with("/.unlinked/") {
            if let Some(ino) = self.paths.remove(hidden_path) {
                if self.inodes.get(&ino).is_some_and(|e| e.nlink == 0) {
                    self.inodes.remove(&ino);
                }
            }
        }
    }

    pub fn rename(&mut self, old_norm: &str, new_norm: &str) -> Result<(), Errno> {
        self.require_parent_dir(new_norm, Errno::Einval, Errno::Enoent)?;
        let old_ino = *self.paths.get(old_norm).ok_or(Errno::Enoent)?;
        if self.paths.get(new_norm) == Some(&old_ino) {
            return Ok(());
        }
        let is_dir = matches!(self.inodes.get(&old_ino).map(|e| &e.node), Some(VfsNode::Dir { .. }));
        if is_dir && new_norm.starts_with(&format!("{old_norm}/")) {
            return Err(Errno::Einval);
        }
        self.paths.remove(old_norm);
        if let Some(replaced_ino) = self.paths.insert(new_norm.to_string(), old_ino) {
            self.dec_nlink(replaced_ino);
        }
        if is_dir {
            let old_prefix = format!("{old_norm}/");
            let child_keys: Vec<String> = self.paths.keys().filter(|k| k.starts_with(&old_prefix)).cloned().collect();
            for k in child_keys {
                if let Some(child_ino) = self.paths.remove(&k) {
                    let suffix = k.strip_prefix(&old_prefix).unwrap_or("");
                    if let Some(replaced) = self.paths.insert(format!("{new_norm}/{suffix}"), child_ino) {
                        self.dec_nlink(replaced);
                    }
                }
            }
        }
        Ok(())
    }

    pub fn symlink(&mut self, target: &str, link_norm: &str) -> Result<(), Errno> {
        if self.paths.contains_key(link_norm) {
            return Err(Errno::Eexist);
        }
        self.require_parent_dir(link_norm, Errno::Einval, Errno::Enoent)?;
        let ino = self.alloc_ino();
        let now = self.now();
        self.insert_fresh(link_norm.to_string(), ino, now, VfsNode::Symlink { ino, target: target.to_string() });
        Ok(())
    }

    pub fn chmod(&mut self, norm_path: &str, new_mode: u32) -> Result<(), Errno> {
        let entry = self.entry_mut(norm_path).ok_or(Errno::Enoent)?;
        match &mut entry.node {
            VfsNode::Dir { mode, .. }
            | VfsNode::File { mode, .. }
            | VfsNode::Socket { mode, .. }
            | VfsNode::Fifo { mode, .. } => {
                *mode = new_mode & 0o7777;
                Ok(())
            }
            VfsNode::Symlink { .. } => Ok(()),
        }
    }

    pub fn create_fifo(&mut self, norm_path: &str, mode: u32, pipe_id: u32) -> Result<(), Errno> {
        if self.paths.contains_key(norm_path) { return Err(Errno::Eexist); }
        self.require_parent_dir(norm_path, Errno::Einval, Errno::Enoent)?;
        let (ino, now) = (self.alloc_ino(), self.now());
        self.insert_fresh(norm_path.to_string(), ino, now, VfsNode::Fifo { ino, mode: mode & 0o7777, pipe_id });
        Ok(())
    }

    pub fn create_unix_socket(&mut self, norm_path: &str, mode: u32) -> Result<(), Errno> {
        if self.paths.contains_key(norm_path) {
            return Err(Errno::Eaddrinuse);
        }
        self.require_parent_dir(norm_path, Errno::Einval, Errno::Enoent)?;
        let ino = self.alloc_ino();
        let now = self.now();
        self.insert_fresh(norm_path.to_string(), ino, now, VfsNode::Socket { ino, mode: mode & 0o7777 });
        Ok(())
    }

    pub fn readdir(&self, dir_path: &str) -> Result<Vec<DirEntry>, Errno> {
        let dir_ino = match self.node(dir_path).ok_or(Errno::Enoent)? {
            VfsNode::Dir { ino, .. } => *ino,
            _ => return Err(Errno::Enotdir),
        };
        let mut out = vec![
            DirEntry { ino: dir_ino, dtype: DT_DIR, name: ".".to_string() },
            DirEntry { ino: 1, dtype: DT_DIR, name: "..".to_string() },
        ];
        out.extend(self.direct_children(dir_path));
        Ok(out)
    }

    pub(crate) fn direct_children(&self, dir_path: &str) -> Vec<DirEntry> {
        let prefix = if dir_path == "/" { "/".to_string() } else { format!("{dir_path}/") };
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();
        for (k, ino) in &self.paths {
            if k == dir_path || k == "/.unlinked" || k.starts_with("/.unlinked/") {
                continue;
            }
            if let Some(rest) = k.strip_prefix(&prefix) {
                if !rest.is_empty() && !rest.contains('/') && seen.insert(rest.to_string()) {
                    let Some(entry) = self.inodes.get(ino) else { continue };
                    let (id, dtype) = match &entry.node {
                        VfsNode::Dir { ino, .. } => (*ino, DT_DIR),
                        VfsNode::File { ino, .. } => (*ino, DT_REG),
                        VfsNode::Symlink { ino, .. } => (*ino, DT_LNK),
                        VfsNode::Socket { ino, .. } => (*ino, DT_SOCK),
                        VfsNode::Fifo { ino, .. } => (*ino, DT_FIFO),
                    };
                    out.push(DirEntry { ino: id, dtype, name: rest.to_string() });
                }
            }
        }
        out
    }
}
