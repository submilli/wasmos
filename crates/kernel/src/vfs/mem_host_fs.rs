//! An in-memory [`HostFs`] that keeps permission bits, for the tests of modes on bind mounts.
//! It follows the contract `StdHostFs` keeps: `mkdir` and `create_file` give exactly the mode
//! asked, `set_mode` refuses a final symlink, and nothing follows a symlink.

#![allow(clippy::panic)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use wasmos_abi::Errno;

use super::super::host_fs::{HostEntryKind, HostFs, HostMetadata};

#[derive(Clone, Debug)]
struct Node {
    kind: HostEntryKind,
    mode: u32,
    data: Vec<u8>,
    target: String,
}

/// Host paths to nodes; the root given to [`MemHostFs::new`] exists as a `0755` directory.
pub(crate) struct MemHostFs {
    nodes: Mutex<BTreeMap<PathBuf, Node>>,
}

impl MemHostFs {
    pub(crate) fn new(root: &str) -> Self {
        let fs = Self { nodes: Mutex::new(BTreeMap::new()) };
        fs.put(root, HostEntryKind::Dir, 0o755, "");
        fs
    }

    fn nodes(&self) -> std::sync::MutexGuard<'_, BTreeMap<PathBuf, Node>> {
        self.nodes.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Puts a node at `path`, replacing what was there (a host process changing the tree).
    pub(crate) fn put(&self, path: &str, kind: HostEntryKind, mode: u32, target: &str) {
        let node = Node { kind, mode, data: Vec::new(), target: target.to_string() };
        self.nodes().insert(PathBuf::from(path), node);
    }

    /// The permission bits of `path`, as `ls -l` on the host would show them.
    pub(crate) fn mode_of(&self, path: &str) -> Option<u32> {
        self.nodes().get(Path::new(path)).map(|n| n.mode)
    }

    fn parent_is_dir(&self, path: &Path) -> Result<(), Errno> {
        let parent = path.parent().ok_or(Errno::Enoent)?;
        match self.nodes().get(parent) {
            Some(n) if n.kind == HostEntryKind::Dir => Ok(()),
            Some(_) => Err(Errno::Enotdir),
            None => Err(Errno::Enoent),
        }
    }

    fn create(&self, path: &Path, kind: HostEntryKind, mode: u32) -> Result<(), Errno> {
        self.parent_is_dir(path)?;
        let mut nodes = self.nodes();
        if nodes.contains_key(path) {
            return Err(Errno::Eexist);
        }
        nodes.insert(path.to_path_buf(), Node { kind, mode, data: Vec::new(), target: String::new() });
        Ok(())
    }

    fn file_data(&self, path: &Path) -> Result<Vec<u8>, Errno> {
        match self.nodes().get(path) {
            Some(n) if n.kind == HostEntryKind::File => Ok(n.data.clone()),
            Some(n) if n.kind == HostEntryKind::Dir => Err(Errno::Eisdir),
            Some(_) => Err(Errno::Eloop),
            None => Err(Errno::Enoent),
        }
    }
}

impl HostFs for MemHostFs {
    fn canonicalize(&self, path: &Path) -> Result<PathBuf, Errno> {
        Ok(path.to_path_buf())
    }

    fn symlink_metadata(&self, path: &Path) -> Result<HostMetadata, Errno> {
        let nodes = self.nodes();
        let n = nodes.get(path).ok_or(Errno::Enoent)?;
        let len = u64::try_from(n.data.len().max(n.target.len())).unwrap_or(0);
        Ok(HostMetadata { kind: n.kind, len, mtime_sec: 1_700_000_000, mtime_nsec: 0, dev: 0, ino: 0, nlink: 1, mode: n.mode })
    }

    fn read_all(&self, path: &Path, _max_bytes: u64) -> Result<Vec<u8>, Errno> {
        self.file_data(path)
    }

    fn read_at(&self, path: &Path, offset: u64, max_len: usize) -> Result<Vec<u8>, Errno> {
        let data = self.file_data(path)?;
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        let rest = data.get(start..).unwrap_or(&[]);
        Ok(rest.get(..rest.len().min(max_len)).unwrap_or(&[]).to_vec())
    }

    fn create_empty(&self, path: &Path) -> Result<(), Errno> {
        if let Some(n) = self.nodes().get_mut(path) {
            return if n.kind == HostEntryKind::File {
                n.data.clear();
                Ok(())
            } else {
                Err(Errno::Eisdir)
            };
        }
        self.create(path, HostEntryKind::File, 0o644)
    }

    fn create_file(&self, path: &Path, mode: u32) -> Result<(), Errno> {
        self.create(path, HostEntryKind::File, mode)
    }

    fn set_mode(&self, path: &Path, mode: u32) -> Result<(), Errno> {
        let mut nodes = self.nodes();
        let n = nodes.get_mut(path).ok_or(Errno::Enoent)?;
        if n.kind == HostEntryKind::Symlink {
            return Err(Errno::Eloop);
        }
        n.mode = mode;
        Ok(())
    }

    fn write_at(&self, path: &Path, offset: u64, data: &[u8], append: bool, _max_end: u64) -> Result<(usize, u64), Errno> {
        if self.file_data(path) == Err(Errno::Enoent) {
            self.create(path, HostEntryKind::File, 0o644)?;
        }
        let mut nodes = self.nodes();
        let n = nodes.get_mut(path).ok_or(Errno::Enoent)?;
        let start = if append { n.data.len() } else { usize::try_from(offset).map_err(|_| Errno::Efbig)? };
        let end = start.checked_add(data.len()).ok_or(Errno::Efbig)?;
        if n.data.len() < end {
            n.data.resize(end, 0);
        }
        n.data.get_mut(start..end).ok_or(Errno::Eio)?.copy_from_slice(data);
        Ok((data.len(), u64::try_from(end).unwrap_or(u64::MAX)))
    }

    fn truncate(&self, path: &Path, length: u64) -> Result<(), Errno> {
        let mut nodes = self.nodes();
        let n = nodes.get_mut(path).ok_or(Errno::Enoent)?;
        n.data.resize(usize::try_from(length).map_err(|_| Errno::Efbig)?, 0);
        Ok(())
    }

    fn mkdir(&self, path: &Path, mode: u32) -> Result<(), Errno> {
        self.create(path, HostEntryKind::Dir, mode)
    }

    fn unlink(&self, path: &Path, remove_dir: bool) -> Result<(), Errno> {
        let mut nodes = self.nodes();
        match nodes.get(path) {
            Some(n) if (n.kind == HostEntryKind::Dir) != remove_dir => {
                Err(if remove_dir { Errno::Enotdir } else { Errno::Eisdir })
            }
            Some(_) => nodes.remove(path).map(drop).ok_or(Errno::Enoent),
            None => Err(Errno::Enoent),
        }
    }

    fn rename(&self, from: &Path, to: &Path) -> Result<(), Errno> {
        let mut nodes = self.nodes();
        let n = nodes.remove(from).ok_or(Errno::Enoent)?;
        nodes.insert(to.to_path_buf(), n);
        Ok(())
    }

    fn hard_link(&self, _src: &Path, _dst: &Path) -> Result<(), Errno> {
        Err(Errno::Eopnotsupp)
    }

    fn symlink(&self, target: &str, link_path: &Path) -> Result<(), Errno> {
        self.create(link_path, HostEntryKind::Symlink, 0o755)?;
        if let Some(n) = self.nodes().get_mut(link_path) {
            n.target = target.to_string();
        }
        Ok(())
    }

    fn readlink(&self, path: &Path) -> Result<PathBuf, Errno> {
        match self.nodes().get(path) {
            Some(n) if n.kind == HostEntryKind::Symlink => Ok(PathBuf::from(&n.target)),
            Some(_) => Err(Errno::Einval),
            None => Err(Errno::Enoent),
        }
    }

    fn readdir(&self, path: &Path) -> Result<Vec<(String, HostEntryKind)>, Errno> {
        let nodes = self.nodes();
        Ok(nodes
            .iter()
            .filter(|(p, _)| p.parent() == Some(path))
            .filter_map(|(p, n)| Some((p.file_name()?.to_string_lossy().into_owned(), n.kind)))
            .collect())
    }
}
