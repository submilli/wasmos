//! Bind-mounted files that are open when their name goes away.
//!
//! A description of a bind-mounted file holds the file's guest path, and a host file has no
//! other handle that survives across syscalls. So when `unlink` would remove an open file, or
//! `rename` would replace one, the file is renamed on the host to a hidden name in the same
//! directory instead (NFS's "silly rename"). The host file is removed when its last description
//! closes ([`Vfs::purge_bind_hidden`]); `readdir` does not list it.
//!
//! These operations run off the kernel lock, so they cannot retarget descriptions themselves:
//! each move of a path that is open is journaled, and the kernel drains the journal
//! ([`Vfs::take_bind_moves`]) when the operation completes. Which paths are open is a snapshot
//! the kernel takes before it dispatches the operation.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{MutexGuard, PoisonError};

use wasmos_abi::Errno;

use super::Vfs;
use super::bind::{BindTable, ResolvedBind};
use super::host_fs::HostMetadata;
use super::path::{join_clean, rebase_path, split_parent};

const HIDDEN_PREFIX: &str = ".wasmos-unlinked-";
const MAX_NAME_TRIES: u32 = 64;

/// Hidden names in use, each with the host `(dev, ino)` of its file, and the journal of moves
/// the kernel has not applied yet.
#[derive(Debug, Default)]
pub(crate) struct HiddenNames {
    names: BTreeMap<String, (u64, u64)>,
    moves: Vec<(String, String)>,
    next: u64,
}

/// Whether `open` holds `path` or a path under it.
fn open_at_or_under(open: &BTreeSet<String>, path: &str) -> bool {
    let dir = format!("{path}/");
    open.contains(path) || open.range(dir.clone()..).next().is_some_and(|p| p.starts_with(&dir))
}

impl BindTable {
    fn hidden_names(&self) -> MutexGuard<'_, HiddenNames> {
        self.hidden.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Resolves the target of `unlink(norm_path)` and checks it may be removed.
    pub(super) fn unlink_target_inner(
        &self,
        norm_path: &str,
        remove_dir: bool,
    ) -> Result<ResolvedBind, Errno> {
        if self.is_mount_or_ancestor(norm_path) {
            return Err(Errno::Eperm);
        }
        let b = self.resolve_nofollow_inner(norm_path)?.ok_or(Errno::Enoent)?;
        if b.is_mount_root || b.synthetic_dir || self.is_mount_or_ancestor(&b.guest_path) {
            return Err(Errno::Eperm);
        }
        if b.read_only {
            return Err(Errno::Erofs);
        }
        if remove_dir && b.final_is_symlink {
            return Err(Errno::Enotdir);
        }
        Ok(b)
    }

    /// `unlink(norm_path)`, except that a file in `open` is renamed to a hidden name.
    pub fn unlink_keeping_open(
        &self,
        norm_path: &str,
        remove_dir: bool,
        open: &BTreeSet<String>,
    ) -> Result<(), Errno> {
        if remove_dir || !open.contains(norm_path) {
            return self.unlink_path(norm_path, remove_dir);
        }
        let _ns = self.ns_write_for(norm_path);
        let b = self.unlink_target_inner(norm_path, false)?;
        let meta = self.host_fs.symlink_metadata(&b.host_path)?;
        if meta.is_dir() {
            return Err(Errno::Eisdir);
        }
        self.hide_inner(norm_path, &b.host_path, meta).map(|_| ())
    }

    /// `rename(old_norm, new_norm)`, except that a file in `open` it would replace is renamed
    /// to a hidden name first, and moves of open paths are journaled.
    pub fn rename_keeping_open(
        &self,
        old_norm: &str,
        new_norm: &str,
        open: &BTreeSet<String>,
    ) -> Result<(), Errno> {
        let _ns = self.ns_write_for_pair(old_norm, new_norm);
        if self.is_mount_or_ancestor(old_norm) || self.is_mount_or_ancestor(new_norm) {
            return Err(Errno::Eperm);
        }
        let b1 = self.resolve_nofollow_inner(old_norm)?.ok_or(Errno::Exdev)?;
        if b1.is_mount_root || b1.synthetic_dir || self.is_mount_or_ancestor(&b1.guest_path) {
            return Err(Errno::Eperm);
        }
        if b1.read_only {
            return Err(Errno::Erofs);
        }
        if old_norm == new_norm {
            self.host_fs.symlink_metadata(&b1.host_path)?;
            return Ok(());
        }
        let b2 = self.resolve_nofollow_inner(new_norm)?.ok_or(Errno::Exdev)?;
        if b2.is_mount_root || b2.synthetic_dir || self.is_mount_or_ancestor(&b2.guest_path) {
            return Err(Errno::Eperm);
        }
        if b2.read_only {
            return Err(Errno::Erofs);
        }
        if b1.mount_idx != b2.mount_idx {
            return Err(Errno::Exdev);
        }
        let old_meta = self.host_fs.symlink_metadata(&b1.host_path)?;
        let hidden = match self.host_fs.symlink_metadata(&b2.host_path) {
            // Two links to one file: POSIX has `rename` do nothing.
            Ok(m) if m.same_file(old_meta) => return Ok(()),
            Ok(m) if open.contains(new_norm) && !m.is_dir() && !old_meta.is_dir() => {
                Some(self.hide_inner(new_norm, &b2.host_path, m)?)
            }
            _ => None,
        };
        if let Err(e) = self.host_fs.rename(&b1.host_path, &b2.host_path) {
            if let Some((hidden_guest, hidden_host)) = hidden {
                self.unhide_inner(new_norm, &hidden_guest, &hidden_host, &b2.host_path);
            }
            return Err(e);
        }
        let mut h = self.hidden_names();
        let renamed: Vec<(String, String)> = h
            .names
            .keys()
            .filter_map(|n| rebase_path(n, old_norm, new_norm).map(|r| (n.clone(), r)))
            .collect();
        for (name, rebased) in renamed {
            let id = h.names.remove(&name);
            // A hidden file the guest renames is an ordinary file again.
            if let Some(id) = id.filter(|_| name != old_norm) {
                h.names.insert(rebased, id);
            }
        }
        if open_at_or_under(open, old_norm) {
            h.moves.push((old_norm.to_string(), new_norm.to_string()));
        }
        Ok(())
    }

    /// Renames the host file `host_path` (guest `guest`, metadata `meta`) to a fresh hidden name
    /// in its directory, returning the hidden guest and host paths.
    fn hide_inner(
        &self,
        guest: &str,
        host_path: &Path,
        meta: HostMetadata,
    ) -> Result<(String, PathBuf), Errno> {
        let (guest_dir, _) = split_parent(guest).ok_or(Errno::Eperm)?;
        let host_dir = host_path.parent().ok_or(Errno::Eperm)?;
        for _ in 0..MAX_NAME_TRIES {
            let n = {
                let mut h = self.hidden_names();
                h.next = h.next.wrapping_add(1);
                h.next
            };
            let name = format!("{HIDDEN_PREFIX}{:x}-{n}", std::process::id());
            let hidden_host = host_dir.join(&name);
            match self.host_fs.symlink_metadata(&hidden_host) {
                Err(Errno::Enoent) => {}
                Ok(_) => continue,
                Err(e) => return Err(e),
            }
            self.host_fs.rename(host_path, &hidden_host)?;
            let hidden_guest = join_clean(guest_dir, &name);
            let mut h = self.hidden_names();
            h.names.remove(guest);
            h.names.insert(hidden_guest.clone(), (meta.dev, meta.ino));
            h.moves.push((guest.to_string(), hidden_guest.clone()));
            return Ok((hidden_guest, hidden_host));
        }
        Err(Errno::Eexist)
    }

    /// Takes back a [`Self::hide_inner`] whose operation then failed.
    fn unhide_inner(&self, guest: &str, hidden_guest: &str, hidden_host: &Path, host_path: &Path) {
        if self.host_fs.rename(hidden_host, host_path).is_err() {
            return;
        }
        let mut h = self.hidden_names();
        h.names.remove(hidden_guest);
        if let Some(i) = h.moves.iter().rposition(|(o, n)| o == guest && n == hidden_guest) {
            h.moves.remove(i);
        }
    }

    /// How many hidden names link to the host file `(dev, ino)`: links the guest has removed,
    /// so the file's `st_nlink` does not count them.
    pub(super) fn hidden_links(&self, dev: u64, ino: u64) -> u64 {
        let h = self.hidden_names();
        let n = h.names.values().filter(|&&id| id == (dev, ino)).count();
        u64::try_from(n).unwrap_or(u64::MAX)
    }

    /// Hidden names directly in the directory `dir`, which `readdir` leaves out.
    pub(super) fn hidden_children(&self, dir: &str) -> Vec<String> {
        self.hidden_names()
            .names
            .keys()
            .filter_map(|n| split_parent(n).filter(|(p, _)| *p == dir).map(|(_, b)| b.to_string()))
            .collect()
    }
}

impl Vfs {
    /// Moves of open bind-mounted paths since the last call, oldest first.
    pub fn take_bind_moves(&self) -> Vec<(String, String)> {
        std::mem::take(&mut self.binds.hidden_names().moves)
    }

    /// Whether `path` is the hidden name of a bind-mounted file unlinked while open.
    #[must_use]
    pub fn is_bind_hidden(&self, path: &str) -> bool {
        self.binds.hidden_names().names.contains_key(path)
    }

    /// Removes the hidden bind-mounted file `path` once nothing has it open.
    pub fn purge_bind_hidden(&self, path: &str) {
        let removed = self.binds.hidden_names().names.remove(path).is_some();
        if removed {
            let _ = self.binds.unlink_path(path, false);
        }
    }
}
