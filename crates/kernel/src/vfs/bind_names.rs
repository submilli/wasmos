//! Operations on names in host bind mounts (`mkdir`, `unlink`, `symlink`, `link`, `rename`),
//! and what they do to the names open descriptions go by.
//!
//! A description of a bind-mounted file holds the host file itself (`HostNode`), so removing
//! or replacing its name takes nothing from it: reads, writes and `fstat` go on as on Linux,
//! and the host frees the file when the last description closes. What a description also
//! keeps is the guest path it was opened by, for `/proc/<pid>/fd` and for paths relative to
//! a directory descriptor. These operations run off the kernel lock, so they cannot update
//! those paths themselves: each change to a name that is open is journaled, and the kernel
//! drains the journal ([`Vfs::take_bind_moves`]) when the operation completes. Which paths
//! are open is a snapshot the kernel takes before it dispatches the operation.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::sync::{MutexGuard, PoisonError};

use wasmos_abi::Errno;

use super::Vfs;
use super::bind::{BindTable, ResolvedBind, host_mode};
use super::overlay::RenameMode;
use super::path::rebase_path;

/// What happened to a name an open description goes by.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BindMove {
    /// `old`, and everything under it, is now at `new`.
    Renamed { old: String, new: String },
    /// The name is gone: unlinked, or replaced by a rename onto it.
    Removed(String),
}

/// Changes to open names the kernel has not applied yet.
#[derive(Debug, Default)]
pub(crate) struct NameJournal {
    moves: Vec<BindMove>,
}

/// A name no guest path can have (normalized paths never hold `//`): where one side of an
/// exchange waits in the journal while the other takes its place.
const EXCHANGE_SCRATCH: &str = "//rename-exchange";

/// Whether `open` holds `path` or a path under it.
fn open_at_or_under(open: &BTreeSet<String>, path: &str) -> bool {
    let dir = format!("{path}/");
    open.contains(path) || open.range(dir.clone()..).next().is_some_and(|p| p.starts_with(&dir))
}

fn renamed(old: &str, new: &str) -> BindMove {
    BindMove::Renamed { old: old.to_string(), new: new.to_string() }
}

impl BindTable {
    fn journal(&self) -> MutexGuard<'_, NameJournal> {
        self.journal.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn mkdir_path(&self, norm_path: &str, mode: u32) -> Result<(), Errno> {
        let _ns = self.ns_write_for(norm_path);
        let b = self.resolve_nofollow_inner(norm_path)?.ok_or(Errno::Enoent)?;
        if b.is_mount_root || b.synthetic_dir {
            return Err(Errno::Eexist);
        }
        if self.is_mount_or_ancestor(norm_path) && b.metadata().is_ok() {
            return Err(Errno::Eexist);
        }
        if b.read_only {
            return Err(Errno::Erofs);
        }
        let (dir, name) = b.entry()?;
        dir.mkdir(name, host_mode(mode, true))
    }

    pub fn symlink_path(&self, target: &str, link_norm: &str) -> Result<(), Errno> {
        let _ns = self.ns_write_for(link_norm);
        let b = self.resolve_nofollow_inner(link_norm)?.ok_or(Errno::Enoent)?;
        if b.is_mount_root || b.synthetic_dir {
            return Err(Errno::Eexist);
        }
        if b.read_only {
            return Err(Errno::Erofs);
        }
        Self::validate_symlink_target(target)?;
        let (dir, name) = b.entry()?;
        dir.symlink(target, name)
    }

    pub fn link_paths(&self, old_norm: &str, new_norm: &str) -> Result<(), Errno> {
        let _ns = self.ns_write_for_pair(old_norm, new_norm);
        if self.is_mount_root(old_norm) || self.is_mount_root(new_norm) {
            return Err(Errno::Eperm);
        }
        let b1 = self.resolve_nofollow_inner(old_norm)?.ok_or(Errno::Exdev)?;
        let b2 = self.resolve_nofollow_inner(new_norm)?.ok_or(Errno::Exdev)?;
        if b1.is_mount_root || b2.is_mount_root || b1.synthetic_dir || b2.synthetic_dir {
            return Err(Errno::Eperm);
        }
        if b1.read_only || b2.read_only {
            return Err(Errno::Erofs);
        }
        if b1.mount_idx != b2.mount_idx {
            return Err(Errno::Exdev);
        }
        if b1.metadata()?.is_dir() {
            return Err(Errno::Eperm);
        }
        let (from_dir, from) = b1.entry()?;
        let (to_dir, to) = b2.entry()?;
        from_dir.hard_link(from, &**to_dir, to)
    }

    /// Resolves the target of `unlink(norm_path)` and checks it may be removed.
    fn unlink_target_inner(&self, norm_path: &str, remove_dir: bool) -> Result<ResolvedBind, Errno> {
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

    pub fn unlink_path(&self, norm_path: &str, remove_dir: bool) -> Result<(), Errno> {
        self.unlink_keeping_open(norm_path, remove_dir, &BTreeSet::new())
    }

    /// `unlink(norm_path)` or `rmdir`. A file in `open` stays what it is for the descriptions
    /// that hold it; the removal of their name is journaled.
    pub fn unlink_keeping_open(
        &self,
        norm_path: &str,
        remove_dir: bool,
        open: &BTreeSet<String>,
    ) -> Result<(), Errno> {
        let _ns = self.ns_write_for(norm_path);
        let b = self.unlink_target_inner(norm_path, remove_dir)?;
        let (dir, name) = b.entry()?;
        dir.unlink(name, remove_dir)?;
        if open.contains(norm_path) {
            self.journal().moves.push(BindMove::Removed(norm_path.to_string()));
        }
        Ok(())
    }

    pub fn rename_paths(&self, old_norm: &str, new_norm: &str) -> Result<(), Errno> {
        self.rename_with_mode(old_norm, new_norm, RenameMode::Replace, &BTreeSet::new())
    }

    /// `renameat2(old_norm, new_norm, mode)`. The host does the check and the move in one
    /// call ([`super::HostDir::rename`]), so [`RenameMode::NoReplace`] and
    /// [`RenameMode::Exchange`] are atomic on the host as well as under the namespace lock; a
    /// host that cannot do them gives `EINVAL`, as a Linux filesystem without the flag does.
    /// Changes to the names in `open` are journaled.
    pub fn rename_with_mode(
        &self,
        old_norm: &str,
        new_norm: &str,
        mode: RenameMode,
        open: &BTreeSet<String>,
    ) -> Result<(), Errno> {
        let _ns = self.ns_write_for_pair(old_norm, new_norm);
        if self.is_mount_or_ancestor(old_norm) || self.is_mount_or_ancestor(new_norm) {
            return Err(Errno::Eperm);
        }
        let b1 = self.renamable_inner(old_norm)?;
        if mode == RenameMode::Replace && old_norm == new_norm {
            return b1.metadata().map(|_| ());
        }
        let b2 = self.renamable_inner(new_norm)?;
        if b1.mount_idx != b2.mount_idx {
            return Err(Errno::Exdev);
        }
        let old_meta = b1.metadata()?;
        let new_meta = b2.metadata();
        match mode {
            RenameMode::Replace => {
                // Two links to one file: POSIX has `rename` do nothing.
                if new_meta.is_ok_and(|m| m.same_file(old_meta)) {
                    return Ok(());
                }
            }
            RenameMode::NoReplace => {
                if old_norm == new_norm || new_meta.is_ok() {
                    return Err(Errno::Eexist);
                }
            }
            RenameMode::Exchange => {
                if new_meta?.same_file(old_meta) || old_norm == new_norm {
                    return Ok(());
                }
                if rebase_path(new_norm, old_norm, "/").is_some()
                    || rebase_path(old_norm, new_norm, "/").is_some()
                {
                    return Err(Errno::Einval);
                }
            }
        }
        let (from_dir, from) = b1.entry()?;
        let (to_dir, to) = b2.entry()?;
        from_dir.rename(from, &**to_dir, to, mode)?;

        let mut journal = self.journal();
        if mode == RenameMode::Exchange {
            if open_at_or_under(open, old_norm) || open_at_or_under(open, new_norm) {
                journal.moves.push(renamed(old_norm, EXCHANGE_SCRATCH));
                journal.moves.push(renamed(new_norm, old_norm));
                journal.moves.push(renamed(EXCHANGE_SCRATCH, new_norm));
            }
            return Ok(());
        }
        if open.contains(new_norm) {
            journal.moves.push(BindMove::Removed(new_norm.to_string()));
        }
        if open_at_or_under(open, old_norm) {
            journal.moves.push(renamed(old_norm, new_norm));
        }
        Ok(())
    }

    /// Resolves one side of a rename and checks it may be renamed.
    fn renamable_inner(&self, norm: &str) -> Result<ResolvedBind, Errno> {
        let b = self.resolve_nofollow_inner(norm)?.ok_or(Errno::Exdev)?;
        if b.is_mount_root || b.synthetic_dir || self.is_mount_or_ancestor(&b.guest_path) {
            return Err(Errno::Eperm);
        }
        if b.read_only {
            return Err(Errno::Erofs);
        }
        Ok(b)
    }
}

impl Vfs {
    /// Changes to the names of open bind-mounted files since the last call, oldest first.
    pub fn take_bind_moves(&self) -> Vec<BindMove> {
        std::mem::take(&mut self.binds.journal().moves)
    }
}
