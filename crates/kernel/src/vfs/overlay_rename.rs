//! `rename` and `renameat2` on the overlay, and the [`Vfs`] entry points that route them.
//!
//! A rename that replaces a regular file someone has open keeps the replaced inode under
//! `/.unlinked/<ino>`, as `unlink` of an open file does, so its descriptions keep reading and
//! writing it rather than the file that took its name.
//!
//! `RENAME_NOREPLACE` and `RENAME_EXCHANGE` are decided and done under the kernel lock, so no
//! other syscall sees the destination between the check and the move.

#![forbid(unsafe_code)]

use wasmos_abi::Errno;

use super::super::path::rebase_path;
use super::super::{Vfs, is_ro_synth_path};
use super::{OverlayTmpFs, VfsNode};

/// What `renameat2` does with an existing destination.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RenameMode {
    /// Plain `rename`: replace it.
    #[default]
    Replace,
    /// `RENAME_NOREPLACE`: fail with `EEXIST`.
    NoReplace,
    /// `RENAME_EXCHANGE`: swap the two names; both must exist.
    Exchange,
}

/// Whether `path` lies strictly under `dir`.
fn is_strictly_under(path: &str, dir: &str) -> bool {
    path != dir && rebase_path(path, dir, "/").is_some()
}

/// What a `rename` did, for retargeting open descriptions.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Renamed {
    /// Whether any name moved: `false` when old and new already named the same file.
    pub moved: bool,
    /// Where the replaced file was kept (`keep_target`), for descriptions of the new name.
    pub hidden: Option<String>,
}

impl OverlayTmpFs {
    pub fn rename(&mut self, old_norm: &str, new_norm: &str) -> Result<(), Errno> {
        self.rename_keeping(old_norm, new_norm, false).map(|_| ())
    }

    /// `rename(old_norm, new_norm)`; with `keep_target`, a regular file it replaces is kept
    /// under `/.unlinked/<ino>` until [`OverlayTmpFs::purge_unlinked`].
    pub fn rename_keeping(
        &mut self,
        old_norm: &str,
        new_norm: &str,
        keep_target: bool,
    ) -> Result<Renamed, Errno> {
        self.require_parent_dir(new_norm, Errno::Einval, Errno::Enoent)?;
        let old_ino = *self.paths.get(old_norm).ok_or(Errno::Enoent)?;
        if self.paths.get(new_norm) == Some(&old_ino) {
            return Ok(Renamed::default());
        }
        let is_dir = matches!(self.inodes.get(&old_ino).map(|e| &e.node), Some(VfsNode::Dir { .. }));
        if is_dir && new_norm.starts_with(&format!("{old_norm}/")) {
            return Err(Errno::Einval);
        }
        self.paths.remove(old_norm);
        let mut hidden = None;
        if let Some(replaced_ino) = self.paths.insert(new_norm.to_string(), old_ino) {
            let is_file = matches!(
                self.inodes.get(&replaced_ino).map(|e| &e.node),
                Some(VfsNode::File { .. })
            );
            if keep_target && is_file {
                let kept = format!("/.unlinked/{replaced_ino}");
                self.paths.insert(kept.clone(), replaced_ino);
                hidden = Some(kept);
            }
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
        Ok(Renamed { moved: true, hidden })
    }

    /// `renameat2(old_norm, new_norm, RENAME_EXCHANGE)`: the two names, and the trees under
    /// them, trade places. Neither may lie under the other (`EINVAL`).
    pub fn exchange(&mut self, old_norm: &str, new_norm: &str) -> Result<Renamed, Errno> {
        let old_ino = *self.paths.get(old_norm).ok_or(Errno::Enoent)?;
        let new_ino = *self.paths.get(new_norm).ok_or(Errno::Enoent)?;
        if old_ino == new_ino {
            return Ok(Renamed::default());
        }
        if is_strictly_under(new_norm, old_norm) || is_strictly_under(old_norm, new_norm) {
            return Err(Errno::Einval);
        }
        let moved: Vec<(String, String)> = self
            .paths
            .keys()
            .filter_map(|k| {
                rebase_path(k, old_norm, new_norm)
                    .or_else(|| rebase_path(k, new_norm, old_norm))
                    .map(|to| (k.clone(), to))
            })
            .collect();
        let entries: Vec<(String, u64)> =
            moved.into_iter().filter_map(|(k, to)| self.paths.remove(&k).map(|ino| (to, ino))).collect();
        self.paths.extend(entries);
        Ok(Renamed { moved: true, hidden: None })
    }
}

impl Vfs {
    /// `rename(old_norm, new_norm)` across the filesystems; `keep_target` keeps a replaced
    /// overlay file for its open descriptions (see [`OverlayTmpFs::rename_keeping`]).
    pub fn rename_keeping_open(
        &mut self,
        old_norm: &str,
        new_norm: &str,
        keep_target: bool,
    ) -> Result<Renamed, Errno> {
        self.rename_mode(old_norm, new_norm, RenameMode::Replace, keep_target)
    }

    /// `renameat2(old_norm, new_norm, mode)` across the filesystems. `keep_target` applies to
    /// [`RenameMode::Replace`] only: the other modes never drop a file. `/proc`, `/sys`, `/dev`
    /// nodes (`/dev/pts` included) and mount points cannot be renamed (`EPERM`); a rename between
    /// a bind mount and the overlay is `EXDEV`.
    pub fn rename_mode(
        &mut self,
        old_norm: &str,
        new_norm: &str,
        mode: RenameMode,
        keep_target: bool,
    ) -> Result<Renamed, Errno> {
        if old_norm == "/"
            || new_norm == "/"
            || is_ro_synth_path(old_norm)
            || is_ro_synth_path(new_norm)
            || self.binds.is_mount_or_ancestor(old_norm)
            || self.binds.is_mount_or_ancestor(new_norm)
        {
            return Err(Errno::Eperm);
        }
        if old_norm == new_norm && mode == RenameMode::Replace {
            return Ok(Renamed::default());
        }
        match (self.binds.matches(old_norm), self.binds.matches(new_norm)) {
            (true, true) => {
                let open = std::collections::BTreeSet::new();
                self.binds.rename_with_mode(old_norm, new_norm, mode, &open)?;
                return Ok(Renamed { moved: old_norm != new_norm, hidden: None });
            }
            (true, false) | (false, true) => return Err(Errno::Exdev),
            (false, false) => {}
        }
        if self.is_dev_node(old_norm) || self.is_dev_node(new_norm) {
            return Err(Errno::Eperm);
        }
        match mode {
            RenameMode::Replace => self.overlay.rename_keeping(old_norm, new_norm, keep_target),
            RenameMode::NoReplace => {
                if !self.overlay.contains(old_norm) {
                    return Err(Errno::Enoent);
                }
                if self.overlay.contains(new_norm) {
                    return Err(Errno::Eexist);
                }
                self.overlay.rename_keeping(old_norm, new_norm, false)
            }
            RenameMode::Exchange => self.overlay.exchange(old_norm, new_norm),
        }
    }
}
