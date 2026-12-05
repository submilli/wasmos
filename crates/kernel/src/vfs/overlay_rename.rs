//! `rename` on the overlay, and the [`Vfs`] entry point that routes it.
//!
//! A rename that replaces a regular file someone has open keeps the replaced inode under
//! `/.unlinked/<ino>`, as `unlink` of an open file does, so its descriptions keep reading and
//! writing it rather than the file that took its name.

#![forbid(unsafe_code)]

use wasmos_abi::Errno;

use super::super::{DevFs, Vfs, is_ro_synth_path};
use super::{OverlayTmpFs, VfsNode};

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
        if old_norm == "/"
            || new_norm == "/"
            || is_ro_synth_path(old_norm)
            || is_ro_synth_path(new_norm)
            || self.binds.is_mount_or_ancestor(old_norm)
            || self.binds.is_mount_or_ancestor(new_norm)
        {
            return Err(Errno::Eperm);
        }
        if old_norm == new_norm {
            return Ok(Renamed::default());
        }
        match (self.binds.matches(old_norm), self.binds.matches(new_norm)) {
            (true, true) => {
                self.binds.rename_paths(old_norm, new_norm)?;
                return Ok(Renamed { moved: true, hidden: None });
            }
            (true, false) | (false, true) => return Err(Errno::Exdev),
            (false, false) => {}
        }
        if DevFs::is_builtin(old_norm) || DevFs::is_builtin(new_norm) {
            return Err(Errno::Eperm);
        }
        self.overlay.rename_keeping(old_norm, new_norm, keep_target)
    }
}
