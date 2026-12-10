//! Permission bits on host bind mounts: what the host may be given ([`host_mode`]), `chmod`
//! (`chmod_path`), and the existence check `utimensat` makes (`touch_path`).
//!
//! The guest is root, but a bind-mounted host file belongs to the user running wasmos. A
//! setuid file made there would let any other host user run as that user, and a setgid file
//! as that user's group, so the host never gets `S_ISUID`, nor `S_ISGID` on anything but a
//! directory; they are dropped silently, as a `nosuid` mount would. A directory keeps
//! `S_ISGID` and `S_ISVTX`, which grant nothing.

#![forbid(unsafe_code)]

use wasmos_abi::Errno;

use super::BindTable;
use crate::vfs::host_fs::HostNode;

const S_ISUID: u32 = 0o4000;
const S_ISGID: u32 = 0o2000;

/// The permission bits a guest's `mode` gives a host file: `mode & 0o7777` without `S_ISUID`,
/// and without `S_ISGID` unless the file is a directory.
#[must_use]
pub const fn host_mode(mode: u32, is_dir: bool) -> u32 {
    let bits = mode & 0o7777 & !S_ISUID;
    if is_dir { bits } else { bits & !S_ISGID }
}

impl BindTable {
    /// `chmod` and `fchmodat` on a bind path: sets the host file's permission bits to
    /// [`host_mode`] of `mode`. A symlink named with `follow` false is `EOPNOTSUPP`, as
    /// Linux answers `fchmodat2(AT_SYMLINK_NOFOLLOW)`; a read-only bind is `EROFS` first. The
    /// directories made up above a mount point have no host file and keep their mode.
    pub fn chmod_path(&self, norm_path: &str, mode: u32, follow: bool) -> Result<(), Errno> {
        let _ns = self.ns_read_for(norm_path);
        let b = if follow {
            self.resolve_following_inner(norm_path)?
        } else {
            self.resolve_nofollow_inner(norm_path)?
        }
        .ok_or(Errno::Enoent)?;
        if b.read_only {
            return Err(Errno::Erofs);
        }
        if b.synthetic_dir {
            return Ok(());
        }
        let meta = b.metadata()?;
        if meta.is_symlink() {
            return Err(Errno::Eopnotsupp);
        }
        let dir = b.dir.as_ref().ok_or(Errno::Enoent)?;
        let bits = host_mode(mode, meta.is_dir());
        if b.name.is_empty() { dir.set_mode(bits) } else { dir.set_mode_of(&b.name, bits) }
    }

    /// `fchmod`: [`Self::chmod_path`] on the host object a description holds.
    pub fn chmod_node(node: &HostNode, mode: u32) -> Result<(), Errno> {
        node.set_mode(host_mode(mode, matches!(node, HostNode::Dir(_))))
    }

    /// What `utimensat` does on a bind path: checks that it exists and may be written. Host
    /// times are not set.
    pub fn touch_path(&self, norm_path: &str, follow: bool) -> Result<(), Errno> {
        let _ns = self.ns_read_for(norm_path);
        let b = if follow {
            self.resolve_following_inner(norm_path)?
        } else {
            self.resolve_nofollow_inner(norm_path)?
        }
        .ok_or(Errno::Enoent)?;
        if b.read_only {
            return Err(Errno::Erofs);
        }
        if b.synthetic_dir {
            return Ok(());
        }
        b.metadata().map(|_| ())
    }
}

#[cfg(test)]
#[path = "bind_mode_tests.rs"]
mod tests;
