//! Where inotify events come from: the kernel's own VFS operations, reported by the syscall
//! paths through the few calls here (`docs/arch.md` §12.5). Each does nothing while no watch
//! exists. An event is matched to watches by the object it is about (its overlay inode, or
//! the path of a bind-mounted file) and by that object's parent directory, which gets the
//! child's name. Changes host processes make behind a bind mount produce no events.

#![forbid(unsafe_code)]

use wasmos_abi::Errno;
use wasmos_abi::linux::{EPOLLRDNORM, O_NOATIME, POLLIN};
use wasmos_abi::wire::inotify::{
    IN_ACCESS, IN_ATTRIB, IN_CREATE, IN_DELETE, IN_DELETE_SELF, IN_ISDIR, IN_MODIFY, IN_MOVE_SELF,
    IN_MOVED_FROM, IN_MOVED_TO,
};

use crate::event::WaitQueue;
use crate::fd::VfsFileTarget;
use crate::state::KernelState;
use crate::vfs::{DentryId, Ino, ProcView, split_parent};

/// What a path operation did to the object at its path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FsChange {
    Create { dir: bool },
    Delete { dir: bool },
    Modify,
    Attrib,
}

/// An object an event is about: the path it is reached by, its overlay inode if it has one,
/// whether it is a directory, and its link count.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Subject {
    path: String,
    local: Option<u64>,
    is_dir: bool,
    nlink: u32,
}

impl Subject {
    fn at(&self, path: &str) -> Self {
        Self { path: path.to_string(), ..self.clone() }
    }
}

/// Which watches an event goes to: the parent directory's (with the name), the object's own,
/// or both.
#[derive(Clone, Copy, PartialEq, Eq)]
enum To {
    Parent,
    Itself,
    Both,
}

impl KernelState {
    fn fsn_subject(&self, path: &str) -> Subject {
        match self.vfs.local_inode(path) {
            Some((ino, is_dir, nlink)) => Subject { path: path.to_string(), local: Some(ino), is_dir, nlink },
            None => Subject { path: path.to_string(), local: None, is_dir: self.inotify.path_is_dir(path), nlink: 1 },
        }
    }

    /// The object at `path` before an operation that may remove it, for [`Self::fsn_changed`]
    /// or [`Self::fsn_renamed`] afterwards. `None` when no watch exists, or when nothing is at
    /// `path` on the overlay.
    #[must_use]
    pub fn fsn_capture(&self, path: &str) -> Option<Subject> {
        if !self.inotify.has_watches() {
            return None;
        }
        let s = self.fsn_subject(path);
        (s.local.is_some() || self.vfs.is_bind_path(path)).then_some(s)
    }

    fn fsn_deliver(&mut self, s: &Subject, event: u32, cookie: u32, to: To) {
        let mask = event | if s.is_dir { IN_ISDIR } else { 0 };
        let mut woken = Vec::new();
        if to != To::Itself {
            if let Some((parent, name)) = split_parent(&s.path) {
                let plocal = self.vfs.local_inode(parent).map(|(ino, _, _)| ino);
                woken.extend(self.inotify.dispatch((parent, plocal), (mask, cookie, name), &self.budget));
            }
        }
        if to != To::Parent {
            woken.extend(self.inotify.dispatch((&s.path, s.local), (mask, cookie, ""), &self.budget));
        }
        self.fsn_wake(woken);
    }

    fn fsn_wake(&mut self, woken: Vec<WaitQueue>) {
        for wq in woken {
            let _ = self.notify_wq(&wq, POLLIN | EPOLLRDNORM);
        }
    }

    /// The object at `path` is gone (`pre` is what was there): its own watches get
    /// `IN_DELETE_SELF` and `IN_IGNORED` and go.
    fn fsn_gone(&mut self, s: &Subject) {
        self.fsn_deliver(s, IN_DELETE_SELF, 0, To::Itself);
        let woken = self.inotify.drop_watches((&s.path, s.local), &self.budget);
        self.fsn_wake(woken);
    }

    /// `change` happened to the object at `path`; `pre` is what [`Self::fsn_capture`] found
    /// there before a deletion.
    pub fn fsn_changed(&mut self, path: &str, change: FsChange, pre: Option<Subject>) {
        if !self.inotify.has_watches() {
            return;
        }
        match change {
            FsChange::Create { dir } => {
                let mut s = self.fsn_subject(path);
                s.is_dir |= dir;
                self.fsn_deliver(&s, IN_CREATE, 0, To::Parent);
            }
            FsChange::Modify => self.fsn_event(path, IN_MODIFY),
            FsChange::Attrib => self.fsn_event(path, IN_ATTRIB),
            FsChange::Delete { dir } => {
                let mut s = pre.map_or_else(|| self.fsn_subject(path), |p| p.at(path));
                s.is_dir |= dir;
                if !s.is_dir {
                    self.fsn_deliver(&s, IN_ATTRIB, 0, To::Itself);
                }
                self.fsn_deliver(&s, IN_DELETE, 0, To::Parent);
                if s.is_dir || s.nlink <= 1 {
                    self.fsn_gone(&s);
                }
            }
        }
    }

    /// `event` (`IN_ACCESS`, `IN_MODIFY`, `IN_ATTRIB`, `IN_OPEN`, `IN_CLOSE_*`) on the file at
    /// `path`, for its watches and its directory's.
    pub fn fsn_event(&mut self, path: &str, event: u32) {
        if !self.inotify.has_watches() {
            return;
        }
        let s = self.fsn_subject(path);
        self.fsn_deliver(&s, event, 0, To::Both);
    }

    /// `event` on overlay `ino` (opened via `dentry`), delivering to watches on `ino` itself and
    /// to watches on `dentry`'s live parent directory if `dentry` is still linked.
    pub fn fsn_inode_event(&mut self, ino: Ino, dentry: DentryId, event: u32) {
        if !self.inotify.has_watches() {
            return;
        }
        let Some((_, is_dir, _)) = self.vfs.inode_summary(ino) else {
            return;
        };
        let mask = event | if is_dir { IN_ISDIR } else { 0 };
        let mut woken = Vec::new();
        if let Some((parent_ino, name)) = self.vfs.dentry_live_parent(dentry) {
            woken.extend(
                self.inotify
                    .dispatch(("", Some(parent_ino)), (mask, 0, &name), &self.budget),
            );
        }
        woken.extend(
            self.inotify
                .dispatch(("", Some(ino)), (mask, 0, ""), &self.budget),
        );
        self.fsn_wake(woken);
    }

    /// Reads overlay `ino` (opened via `dentry`) at `offset`, updating `atime` when `update_atime`
    /// is set and reporting `IN_ACCESS` when a byte was read.
    pub fn read_inode_at(
        &mut self,
        ino: Ino,
        dentry: DentryId,
        offset: u64,
        max_len: usize,
        update_atime: bool,
    ) -> Result<Vec<u8>, Errno> {
        let bytes = self.vfs.read_inode_at(ino, offset, max_len, update_atime)?;
        if !bytes.is_empty() {
            self.fsn_inode_event(ino, dentry, IN_ACCESS);
        }
        Ok(bytes)
    }

    /// Reads non-bind `target` at `offset`, updating `atime` on overlay inodes unless `O_NOATIME`
    /// is set in `status_flags` and reporting `IN_ACCESS` when a byte was read.
    pub fn read_target_at(
        &mut self,
        target: &VfsFileTarget,
        offset: u64,
        max_len: usize,
        status_flags: i32,
    ) -> Result<Vec<u8>, Errno> {
        let update_atime = (status_flags & O_NOATIME) == 0;
        match target {
            VfsFileTarget::Inode { ino, dentry } => {
                self.read_inode_at(*ino, *dentry, offset, max_len, update_atime)
            }
            VfsFileTarget::Path(path) => {
                let view = self.build_proc_view();
                self.read_file_at(path, offset, max_len, &view)
            }
        }
    }

    /// Reads the file at `path` (not on a bind mount) at `offset`, reporting `IN_ACCESS` when a
    /// byte was read.
    pub fn read_file_at(&mut self, path: &str, offset: u64, max_len: usize, view: &ProcView) -> Result<Vec<u8>, Errno> {
        let bytes = self.vfs.read_at(path, offset, max_len, view)?;
        if !bytes.is_empty() {
            self.fsn_event(path, IN_ACCESS);
        }
        Ok(bytes)
    }

    /// `link(old, new)`: the inode's link count changed, and its new directory has a name more.
    pub fn fsn_linked(&mut self, old: &str, new: &str) {
        if !self.inotify.has_watches() {
            return;
        }
        let s = self.fsn_subject(new);
        self.fsn_deliver(&s.at(old), IN_ATTRIB, 0, To::Itself);
        self.fsn_deliver(&s, IN_CREATE, 0, To::Parent);
    }

    /// `rename(old, new)` happened. `replaced` is what [`Self::fsn_capture`] found at `new`
    /// before; `dir` says the moved object is a directory where the hooks cannot see it.
    pub fn fsn_renamed(&mut self, (old, new): (&str, &str), exchange: bool, replaced: Option<Subject>, dir: bool) {
        if !self.inotify.has_watches() || old == new {
            return;
        }
        // Off the overlay only a watch knows a directory, and the watches have not moved yet.
        let mut moved = self.fsn_subject(new);
        if moved.local.is_none() {
            moved.is_dir = dir || self.inotify.path_is_dir(old);
        }
        if replaced.as_ref().is_some_and(|r| r.local.is_some() && r.local == moved.local) {
            return;
        }
        let from = moved.at(old);
        self.fsn_move(&from, &moved);
        if exchange {
            let mut other = self.fsn_subject(old);
            if other.local.is_none() {
                other.is_dir = self.inotify.path_is_dir(new);
            }
            self.fsn_move(&other.at(new), &other);
            self.fsn_deliver(&from, IN_MOVE_SELF, 0, To::Itself);
            self.fsn_deliver(&other.at(new), IN_MOVE_SELF, 0, To::Itself);
            self.inotify.swap(old, new);
            return;
        }
        let replaced = replaced.or_else(|| {
            self.vfs.is_bind_path(new).then(|| Subject { local: None, is_dir: self.inotify.path_is_dir(new), nlink: 1, ..moved.clone() })
        });
        if let Some(r) = replaced.as_ref() {
            self.fsn_deliver(&r.at(new), IN_ATTRIB, 0, To::Itself);
        }
        self.fsn_deliver(&from, IN_MOVE_SELF, 0, To::Itself);
        if let Some(r) = replaced.filter(|r| r.is_dir || r.nlink <= 1) {
            self.fsn_gone(&r.at(new));
        }
        self.inotify.rebase(old, new);
    }

    /// `IN_MOVED_FROM` in the old directory and `IN_MOVED_TO` in the new, with one cookie.
    fn fsn_move(&mut self, from: &Subject, to: &Subject) {
        let cookie = self.inotify.next_cookie();
        self.fsn_deliver(from, IN_MOVED_FROM, cookie, To::Parent);
        self.fsn_deliver(to, IN_MOVED_TO, cookie, To::Parent);
    }
}
