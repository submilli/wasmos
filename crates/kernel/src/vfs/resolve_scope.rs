//! Path segments and the `openat2` `RESOLVE_*` rules they carry through the walk.
//!
//! The rules ride on each [`PathSeg`], as a host symlink's ceiling does, so they survive every
//! hop between the in-memory walk (`plan.rs`) and the host one (`bind_walk.rs`), and a
//! symlink's expansion inherits them from the segment that named it.

#![forbid(unsafe_code)]

use std::sync::Arc;

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    RESOLVE_BENEATH, RESOLVE_IN_ROOT, RESOLVE_NO_MAGICLINKS, RESOLVE_NO_SYMLINKS, RESOLVE_NO_XDEV,
};

use super::Vfs;
use super::async_op::PathPlan;
use super::dev_proc::{ProcFs, ProcNode, ProcView};
use super::path::is_within_ceiling;

/// What an `openat2` walk may do, and the directory `RESOLVE_BENEATH` / `RESOLVE_IN_ROOT` keep
/// it in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolveScope {
    pub root: String,
    pub flags: u64,
}

impl ResolveScope {
    fn has(&self, flag: u64) -> bool {
        self.flags & flag != 0
    }

    fn scoped(&self) -> bool {
        self.has(RESOLVE_BENEATH | RESOLVE_IN_ROOT)
    }
}

/// Single path traversal segment paired with an optional host-symlink sandbox ceiling
/// (`Some("/mnt")` when expanded from a host symlink inside `/mnt`, enforcing `X-02`) and the
/// `openat2` rules of the walk it belongs to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathSeg {
    pub seg: String,
    pub ceiling: Option<String>,
    pub scope: Option<Arc<ResolveScope>>,
}

impl PathSeg {
    #[must_use]
    pub fn plain(seg: impl Into<String>) -> Self {
        Self { seg: seg.into(), ceiling: None, scope: None }
    }
}

/// `..` from `cur`: `Ok(true)` when it stays put (`RESOLVE_IN_ROOT` at its root), `EXDEV` when
/// `RESOLVE_BENEATH` forbids it, `Ok(false)` to ascend as usual.
pub(super) fn parent_stays(scope: Option<&ResolveScope>, cur: &str) -> Result<bool, Errno> {
    let Some(s) = scope.filter(|s| s.scoped()) else {
        return Ok(false);
    };
    if cur != s.root && is_within_ceiling(cur, Some(&s.root)) {
        return Ok(false);
    }
    if s.has(RESOLVE_IN_ROOT) { Ok(true) } else { Err(Errno::Exdev) }
}

/// Following a symbolic link (`magic` for a `/proc` link to an open file).
pub(super) fn check_follow(scope: Option<&ResolveScope>, magic: bool) -> Result<(), Errno> {
    let Some(s) = scope else {
        return Ok(());
    };
    if s.has(RESOLVE_NO_SYMLINKS) || (magic && s.has(RESOLVE_NO_MAGICLINKS)) {
        return Err(Errno::Eloop);
    }
    if magic && (s.has(RESOLVE_NO_XDEV) || s.scoped()) {
        return Err(Errno::Exdev);
    }
    Ok(())
}

/// Where a walk restarts at an absolute symlink target: `RESOLVE_IN_ROOT`'s root, `EXDEV` under
/// `RESOLVE_BENEATH`, `None` for `/`.
pub(super) fn absolute_root(scope: Option<&ResolveScope>) -> Result<Option<&str>, Errno> {
    match scope {
        Some(s) if s.has(RESOLVE_BENEATH) => Err(Errno::Exdev),
        Some(s) if s.has(RESOLVE_IN_ROOT) => Ok(Some(s.root.as_str())),
        _ => Ok(None),
    }
}

/// A step that leaves one mount for another.
pub(super) fn check_crossing(scope: Option<&ResolveScope>, crosses: bool) -> Result<(), Errno> {
    if crosses && scope.is_some_and(|s| s.has(RESOLVE_NO_XDEV)) {
        return Err(Errno::Exdev);
    }
    Ok(())
}

/// Whether `norm_path` is one of `/proc`'s links to an open file: `<pid>/{exe,cwd,root,fd/<n>}`,
/// also under `task/<tid>/`.
fn is_magic_link(norm_path: &str, view: &ProcView) -> bool {
    let Some(rest) = norm_path.strip_prefix("/proc/") else {
        return false;
    };
    let mut parts: Vec<&str> = rest.split('/').collect();
    if parts.get(1) == Some(&"task") && parts.len() > 3 {
        parts.drain(1..3);
    }
    let shape = match parts.as_slice() {
        [pid, "exe" | "cwd" | "root"] => pid.parse::<i32>().is_ok(),
        [pid, "fd", fd] => pid.parse::<i32>().is_ok() && fd.parse::<i32>().is_ok(),
        _ => false,
    };
    shape && matches!(ProcFs::lookup(norm_path, view), Ok(ProcNode::Symlink(_)))
}

impl Vfs {
    /// `check_follow` for the in-memory node `next`, when it is a link the walk would follow.
    pub(super) fn check_follow_local(&self, scope: Option<&ResolveScope>, next: &str, view: &ProcView) -> Result<(), Errno> {
        if scope.is_none() {
            return Ok(());
        }
        let magic = is_magic_link(next, view);
        if magic || self.read_symlink_raw(next, view).is_some() {
            return check_follow(scope, magic);
        }
        Ok(())
    }

    /// `check_crossing` between two in-memory paths, by their mounts in the mount table.
    pub(super) fn check_crossing_local(&self, scope: Option<&ResolveScope>, from: &str, to: &str) -> Result<(), Errno> {
        if scope.is_some_and(|s| s.has(RESOLVE_NO_XDEV)) {
            return check_crossing(scope, self.mount_id_of(from) != self.mount_id_of(to));
        }
        Ok(())
    }

    /// Plans an `openat2` walk of `raw_path` from `base_dir` (the directory descriptor's path,
    /// which is also the root of `RESOLVE_BENEATH` and `RESOLVE_IN_ROOT`). The walk starts at
    /// `base_dir` itself: its own components were resolved when it was opened.
    pub fn plan_resolve_scoped(
        &self,
        base_dir: &str,
        raw_path: &str,
        follow_last: bool,
        proc_view: &ProcView,
        flags: u64,
    ) -> Result<PathPlan, Errno> {
        if raw_path.is_empty() {
            return Err(Errno::Enoent);
        }
        let scope = Arc::new(ResolveScope { root: base_dir.to_string(), flags });
        let start = if raw_path.starts_with('/') {
            absolute_root(Some(&scope))?.unwrap_or("/").to_string()
        } else {
            base_dir.to_string()
        };
        let segs: Vec<PathSeg> = raw_path
            .split('/')
            .filter(|s| !s.is_empty())
            .map(|s| PathSeg { seg: s.to_string(), ceiling: None, scope: Some(Arc::clone(&scope)) })
            .collect();
        self.plan_walk_segments(&start, &segs, follow_last, proc_view, 0)
    }
}
