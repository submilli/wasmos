//! Mount-boundary-aware path traversal across host bind mounts (`BindTable::resolve_plan`).
//!
//! The walk holds the directories it has passed through, from the mount root down, as open
//! [`HostDir`]s. Each component is looked up by name in the directory at the top of that
//! stack, and `..` pops it, so the walk cannot leave the tree under the root whatever the
//! host's symlinks say and whoever renames directories under it: a host symlink is never
//! followed by the host, only read and walked here, as a guest path (`docs/arch.md` §12.5).
//! A path that leaves the mount by `..` or by a nested mount point goes back to the
//! in-memory walker (`Vfs::plan_walk_segments`) or on into the other mount.

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::sync::Arc;

use wasmos_abi::Errno;

use super::async_op::{BindPathPlan, BindWalkResult, PathSeg};
use super::bind::{BindMount, BindRoot, BindTable, ResolvedBind};
use super::host_fs::HostDir;
use super::path::{MAX_SYMLINKS, can_ascend_parent, join_clean, tighten_ceiling};
use super::resolve_scope::{ResolveScope, absolute_root, check_crossing, check_follow, parent_stays};

pub(super) enum WalkOutcome {
    InBind(ResolvedBind, usize),
    Escaped {
        cur: String,
        remaining: Vec<PathSeg>,
        follow_last: bool,
        symlinks_used: usize,
    },
}

/// Puts the components of a host symlink's target in front of `segs`. An absolute target is
/// refused (`EACCES`) unless `ceiling` is `None`: the walk then restarts at an `openat2` root.
fn prepend_host_symlink(
    target: &str,
    ceiling: Option<String>,
    scope: Option<&Arc<ResolveScope>>,
    segs: &mut VecDeque<PathSeg>,
) -> Result<(), Errno> {
    if target.starts_with('/') && ceiling.is_some() {
        return Err(Errno::Eacces);
    }
    for part in target.rsplit('/').filter(|s| !s.is_empty()) {
        segs.push_front(PathSeg {
            seg: part.to_string(),
            ceiling: ceiling.clone(),
            scope: scope.cloned(),
        });
    }
    Ok(())
}

/// The walk left the mount at `cur`, with `first` and then `segs` still to go.
fn escaped(
    cur: String,
    first: Option<PathSeg>,
    segs: VecDeque<PathSeg>,
    follow_last: bool,
    symlinks_used: usize,
) -> WalkOutcome {
    let remaining = first.into_iter().chain(segs).collect();
    WalkOutcome::Escaped { cur, remaining, follow_last, symlinks_used }
}

/// Where a walk is inside one mount.
struct Cursor {
    mount_idx: usize,
    prefix: String,
    read_only: bool,
    /// A mount of one file: the directory that holds it and its name there.
    file_root: Option<(Arc<dyn HostDir>, String)>,
    /// The directories from the mount root down to the current one. `None` is a directory
    /// made up above a nested mount point, which the host does not have.
    dirs: Vec<Option<Arc<dyn HostDir>>>,
    /// `names[i]` is the name of `dirs[i + 1]` in `dirs[i]`.
    names: Vec<String>,
    /// The last component, when the walk ended on an entry it did not enter.
    leaf: Option<String>,
    leaf_is_symlink: bool,
}

impl Cursor {
    fn at_root(mount_idx: usize, bind: &BindMount) -> Self {
        let (file_root, dirs) = match &bind.root {
            BindRoot::Dir(dir) => (None, vec![Some(Arc::clone(dir))]),
            BindRoot::File { dir, name } => (Some((Arc::clone(dir), name.clone())), Vec::new()),
        };
        Self {
            mount_idx,
            prefix: bind.guest_prefix.clone(),
            read_only: bind.read_only,
            file_root,
            dirs,
            names: Vec::new(),
            leaf: None,
            leaf_is_symlink: false,
        }
    }

    fn depth(&self) -> usize {
        self.names.len()
    }

    /// The directory the walk is in, if the host has it.
    fn top(&self) -> Option<&Arc<dyn HostDir>> {
        self.dirs.last().and_then(Option::as_ref)
    }

    fn enter(&mut self, name: String, dir: Option<Arc<dyn HostDir>>) {
        self.names.push(name);
        self.dirs.push(dir);
    }

    fn resolved(self, guest_path: String) -> ResolvedBind {
        let base = ResolvedBind {
            mount_idx: self.mount_idx,
            dir: None,
            name: String::new(),
            opened: None,
            guest_path,
            read_only: self.read_only,
            is_mount_root: self.names.is_empty() && self.leaf.is_none(),
            final_is_symlink: self.leaf_is_symlink,
            synthetic_dir: false,
        };
        if let Some(name) = self.leaf {
            let dir = self.dirs.last().cloned().flatten();
            return ResolvedBind { dir, name, ..base };
        }
        if let Some((dir, name)) = self.file_root {
            return ResolvedBind { dir: Some(dir), name, ..base };
        }
        let mut dirs = self.dirs;
        let Some(top) = dirs.pop().flatten() else {
            return ResolvedBind { synthetic_dir: true, ..base };
        };
        match (dirs.pop(), self.names.last()) {
            (Some(parent), Some(name)) => {
                ResolvedBind { dir: parent, name: name.clone(), opened: Some(top), ..base }
            }
            _ => ResolvedBind { dir: Some(Arc::clone(&top)), opened: Some(top), ..base },
        }
    }
}

impl BindTable {
    pub(super) fn walk_bind_inner(
        &self,
        start_path: &str,
        remaining: &[PathSeg],
        follow_last: bool,
        must_be_dir: bool,
        init_symlinks: usize,
    ) -> Result<WalkOutcome, Errno> {
        let Some((mount_idx, bind, init_rel)) = self.match_mount(start_path) else {
            return Ok(WalkOutcome::Escaped {
                cur: start_path.to_string(),
                remaining: remaining.to_vec(),
                follow_last,
                symlinks_used: init_symlinks,
            });
        };
        let mut symlinks = init_symlinks;
        if symlinks > MAX_SYMLINKS {
            return Err(Errno::Eloop);
        }
        let mut cur = Cursor::at_root(mount_idx, bind);
        let mut cur_guest = cur.prefix.clone();

        let mut segs: VecDeque<PathSeg> =
            init_rel.split('/').filter(|s| !s.is_empty()).map(PathSeg::plain).collect();
        segs.extend(remaining.iter().cloned());

        if (!segs.is_empty() || must_be_dir) && cur.file_root.is_some() {
            return Err(Errno::Enotdir);
        }

        while let Some(pseg) = segs.pop_front() {
            let is_last = segs.is_empty();
            let PathSeg { seg, ceiling: seg_ceiling, scope: seg_scope } = pseg;
            let scope = seg_scope.as_deref();
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                if parent_stays(scope, &cur_guest)? {
                    continue;
                }
                let parent_guest = can_ascend_parent(&cur_guest, seg_ceiling.as_deref())?;
                if cur.depth() == 0 {
                    check_crossing(scope, true)?;
                    return Ok(escaped(parent_guest, None, segs, follow_last, symlinks));
                }
                cur.names.pop();
                cur.dirs.pop();
                cur_guest = parent_guest;
                continue;
            }

            if seg.contains('/') || seg.contains('\0') {
                return Err(Errno::Einval);
            }
            let next_guest = join_clean(&cur_guest, &seg);
            match self.match_mount(&next_guest) {
                Some((other_idx, other_bind, "")) if other_idx != cur.mount_idx => {
                    check_crossing(scope, true)?;
                    cur = Cursor::at_root(other_idx, other_bind);
                    if (!is_last || must_be_dir) && cur.file_root.is_some() {
                        return Err(Errno::Enotdir);
                    }
                    cur_guest = next_guest;
                    continue;
                }
                Some((other_idx, _, _)) if other_idx == cur.mount_idx => {}
                _ => {
                    let first = PathSeg { seg, ceiling: seg_ceiling, scope: seg_scope };
                    return Ok(escaped(cur_guest, Some(first), segs, follow_last, symlinks));
                }
            }

            let made_up = self.is_strict_mount_ancestor(&next_guest);
            let Some(dir) = cur.top().cloned() else {
                // Under a directory the host does not have, only more of them exist.
                if made_up {
                    cur.enter(seg, None);
                } else if is_last && !must_be_dir {
                    cur.leaf = Some(seg);
                } else {
                    return Err(Errno::Enoent);
                }
                cur_guest = next_guest;
                continue;
            };
            let enter = !is_last || must_be_dir;
            // A directory is entered without asking what it is first; anything else is
            // looked at, to tell a symlink from a file.
            let entered = if enter {
                match dir.open_dir(&seg) {
                    Ok(sub) => Some(sub),
                    Err(Errno::Enotdir) => None,
                    Err(Errno::Enoent) if made_up => {
                        cur.enter(seg, None);
                        cur_guest = next_guest;
                        continue;
                    }
                    Err(e) => return Err(e),
                }
            } else {
                None
            };
            if let Some(sub) = entered {
                cur.enter(seg, Some(sub));
                cur_guest = next_guest;
                continue;
            }
            match dir.lookup(&seg) {
                Ok(meta) if meta.is_symlink() => {
                    if !(enter || follow_last) {
                        cur.leaf = Some(seg);
                        cur.leaf_is_symlink = true;
                        cur_guest = next_guest;
                        continue;
                    }
                    symlinks = symlinks.saturating_add(1);
                    if symlinks > MAX_SYMLINKS {
                        return Err(Errno::Eloop);
                    }
                    check_follow(scope, false)?;
                    let target = dir.readlink(&seg)?;
                    if target.starts_with('/') {
                        if let Some(root) = absolute_root(scope)? {
                            // `RESOLVE_IN_ROOT`: the target names a path under the root.
                            prepend_host_symlink(&target, None, seg_scope.as_ref(), &mut segs)?;
                            return Ok(escaped(root.to_string(), None, segs, follow_last, symlinks));
                        }
                    }
                    let link_ceiling = tighten_ceiling(seg_ceiling.as_deref(), &cur.prefix);
                    prepend_host_symlink(&target, Some(link_ceiling), seg_scope.as_ref(), &mut segs)?;
                }
                Ok(_) if enter => return Err(Errno::Enotdir),
                Ok(_) => {
                    cur.leaf = Some(seg);
                    cur_guest = next_guest;
                }
                Err(Errno::Enoent) if made_up => {
                    cur.enter(seg, None);
                    cur_guest = next_guest;
                }
                Err(Errno::Enoent) if !enter => {
                    cur.leaf = Some(seg);
                    cur_guest = next_guest;
                }
                Err(e) => return Err(e),
            }
        }

        if !self.matches(&cur_guest) {
            return Ok(WalkOutcome::Escaped {
                cur: cur_guest,
                remaining: Vec::new(),
                follow_last,
                symlinks_used: symlinks,
            });
        }
        Ok(WalkOutcome::InBind(cur.resolved(cur_guest), symlinks))
    }

    /// Walks `plan` inside host bind mounts without touching `KernelState`, returning
    /// [`BindWalkResult::Escaped`] whenever traversal exits into `/proc`, `/dev`, or `OverlayTmpFs`.
    pub fn resolve_plan(&self, plan: &BindPathPlan) -> Result<BindWalkResult, Errno> {
        let _ns = self.ns_read_for(&plan.start_path);
        match self.walk_bind_inner(
            &plan.start_path,
            &plan.remaining,
            plan.follow_last,
            false,
            plan.symlinks_used,
        )? {
            WalkOutcome::InBind(rb, _) => Ok(BindWalkResult::InBind(rb.guest_path)),
            WalkOutcome::Escaped {
                cur,
                remaining,
                follow_last,
                symlinks_used,
            } => Ok(BindWalkResult::Escaped {
                cur,
                remaining,
                follow_last,
                symlinks_used,
            }),
        }
    }

    pub(super) fn resolve_step_opts_inner(
        &self,
        norm_path: &str,
        follow_last: bool,
        must_be_dir: bool,
        symlinks: &mut usize,
    ) -> Result<Option<ResolvedBind>, Errno> {
        if !self.matches(norm_path) {
            return Ok(None);
        }
        let mut cur = norm_path.to_string();
        let mut rem: Vec<PathSeg> = Vec::new();
        let mut fl = follow_last;
        let mut sym = *symlinks;
        loop {
            match self.walk_bind_inner(&cur, &rem, fl, must_be_dir, sym)? {
                WalkOutcome::InBind(rb, used) => {
                    *symlinks = used;
                    return Ok(Some(rb));
                }
                WalkOutcome::Escaped {
                    cur: next_cur,
                    remaining: next_rem,
                    follow_last: next_fl,
                    symlinks_used,
                } => {
                    let stays_in_bind = self.matches(&next_cur)
                        && next_rem.first().is_none_or(|f| {
                            f.seg.is_empty()
                                || f.seg == "."
                                || f.seg == ".."
                                || self.matches(&join_clean(&next_cur, &f.seg))
                        });
                    if !stays_in_bind {
                        return Err(Errno::Eacces);
                    }
                    cur = next_cur;
                    rem = next_rem;
                    fl = next_fl;
                    sym = symlinks_used;
                }
            }
        }
    }

    pub(super) fn resolve_following_inner(
        &self,
        norm_path: &str,
    ) -> Result<Option<ResolvedBind>, Errno> {
        let mut symlinks = 0_usize;
        self.resolve_step_opts_inner(norm_path, true, false, &mut symlinks)
    }

    pub(super) fn resolve_nofollow_inner(
        &self,
        norm_path: &str,
    ) -> Result<Option<ResolvedBind>, Errno> {
        let mut symlinks = 0_usize;
        self.resolve_step_opts_inner(norm_path, false, false, &mut symlinks)
    }
}
