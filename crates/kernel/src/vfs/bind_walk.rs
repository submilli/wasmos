//! Mount-boundary-aware path traversal across host bind mounts (`BindTable::resolve_plan`).
//!
//! Ensures guest paths and relative host symlinks inside a bind mount transition cleanly into
//! synthetic `/proc`, `/dev`, `OverlayTmpFs`, or nested bind mounts while blocking any host
//! symlink escape above its originating `bind.host_root` (`EACCES`).

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::ffi::OsString;
use std::path::{Component, Path};
use std::sync::Arc;

use wasmos_abi::Errno;

use super::async_op::{BindPathPlan, BindWalkResult, PathSeg};
use super::bind::{BindMount, BindTable, ResolvedBind};
use super::host_fs::HostFs;
use super::path::{MAX_SYMLINKS, can_ascend_parent, join_clean, tighten_ceiling};
use super::resolve_scope::{ResolveScope, absolute_root, check_crossing, check_follow, parent_stays};

enum BindPathStep {
    Cur,
    Parent,
    Normal(OsString),
}

fn prepend_symlink_steps(target: &Path, queue: &mut VecDeque<BindPathStep>) -> Result<(), Errno> {
    if target.is_absolute() {
        return Err(Errno::Eacces);
    }
    let mut expanded = Vec::new();
    for comp in target.components() {
        match comp {
            Component::RootDir | Component::Prefix(_) => return Err(Errno::Eacces),
            Component::CurDir => expanded.push(BindPathStep::Cur),
            Component::ParentDir => expanded.push(BindPathStep::Parent),
            Component::Normal(part) => expanded.push(BindPathStep::Normal(part.to_os_string())),
        }
    }
    for item in expanded.into_iter().rev() {
        queue.push_front(item);
    }
    Ok(())
}

/// Resolves `rel_path` strictly inside `bind.host_root`, walking component by component
/// without following host symlinks outside the canonical mount root.
pub fn resolve_in_bind(
    host_fs: &dyn HostFs,
    mount_idx: usize,
    bind: &BindMount,
    rel_path: &str,
    follow_last: bool,
    symlinks: &mut usize,
) -> Result<ResolvedBind, Errno> {
    let canon_root = host_fs.canonicalize(&bind.host_root)?;
    let mut queue: VecDeque<BindPathStep> = rel_path
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|seg| match seg {
            "." => BindPathStep::Cur,
            ".." => BindPathStep::Parent,
            other => BindPathStep::Normal(OsString::from(other)),
        })
        .collect();
    let mut rel_stack: Vec<OsString> = Vec::new();
    let mut cur_host = canon_root.clone();
    let mut final_is_symlink = false;

    while let Some(step) = queue.pop_front() {
        let is_last = queue.is_empty();
        match step {
            BindPathStep::Cur => {}
            BindPathStep::Parent => {
                if rel_stack.pop().is_none() {
                    return Err(Errno::Eacces);
                }
                let _ = cur_host.pop();
            }
            BindPathStep::Normal(seg) => {
                if seg.to_str().is_some_and(|s| s.contains('/') || s.contains('\0')) {
                    return Err(Errno::Einval);
                }
                let candidate = cur_host.join(&seg);
                match host_fs.symlink_metadata(&candidate) {
                    Ok(meta) if meta.is_symlink() => {
                        if !is_last || follow_last {
                            *symlinks = symlinks.saturating_add(1);
                            if *symlinks > MAX_SYMLINKS {
                                return Err(Errno::Eloop);
                            }
                            prepend_symlink_steps(&host_fs.readlink(&candidate)?, &mut queue)?;
                        } else {
                            rel_stack.push(seg);
                            cur_host = candidate;
                            final_is_symlink = true;
                        }
                    }
                    Ok(meta) => {
                        if !is_last && !meta.is_dir() {
                            return Err(Errno::Enotdir);
                        }
                        rel_stack.push(seg);
                        cur_host = candidate;
                    }
                    Err(Errno::Enoent) if is_last => {
                        rel_stack.push(seg);
                        cur_host = candidate;
                    }
                    Err(err) => return Err(err),
                }
            }
        }
    }

    if !cur_host.starts_with(&canon_root) {
        return Err(Errno::Eacces);
    }
    let mut guest_path = bind.guest_prefix.clone();
    for seg in &rel_stack {
        guest_path = join_clean(&guest_path, seg.to_str().ok_or(Errno::Eacces)?);
    }
    Ok(ResolvedBind {
        mount_idx,
        host_path: cur_host,
        guest_path,
        read_only: bind.read_only,
        is_mount_root: rel_stack.is_empty(),
        final_is_symlink,
        synthetic_dir: false,
    })
}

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
    target: &Path,
    ceiling: Option<String>,
    scope: Option<&Arc<ResolveScope>>,
    segs: &mut VecDeque<PathSeg>,
) -> Result<(), Errno> {
    if target.is_absolute() && ceiling.is_some() {
        return Err(Errno::Eacces);
    }
    let mut expanded = Vec::new();
    for comp in target.components() {
        match comp {
            Component::RootDir if ceiling.is_none() => {}
            Component::RootDir | Component::Prefix(_) => return Err(Errno::Eacces),
            Component::CurDir => expanded.push(".".to_string()),
            Component::ParentDir => expanded.push("..".to_string()),
            Component::Normal(part) => {
                let s = part.to_str().ok_or(Errno::Eacces)?;
                expanded.push(s.to_string());
            }
        }
    }
    for item in expanded.into_iter().rev() {
        segs.push_front(PathSeg { seg: item, ceiling: ceiling.clone(), scope: scope.cloned() });
    }
    Ok(())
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
        let Some((mut mount_idx, bind, init_rel)) = self.match_mount(start_path) else {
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
        let mut canon_root = self.host_fs.canonicalize(&bind.host_root)?;
        let mut cur_host = canon_root.clone();
        let mut mount_prefix = bind.guest_prefix.clone();
        let mut mount_ro = bind.read_only;
        let mut cur_guest = mount_prefix.clone();
        let mut depth_in_mount = 0_usize;
        let mut cur_synthetic_dir = false;
        let mut final_is_symlink = false;

        let mut segs: VecDeque<PathSeg> = init_rel
            .split('/')
            .filter(|s| !s.is_empty())
            .map(PathSeg::plain)
            .collect();
        for rem in remaining {
            segs.push_back(rem.clone());
        }

        let root_meta = self.host_fs.symlink_metadata(&canon_root)?;
        if (!segs.is_empty() || must_be_dir) && !root_meta.is_dir() {
            return Err(Errno::Enotdir);
        }

        while let Some(pseg) = segs.pop_front() {
            let is_last = segs.is_empty();
            let seg = pseg.seg;
            let seg_ceiling = pseg.ceiling;
            let seg_scope = pseg.scope;
            let scope = seg_scope.as_deref();
            if seg.is_empty() || seg == "." {
                continue;
            }
            final_is_symlink = false;
            if seg == ".." {
                if parent_stays(scope, &cur_guest)? {
                    continue;
                }
                let parent_guest = can_ascend_parent(&cur_guest, seg_ceiling.as_deref())?;
                if depth_in_mount == 0 {
                    check_crossing(scope, true)?;
                    let tail: Vec<PathSeg> = segs.into_iter().collect();
                    return Ok(WalkOutcome::Escaped {
                        cur: parent_guest,
                        remaining: tail,
                        follow_last,
                        symlinks_used: symlinks,
                    });
                }
                depth_in_mount = depth_in_mount.saturating_sub(1);
                let _ = cur_host.pop();
                cur_guest = parent_guest;
                cur_synthetic_dir = self.is_strict_mount_ancestor(&cur_guest)
                    && matches!(self.host_fs.symlink_metadata(&cur_host), Err(Errno::Enoent));
                continue;
            }

            if seg.contains('/') || seg.contains('\0') {
                return Err(Errno::Einval);
            }
            let next_guest = join_clean(&cur_guest, &seg);
            match self.match_mount(&next_guest) {
                None => {
                    let mut tail = Vec::with_capacity(segs.len().saturating_add(1));
                    tail.push(PathSeg { seg, ceiling: seg_ceiling, scope: seg_scope });
                    tail.extend(segs);
                    return Ok(WalkOutcome::Escaped {
                        cur: cur_guest,
                        remaining: tail,
                        follow_last,
                        symlinks_used: symlinks,
                    });
                }
                Some((other_idx, other_bind, "")) if other_idx != mount_idx => {
                    check_crossing(scope, true)?;
                    let other_root = self.host_fs.canonicalize(&other_bind.host_root)?;
                    let other_meta = self.host_fs.symlink_metadata(&other_root)?;
                    if (!is_last || must_be_dir) && !other_meta.is_dir() {
                        return Err(Errno::Enotdir);
                    }
                    mount_idx = other_idx;
                    mount_prefix = other_bind.guest_prefix.clone();
                    mount_ro = other_bind.read_only;
                    canon_root = other_root.clone();
                    cur_host = other_root;
                    cur_guest = next_guest;
                    depth_in_mount = 0;
                    cur_synthetic_dir = false;
                    continue;
                }
                Some((other_idx, _, _)) if other_idx != mount_idx => {
                    let mut tail = Vec::with_capacity(segs.len().saturating_add(1));
                    tail.push(PathSeg { seg, ceiling: seg_ceiling, scope: seg_scope });
                    tail.extend(segs);
                    return Ok(WalkOutcome::Escaped {
                        cur: cur_guest,
                        remaining: tail,
                        follow_last,
                        symlinks_used: symlinks,
                    });
                }
                Some(_) => {}
            }

            let candidate = cur_host.join(&seg);
            match self.host_fs.symlink_metadata(&candidate) {
                Ok(meta) if meta.is_symlink() => {
                    if !is_last || follow_last || must_be_dir {
                        symlinks = symlinks.saturating_add(1);
                        if symlinks > MAX_SYMLINKS {
                            return Err(Errno::Eloop);
                        }
                        check_follow(scope, false)?;
                        let target = self.host_fs.readlink(&candidate)?;
                        if target.is_absolute() {
                            if let Some(root) = absolute_root(scope)? {
                                // `RESOLVE_IN_ROOT`: the target names a path under the root.
                                prepend_host_symlink(&target, None, seg_scope.as_ref(), &mut segs)?;
                                return Ok(WalkOutcome::Escaped {
                                    cur: root.to_string(),
                                    remaining: segs.into_iter().collect(),
                                    follow_last,
                                    symlinks_used: symlinks,
                                });
                            }
                        }
                        let link_ceiling = tighten_ceiling(seg_ceiling.as_deref(), &mount_prefix);
                        prepend_host_symlink(&target, Some(link_ceiling), seg_scope.as_ref(), &mut segs)?;
                    } else {
                        cur_host = candidate;
                        cur_guest = next_guest;
                        depth_in_mount = depth_in_mount.saturating_add(1);
                        cur_synthetic_dir = false;
                        final_is_symlink = true;
                    }
                }
                Ok(meta) => {
                    if (!is_last || must_be_dir) && !meta.is_dir() {
                        return Err(Errno::Enotdir);
                    }
                    cur_host = candidate;
                    cur_guest = next_guest;
                    depth_in_mount = depth_in_mount.saturating_add(1);
                    cur_synthetic_dir = false;
                }
                Err(Errno::Enoent) if self.is_strict_mount_ancestor(&next_guest) => {
                    cur_host = candidate;
                    cur_guest = next_guest;
                    depth_in_mount = depth_in_mount.saturating_add(1);
                    cur_synthetic_dir = true;
                }
                Err(Errno::Enoent) if is_last && !must_be_dir => {
                    cur_host = candidate;
                    cur_guest = next_guest;
                    depth_in_mount = depth_in_mount.saturating_add(1);
                    cur_synthetic_dir = false;
                }
                Err(e) => return Err(e),
            }
        }

        if !cur_host.starts_with(&canon_root) {
            return Err(Errno::Eacces);
        }
        if !self.matches(&cur_guest) {
            return Ok(WalkOutcome::Escaped {
                cur: cur_guest,
                remaining: Vec::new(),
                follow_last,
                symlinks_used: symlinks,
            });
        }
        Ok(WalkOutcome::InBind(
            ResolvedBind {
                mount_idx,
                host_path: cur_host,
                guest_path: cur_guest,
                read_only: mount_ro,
                is_mount_root: depth_in_mount == 0,
                final_is_symlink,
                synthetic_dir: cur_synthetic_dir,
            },
            symlinks,
        ))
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
