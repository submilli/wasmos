//! VFS path resolution (`resolve_path`, `plan_resolve_path`) and off-thread `BindTable`
//! path/operation helpers (`resolve_plan`, `open_resolved`, `*_path*`).

#![forbid(unsafe_code)]

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    O_ACCMODE, O_CREAT, O_DIRECTORY, O_EXCL, O_NOFOLLOW, O_PATH, O_RDWR, O_TRUNC, O_WRONLY,
    S_IFDIR, S_IFLNK, S_IFMT,
};
use wasmos_abi::wire::KStat;

use super::Vfs;
use super::async_op::{BindPathPlan, BindWalkResult, HostFsResult, PathPlan, PathSeg};
use super::bind::{BindTable, ResolvedBind};
use super::host_fs::{HostAccess, HostNode};
use super::dev_proc::{DevFs, ProcFs, ProcNode, ProcView};
use super::path::{MAX_SYMLINKS, can_ascend_parent, join_clean};
use super::resolve_scope::{absolute_root, parent_stays};
use super::sysfs::SysFs;

impl BindTable {
    /// Executes a bind-mount `openat` on an already-resolved `norm` path, validating directory
    /// and write/read-only invariants strictly before any `O_TRUNC` truncation. A file it
    /// creates gets `mode`, already masked by the caller's umask. The result carries the host
    /// file or directory the new description holds.
    pub fn open_resolved(&self, norm: String, flags: i32, mode: u32) -> Result<HostFsResult, Errno> {
        let creat = (flags & O_CREAT) != 0;
        let _ns_w = creat.then(|| self.ns_write_for(&norm));
        let _ns_r = (!creat).then(|| self.ns_read_for(&norm));
        let excl = (flags & O_EXCL) != 0;
        let nofollow = (flags & O_NOFOLLOW) != 0;
        let accmode = flags & O_ACCMODE;
        let wants_write = accmode == O_WRONLY || accmode == O_RDWR;
        let trunc = (flags & O_TRUNC) != 0;
        let must_dir = (flags & O_DIRECTORY) != 0;
        let path_only = (flags & O_PATH) != 0;
        let access = HostAccess {
            read: accmode != O_WRONLY || path_only,
            write: wants_write && !path_only,
        };

        if nofollow
            && !(creat && excl)
            && self
                .resolve_nofollow_inner(&norm)
                .ok()
                .flatten()
                .and_then(|nf| self.stat_inner(&norm, &nf).ok())
                .is_some_and(|st| (st.mode & S_IFMT) == S_IFLNK)
        {
            return Err(Errno::Eloop);
        }
        if creat
            && must_dir
            && excl
            && self
                .resolve_nofollow_inner(&norm)?
                .is_some_and(|nf| nf.is_mount_root || nf.synthetic_dir || nf.metadata().is_ok())
        {
            return Err(Errno::Eexist);
        }
        let made = if creat && !must_dir {
            self.ensure_file_inner(&norm, mode, trunc && wants_write, excl, access)?
        } else {
            None
        };
        let b = self.resolve_following_inner(&norm)?.ok_or(Errno::Enoent)?;
        let st = self.stat_inner(&b.guest_path, &b)?;
        let is_dir = (st.mode & S_IFMT) == S_IFDIR;
        if must_dir && !is_dir {
            return Err(Errno::Enotdir);
        }
        if is_dir && (wants_write || trunc) {
            return Err(Errno::Eisdir);
        }
        if (wants_write || trunc) && b.read_only {
            return Err(Errno::Erofs);
        }
        let created = made.is_some();
        let opened = match made {
            Some(file) => Ok(Some(HostNode::File(file))),
            None if b.synthetic_dir => Ok(None),
            None if is_dir => b.open_dir().map(|dir| Some(HostNode::Dir(dir))),
            None => b.open_file(access).map(|file| Some(HostNode::File(file))),
        };
        let node = match opened {
            Ok(node) => node,
            // An `O_PATH` description names the entry; it need not be able to read it.
            Err(_) if path_only => None,
            Err(e) => return Err(e),
        };
        if !creat && trunc && wants_write {
            match &node {
                Some(HostNode::File(file)) => file.set_len(0)?,
                _ => Self::truncate_inner(&b, 0)?,
            }
        }
        Ok(HostFsResult::OpenBind { norm_path: b.guest_path, is_dir, ino: st.ino, created, node })
    }

    pub(crate) fn lookup_bind(&self, norm_path: &str) -> Result<Option<ResolvedBind>, Errno> {
        let _ns = self.ns_read_for(norm_path);
        self.resolve_following_inner(norm_path)
    }

    pub fn stat_path(&self, norm_path: &str) -> Result<KStat, Errno> {
        let _ns = self.ns_read_for(norm_path);
        let b = self.resolve_nofollow_inner(norm_path)?.ok_or(Errno::Enoent)?;
        self.stat_inner(norm_path, &b)
    }

    pub fn readlink_path(&self, norm_path: &str) -> Result<String, Errno> {
        let _ns = self.ns_read_for(norm_path);
        let b = self.resolve_nofollow_inner(norm_path)?.ok_or(Errno::Enoent)?;
        self.readlink_inner(&b)
    }

    pub fn is_mount_root_pub(&self, norm_path: &str) -> bool {
        self.is_mount_root(norm_path)
    }

    pub fn is_mount_or_ancestor_pub(&self, norm_path: &str) -> bool {
        self.is_mount_or_ancestor(norm_path)
    }
}

impl Vfs {
    /// Returns a cheap clone of the host bind-mount table, or `None` when no bind mounts exist.
    #[must_use]
    pub fn bind_snapshot(&self) -> Option<BindTable> {
        (!self.binds.is_empty()).then(|| self.binds.clone())
    }

    /// Returns `true` if `norm_path` falls under a configured host bind mount (pure in-memory).
    #[must_use]
    pub fn is_bind_path(&self, norm_path: &str) -> bool {
        self.binds.matches(norm_path)
    }

    #[must_use]
    pub fn is_bind_mount_or_ancestor(&self, norm_path: &str) -> bool {
        self.binds.is_mount_or_ancestor(norm_path)
    }

    #[must_use]
    pub fn is_bind_mount_root(&self, norm_path: &str) -> bool {
        self.binds.is_mount_root(norm_path)
    }

    /// Returns the per-OS VFS budget limit in bytes.
    #[must_use]
    pub fn budget_limit(&self) -> u64 {
        self.overlay.budget_limit()
    }

    pub(super) fn is_existing_non_dir(&self, norm_path: &str, proc_view: &ProcView) -> bool {
        if ProcFs::is_proc_path(norm_path) {
            return matches!(ProcFs::lookup(norm_path, proc_view), Ok(ProcNode::File(_)));
        }
        if SysFs::is_sys_path(norm_path) {
            return matches!(SysFs::lookup(norm_path, proc_view), Ok(ProcNode::File(_)));
        }
        DevFs::char_device(norm_path).is_some()
            || self.pts.slave_index(norm_path).is_some()
            || self.overlay.is_non_dir(norm_path)
    }

    pub(super) fn read_symlink_raw(&self, norm_path: &str, proc_view: &ProcView) -> Option<String> {
        ProcFs::traversal_symlink(norm_path, proc_view)
            .or_else(|| DevFs::symlink_target(norm_path))
            .or_else(|| self.overlay.symlink_target(norm_path))
    }

    /// Resolves `(base_dir, raw_path)` synchronously following symlinks up to [`MAX_SYMLINKS`].
    pub fn resolve_path(
        &self,
        base_dir: &str,
        raw_path: &str,
        follow_last: bool,
        proc_view: &ProcView,
    ) -> Result<String, Errno> {
        let mut plan = self.plan_resolve_path(base_dir, raw_path, follow_last, proc_view)?;
        loop {
            match plan {
                PathPlan::Local(norm) => return Ok(norm),
                PathPlan::Bind(bp) => match self.binds.resolve_plan(&bp)? {
                    BindWalkResult::InBind(norm) => return Ok(norm),
                    BindWalkResult::Escaped {
                        cur,
                        remaining,
                        follow_last: fl,
                        symlinks_used,
                    } => {
                        plan = self.plan_walk_segments(
                            &cur,
                            &remaining,
                            fl,
                            proc_view,
                            symlinks_used,
                        )?;
                    }
                },
            }
        }
    }

    /// Walks `(base_dir, raw_path)` purely in memory without calling the host.
    pub fn plan_resolve_path(
        &self,
        base_dir: &str,
        raw_path: &str,
        follow_last: bool,
        proc_view: &ProcView,
    ) -> Result<PathPlan, Errno> {
        if raw_path.is_empty() {
            return Err(Errno::Enoent);
        }
        let initial = if raw_path.starts_with('/') {
            raw_path.to_string()
        } else if base_dir == "/" {
            format!("/{raw_path}")
        } else {
            format!("{base_dir}/{raw_path}")
        };
        let segs: Vec<PathSeg> = initial
            .split('/')
            .filter(|s| !s.is_empty())
            .map(PathSeg::plain)
            .collect();
        self.plan_walk_segments("/", &segs, follow_last, proc_view, 0)
    }

    /// Resumes in-memory path resolution from `start_dir` across `segs` after escaping a bind mount.
    pub fn plan_walk_segments(
        &self,
        start_dir: &str,
        segs: &[PathSeg],
        follow_last: bool,
        proc_view: &ProcView,
        mut symlinks: usize,
    ) -> Result<PathPlan, Errno> {
        let mut cur = start_dir.to_string();
        for (idx, pseg) in segs.iter().enumerate() {
            let is_last = idx.saturating_add(1) == segs.len();
            if pseg.seg == "." {
                continue;
            }
            let scope = pseg.scope.as_deref();
            if pseg.seg == ".." {
                if parent_stays(scope, &cur)? {
                    continue;
                }
                let parent = can_ascend_parent(&cur, pseg.ceiling.as_deref())?;
                self.check_crossing_local(scope, &cur, &parent)?;
                cur = parent;
                if self.binds.matches(&cur) {
                    let rem = segs.get(idx.saturating_add(1)..).unwrap_or(&[]).to_vec();
                    return Ok(PathPlan::Bind(BindPathPlan {
                        start_path: cur,
                        remaining: rem,
                        follow_last,
                        symlinks_used: symlinks,
                    }));
                }
                continue;
            }
            let next = join_clean(&cur, &pseg.seg);
            self.check_crossing_local(scope, &cur, &next)?;
            if self.binds.matches(&next) {
                let (start_path, rem_idx) = if self.binds.matches(&cur) {
                    (cur, idx)
                } else {
                    (next, idx.saturating_add(1))
                };
                let rem = segs.get(rem_idx..).unwrap_or(&[]).to_vec();
                return Ok(PathPlan::Bind(BindPathPlan {
                    start_path,
                    remaining: rem,
                    follow_last,
                    symlinks_used: symlinks,
                }));
            }
            let should_follow = !is_last || follow_last;
            if should_follow {
                self.check_follow_local(scope, &next, proc_view)?;
                if let Some(link_target) = self.read_symlink_raw(&next, proc_view) {
                    symlinks = symlinks.saturating_add(1);
                    if symlinks > MAX_SYMLINKS {
                        return Err(Errno::Eloop);
                    }
                    let rest = segs.get(idx.saturating_add(1)..).unwrap_or(&[]);
                    let (walk_root, link_str) = if link_target.starts_with('/') {
                        if pseg.ceiling.as_deref().is_some_and(|c| c != "/") {
                            return Err(Errno::Eacces);
                        }
                        (absolute_root(scope)?.unwrap_or("/"), link_target)
                    } else {
                        (cur.as_str(), link_target)
                    };
                    let mut expanded: Vec<PathSeg> = link_str
                        .split('/')
                        .filter(|s| !s.is_empty())
                        .map(|s| PathSeg {
                            seg: s.to_string(),
                            ceiling: pseg.ceiling.clone(),
                            scope: pseg.scope.clone(),
                        })
                        .collect();
                    expanded.extend_from_slice(rest);
                    if walk_root != "/" && self.binds.matches(walk_root) {
                        return Ok(PathPlan::Bind(BindPathPlan {
                            start_path: walk_root.to_string(),
                            remaining: expanded,
                            follow_last,
                            symlinks_used: symlinks,
                        }));
                    }
                    return self.plan_walk_segments(
                        walk_root,
                        &expanded,
                        follow_last,
                        proc_view,
                        symlinks,
                    );
                }
            }
            if !is_last && self.is_existing_non_dir(&next, proc_view) {
                return Err(Errno::Enotdir);
            }
            cur = next;
        }
        if self.binds.matches(&cur) {
            return Ok(PathPlan::Bind(BindPathPlan {
                start_path: cur,
                remaining: Vec::new(),
                follow_last,
                symlinks_used: symlinks,
            }));
        }
        Ok(PathPlan::Local(cur))
    }
}
