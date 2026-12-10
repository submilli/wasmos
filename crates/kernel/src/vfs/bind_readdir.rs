//! Budgeted listings of host bind-mounted directories, with the mount points nested in them.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use wasmos_abi::Errno;
use wasmos_abi::linux::{DT_DIR, DT_LNK, DT_REG, DT_UNKNOWN};
use wasmos_abi::wire::DirEntry;

use super::bind::BindTable;
use super::host_fs::{HostDir, HostEntryKind};
use super::path::{hash_ino, join_clean};
use crate::budget::BudgetGuard;

const ENTRY_BUDGET_OVERHEAD: u64 = 32;
const MAX_PAGE_ENTRIES: usize = 2048;

fn entry_cost(name: &str) -> u64 {
    u64::try_from(name.len())
        .unwrap_or(u64::MAX)
        .saturating_add(ENTRY_BUDGET_OVERHEAD)
}

fn kind_to_dtype(kind: HostEntryKind) -> u8 {
    match kind {
        HostEntryKind::Dir => DT_DIR,
        HostEntryKind::Symlink => DT_LNK,
        HostEntryKind::File => DT_REG,
        HostEntryKind::Other => DT_UNKNOWN,
    }
}

/// Up to `max_entries` entries of `dir` after the first `skip`, leaving out `exclude`, for as
/// long as their names fit `max_budget_bytes`. The flag says the budget cut the page short.
fn host_page(
    dir: &dyn HostDir,
    exclude: &BTreeSet<String>,
    skip: usize,
    max_entries: usize,
    max_budget_bytes: u64,
) -> Result<(Vec<(String, HostEntryKind)>, bool), Errno> {
    let mut out = Vec::new();
    if max_entries == 0 {
        return Ok((out, false));
    }
    let mut seen = 0_usize;
    let mut used = 0_u64;
    let mut truncated = false;
    dir.read_dir(&mut |name, kind| {
        if exclude.contains(name) {
            return true;
        }
        if seen < skip {
            seen = seen.saturating_add(1);
            return true;
        }
        let cost = entry_cost(name);
        if used.saturating_add(cost) > max_budget_bytes {
            truncated = true;
            return false;
        }
        used = used.saturating_add(cost);
        out.push((name.to_string(), kind));
        out.len() < max_entries
    })?;
    Ok((out, truncated))
}

impl BindTable {
    /// Collects synthetic immediate child directory names under `norm_path` (`"dev"`, `"proc"` at
    /// `"/"`, plus the next path component of any nested bind mount rooted beneath `norm_path`).
    pub(super) fn synthetic_child_dirs(&self, norm_path: &str) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        if norm_path == "/" {
            out.insert("dev".to_string());
            out.insert("proc".to_string());
        }
        for b in self.binds.iter() {
            if b.guest_prefix == norm_path || b.guest_prefix == "/" {
                continue;
            }
            let rel = if norm_path == "/" {
                b.guest_prefix.strip_prefix('/')
            } else {
                b.guest_prefix
                    .strip_prefix(norm_path)
                    .and_then(|r| r.strip_prefix('/'))
            };
            if let Some(sub) = rel {
                if let Some(first) = sub.split('/').next().filter(|s| !s.is_empty()) {
                    out.insert(first.to_string());
                }
            }
        }
        out
    }

    fn build_synthetic_prefix(&self, norm_path: &str) -> (Vec<DirEntry>, BTreeSet<String>) {
        let synth_children = self.synthetic_child_dirs(norm_path);
        let exclude = synth_children.clone();
        let mut prefix = Vec::with_capacity(synth_children.len().saturating_add(2));
        prefix.push(DirEntry {
            ino: hash_ino(norm_path),
            dtype: DT_DIR,
            name: ".".to_string(),
        });
        prefix.push(DirEntry {
            ino: 1,
            dtype: DT_DIR,
            name: "..".to_string(),
        });
        for child in synth_children {
            prefix.push(DirEntry {
                ino: hash_ino(&join_clean(norm_path, &child)),
                dtype: DT_DIR,
                name: child,
            });
        }
        (prefix, exclude)
    }

    /// Lists the directory the guest names `norm_path` whole: the mount points in it, then
    /// what `dir` holds. `dir` is `None` for a directory the host does not have.
    pub fn list_dir_budgeted(
        &self,
        norm_path: &str,
        dir: Option<&dyn HostDir>,
    ) -> Result<(Vec<DirEntry>, BudgetGuard), Errno> {
        let (prefix, exclude) = self.build_synthetic_prefix(norm_path);
        let mut guard = self.budget.try_reserve(0)?;
        let mut out = Vec::new();
        for ent in prefix {
            let g = self.budget.try_reserve(entry_cost(&ent.name))?;
            guard.absorb(g);
            out.push(ent);
        }
        let Some(dir) = dir else {
            return Ok((out, guard));
        };
        let avail = self.budget.limit().saturating_sub(self.budget.used());
        let cap = usize::try_from(avail / ENTRY_BUDGET_OVERHEAD).unwrap_or(usize::MAX);
        if cap == 0 {
            let (probe, truncated) = host_page(dir, &exclude, 0, 1, avail)?;
            if truncated || !probe.is_empty() {
                return Err(Errno::Enomem);
            }
            return Ok((out, guard));
        }
        let (items, truncated) = host_page(dir, &exclude, 0, cap.saturating_add(1), avail)?;
        if truncated || items.len() > cap {
            return Err(Errno::Enomem);
        }
        for (name, kind) in items {
            let g = self.budget.try_reserve(entry_cost(&name))?;
            guard.absorb(g);
            out.push(DirEntry {
                ino: hash_ino(&join_clean(norm_path, &name)),
                dtype: kind_to_dtype(kind),
                name,
            });
        }
        Ok((out, guard))
    }

    /// Reads a budget-bounded page of directory entries starting at `start_idx`, for
    /// `sys_getdents64` on a directory whose whole listing does not fit the memory budget.
    ///
    /// Each page reads the directory from its start and skips the entries before the page,
    /// so an entry removed between pages shifts the rest and one is missed; the whole listing
    /// ([`Self::list_dir_budgeted`]) has no such gap and is what `getdents64` uses when it fits.
    pub fn list_dir_page_budgeted(
        &self,
        norm_path: &str,
        dir: Option<&dyn HostDir>,
        start_idx: usize,
        max_bytes: usize,
    ) -> Result<(Vec<DirEntry>, BudgetGuard), Errno> {
        let avail = self.budget.limit().saturating_sub(self.budget.used());
        let budget_cap = usize::try_from(avail / ENTRY_BUDGET_OVERHEAD)
            .unwrap_or(usize::MAX)
            .max(1);
        let want_entries = (max_bytes / 24)
            .saturating_add(1)
            .min(MAX_PAGE_ENTRIES)
            .min(budget_cap);

        let (prefix, exclude) = self.build_synthetic_prefix(norm_path);
        let synth_len = prefix.len();
        let mut guard = self.budget.try_reserve(0)?;
        let mut out = Vec::new();

        if start_idx < synth_len {
            for ent in prefix.into_iter().skip(start_idx).take(want_entries) {
                match self.budget.try_reserve(entry_cost(&ent.name)) {
                    Ok(g) => {
                        guard.absorb(g);
                        out.push(ent);
                    }
                    Err(e) if out.is_empty() => return Err(e),
                    Err(_) => return Ok((out, guard)),
                }
            }
        }
        let Some(dir) = dir.filter(|_| out.len() < want_entries) else {
            return Ok((out, guard));
        };
        let host_skip = start_idx.saturating_sub(synth_len);
        let host_want = want_entries.saturating_sub(out.len());
        let rem_avail = self.budget.limit().saturating_sub(self.budget.used());
        let (items, truncated) = host_page(dir, &exclude, host_skip, host_want, rem_avail)?;
        if items.is_empty() && truncated && out.is_empty() {
            return Err(Errno::Enomem);
        }
        for (name, kind) in items {
            match self.budget.try_reserve(entry_cost(&name)) {
                Ok(g) => {
                    guard.absorb(g);
                    out.push(DirEntry {
                        ino: hash_ino(&join_clean(norm_path, &name)),
                        dtype: kind_to_dtype(kind),
                        name,
                    });
                }
                Err(e) if out.is_empty() => return Err(e),
                Err(_) => break,
            }
        }
        Ok((out, guard))
    }

    /// The directory at `norm_path`, as the guest names it once symlinks are followed, and
    /// the host directory behind it (`None` for one made up above a nested mount point).
    fn dir_at(&self, norm_path: &str) -> Result<(String, Option<std::sync::Arc<dyn HostDir>>), Errno> {
        let b = self.resolve_following_inner(norm_path)?.ok_or(Errno::Enoent)?;
        if b.synthetic_dir {
            return Ok((b.guest_path, None));
        }
        let dir = b.open_dir()?;
        Ok((b.guest_path, Some(dir)))
    }

    pub fn readdir_path(&self, norm_path: &str) -> Result<Vec<DirEntry>, Errno> {
        self.readdir_path_budgeted(norm_path).map(|(v, _)| v)
    }

    /// Lists a bind-mounted directory whole, charged to the memory budget for as long as the
    /// caller keeps the guard: `ENOMEM` when it does not fit.
    pub fn readdir_path_budgeted(&self, norm_path: &str) -> Result<(Vec<DirEntry>, BudgetGuard), Errno> {
        let _ns = self.ns_read_for(norm_path);
        let (guest, dir) = self.dir_at(norm_path)?;
        self.list_dir_budgeted(&guest, dir.as_deref())
    }

    /// [`Self::list_dir_page_budgeted`] of the directory at `norm_path`.
    pub fn readdir_page_budgeted(
        &self,
        norm_path: &str,
        start_idx: usize,
        max_bytes: usize,
    ) -> Result<(Vec<DirEntry>, BudgetGuard), Errno> {
        let _ns = self.ns_read_for(norm_path);
        let (guest, dir) = self.dir_at(norm_path)?;
        self.list_dir_page_budgeted(&guest, dir.as_deref(), start_idx, max_bytes)
    }
}
