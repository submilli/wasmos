//! Budget-bounded and zero-copy `MAP_SHARED` writeback helpers (`msync`, `munmap`, teardown).

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::sync::Arc;

use wasmos_abi::Errno;

use super::SharedMmap;
use crate::budget::{BudgetGuard, MemoryBudget};
use crate::mem::GuestMem;
use crate::state::KernelState;
use crate::vfs::{BindTable, OpDoneSignal, PendingBindFlush};

const MMAP_FLUSH_CHUNK_CAP: u64 = 1 << 20;
/// Bounded fallback scratch size (`64 KiB`, 1 Wasm page) when `MemoryBudget` has zero free headroom
/// (`docs/arch.md` §10 Invariant I7).
const ZERO_HEADROOM_SCRATCH_CAP: u64 = 65_536;

/// Reserves up to `want` bytes (capped at `1 MiB`) from `budget`, retrying on concurrent off-lock
/// contention and falling back to a bounded `<= 64 KiB` scratch slice when `avail == 0`.
fn reserve_mmap_flush_budget(budget: &Arc<MemoryBudget>, want: u64) -> (u64, Option<BudgetGuard>) {
    if want == 0 {
        return (0, None);
    }
    loop {
        let avail = budget.limit().saturating_sub(budget.used());
        if avail == 0 {
            return (want.min(ZERO_HEADROOM_SCRATCH_CAP), None);
        }
        let take = want.min(MMAP_FLUSH_CHUNK_CAP).min(avail);
        if let Ok(guard) = budget.try_reserve(take) {
            return (take, Some(guard));
        }
    }
}

/// Single bounded (`<= 1 MiB`) host bind-mount `MAP_SHARED` writeback chunk.
pub struct BindMmapChunkFlush {
    pub binds: BindTable,
    pub budget_limit: u64,
    pub path: String,
    pub file_off: u64,
    pub bytes: Vec<u8>,
    pub _guard: Option<BudgetGuard>,
}

impl BindMmapChunkFlush {
    pub fn execute(self) -> Result<(), Errno> {
        let _keep = self._guard;
        let res = self
            .binds
            .write_path_at(&self.path, self.file_off, &self.bytes, false, self.budget_limit);
        drop(self.bytes);
        res.map(|_| ())
    }
}

/// Zero-copy span inside a dying/exec-replaced process's linear memory for off-lock writeback.
pub struct BindMmapSpan {
    pub path: String,
    pub file_off: u64,
    pub mem_start: usize,
    pub mem_end: usize,
}

/// Zero-allocation teardown writeback plan executed directly over a `ProcessVm`'s linear memory,
/// also awaiting any already-dispatched `munmap`/`execve` writeback tasks before reaping/resuming.
pub struct BindMmapTeardownPlan {
    pub binds: Option<BindTable>,
    pub budget_limit: u64,
    pub spans: Vec<BindMmapSpan>,
    pub inflight_waits: Vec<OpDoneSignal>,
}

impl BindMmapTeardownPlan {
    /// Builds a wait-only teardown plan that awaits `sig` off-vCPU before finishing exit.
    #[must_use]
    pub fn wait_only(sig: OpDoneSignal) -> Self {
        Self {
            binds: None,
            budget_limit: 0,
            spans: Vec::new(),
            inflight_waits: vec![sig],
        }
    }

    pub fn push_inflight_wait(&mut self, sig: OpDoneSignal) {
        if !sig.is_done() {
            self.inflight_waits.push(sig);
        }
    }

    pub fn execute_on_slice(&self, mem_slice: &[u8]) {
        // Wait for any older in-flight `munmap`/`msync`/`execve` writebacks BEFORE flushing
        // final spans so delayed earlier snapshots can never clobber newer `MAP_SHARED` bytes.
        for sig in &self.inflight_waits {
            sig.wait();
        }
        if let Some(binds) = &self.binds {
            for sp in &self.spans {
                if let Some(bytes) = mem_slice.get(sp.mem_start..sp.mem_end) {
                    let _ = binds.write_path_at(
                        &sp.path,
                        sp.file_off,
                        bytes,
                        false,
                        self.budget_limit,
                    );
                }
            }
        }
    }
}

/// Flushes overlay `MAP_SHARED` mappings inline and builds a zero-copy [`BindMmapTeardownPlan`]
/// for process exit or `execve` teardown, including any un-popped or in-flight `munmap` bind
/// writeback chunks belonging to `pid`'s threads.
pub fn take_bind_shared_mmap_teardown(
    kernel: &mut KernelState,
    mem: &dyn GuestMem,
    pid: i32,
) -> Option<BindMmapTeardownPlan> {
    let entries: Vec<(u64, SharedMmap)> = {
        let p = kernel.processes.get_mut(&pid)?;
        std::mem::take(&mut p.shared_mmaps).into_iter().collect()
    };
    let mem_bytes = mem.mem_len();
    let mut spans = Vec::new();
    for (m_start, m) in entries {
        let ov_end = m_start.saturating_add(m.len).min(mem_bytes);
        if ov_end <= m_start {
            continue;
        }
        if kernel.vfs.is_bind_path(&m.path) {
            if let (Ok(mem_start), Ok(mem_end)) = (usize::try_from(m_start), usize::try_from(ov_end))
            {
                spans.push(BindMmapSpan {
                    path: m.path,
                    file_off: m.offset,
                    mem_start,
                    mem_end,
                });
            }
        } else if let Ok(bytes) = mem.read_bytes(m_start, ov_end.saturating_sub(m_start)) {
            let _ = kernel.vfs.write_at(&m.path, m.offset, &bytes, false);
        }
    }
    let (munmap_rem, inflight_waits) = kernel.fs_async.drain_munmap_teardown_for_pid(pid);
    for f in munmap_rem {
        let ov_end = f.end.min(mem_bytes);
        if ov_end <= f.start {
            continue;
        }
        if let (Ok(mem_start), Ok(mem_end)) = (usize::try_from(f.start), usize::try_from(ov_end)) {
            spans.push(BindMmapSpan {
                path: f.path,
                file_off: f.file_off,
                mem_start,
                mem_end,
            });
        }
    }
    if spans.is_empty() && inflight_waits.is_empty() {
        return None;
    }
    let binds = if spans.is_empty() {
        None
    } else {
        let Some(b) = kernel.vfs.bind_snapshot() else {
            return (!inflight_waits.is_empty()).then_some(BindMmapTeardownPlan {
                binds: None,
                budget_limit: 0,
                spans: Vec::new(),
                inflight_waits,
            });
        };
        Some(b)
    };
    Some(BindMmapTeardownPlan {
        binds,
        budget_limit: kernel.vfs.budget_limit(),
        spans,
        inflight_waits,
    })
}

/// Produces the next bounded (`<= 1 MiB`) bind-mount `msync` chunk in `[addr + cursor, addr + len)`.
pub fn next_msync_bind_chunk(
    kernel: &mut KernelState,
    mem: &dyn GuestMem,
    pid: i32,
    addr: u64,
    len: u64,
    cursor: u64,
) -> Result<Option<(BindMmapChunkFlush, u64)>, Errno> {
    if len == 0 || cursor >= len {
        return Ok(None);
    }
    let rs = addr.saturating_add(cursor);
    let re = addr.saturating_add(len);
    let overlapping: Vec<(u64, SharedMmap)> = {
        let Some(p) = kernel.processes.get(&pid) else {
            return Ok(None);
        };
        p.shared_mmaps
            .iter()
            .filter_map(|(&m_start, m)| {
                let m_end = m_start.saturating_add(m.len);
                (m_start < re && m_end > rs).then(|| (m_start, m.clone()))
            })
            .collect()
    };
    let mem_bytes = mem.mem_len();
    for (m_start, m) in overlapping {
        let ov_start = m_start.max(rs);
        let ov_end = m_start.saturating_add(m.len).min(re).min(mem_bytes);
        if ov_end <= ov_start {
            continue;
        }
        let file_off = m.offset.saturating_add(ov_start.saturating_sub(m_start));
        if kernel.vfs.is_bind_path(&m.path) {
            let Some(binds) = kernel.vfs.bind_snapshot() else {
                continue;
            };
            let (take, _guard) =
                reserve_mmap_flush_budget(&kernel.budget, ov_end.saturating_sub(ov_start));
            let bytes = mem.read_bytes(ov_start, take)?;
            let next_cursor = ov_start.saturating_add(take).saturating_sub(addr);
            return Ok(Some((
                BindMmapChunkFlush {
                    binds,
                    budget_limit: kernel.vfs.budget_limit(),
                    path: m.path,
                    file_off,
                    bytes,
                    _guard,
                },
                next_cursor,
            )));
        }
        let bytes = mem.read_bytes(ov_start, ov_end.saturating_sub(ov_start))?;
        kernel.vfs.write_at(&m.path, file_off, &bytes, false)?;
    }
    Ok(None)
}

/// Atomically carves all `MAP_SHARED` ranges overlapping `[rs, re)` out of `p.shared_mmaps`,
/// flushing overlay mappings inline and returning bind-mount ranges for private per-`tid` flushing.
pub fn extract_munmap_bind_flushes(
    kernel: &mut KernelState,
    mem: &dyn GuestMem,
    pid: i32,
    rs: u64,
    re: u64,
) -> Result<VecDeque<PendingBindFlush>, Errno> {
    if re <= rs {
        return Ok(VecDeque::new());
    }
    let extracted: Vec<(u64, u64, String, u64)> = {
        let Some(p) = kernel.processes.get_mut(&pid) else {
            return Ok(VecDeque::new());
        };
        let hits: Vec<(u64, SharedMmap)> = p
            .shared_mmaps
            .iter()
            .filter_map(|(&m_start, m)| {
                let m_end = m_start.saturating_add(m.len);
                (m_start < re && m_end > rs).then(|| (m_start, m.clone()))
            })
            .collect();
        let mut spans = Vec::with_capacity(hits.len());
        for (m_start, m) in hits {
            p.shared_mmaps.remove(&m_start);
            let m_end = m_start.saturating_add(m.len);
            if m_start < rs {
                p.shared_mmaps.insert(
                    m_start,
                    SharedMmap {
                        len: rs.saturating_sub(m_start),
                        path: m.path.clone(),
                        offset: m.offset,
                    },
                );
            }
            if m_end > re {
                p.shared_mmaps.insert(
                    re,
                    SharedMmap {
                        len: m_end.saturating_sub(re),
                        path: m.path.clone(),
                        offset: m.offset.saturating_add(re.saturating_sub(m_start)),
                    },
                );
            }
            let ov_start = m_start.max(rs);
            let ov_end = m_end.min(re);
            let ov_file_off = m.offset.saturating_add(ov_start.saturating_sub(m_start));
            spans.push((ov_start, ov_end, m.path, ov_file_off));
        }
        spans
    };

    let mem_bytes = mem.mem_len();
    let mut bind_flushes = VecDeque::new();
    for (ov_start, ov_end, path, file_off) in extracted {
        let eff_end = ov_end.min(mem_bytes);
        if eff_end <= ov_start {
            continue;
        }
        if kernel.vfs.is_bind_path(&path) {
            bind_flushes.push_back(PendingBindFlush {
                start: ov_start,
                end: eff_end,
                path,
                file_off,
            });
        } else {
            let bytes = mem.read_bytes(ov_start, eff_end.saturating_sub(ov_start))?;
            let _ = kernel.vfs.write_at(&path, file_off, &bytes, false);
        }
    }
    Ok(bind_flushes)
}

/// Pops the next bounded (`<= 1 MiB`) bind-mount `munmap` writeback chunk from `tid`'s extracted
/// flush queue without re-inserting into `p.shared_mmaps`.
pub fn pop_munmap_bind_chunk(
    kernel: &mut KernelState,
    mem: &dyn GuestMem,
    tid: i32,
) -> Result<Option<BindMmapChunkFlush>, Errno> {
    let mem_bytes = mem.mem_len();
    while let Some(f) = kernel.fs_async.pop_munmap_flush(tid) {
        let eff_end = f.end.min(mem_bytes);
        if eff_end <= f.start {
            continue;
        }
        let Some(binds) = kernel.vfs.bind_snapshot() else {
            continue;
        };
        let (take, _guard) =
            reserve_mmap_flush_budget(&kernel.budget, eff_end.saturating_sub(f.start));
        let rem_start = f.start.saturating_add(take);
        if rem_start < eff_end {
            kernel.fs_async.push_front_munmap_flush(
                tid,
                PendingBindFlush {
                    start: rem_start,
                    end: eff_end,
                    path: f.path.clone(),
                    file_off: f.file_off.saturating_add(take),
                },
            );
        }
        let bytes = mem.read_bytes(f.start, take)?;
        return Ok(Some(BindMmapChunkFlush {
            binds,
            budget_limit: kernel.vfs.budget_limit(),
            path: f.path,
            file_off: f.file_off,
            bytes,
            _guard,
        }));
    }
    Ok(None)
}

/// Flushes dirty `MAP_SHARED` file-backed mappings for `pid` back to `kernel.vfs` synchronously.
pub fn flush_shared_mmaps_range_mem(
    kernel: &mut KernelState,
    mem: &dyn GuestMem,
    pid: i32,
    range: Option<(u64, u64)>,
) -> Result<(), Errno> {
    let (addr, len) = range.unwrap_or((0, mem.mem_len()));
    let mut cursor = 0_u64;
    while let Some((chunk, next_cursor)) =
        next_msync_bind_chunk(kernel, mem, pid, addr, len, cursor)?
    {
        chunk.execute()?;
        cursor = next_cursor;
    }
    Ok(())
}
