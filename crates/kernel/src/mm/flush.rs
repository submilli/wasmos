//! Budget-bounded and zero-copy `MAP_SHARED` writeback helpers (`msync`, `munmap`, teardown).

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::sync::Arc;

use wasmos_abi::Errno;

use super::{SharedWritebackSpan, page_align_down, page_align_up};
use crate::budget::{BudgetGuard, MemoryBudget};
use crate::mem::{GuestMem, PagePerm};
use crate::state::KernelState;
use crate::vfs::{BindTable, HostFileRef, OpDoneSignal, PendingBindFlush};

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

/// The whole pages that hold `[start, start + len)`, as `(first byte, length)`.
fn page_span(start: u64, len: u64) -> Option<(u64, u64)> {
    let first = page_align_down(start);
    let end = page_align_up(start.checked_add(len)?)?;
    Some((first, end.saturating_sub(first)))
}

/// Reads `[start, start + len)` of a shared file mapping for writeback.
///
/// The pages are the kernel's only copy of the file content, so the protection the guest gave
/// them does not apply: a mapping that was written and then set to `PROT_NONE` is still written
/// back. Such pages are made readable for the copy and inaccessible again after it. All of the
/// range lies in one mapping, so its pages share one protection.
fn read_shared_bytes(mem: &mut dyn GuestMem, start: u64, len: u64) -> Result<Vec<u8>, Errno> {
    if let Ok(bytes) = mem.read_bytes(start, len) {
        return Ok(bytes);
    }
    let (first, span) = page_span(start, len).ok_or(Errno::Efault)?;
    mem.protect_pages(first, span, PagePerm::RO)?;
    let bytes = mem.read_bytes(start, len);
    let hidden = mem.protect_pages(first, span, PagePerm::NONE);
    let bytes = bytes?;
    hidden.map(|()| bytes)
}

/// Single bounded (`<= 1 MiB`) host bind-mount `MAP_SHARED` writeback chunk.
pub struct BindMmapChunkFlush {
    pub binds: BindTable,
    pub budget_limit: u64,
    pub path: String,
    /// The host file the mapping holds; without one the write goes by `path`.
    pub host: Option<HostFileRef>,
    pub file_off: u64,
    pub bytes: Vec<u8>,
    pub _guard: Option<BudgetGuard>,
}

impl BindMmapChunkFlush {
    pub fn execute(self) -> Result<(), Errno> {
        let _keep = self._guard;
        let file = self.host.as_ref().map(|h| &*h.0);
        let at = (self.file_off, false);
        let res = self.binds.write_held_or_path(file, &self.path, at, &self.bytes, self.budget_limit);
        drop(self.bytes);
        res.map(|_| ())
    }
}

/// Zero-copy span inside a dying/exec-replaced process's linear memory for off-lock writeback.
pub struct BindMmapSpan {
    pub path: String,
    pub host: Option<HostFileRef>,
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

    /// [`Self::execute_with`] over a plain copy of the memory, every byte of which is readable.
    pub fn execute_on_slice(&self, mem_slice: &[u8]) {
        self.execute_with(
            |start, end| start <= end && end <= mem_slice.len(),
            |start, dst| {
                let end = start.checked_add(dst.len())?;
                dst.copy_from_slice(mem_slice.get(start..end)?);
                Some(())
            },
        );
    }

    /// Writes every span back to its file in bounded (`<= 64 KiB`) scratch chunks without ever
    /// forming a slice or reference into guest memory (`docs/arch.md` I6, §11.3).
    ///
    /// `can_read(start, end)` checks whether `[start, end)` of the dead process's memory is
    /// readable; an unreadable span is skipped. `copy_chunk(start, dst)` copies `[start, start +
    /// dst.len())` into `dst`.
    pub fn execute_with(
        &self,
        can_read: impl Fn(usize, usize) -> bool,
        copy_chunk: impl Fn(usize, &mut [u8]) -> Option<()>,
    ) {
        // Wait for any older in-flight `munmap`/`msync`/`execve` writebacks BEFORE flushing
        // final spans so delayed earlier snapshots can never clobber newer `MAP_SHARED` bytes.
        for sig in &self.inflight_waits {
            sig.wait();
        }
        let Some(binds) = &self.binds else {
            return;
        };
        let chunk_cap = usize::try_from(ZERO_HEADROOM_SCRATCH_CAP).unwrap_or(65_536);
        let max_len = self
            .spans
            .iter()
            .map(|sp| sp.mem_end.saturating_sub(sp.mem_start))
            .max()
            .unwrap_or(0)
            .min(chunk_cap);
        if max_len == 0 {
            return;
        }
        let mut scratch = vec![0_u8; max_len];
        for sp in &self.spans {
            if sp.mem_end <= sp.mem_start || !can_read(sp.mem_start, sp.mem_end) {
                continue;
            }
            let mut cur = sp.mem_start;
            let mut file_off = sp.file_off;
            while cur < sp.mem_end {
                let step = sp.mem_end.saturating_sub(cur).min(scratch.len());
                let Some(buf) = scratch.get_mut(..step) else {
                    break;
                };
                if copy_chunk(cur, buf).is_none() {
                    break;
                }
                let file = sp.host.as_ref().map(|h| &*h.0);
                let _ = binds.write_held_or_path(file, &sp.path, (file_off, false), buf, self.budget_limit);
                cur = cur.saturating_add(step);
                file_off = file_off.saturating_add(u64::try_from(step).unwrap_or(0));
            }
        }
    }
}

/// Makes the pages of `[start, end)` readable for a writeback that reads them in place after
/// the process is gone. Nothing of the process runs again, so the access is never taken back.
fn expose_for_teardown(mem: &mut dyn GuestMem, start: u64, end: u64) {
    let len = end.saturating_sub(start);
    if mem.check_access(start, len, false).is_ok() {
        return;
    }
    if let Some((first, span)) = page_span(start, len) {
        let _ = mem.protect_pages(first, span, PagePerm::RO);
    }
}

/// Flushes overlay `MAP_SHARED` mappings inline and builds a zero-copy [`BindMmapTeardownPlan`]
/// for process exit or `execve` teardown, including any un-popped or in-flight `munmap` bind
/// writeback chunks belonging to `pid`'s threads.
pub fn take_bind_shared_mmap_teardown(
    kernel: &mut KernelState,
    mem: &mut dyn GuestMem,
    pid: i32,
) -> Option<BindMmapTeardownPlan> {
    let entries: Vec<SharedWritebackSpan> = {
        let p = kernel.processes.get_mut(&pid)?;
        p.mm.take_all_shared_writebacks()
    };
    let mem_bytes = mem.mem_len();
    let mut spans = Vec::new();
    for sp in entries {
        let ov_end = sp.end.min(mem_bytes);
        if ov_end <= sp.start {
            continue;
        }
        if kernel.vfs.is_bind_path(&sp.path) {
            if let (Ok(mem_start), Ok(mem_end)) =
                (usize::try_from(sp.start), usize::try_from(ov_end))
            {
                expose_for_teardown(mem, sp.start, ov_end);
                spans.push(BindMmapSpan {
                    path: sp.path,
                    host: sp.host,
                    file_off: sp.file_off,
                    mem_start,
                    mem_end,
                });
            }
        } else if let Ok(bytes) = read_shared_bytes(mem, sp.start, ov_end.saturating_sub(sp.start))
        {
            if let Some(ino) = sp.ino {
                let _ = kernel.vfs.write_inode_at(ino, sp.file_off, &bytes, false);
            } else {
                let _ = kernel.vfs.write_at(&sp.path, sp.file_off, &bytes, false);
            }
        }
    }
    let (munmap_rem, inflight_waits) = kernel.fs_async.drain_munmap_teardown_for_pid(pid);
    for f in munmap_rem {
        let ov_end = f.end.min(mem_bytes);
        if ov_end <= f.start {
            continue;
        }
        if let (Ok(mem_start), Ok(mem_end)) = (usize::try_from(f.start), usize::try_from(ov_end)) {
            expose_for_teardown(mem, f.start, ov_end);
            spans.push(BindMmapSpan {
                path: f.path,
                host: f.host,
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
    mem: &mut dyn GuestMem,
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
    let overlapping: Vec<SharedWritebackSpan> = {
        let Some(p) = kernel.processes.get(&pid) else {
            return Ok(None);
        };
        p.mm.shared_writebacks_in_range(rs, re)
    };
    let mem_bytes = mem.mem_len();
    for sp in overlapping {
        let ov_start = sp.start;
        let ov_end = sp.end.min(mem_bytes);
        if ov_end <= ov_start {
            continue;
        }
        if kernel.vfs.is_bind_path(&sp.path) {
            let Some(binds) = kernel.vfs.bind_snapshot() else {
                continue;
            };
            let (take, _guard) =
                reserve_mmap_flush_budget(&kernel.budget, ov_end.saturating_sub(ov_start));
            let bytes = read_shared_bytes(mem, ov_start, take)?;
            let next_cursor = ov_start.saturating_add(take).saturating_sub(addr);
            return Ok(Some((
                BindMmapChunkFlush {
                    binds,
                    budget_limit: kernel.vfs.budget_limit(),
                    path: sp.path,
                    host: sp.host,
                    file_off: sp.file_off,
                    bytes,
                    _guard,
                },
                next_cursor,
            )));
        }
        let bytes = read_shared_bytes(mem, ov_start, ov_end.saturating_sub(ov_start))?;
        if let Some(ino) = sp.ino {
            kernel.vfs.write_inode_at(ino, sp.file_off, &bytes, false)?;
        } else {
            kernel.vfs.write_at(&sp.path, sp.file_off, &bytes, false)?;
        }
    }
    Ok(None)
}

/// Flushes overlay `MAP_SHARED` spans inline and returns bind-mount ranges for private per-`tid`
/// chunked flushing during `sys_munmap`.
pub fn extract_munmap_bind_flushes(
    kernel: &mut KernelState,
    mem: &mut dyn GuestMem,
    extracted: Vec<SharedWritebackSpan>,
) -> Result<VecDeque<PendingBindFlush>, Errno> {
    let mem_bytes = mem.mem_len();
    let mut bind_flushes = VecDeque::new();
    for sp in extracted {
        let eff_end = sp.end.min(mem_bytes);
        if eff_end <= sp.start {
            continue;
        }
        if kernel.vfs.is_bind_path(&sp.path) {
            bind_flushes.push_back(PendingBindFlush {
                start: sp.start,
                end: eff_end,
                path: sp.path,
                host: sp.host,
                file_off: sp.file_off,
            });
        } else {
            let bytes = read_shared_bytes(mem, sp.start, eff_end.saturating_sub(sp.start))?;
            if let Some(ino) = sp.ino {
                let _ = kernel.vfs.write_inode_at(ino, sp.file_off, &bytes, false);
            } else {
                let _ = kernel.vfs.write_at(&sp.path, sp.file_off, &bytes, false);
            }
        }
    }
    Ok(bind_flushes)
}

/// Pops the next bounded (`<= 1 MiB`) bind-mount `munmap` writeback chunk from `tid`'s extracted
/// flush queue without re-inserting into `p.mm`.
pub fn pop_munmap_bind_chunk(
    kernel: &mut KernelState,
    mem: &mut dyn GuestMem,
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
                    host: f.host.clone(),
                    file_off: f.file_off.saturating_add(take),
                },
            );
        }
        let bytes = read_shared_bytes(mem, f.start, take)?;
        return Ok(Some(BindMmapChunkFlush {
            binds,
            budget_limit: kernel.vfs.budget_limit(),
            path: f.path,
            host: f.host,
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
    mem: &mut dyn GuestMem,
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
