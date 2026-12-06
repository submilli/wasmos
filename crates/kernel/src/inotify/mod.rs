//! `inotify(7)` instances: their watches, their event queues, and what `read` returns
//! (`docs/arch.md` §12.5). The VFS hooks that produce events are in [`hooks`]; the syscalls in
//! `syscall/inotify.rs`.

#![forbid(unsafe_code)]

pub mod hooks;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, VecDeque};
use std::fmt::Write as _;
use std::sync::Arc;

use wasmos_abi::Errno;
use wasmos_abi::wire::inotify::{
    IN_ALL_EVENTS, IN_IGNORED, IN_MASK_ADD, IN_MASK_CREATE, IN_ONESHOT, IN_Q_OVERFLOW,
    encode_inotify_event, event_len,
};

use crate::budget::{BudgetGuard, MemoryBudget};
use crate::event::WaitQueue;
use crate::vfs::path::rebase_path;
use crate::vfs::{DT_DIR, DT_REG, DirEntry, ProcNode};

/// `/proc/sys/fs/inotify/max_queued_events`: Linux's default. Past it one `IN_Q_OVERFLOW` is
/// queued and further events are dropped until the queue is read.
pub const MAX_QUEUED_EVENTS: usize = 16_384;
/// `/proc/sys/fs/inotify/max_user_instances`, for the whole OS (the guest is one user).
pub const MAX_USER_INSTANCES: usize = 128;
/// `/proc/sys/fs/inotify/max_user_watches`, for the whole OS.
pub const MAX_USER_WATCHES: usize = 65_536;
/// What an instance, a watch and a queued event are charged to the memory budget, besides the
/// bytes of their path or name.
const INSTANCE_BYTES: u64 = 1_024;
const WATCH_BYTES: u64 = 128;
const EVENT_BYTES: u64 = 64;

/// How a watch recognises its object. An overlay inode is known by number under the kernel
/// lock, so hard links and renames need nothing more. A bind-mounted file is known by the path
/// the guest reaches it by, which follows the renames the guest makes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WatchTarget {
    Local(u64),
    Path,
}

/// What `inotify_add_watch` found at its path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WatchSpec {
    pub path: String,
    pub target: WatchTarget,
    /// Mount ID and inode, so a second watch on the same object gets the same descriptor.
    pub key: (u32, u64),
    pub is_dir: bool,
}

struct Watch {
    spec: WatchSpec,
    mask: u32,
    _charge: BudgetGuard,
}

impl Watch {
    fn matches(&self, path: &str, local: Option<u64>) -> bool {
        match self.spec.target {
            WatchTarget::Local(ino) => local == Some(ino),
            WatchTarget::Path => self.spec.path == path,
        }
    }
}

/// One queued event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub wd: i32,
    pub mask: u32,
    pub cookie: u32,
    pub name: String,
}

struct Queued {
    ev: Event,
    _charge: Option<BudgetGuard>,
}

/// One inotify instance: what an `inotify_init1` descriptor's open file description names.
pub struct Instance {
    pub wq: WaitQueue,
    watches: BTreeMap<i32, Watch>,
    last_wd: i32,
    queue: VecDeque<Queued>,
    queued_bytes: usize,
    overflow_queued: bool,
    _charge: BudgetGuard,
}

impl Instance {
    /// Bytes the queued events take in a `read` (`FIONREAD`).
    #[must_use]
    pub fn readable_bytes(&self) -> usize {
        self.queued_bytes
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    /// Queues `ev` unless it repeats the event at the tail. A full queue, or a budget that
    /// cannot hold the event, gets one `IN_Q_OVERFLOW` instead, as Linux does.
    fn push(&mut self, ev: Event, budget: &Arc<MemoryBudget>) {
        if self.queue.len() >= MAX_QUEUED_EVENTS {
            self.push_overflow();
            return;
        }
        if self.queue.back().is_some_and(|q| q.ev == ev) {
            return;
        }
        let name_bytes = u64::try_from(ev.name.len()).unwrap_or(u64::MAX);
        let Ok(charge) = budget.try_reserve(EVENT_BYTES.saturating_add(name_bytes)) else {
            self.push_overflow();
            return;
        };
        self.queued_bytes = self.queued_bytes.saturating_add(event_len(ev.name.len()));
        self.queue.push_back(Queued { ev, _charge: Some(charge) });
    }

    fn push_overflow(&mut self) {
        if self.overflow_queued {
            return;
        }
        self.overflow_queued = true;
        self.queued_bytes = self.queued_bytes.saturating_add(event_len(0));
        let ev = Event { wd: -1, mask: IN_Q_OVERFLOW, cookie: 0, name: String::new() };
        self.queue.push_back(Queued { ev, _charge: None });
    }

    /// Takes as many whole events as fit in `max_len` bytes: `None` when the queue is empty,
    /// `EINVAL` when the first event does not fit.
    pub fn read(&mut self, max_len: usize) -> Result<Option<Vec<u8>>, Errno> {
        let Some(first) = self.queue.front() else {
            return Ok(None);
        };
        if event_len(first.ev.name.len()) > max_len {
            return Err(Errno::Einval);
        }
        let mut out = Vec::new();
        while let Some(q) = self.queue.front() {
            let n = event_len(q.ev.name.len());
            if out.len().saturating_add(n) > max_len {
                break;
            }
            let Some(q) = self.queue.pop_front() else { break };
            out.extend_from_slice(&encode_inotify_event(q.ev.wd, q.ev.mask, q.ev.cookie, q.ev.name.as_bytes()));
            self.queued_bytes = self.queued_bytes.saturating_sub(n);
            if q.ev.mask == IN_Q_OVERFLOW {
                self.overflow_queued = false;
            }
        }
        Ok(Some(out))
    }

    fn alloc_wd(&self) -> Option<i32> {
        let mut wd = self.last_wd;
        for _ in 0..=MAX_USER_WATCHES {
            wd = if wd == i32::MAX { 1 } else { wd.saturating_add(1) };
            if !self.watches.contains_key(&wd) {
                return Some(wd);
            }
        }
        None
    }

    /// Removes watch `wd` and queues its `IN_IGNORED`.
    fn drop_watch(&mut self, wd: i32, budget: &Arc<MemoryBudget>) -> bool {
        if self.watches.remove(&wd).is_none() {
            return false;
        }
        self.push(Event { wd, mask: IN_IGNORED, cookie: 0, name: String::new() }, budget);
        true
    }
}

/// Every inotify instance of the OS.
#[derive(Default)]
pub struct InotifyTable {
    instances: BTreeMap<u64, Instance>,
    next_id: u64,
    watch_count: usize,
    next_cookie: u32,
}

impl InotifyTable {
    /// Whether any watch exists. The VFS hooks do nothing else while none does.
    #[must_use]
    pub fn has_watches(&self) -> bool {
        self.watch_count > 0
    }

    /// A new instance: `EMFILE` past [`MAX_USER_INSTANCES`], `ENOMEM` if the budget is spent.
    pub fn create(&mut self, budget: &Arc<MemoryBudget>) -> Result<u64, Errno> {
        if self.instances.len() >= MAX_USER_INSTANCES {
            return Err(Errno::Emfile);
        }
        let charge = budget.try_reserve(INSTANCE_BYTES).map_err(|_| Errno::Enomem)?;
        self.next_id = self.next_id.saturating_add(1);
        let inst = Instance {
            wq: WaitQueue::new(),
            watches: BTreeMap::new(),
            last_wd: 0,
            queue: VecDeque::new(),
            queued_bytes: 0,
            overflow_queued: false,
            _charge: charge,
        };
        self.instances.insert(self.next_id, inst);
        Ok(self.next_id)
    }

    /// The last description of instance `id` closed: it goes, with its watches.
    pub fn close(&mut self, id: u64) -> Option<WaitQueue> {
        let inst = self.instances.remove(&id)?;
        self.watch_count = self.watch_count.saturating_sub(inst.watches.len());
        Some(inst.wq)
    }

    #[must_use]
    pub fn get(&self, id: u64) -> Option<&Instance> {
        self.instances.get(&id)
    }

    pub fn get_mut(&mut self, id: u64) -> Option<&mut Instance> {
        self.instances.get_mut(&id)
    }

    /// `inotify_add_watch` on instance `id` once its path is resolved: the descriptor of the
    /// object's watch, made or updated as `mask` says.
    pub fn add_watch(&mut self, id: u64, spec: WatchSpec, mask: u32, budget: &Arc<MemoryBudget>) -> Result<i32, Errno> {
        let total = self.watch_count;
        let inst = self.instances.get_mut(&id).ok_or(Errno::Ebadf)?;
        if let Some((&wd, w)) = inst.watches.iter_mut().find(|(_, w)| w.spec.key == spec.key) {
            if mask & IN_MASK_CREATE != 0 {
                return Err(Errno::Eexist);
            }
            w.mask = if mask & IN_MASK_ADD != 0 { w.mask | (mask & !IN_MASK_ADD) } else { mask };
            w.spec.path = spec.path;
            return Ok(wd);
        }
        if total >= MAX_USER_WATCHES {
            return Err(Errno::Enospc);
        }
        let path_bytes = u64::try_from(spec.path.len()).unwrap_or(u64::MAX);
        let charge = budget.try_reserve(WATCH_BYTES.saturating_add(path_bytes)).map_err(|_| Errno::Enomem)?;
        let wd = inst.alloc_wd().ok_or(Errno::Enospc)?;
        inst.last_wd = wd;
        let mask = mask & !(IN_MASK_ADD | IN_MASK_CREATE);
        inst.watches.insert(wd, Watch { spec, mask, _charge: charge });
        self.watch_count = self.watch_count.saturating_add(1);
        Ok(wd)
    }

    /// `inotify_rm_watch`: `EINVAL` for a descriptor the instance does not have.
    pub fn rm_watch(&mut self, id: u64, wd: i32, budget: &Arc<MemoryBudget>) -> Result<WaitQueue, Errno> {
        let inst = self.instances.get_mut(&id).ok_or(Errno::Ebadf)?;
        if !inst.drop_watch(wd, budget) {
            return Err(Errno::Einval);
        }
        self.watch_count = self.watch_count.saturating_sub(1);
        Ok(inst.wq.clone())
    }

    /// Queues an event with `mask`, `cookie` and `name` for every watch on the object `path`
    /// (and `local`, its overlay inode) names that asked for it, and returns the wait queues of
    /// the instances that got one. A one-shot watch goes after its first event.
    pub fn dispatch(
        &mut self,
        (path, local): (&str, Option<u64>),
        (mask, cookie, name): (u32, u32, &str),
        budget: &Arc<MemoryBudget>,
    ) -> Vec<WaitQueue> {
        let mut woken = Vec::new();
        let mut dropped = 0_usize;
        for inst in self.instances.values_mut() {
            let hits: Vec<(i32, bool)> = inst
                .watches
                .iter()
                .filter(|(_, w)| w.mask & mask & IN_ALL_EVENTS != 0 && w.matches(path, local))
                .map(|(&wd, w)| (wd, w.mask & IN_ONESHOT != 0))
                .collect();
            for &(wd, oneshot) in &hits {
                inst.push(Event { wd, mask, cookie, name: name.to_string() }, budget);
                if oneshot && inst.drop_watch(wd, budget) {
                    dropped = dropped.saturating_add(1);
                }
            }
            if !hits.is_empty() {
                woken.push(inst.wq.clone());
            }
        }
        self.watch_count = self.watch_count.saturating_sub(dropped);
        woken
    }

    /// The object `path` (`local`) named is gone: its watches go, each with an `IN_IGNORED`.
    pub fn drop_watches(&mut self, (path, local): (&str, Option<u64>), budget: &Arc<MemoryBudget>) -> Vec<WaitQueue> {
        let mut woken = Vec::new();
        let mut dropped = 0_usize;
        for inst in self.instances.values_mut() {
            let wds: Vec<i32> =
                inst.watches.iter().filter(|(_, w)| w.matches(path, local)).map(|(&wd, _)| wd).collect();
            for &wd in &wds {
                if inst.drop_watch(wd, budget) {
                    dropped = dropped.saturating_add(1);
                }
            }
            if !wds.is_empty() {
                woken.push(inst.wq.clone());
            }
        }
        self.watch_count = self.watch_count.saturating_sub(dropped);
        woken
    }

    /// `old`, or a directory above it, was renamed to `new`: watches follow it.
    pub fn rebase(&mut self, old: &str, new: &str) {
        self.each_path(|p| rebase_path(p, old, new));
    }

    /// `RENAME_EXCHANGE` of `a` and `b`.
    pub fn swap(&mut self, a: &str, b: &str) {
        self.each_path(|p| rebase_path(p, a, b).or_else(|| rebase_path(p, b, a)));
    }

    fn each_path(&mut self, mut f: impl FnMut(&str) -> Option<String>) {
        for w in self.instances.values_mut().flat_map(|i| i.watches.values_mut()) {
            if let Some(moved) = f(&w.spec.path) {
                w.spec.path = moved;
            }
        }
    }

    /// Whether a watch on `path` says it is a directory: all a hook knows of a bind-mounted
    /// object without asking the host.
    #[must_use]
    pub fn path_is_dir(&self, path: &str) -> bool {
        self.instances.values().flat_map(|i| i.watches.values()).any(|w| w.spec.is_dir && w.spec.path == path)
    }

    /// A new cookie tying an `IN_MOVED_FROM` to its `IN_MOVED_TO`; never 0.
    pub fn next_cookie(&mut self) -> u32 {
        self.next_cookie = self.next_cookie.checked_add(1).unwrap_or(1);
        self.next_cookie
    }

    /// The `inotify` lines of `/proc/<pid>/fdinfo/<fd>` for instance `id`, one per watch.
    #[must_use]
    pub fn fdinfo(&self, id: u64) -> String {
        let mut s = String::new();
        for (wd, w) in self.instances.get(&id).map(|i| i.watches.iter()).into_iter().flatten() {
            let (mnt, ino) = w.spec.key;
            let mask = w.mask & !IN_ONESHOT;
            let _ = writeln!(s, "inotify wd:{wd:x} ino:{ino:x} sdev:{mnt:x} mask:{mask:x} ignored_mask:0");
        }
        s
    }
}

/// `/proc/sys/fs`, `/proc/sys/fs/inotify` and the limits above in it, read-only.
#[must_use]
pub fn proc_sys_node(norm_path: &str) -> Option<ProcNode> {
    let de = |ino: u64, dtype: u8, name: &str| DirEntry { ino, dtype, name: name.to_string() };
    let value = match norm_path {
        "/proc/sys/fs" => return Some(ProcNode::Dir(vec![de(28, DT_DIR, "."), de(17, DT_DIR, ".."), de(29, DT_DIR, "inotify")])),
        "/proc/sys/fs/inotify" => {
            return Some(ProcNode::Dir(vec![
                de(29, DT_DIR, "."), de(28, DT_DIR, ".."), de(30, DT_REG, "max_queued_events"),
                de(31, DT_REG, "max_user_instances"), de(32, DT_REG, "max_user_watches"),
            ]));
        }
        "/proc/sys/fs/inotify/max_queued_events" => MAX_QUEUED_EVENTS,
        "/proc/sys/fs/inotify/max_user_instances" => MAX_USER_INSTANCES,
        "/proc/sys/fs/inotify/max_user_watches" => MAX_USER_WATCHES,
        _ => return None,
    };
    Some(ProcNode::File(format!("{value}\n").into_bytes()))
}
