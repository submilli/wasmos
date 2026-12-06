//! The instance table alone: descriptors, masks, the queue and its limits, `read` framing.

#![allow(clippy::panic)]

use std::sync::Arc;

use wasmos_abi::Errno;
use wasmos_abi::wire::inotify::{
    IN_CREATE, IN_IGNORED, IN_MASK_ADD, IN_MASK_CREATE, IN_MODIFY, IN_ONESHOT, IN_Q_OVERFLOW,
    event_len,
};

use super::*;
use crate::budget::MemoryBudget;

fn budget() -> Arc<MemoryBudget> {
    MemoryBudget::new(64 << 20)
}

fn spec(path: &str, ino: u64) -> WatchSpec {
    WatchSpec { path: path.to_string(), target: WatchTarget::Local(ino), key: (1, ino), is_dir: true }
}

/// Every queued event of instance `id`, decoded.
fn drain(t: &mut InotifyTable, id: u64) -> Vec<(i32, u32, u32, String)> {
    let mut out = Vec::new();
    let Some(Ok(Some(raw))) = t.get_mut(id).map(|i| i.read(1 << 20)) else {
        return out;
    };
    let mut rest = raw.as_slice();
    while rest.len() >= 16 {
        let word = |at: usize| rest.get(at..at.saturating_add(4)).and_then(|b| <[u8; 4]>::try_from(b).ok()).map_or(0, u32::from_le_bytes);
        let len = usize::try_from(word(12)).unwrap_or(0);
        let name = rest.get(16..16_usize.saturating_add(len)).unwrap_or(&[]);
        let name = String::from_utf8_lossy(name).trim_end_matches('\0').to_string();
        out.push((i32::from_ne_bytes(word(0).to_ne_bytes()), word(4), word(8), name));
        rest = rest.get(16_usize.saturating_add(len)..).unwrap_or(&[]);
    }
    out
}

fn ev(t: &mut InotifyTable, path: &str, ino: u64, mask: u32, name: &str) {
    let b = budget();
    let _ = t.dispatch((path, Some(ino)), (mask, 0, name), &b);
}

#[test]
fn the_same_object_keeps_its_descriptor_and_mask_add_merges() {
    let b = budget();
    let mut t = InotifyTable::default();
    let id = t.create(&b).unwrap_or(0);
    assert_eq!(t.add_watch(id, spec("/d", 5), IN_CREATE, &b), Ok(1));
    assert_eq!(t.add_watch(id, spec("/e", 6), IN_CREATE, &b), Ok(2));
    assert_eq!(t.add_watch(id, spec("/d", 5), IN_MODIFY | IN_MASK_ADD, &b), Ok(1));
    assert_eq!(t.add_watch(id, spec("/d", 5), IN_MODIFY | IN_MASK_CREATE, &b), Err(Errno::Eexist));
    ev(&mut t, "/d", 5, IN_CREATE, "x");
    ev(&mut t, "/d", 5, IN_MODIFY, "x");
    assert_eq!(drain(&mut t, id).len(), 2);
    // Without IN_MASK_ADD the mask is replaced.
    assert_eq!(t.add_watch(id, spec("/d", 5), IN_MODIFY, &b), Ok(1));
    ev(&mut t, "/d", 5, IN_CREATE, "y");
    assert!(drain(&mut t, id).is_empty());
    assert!(t.fdinfo(id).contains("inotify wd:1 ino:5 sdev:1 mask:2 ignored_mask:0\n"));
}

#[test]
fn rm_watch_queues_ignored_and_unknown_descriptors_are_einval() {
    let b = budget();
    let mut t = InotifyTable::default();
    let id = t.create(&b).unwrap_or(0);
    let wd = t.add_watch(id, spec("/d", 5), IN_CREATE, &b).unwrap_or(0);
    assert!(t.has_watches());
    assert!(t.rm_watch(id, wd, &b).is_ok());
    assert_eq!(t.rm_watch(id, wd, &b).map(|_| ()), Err(Errno::Einval));
    assert!(!t.has_watches());
    assert_eq!(drain(&mut t, id), vec![(wd, IN_IGNORED, 0, String::new())]);
    // Descriptors are not reused at once.
    assert_eq!(t.add_watch(id, spec("/d", 5), IN_CREATE, &b), Ok(2));
}

#[test]
fn a_oneshot_watch_goes_after_its_first_event() {
    let b = budget();
    let mut t = InotifyTable::default();
    let id = t.create(&b).unwrap_or(0);
    let wd = t.add_watch(id, spec("/d", 5), IN_CREATE | IN_ONESHOT, &b).unwrap_or(0);
    ev(&mut t, "/d", 5, IN_CREATE, "a");
    ev(&mut t, "/d", 5, IN_CREATE, "b");
    assert_eq!(drain(&mut t, id), vec![(wd, IN_CREATE, 0, "a".into()), (wd, IN_IGNORED, 0, String::new())]);
    assert!(!t.has_watches());
}

#[test]
fn identical_events_at_the_tail_coalesce() {
    let b = budget();
    let mut t = InotifyTable::default();
    let id = t.create(&b).unwrap_or(0);
    let wd = t.add_watch(id, spec("/d", 5), IN_MODIFY | IN_CREATE, &b).unwrap_or(0);
    for _ in 0..3 {
        ev(&mut t, "/d", 5, IN_MODIFY, "f");
    }
    ev(&mut t, "/d", 5, IN_CREATE, "g");
    ev(&mut t, "/d", 5, IN_MODIFY, "f");
    let got = drain(&mut t, id);
    assert_eq!(got.iter().map(|e| (e.0, e.1)).collect::<Vec<_>>(), vec![(wd, IN_MODIFY), (wd, IN_CREATE), (wd, IN_MODIFY)]);
}

#[test]
fn a_full_queue_gets_one_overflow_event() {
    let b = budget();
    let mut t = InotifyTable::default();
    let id = t.create(&b).unwrap_or(0);
    let _ = t.add_watch(id, spec("/d", 5), IN_CREATE, &b);
    for i in 0..MAX_QUEUED_EVENTS.saturating_add(10) {
        ev(&mut t, "/d", 5, IN_CREATE, &format!("f{i}"));
    }
    let n = t.get(id).map_or(0, |i| i.queue.len());
    assert_eq!(n, MAX_QUEUED_EVENTS.saturating_add(1));
    let got = drain(&mut t, id);
    assert_eq!(got.len(), MAX_QUEUED_EVENTS.saturating_add(1));
    assert_eq!(got.last(), Some(&(-1, IN_Q_OVERFLOW, 0, String::new())));
    assert_eq!(t.get(id).map(Instance::readable_bytes), Some(0));
}

#[test]
fn read_returns_whole_events_and_einval_when_the_first_does_not_fit() {
    let b = budget();
    let mut t = InotifyTable::default();
    let id = t.create(&b).unwrap_or(0);
    let _ = t.add_watch(id, spec("/d", 5), IN_CREATE, &b);
    ev(&mut t, "/d", 5, IN_CREATE, "first");
    ev(&mut t, "/d", 5, IN_CREATE, "second");
    let one = event_len(5);
    assert_eq!(t.get(id).map(Instance::readable_bytes), Some(one.saturating_mul(2)));
    let inst = t.get_mut(id);
    let Some(inst) = inst else { panic!("no instance") };
    assert_eq!(inst.read(one.saturating_sub(1)), Err(Errno::Einval));
    assert_eq!(inst.read(one.saturating_add(10)).map(|r| r.map(|v| v.len())), Ok(Some(one)));
    assert_eq!(inst.read(one).map(|r| r.map(|v| v.len())), Ok(Some(one)));
    assert_eq!(inst.read(one), Ok(None));
}

#[test]
fn instances_and_watches_are_limited() {
    let b = budget();
    let mut t = InotifyTable::default();
    let ids: Vec<u64> = (0..MAX_USER_INSTANCES).filter_map(|_| t.create(&b).ok()).collect();
    assert_eq!(ids.len(), MAX_USER_INSTANCES);
    assert_eq!(t.create(&b), Err(Errno::Emfile));
    let first = ids.first().copied().unwrap_or(0);
    assert!(t.close(first).is_some());
    assert!(t.create(&b).is_ok());
    let tiny = MemoryBudget::new(0);
    let mut u = InotifyTable::default();
    assert_eq!(u.create(&tiny), Err(Errno::Enomem));
}

#[test]
fn proc_sys_shows_the_limits() {
    let file = |p: &str| match proc_sys_node(p) {
        Some(ProcNode::File(b)) => String::from_utf8_lossy(&b).into_owned(),
        _ => String::new(),
    };
    assert_eq!(file("/proc/sys/fs/inotify/max_queued_events"), "16384\n");
    assert_eq!(file("/proc/sys/fs/inotify/max_user_instances"), "128\n");
    assert_eq!(file("/proc/sys/fs/inotify/max_user_watches"), "65536\n");
    assert!(matches!(proc_sys_node("/proc/sys/fs/inotify"), Some(ProcNode::Dir(d)) if d.len() == 5));
    assert!(proc_sys_node("/proc/sys/fs/nothing").is_none());
}
