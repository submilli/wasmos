//! `/proc/<pid>/task`, `ns/pid` and `/proc/self` as Linux shows them to process supervisors.

use std::collections::BTreeMap;

use super::{BaseImage, DT_DIR, ProcEntrySnapshot, ProcView, Vfs};
use crate::budget::MemoryBudget;

fn view() -> ProcView {
    let proc = |pid: i32, ppid: i32, tasks: Vec<(i32, char)>, children: Vec<i32>| ProcEntrySnapshot {
        pid,
        ppid,
        pgid: 7,
        sid: 1,
        state: 'R',
        comm: "node".to_string(),
        exe: "/usr/bin/node".to_string(),
        cwd: "/".to_string(),
        argv: vec!["node".to_string()],
        env: Vec::new(),
        vm_size_bytes: 1 << 20,
        vm_rss_bytes: 1 << 20,
        num_threads: tasks.len(),
        fds: Vec::new(),
        fdinfo: Vec::new(),
        dyncall: crate::dyncall_counts::DyncallCounts::default(),
        utime_ticks: 0,
        stime_ticks: 0,
        cutime_ticks: 0,
        cstime_ticks: 0,
        start_ticks: 99,
        oom_score_adj: 0,
        rlimits: crate::rlimit::Rlimits::DEFAULT,
        tasks,
        children,
    };
    let mut procs = BTreeMap::new();
    procs.insert(7, proc(7, 1, vec![(7, 'R'), (9, 'S')], vec![8]));
    procs.insert(8, proc(8, 7, vec![(8, 'S')], Vec::new()));
    ProcView {
        current_pid: 7,
        current_tid: 7,
        mounts: Default::default(),
        vcpu_count: 1,
        mem_total_bytes: 64 << 20,
        mem_used_bytes: 0,
        mem_oom_count: 0,
        mem_oom_kill_count: 0,
        pids_max: crate::state::DEFAULT_PIDS_MAX,
        pids_current: 3,
        pids_max_events: 0,
        uptime_ticks: 500,
        boot_time_secs: 0,
        procs,
    }
}

fn text(vfs: &Vfs, path: &str, view: &ProcView) -> String {
    vfs.read_all(path, view).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default()
}

#[test]
fn task_lists_each_thread_with_its_own_stat_and_the_children_under_the_main_thread() {
    let vfs = Vfs::from_base_image(&BaseImage::new(), MemoryBudget::new(4 << 20));
    let view = view();
    let tids: Vec<String> = vfs
        .readdir("/proc/7/task", &view)
        .unwrap_or_default()
        .into_iter()
        .filter(|e| e.dtype == DT_DIR && e.name != "." && e.name != "..")
        .map(|e| e.name)
        .collect();
    assert_eq!(tids, ["7", "9"]);
    let fields = |path: &str| text(&vfs, path, &view).split(' ').map(str::to_string).collect::<Vec<_>>();
    let thread = fields("/proc/7/task/9/stat");
    // pid (comm) state ppid pgrp: a thread reports its TID, its own state and its process's group.
    assert_eq!(thread.get(..5).map(<[String]>::to_vec), Some(["9", "(node)", "S", "1", "7"].map(String::from).to_vec()));
    assert_eq!(thread.get(21).map(String::as_str), Some("99"));
    assert!(text(&vfs, "/proc/7/task/9/status", &view).contains("Tgid:\t7\nPid:\t9\n"));
    assert_eq!(text(&vfs, "/proc/7/task/7/children", &view), "8 ");
    assert_eq!(text(&vfs, "/proc/7/task/9/children", &view), "");
    assert!(vfs.read_all("/proc/7/task/8/stat", &view).is_err(), "8 is a process, not a thread of 7");
}

#[test]
fn self_is_a_relative_link_and_every_process_shares_one_pid_namespace() {
    let vfs = Vfs::from_base_image(&BaseImage::new(), MemoryBudget::new(4 << 20));
    let view = view();
    assert_eq!(vfs.readlink("/proc/self", &view), Ok("7".to_string()));
    let comm = vfs.resolve_path("/", "/proc/self/task/7/comm", true, &view);
    assert_eq!(comm.as_deref(), Ok("/proc/7/task/7/comm"));
    assert_eq!(text(&vfs, "/proc/7/task/7/comm", &view), "node\n");
    let ns = vfs.readlink("/proc/7/ns/pid", &view);
    assert_eq!(ns, Ok("pid:[4026531836]".to_string()));
    assert_eq!(vfs.readlink("/proc/8/ns/pid", &view), ns);
}

#[test]
fn oom_score_adj_is_the_one_file_under_a_pid_a_write_changes() {
    use super::{ProcFs, ProcTunable};
    let vfs = Vfs::from_base_image(&BaseImage::new(), MemoryBudget::new(4 << 20));
    let mut view = view();
    if let Some(p) = view.procs.get_mut(&8) {
        p.oom_score_adj = -500;
    }
    assert_eq!(ProcFs::tunable("/proc/8/oom_score_adj"), Some((8, ProcTunable::OomScoreAdj)));
    for other in ["/proc/8/oom_score", "/proc/self/oom_score_adj", "/proc/8/task/8/oom_score_adj", "/proc/0/oom_score_adj"] {
        assert_eq!(ProcFs::tunable(other), None, "{other}");
    }
    assert_eq!(text(&vfs, "/proc/8/oom_score_adj", &view), "-500\n");
    // 1 MiB of 64 MiB resident is 15 thousandths: (1000 + 15 - 500) * 2 / 3.
    assert_eq!(text(&vfs, "/proc/8/oom_score", &view), "343\n");
    assert_eq!(text(&vfs, "/proc/7/oom_score", &view), "676\n");
}

#[test]
fn limits_is_a_read_only_table_of_the_process_s_rlimits() {
    let vfs = Vfs::from_base_image(&BaseImage::new(), MemoryBudget::new(4 << 20));
    let mut view = view();
    if let Some(p) = view.procs.get_mut(&8) {
        p.rlimits = p.rlimits.with(wasmos_abi::linux::RLIMIT_CORE, (1_048_576, 1_048_576));
    }
    let listed = vfs.readdir("/proc/7", &view).unwrap_or_default().into_iter().any(|e| e.name == "limits");
    assert!(listed);
    assert_eq!(vfs.stat("/proc/8/limits", &view).map(|st| st.mode & 0o7777), Ok(0o444));
    assert_eq!(super::ProcFs::tunable("/proc/8/limits"), None);
    let limits = text(&vfs, "/proc/8/limits", &view);
    let lines: Vec<&str> = limits.lines().collect();
    assert_eq!(lines.first(), Some(&"Limit                     Soft Limit           Hard Limit           Units     "));
    assert_eq!(lines.get(5), Some(&"Max core file size        1048576              1048576              bytes     "));
    assert_eq!(lines.get(10), Some(&"Max address space         unlimited            unlimited            bytes     "));
    let core7 = text(&vfs, "/proc/7/limits", &view).lines().nth(5).map(str::to_string);
    assert_eq!(core7.as_deref(), Some("Max core file size        unlimited            unlimited            bytes     "));
}

#[test]
fn stat_and_statm_count_pages_of_the_size_the_guest_is_told() {
    let vfs = Vfs::from_base_image(&BaseImage::new(), MemoryBudget::new(4 << 20));
    let mut view = view();
    if let Some(p) = view.procs.get_mut(&8) {
        p.vm_size_bytes = 3 << 20;
        p.vm_rss_bytes = (1 << 20) + 1;
    }
    // 64 KiB pages (`AT_PAGESZ`): 1 MiB and a byte is 17 pages, 3 MiB is 48; vsize is in bytes.
    let stat = text(&vfs, "/proc/8/stat", &view);
    let fields: Vec<&str> = stat.split(' ').collect();
    assert_eq!(fields.get(22..24), Some(["3145728", "17"].as_slice()));
    assert_eq!(text(&vfs, "/proc/8/statm", &view), "48 17 0 1 0 17 0\n");
    // status stays in kB.
    assert!(text(&vfs, "/proc/8/status", &view).contains("VmRSS:\t    1024 kB\n"), "{}", text(&vfs, "/proc/8/status", &view));
}
