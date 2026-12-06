//! `/proc/<pid>/oom_score_adj` written the ways a shell and a runtime write it, and `btime`
//! against the start time of a process.

#![allow(clippy::panic)]

use std::time::Duration;

use wasmos_abi::Errno;
use wasmos_abi::linux::{AT_FDCWD, O_CREAT, O_EXCL, O_RDONLY, O_TRUNC, O_WRONLY, S_IFMT, S_IFREG};
use wasmos_abi::wire::IoVec;

use crate::clock::Clock;
use crate::mem::{GuestMem, GuestMemExt};
use crate::state::tests::insert_test_proc_and_thread;
use crate::syscall::fs::sys_openat;
use crate::syscall::io::{sys_close, sys_pwrite64, sys_read, sys_write, sys_writev};
use crate::syscall::{SyscallHarness, SyscallOutcome};

fn open(h: &mut SyscallHarness, path: &str, flags: i32) -> Result<i32, SyscallOutcome> {
    let p = h.alloc_cstr(path);
    match h.call(|c| sys_openat(c, AT_FDCWD, p, flags, 0o666)) {
        SyscallOutcome::Done(fd) if fd >= 0 => Ok(i32::try_from(fd).unwrap_or(-1)),
        other => Err(other),
    }
}

fn write(h: &mut SyscallHarness, fd: i32, data: &[u8]) -> SyscallOutcome {
    let buf = h.alloc(64);
    assert_eq!(h.mem.write_bytes(buf, data), Ok(()));
    let len = u64::try_from(data.len()).unwrap_or(0);
    h.call(|c| sys_write(c, fd, buf, len))
}

/// What a fresh descriptor reads from `path`.
fn cat(h: &mut SyscallHarness, path: &str) -> String {
    let Ok(fd) = open(h, path, O_RDONLY) else { panic!("open {path}") };
    let buf = h.alloc(4096);
    let n = match h.call(|c| sys_read(c, fd, buf, 4096)) {
        SyscallOutcome::Done(n) => u64::try_from(n).unwrap_or(0),
        other => panic!("read {path}: {other:?}"),
    };
    assert_eq!(h.call(|c| sys_close(c, fd)), SyscallOutcome::ok(0));
    String::from_utf8(h.mem.read_bytes(buf, n).unwrap_or_default()).unwrap_or_default()
}

/// `echo <value> > path`: the shell opens with `O_CREAT | O_TRUNC`.
fn echo_into(h: &mut SyscallHarness, path: &str, value: &str) -> SyscallOutcome {
    let fd = match open(h, path, O_WRONLY | O_CREAT | O_TRUNC) {
        Ok(fd) => fd,
        Err(e) => return e,
    };
    let out = write(h, fd, format!("{value}\n").as_bytes());
    assert_eq!(h.call(|c| sys_close(c, fd)), SyscallOutcome::ok(0));
    out
}

fn adj(h: &SyscallHarness, pid: i32) -> Option<i32> {
    h.kernel.processes.get(&pid).map(|p| p.oom_score_adj)
}

#[test]
fn a_shell_redirect_sets_oom_score_adj_and_reads_show_it() {
    let mut h = SyscallHarness::new();
    assert_eq!(cat(&mut h, "/proc/self/oom_score_adj"), "0\n");
    assert_eq!(echo_into(&mut h, "/proc/self/oom_score_adj", "500"), SyscallOutcome::ok(4));
    assert_eq!(adj(&h, 1), Some(500));
    assert_eq!(cat(&mut h, "/proc/self/oom_score_adj"), "500\n");
    assert_eq!(cat(&mut h, "/proc/1/oom_score_adj"), "500\n");
    // Surrounding blanks are allowed; the bounds are inclusive.
    assert_eq!(echo_into(&mut h, "/proc/1/oom_score_adj", "  -1000 "), SyscallOutcome::ok(9));
    assert_eq!(adj(&h, 1), Some(-1000));
    assert_eq!(cat(&mut h, "/proc/self/oom_score"), "0\n", "-1000 exempts the process");
    assert_eq!(echo_into(&mut h, "/proc/1/oom_score_adj", "1000"), SyscallOutcome::ok(5));
    assert_eq!(adj(&h, 1), Some(1000));
}

#[test]
fn a_value_out_of_range_or_not_a_number_is_einval_and_changes_nothing() {
    let mut h = SyscallHarness::new();
    assert_eq!(echo_into(&mut h, "/proc/self/oom_score_adj", "-17"), SyscallOutcome::ok(4));
    for bad in ["1001", "-1001", "abc", "5 5", "0x10", "99999999999"] {
        assert_eq!(echo_into(&mut h, "/proc/self/oom_score_adj", bad), SyscallOutcome::err(Errno::Einval), "{bad}");
    }
    assert_eq!(adj(&h, 1), Some(-17));
}

#[test]
fn another_process_file_sets_that_process_and_lists_with_oom_score() {
    let mut h = SyscallHarness::new();
    insert_test_proc_and_thread(&mut h.kernel, 2, 2, 0);
    assert_eq!(echo_into(&mut h, "/proc/2/oom_score_adj", "300"), SyscallOutcome::ok(4));
    assert_eq!((adj(&h, 1), adj(&h, 2)), (Some(0), Some(300)));
    assert_eq!(cat(&mut h, "/proc/2/oom_score_adj"), "300\n");
    let view = h.kernel.build_proc_view();
    // (1000 + thousandths of memory resident + 300) * 2 / 3.
    let rss_pages = view.procs.get(&2).map_or(0, |p| p.vm_rss_bytes >> 12);
    let share = rss_pages.saturating_mul(1000).checked_div(view.mem_total_bytes >> 12).unwrap_or(0);
    let score = share.saturating_add(1300).saturating_mul(2) / 3;
    assert_eq!(cat(&mut h, "/proc/2/oom_score"), format!("{score}\n"));
    let names: Vec<String> = h.kernel.vfs.readdir("/proc/2", &view).unwrap_or_default().into_iter().map(|e| e.name).collect();
    assert!(names.iter().any(|n| n == "oom_score") && names.iter().any(|n| n == "oom_score_adj"), "{names:?}");
    let mode = h.kernel.vfs.stat("/proc/2/oom_score_adj", &view).map(|st| st.mode);
    assert_eq!(mode, Ok(S_IFREG | 0o644));
    assert_eq!(h.kernel.vfs.stat("/proc/2/oom_score", &view).map(|st| st.mode & !S_IFMT), Ok(0o444));
    // A process that is gone has no file to open.
    assert_eq!(open(&mut h, "/proc/3/oom_score_adj", O_WRONLY | O_CREAT | O_TRUNC), Err(SyscallOutcome::err(Errno::Enoent)));
}

#[test]
fn pwrite_and_writev_reach_the_process_like_write() {
    let mut h = SyscallHarness::new();
    let Ok(fd) = open(&mut h, "/proc/self/oom_score_adj", O_WRONLY) else { panic!("open") };
    let buf = h.alloc(16);
    assert_eq!(h.mem.write_bytes(buf, b"250"), Ok(()));
    assert_eq!(h.call(|c| sys_pwrite64(c, fd, buf, 3, 0)), SyscallOutcome::ok(3));
    assert_eq!(adj(&h, 1), Some(250));
    assert_eq!(h.mem.write_bytes(buf, b"-250\n"), Ok(()));
    let iov = h.alloc(16);
    assert_eq!(h.mem.write_struct(iov, &IoVec { iov_base: buf, iov_len: 5 }), Ok(()));
    assert_eq!(h.call(|c| sys_writev(c, fd, iov, 1)), SyscallOutcome::ok(5));
    assert_eq!(adj(&h, 1), Some(-250));
}

#[test]
fn only_the_tunable_opens_for_writing_and_o_excl_finds_it_there() {
    let mut h = SyscallHarness::new();
    let excl = O_WRONLY | O_CREAT | O_EXCL;
    assert_eq!(open(&mut h, "/proc/self/oom_score_adj", excl), Err(SyscallOutcome::err(Errno::Eexist)));
    assert_eq!(open(&mut h, "/proc/self/comm", O_WRONLY | O_CREAT | O_TRUNC), Err(SyscallOutcome::err(Errno::Eacces)));
    assert_eq!(open(&mut h, "/proc/self/oom_score", O_WRONLY | O_CREAT | O_TRUNC), Err(SyscallOutcome::err(Errno::Eacces)));
}

#[test]
fn btime_plus_start_time_is_when_the_process_started() {
    let mut h = SyscallHarness::new();
    let clock = std::sync::Arc::clone(&h.fake_clock);
    clock.advance(Duration::from_millis(30_250));
    insert_test_proc_and_thread(&mut h.kernel, 2, 2, 0);
    if let Some(p) = h.kernel.processes.get_mut(&2) {
        p.cpu.started_ns = 30_250_000_000;
    }
    clock.advance(Duration::from_millis(5_000));
    let stat = cat(&mut h, "/proc/stat");
    let btime = stat.lines().find_map(|l| l.strip_prefix("btime ")).and_then(|v| v.parse::<u64>().ok());
    assert_eq!(btime, Some(1_700_000_000), "{stat}");
    let pid_stat = cat(&mut h, "/proc/2/stat");
    let start_ticks = pid_stat.split(' ').nth(21).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    let born = btime.unwrap_or(0).saturating_add(start_ticks / 100);
    let started_at = clock.realtime().as_secs().saturating_sub(5);
    assert!(born.abs_diff(started_at) <= 1, "born {born}, started {started_at}");
    assert_eq!(cat(&mut h, "/proc/uptime"), "35.25 35.25\n");
    assert!(stat.contains("cpu0 100 0 50 3525 0"), "{stat}");
}
