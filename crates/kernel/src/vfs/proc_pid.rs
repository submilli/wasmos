//! `/proc/<pid>/…`: one process's entries, and `task/<tid>/…` for each of its threads.

#![forbid(unsafe_code)]

use wasmos_abi::Errno;
use wasmos_abi::linux::{DT_DIR, DT_LNK, DT_REG};

use super::{ProcEntrySnapshot, ProcNode, de, join_nul};

/// The link `ns/pid` names: Linux's initial PID namespace, which every process of an OS shares.
const PID_NAMESPACE: &str = "pid:[4026531836]";

const MOUNTINFO: &[u8] = b"1 1 0:1 / / rw - rootfs rootfs rw\n2 1 0:2 / /proc rw,nosuid,nodev,noexec - proc proc rw\n3 1 0:3 / /dev rw - devtmpfs devtmpfs rw\n4 1 0:4 / /sys ro,nosuid,nodev,noexec - sysfs sysfs ro\n5 4 0:5 / /sys/fs/cgroup ro,nosuid,nodev,noexec - cgroup2 cgroup2 ro\n";

/// `stat` of the process (`id` its PID) or of one of its threads (`id` the TID).
fn stat(id: i32, state: char, p: &ProcEntrySnapshot) -> ProcNode {
    let vsize = p.vm_size_bytes.max(65_536);
    let rss = p.vm_rss_bytes >> 12;
    let threads = p.num_threads.max(1);
    ProcNode::File(
        format!(
            "{id} ({}) {state} {} {} {} 0 {} 0 0 0 0 0 {} {} {} {} 20 0 {threads} 0 {} {vsize} {rss} 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0\n",
            p.comm, p.ppid, p.pgid, p.sid, p.pgid,
            p.utime_ticks, p.stime_ticks, p.cutime_ticks, p.cstime_ticks, p.start_ticks,
        )
        .into_bytes(),
    )
}

/// The word Linux's `status` puts after the state letter.
fn state_name(state: char) -> &'static str {
    match state {
        'R' => "running",
        'T' => "stopped",
        'Z' => "zombie",
        'X' => "dead",
        _ => "sleeping",
    }
}

/// `status` of the process or of its thread `tid`.
fn status(tid: i32, state: char, p: &ProcEntrySnapshot) -> ProcNode {
    let vm_kb = (p.vm_size_bytes >> 10).max(64);
    let rss_kb = p.vm_rss_bytes >> 10;
    let threads = p.num_threads.max(1);
    ProcNode::File(
        format!(
            "Name:\t{}\nState:\t{state} ({})\nTgid:\t{}\nPid:\t{tid}\nPPid:\t{}\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\nVmPeak:\t{vm_kb:8} kB\nVmSize:\t{vm_kb:8} kB\nVmRSS:\t{rss_kb:8} kB\nRssAnon:\t{rss_kb:8} kB\nRssFile:\t       0 kB\nRssShmem:\t       0 kB\nThreads:\t{threads}\n",
            p.comm, state_name(state), p.pid, p.ppid,
        )
        .into_bytes(),
    )
}

/// `task/<tid>/children`: the PIDs of the process's children, each followed by a space. Linux
/// lists a child under the thread that created it; the kernel does not record which thread that
/// was, so every child is listed under the main thread and none under the others.
fn children(tid: i32, p: &ProcEntrySnapshot) -> ProcNode {
    let mut out = String::new();
    if tid == p.pid {
        for child in &p.children {
            out.push_str(&child.to_string());
            out.push(' ');
        }
    }
    ProcNode::File(out.into_bytes())
}

fn task(tid: i32, state: char, p: &ProcEntrySnapshot, rest: &[&str]) -> Result<ProcNode, Errno> {
    match rest {
        [] => Ok(ProcNode::Dir(vec![
            de(1, DT_DIR, "."), de(1, DT_DIR, ".."), de(2, DT_REG, "stat"),
            de(3, DT_REG, "status"), de(4, DT_REG, "comm"), de(5, DT_REG, "children"),
        ])),
        ["stat"] => Ok(stat(tid, state, p)),
        ["status"] => Ok(status(tid, state, p)),
        ["comm"] => Ok(ProcNode::File(format!("{}\n", p.comm).into_bytes())),
        ["children"] => Ok(children(tid, p)),
        _ => Err(Errno::Enoent),
    }
}

/// The node at `/proc/<pid>/<parts[1..]>` (`parts[0]` is the PID).
pub(super) fn lookup(pid: i32, p: &ProcEntrySnapshot, parts: &[&str]) -> Result<ProcNode, Errno> {
    match parts {
        [_] => Ok(ProcNode::Dir(vec![
            de(1, DT_DIR, "."), de(1, DT_DIR, ".."), de(2, DT_REG, "stat"),
            de(3, DT_REG, "status"), de(4, DT_REG, "cmdline"), de(5, DT_REG, "comm"),
            de(6, DT_LNK, "exe"), de(7, DT_LNK, "cwd"), de(8, DT_DIR, "fd"),
            de(9, DT_REG, "environ"), de(10, DT_REG, "statm"), de(11, DT_REG, "cgroup"),
            de(12, DT_REG, "mountinfo"), de(13, DT_REG, "dyncall"), de(14, DT_DIR, "task"),
            de(15, DT_DIR, "ns"),
        ])),
        [_, "cgroup"] => Ok(ProcNode::File(b"0::/\n".to_vec())),
        [_, "mountinfo"] => Ok(ProcNode::File(MOUNTINFO.to_vec())),
        [_, "dyncall"] => Ok(ProcNode::File(p.dyncall.render().into_bytes())),
        [_, "comm"] => Ok(ProcNode::File(format!("{}\n", p.comm).into_bytes())),
        [_, "cmdline"] => Ok(join_nul(&p.argv)),
        [_, "environ"] => Ok(join_nul(&p.env)),
        [_, "statm"] => {
            let vsize_pages = (p.vm_size_bytes >> 12).max(1);
            let rss_pages = p.vm_rss_bytes >> 12;
            Ok(ProcNode::File(format!("{vsize_pages} {rss_pages} 0 1 0 {rss_pages} 0\n").into_bytes()))
        }
        [_, "stat"] => Ok(stat(pid, p.state, p)),
        [_, "status"] => Ok(status(pid, p.state, p)),
        [_, "exe"] => Ok(ProcNode::Symlink(p.exe.clone())),
        [_, "cwd"] => Ok(ProcNode::Symlink(p.cwd.clone())),
        [_, "fd"] => {
            let mut entries = vec![de(1, DT_DIR, "."), de(1, DT_DIR, "..")];
            for &(fd, _) in &p.fds {
                let ino = u64::try_from(fd.max(0)).unwrap_or(0).saturating_add(10);
                entries.push(de(ino, DT_LNK, fd.to_string()));
            }
            Ok(ProcNode::Dir(entries))
        }
        [_, "fd", fd] => {
            let fd = fd.parse::<i32>().map_err(|_| Errno::Enoent)?;
            p.fd_link(fd).map(|t| ProcNode::Symlink(t.to_string())).ok_or(Errno::Enoent)
        }
        [_, "ns"] => Ok(ProcNode::Dir(vec![de(1, DT_DIR, "."), de(1, DT_DIR, ".."), de(2, DT_LNK, "pid")])),
        [_, "ns", "pid"] => Ok(ProcNode::Symlink(PID_NAMESPACE.to_string())),
        [_, "task"] => {
            let mut entries = vec![de(1, DT_DIR, "."), de(1, DT_DIR, "..")];
            for &(tid, _) in &p.tasks {
                let ino = u64::try_from(tid.max(0)).unwrap_or(0).saturating_add(1000);
                entries.push(de(ino, DT_DIR, tid.to_string()));
            }
            Ok(ProcNode::Dir(entries))
        }
        [_, "task", tid, rest @ ..] => {
            let tid = tid.parse::<i32>().map_err(|_| Errno::Enoent)?;
            let &(tid, state) = p.tasks.iter().find(|(t, _)| *t == tid).ok_or(Errno::Enoent)?;
            task(tid, state, p, rest)
        }
        _ => Err(Errno::Enoent),
    }
}
