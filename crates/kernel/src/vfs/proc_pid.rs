//! `/proc/<pid>/…`: one process's entries, and `task/<tid>/…` for each of its threads.

#![forbid(unsafe_code)]

use wasmos_abi::{Errno, PAGE_SIZE};
use wasmos_abi::linux::{DT_DIR, DT_LNK, DT_REG};

use super::super::mounts::{render_mountinfo, render_mounts};
use super::{FdInfo, ProcEntrySnapshot, ProcNode, ProcView, de, join_nul};

/// The link `ns/pid` names: Linux's initial PID namespace, which every process of an OS shares.
const PID_NAMESPACE: &str = "pid:[4026531836]";

/// The range of `oom_score_adj`. On Linux the lowest exempts the process from the OOM killer.
const OOM_SCORE_ADJ_MIN: i32 = -1000;
const OOM_SCORE_ADJ_MAX: i32 = 1000;

/// A `/proc/<pid>` file a write changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcTunable {
    /// `oom_score_adj`: the process's [`ProcEntrySnapshot::oom_score_adj`].
    OomScoreAdj,
}

/// The PID and file of `/proc/<pid>/<name>` when it is a file a write changes.
pub(super) fn tunable(norm_path: &str) -> Option<(i32, ProcTunable)> {
    let (pid, name) = norm_path.strip_prefix("/proc/")?.split_once('/')?;
    let pid = pid.parse::<i32>().ok().filter(|&p| p > 0)?;
    (name == "oom_score_adj").then_some((pid, ProcTunable::OomScoreAdj))
}

/// What a write to `oom_score_adj` sets: a decimal integer, blanks and a newline around it
/// allowed, in `-1000..=1000`; else `EINVAL`.
pub fn parse_oom_score_adj(data: &[u8]) -> Result<i32, Errno> {
    let text = std::str::from_utf8(data).map_err(|_| Errno::Einval)?.trim();
    let value = text.parse::<i32>().map_err(|_| Errno::Einval)?;
    (OOM_SCORE_ADJ_MIN..=OOM_SCORE_ADJ_MAX).contains(&value).then_some(value).ok_or(Errno::Einval)
}

/// `oom_score`, Linux's formula: the share of memory the process holds in thousandths plus
/// `oom_score_adj`, offset by 1000 and scaled by 2/3 into `0..=1333`. `-1000` gives 0.
fn oom_score(p: &ProcEntrySnapshot, view: &ProcView) -> i64 {
    if p.oom_score_adj <= OOM_SCORE_ADJ_MIN {
        return 0;
    }
    let total = i64::try_from(view.mem_total_bytes >> 12).unwrap_or(i64::MAX).max(1);
    let rss = i64::try_from(p.vm_rss_bytes >> 12).unwrap_or(0);
    let share = rss.saturating_mul(1000).checked_div(total).unwrap_or(0);
    let badness = share.saturating_add(i64::from(p.oom_score_adj)).saturating_add(1000);
    (badness.saturating_mul(2) / 3).clamp(0, 1333)
}


/// `bytes` in pages of the size the guest is told (`AT_PAGESZ`, `sysconf(_SC_PAGESIZE)`), the
/// unit of `stat`'s and `statm`'s page counts: libuv multiplies `stat`'s by `getpagesize()` for
/// Node's `process.memoryUsage().rss`, so counting 4 KiB pages made it 16 times too large.
fn pages(bytes: u64) -> u64 {
    bytes.div_ceil(PAGE_SIZE)
}

/// `stat` of the process (`id` its PID) or of one of its threads (`id` the TID).
fn stat(id: i32, state: char, p: &ProcEntrySnapshot) -> ProcNode {
    let vsize = p.vm_size_bytes.max(PAGE_SIZE);
    let rss = pages(p.vm_rss_bytes);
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

/// `fdinfo/<fd>`: Linux's lines, `flags` in octal with a leading 0.
fn fdinfo(info: &FdInfo) -> ProcNode {
    let flags = u32::from_ne_bytes(info.flags.to_ne_bytes());
    ProcNode::File(
        format!("pos:\t{}\nflags:\t0{flags:o}\nmnt_id:\t{}\nino:\t{}\n{}", info.pos, info.mnt_id, info.ino, info.extra)
            .into_bytes(),
    )
}

/// `fd/…` and `fdinfo/…`, of a process (`(&p.fds, &p.fdinfo)`) or of one of its threads.
fn fd_entries(
    fds: &[(i32, String)],
    info: &[FdInfo],
    rest: &[&str],
) -> Option<Result<ProcNode, Errno>> {
    let listing = |dtype| {
        let mut entries = vec![de(1, DT_DIR, "."), de(1, DT_DIR, "..")];
        for &(fd, _) in fds {
            let ino = u64::try_from(fd.max(0)).unwrap_or(0).saturating_add(10);
            entries.push(de(ino, dtype, fd.to_string()));
        }
        Ok(ProcNode::Dir(entries))
    };
    let parse = |fd: &str| fd.parse::<i32>().map_err(|_| Errno::Enoent);
    let link = |fd: i32| fds.iter().find(|(f, _)| *f == fd).map(|(_, t)| ProcNode::Symlink(t.clone()));
    Some(match rest {
        ["fd"] => listing(DT_LNK),
        ["fdinfo"] => listing(DT_REG),
        ["fd", fd] => parse(fd).and_then(|fd| link(fd).ok_or(Errno::Enoent)),
        ["fdinfo", fd] => parse(fd).and_then(|fd| info.iter().find(|i| i.fd == fd).map(fdinfo).ok_or(Errno::Enoent)),
        _ => return None,
    })
}

fn task(tid: i32, state: char, p: &ProcEntrySnapshot, rest: &[&str]) -> Result<ProcNode, Errno> {
    let (fds, info) = p.fds_of_task(tid);
    if let Some(node) = fd_entries(fds, info, rest) {
        return node;
    }
    match rest {
        [] => Ok(ProcNode::Dir(vec![
            de(1, DT_DIR, "."), de(1, DT_DIR, ".."), de(2, DT_REG, "stat"),
            de(3, DT_REG, "status"), de(4, DT_REG, "comm"), de(5, DT_REG, "children"),
            de(6, DT_DIR, "fd"), de(7, DT_DIR, "fdinfo"),
        ])),
        ["stat"] => Ok(stat(tid, state, p)),
        ["status"] => Ok(status(tid, state, p)),
        ["comm"] => Ok(ProcNode::File(format!("{}\n", p.comm).into_bytes())),
        ["children"] => Ok(children(tid, p)),
        _ => Err(Errno::Enoent),
    }
}

/// The node at `/proc/<pid>/<parts[1..]>` (`parts[0]` is the PID).
pub(super) fn lookup(pid: i32, p: &ProcEntrySnapshot, parts: &[&str], view: &ProcView) -> Result<ProcNode, Errno> {
    if let Some(node) = parts.get(1..).and_then(|rest| fd_entries(&p.fds, &p.fdinfo, rest)) {
        return node;
    }
    match parts {
        [_] => Ok(ProcNode::Dir(vec![
            de(1, DT_DIR, "."), de(1, DT_DIR, ".."), de(2, DT_REG, "stat"),
            de(3, DT_REG, "status"), de(4, DT_REG, "cmdline"), de(5, DT_REG, "comm"),
            de(6, DT_LNK, "exe"), de(7, DT_LNK, "cwd"), de(8, DT_DIR, "fd"),
            de(9, DT_REG, "environ"), de(10, DT_REG, "statm"), de(11, DT_REG, "cgroup"),
            de(12, DT_REG, "mountinfo"), de(13, DT_REG, "dyncall"), de(14, DT_DIR, "task"),
            de(15, DT_DIR, "ns"), de(16, DT_DIR, "fdinfo"), de(17, DT_REG, "oom_score"),
            de(18, DT_REG, "oom_score_adj"), de(19, DT_REG, "limits"), de(20, DT_REG, "mounts"),
        ])),
        [_, "limits"] => Ok(ProcNode::File(p.rlimits.render_proc_limits().into_bytes())),
        [_, "oom_score"] => Ok(ProcNode::File(format!("{}\n", oom_score(p, view)).into_bytes())),
        [_, "oom_score_adj"] => Ok(ProcNode::File(format!("{}\n", p.oom_score_adj).into_bytes())),
        [_, "cgroup"] => Ok(ProcNode::File(b"0::/\n".to_vec())),
        [_, "mountinfo"] => Ok(ProcNode::File(render_mountinfo(&view.mounts))),
        [_, "mounts"] => Ok(ProcNode::File(render_mounts(&view.mounts))),
        [_, "dyncall"] => Ok(ProcNode::File(p.dyncall.render().into_bytes())),
        [_, "comm"] => Ok(ProcNode::File(format!("{}\n", p.comm).into_bytes())),
        [_, "cmdline"] => Ok(join_nul(&p.argv)),
        [_, "environ"] => Ok(join_nul(&p.env)),
        [_, "statm"] => {
            let vsize_pages = pages(p.vm_size_bytes).max(1);
            let rss_pages = pages(p.vm_rss_bytes);
            Ok(ProcNode::File(format!("{vsize_pages} {rss_pages} 0 1 0 {rss_pages} 0\n").into_bytes()))
        }
        [_, "stat"] => Ok(stat(pid, p.state, p)),
        [_, "status"] => Ok(status(pid, p.state, p)),
        [_, "exe"] => Ok(ProcNode::Symlink(p.exe.clone())),
        [_, "cwd"] => Ok(ProcNode::Symlink(p.cwd.clone())),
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
