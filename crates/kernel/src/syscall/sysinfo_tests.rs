//! What a guest learns about its system agrees with the OS's configuration (`docs/arch.md`
//! §12.7; `docs/arch-plan.md` M7-09): `uname`, `sethostname`, `sysinfo`, `/proc` and
//! `/sys/fs/cgroup`, read through the system calls and with the steps container-aware runtimes
//! take.

use wasmos_abi::Errno;
use wasmos_abi::linux::{AT_FDCWD, O_CREAT, O_RDONLY, O_TRUNC, O_WRONLY};
use wasmos_abi::syscalls::nr;
use wasmos_abi::wire::{SysInfo, UtsName};

use crate::budget::DEFAULT_MAX_VMAS_PER_OS;
use crate::mem::{GuestMem, GuestMemExt};
use crate::oom::OomPolicy;
use crate::syscall::{SyscallHarness, SyscallOutcome};
use crate::uts::Uts;

const MEMORY_MAX: u64 = 96 << 20;

fn i32_arg(v: i32) -> u64 {
    u64::from(u32::from_ne_bytes(v.to_ne_bytes()))
}

/// An OS of 3 vCPUs, 96 MiB under `Fail`, 77 tasks, named `edge-7`.
fn configured() -> SyscallHarness {
    let mut h = SyscallHarness::with_budget_config(MEMORY_MAX, OomPolicy::Fail, DEFAULT_MAX_VMAS_PER_OS, false);
    h.kernel.vcpu_count = 3;
    h.kernel.pids_max = 77;
    h.kernel.uts = Uts::new("edge-7").unwrap_or_default();
    h
}

/// The whole of the file at `path`, read with `openat`, `read` and `close` as a guest reads it,
/// or `None` when it cannot be opened.
fn slurp(h: &mut SyscallHarness, path: &str) -> Option<String> {
    let p = h.alloc_cstr(path);
    let SyscallOutcome::Done(fd) = h.step_nr(nr::OPENAT, &[i32_arg(AT_FDCWD), p, i32_arg(O_RDONLY), 0]) else {
        return None;
    };
    let fd = u64::try_from(fd).ok()?;
    let buf = h.alloc(4096);
    let mut out = Vec::new();
    while let SyscallOutcome::Done(n @ 1..) = h.step_nr(nr::READ, &[fd, buf, 4096]) {
        out.extend(h.mem.read_bytes(buf, u64::try_from(n).ok()?).ok()?);
    }
    let _ = h.step_nr(nr::CLOSE, &[fd]);
    String::from_utf8(out).ok()
}

fn uname(h: &mut SyscallHarness) -> Option<UtsName> {
    let buf = h.alloc(390);
    (h.step_nr(nr::UNAME, &[buf]) == SyscallOutcome::ok(0)).then(|| h.mem.read_struct::<UtsName>(buf).ok())?
}

fn set_name(h: &mut SyscallHarness, call: u32, name: &[u8]) -> SyscallOutcome {
    let p = h.alloc(128);
    let _ = h.mem.write_bytes(p, name);
    h.step_nr(call, &[p, u64::try_from(name.len()).unwrap_or(0)])
}

#[test]
fn uname_and_proc_give_the_configured_names_and_sethostname_changes_them() {
    let mut h = configured();
    let fields = |u: &UtsName| (u.nodename, u.domainname, u.machine);
    let want = |host: &[u8], dom: &[u8]| (UtsName::field_bytes(host), UtsName::field_bytes(dom), UtsName::field_bytes(b"wasm64"));
    assert_eq!(uname(&mut h).as_ref().map(fields), Some(want(b"edge-7", b"(none)")));
    assert_eq!(slurp(&mut h, "/proc/sys/kernel/hostname").as_deref(), Some("edge-7\n"));
    // `/proc/version` and `/proc/sys/kernel` say what `uname` says.
    let uts = h.kernel.uts.utsname();
    let field = |f: &[u8; 65]| String::from_utf8_lossy(f.split(|&b| b == 0).next().unwrap_or_default()).into_owned();
    let version = slurp(&mut h, "/proc/version").unwrap_or_default();
    assert!(version.starts_with(&format!("{} version {} ", field(&uts.sysname), field(&uts.release))), "{version}");
    assert!(version.ends_with(&format!(" {}\n", field(&uts.version))), "{version}");
    assert_eq!(slurp(&mut h, "/proc/sys/kernel/osrelease"), Some(format!("{}\n", field(&uts.release))));
    assert_eq!(slurp(&mut h, "/proc/sys/kernel/version"), Some(format!("{}\n", field(&uts.version))));

    assert_eq!(set_name(&mut h, nr::SETHOSTNAME, b"renamed"), SyscallOutcome::ok(0));
    assert_eq!(set_name(&mut h, nr::SETDOMAINNAME, b"corp.example"), SyscallOutcome::ok(0));
    assert_eq!(uname(&mut h).as_ref().map(fields), Some(want(b"renamed", b"corp.example")));
    assert_eq!(slurp(&mut h, "/proc/sys/kernel/hostname").as_deref(), Some("renamed\n"));
    assert_eq!(slurp(&mut h, "/proc/sys/kernel/domainname").as_deref(), Some("corp.example\n"));

    // Linux's checks, length first: nothing changes.
    assert_eq!(set_name(&mut h, nr::SETHOSTNAME, &[b'x'; 65]), SyscallOutcome::err(Errno::Einval));
    let p = h.alloc(8);
    assert_eq!(h.step_nr(nr::SETHOSTNAME, &[p, i32_arg(-1)]), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.step_nr(nr::SETHOSTNAME, &[0, 65]), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.step_nr(nr::SETHOSTNAME, &[0, 4]), SyscallOutcome::err(Errno::Efault));
    assert_eq!(h.step_nr(nr::UNAME, &[0]), SyscallOutcome::err(Errno::Efault));
    assert_eq!(h.kernel.uts.hostname(), b"renamed");
    // A length of 64 is allowed.
    assert_eq!(set_name(&mut h, nr::SETHOSTNAME, &[b'y'; 64]), SyscallOutcome::ok(0));
}

#[test]
fn sysinfo_counts_the_limit_what_is_used_and_every_task() {
    let mut h = configured();
    let buf = h.alloc(112);
    assert_eq!(h.step_nr(nr::SYSINFO, &[buf]), SyscallOutcome::ok(0));
    let info = h.mem.read_struct::<SysInfo>(buf).ok();
    let used = h.kernel.budget.used();
    assert_eq!(info.map(|i| (i.totalram, i.freeram, i.procs, i.mem_unit)), Some((MEMORY_MAX, MEMORY_MAX.saturating_sub(used), 1, 1)));
    assert_eq!(h.step_nr(nr::SYSINFO, &[0x100]), SyscallOutcome::err(Errno::Efault));
}

/// The cgroup path of the caller, as `/proc/self/cgroup` gives it for cgroup v2.
fn own_cgroup(h: &mut SyscallHarness) -> Option<String> {
    let text = slurp(h, "/proc/self/cgroup")?;
    Some(text.lines().find_map(|l| l.strip_prefix("0::"))?.to_string())
}

/// Where `/proc/self/mountinfo` says the `cgroup2` filesystem is mounted, and its root.
fn cgroup2_mount(h: &mut SyscallHarness) -> Option<(String, String)> {
    let text = slurp(h, "/proc/self/mountinfo")?;
    text.lines().find_map(|line| {
        let (fields, fs) = line.split_once(" - ")?;
        fs.split(' ').next().filter(|t| *t == "cgroup2")?;
        let mut f = fields.split(' ');
        Some((f.nth(3)?.to_string(), f.next()?.to_string()))
    })
}

/// A cgroup v2 limit: a number, or `u64::MAX` for `max`.
fn limit(text: &str) -> Option<u64> {
    match text.trim() {
        "max" => Some(u64::MAX),
        n => n.parse().ok(),
    }
}

/// libuv, under Node.js: `uv_get_constrained_memory` and `uv_available_parallelism`, which
/// build `/sys/fs/cgroup/<path>/<file>` from `/proc/self/cgroup` alone and need every file.
fn libuv(h: &mut SyscallHarness) -> Option<(u64, u64)> {
    let path = own_cgroup(h)?.trim_start_matches('/').to_string();
    let mut file = |name: &str| slurp(h, &format!("/sys/fs/cgroup/{path}/{name}"));
    let constrained = limit(&file("memory.max")?)?.min(limit(&file("memory.high")?)?);
    let cpu_max = file("cpu.max")?;
    let (quota, period) = cpu_max.trim().split_once(' ')?;
    let weight: u64 = file("cpu.weight")?.trim().parse().ok()?;
    let cpus = quota.parse::<u64>().ok()?.checked_div(period.parse().ok()?)?.checked_mul(weight)?.checked_div(100)?;
    Some((constrained, cpus))
}

/// Rust's `available_parallelism` and Go's default `GOMAXPROCS`: the `cgroup2` mount from
/// `mountinfo`, the caller's group under it, and `cpu.max` there.
fn std_quota(h: &mut SyscallHarness) -> Option<u64> {
    let group = own_cgroup(h)?;
    let (root, point) = cgroup2_mount(h)?;
    let rel = group.strip_prefix(&root)?.trim_start_matches('/');
    let dir = if rel.is_empty() { point } else { format!("{point}/{rel}") };
    let text = slurp(h, &format!("{dir}/cpu.max"))?;
    let (quota, period) = text.trim().split_once(' ')?;
    quota.parse::<u64>().ok()?.checked_div(period.parse().ok()?)
}

/// The JVM's cgroup v2 support: `/proc/cgroups` with every controller on hierarchy 0, then
/// the memory limit with swap, the CPU quota and the CPU set.
fn jvm(h: &mut SyscallHarness) -> Option<(u64, u64, u64, String)> {
    let cgroups = slurp(h, "/proc/cgroups")?;
    let v2 = ["cpuset", "cpu", "memory", "pids"].iter().all(|c| {
        cgroups.lines().any(|l| l.split('\t').collect::<Vec<_>>() == [*c, "0", "1", "1"])
    });
    let (_, point) = cgroup2_mount(h).filter(|_| v2)?;
    let mut file = |name: &str| slurp(h, &format!("{point}/{name}"));
    let mem = limit(&file("memory.max")?)?;
    let swap = limit(&file("memory.swap.max")?)?;
    let quota = file("cpu.max")?.split(' ').next()?.parse().ok()?;
    Some((mem, mem.saturating_add(swap), quota, file("cpuset.cpus.effective")?))
}

#[test]
fn container_aware_runtimes_read_the_configured_limits() {
    let mut h = configured();
    assert_eq!(libuv(&mut h), Some((MEMORY_MAX, 3)));
    assert_eq!(std_quota(&mut h), Some(3));
    assert_eq!(jvm(&mut h), Some((MEMORY_MAX, MEMORY_MAX, 300_000, "0-2\n".to_string())));

    // The CPUs a thread may run on are the same three (`nproc`, musl's `sysconf`, Python).
    let mask = h.alloc(128);
    assert_eq!(h.step_nr(nr::SCHED_GETAFFINITY, &[0, 128, mask]), SyscallOutcome::ok(8));
    assert_eq!(h.mem.read_u32(mask), Ok(0b111));
    assert_eq!(slurp(&mut h, "/sys/devices/system/cpu/online").as_deref(), Some("0-2\n"));
    let meminfo = slurp(&mut h, "/proc/meminfo").unwrap_or_default();
    assert!(meminfo.starts_with(&format!("MemTotal:       {:8} kB\n", MEMORY_MAX >> 10)), "{meminfo}");
}

#[test]
fn the_cgroup_files_follow_the_configuration_and_use() {
    let mut h = configured();
    let mut read = |name: &str| slurp(&mut h, &format!("/sys/fs/cgroup/{name}")).unwrap_or_default();
    assert_eq!(read("cgroup.controllers"), "cpuset cpu memory pids\n");
    assert_eq!(read("cgroup.procs"), "1\n");
    assert_eq!(read("cgroup.threads"), "1\n");
    assert_eq!(read("cgroup.type"), "domain\n");
    assert_eq!(read("cpu.max"), "300000 100000\n");
    assert_eq!(read("cpuset.cpus"), "0-2\n");
    assert_eq!(read("cpuset.mems.effective"), "0\n");
    assert_eq!(read("memory.max"), format!("{MEMORY_MAX}\n"));
    assert_eq!(read("memory.high"), "max\n");
    assert_eq!(read("memory.swap.max"), "0\n");
    // `Fail` ends no process at the limit, so the group is not killed as one.
    assert_eq!(read("memory.oom.group"), "0\n");
    assert_eq!(read("pids.max"), "77\n");
    assert_eq!(read("pids.current"), "1\n");
    // Every charge is anonymous memory in use, and nothing is page cache.
    let stat = read("memory.stat");
    let value = |key: &str| stat.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix(' ')?.parse::<u64>().ok());
    assert!(value("anon").is_some_and(|anon| anon > 0 && Some(anon) == value("active_anon")), "{stat}");
    assert_eq!((value("file"), value("inactive_file")), (Some(0), Some(0)), "{stat}");
    assert_eq!(slurp(&mut h, "/sys/fs/cgroup/cpu.stat"), None);
    assert_eq!(slurp(&mut h, "/proc/sys/kernel/threads-max").as_deref(), Some("77\n"));

    // Under `KillOs` the whole OS ends at the limit; no limit at all reads `max`.
    let mut h = SyscallHarness::with_budget_config(u64::MAX, OomPolicy::KillOs, DEFAULT_MAX_VMAS_PER_OS, false);
    h.kernel.pids_max = u64::MAX;
    assert_eq!(slurp(&mut h, "/sys/fs/cgroup/memory.oom.group").as_deref(), Some("1\n"));
    assert_eq!(slurp(&mut h, "/sys/fs/cgroup/memory.max").as_deref(), Some("max\n"));
    assert_eq!(slurp(&mut h, "/sys/fs/cgroup/pids.max").as_deref(), Some("max\n"));
    assert_eq!(libuv(&mut h).map(|(mem, _)| mem), Some(u64::MAX));
}

fn write_proc(h: &mut SyscallHarness, path: &str, text: &str) -> SyscallOutcome {
    let p = h.alloc_cstr(path);
    let flags = i32_arg(O_WRONLY | O_CREAT | O_TRUNC);
    let fd = match h.step_nr(nr::OPENAT, &[i32_arg(AT_FDCWD), p, flags, 0o666]) {
        SyscallOutcome::Done(fd) if fd >= 0 => u64::try_from(fd).unwrap_or(0),
        other => return other,
    };
    let buf = h.alloc(64);
    let _ = h.mem.write_bytes(buf, text.as_bytes());
    let out = h.step_nr(nr::WRITE, &[fd, buf, u64::try_from(text.len()).unwrap_or(0)]);
    let _ = h.step_nr(nr::CLOSE, &[fd]);
    out
}

#[test]
fn uname_machine_tracks_proc_sys_kernel_arch_and_wasmos_arch_env() {
    let mut h = configured();
    assert_eq!(slurp(&mut h, "/proc/sys/kernel/arch").as_deref(), Some("wasm64\n"));
    assert_eq!(uname(&mut h).map(|u| u.machine), Some(UtsName::field_bytes(b"wasm64")));

    // In-guest OS toggle via `/proc/sys/kernel/arch` accepts `arm64` and reports `aarch64`.
    assert_eq!(write_proc(&mut h, "/proc/sys/kernel/arch", "arm64\n"), SyscallOutcome::ok(6));
    assert_eq!(slurp(&mut h, "/proc/sys/kernel/arch").as_deref(), Some("aarch64\n"));
    assert_eq!(uname(&mut h).map(|u| u.machine), Some(UtsName::field_bytes(b"aarch64")));

    // Invalid value leaves the OS setting unchanged.
    assert_eq!(write_proc(&mut h, "/proc/sys/kernel/arch", "x86_64\n"), SyscallOutcome::err(Errno::Einval));
    assert_eq!(write_proc(&mut h, "/proc/sys/kernel/arch", "\n"), SyscallOutcome::err(Errno::Einval));
    assert_eq!(slurp(&mut h, "/proc/sys/kernel/arch").as_deref(), Some("aarch64\n"));

    // Split writes (as bash's `echo` flushes value then `\n`) succeed cleanly.
    let p = h.alloc_cstr("/proc/sys/kernel/arch");
    let flags = i32_arg(O_WRONLY | O_CREAT | O_TRUNC);
    let open_res = h.step_nr(nr::OPENAT, &[i32_arg(AT_FDCWD), p, flags, 0o666]);
    let fd = match open_res {
        SyscallOutcome::Done(fd) if fd >= 0 => u64::try_from(fd).unwrap_or(0),
        other => {
            assert_eq!(other, SyscallOutcome::ok(0));
            0
        }
    };
    let b1 = h.alloc(16);
    let _ = h.mem.write_bytes(b1, b"wasm64");
    assert_eq!(h.step_nr(nr::WRITE, &[fd, b1, 6]), SyscallOutcome::ok(6));
    let b2 = h.alloc(4);
    let _ = h.mem.write_bytes(b2, b"\n");
    assert_eq!(h.step_nr(nr::WRITE, &[fd, b2, 1]), SyscallOutcome::ok(1));
    let _ = h.step_nr(nr::CLOSE, &[fd]);
    assert_eq!(slurp(&mut h, "/proc/sys/kernel/arch").as_deref(), Some("wasm64\n"));
    assert_eq!(write_proc(&mut h, "/proc/sys/kernel/arch", "arm64\n"), SyscallOutcome::ok(6));

    // Per-process `WASMOS_ARCH` overrides the OS setting without changing `/proc/sys/kernel/arch`.
    if let Some(p) = h.kernel.processes.get_mut(&1) {
        p.env.push("WASMOS_ARCH=wasm64".to_string());
    }
    assert_eq!(uname(&mut h).map(|u| u.machine), Some(UtsName::field_bytes(b"wasm64")));
    assert_eq!(slurp(&mut h, "/proc/sys/kernel/arch").as_deref(), Some("aarch64\n"));

    // Reset OS setting to `wasm64`, and verify `WASMOS_ARCH=arm64` reports canonical `aarch64`.
    assert_eq!(write_proc(&mut h, "/proc/sys/kernel/arch", "wasm64\n"), SyscallOutcome::ok(7));
    if let Some(p) = h.kernel.processes.get_mut(&1) {
        p.env.push("WASMOS_ARCH=arm64".to_string());
    }
    assert_eq!(uname(&mut h).map(|u| u.machine), Some(UtsName::field_bytes(b"aarch64")));
}
