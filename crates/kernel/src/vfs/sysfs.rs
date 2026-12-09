//! Isolated synthetic `/sys` (`SysFs`) filesystem exposing read-only cgroup v2 (`cpu.max`)
//! and CPU topology (`/sys/devices/system/cpu`) consistent with the OS vCPU count
//! (`docs/arch.md` §4.9; `docs/arch-plan.md` M2-08).

#![forbid(unsafe_code)]

use wasmos_abi::Errno;
use wasmos_abi::linux::{DT_DIR, DT_REG, S_IFDIR, S_IFLNK, S_IFREG};
use wasmos_abi::wire::{DirEntry, KStat};

use super::dev_proc::{ProcNode, ProcView};
use super::path::{hash_ino, read_slice_at};

const DEFAULT_MTIME: i64 = 1_700_000_000;

/// Standard Linux cgroup v2 `cpu.max` period in microseconds (100 ms).
pub const CPU_MAX_PERIOD_US: u64 = 100_000;

fn de(ino: u64, dtype: u8, name: impl Into<String>) -> DirEntry {
    DirEntry { ino, dtype, name: name.into() }
}

fn format_cpu_range(vcpu_count: usize) -> Vec<u8> {
    let nr = vcpu_count.max(1);
    if nr == 1 {
        b"0\n".to_vec()
    } else {
        format!("0-{}\n", nr.saturating_sub(1)).into_bytes()
    }
}

fn format_cpu_max(vcpu_count: usize) -> Vec<u8> {
    let nr = u64::try_from(vcpu_count.max(1)).unwrap_or(1);
    let quota = nr.saturating_mul(CPU_MAX_PERIOD_US);
    format!("{quota} {CPU_MAX_PERIOD_US}\n").into_bytes()
}

fn format_memory_events(oom: u64, oom_kill: u64) -> Vec<u8> {
    format!(
        "low 0\nhigh 0\nmax {oom}\noom {oom}\noom_kill {oom_kill}\noom_group_kill {oom_kill}\n"
    )
    .into_bytes()
}

fn parse_cpu_dir_index(name: &str, nr_cpus: usize) -> Option<usize> {
    let digits = name.strip_prefix("cpu")?;
    let idx = digits.parse::<usize>().ok()?;
    (idx < nr_cpus && idx.to_string() == digits).then_some(idx)
}

/// Read-only synthetic `/sys` filesystem (`cgroup2` `cpu.max` and `/sys/devices/system/cpu`).
#[derive(Clone, Copy, Debug, Default)]
pub struct SysFs;

impl SysFs {
    #[must_use]
    pub fn is_sys_path(norm_path: &str) -> bool {
        norm_path == "/sys" || norm_path.starts_with("/sys/")
    }

    pub fn lookup(norm_path: &str, view: &ProcView) -> Result<ProcNode, Errno> {
        let nr = view.vcpu_count.max(1);
        match norm_path {
            "/sys" => Ok(ProcNode::Dir(vec![
                de(hash_ino("/sys"), DT_DIR, "."),
                de(1, DT_DIR, ".."),
                de(hash_ino("/sys/devices"), DT_DIR, "devices"),
                de(hash_ino("/sys/fs"), DT_DIR, "fs"),
            ])),
            "/sys/fs" => Ok(ProcNode::Dir(vec![
                de(hash_ino("/sys/fs"), DT_DIR, "."),
                de(hash_ino("/sys"), DT_DIR, ".."),
                de(hash_ino("/sys/fs/cgroup"), DT_DIR, "cgroup"),
            ])),
            "/sys/fs/cgroup" => Ok(ProcNode::Dir(vec![
                de(hash_ino("/sys/fs/cgroup"), DT_DIR, "."),
                de(hash_ino("/sys/fs"), DT_DIR, ".."),
                de(hash_ino("/sys/fs/cgroup/cgroup.controllers"), DT_REG, "cgroup.controllers"),
                de(hash_ino("/sys/fs/cgroup/cpu.max"), DT_REG, "cpu.max"),
                de(hash_ino("/sys/fs/cgroup/memory.max"), DT_REG, "memory.max"),
                de(hash_ino("/sys/fs/cgroup/memory.current"), DT_REG, "memory.current"),
                de(hash_ino("/sys/fs/cgroup/memory.events"), DT_REG, "memory.events"),
                de(hash_ino("/sys/fs/cgroup/pids.max"), DT_REG, "pids.max"),
                de(hash_ino("/sys/fs/cgroup/pids.current"), DT_REG, "pids.current"),
                de(hash_ino("/sys/fs/cgroup/pids.events"), DT_REG, "pids.events"),
            ])),
            "/sys/fs/cgroup/cgroup.controllers" => Ok(ProcNode::File(b"cpu memory pids\n".to_vec())),
            "/sys/fs/cgroup/cpu.max" => Ok(ProcNode::File(format_cpu_max(nr))),
            "/sys/fs/cgroup/memory.max" => {
                Ok(ProcNode::File(format!("{}\n", view.mem_total_bytes).into_bytes()))
            }
            "/sys/fs/cgroup/memory.current" => {
                Ok(ProcNode::File(format!("{}\n", view.mem_used_bytes).into_bytes()))
            }
            "/sys/fs/cgroup/memory.events" => Ok(ProcNode::File(format_memory_events(
                view.mem_oom_count,
                view.mem_oom_kill_count,
            ))),
            "/sys/fs/cgroup/pids.max" => {
                Ok(ProcNode::File(format!("{}\n", view.pids_max).into_bytes()))
            }
            "/sys/fs/cgroup/pids.current" => {
                Ok(ProcNode::File(format!("{}\n", view.pids_current).into_bytes()))
            }
            "/sys/fs/cgroup/pids.events" => {
                Ok(ProcNode::File(format!("max {}\n", view.pids_max_events).into_bytes()))
            }
            "/sys/devices" => Ok(ProcNode::Dir(vec![
                de(hash_ino("/sys/devices"), DT_DIR, "."),
                de(hash_ino("/sys"), DT_DIR, ".."),
                de(hash_ino("/sys/devices/system"), DT_DIR, "system"),
            ])),
            "/sys/devices/system" => Ok(ProcNode::Dir(vec![
                de(hash_ino("/sys/devices/system"), DT_DIR, "."),
                de(hash_ino("/sys/devices"), DT_DIR, ".."),
                de(hash_ino("/sys/devices/system/cpu"), DT_DIR, "cpu"),
            ])),
            "/sys/devices/system/cpu" => {
                let mut entries = Vec::with_capacity(nr.saturating_add(5));
                entries.push(de(hash_ino("/sys/devices/system/cpu"), DT_DIR, "."));
                entries.push(de(hash_ino("/sys/devices/system"), DT_DIR, ".."));
                entries.push(de(hash_ino("/sys/devices/system/cpu/online"), DT_REG, "online"));
                entries.push(de(hash_ino("/sys/devices/system/cpu/possible"), DT_REG, "possible"));
                entries.push(de(hash_ino("/sys/devices/system/cpu/present"), DT_REG, "present"));
                for cpu in 0..nr {
                    let name = format!("cpu{cpu}");
                    let full = format!("/sys/devices/system/cpu/{name}");
                    entries.push(de(hash_ino(&full), DT_DIR, name));
                }
                Ok(ProcNode::Dir(entries))
            }
            "/sys/devices/system/cpu/online"
            | "/sys/devices/system/cpu/possible"
            | "/sys/devices/system/cpu/present" => Ok(ProcNode::File(format_cpu_range(nr))),
            _ => {
                let rest = norm_path
                    .strip_prefix("/sys/devices/system/cpu/")
                    .ok_or(Errno::Enoent)?;
                if !rest.contains('/') && parse_cpu_dir_index(rest, nr).is_some() {
                    return Ok(ProcNode::Dir(vec![
                        de(hash_ino(norm_path), DT_DIR, "."),
                        de(hash_ino("/sys/devices/system/cpu"), DT_DIR, ".."),
                    ]));
                }
                Err(Errno::Enoent)
            }
        }
    }

    pub fn stat(norm_path: &str, view: &ProcView) -> Result<KStat, Errno> {
        let ino = hash_ino(norm_path);
        match Self::lookup(norm_path, view)? {
            ProcNode::File(b) => Ok(KStat::synthetic(
                ino,
                S_IFREG | 0o444,
                u64::try_from(b.len()).unwrap_or(0),
                0,
                DEFAULT_MTIME,
            )),
            ProcNode::Dir(_) => Ok(KStat::synthetic(ino, S_IFDIR | 0o555, 0, 0, DEFAULT_MTIME)),
            ProcNode::Symlink(t) => Ok(KStat::synthetic(
                ino,
                S_IFLNK | 0o777,
                u64::try_from(t.len()).unwrap_or(0),
                0,
                DEFAULT_MTIME,
            )),
        }
    }

    pub fn readlink(norm_path: &str, view: &ProcView) -> Result<String, Errno> {
        match Self::lookup(norm_path, view)? {
            ProcNode::Symlink(target) => Ok(target),
            ProcNode::File(_) | ProcNode::Dir(_) => Err(Errno::Einval),
        }
    }

    pub fn readdir(norm_path: &str, view: &ProcView) -> Result<Vec<DirEntry>, Errno> {
        match Self::lookup(norm_path, view)? {
            ProcNode::Dir(entries) => Ok(entries),
            ProcNode::File(_) | ProcNode::Symlink(_) => Err(Errno::Enotdir),
        }
    }

    pub fn read_all(norm_path: &str, view: &ProcView) -> Result<Vec<u8>, Errno> {
        match Self::lookup(norm_path, view)? {
            ProcNode::File(bytes) => Ok(bytes),
            ProcNode::Dir(_) => Err(Errno::Eisdir),
            ProcNode::Symlink(_) => Err(Errno::Einval),
        }
    }

    pub fn read_at(
        norm_path: &str,
        offset: u64,
        max_len: usize,
        view: &ProcView,
    ) -> Result<Vec<u8>, Errno> {
        match Self::lookup(norm_path, view)? {
            ProcNode::File(bytes) => Ok(read_slice_at(&bytes, offset, max_len)),
            ProcNode::Dir(_) => Err(Errno::Eisdir),
            ProcNode::Symlink(_) => Err(Errno::Einval),
        }
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::budget::MemoryBudget;
    use crate::vfs::{BaseImage, Vfs};

    fn view_with_cpus(vcpu_count: usize) -> ProcView {
        ProcView {
            current_pid: 1,
            current_tid: 1,
            mounts: Default::default(),
            vcpu_count,
            mem_total_bytes: 64 << 20,
            mem_used_bytes: 0,
            mem_oom_count: 0,
            mem_oom_kill_count: 0,
            pids_max: crate::state::DEFAULT_PIDS_MAX,
            pids_current: 1,
            pids_max_events: 0,
            uptime_ticks: 0,
            boot_time_secs: 0,
            procs: BTreeMap::new(),
        }
    }

    #[test]
    fn sysfs_reports_cpu_max_and_cpu_topology_consistently() {
        let vfs = Vfs::from_base_image(&BaseImage::new(), MemoryBudget::new(4 << 20));
        let v1 = view_with_cpus(1);
        assert_eq!(vfs.read_all("/sys/fs/cgroup/cpu.max", &v1), Ok(b"100000 100000\n".to_vec()));
        assert_eq!(
            vfs.read_all("/sys/fs/cgroup/cgroup.controllers", &v1),
            Ok(b"cpu memory pids\n".to_vec())
        );
        assert_eq!(vfs.read_all("/sys/fs/cgroup/pids.max", &v1), Ok(b"4096\n".to_vec()));
        assert_eq!(vfs.read_all("/sys/fs/cgroup/pids.current", &v1), Ok(b"1\n".to_vec()));
        assert_eq!(vfs.read_all("/sys/fs/cgroup/pids.events", &v1), Ok(b"max 0\n".to_vec()));
        assert_eq!(
            vfs.read_all("/sys/fs/cgroup/memory.max", &v1),
            Ok(format!("{}\n", 64_u64 << 20).into_bytes())
        );
        assert_eq!(vfs.read_all("/sys/fs/cgroup/memory.current", &v1), Ok(b"0\n".to_vec()));
        assert_eq!(
            vfs.read_all("/sys/fs/cgroup/memory.events", &v1),
            Ok(b"low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\noom_group_kill 0\n".to_vec())
        );
        assert_eq!(vfs.read_all("/sys/devices/system/cpu/online", &v1), Ok(b"0\n".to_vec()));
        assert!(vfs.stat("/sys/devices/system/cpu/cpu0", &v1).is_ok());
        assert_eq!(vfs.stat("/sys/devices/system/cpu/cpu1", &v1), Err(Errno::Enoent));

        let v4 = view_with_cpus(4);
        assert_eq!(vfs.read_all("/sys/fs/cgroup/cpu.max", &v4), Ok(b"400000 100000\n".to_vec()));
        assert_eq!(vfs.read_all("/sys/devices/system/cpu/online", &v4), Ok(b"0-3\n".to_vec()));
        assert_eq!(vfs.read_all("/sys/devices/system/cpu/possible", &v4), Ok(b"0-3\n".to_vec()));
        assert_eq!(vfs.read_all("/sys/devices/system/cpu/present", &v4), Ok(b"0-3\n".to_vec()));
        assert!(vfs.stat("/sys/devices/system/cpu/cpu3", &v4).is_ok());
        assert_eq!(vfs.stat("/sys/devices/system/cpu/cpu4", &v4), Err(Errno::Enoent));
        assert_eq!(vfs.stat("/sys/devices/system/cpu/cpu00", &v4), Err(Errno::Enoent));

        let cpu_dir = vfs.readdir("/sys/devices/system/cpu", &v4);
        assert!(cpu_dir.is_ok());
        if let Ok(entries) = cpu_dir {
            let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
            for expected in ["online", "possible", "present", "cpu0", "cpu1", "cpu2", "cpu3"] {
                assert!(names.contains(&expected), "missing {expected} in {names:?}");
            }
            assert!(!names.contains(&"cpu4"));
        }

        // Zero clamps defensively to 1 CPU.
        let v0 = view_with_cpus(0);
        assert_eq!(vfs.read_all("/sys/fs/cgroup/cpu.max", &v0), Ok(b"100000 100000\n".to_vec()));
    }

    #[test]
    fn sysfs_is_strictly_read_only() {
        let mut vfs = Vfs::from_base_image(&BaseImage::new(), MemoryBudget::new(4 << 20));
        assert_eq!(vfs.ensure_file("/sys/fs/cgroup/new", 0o644, false, true), Err(Errno::Erofs));
        assert_eq!(vfs.write_at("/sys/fs/cgroup/cpu.max", 0, b"max 100000\n", false), Err(Errno::Erofs));
        assert_eq!(vfs.truncate_file("/sys/fs/cgroup/cpu.max", 0), Err(Errno::Erofs));
        assert_eq!(vfs.mkdir("/sys/fs/cgroup/sub", 0o755), Err(Errno::Erofs));
        assert_eq!(vfs.unlink("/sys/fs/cgroup/cpu.max", false), Err(Errno::Eperm));
        assert_eq!(vfs.rename("/sys/fs/cgroup/cpu.max", "/tmp/x"), Err(Errno::Eperm));
        assert_eq!(vfs.link("/sys/fs/cgroup/cpu.max", "/tmp/x"), Err(Errno::Eperm));
        assert_eq!(vfs.symlink("/tmp/x", "/sys/fs/cgroup/link"), Err(Errno::Erofs));
    }

    #[test]
    fn proc_cpuinfo_stat_and_cgroup_mounts_match_vcpu_count() {
        let mut h = crate::syscall::SyscallHarness::new();
        h.kernel.vcpu_count = 4;
        let view = h.kernel.build_proc_view();

        let cpuinfo = String::from_utf8(
            h.kernel.vfs.read_all("/proc/cpuinfo", &view).unwrap_or_default(),
        )
        .unwrap_or_default();
        let proc_lines: Vec<&str> =
            cpuinfo.lines().filter(|l| l.starts_with("processor\t:")).collect();
        assert_eq!(
            proc_lines,
            vec!["processor\t: 0", "processor\t: 1", "processor\t: 2", "processor\t: 3"]
        );
        // Each CPU names the RV64 instruction set of executable memory (`docs/arch.md` §8.9).
        let isa: Vec<&str> = cpuinfo.lines().filter(|l| l.starts_with("isa")).collect();
        assert_eq!(isa, vec!["isa\t\t: rv64imafdcv_zicsr_zifencei_zba_zbb_zbs"; 4]);

        let stat = String::from_utf8(
            h.kernel.vfs.read_all("/proc/stat", &view).unwrap_or_default(),
        )
        .unwrap_or_default();
        // Idle is the uptime on each vCPU: none yet on the harness's clock.
        assert!(stat.starts_with("cpu  400 0 200 0 0 0 0 0 0 0\n"));
        for i in 0..4 {
            assert!(stat.contains(&format!("cpu{i} 100 0 50 0 0 0 0 0 0 0\n")));
        }
        assert!(!stat.contains("cpu4 "));

        assert_eq!(
            h.kernel.vfs.read_all("/proc/1/cgroup", &view),
            Ok(b"0::/\n".to_vec())
        );
        let mountinfo = String::from_utf8(
            h.kernel.vfs.read_all("/proc/1/mountinfo", &view).unwrap_or_default(),
        )
        .unwrap_or_default();
        assert!(mountinfo.contains("/sys/fs/cgroup") && mountinfo.contains("cgroup2"));
        let mounts = String::from_utf8(
            h.kernel.vfs.read_all("/proc/mounts", &view).unwrap_or_default(),
        )
        .unwrap_or_default();
        assert!(mounts.contains("cgroup2 /sys/fs/cgroup cgroup2 ro"));
        // `/proc/<pid>/mounts` is the same table, as `/proc/self/mounts` readers expect.
        assert_eq!(h.kernel.vfs.read_all("/proc/1/mounts", &view), Ok(mounts.into_bytes()));

        // Opening `/sys/fs/cgroup/cpu.max` for write fails with `EROFS`, while read succeeds.
        let p = h.alloc_cstr("/sys/fs/cgroup/cpu.max");
        assert_eq!(
            h.call(|c| crate::syscall::fs::sys_openat(
                c,
                wasmos_abi::linux::AT_FDCWD,
                p,
                wasmos_abi::linux::O_WRONLY,
                0,
            )),
            crate::syscall::SyscallOutcome::err(Errno::Erofs)
        );
        let open_rd = h.call(|c| crate::syscall::fs::sys_openat(
            c,
            wasmos_abi::linux::AT_FDCWD,
            p,
            wasmos_abi::linux::O_RDONLY,
            0,
        ));
        assert!(matches!(open_rd, crate::syscall::SyscallOutcome::Done(fd) if fd >= 3));
    }
}
