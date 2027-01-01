//! What the host allows one process: its mappings and its memory.
//!
//! Every run of guest pages with one protection is a mapping of its own on the host, and the
//! host caps how many a process may have (`vm.max_map_count` on Linux, 65,530 by default). A
//! commit, protect or decommit that would exceed the cap fails with `ENOMEM`, which the caller
//! sees as [`crate::HostMemError::Host`]. This module only reports the cap, so an embedder can
//! compare it with what it is about to allow its guests.

/// How much user virtual address space this host process has, in bytes (`docs/arch.md` §6.1,
/// §13.4): the smaller of the platform's unhinted user `mmap` window and any finite process
/// limit (`RLIMIT_AS` on Unix, `MEMORYSTATUSEX::ullTotalVirtual` on Windows).
///
/// - macOS 64-bit, Windows 64-bit, and Linux x86-64: 47 bits (`128 TiB`; even on 5-level-paging
///   Linux x86-64, `mmap(NULL, ...)` stays within the 47-bit `DEFAULT_MAP_WINDOW`).
/// - Linux aarch64: inferred from `[stack]` in `/proc/self/maps` when available (covering 39-,
///   42-, 47-, 48-, and 52-bit kernels), falling back to 48 bits (`256 TiB`).
#[must_use]
pub fn host_address_space() -> Option<u64> {
    let platform = platform_address_space();
    let rlimit = crate::sys::address_space_rlimit();
    match (platform, rlimit) {
        (Some(p), Some(r)) => Some(p.min(r)),
        (p, r) => p.or(r),
    }
}

fn platform_address_space() -> Option<u64> {
    #[cfg(target_os = "windows")]
    {
        // Windows reports the exact user VA span directly via `ullTotalVirtual`.
        None
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        let from_maps = std::fs::read_to_string("/proc/self/maps")
            .ok()
            .and_then(|text| parse_linux_stack_va_ceiling(&text));
        Some(from_maps.unwrap_or(1_u64 << 48))
    }
    #[cfg(all(
        not(target_os = "windows"),
        not(all(target_os = "linux", target_arch = "aarch64")),
        target_pointer_width = "64"
    ))]
    {
        Some(1_u64 << 47)
    }
    #[cfg(all(not(target_os = "windows"), target_pointer_width = "32"))]
    {
        Some(1_u64 << 32)
    }
}

/// Infers the kernel's user virtual address-space ceiling on Linux aarch64 from the end address
/// of `[stack]` in `/proc/self/maps`, rounded up to the next power of two (e.g. `0xffff...` ->
/// `2^48`, `0x7f...` -> `2^39`).
#[cfg(any(test, all(target_os = "linux", target_arch = "aarch64")))]
fn parse_linux_stack_va_ceiling(maps: &str) -> Option<u64> {
    for line in maps.lines() {
        if !line.trim_end().ends_with("[stack]") {
            continue;
        }
        let range = line.split_whitespace().next()?;
        let (_, end_hex) = range.split_once('-')?;
        let end = u64::from_str_radix(end_hex, 16).ok()?;
        let ceiling = end.checked_next_power_of_two()?;
        if ceiling >= (1_u64 << 32) {
            return Some(ceiling);
        }
    }
    None
}

/// How much memory the host has for this process, in bytes: its physical memory, or less where
/// the process runs in a control group with a lower memory limit (cgroup v2 `memory.max` on
/// Linux, of its own group or any group above it). `None` where the host does not report it.
#[must_use]
pub fn host_memory() -> Option<u64> {
    let physical = crate::sys::physical_memory();
    match (physical, cgroup_memory_limit()) {
        (Some(physical), Some(group)) => Some(physical.min(group)),
        (physical, group) => physical.or(group),
    }
}

#[cfg(target_os = "linux")]
fn cgroup_memory_limit() -> Option<u64> {
    let own = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    let group = parse_cgroup_v2_path(&own)?;
    group_and_ancestors(group)
        .filter_map(|dir| {
            let path = format!("/sys/fs/cgroup{dir}/memory.max");
            std::fs::read_to_string(path).ok()
        })
        .filter_map(|text| parse_memory_max(&text))
        .min()
}

#[cfg(not(target_os = "linux"))]
fn cgroup_memory_limit() -> Option<u64> {
    None
}

/// The process's group in the cgroup v2 hierarchy, from `/proc/self/cgroup`: the path of the
/// line `0::<path>`.
#[cfg(any(test, target_os = "linux"))]
fn parse_cgroup_v2_path(text: &str) -> Option<&str> {
    text.lines()
        .find_map(|line| line.strip_prefix("0::"))
        .map(str::trim_end)
        .filter(|path| path.starts_with('/'))
}

/// `group` and each group above it, up to the root, as paths below `/sys/fs/cgroup` (`""` for
/// the root itself).
#[cfg(any(test, target_os = "linux"))]
fn group_and_ancestors(group: &str) -> impl Iterator<Item = &str> {
    let group = group.trim_end_matches('/');
    std::iter::successors(Some(group), |dir| dir.rfind('/').map(|at| dir.get(..at).unwrap_or("")))
}

/// A `memory.max` file: a number of bytes, or `max` for no limit.
#[cfg(any(test, target_os = "linux"))]
fn parse_memory_max(text: &str) -> Option<u64> {
    text.trim().parse().ok().filter(|&limit| limit > 0)
}

/// The number of mappings the host allows this process, or `None` where the host has no such
/// limit or does not publish it.
#[must_use]
pub fn host_mapping_limit() -> Option<u64> {
    read_limit()
}

#[cfg(target_os = "linux")]
fn read_limit() -> Option<u64> {
    std::fs::read_to_string("/proc/sys/vm/max_map_count")
        .ok()
        .and_then(|text| parse_limit(&text))
}

#[cfg(not(target_os = "linux"))]
fn read_limit() -> Option<u64> {
    None
}

/// Parses the content of the host's limit file. Zero is not a usable limit.
#[cfg(any(test, target_os = "linux"))]
fn parse_limit(text: &str) -> Option<u64> {
    text.trim().parse().ok().filter(|&limit| limit > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_limit_file_is_one_positive_number() {
        assert_eq!(parse_limit("65530\n"), Some(65_530));
        assert_eq!(parse_limit(" 262144 "), Some(262_144));
        for bad in ["", "0", "-1", "many", "65530 1"] {
            assert_eq!(parse_limit(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_control_group_is_found_with_every_group_above_it() {
        let own = "12:pids:/legacy\n0::/user.slice/user-1000.slice/session-2.scope\n";
        let group = parse_cgroup_v2_path(own);
        assert_eq!(group, Some("/user.slice/user-1000.slice/session-2.scope"));
        let dirs: Vec<&str> = group.map(|g| group_and_ancestors(g).collect()).unwrap_or_default();
        assert_eq!(
            dirs,
            [
                "/user.slice/user-1000.slice/session-2.scope",
                "/user.slice/user-1000.slice",
                "/user.slice",
                "",
            ]
        );
        // A container's own namespace shows its group as the root.
        let root: Vec<&str> = group_and_ancestors("/").collect();
        assert_eq!(root, [""]);
        assert_eq!(parse_cgroup_v2_path("1:memory:/docker/abc\n"), None, "cgroup v1 only");
    }

    #[test]
    fn a_memory_limit_is_a_positive_number_or_none() {
        assert_eq!(parse_memory_max("536870912\n"), Some(512 << 20));
        assert_eq!(parse_memory_max("max\n"), None);
        assert_eq!(parse_memory_max("0"), None);
    }

    #[test]
    fn the_host_reports_its_memory() {
        let memory = host_memory();
        assert!(memory.is_some_and(|bytes| bytes >= 64 << 20), "{memory:?}");
        assert!(memory <= crate::sys::physical_memory(), "never more than the machine has");
    }

    #[test]
    fn the_host_reports_its_address_space() {
        let va = host_address_space();
        assert!(va.is_some_and(|bytes| bytes >= (1_u64 << 32)), "{va:?}");
        if cfg!(target_pointer_width = "64") && !cfg!(target_os = "windows") {
            assert!(va.is_some_and(|bytes| bytes <= (1_u64 << 52)), "{va:?}");
        }
        let maps_48 = "ffff80000000-ffff80021000 rw-p 00000000 00:00 0 [stack]\n";
        assert_eq!(parse_linux_stack_va_ceiling(maps_48), Some(1_u64 << 48));
        let maps_39 = "7fc0000000-7fc0021000 rw-p 00000000 00:00 0 [stack]\n";
        assert_eq!(parse_linux_stack_va_ceiling(maps_39), Some(1_u64 << 39));
        assert_eq!(parse_linux_stack_va_ceiling("1000-2000 r-xp 0 0:0 0 /bin/sh\n"), None);
    }

    #[test]
    fn the_host_reports_a_limit_exactly_where_it_has_one() {
        let limit = host_mapping_limit();
        if cfg!(target_os = "linux") {
            assert!(limit.is_some_and(|n| n > 0), "Linux publishes vm.max_map_count");
        } else {
            assert_eq!(limit, None);
        }
    }
}
