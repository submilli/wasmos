//! Tests of [`Mapping`] and [`SharedFile`] against the real host.

#![allow(clippy::panic, clippy::arithmetic_side_effects)]

use super::probe::{host_access, peek, poke};
use super::*;

fn reserve(pages: usize) -> Mapping {
    Mapping::reserve(pages * host_page_size()).unwrap_or_else(|e| panic!("reserve: {e}"))
}

fn is_invalid_input(res: io::Result<()>) -> bool {
    res.is_err_and(|e| e.kind() == io::ErrorKind::InvalidInput)
}

#[test]
fn host_page_size_is_a_power_of_two() {
    assert!(host_page_size().is_power_of_two());
    assert!(host_page_size() >= 4096);
}

#[test]
fn host_rss_bytes_reports_positive_value_on_linux_and_macos() {
    let rss = rss_bytes();
    let stats = memory_stats();
    if cfg!(any(target_os = "linux", target_os = "macos")) {
        assert!(rss.is_some_and(|bytes| bytes > 0), "expected positive RSS, got {rss:?}");
        assert!(
            stats.is_some_and(|s| s.rss_bytes > 0 && s.private_bytes.is_some()),
            "expected detailed memory stats, got {stats:?}"
        );
    } else {
        assert_eq!(rss, None);
        assert_eq!(stats, None);
    }
    let cpu = cpu_time();
    if cfg!(unix) {
        assert!(cpu.is_some(), "expected host CPU time on Unix");
    } else {
        assert_eq!(cpu, None);
    }
}

#[cfg(unix)]
#[test]
fn proc_status_rss_parser_reads_kib_to_bytes() {
    let sample = "Name:\twasmos\nVmSize:\t  102400 kB\nVmRSS:\t   12345 kB\nRssAnon:\t  8000 kB\nRssFile:\t  4000 kB\nRssShmem:\t   345 kB\nThreads:\t2\n";
    assert_eq!(imp::parse_proc_status_rss(sample), Some(12_345 * 1024));
    assert_eq!(
        imp::parse_proc_status_memory(sample),
        Some(crate::HostMemoryStats {
            rss_bytes: 12_345 * 1024,
            private_bytes: Some(8_000 * 1024),
            shared_bytes: Some(4_345 * 1024),
        })
    );
    assert_eq!(imp::parse_proc_status_rss("Name:\twasmos\n"), None);
    assert_eq!(imp::parse_proc_status_rss("VmRSS:\tnotanumber kB\n"), None);
}

#[test]
fn reserve_rejects_zero_and_unaligned_lengths() {
    for len in [0, 1, host_page_size() + 1] {
        let err = Mapping::reserve(len).err().map(|e| e.kind());
        assert_eq!(err, Some(io::ErrorKind::InvalidInput), "len {len}");
    }
}

#[test]
fn a_fresh_mapping_has_nothing_accessible() {
    let page = host_page_size();
    let m = reserve(4);
    for i in 0..4 {
        assert_eq!(host_access(m.ptr_at(i * page)), Access::None);
    }
}

#[test]
fn every_operation_rejects_unaligned_and_out_of_bounds_ranges() {
    let page = host_page_size();
    let m = reserve(4);
    let top = usize::MAX & !(page - 1);
    let bad = [
        (1, page),
        (page, 1),
        (page / 2, page),
        (0, 5 * page),
        (4 * page, page),
        (5 * page, 0),
        (3 * page, 2 * page),
        (page, top),
        (top, page),
        (top, top),
    ];
    for (offset, len) in bad {
        assert!(is_invalid_input(m.commit(offset, len, Access::ReadWrite)), "commit {offset:#x}+{len:#x}");
        assert!(is_invalid_input(m.protect(offset, len, Access::Read)), "protect {offset:#x}+{len:#x}");
        assert!(is_invalid_input(m.decommit(offset, len)), "decommit {offset:#x}+{len:#x}");
    }
    // Nothing above reached the host.
    for i in 0..4 {
        assert_eq!(host_access(m.ptr_at(i * page)), Access::None);
    }
    // Empty ranges are valid anywhere up to and including the end.
    assert!(m.commit(4 * page, 0, Access::ReadWrite).is_ok());
    assert!(m.protect(0, 0, Access::None).is_ok());
    assert!(m.decommit(2 * page, 0).is_ok());
}

#[test]
fn commit_protect_and_decommit_change_exactly_the_requested_pages() {
    let page = host_page_size();
    let m = reserve(4);
    m.commit(page, 2 * page, Access::ReadWrite)
        .unwrap_or_else(|e| panic!("commit: {e}"));
    let levels = |m: &Mapping| -> Vec<Access> {
        (0..4).map(|i| host_access(m.ptr_at(i * page))).collect()
    };
    assert_eq!(levels(&m), [Access::None, Access::ReadWrite, Access::ReadWrite, Access::None]);

    let p = m.ptr_at(page);
    assert!(poke(p, 0xAB));
    m.protect(page, page, Access::Read).unwrap_or_else(|e| panic!("protect: {e}"));
    assert_eq!(levels(&m), [Access::None, Access::Read, Access::ReadWrite, Access::None]);
    assert_eq!(peek(p), Some(0xAB), "protect keeps content");
    assert!(!poke(p, 0xCD), "a read-only page refuses writes");

    m.protect(page, page, Access::None).unwrap_or_else(|e| panic!("protect: {e}"));
    assert_eq!(levels(&m), [Access::None, Access::None, Access::ReadWrite, Access::None]);
    assert_eq!(peek(p), None);
    m.protect(page, page, Access::ReadWrite).unwrap_or_else(|e| panic!("protect: {e}"));
    assert_eq!(peek(p), Some(0xAB), "no-access pages keep content");

    m.decommit(page, page).unwrap_or_else(|e| panic!("decommit: {e}"));
    assert_eq!(levels(&m), [Access::None, Access::None, Access::ReadWrite, Access::None]);
    m.commit(page, page, Access::ReadWrite).unwrap_or_else(|e| panic!("commit: {e}"));
    assert_eq!(peek(p), Some(0), "decommit discards content");
}

#[test]
fn commit_with_read_or_no_access_is_honoured() {
    let page = host_page_size();
    let m = reserve(2);
    m.commit(0, page, Access::Read).unwrap_or_else(|e| panic!("commit: {e}"));
    m.commit(page, page, Access::None).unwrap_or_else(|e| panic!("commit: {e}"));
    assert_eq!(host_access(m.ptr_at(0)), Access::Read);
    assert_eq!(host_access(m.ptr_at(page)), Access::None);
    assert_eq!(peek(m.ptr_at(0)), Some(0));
    assert_eq!(peek(m.ptr_at(page)), None);
}

#[test]
fn shared_file_checks_alignment_overflow_and_never_shrink() {
    let page = host_page_size();
    let over_isize = (usize::MAX / 2 + 1) & !(page - 1);
    for bad in [1, page - 1, page + 1, over_isize, usize::MAX & !(page - 1)] {
        assert_eq!(
            SharedFile::new(bad).err().map(|e| e.kind()),
            Some(io::ErrorKind::InvalidInput),
            "size {bad:#x}"
        );
    }
    #[cfg(windows)]
    assert_eq!(
        SharedFile::new(page).err().map(|e| e.kind()),
        Some(io::ErrorKind::Unsupported)
    );
    #[cfg(unix)]
    {
        let mut shm = SharedFile::new(2 * page).unwrap_or_else(|e| panic!("shm: {e}"));
        assert_eq!(shm.len(), 2 * page);
        assert!(is_invalid_input(shm.grow(page)), "sys::SharedFile must refuse shrink");
        assert!(is_invalid_input(shm.grow(0)), "sys::SharedFile must refuse shrink to 0");
        assert!(is_invalid_input(shm.grow(2 * page + 1)));
        assert!(is_invalid_input(shm.grow(over_isize)));
        assert_eq!(shm.len(), 2 * page);
        shm.grow(2 * page).unwrap_or_else(|e| panic!("grow same: {e}"));
        shm.grow(3 * page).unwrap_or_else(|e| panic!("grow larger: {e}"));
        assert_eq!(shm.len(), 3 * page);
    }
}

#[cfg(unix)]
#[test]
fn unlinked_shm_helper_leaves_no_entries_in_its_temp_root() {
    let base = std::env::temp_dir().join(format!("wasmos-shm-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap_or_else(|e| panic!("mkdir: {e}"));
    let fd = imp::create_unlinked_shm_file_in(&base).unwrap_or_else(|e| panic!("shm: {e}"));
    let remaining = std::fs::read_dir(&base)
        .unwrap_or_else(|e| panic!("read_dir: {e}"))
        .count();
    let _ = std::fs::remove_dir_all(&base);
    assert_eq!(remaining, 0, "private directory and file must be unlinked before return");
    drop(fd);
}

#[cfg(unix)]
#[test]
fn map_shared_checks_both_mapping_and_object_ranges() {
    let page = host_page_size();
    let m = reserve(4);
    let shm = SharedFile::new(2 * page).unwrap_or_else(|e| panic!("shm: {e}"));
    for (off, len, file_off) in [
        (1, page, 0),
        (0, page + 1, 0),
        (4 * page, page, 0),
        (0, page, 1),
        (0, 3 * page, 0),
        (0, 2 * page, page),
        (0, page, usize::MAX & !(page - 1)),
    ] {
        assert!(
            is_invalid_input(m.map_shared(off, len, &shm, file_off, Access::ReadWrite)),
            "({off:#x}, {len:#x}, {file_off:#x})"
        );
    }
    assert!(m.map_shared(0, 0, &shm, 2 * page, Access::ReadWrite).is_ok());
}

#[test]
fn large_range_commit_protect_and_decommit_cover_both_halves_across_split() {
    let page = host_page_size();
    let len = 2 << 20; // 2 MiB: crosses macOS split-decommit/commit threshold (1 MiB).
    let tail = 65_536_usize.max(page);
    let m = Mapping::reserve(len + 2 * page).unwrap_or_else(|e| panic!("reserve: {e}"));
    let base = page;
    let probes = [0, page, len / 2, len - tail - page, len - tail, len - page];

    // Commit ReadWrite, write across both halves, protect down and back up, then decommit.
    m.commit(base, len, Access::ReadWrite).unwrap_or_else(|e| panic!("commit rw: {e}"));
    for (idx, &off) in probes.iter().enumerate() {
        let p = m.ptr_at(base + off);
        assert_eq!(peek(p), Some(0), "fresh byte at {off:#x}");
        assert!(poke(p, 0x30 + idx as u8), "write at {off:#x}");
    }
    m.protect(base, len, Access::Read).unwrap_or_else(|e| panic!("protect r: {e}"));
    for (idx, &off) in probes.iter().enumerate() {
        let p = m.ptr_at(base + off);
        assert_eq!(peek(p), Some(0x30 + idx as u8), "preserved across RO at {off:#x}");
        assert!(!poke(p, 0xFF), "RO refuses write at {off:#x}");
    }
    m.protect(base, len, Access::None).unwrap_or_else(|e| panic!("protect none: {e}"));
    for &off in &probes {
        assert_eq!(host_access(m.ptr_at(base + off)), Access::None);
    }
    m.protect(base, len, Access::ReadWrite).unwrap_or_else(|e| panic!("protect rw: {e}"));
    for (idx, &off) in probes.iter().enumerate() {
        assert_eq!(peek(m.ptr_at(base + off)), Some(0x30 + idx as u8), "survived NONE at {off:#x}");
    }

    m.decommit(base, len).unwrap_or_else(|e| panic!("decommit: {e}"));
    assert_eq!(host_access(m.ptr_at(0)), Access::None);
    assert_eq!(host_access(m.ptr_at(base + len)), Access::None);
    for &off in &probes {
        assert_eq!(host_access(m.ptr_at(base + off)), Access::None, "decommitted at {off:#x}");
    }

    // Commit Read, verify zeroed, then upgrade to ReadWrite across both halves (checks max_prot).
    m.commit(base, len, Access::Read).unwrap_or_else(|e| panic!("commit r: {e}"));
    for &off in &probes {
        let p = m.ptr_at(base + off);
        assert_eq!(host_access(p), Access::Read, "RO after commit at {off:#x}");
        assert_eq!(peek(p), Some(0), "zeroed after decommit at {off:#x}");
    }
    m.protect(base, len, Access::ReadWrite).unwrap_or_else(|e| panic!("upgrade rw: {e}"));
    for &off in &probes {
        assert!(poke(m.ptr_at(base + off), 0x77), "upgraded RW writable at {off:#x}");
    }
    // Top-only touch followed by decommit (downward-growing thread stack pattern).
    m.decommit(base, len).unwrap_or_else(|e| panic!("decommit2: {e}"));
    m.commit(base, len, Access::ReadWrite).unwrap_or_else(|e| panic!("commit3: {e}"));
    assert!(poke(m.ptr_at(base + len - 64), 0x99));
    m.decommit(base, len).unwrap_or_else(|e| panic!("decommit3: {e}"));
    m.commit(base, len, Access::Read).unwrap_or_else(|e| panic!("commit4: {e}"));
    assert_eq!(peek(m.ptr_at(base + len - 64)), Some(0));
}
