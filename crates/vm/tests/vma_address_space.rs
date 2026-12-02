//! End-to-end VM tests and architecture guards for M3-01 (`AddressSpace` VMAs, `mprotect`,
//! `madvise`, `mremap`, `MAP_FIXED_NOREPLACE`, 64 KiB alignment, and `MADV_WIPEONFORK` /
//! `MADV_DONTFORK` across `fork(2)`).

#![allow(clippy::panic)]

mod support;

use std::fs;
use std::path::{Path, PathBuf};

use support::{
    Arg, Errno, PAGE_SIZE, TargetHeader, WasmProg, decode_i64s, kernel_block, linux, push_uleb,
    run_wasm,
};

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .unwrap_or_else(|| panic!("workspace root"))
        .to_path_buf()
}

fn add_local_u64(p: &mut WasmProg, base_loc: u32, delta: u64) -> u32 {
    let out = p.local_i64();
    p.local_get(base_loc);
    p.u64_const(delta);
    p.raw(&[0x7c]); // i64.add
    p.local_set(out);
    out
}

fn store_i64_at(p: &mut WasmProg, base_loc: u32, offset: u64, val: i64) {
    p.local_get(base_loc);
    if offset > 0 {
        p.u64_const(offset);
        p.raw(&[0x7c]);
    }
    p.i64_const(val);
    p.raw(&[0x37, 0x00, 0x00]); // i64.store
}

fn record_load_i64_at(p: &mut WasmProg, base_loc: u32, offset: u64) {
    let out = p.local_i64();
    p.local_get(base_loc);
    if offset > 0 {
        p.u64_const(offset);
        p.raw(&[0x7c]);
    }
    p.raw(&[0x29, 0x00, 0x00]); // i64.load
    p.local_set(out);
    p.record_local_i64(out);
}

#[test]
fn vm_mprotect_madvise_mremap_and_map_fixed_noreplace_are_live_vma_operations() {
    let mut p = WasmProg::new();
    let rw = linux::PROT_READ | linux::PROT_WRITE;
    let rx = linux::PROT_READ | linux::PROT_EXEC;
    let anon_priv = linux::MAP_PRIVATE | linux::MAP_ANONYMOUS;
    let pat_a = 0x1122_3344_5566_7788_i64;
    let pat_b = 0x2233_4455_6677_0899_i64;

    // 1. Sparse mode allows PROT_EXEC at >= DYN_BASE and rejects PROT_EXEC below DYN_BASE with -EACCES.
    let rx_map = p.record_sys(
        "SYS_mmap",
        &[Arg::I64(0), Arg::U64(PAGE_SIZE), Arg::I32(rx), Arg::I32(anon_priv), Arg::I32(-1), Arg::I64(0)],
    );
    let _ = p.record_sys("SYS_munmap", &[Arg::LocalI64(rx_map), Arg::U64(PAGE_SIZE)]);

    // 2. Map 2 pages, write sentinel, test mprotect validation & errors.
    let m1 = p.record_sys(
        "SYS_mmap",
        &[Arg::I64(0), Arg::U64(PAGE_SIZE.saturating_mul(2)), Arg::I32(rw), Arg::I32(anon_priv), Arg::I32(-1), Arg::I64(0)],
    );
    store_i64_at(&mut p, m1, 0, pat_a);
    store_i64_at(&mut p, m1, PAGE_SIZE, pat_b);

    // Unaligned mprotect -> -EINVAL; PROT_EXEC below DYN_BASE -> -EACCES; unmapped gap -> -ENOMEM.
    let bad_align = add_local_u64(&mut p, m1, 4096);
    let _ = p.record_sys("SYS_mprotect", &[Arg::LocalI64(bad_align), Arg::U64(PAGE_SIZE), Arg::I32(linux::PROT_READ)]);
    let _ = p.record_sys("SYS_mprotect", &[Arg::U64(PAGE_SIZE), Arg::U64(PAGE_SIZE), Arg::I32(rx)]);
    let unmapped = add_local_u64(&mut p, m1, PAGE_SIZE.saturating_mul(2));
    let _ = p.record_sys("SYS_mprotect", &[Arg::LocalI64(unmapped), Arg::U64(PAGE_SIZE), Arg::I32(linux::PROT_READ)]);

    // mprotect(RO) + MADV_POPULATE_WRITE -> -EFAULT; restore RW + MADV_POPULATE_WRITE -> 0.
    let _ = p.record_sys("SYS_mprotect", &[Arg::LocalI64(m1), Arg::U64(PAGE_SIZE), Arg::I32(linux::PROT_READ)]);
    let _ = p.record_sys("SYS_madvise", &[Arg::LocalI64(m1), Arg::U64(PAGE_SIZE), Arg::I32(linux::MADV_POPULATE_WRITE)]);
    let _ = p.record_sys("SYS_mprotect", &[Arg::LocalI64(m1), Arg::U64(PAGE_SIZE), Arg::I32(rw)]);
    let _ = p.record_sys("SYS_madvise", &[Arg::LocalI64(m1), Arg::U64(PAGE_SIZE), Arg::I32(linux::MADV_POPULATE_WRITE)]);

    // Invalid advice -> -EINVAL; MADV_DONTNEED on page 0 zeroes page 0 while preserving page 1!
    let _ = p.record_sys("SYS_madvise", &[Arg::LocalI64(m1), Arg::U64(PAGE_SIZE), Arg::I32(777)]);
    let _ = p.record_sys("SYS_madvise", &[Arg::LocalI64(m1), Arg::U64(PAGE_SIZE), Arg::I32(linux::MADV_DONTNEED)]);
    record_load_i64_at(&mut p, m1, 0);
    record_load_i64_at(&mut p, m1, PAGE_SIZE);

    // 3. MAP_FIXED_NOREPLACE fails with -EEXIST on occupied page, succeeds on free page.
    let _ = p.record_sys(
        "SYS_mmap",
        &[Arg::LocalI64(m1), Arg::U64(PAGE_SIZE), Arg::I32(rw), Arg::I32(anon_priv | linux::MAP_FIXED_NOREPLACE), Arg::I32(-1), Arg::I64(0)],
    );
    let free_slot = add_local_u64(&mut p, m1, PAGE_SIZE.saturating_mul(2));
    let _ = p.record_sys(
        "SYS_mmap",
        &[Arg::LocalI64(free_slot), Arg::U64(PAGE_SIZE), Arg::I32(rw), Arg::I32(anon_priv | linux::MAP_FIXED_NOREPLACE), Arg::I32(-1), Arg::I64(0)],
    );
    store_i64_at(&mut p, free_slot, 0, pat_a);

    // 4. mremap: blocked grow without MAYMOVE -> -ENOMEM; MREMAP_DONTUNMAP moves data & zeroes old.
    let _ = p.record_sys(
        "SYS_mremap",
        &[Arg::LocalI64(m1), Arg::U64(PAGE_SIZE.saturating_mul(2)), Arg::U64(PAGE_SIZE.saturating_mul(3)), Arg::I32(0), Arg::I64(0)],
    );
    let cloned = p.record_sys(
        "SYS_mremap",
        &[
            Arg::LocalI64(free_slot),
            Arg::U64(PAGE_SIZE),
            Arg::U64(PAGE_SIZE),
            Arg::I32(linux::MREMAP_MAYMOVE | linux::MREMAP_DONTUNMAP),
            Arg::I64(0),
        ],
    );
    record_load_i64_at(&mut p, cloned, 0);
    record_load_i64_at(&mut p, free_slot, 0);

    let out = run_wasm(&p.finish(), &["/bin/vma_ops"], &[], b"");
    assert_eq!(out.exit_code, 0);
    let rets = decode_i64s(&out.stdout);
    let page_i64 = i64::try_from(PAGE_SIZE).unwrap_or(65_536);
    let dyn_base_i64 = i64::try_from(wasmos_abi::DYN_BASE).unwrap_or(0);
    let m1_val = rets.get(2).copied().unwrap_or(0);
    assert_eq!(m1_val, dyn_base_i64);
    let free_val = m1_val.saturating_add(page_i64.saturating_mul(2));
    let cloned_val = m1_val.saturating_add(page_i64.saturating_mul(3));
    assert_eq!(
        rets,
        vec![
            dyn_base_i64,
            0,
            m1_val,
            Errno::Einval.to_syscall_ret(),
            Errno::Eacces.to_syscall_ret(),
            Errno::Enomem.to_syscall_ret(),
            0,
            Errno::Efault.to_syscall_ret(),
            0,
            0,
            Errno::Einval.to_syscall_ret(),
            0,
            0,
            pat_b,
            Errno::Eexist.to_syscall_ret(),
            free_val,
            Errno::Enomem.to_syscall_ret(),
            cloned_val,
            pat_a,
            0,
        ]
    );
}

#[test]
fn vm_madvise_wipeonfork_and_dontfork_across_fork() {
    let mut p = WasmProg::new()
        .with_mem_pages(8)
        .with_flags(TargetHeader::FLAG_FORK_INSTRUMENTED)
        .with_kernel_block();

    let rw = linux::PROT_READ | linux::PROT_WRITE;
    let anon_priv = linux::MAP_PRIVATE | linux::MAP_ANONYMOUS;
    let pat_wipe = 0x1111_2222_3333_4444_i64;
    let pat_dont = 0x5555_6666_7777_0888_i64;
    let pat_keep = 0x2222_3333_4444_5555_i64;

    let slot_m = p.scratch(8);
    let wstatus = p.scratch(8);
    let f_fork = p.import_sys("SYS_fork");
    let _ = p.import_sys("SYS_wait4");
    let _ = p.import_sys("SYS_mmap");
    let _ = p.import_sys("SYS_madvise");
    let _ = p.import_sys("SYS_mprotect");
    let fork_res = p.local_i64();

    // If kernel_block.state == STATE_REWINDING (2): restore fork_result & clear state; else set up & fork.
    p.raw(&[0x23, 0x00, 0x28, 0x02, 0x00]);
    p.i32_const(2);
    p.raw(&[0x46, 0x04, 0x40, 0x23, 0x00, 0x29, 0x03]);
    let mut off_buf = Vec::new();
    push_uleb(&mut off_buf, kernel_block::FORK_RESULT_OFFSET);
    p.raw(&off_buf);
    p.local_set(fork_res);
    p.raw(&[0x23, 0x00]);
    p.i32_const(0);
    p.raw(&[0x36, 0x02, 0x00, 0x05]);

    // Pre-fork setup: map 3 pages, populate sentinels, apply MADV_WIPEONFORK and MADV_DONTFORK.
    p.sys(
        "SYS_mmap",
        &[
            Arg::I64(0),
            Arg::U64(PAGE_SIZE.saturating_mul(3)),
            Arg::I32(rw),
            Arg::I32(anon_priv),
            Arg::I32(-1),
            Arg::I64(0),
        ],
    );
    let m_loc = p.local_i64();
    p.local_set(m_loc);
    p.u64_const(u64::try_from(slot_m).unwrap_or(0));
    p.local_get(m_loc);
    p.raw(&[0x37, 0x00, 0x00]); // store m at slot_m

    store_i64_at(&mut p, m_loc, 0, pat_wipe);
    store_i64_at(&mut p, m_loc, PAGE_SIZE, pat_dont);
    store_i64_at(&mut p, m_loc, PAGE_SIZE.saturating_mul(2), pat_keep);

    let p1 = add_local_u64(&mut p, m_loc, PAGE_SIZE);
    p.sys("SYS_madvise", &[Arg::LocalI64(m_loc), Arg::U64(PAGE_SIZE), Arg::I32(linux::MADV_WIPEONFORK)]);
    p.drop_top();
    p.sys("SYS_madvise", &[Arg::LocalI64(p1), Arg::U64(PAGE_SIZE), Arg::I32(linux::MADV_DONTFORK)]);
    p.drop_top();

    let mut call_fork = vec![0x10];
    push_uleb(&mut call_fork, u64::from(f_fork));
    p.raw(&call_fork);
    p.drop_top();
    p.raw(&[0x0f, 0x0b]); // return (unwind); end if

    // Rewound in parent (fork_res > 0) or child (fork_res == 0).
    // Reload `m` from `slot_m`.
    let m_after = p.local_i64();
    p.u64_const(u64::try_from(slot_m).unwrap_or(0));
    p.raw(&[0x29, 0x00, 0x00]);
    p.local_set(m_after);
    let p1_after = add_local_u64(&mut p, m_after, PAGE_SIZE);

    // If parent (`fork_res > 0`), wait for child so stdout ordering is deterministic (child then parent).
    p.local_get(fork_res);
    p.i64_const(0);
    p.raw(&[0x55, 0x04, 0x40]); // i64.gt_s; if
    p.sys("SYS_wait4", &[Arg::I32(-1), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)]);
    p.drop_top();
    p.raw(&[0x0b]); // end if

    record_load_i64_at(&mut p, m_after, 0);
    let _ = p.record_sys(
        "SYS_mprotect",
        &[Arg::LocalI64(p1_after), Arg::U64(PAGE_SIZE), Arg::I32(linux::PROT_READ)],
    );
    record_load_i64_at(&mut p, m_after, PAGE_SIZE.saturating_mul(2));

    let out = run_wasm(&p.finish(), &["/bin/vma_fork"], &[], b"");
    assert_eq!(out.exit_code, 0);
    let rets = decode_i64s(&out.stdout);
    assert_eq!(
        rets,
        vec![
            // Child: page 0 wiped to 0, page 1 unmapped (ENOMEM), page 2 preserved.
            0,
            Errno::Enomem.to_syscall_ret(),
            pat_keep,
            // Parent: page 0 intact, page 1 still mapped (0), page 2 preserved.
            pat_wipe,
            0,
            pat_keep,
        ]
    );
}

#[test]
fn architecture_guard_every_memory_syscall_routes_through_address_space_and_stubs_are_gone() {
    let root = workspace_root();
    let state_rs = fs::read_to_string(root.join("crates/kernel/src/state.rs"))
        .unwrap_or_else(|e| panic!("read state.rs: {e}"));
    assert!(
        state_rs.contains("pub mm: AddressSpace,"),
        "ProcessEntry must own `mm: AddressSpace` (M3-01)"
    );
    for removed in ["brk_pos:", "free_vmas:", "mmap_tails:", "shared_mmaps:", "unmapping_vmas:"] {
        assert!(
            !state_rs.contains(removed),
            "ProcessEntry must not retain legacy flat field `{removed}` (M3-01)"
        );
    }

    let mm_sys = fs::read_to_string(root.join("crates/kernel/src/syscall/mm.rs"))
        .unwrap_or_else(|e| panic!("read syscall/mm.rs: {e}"));
    let mm_ops = fs::read_to_string(root.join("crates/kernel/src/syscall/mm_ops.rs"))
        .unwrap_or_else(|e| panic!("read syscall/mm_ops.rs: {e}"));
    let mm_combined = format!("{mm_sys}\n{mm_ops}");
    for expected in [
        "p.mm.plan_brk(",
        "p.mm.validate_msync(",
        "p.mm.munmap(",
        "p.mm.plan_mmap(",
        "p.mm.plan_mprotect(",
        "p.mm.commit_mprotect(",
        "p.mm.madvise(",
        "p.mm.plan_mremap(",
    ] {
        assert!(
            mm_combined.contains(expected),
            "syscall/mm{{,_ops}}.rs must route through `{expected}` (M3-01, M3-05)"
        );
    }
    assert!(
        !mm_sys.contains("SUBPAGE_MASK") && !mm_ops.contains("SUBPAGE_MASK"),
        "memory syscalls must enforce 64 KiB page granularity (no 4 KiB SUBPAGE_MASK hack) (M3-01)"
    );
}
