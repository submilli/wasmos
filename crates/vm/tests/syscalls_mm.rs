//! Memory-management syscall characterization tests (`brk`, `mmap`, `munmap` VMA reuse and
//! zero-fill, `MAP_FIXED`, `mprotect`, `madvise`, and file-backed `MAP_PRIVATE`/`MAP_SHARED`
//! with `msync` + `munmap` dirty-byte writeback).

#![allow(clippy::panic)]

mod support;

use support::{decode_i64s, linux, run_wasm, Arg, Errno, WasmProg, PAGE_SIZE};

const MS_SYNC: i32 = 4;
const MADV_NORMAL: i32 = 0;
const MADV_DONTNEED: i32 = 4;

fn add_local_u64(p: &mut WasmProg, base_loc: u32, delta: u64) -> u32 {
    let out = p.local_i64();
    p.local_get(base_loc);
    p.u64_const(delta);
    p.raw(&[0x7c]); // i64.add
    p.local_set(out);
    out
}

fn store_i64_at_dyn(p: &mut WasmProg, base_loc: u32, offset: u64, val: i64) {
    p.local_get(base_loc);
    if offset > 0 {
        p.u64_const(offset);
        p.raw(&[0x7c]); // i64.add
    }
    p.i64_const(val);
    p.raw(&[0x37, 0x00, 0x00]); // i64.store align=0 offset=0
}

fn record_load_i64_at_dyn(p: &mut WasmProg, base_loc: u32, offset: u64) -> u32 {
    let out = p.local_i64();
    p.local_get(base_loc);
    if offset > 0 {
        p.u64_const(offset);
        p.raw(&[0x7c]); // i64.add
    }
    p.raw(&[0x29, 0x00, 0x00]); // i64.load align=0 offset=0
    p.local_set(out);
    p.record_local_i64(out);
    out
}

#[test]
fn brk_query_grow_across_pages_read_write_shrink_and_regrow_zeroed() {
    let mut p = WasmProg::new();
    let s1 = 0x1122_3344_5566_7788_i64;
    let s2 = 0x5a5a_6b6b_7c7c_0d0d_i64;
    let s3 = 0x1357_2468_ace0_bdf1_i64;

    // 1. Query initial program break via brk(0) -> 10 * PAGE_SIZE (8 min pages + 2 kernel aux/kb pages)
    let brk0 = p.record_sys("SYS_brk", &[Arg::I64(0)]);

    // 2. Grow by 4 KiB into first new Wasm page; verify zero-filled, write & read back
    let req1 = add_local_u64(&mut p, brk0, 4096);
    let brk1 = p.record_sys("SYS_brk", &[Arg::LocalI64(req1)]);
    let _ = record_load_i64_at_dyn(&mut p, brk0, 0);
    store_i64_at_dyn(&mut p, brk0, 0, s1);
    store_i64_at_dyn(&mut p, brk0, 4088, s2);
    let _ = record_load_i64_at_dyn(&mut p, brk0, 0);
    let _ = record_load_i64_at_dyn(&mut p, brk0, 4088);

    // 3. Grow across multiple 64 KiB Wasm pages (+ 2 * PAGE_SIZE + 8192); verify new pages zero-filled
    let span2 = PAGE_SIZE.saturating_mul(2).saturating_add(8192);
    let req2 = add_local_u64(&mut p, brk0, span2);
    let brk2 = p.record_sys("SYS_brk", &[Arg::LocalI64(req2)]);
    let _ = record_load_i64_at_dyn(&mut p, brk0, PAGE_SIZE);
    let _ = record_load_i64_at_dyn(&mut p, brk0, PAGE_SIZE.saturating_mul(2));
    store_i64_at_dyn(&mut p, brk0, span2.saturating_sub(8), s3);
    let _ = record_load_i64_at_dyn(&mut p, brk0, 0);
    let _ = record_load_i64_at_dyn(&mut p, brk0, span2.saturating_sub(8));

    // 4. Lower-address brk request (>= brk0) shrinks the heap and unmaps freed pages; regrowing
    //    re-maps and zero-fills the previously dirtied pages.
    let shrink_req = add_local_u64(&mut p, brk0, PAGE_SIZE);
    let _ = p.record_sys("SYS_brk", &[Arg::LocalI64(shrink_req)]);
    let span3 = PAGE_SIZE.saturating_mul(3).saturating_add(4096);
    let req3 = add_local_u64(&mut p, brk0, span3);
    let brk3 = p.record_sys("SYS_brk", &[Arg::LocalI64(req3)]);
    let _ = record_load_i64_at_dyn(&mut p, brk0, span2.saturating_sub(8));
    let _ = record_load_i64_at_dyn(&mut p, brk0, PAGE_SIZE.saturating_mul(3));

    // 5. In sparse mode, non-fixed mmap places at DYN_BASE (16 MiB); placing a MAP_FIXED VMA
    //    right above aligned_cur_brk prevents brk from colliding and returns cur_brk.
    let _ = p.record_sys(
        "SYS_mmap",
        &[
            Arg::I64(0),
            Arg::U64(PAGE_SIZE),
            Arg::I32(linux::PROT_READ | linux::PROT_WRITE),
            Arg::I32(linux::MAP_PRIVATE | linux::MAP_ANONYMOUS),
            Arg::I32(-1),
            Arg::I64(0),
        ],
    );
    let fence_addr = add_local_u64(&mut p, brk0, PAGE_SIZE.saturating_mul(4));
    let _ = p.record_sys(
        "SYS_mmap",
        &[
            Arg::LocalI64(fence_addr),
            Arg::U64(PAGE_SIZE),
            Arg::I32(linux::PROT_READ | linux::PROT_WRITE),
            Arg::I32(linux::MAP_PRIVATE | linux::MAP_ANONYMOUS | linux::MAP_FIXED),
            Arg::I32(-1),
            Arg::I64(0),
        ],
    );
    let post_mmap_req = add_local_u64(&mut p, brk3, PAGE_SIZE.saturating_mul(2));
    let _ = p.record_sys("SYS_brk", &[Arg::LocalI64(post_mmap_req)]);

    let _ = (brk1, brk2);
    let out = run_wasm(&p.finish(), &["/bin/mm_brk"], &[], b"");
    assert_eq!(out.exit_code, 0);
    let rets = decode_i64s(&out.stdout);
    let page_i64 = i64::try_from(PAGE_SIZE).unwrap_or(65_536);
    let brk0_val = rets.first().copied().unwrap_or(0);
    assert!(brk0_val >= page_i64.saturating_mul(8));
    assert_eq!(brk0_val.rem_euclid(page_i64), 0);
    let expected_brk1 = brk0_val.saturating_add(4096);
    let expected_brk2 = brk0_val.saturating_add(i64::try_from(span2).unwrap_or(0));
    let expected_shrink = brk0_val.saturating_add(page_i64);
    let expected_brk3 = brk0_val.saturating_add(i64::try_from(span3).unwrap_or(0));
    let expected_mmap = i64::try_from(wasmos_abi::DYN_BASE).unwrap_or(0);
    let expected_fence = brk0_val.saturating_add(page_i64.saturating_mul(4));
    assert_eq!(
        rets,
        vec![
            brk0_val,
            expected_brk1,
            0,
            s1,
            s2,
            expected_brk2,
            0,
            0,
            s1,
            s3,
            expected_shrink,
            expected_brk3,
            0,
            0,
            expected_mmap,
            expected_fence,
            expected_brk3,
        ]
    );
}

#[test]
fn mmap_anonymous_munmap_vma_reuse_zero_fill_map_fixed_mprotect_and_madvise() {
    let mut p = WasmProg::new();
    let two_pages = PAGE_SIZE.saturating_mul(2);
    let dirty_a = 0x1111_2222_3333_4444_i64;
    let dirty_b = 0x5555_6666_7777_0888_i64;
    let keep_lo = 0x0a0b_0c0d_0e0f_1011_i64;
    let wipe_mid = 0x2222_3333_4444_5555_i64;
    let keep_hi = 0x6666_7777_0888_0999_i64;

    // 1. Argument validation error paths: len=0 and unaligned addr on munmap / MAP_FIXED
    let _ = p.record_sys(
        "SYS_mmap",
        &[
            Arg::I64(0),
            Arg::I64(0),
            Arg::I32(linux::PROT_READ | linux::PROT_WRITE),
            Arg::I32(linux::MAP_PRIVATE | linux::MAP_ANONYMOUS),
            Arg::I32(-1),
            Arg::I64(0),
        ],
    );
    let _ = p.record_sys("SYS_munmap", &[Arg::I64(0x10_0000), Arg::I64(0)]);
    let _ = p.record_sys("SYS_munmap", &[Arg::I64(0x10_0001), Arg::I64(4096)]);
    let _ = p.record_sys(
        "SYS_mmap",
        &[
            Arg::I64(0x10_0001),
            Arg::I64(4096),
            Arg::I32(linux::PROT_READ | linux::PROT_WRITE),
            Arg::I32(linux::MAP_PRIVATE | linux::MAP_ANONYMOUS | linux::MAP_FIXED),
            Arg::I32(-1),
            Arg::I64(0),
        ],
    );

    // 2. Allocate 2-page anonymous mapping, dirty both pages, exercise mprotect + madvise, then munmap
    let m1 = p.record_sys(
        "SYS_mmap",
        &[
            Arg::I64(0),
            Arg::U64(two_pages),
            Arg::I32(linux::PROT_READ | linux::PROT_WRITE),
            Arg::I32(linux::MAP_PRIVATE | linux::MAP_ANONYMOUS),
            Arg::I32(-1),
            Arg::I64(0),
        ],
    );
    store_i64_at_dyn(&mut p, m1, 0, dirty_a);
    store_i64_at_dyn(&mut p, m1, PAGE_SIZE, dirty_b);
    let _ = record_load_i64_at_dyn(&mut p, m1, 0);
    let _ = record_load_i64_at_dyn(&mut p, m1, PAGE_SIZE);
    let _ = p.record_sys(
        "SYS_mprotect",
        &[Arg::LocalI64(m1), Arg::U64(two_pages), Arg::I32(linux::PROT_READ)],
    );
    let _ = p.record_sys(
        "SYS_mprotect",
        &[
            Arg::LocalI64(m1),
            Arg::U64(two_pages),
            Arg::I32(linux::PROT_READ | linux::PROT_WRITE),
        ],
    );
    let _ = p.record_sys(
        "SYS_madvise",
        &[Arg::LocalI64(m1), Arg::U64(two_pages), Arg::I32(MADV_DONTNEED)],
    );
    let _ = record_load_i64_at_dyn(&mut p, m1, 0);
    let _ = record_load_i64_at_dyn(&mut p, m1, PAGE_SIZE);
    let _ = p.record_sys(
        "SYS_madvise",
        &[Arg::LocalI64(m1), Arg::U64(two_pages), Arg::I32(MADV_NORMAL)],
    );
    let _ = p.record_sys("SYS_munmap", &[Arg::LocalI64(m1), Arg::U64(two_pages)]);

    // 3. Subsequent 1-page mmaps split and reuse the freed 2-page VMA AND zero-fill dirty bytes!
    let r1 = p.record_sys(
        "SYS_mmap",
        &[
            Arg::I64(0),
            Arg::U64(PAGE_SIZE),
            Arg::I32(linux::PROT_READ | linux::PROT_WRITE),
            Arg::I32(linux::MAP_PRIVATE | linux::MAP_ANONYMOUS),
            Arg::I32(-1),
            Arg::I64(0),
        ],
    );
    let r2 = p.record_sys(
        "SYS_mmap",
        &[
            Arg::I64(0),
            Arg::U64(PAGE_SIZE),
            Arg::I32(linux::PROT_READ | linux::PROT_WRITE),
            Arg::I32(linux::MAP_PRIVATE | linux::MAP_ANONYMOUS),
            Arg::I32(-1),
            Arg::I64(0),
        ],
    );
    let _ = record_load_i64_at_dyn(&mut p, r1, 0);
    let _ = record_load_i64_at_dyn(&mut p, r2, 0);

    // 4. 64 KiB alignment enforced on MAP_FIXED (r1 + 4096 -> EINVAL); MAP_FIXED replacing middle
    //    64 KiB page zeroes page 1 while preserving neighbors in a 3-page mapping, then mremap moves it.
    let subpage_addr = add_local_u64(&mut p, r1, 4096);
    let _ = p.record_sys(
        "SYS_mmap",
        &[
            Arg::LocalI64(subpage_addr),
            Arg::I64(4096),
            Arg::I32(linux::PROT_READ | linux::PROT_WRITE),
            Arg::I32(linux::MAP_PRIVATE | linux::MAP_ANONYMOUS | linux::MAP_FIXED),
            Arg::I32(-1),
            Arg::I64(0),
        ],
    );
    let r3 = p.record_sys(
        "SYS_mmap",
        &[
            Arg::I64(0),
            Arg::U64(PAGE_SIZE.saturating_mul(3)),
            Arg::I32(linux::PROT_READ | linux::PROT_WRITE),
            Arg::I32(linux::MAP_PRIVATE | linux::MAP_ANONYMOUS),
            Arg::I32(-1),
            Arg::I64(0),
        ],
    );
    store_i64_at_dyn(&mut p, r3, 0, keep_lo);
    store_i64_at_dyn(&mut p, r3, PAGE_SIZE, wipe_mid);
    store_i64_at_dyn(&mut p, r3, PAGE_SIZE.saturating_mul(2), keep_hi);
    let mid_page = add_local_u64(&mut p, r3, PAGE_SIZE);
    let _ = p.record_sys(
        "SYS_mmap",
        &[
            Arg::LocalI64(mid_page),
            Arg::U64(PAGE_SIZE),
            Arg::I32(linux::PROT_READ | linux::PROT_WRITE),
            Arg::I32(linux::MAP_PRIVATE | linux::MAP_ANONYMOUS | linux::MAP_FIXED),
            Arg::I32(-1),
            Arg::I64(0),
        ],
    );
    let _ = record_load_i64_at_dyn(&mut p, r3, 0);
    let _ = record_load_i64_at_dyn(&mut p, r3, PAGE_SIZE);
    let _ = record_load_i64_at_dyn(&mut p, r3, PAGE_SIZE.saturating_mul(2));

    // 5. mremap with MREMAP_MAYMOVE expands r3 page 0 (blocked by page 1) into a new 2-page mapping.
    let moved = p.record_sys(
        "SYS_mremap",
        &[
            Arg::LocalI64(r3),
            Arg::U64(PAGE_SIZE),
            Arg::U64(two_pages),
            Arg::I32(linux::MREMAP_MAYMOVE),
            Arg::I64(0),
        ],
    );
    let _ = record_load_i64_at_dyn(&mut p, moved, 0);
    let _ = record_load_i64_at_dyn(&mut p, moved, PAGE_SIZE);

    let out = run_wasm(&p.finish(), &["/bin/mm_anon"], &[], b"");
    assert_eq!(out.exit_code, 0);
    let rets = decode_i64s(&out.stdout);
    let page_i64 = i64::try_from(PAGE_SIZE).unwrap_or(65_536);
    let base = rets.get(4).copied().unwrap_or(0);
    assert!(base >= page_i64.saturating_mul(8));
    assert_eq!(base.rem_euclid(page_i64), 0);
    let second_page = base.saturating_add(page_i64);
    let r3_expected = base.saturating_add(page_i64.saturating_mul(2));
    let moved_expected = r3_expected.saturating_add(page_i64.saturating_mul(3));
    assert_eq!(
        rets,
        vec![
            Errno::Einval.to_syscall_ret(),
            Errno::Einval.to_syscall_ret(),
            Errno::Einval.to_syscall_ret(),
            Errno::Einval.to_syscall_ret(),
            base,
            dirty_a,
            dirty_b,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            base,
            second_page,
            0,
            0,
            Errno::Einval.to_syscall_ret(),
            r3_expected,
            r3_expected.saturating_add(page_i64),
            keep_lo,
            0,
            keep_hi,
            moved_expected,
            keep_lo,
            0,
        ]
    );
}

#[test]
fn mmap_file_backed_private_vs_shared_msync_and_munmap_flush() {
    let mut p = WasmProg::new();
    let path = p.cstr("/mapped.dat");
    let seed = p.data(b"ORIG_000_ORIG_111_TAIL!!");
    let chk_priv = p.scratch(24);
    let chk_msync = p.scratch(24);
    let chk_munmap = p.scratch(24);
    let chk_post = p.scratch(24);

    // 1. Invalid file-backed mmap descriptors: bad fd -> -EBADF, non-VFS fd (stdout=1) -> -ENODEV
    let _ = p.record_sys(
        "SYS_mmap",
        &[
            Arg::I64(0),
            Arg::I64(4096),
            Arg::I32(linux::PROT_READ),
            Arg::I32(linux::MAP_PRIVATE),
            Arg::I32(99),
            Arg::I64(0),
        ],
    );
    let _ = p.record_sys(
        "SYS_mmap",
        &[
            Arg::I64(0),
            Arg::I64(4096),
            Arg::I32(linux::PROT_READ),
            Arg::I32(linux::MAP_PRIVATE),
            Arg::I32(1),
            Arg::I64(0),
        ],
    );

    // 2. Create 24-byte VFS file; map first 16 bytes with MAP_PRIVATE and mutate in memory
    let fd = p.record_sys(
        "SYS_openat",
        &[
            Arg::I32(linux::AT_FDCWD),
            Arg::I64(path),
            Arg::I32(linux::O_CREAT | linux::O_RDWR | linux::O_TRUNC),
            Arg::I32(0o644),
        ],
    );
    let _ = p.record_sys("SYS_write", &[Arg::WrapLocalI64(fd), Arg::I64(seed), Arg::I64(24)]);

    let priv_map = p.record_sys(
        "SYS_mmap",
        &[
            Arg::I64(0),
            Arg::I64(16),
            Arg::I32(linux::PROT_READ | linux::PROT_WRITE),
            Arg::I32(linux::MAP_PRIVATE),
            Arg::WrapLocalI64(fd),
            Arg::I64(0),
        ],
    );
    store_i64_at_dyn(&mut p, priv_map, 0, i64::from_le_bytes(*b"PRIVATE1"));
    store_i64_at_dyn(&mut p, priv_map, 8, i64::from_le_bytes(*b"PRIVATE2"));
    let _ = p.record_sys("SYS_msync", &[Arg::LocalI64(priv_map), Arg::I64(16), Arg::I32(MS_SYNC)]);
    let _ = p.record_sys("SYS_munmap", &[Arg::LocalI64(priv_map), Arg::I64(16)]);
    let _ = p.record_sys(
        "SYS_pread64",
        &[Arg::WrapLocalI64(fd), Arg::I64(chk_priv), Arg::I64(24), Arg::I64(0)],
    );

    // 3. Map with MAP_SHARED (PROT_READ | PROT_WRITE, MAP_SHARED = 0x01):
    //    - verify initial file contents populated into mapping
    //    - mutate [0..8] + msync -> flushes to VFS
    //    - mutate [8..16] + munmap -> flushes remaining dirty bytes and unregisters SharedMmap
    //    - post-munmap write + msync -> does NOT mutate VFS
    let sh_map = p.record_sys(
        "SYS_mmap",
        &[
            Arg::I64(0),
            Arg::I64(16),
            Arg::I32(linux::PROT_READ | linux::PROT_WRITE),
            Arg::I32(linux::MAP_SHARED),
            Arg::WrapLocalI64(fd),
            Arg::I64(0),
        ],
    );
    // Capture initial 16 bytes of sh_map after all syscalls? No: capture before mutating into a scratch buffer!
    // Even simpler: write sh_map..+16 to stdout AFTER all record_sys? No, sh_map will be mutated, so copy 2 i64s!
    let init_lo = record_load_i64_at_dyn(&mut p, sh_map, 0);
    let init_hi = record_load_i64_at_dyn(&mut p, sh_map, 8);
    let _ = (init_lo, init_hi);

    store_i64_at_dyn(&mut p, sh_map, 0, i64::from_le_bytes(*b"SYNCED!!"));
    let _ = p.record_sys("SYS_msync", &[Arg::LocalI64(sh_map), Arg::I64(16), Arg::I32(MS_SYNC)]);
    let _ = p.record_sys(
        "SYS_pread64",
        &[Arg::WrapLocalI64(fd), Arg::I64(chk_msync), Arg::I64(24), Arg::I64(0)],
    );

    store_i64_at_dyn(&mut p, sh_map, 8, i64::from_le_bytes(*b"_UNMAP!!"));
    let _ = p.record_sys("SYS_munmap", &[Arg::LocalI64(sh_map), Arg::I64(16)]);
    let _ = p.record_sys(
        "SYS_pread64",
        &[Arg::WrapLocalI64(fd), Arg::I64(chk_munmap), Arg::I64(24), Arg::I64(0)],
    );

    // The mapping is gone: `msync` on it fails, and a store to it would now end the process
    // with `SIGSEGV` (`protection_faults.rs` covers that).
    let _ = p.record_sys("SYS_msync", &[Arg::LocalI64(sh_map), Arg::I64(16), Arg::I32(MS_SYNC)]);
    let _ = p.record_sys(
        "SYS_pread64",
        &[Arg::WrapLocalI64(fd), Arg::I64(chk_post), Arg::I64(24), Arg::I64(0)],
    );
    let _ = p.record_sys("SYS_close", &[Arg::WrapLocalI64(fd)]);

    p.write_stdout(chk_priv, 24);
    p.write_stdout(chk_msync, 24);
    p.write_stdout(chk_munmap, 24);
    p.write_stdout(chk_post, 24);

    let out = run_wasm(&p.finish(), &["/bin/mm_file"], &[], b"");
    assert_eq!(out.exit_code, 0);
    // 18 recorded i64s (144 bytes) + 4 * 24 bytes (96 bytes) = 240 bytes
    assert_eq!(out.stdout.len(), 240);
    let rets = decode_i64s(out.stdout.get(..144).unwrap_or(&[]));
    let page_i64 = i64::try_from(PAGE_SIZE).unwrap_or(65_536);
    let expected_map = rets.get(4).copied().unwrap_or(0);
    assert!(expected_map >= page_i64.saturating_mul(8));
    assert_eq!(expected_map.rem_euclid(page_i64), 0);
    assert_eq!(
        rets,
        vec![
            Errno::Ebadf.to_syscall_ret(),
            Errno::Enodev.to_syscall_ret(),
            3,
            24,
            expected_map,
            0,
            0,
            24,
            expected_map, // Reuses unmapped VMA from priv_map!
            i64::from_le_bytes(*b"ORIG_000"),
            i64::from_le_bytes(*b"_ORIG_11"),
            0,
            24,
            0,
            24,
            Errno::Enomem.to_syscall_ret(), // msync after munmap fails with ENOMEM!
            24,
            0,
        ]
    );
    assert_eq!(out.stdout.get(144..168), Some(b"ORIG_000_ORIG_111_TAIL!!".as_slice()));
    assert_eq!(out.stdout.get(168..192), Some(b"SYNCED!!_ORIG_111_TAIL!!".as_slice()));
    assert_eq!(out.stdout.get(192..216), Some(b"SYNCED!!_UNMAP!!1_TAIL!!".as_slice()));
    assert_eq!(out.stdout.get(216..240), Some(b"SYNCED!!_UNMAP!!1_TAIL!!".as_slice()));
}
