//! M6-05 end-to-end tests: turning a tmpfs file's content into a `hostmem::SharedObject` on its
//! first `MAP_SHARED` mapping so `read`/`write`/`ftruncate`/`O_TRUNC` and mapped aliases (within
//! one process and across two processes on 2 vCPUs via both `fork` and independent `open`) operate
//! on the exact same physical pages (`docs/arch.md` I7, I10, §11.4, §11.5; `docs/arch-plan.md`
//! M6-05).

#![allow(clippy::panic)]

#[cfg(unix)]
mod unix_tests {
    use std::sync::Arc;
    use std::time::Duration;

    use wasmos_abi::wire::KStat;
    use wasmos_vm::{OsOutcome, RunOutput};

    use super::support::{
        Arg, Errno, OsConfig, PAGE_SIZE, TargetHeader, WasmProg, decode_i64s, linux, new_host,
        push_uleb, start_os, wasm_config,
    };

    const P: u64 = PAGE_SIZE;
    const RW: i32 = linux::PROT_READ | linux::PROT_WRITE;

    /// Runs `wasm` as `name` in an OS of `memory_max` bytes and `vcpus` vCPUs on a new Host,
    /// then checks that nothing of the run is left charged or reserved.
    fn run_multi_vcpu(memory_max: u64, vcpus: usize, wasm: &[u8], name: &str) -> RunOutput {
        let host = new_host();
        let cfg = OsConfig { memory_max, vcpus, ..wasm_config(wasm, &[name], &[], b"") };
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(vcpus.max(2))
            .enable_all()
            .build()
            .unwrap_or_else(|e| panic!("tokio runtime: {e}"));
        let (out, budget) = rt.block_on(async {
            tokio::time::timeout(Duration::from_secs(30), async {
                let handle = start_os(&host, cfg).await;
                let budget = Arc::clone(handle.budget());
                (handle.wait().await.unless_faulted(), budget)
            })
            .await
            .unwrap_or_else(|_| panic!("{name} timed out"))
        });
        let out = out.unwrap_or_else(|e| panic!("run({name}) failed: {e:?}"));
        assert_eq!(budget.used(), 0, "budget must return to 0 after run");
        assert_eq!(budget.vma_count(), 0, "vma_count must return to 0 after run");
        assert_eq!(host.live_address_spaces(), 0, "all hostmem reservations must drop");
        assert_eq!(host.committed_address_space_bytes(), 0, "committed hostmem bytes must be 0");
        out
    }

    fn emit_i32_atomic_load(p: &mut WasmProg, base: u32, off: u64) {
        p.local_get(base);
        p.raw(&[0xfe, 0x10, 0x02]);
        let mut enc = Vec::new();
        push_uleb(&mut enc, off);
        p.raw(&enc);
    }

    fn emit_i32_atomic_store_const(p: &mut WasmProg, base: u32, off: u64, val: i32) {
        p.local_get(base);
        p.i32_const(val);
        p.raw(&[0xfe, 0x17, 0x02]);
        let mut enc = Vec::new();
        push_uleb(&mut enc, off);
        p.raw(&enc);
    }

    fn emit_i64_atomic_load(p: &mut WasmProg, base: u32, off: u64) {
        p.local_get(base);
        p.raw(&[0xfe, 0x11, 0x03]);
        let mut enc = Vec::new();
        push_uleb(&mut enc, off);
        p.raw(&enc);
    }

    fn emit_i64_atomic_store_local(p: &mut WasmProg, base: u32, off: u64, val: u32) {
        p.local_get(base);
        p.local_get(val);
        p.raw(&[0xfe, 0x18, 0x03]);
        let mut enc = Vec::new();
        push_uleb(&mut enc, off);
        p.raw(&enc);
    }

    fn emit_i64_store_const(p: &mut WasmProg, base: u32, off: u64, val: i64) {
        p.local_get(base);
        p.i64_const(val);
        p.raw(&[0x37, 0x03]);
        let mut enc = Vec::new();
        push_uleb(&mut enc, off);
        p.raw(&enc);
    }

    fn emit_i64_load_record(p: &mut WasmProg, base: u32, off: u64) {
        let v = p.local_i64();
        p.local_get(base);
        p.raw(&[0x29, 0x03]);
        let mut enc = Vec::new();
        push_uleb(&mut enc, off);
        p.raw(&enc);
        p.local_set(v);
        p.record_local_i64(v);
    }

    fn emit_spin_i32_eq(p: &mut WasmProg, base: u32, off: u64, want: i32) {
        p.raw(&[0x03, 0x40]);
        emit_i32_atomic_load(p, base, off);
        p.i32_const(want);
        p.raw(&[0x47, 0x0d, 0x00, 0x0b]);
    }

    fn emit_barrier(p: &mut WasmProg, base: u32, bar_off: u64, parties: i32) {
        p.local_get(base);
        p.i32_const(1);
        p.raw(&[0xfe, 0x1e, 0x02]);
        let mut enc = Vec::new();
        push_uleb(&mut enc, bar_off);
        p.raw(&enc);
        p.drop_top();
        p.raw(&[0x03, 0x40]);
        emit_i32_atomic_load(p, base, bar_off);
        p.i32_const(parties);
        p.raw(&[0x48, 0x0d, 0x00, 0x0b]);
    }

    fn emit_add_loop(p: &mut WasmProg, base: u32, off: u64, iters: i64) {
        let i = p.local_i64();
        p.i64_const(iters);
        p.local_set(i);
        p.raw(&[0x02, 0x40, 0x03, 0x40]);
        p.local_get(i);
        p.raw(&[0x50, 0x0d, 0x01]);
        p.local_get(base);
        p.i64_const(1);
        p.raw(&[0xfe, 0x1f, 0x03]);
        let mut enc = Vec::new();
        push_uleb(&mut enc, off);
        p.raw(&enc);
        p.drop_top();
        p.local_get(i);
        p.i64_const(1);
        p.raw(&[0x7d]);
        p.local_set(i);
        p.raw(&[0x0c, 0x00, 0x0b, 0x0b]);
    }

    /// M6-05 single-process end-to-end coherence on real `hostmem::SharedObject`:
    /// - store via `MAP_SHARED` immediately visible to `pread64` (without `msync`/`munmap`);
    /// - `pwrite64` immediately visible to load from `MAP_SHARED` and hard-linked second alias;
    /// - `MAP_PRIVATE` isolation;
    /// - non-zero page offset (`offset = PAGE_SIZE`) coherence;
    /// - `ftruncate` logical shrink (tail reads zeros, `fstat` updated, no `SIGBUS`);
    /// - `open(O_TRUNC)` keeps aliasing intact;
    /// - `O_RDONLY` `MAP_SHARED` refuses `mprotect(PROT_WRITE)` with `EACCES`.
    #[test]
    fn tmpfs_map_shared_bidirectional_coherence_truncate_hardlink_and_offset() {
        let w_init = i64::from_le_bytes(*b"INITDATA");
        let w_map = i64::from_le_bytes(*b"FROM_MAP");
        let w_pwrite = i64::from_le_bytes(*b"BY_WRITE");
        let w_page1 = i64::from_le_bytes(*b"PAGE1_OK");
        let w_priv = i64::from_le_bytes(*b"PRIVONLY");
        let w_reborn = i64::from_le_bytes(*b"REBORN!!");

        let mut p = WasmProg::new().with_mem_pages(4);
        let p_a = p.cstr("/tmp/m605.bin");
        let p_link = p.cstr("/tmp/m605_link.bin");
        let io_buf = p.scratch(16);
        let st_buf = p.scratch(KStat::BYTES);

        let fd = p.local_i64();
        p.sys(
            "SYS_openat",
            &[
                Arg::I32(linux::AT_FDCWD),
                Arg::I64(p_a),
                Arg::I32(linux::O_CREAT | linux::O_RDWR),
                Arg::I32(0o644),
            ],
        );
        p.local_set(fd);
        p.sys("SYS_ftruncate", &[Arg::WrapLocalI64(fd), Arg::U64(2 * P)]);
        p.drop_top();

        // Seed [0..8) with INITDATA and map both pages MAP_SHARED.
        let tmp = p.local_i64();
        p.i64_const(w_init);
        p.local_set(tmp);
        p.store_local_i64_at(io_buf, tmp);
        p.sys("SYS_pwrite64", &[Arg::WrapLocalI64(fd), Arg::I64(io_buf), Arg::I64(8), Arg::I64(0)]);
        p.drop_top();

        let map1 = p.local_i64();
        p.sys(
            "SYS_mmap",
            &[Arg::I64(0), Arg::U64(2 * P), Arg::I32(RW), Arg::I32(linux::MAP_SHARED), Arg::WrapLocalI64(fd), Arg::I64(0)],
        );
        p.local_set(map1);
        emit_i64_load_record(&mut p, map1, 0); // [0]: w_init

        // 1. Write through mapping -> pread64 sees it immediately (no msync/munmap!).
        emit_i64_store_const(&mut p, map1, 0, w_map);
        p.sys("SYS_pread64", &[Arg::WrapLocalI64(fd), Arg::I64(io_buf), Arg::I64(8), Arg::I64(0)]);
        p.drop_top();
        p.load_i64_at(io_buf);
        p.local_set(tmp);
        p.record_local_i64(tmp); // [1]: w_map

        // 2. Hard-link and map page 1 at offset PAGE_SIZE; pwrite64 -> both aliases see it!
        p.sys(
            "SYS_linkat",
            &[Arg::I32(linux::AT_FDCWD), Arg::I64(p_a), Arg::I32(linux::AT_FDCWD), Arg::I64(p_link), Arg::I32(0)],
        );
        p.drop_top();
        let fd_link = p.local_i64();
        p.sys("SYS_openat", &[Arg::I32(linux::AT_FDCWD), Arg::I64(p_link), Arg::I32(linux::O_RDWR), Arg::I32(0)]);
        p.local_set(fd_link);
        let map_p1 = p.local_i64();
        p.sys(
            "SYS_mmap",
            &[Arg::I64(0), Arg::U64(P), Arg::I32(RW), Arg::I32(linux::MAP_SHARED), Arg::WrapLocalI64(fd_link), Arg::U64(P)],
        );
        p.local_set(map_p1);

        p.i64_const(w_pwrite);
        p.local_set(tmp);
        p.store_local_i64_at(io_buf, tmp);
        p.sys("SYS_pwrite64", &[Arg::WrapLocalI64(fd_link), Arg::I64(io_buf), Arg::I64(8), Arg::I64(8)]);
        p.drop_top();
        emit_i64_load_record(&mut p, map1, 8); // [2]: w_pwrite

        emit_i64_store_const(&mut p, map_p1, 0, w_page1);
        emit_i64_load_record(&mut p, map1, P); // [3]: w_page1
        p.sys("SYS_pread64", &[Arg::WrapLocalI64(fd), Arg::I64(io_buf), Arg::I64(8), Arg::U64(P)]);
        p.drop_top();
        p.load_i64_at(io_buf);
        p.local_set(tmp);
        p.record_local_i64(tmp); // [4]: w_page1

        // 3. MAP_PRIVATE isolation.
        let priv_m = p.local_i64();
        p.sys(
            "SYS_mmap",
            &[Arg::I64(0), Arg::U64(P), Arg::I32(RW), Arg::I32(linux::MAP_PRIVATE), Arg::WrapLocalI64(fd), Arg::I64(0)],
        );
        p.local_set(priv_m);
        emit_i64_store_const(&mut p, priv_m, 0, w_priv);
        emit_i64_load_record(&mut p, map1, 0); // [5]: still w_map

        // 4. ftruncate logical shrink to 8 bytes: fstat.size == 8, tail (+8 & +P) reads 0, no SIGBUS.
        p.sys("SYS_ftruncate", &[Arg::WrapLocalI64(fd), Arg::I64(8)]);
        p.drop_top();
        p.sys("SYS_fstat", &[Arg::WrapLocalI64(fd), Arg::I64(st_buf)]);
        p.drop_top();
        // KStat::size is at byte offset 48 in ABI v2.
        p.load_i64_at(st_buf + 48);
        p.local_set(tmp);
        p.record_local_i64(tmp); // [6]: 8
        emit_i64_load_record(&mut p, map1, 0); // [7]: w_map
        emit_i64_load_record(&mut p, map1, 8); // [8]: 0
        emit_i64_load_record(&mut p, map_p1, 0); // [9]: 0

        // 5. open(..., O_TRUNC) zeroes without detaching; write is visible through original map1!
        let fd_tr = p.local_i64();
        p.sys(
            "SYS_openat",
            &[Arg::I32(linux::AT_FDCWD), Arg::I64(p_a), Arg::I32(linux::O_RDWR | linux::O_TRUNC), Arg::I32(0)],
        );
        p.local_set(fd_tr);
        emit_i64_load_record(&mut p, map1, 0); // [10]: 0
        p.i64_const(w_reborn);
        p.local_set(tmp);
        p.store_local_i64_at(io_buf, tmp);
        p.sys("SYS_pwrite64", &[Arg::WrapLocalI64(fd_tr), Arg::I64(io_buf), Arg::I64(8), Arg::I64(0)]);
        p.drop_top();
        emit_i64_load_record(&mut p, map1, 0); // [11]: w_reborn

        // 6. O_RDONLY MAP_SHARED refuses mprotect(RW) with EACCES.
        let fd_ro = p.local_i64();
        p.sys("SYS_openat", &[Arg::I32(linux::AT_FDCWD), Arg::I64(p_a), Arg::I32(linux::O_RDONLY), Arg::I32(0)]);
        p.local_set(fd_ro);
        let ro_m = p.local_i64();
        p.sys(
            "SYS_mmap",
            &[Arg::I64(0), Arg::U64(P), Arg::I32(linux::PROT_READ), Arg::I32(linux::MAP_SHARED), Arg::WrapLocalI64(fd_ro), Arg::I64(0)],
        );
        p.local_set(ro_m);
        let _ = p.record_sys("SYS_mprotect", &[Arg::LocalI64(ro_m), Arg::U64(P), Arg::I32(RW)]); // [12]: -EACCES

        p.exit_group(0);

        let out = run_multi_vcpu(32 << 20, 1, &p.finish_raw(), "/bin/m605_coherence");
        assert_eq!(out.outcome, OsOutcome::Exited(0), "crashes: {:?}", out.crashes);
        assert_eq!(
            decode_i64s(&out.stdout),
            vec![
                w_init,
                w_map,
                w_pwrite,
                w_page1,
                w_page1,
                w_map,
                8,
                w_map,
                0,
                0,
                0,
                w_reborn,
                Errno::Eacces.to_syscall_ret(),
            ]
        );
    }

    /// M6-05 multi-vCPU cross-process test:
    /// - Parent creates a 4 MiB tmpfs file under a tight 15 MiB `KillOs` budget (proving the
    ///   shared object is charged once across parent + forked child + child's independent `open`).
    /// - Parent writes via `pwrite64` -> child on vCPU 2 observes via Wasm atomic load from its
    ///   independently opened `MAP_SHARED` mapping; child replies via Wasm atomic store -> parent
    ///   observes via `pread64`!
    /// - Both processes then run 20,000 parallel Wasm `i64.atomic.rmw.add` increments on the
    ///   mapped tmpfs file; parent reads the final count (`40_000`) via `pread64`!
    #[test]
    fn two_processes_on_two_vcpus_share_tmpfs_file_via_mmap_and_read_write() {
        const FILE_SIZE: u64 = 4 << 20; // 4 MiB (charged once under 15 MiB KillOs budget!)
        const ROUNDS: i64 = 200;
        const ITERS: i64 = 20_000;
        const TURN_OFF: u64 = 0;
        const P_VAL_OFF: u64 = 8;
        const C_VAL_OFF: u64 = 16;
        const BAR_OFF: u64 = 24;
        const SUM_OFF: u64 = 32;

        let mut p = WasmProg::new()
            .with_mem_pages(4)
            .with_flags(TargetHeader::FLAG_FORK_INSTRUMENTED)
            .with_kernel_block();
        let path = p.cstr("/tmp/ipc_file.bin");
        let slot_fd = p.scratch(8);
        let slot_map = p.scratch(8);
        let io_buf = p.scratch(16);
        let wstatus = p.scratch(8);
        let _ = p.import_sys("SYS_openat");
        let _ = p.import_sys("SYS_ftruncate");
        let _ = p.import_sys("SYS_pwrite64");
        let _ = p.import_sys("SYS_pread64");
        let _ = p.import_sys("SYS_wait4");

        let fork_res = p.fork_after(|p| {
            let fd = p.local_i64();
            p.sys(
                "SYS_openat",
                &[
                    Arg::I32(linux::AT_FDCWD),
                    Arg::I64(path),
                    Arg::I32(linux::O_CREAT | linux::O_RDWR),
                    Arg::I32(0o644),
                ],
            );
            p.local_set(fd);
            p.store_local_i64_at(slot_fd, fd);
            p.sys("SYS_ftruncate", &[Arg::WrapLocalI64(fd), Arg::U64(FILE_SIZE)]);
            p.drop_top();
            let map = p.local_i64();
            p.sys(
                "SYS_mmap",
                &[Arg::I64(0), Arg::U64(FILE_SIZE), Arg::I32(RW), Arg::I32(linux::MAP_SHARED), Arg::WrapLocalI64(fd), Arg::I64(0)],
            );
            p.local_set(map);
            p.store_local_i64_at(slot_map, map);
        });

        p.in_child(fork_res, |p| {
            // Child opens `/tmp/ipc_file.bin` independently and maps it at a fresh address!
            let cfd = p.local_i64();
            p.sys("SYS_openat", &[Arg::I32(linux::AT_FDCWD), Arg::I64(path), Arg::I32(linux::O_RDWR), Arg::I32(0)]);
            p.local_set(cfd);
            let cmap = p.local_i64();
            p.sys(
                "SYS_mmap",
                &[Arg::I64(0), Arg::U64(FILE_SIZE), Arg::I32(RW), Arg::I32(linux::MAP_SHARED), Arg::WrapLocalI64(cfd), Arg::I64(0)],
            );
            p.local_set(cmap);

            // 200 rounds: wait for parent's `pwrite64` to set turn == 1, read P_VAL via mapping,
            // write (val + 500) to C_VAL via mapping, flip turn -> 2.
            let r = p.local_i64();
            let v = p.local_i64();
            p.i64_const(0);
            p.local_set(r);
            p.raw(&[0x02, 0x40, 0x03, 0x40]);
            p.local_get(r);
            p.i64_const(ROUNDS);
            p.raw(&[0x59, 0x0d, 0x01]);
            emit_spin_i32_eq(p, cmap, TURN_OFF, 1);
            emit_i64_atomic_load(p, cmap, P_VAL_OFF);
            p.i64_const(500);
            p.raw(&[0x7c]);
            p.local_set(v);
            emit_i64_atomic_store_local(p, cmap, C_VAL_OFF, v);
            emit_i32_atomic_store_const(p, cmap, TURN_OFF, 2);
            p.local_get(r);
            p.i64_const(1);
            p.raw(&[0x7c]);
            p.local_set(r);
            p.raw(&[0x0c, 0x00, 0x0b, 0x0b]);

            // Barrier + parallel 2-vCPU atomic increment via child's independent file mapping.
            emit_barrier(p, cmap, BAR_OFF, 2);
            emit_add_loop(p, cmap, SUM_OFF, ITERS);
        });

        // Parent side: drives ping-pong using `pwrite64` and `pread64` (file I/O!) against child's mmap!
        let pfd = p.local_i64();
        p.load_i64_at(slot_fd);
        p.local_set(pfd);
        let pmap = p.local_i64();
        p.load_i64_at(slot_map);
        p.local_set(pmap);

        let r = p.local_i64();
        let acc = p.local_i64();
        p.i64_const(0);
        p.local_set(r);
        p.i64_const(0);
        p.local_set(acc);
        p.raw(&[0x02, 0x40, 0x03, 0x40]);
        p.local_get(r);
        p.i64_const(ROUNDS);
        p.raw(&[0x59, 0x0d, 0x01]);
        // pwrite64(pfd, &r, 8, P_VAL_OFF)
        p.store_local_i64_at(io_buf, r);
        p.sys("SYS_pwrite64", &[Arg::WrapLocalI64(pfd), Arg::I64(io_buf), Arg::I64(8), Arg::U64(P_VAL_OFF)]);
        p.drop_top();
        // Flip turn -> 1 via mapping atomic store so release ordering publishes P_VAL to vCPU 2.
        emit_i32_atomic_store_const(&mut p, pmap, TURN_OFF, 1);
        emit_spin_i32_eq(&mut p, pmap, TURN_OFF, 2);
        // pread64(pfd, io_buf, 8, C_VAL_OFF) -> must see child's mapped store immediately!
        p.sys("SYS_pread64", &[Arg::WrapLocalI64(pfd), Arg::I64(io_buf), Arg::I64(8), Arg::U64(C_VAL_OFF)]);
        p.drop_top();
        p.load_i64_at(io_buf);
        p.local_get(acc);
        p.raw(&[0x7c]);
        p.local_set(acc);
        p.local_get(r);
        p.i64_const(1);
        p.raw(&[0x7c]);
        p.local_set(r);
        p.raw(&[0x0c, 0x00, 0x0b, 0x0b]);

        // Barrier + parallel 2-vCPU atomic increment on parent's mapping.
        emit_barrier(&mut p, pmap, BAR_OFF, 2);
        emit_add_loop(&mut p, pmap, SUM_OFF, ITERS);
        p.sys("SYS_wait4", &[Arg::WrapLocalI64(fork_res), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)]);
        p.drop_top();

        // Read final atomic sum through `pread64`!
        p.sys("SYS_pread64", &[Arg::WrapLocalI64(pfd), Arg::I64(io_buf), Arg::I64(8), Arg::U64(SUM_OFF)]);
        p.drop_top();
        let ws = p.local_i64();
        p.load_i32_sext_at(wstatus);
        p.local_set(ws);
        p.record_local_i64(ws);
        p.record_local_i64(acc);
        let sum = p.local_i64();
        p.load_i64_at(io_buf);
        p.local_set(sum);
        p.record_local_i64(sum);
        p.exit_group(0);

        let out = run_multi_vcpu(15 << 20, 2, &p.finish_raw(), "/bin/m605_2vcpu");
        assert_eq!(out.outcome, OsOutcome::Exited(0), "crashes: {:?}", out.crashes);
        let expected_acc =
            ROUNDS.saturating_mul(ROUNDS.saturating_sub(1)) / 2 + ROUNDS.saturating_mul(500);
        assert_eq!(decode_i64s(&out.stdout), vec![0, expected_acc, 2 * ITERS]);
    }
}

#[cfg(unix)]
mod support;
