//! M6-06 end-to-end 2-vCPU tests: POSIX `/dev/shm` (`shm_open` / `shm_unlink` / `ftruncate`
//! logical shrink / `msync`) and `memfd_create` (`MFD_ALLOW_SEALING` / `F_ADD_SEALS` /
//! `F_GET_SEALS` / active-mapping `EBUSY` / `/proc/self/fd` link & cross-process aliasing on
//! 2 vCPUs) (`docs/arch.md` I10, §11.1, §11.4, §11.5; `docs/arch-plan.md` M6-06).

#![allow(clippy::panic)]

#[cfg(unix)]
mod unix_tests {
    use std::sync::Arc;
    use std::time::Duration;

    use wasmos_abi::wire::KStat;
    use wasmos_vm::{OsOutcome, RunOutput};

    use super::support::{
        Arg, Errno, Host, LeakCheck, OsConfig, PAGE_SIZE, TargetHeader, WasmProg, decode_i64s,
        linux, new_host, push_uleb, start_os, wasm_config,
    };

    const P: u64 = PAGE_SIZE;
    const RW: i32 = linux::PROT_READ | linux::PROT_WRITE;

    /// Runs `wasm` as `name` on a new OS of `memory_max` bytes and 2 vCPUs on `host`; returns
    /// its output and what the OS must have released.
    fn run_multi_vcpu(
        host: &Arc<Host>,
        memory_max: u64,
        wasm: &[u8],
        name: &str,
    ) -> (RunOutput, LeakCheck) {
        let cfg = OsConfig { memory_max, vcpus: 2, ..wasm_config(wasm, &[name], &[], b"") };
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(cfg.vcpus.max(2))
            .enable_all()
            .build()
            .unwrap_or_else(|e| panic!("tokio runtime: {e}"));
        rt.block_on(async {
            let handle = start_os(host, cfg).await;
            let leak = LeakCheck::of(&handle);
            let out = tokio::time::timeout(Duration::from_secs(30), handle.wait())
                .await
                .unwrap_or_else(|_| panic!("{name} timed out"))
                .unless_faulted()
                .unwrap_or_else(|e| panic!("wait({name}) failed: {e:?}"));
            (out, leak)
        })
    }

    fn assert_zero_after_run(host: &Host, leak: &LeakCheck) {
        assert_eq!(leak.budget.used(), 0, "budget must return to 0 after run");
        assert_eq!(leak.budget.vma_count(), 0, "vma_count must return to 0 after run");
        assert_eq!(host.live_address_spaces(), 0, "all hostmem reservations must drop");
        assert_eq!(
            host.committed_address_space_bytes(),
            0,
            "committed hostmem bytes must be 0"
        );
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

    /// Two processes on 2 vCPUs sharing a 4 MiB `/dev/shm` object (charged once under a tight
    /// 15 MiB `KillOs` budget):
    /// - Parent opens `/dev/shm/m606_ipc` with musl `shm_open` flags and grows it to 4 MiB;
    /// - Child independently opens `/dev/shm/m606_ipc`, maps `MAP_SHARED`, and calls `shm_unlink`;
    /// - Both processes run 20,000 parallel Wasm `i64.atomic.rmw.add` increments (`40_000` total);
    /// - Parent writes a sentinel in page 1, shrinks logically via `ftruncate(fd, 64)`, and both
    ///   processes observe zeros at page 1 without `SIGBUS`, plus `msync` returns 0.
    #[test]
    fn posix_shm_cross_process_aliasing_unlink_logical_shrink_and_msync() {
        const FILE_SIZE: u64 = 4 << 20;
        const ITERS: i64 = 20_000;
        const BAR_OFF: u64 = 0;
        const SUM_OFF: u64 = 8;
        const PHASE_OFF: u64 = 16;
        const TAIL_OFF: u64 = P;
        const SENTINEL: i64 = 0x5151_5252_5353_5454;

        let mut p = WasmProg::new()
            .with_mem_pages(4)
            .with_flags(TargetHeader::FLAG_FORK_INSTRUMENTED)
            .with_kernel_block();
        let path = p.cstr("/dev/shm/m606_ipc");
        let slot_fd = p.scratch(8);
        let slot_map = p.scratch(8);
        let st_buf = p.scratch(KStat::BYTES);
        let wstatus = p.scratch(8);
        let _ = p.import_sys("SYS_openat");
        let _ = p.import_sys("SYS_ftruncate");
        let _ = p.import_sys("SYS_unlinkat");
        let _ = p.import_sys("SYS_fstat");
        let _ = p.import_sys("SYS_msync");
        let _ = p.import_sys("SYS_wait4");

        let shm_flags = linux::O_CREAT
            | linux::O_EXCL
            | linux::O_RDWR
            | linux::O_NOFOLLOW
            | linux::O_CLOEXEC
            | linux::O_NONBLOCK;
        let fork_res = p.fork_after(|p| {
            let fd = p.local_i64();
            p.sys(
                "SYS_openat",
                &[Arg::I32(linux::AT_FDCWD), Arg::I64(path), Arg::I32(shm_flags), Arg::I32(0o600)],
            );
            p.local_set(fd);
            p.store_local_i64_at(slot_fd, fd);
            p.sys("SYS_ftruncate", &[Arg::WrapLocalI64(fd), Arg::U64(FILE_SIZE)]);
            p.drop_top();
            let map = p.local_i64();
            p.sys(
                "SYS_mmap",
                &[
                    Arg::I64(0),
                    Arg::U64(FILE_SIZE),
                    Arg::I32(RW),
                    Arg::I32(linux::MAP_SHARED),
                    Arg::WrapLocalI64(fd),
                    Arg::I64(0),
                ],
            );
            p.local_set(map);
            p.store_local_i64_at(slot_map, map);
            emit_i64_store_const(p, map, TAIL_OFF, SENTINEL);
        });

        p.in_child(fork_res, |p| {
            let cfd = p.local_i64();
            p.sys(
                "SYS_openat",
                &[
                    Arg::I32(linux::AT_FDCWD),
                    Arg::I64(path),
                    Arg::I32(linux::O_RDWR | linux::O_NOFOLLOW | linux::O_CLOEXEC),
                    Arg::I32(0),
                ],
            );
            p.local_set(cfd);
            let cmap = p.local_i64();
            p.sys(
                "SYS_mmap",
                &[
                    Arg::I64(0),
                    Arg::U64(FILE_SIZE),
                    Arg::I32(RW),
                    Arg::I32(linux::MAP_SHARED),
                    Arg::WrapLocalI64(cfd),
                    Arg::I64(0),
                ],
            );
            p.local_set(cmap);
            // `shm_unlink` while both processes hold mappings.
            p.sys("SYS_unlinkat", &[Arg::I32(linux::AT_FDCWD), Arg::I64(path), Arg::I32(0)]);
            p.drop_top();

            emit_barrier(p, cmap, BAR_OFF, 2);
            emit_add_loop(p, cmap, SUM_OFF, ITERS);
            // Wait until parent shrinks the object to 64 bytes, then verify page 1 reads 0.
            emit_spin_i32_eq(p, cmap, PHASE_OFF, 1);
            let tail = p.local_i64();
            p.local_get(cmap);
            p.raw(&[0x29, 0x03]);
            let mut enc = Vec::new();
            push_uleb(&mut enc, TAIL_OFF);
            p.raw(&enc);
            p.local_set(tail);
            // Exit 0 iff truncated tail is zero, else exit 99.
            p.local_get(tail);
            p.i64_const(0);
            p.raw(&[0x52, 0x04, 0x40]); // if tail != 0
            p.exit_group(99);
            p.raw(&[0x0b]);
        });

        let pfd = p.local_i64();
        p.load_i64_at(slot_fd);
        p.local_set(pfd);
        let pmap = p.local_i64();
        p.load_i64_at(slot_map);
        p.local_set(pmap);

        emit_barrier(&mut p, pmap, BAR_OFF, 2);
        emit_add_loop(&mut p, pmap, SUM_OFF, ITERS);
        // After unlink, reopening /dev/shm/m606_ipc must return ENOENT.
        p.record_sys(
            "SYS_openat",
            &[Arg::I32(linux::AT_FDCWD), Arg::I64(path), Arg::I32(linux::O_RDWR), Arg::I32(0)],
        ); // [0]: -ENOENT
        // Logical shrink 4 MiB -> 64 bytes (backing stays 4 MiB, page 1 zeroed).
        p.record_sys("SYS_ftruncate", &[Arg::WrapLocalI64(pfd), Arg::U64(64)]); // [1]: 0
        p.record_sys("SYS_msync", &[Arg::LocalI64(pmap), Arg::U64(2 * P), Arg::I32(linux::MS_SYNC)]); // [2]: 0
        emit_i64_load_record(&mut p, pmap, TAIL_OFF); // [3]: 0
        emit_i32_atomic_store_const(&mut p, pmap, PHASE_OFF, 1);

        p.sys("SYS_wait4", &[Arg::WrapLocalI64(fork_res), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)]);
        p.drop_top();
        let ws = p.local_i64();
        p.load_i32_sext_at(wstatus);
        p.local_set(ws);
        p.record_local_i64(ws); // [4]: 0 (child saw zeroed tail!)
        emit_i64_load_record(&mut p, pmap, SUM_OFF); // [5]: 2 * ITERS
        p.sys("SYS_fstat", &[Arg::WrapLocalI64(pfd), Arg::I64(st_buf)]);
        p.drop_top();
        let sz = p.local_i64();
        p.load_i64_at(st_buf + 48);
        p.local_set(sz);
        p.record_local_i64(sz); // [6]: 64
        p.exit_group(0);

        let host = new_host();
        let (out, leak) = run_multi_vcpu(&host, 15 << 20, &p.finish_raw(), "/bin/m606_shm");
        assert_eq!(out.outcome, OsOutcome::Exited(0), "crashes: {:?}", out.crashes);
        assert_eq!(
            decode_i64s(&out.stdout),
            vec![Errno::Enoent.to_syscall_ret(), 0, 0, 0, 0, 2 * ITERS, 64]
        );
        assert_zero_after_run(&host, &leak);
    }

    /// Two processes on 2 vCPUs sharing a `memfd_create` object across `fork`:
    /// - Parent creates `memfd_create("ring", MFD_ALLOW_SEALING | MFD_CLOEXEC)`, verifies `F_GETFD`,
    ///   `F_GET_SEALS`, `readlinkat("/proc/self/fd/<mfd>")`, maps `MAP_SHARED`, and checks that
    ///   `F_ADD_SEALS(F_SEAL_WRITE)` returns `EBUSY` while mapped;
    /// - Parent forks child; child maps the inherited `memfd` independently, runs 15,000 parallel
    ///   Wasm `i64.atomic.rmw.add` increments with parent (`30_000` total), unmaps, and exits;
    /// - Parent unmaps, seals `F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`, verifies
    ///   write/ftruncate/writable-mmap return `EPERM`, and read-only `MAP_SHARED` reads `30_000`.
    #[test]
    fn memfd_create_two_vcpu_aliasing_and_sealing_lifecycle() {
        const ITERS: i64 = 15_000;
        const BAR_OFF: u64 = 0;
        const SUM_OFF: u64 = 8;

        let mut p = WasmProg::new()
            .with_mem_pages(4)
            .with_flags(TargetHeader::FLAG_FORK_INSTRUMENTED)
            .with_kernel_block();
        let name = p.cstr("ring");
        let proc_fd = p.cstr("/proc/self/fd/3");
        let link_buf = p.scratch(64);
        let slot_fd = p.scratch(8);
        let slot_map = p.scratch(8);
        let wbuf = p.cstr("nope");
        let wstatus = p.scratch(8);
        let _ = p.import_sys("SYS_memfd_create");
        let _ = p.import_sys("SYS_fcntl");
        let _ = p.import_sys("SYS_readlinkat");
        let _ = p.import_sys("SYS_ftruncate");
        let _ = p.import_sys("SYS_munmap");
        let _ = p.import_sys("SYS_msync");
        let _ = p.import_sys("SYS_write");
        let _ = p.import_sys("SYS_wait4");

        let mfd_flags = i32::from_ne_bytes(
            (linux::MFD_ALLOW_SEALING | linux::MFD_CLOEXEC).to_ne_bytes(),
        );
        let fork_res = p.fork_after(|p| {
            let fd = p.local_i64();
            p.sys("SYS_memfd_create", &[Arg::I64(name), Arg::I32(mfd_flags)]);
            p.local_set(fd);
            p.store_local_i64_at(slot_fd, fd);
            p.sys("SYS_ftruncate", &[Arg::WrapLocalI64(fd), Arg::U64(P)]);
            p.drop_top();
            let map = p.local_i64();
            p.sys(
                "SYS_mmap",
                &[
                    Arg::I64(0),
                    Arg::U64(P),
                    Arg::I32(RW),
                    Arg::I32(linux::MAP_SHARED),
                    Arg::WrapLocalI64(fd),
                    Arg::I64(0),
                ],
            );
            p.local_set(map);
            p.store_local_i64_at(slot_map, map);
        });

        p.in_child(fork_res, |p| {
            let cfd = p.local_i64();
            p.load_i64_at(slot_fd);
            p.local_set(cfd);
            let cmap = p.local_i64();
            p.sys(
                "SYS_mmap",
                &[
                    Arg::I64(0),
                    Arg::U64(P),
                    Arg::I32(RW),
                    Arg::I32(linux::MAP_SHARED),
                    Arg::WrapLocalI64(cfd),
                    Arg::I64(0),
                ],
            );
            p.local_set(cmap);
            emit_barrier(p, cmap, BAR_OFF, 2);
            emit_add_loop(p, cmap, SUM_OFF, ITERS);
        });

        let mfd = p.local_i64();
        p.load_i64_at(slot_fd);
        p.local_set(mfd);
        let pmap = p.local_i64();
        p.load_i64_at(slot_map);
        p.local_set(pmap);

        // [0]: F_GETFD == 1 (MFD_CLOEXEC), [1]: F_GET_SEALS == 0, [2]: readlink len == 21 ("/memfd:ring (deleted)").
        p.record_sys("SYS_fcntl", &[Arg::WrapLocalI64(mfd), Arg::I32(linux::F_GETFD), Arg::I64(0)]);
        p.record_sys("SYS_fcntl", &[Arg::WrapLocalI64(mfd), Arg::I32(linux::F_GET_SEALS), Arg::I64(0)]);
        p.record_sys(
            "SYS_readlinkat",
            &[Arg::I32(linux::AT_FDCWD), Arg::I64(proc_fd), Arg::I64(link_buf), Arg::I64(64)],
        );
        // [3]: F_ADD_SEALS(F_SEAL_WRITE) fails with EBUSY while mapped!
        p.record_sys(
            "SYS_fcntl",
            &[Arg::WrapLocalI64(mfd), Arg::I32(linux::F_ADD_SEALS), Arg::U64(u64::from(linux::F_SEAL_WRITE))],
        );

        emit_barrier(&mut p, pmap, BAR_OFF, 2);
        emit_add_loop(&mut p, pmap, SUM_OFF, ITERS);
        p.sys("SYS_wait4", &[Arg::WrapLocalI64(fork_res), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)]);
        p.drop_top();

        // Unmap parent mapping; now child has exited and no writable mappings remain.
        p.record_sys("SYS_msync", &[Arg::LocalI64(pmap), Arg::U64(P), Arg::I32(linux::MS_SYNC)]); // [4]: 0
        p.record_sys("SYS_munmap", &[Arg::LocalI64(pmap), Arg::U64(P)]); // [5]: 0

        let all_seals = u64::from(
            linux::F_SEAL_WRITE | linux::F_SEAL_SHRINK | linux::F_SEAL_GROW | linux::F_SEAL_SEAL,
        );
        p.record_sys("SYS_fcntl", &[Arg::WrapLocalI64(mfd), Arg::I32(linux::F_ADD_SEALS), Arg::U64(all_seals)]); // [6]: 0
        p.record_sys("SYS_fcntl", &[Arg::WrapLocalI64(mfd), Arg::I32(linux::F_GET_SEALS), Arg::I64(0)]); // [7]: all_seals
        p.record_sys("SYS_write", &[Arg::WrapLocalI64(mfd), Arg::I64(wbuf), Arg::I64(4)]); // [8]: -EPERM
        p.record_sys("SYS_ftruncate", &[Arg::WrapLocalI64(mfd), Arg::U64(8)]); // [9]: -EPERM
        p.record_sys(
            "SYS_mmap",
            &[Arg::I64(0), Arg::U64(P), Arg::I32(RW), Arg::I32(linux::MAP_SHARED), Arg::WrapLocalI64(mfd), Arg::I64(0)],
        ); // [10]: -EPERM

        // Read-only MAP_SHARED succeeds and sees exact 2-vCPU atomic sum!
        let ro_map = p.local_i64();
        p.sys(
            "SYS_mmap",
            &[
                Arg::I64(0),
                Arg::U64(P),
                Arg::I32(linux::PROT_READ),
                Arg::I32(linux::MAP_SHARED),
                Arg::WrapLocalI64(mfd),
                Arg::I64(0),
            ],
        );
        p.local_set(ro_map);
        emit_i64_load_record(&mut p, ro_map, SUM_OFF); // [11]: 2 * ITERS
        p.exit_group(0);

        let host = new_host();
        let (out, leak) = run_multi_vcpu(&host, 32 << 20, &p.finish_raw(), "/bin/m606_memfd");
        assert_eq!(out.outcome, OsOutcome::Exited(0), "crashes: {:?}", out.crashes);
        assert_eq!(
            decode_i64s(&out.stdout),
            vec![
                1,
                0,
                i64::try_from("/memfd:ring (deleted)".len()).unwrap_or(0),
                Errno::Ebusy.to_syscall_ret(),
                0,
                0,
                0,
                i64::try_from(all_seals).unwrap_or(0),
                Errno::Eperm.to_syscall_ret(),
                Errno::Eperm.to_syscall_ret(),
                Errno::Eperm.to_syscall_ret(),
                2 * ITERS,
            ]
        );
        assert_zero_after_run(&host, &leak);
    }
}

#[cfg(unix)]
mod support;
