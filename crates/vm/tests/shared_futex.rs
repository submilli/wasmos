//! M6-07 end-to-end 2-vCPU tests: shared futex keys (`(shared_object, offset)`) enabling
//! process-shared mutexes, process-shared PI mutexes + owner-death handoff, `FUTEX_PRIVATE_FLAG`
//! isolation, and cross-process `FUTEX_CMP_REQUEUE` across two processes mapping the same shared
//! object at different virtual addresses and VMA offsets (`docs/arch.md` §9.4, §11.1;
//! `docs/arch-plan.md` M6-07).

#![allow(clippy::panic)]

#[cfg(unix)]
mod unix_tests {
    use std::time::Duration;

    use wasmos_vm::{OsOutcome, RunOutput};

    use super::support::{
        Arg, Errno, PAGE_SIZE, TargetHeader, WasmOs, WasmProg, decode_i64s, linux, push_uleb,
    };

    const P: u64 = PAGE_SIZE;
    const RW: i32 = linux::PROT_READ | linux::PROT_WRITE;
    const SHARED_ANON: i32 = linux::MAP_SHARED | linux::MAP_ANONYMOUS;

    fn i32_u32(v: u32) -> i32 {
        i32::from_ne_bytes(v.to_ne_bytes())
    }

    fn run_multi_vcpu(os: &WasmOs, wasm: &[u8], name: &str) -> RunOutput {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(os.vcpu_count().max(2))
            .enable_all()
            .build()
            .unwrap_or_else(|e| panic!("tokio runtime: {e}"));
        rt.block_on(async {
            tokio::time::timeout(
                Duration::from_secs(30),
                os.run_command(wasm, &[name], &[], b""),
            )
            .await
            .unwrap_or_else(|_| panic!("{name} timed out"))
            .unwrap_or_else(|e| panic!("run_command({name}) failed: {e:?}"))
        })
    }

    fn assert_zero_after_run(os: &WasmOs) {
        assert_eq!(os.budget().used(), 0, "budget must return to 0 after run");
        assert_eq!(os.budget().vma_count(), 0, "vma_count must return to 0 after run");
        assert_eq!(os.host().live_address_spaces(), 0, "all hostmem reservations must drop");
        assert_eq!(os.host().committed_address_space_bytes(), 0, "committed hostmem bytes must be 0");
    }

    fn emit_off(p: &mut WasmProg, off: u64) {
        let mut enc = Vec::new();
        push_uleb(&mut enc, off);
        p.raw(&enc);
    }

    fn emit_add_off(p: &mut WasmProg, base: u32, off: u64) -> u32 {
        let dst = p.local_i64();
        p.local_get(base);
        p.i64_const(i64::try_from(off).unwrap_or(0));
        p.raw(&[0x7c]);
        p.local_set(dst);
        dst
    }

    fn emit_i32_atomic_load(p: &mut WasmProg, base: u32, off: u64) {
        p.local_get(base);
        p.raw(&[0xfe, 0x10, 0x02]);
        emit_off(p, off);
    }

    fn emit_i32_atomic_store_const(p: &mut WasmProg, base: u32, off: u64, val: i32) {
        p.local_get(base);
        p.i32_const(val);
        p.raw(&[0xfe, 0x17, 0x02]);
        emit_off(p, off);
    }

    fn emit_i32_atomic_cmpxchg(p: &mut WasmProg, base: u32, off: u64, exp: i32, repl: i32) {
        p.local_get(base);
        p.i32_const(exp);
        p.i32_const(repl);
        p.raw(&[0xfe, 0x48, 0x02]);
        emit_off(p, off);
    }

    fn emit_i32_atomic_xchg(p: &mut WasmProg, base: u32, off: u64, val: i32) {
        p.local_get(base);
        p.i32_const(val);
        p.raw(&[0xfe, 0x41, 0x02]);
        emit_off(p, off);
    }

    fn emit_i32_atomic_add_const(p: &mut WasmProg, base: u32, off: u64, delta: i32) {
        p.local_get(base);
        p.i32_const(delta);
        p.raw(&[0xfe, 0x1e, 0x02]);
        emit_off(p, off);
    }

    fn emit_i64_load_record(p: &mut WasmProg, base: u32, off: u64) {
        let v = p.local_i64();
        p.local_get(base);
        p.raw(&[0x29, 0x03]);
        emit_off(p, off);
        p.local_set(v);
        p.record_local_i64(v);
    }

    fn emit_futex(p: &mut WasmProg, uaddr: u32, op: u32, val: i32, t2: Arg, uaddr2: Arg, val3: i32) {
        p.sys(
            "SYS_futex",
            &[Arg::LocalI64(uaddr), Arg::I32(i32_u32(op)), Arg::I32(val), t2, uaddr2, Arg::I32(val3)],
        );
    }

    fn emit_barrier(p: &mut WasmProg, base: u32, bar_off: u64, parties: i32) {
        emit_i32_atomic_add_const(p, base, bar_off, 1);
        p.drop_top();
        p.raw(&[0x03, 0x40]);
        emit_i32_atomic_load(p, base, bar_off);
        p.i32_const(parties);
        p.raw(&[0x48, 0x0d, 0x00, 0x0b]);
    }

    fn emit_spin_i32_ne(p: &mut WasmProg, base: u32, off: u64, want: i32) {
        p.raw(&[0x03, 0x40]);
        emit_i32_atomic_load(p, base, off);
        p.i32_const(want);
        p.raw(&[0x47, 0x0d, 0x00, 0x0b]);
    }

    fn emit_mremap_shift(p: &mut WasmProg, slot_map: i64, pages_shift: u64) -> u32 {
        let old = p.local_i64();
        p.load_i64_at(slot_map);
        p.local_set(old);
        let want = emit_add_off(p, old, pages_shift.saturating_mul(P));
        let cmap = p.local_i64();
        p.sys(
            "SYS_mremap",
            &[
                Arg::LocalI64(old),
                Arg::U64(P),
                Arg::U64(P),
                Arg::I32(linux::MREMAP_MAYMOVE | linux::MREMAP_FIXED),
                Arg::LocalI64(want),
            ],
        );
        p.local_set(cmap);
        cmap
    }

    /// Critical section body shared by both the 3-state mutex and PI mutex stress loops: checks
    /// `in_cs` (`+8`) for overlap (`+40`), increments non-atomic `counter` (`+16`), yields every
    /// 8 iterations inside the CS to guarantee real blocking contention.
    fn emit_cs_body(p: &mut WasmProg, base: u32, iter_local: u32, cnt_local: u32) {
        emit_i32_atomic_add_const(p, base, 8, 1);
        p.raw(&[0x04, 0x40]);
        emit_i32_atomic_add_const(p, base, 40, 1);
        p.drop_top();
        p.raw(&[0x0b]);

        p.local_get(base);
        p.raw(&[0x29, 0x03]);
        emit_off(p, 16);
        p.i64_const(1);
        p.raw(&[0x7c]);
        p.local_set(cnt_local);

        p.local_get(iter_local);
        p.i64_const(7);
        p.raw(&[0x83, 0x50, 0x04, 0x40]);
        p.sys("SYS_sched_yield", &[]);
        p.drop_top();
        p.raw(&[0x0b]);

        p.local_get(base);
        p.local_get(cnt_local);
        p.raw(&[0x37, 0x03]);
        emit_off(p, 16);

        emit_i32_atomic_add_const(p, base, 8, -1);
        p.drop_top();
    }

    fn emit_shared_mutex_loop(p: &mut WasmProg, base: u32, iters: i64) {
        let (i, old, w, cnt) = (p.local_i64(), p.local_i32(), p.local_i64(), p.local_i64());
        p.i64_const(iters);
        p.local_set(i);
        p.raw(&[0x02, 0x40, 0x03, 0x40]);
        p.local_get(i);
        p.raw(&[0x50, 0x0d, 0x01]);

        emit_i32_atomic_cmpxchg(p, base, 0, 0, 1);
        p.local_tee(old);
        p.raw(&[0x04, 0x40, 0x02, 0x40, 0x03, 0x40]);
        p.local_get(old);
        p.i32_const(2);
        p.raw(&[0x47, 0x04, 0x40]);
        emit_i32_atomic_cmpxchg(p, base, 0, 1, 2);
        p.drop_top();
        p.raw(&[0x0b]);
        emit_futex(p, base, linux::FUTEX_WAIT, 2, Arg::I64(0), Arg::I64(0), 0);
        p.drop_top();
        emit_i32_atomic_xchg(p, base, 0, 2);
        p.local_tee(old);
        p.raw(&[0x45, 0x0d, 0x01, 0x0c, 0x00, 0x0b, 0x0b, 0x0b]);

        emit_cs_body(p, base, i, cnt);

        emit_i32_atomic_add_const(p, base, 0, -1);
        p.i32_const(1);
        p.raw(&[0x47, 0x04, 0x40]);
        emit_i32_atomic_store_const(p, base, 0, 0);
        emit_futex(p, base, linux::FUTEX_WAKE, 1, Arg::I64(0), Arg::I64(0), 0);
        p.local_set(w);
        p.local_get(w);
        p.i64_const(0);
        p.raw(&[0x55, 0x04, 0x40]);
        p.local_get(base);
        p.local_get(w);
        p.raw(&[0xfe, 0x1f, 0x03]);
        emit_off(p, 24);
        p.drop_top();
        p.raw(&[0x0b, 0x0b]);

        p.local_get(i);
        p.i64_const(1);
        p.raw(&[0x7d]);
        p.local_set(i);
        p.raw(&[0x0c, 0x00, 0x0b, 0x0b]);
    }

    fn emit_pi_mutex_loop(p: &mut WasmProg, base: u32, iters: i64) {
        let (i, cnt) = (p.local_i64(), p.local_i64());
        p.i64_const(iters);
        p.local_set(i);
        p.raw(&[0x02, 0x40, 0x03, 0x40]);
        p.local_get(i);
        p.raw(&[0x50, 0x0d, 0x01]);
        emit_futex(p, base, linux::FUTEX_LOCK_PI, 0, Arg::I64(0), Arg::I64(0), 0);
        p.drop_top();
        emit_cs_body(p, base, i, cnt);
        emit_futex(p, base, linux::FUTEX_UNLOCK_PI, 0, Arg::I64(0), Arg::I64(0), 0);
        p.drop_top();
        p.local_get(i);
        p.i64_const(1);
        p.raw(&[0x7d]);
        p.local_set(i);
        p.raw(&[0x0c, 0x00, 0x0b, 0x0b]);
    }

    /// Two processes on 2 vCPUs sharing a 3-state process-shared mutex in `/dev/shm/m607_mtx`
    /// mapped at **different virtual addresses and different VMA offsets**: parent maps `[0..2P)`
    /// and operates on `pmap + P`; child independently opens and maps page 1 (`offset = P`) at
    /// `pmap + 8P`. Proves mutual exclusion, exact non-atomic counter (`3_000`), real kernel
    /// blocking/wakes (`wakes > 0`), and zero leaks.
    #[test]
    fn process_shared_mutex_between_two_processes_at_different_addresses_and_offsets() {
        const ITERS: i64 = 1_500;
        let mut p = WasmProg::new()
            .with_mem_pages(4)
            .with_flags(TargetHeader::FLAG_FORK_INSTRUMENTED)
            .with_kernel_block();
        let path = p.cstr("/dev/shm/m607_mtx");
        let (wstatus, slot_pmap) = (p.scratch(8), p.scratch(8));
        let shm_flags = linux::O_CREAT | linux::O_EXCL | linux::O_RDWR | linux::O_CLOEXEC;
        let _ = (p.import_sys("SYS_openat"), p.import_sys("SYS_ftruncate"), p.import_sys("SYS_munmap"),
                 p.import_sys("SYS_unlinkat"), p.import_sys("SYS_wait4"), p.import_sys("SYS_futex"),
                 p.import_sys("SYS_sched_yield"));

        let fork_res = p.fork_after(|p| {
            let fd = p.local_i64();
            p.sys("SYS_openat", &[Arg::I32(linux::AT_FDCWD), Arg::I64(path), Arg::I32(shm_flags), Arg::I32(0o600)]);
            p.local_set(fd);
            p.sys("SYS_ftruncate", &[Arg::WrapLocalI64(fd), Arg::U64(2 * P)]);
            p.drop_top();
            let pmap = p.local_i64();
            p.sys("SYS_mmap", &[Arg::I64(0), Arg::U64(2 * P), Arg::I32(RW), Arg::I32(linux::MAP_SHARED), Arg::WrapLocalI64(fd), Arg::I64(0)]);
            p.local_set(pmap);
            p.store_local_i64_at(slot_pmap, pmap);
        });

        p.in_child(fork_res, |p| {
            let pmap = p.local_i64();
            p.load_i64_at(slot_pmap);
            p.local_set(pmap);
            p.sys("SYS_munmap", &[Arg::LocalI64(pmap), Arg::U64(2 * P)]);
            p.drop_top();
            let cfd = p.local_i64();
            p.sys("SYS_openat", &[Arg::I32(linux::AT_FDCWD), Arg::I64(path), Arg::I32(linux::O_RDWR), Arg::I32(0)]);
            p.local_set(cfd);
            let want = emit_add_off(p, pmap, 8 * P);
            let cmap = p.local_i64();
            p.sys("SYS_mmap", &[Arg::LocalI64(want), Arg::U64(P), Arg::I32(RW), Arg::I32(linux::MAP_SHARED | linux::MAP_FIXED), Arg::WrapLocalI64(cfd), Arg::U64(P)]);
            p.local_set(cmap);
            emit_barrier(p, cmap, 32, 2);
            emit_shared_mutex_loop(p, cmap, ITERS);
        });

        let pbase = p.local_i64();
        p.load_i64_at(slot_pmap);
        p.local_set(pbase);
        let pview = emit_add_off(&mut p, pbase, P);
        emit_barrier(&mut p, pview, 32, 2);
        emit_shared_mutex_loop(&mut p, pview, ITERS);
        p.sys("SYS_wait4", &[Arg::WrapLocalI64(fork_res), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)]);
        p.drop_top();
        p.sys("SYS_unlinkat", &[Arg::I32(linux::AT_FDCWD), Arg::I64(path), Arg::I32(0)]);
        p.drop_top();

        let ws = p.local_i64();
        p.load_i32_sext_at(wstatus);
        p.local_set(ws);
        p.record_local_i64(ws);
        emit_i64_load_record(&mut p, pview, 16);
        emit_i64_load_record(&mut p, pview, 40);
        emit_i64_load_record(&mut p, pview, 24);
        p.exit_group(0);

        let os = WasmOs::new(32 << 20).unwrap_or_else(|e| panic!("WasmOs::new: {e:?}")).with_vcpus(2);
        let out = run_multi_vcpu(&os, &p.finish_raw(), "/bin/m607_mutex");
        assert_eq!(out.outcome, OsOutcome::Exited(0), "crashes: {:?}", out.crashes);
        let vals = decode_i64s(&out.stdout);
        assert_eq!(vals.get(..3), Some(&[0, 2 * ITERS, 0][..]));
        assert!(vals.get(3).copied().unwrap_or(0) > 0, "expected real FUTEX_WAKE wakes, got {vals:?}");
        assert_zero_after_run(&os);
    }

    /// Two processes on 2 vCPUs sharing `MAP_SHARED | MAP_ANONYMOUS` (child relocated via
    /// `mremap(MREMAP_FIXED)`): contends on a process-shared PI mutex (`FUTEX_LOCK_PI` /
    /// `FUTEX_UNLOCK_PI`), then verifies cross-process PI owner-death handoff (`FUTEX_OWNER_DIED`).
    #[test]
    fn process_shared_pi_mutex_and_owner_death_across_processes() {
        const ITERS: i64 = 400;
        let mut p = WasmProg::new()
            .with_mem_pages(4)
            .with_flags(TargetHeader::FLAG_FORK_INSTRUMENTED)
            .with_kernel_block();
        let (wstatus, slot_map) = (p.scratch(8), p.scratch(8));
        let _ = (p.import_sys("SYS_mremap"), p.import_sys("SYS_wait4"), p.import_sys("SYS_futex"),
                 p.import_sys("SYS_sched_yield"));

        let fork_res = p.fork_after(|p| {
            let map = p.local_i64();
            p.sys("SYS_mmap", &[Arg::I64(0), Arg::U64(P), Arg::I32(RW), Arg::I32(SHARED_ANON), Arg::I32(-1), Arg::I64(0)]);
            p.local_set(map);
            p.store_local_i64_at(slot_map, map);
        });

        p.in_child(fork_res, |p| {
            let cmap = emit_mremap_shift(p, slot_map, 6);
            emit_barrier(p, cmap, 32, 2);
            emit_pi_mutex_loop(p, cmap, ITERS);

            let pi2 = emit_add_off(p, cmap, 64);
            emit_futex(p, pi2, linux::FUTEX_LOCK_PI, 0, Arg::I64(0), Arg::I64(0), 0);
            p.drop_top();
            emit_i32_atomic_store_const(p, cmap, 72, 1);
            // Spin until parent sets `FUTEX_WAITERS`, then exit without unlocking `pi2`.
            p.raw(&[0x03, 0x40]);
            emit_i32_atomic_load(p, cmap, 64);
            p.i32_const(i32_u32(linux::FUTEX_WAITERS));
            p.raw(&[0x71, 0x45, 0x0d, 0x00, 0x0b]);
        });

        let pmap = p.local_i64();
        p.load_i64_at(slot_map);
        p.local_set(pmap);
        emit_barrier(&mut p, pmap, 32, 2);
        emit_pi_mutex_loop(&mut p, pmap, ITERS);

        emit_spin_i32_ne(&mut p, pmap, 72, 1);
        let pi2 = emit_add_off(&mut p, pmap, 64);
        p.record_sys("SYS_futex", &[Arg::LocalI64(pi2), Arg::I32(i32_u32(linux::FUTEX_LOCK_PI)), Arg::I32(0), Arg::I64(0), Arg::I64(0), Arg::I32(0)]);
        let w = p.local_i64();
        emit_i32_atomic_load(&mut p, pmap, 64);
        p.raw(&[0xad]);
        p.local_set(w);
        p.record_local_i64(w);
        p.record_sys("SYS_futex", &[Arg::LocalI64(pi2), Arg::I32(i32_u32(linux::FUTEX_UNLOCK_PI)), Arg::I32(0), Arg::I64(0), Arg::I64(0), Arg::I32(0)]);
        let after = p.local_i64();
        emit_i32_atomic_load(&mut p, pmap, 64);
        p.raw(&[0xad]);
        p.local_set(after);
        p.record_local_i64(after);
        p.sys("SYS_wait4", &[Arg::WrapLocalI64(fork_res), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)]);
        p.drop_top();
        emit_i64_load_record(&mut p, pmap, 16);
        emit_i64_load_record(&mut p, pmap, 40);
        p.exit_group(0);

        let os = WasmOs::new(32 << 20).unwrap_or_else(|e| panic!("WasmOs::new: {e:?}")).with_vcpus(2);
        let out = run_multi_vcpu(&os, &p.finish_raw(), "/bin/m607_pi");
        assert_eq!(out.outcome, OsOutcome::Exited(0), "crashes: {:?}", out.crashes);
        let vals = decode_i64s(&out.stdout);
        assert_eq!(vals.len(), 6);
        let owner_word = u32::try_from(vals.get(1).copied().unwrap_or(0)).unwrap_or(0);
        assert_ne!(owner_word & linux::FUTEX_OWNER_DIED, 0, "expected FUTEX_OWNER_DIED: {owner_word:#x}");
        assert_eq!(owner_word & linux::FUTEX_TID_MASK, 1);
        assert_eq!(vals.first().copied(), Some(0));
        assert_eq!(vals.get(2..6), Some(&[0, 0, 2 * ITERS, 0][..]));
        assert_zero_after_run(&os);
    }

    /// Two processes on 2 vCPUs (child relocated with `mremap(MREMAP_FIXED)`): proves
    /// `FUTEX_WAIT | FUTEX_PRIVATE_FLAG` is isolated from parent's shared `FUTEX_WAKE` (`-ETIMEDOUT`),
    /// and cross-process `FUTEX_CMP_REQUEUE` moves the child from `cond` (`+0`) to `mtx` (`+64`).
    ///
    /// The private wait is on a word of its own (`+16`), and that word's shared key is what the
    /// parent wakes meanwhile: a wake of `cond` could take the child off the queue the requeue
    /// is about to look in, and the parent would then retry the requeue for ever.
    #[test]
    fn process_shared_private_isolation_and_requeue_on_two_vcpus() {
        let mut p = WasmProg::new()
            .with_mem_pages(4)
            .with_flags(TargetHeader::FLAG_FORK_INSTRUMENTED)
            .with_kernel_block();
        let (wstatus, slot_map, ts_buf) = (p.scratch(8), p.scratch(8), p.scratch(16));
        let _ = (p.import_sys("SYS_mremap"), p.import_sys("SYS_wait4"), p.import_sys("SYS_futex"),
                 p.import_sys("SYS_sched_yield"));

        let fork_res = p.fork_after(|p| {
            p.i64_const(ts_buf);
            p.i64_const(0);
            p.raw(&[0x37, 0x03, 0x00]);
            p.i64_const(ts_buf.saturating_add(8));
            p.i64_const(25_000_000);
            p.raw(&[0x37, 0x03, 0x00]);
            let map = p.local_i64();
            p.sys("SYS_mmap", &[Arg::I64(0), Arg::U64(P), Arg::I32(RW), Arg::I32(SHARED_ANON), Arg::I32(-1), Arg::I64(0)]);
            p.local_set(map);
            p.store_local_i64_at(slot_map, map);
            emit_i32_atomic_store_const(p, map, 0, 7);
            emit_i32_atomic_store_const(p, map, 16, 7);
        });

        p.in_child(fork_res, |p| {
            let cmap = emit_mremap_shift(p, slot_map, 6);
            emit_i32_atomic_store_const(p, cmap, 8, 1);
            let r1 = p.local_i64();
            let cprivate = emit_add_off(p, cmap, 16);
            emit_futex(p, cprivate, linux::FUTEX_WAIT | linux::FUTEX_PRIVATE_FLAG, 7, Arg::I64(ts_buf), Arg::I64(0), 0);
            p.local_set(r1);
            p.local_get(cmap);
            p.local_get(r1);
            p.raw(&[0x37, 0x03]);
            emit_off(p, 72);
            emit_i32_atomic_store_const(p, cmap, 8, 2);
            emit_futex(p, cmap, linux::FUTEX_WAIT, 7, Arg::I64(0), Arg::I64(0), 0);
            p.drop_top();
        });

        let pmap = p.local_i64();
        p.load_i64_at(slot_map);
        p.local_set(pmap);
        let pmtx = emit_add_off(&mut p, pmap, 64);
        let pprivate = emit_add_off(&mut p, pmap, 16);

        emit_spin_i32_ne(&mut p, pmap, 8, 1);
        let stray = p.local_i64();
        p.i64_const(0);
        p.local_set(stray);
        p.raw(&[0x03, 0x40]);
        emit_futex(&mut p, pprivate, linux::FUTEX_WAKE, 1, Arg::I64(0), Arg::I64(0), 0);
        p.local_get(stray);
        p.raw(&[0x7c]);
        p.local_set(stray);
        p.sys("SYS_sched_yield", &[]);
        p.drop_top();
        emit_i32_atomic_load(&mut p, pmap, 8);
        p.i32_const(2);
        p.raw(&[0x47, 0x0d, 0x00, 0x0b]);
        p.record_local_i64(stray);

        p.raw(&[0x03, 0x40]);
        emit_futex(&mut p, pmap, linux::FUTEX_CMP_REQUEUE, 0, Arg::I64(1), Arg::LocalI64(pmtx), 7);
        p.i64_const(1);
        p.raw(&[0x52, 0x04, 0x40]);
        p.sys("SYS_sched_yield", &[]);
        p.drop_top();
        p.raw(&[0x0c, 0x01, 0x0b, 0x0b]);

        p.record_sys("SYS_futex", &[Arg::LocalI64(pmtx), Arg::I32(i32_u32(linux::FUTEX_WAKE)), Arg::I32(1), Arg::I64(0), Arg::I64(0), Arg::I32(0)]);
        p.sys("SYS_wait4", &[Arg::WrapLocalI64(fork_res), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)]);
        p.drop_top();
        emit_i64_load_record(&mut p, pmap, 72);
        p.exit_group(0);

        let os = WasmOs::new(32 << 20).unwrap_or_else(|e| panic!("WasmOs::new: {e:?}")).with_vcpus(2);
        let out = run_multi_vcpu(&os, &p.finish_raw(), "/bin/m607_requeue");
        assert_eq!(out.outcome, OsOutcome::Exited(0), "crashes: {:?}", out.crashes);
        assert_eq!(decode_i64s(&out.stdout), vec![0, 1, Errno::Etimedout.to_syscall_ret()]);
        assert_zero_after_run(&os);
    }
}

#[cfg(unix)]
mod support;
