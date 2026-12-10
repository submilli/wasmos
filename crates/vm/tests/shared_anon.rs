//! M6-03 end-to-end tests: `MAP_SHARED | MAP_ANONYMOUS`, kept shared across `fork` on two vCPUs,
//! charged once to the shared object, and preserving aliasing across `mprotect`, `mremap`,
//! `MADV_DONTFORK`, `MADV_DONTNEED`, parent `munmap`, and child `execve`
//! (`docs/arch.md` §6.3, §7.1, §11.1, §11.4; `docs/arch-plan.md` M6-03).
//!
//! Hardware-faulting `SIGSEGV` trap cases live in `shared_anon_traps.rs` so this suite runs
//! cleanly under LLVM ThreadSanitizer.

#![allow(clippy::panic)]

#[cfg(unix)]
mod unix_tests {
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::sync::mpsc;
    use wasmos_kernel::budget::MemoryBudget;
    use wasmos_vm::{OsOutcome, RunOutput};

    use super::support::{
        Arg, BaseImage, Console, Host, OsConfig, PAGE_SIZE, TargetHeader, VmInputEvent, WasmProg,
        decode_i64s, linux, new_host, push_uleb, start_os, strs, wasm_config,
    };

    const P: u64 = PAGE_SIZE;
    const RW: i32 = linux::PROT_READ | linux::PROT_WRITE;
    const SHARED_ANON: i32 = linux::MAP_SHARED | linux::MAP_ANONYMOUS;

    /// What a run leaves behind to check once it has ended: its OS's budget and its Host.
    struct Ran {
        host: Arc<Host>,
        budget: Arc<MemoryBudget>,
    }

    /// Runs `wasm` as `name` in an OS of `memory_max` bytes and `vcpus` vCPUs on a new Host.
    fn run_multi_vcpu(memory_max: u64, vcpus: usize, wasm: &[u8], name: &str) -> (RunOutput, Ran) {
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
        (out, Ran { host, budget })
    }

    fn assert_zero_after_run(ran: &Ran) {
        assert_eq!(ran.budget.used(), 0, "budget must return to 0 after run");
        assert_eq!(ran.budget.vma_count(), 0, "vma_count must return to 0 after run");
        assert_eq!(ran.host.live_address_spaces(), 0, "all hostmem reservations must drop");
        let committed = ran.host.committed_address_space_bytes();
        assert_eq!(committed, 0, "committed hostmem bytes must be 0");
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

    fn emit_i64_atomic_store_local(p: &mut WasmProg, base: u32, off: u64, val: u32) {
        p.local_get(base);
        p.local_get(val);
        p.raw(&[0xfe, 0x18, 0x03]);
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

    fn emit_spin_until_turn(p: &mut WasmProg, base: u32, turn_off: u64, want: i32) {
        // loop { if i32.atomic.load(base + turn_off) != want { br 0 } }
        p.raw(&[0x03, 0x40]);
        emit_i32_atomic_load(p, base, turn_off);
        p.i32_const(want);
        p.raw(&[0x47, 0x0d, 0x00, 0x0b]); // i32.ne; br_if 0; end
    }

    fn emit_barrier_sync(p: &mut WasmProg, base: u32, bar_off: u64, parties: i32) {
        p.local_get(base);
        p.i32_const(1);
        p.raw(&[0xfe, 0x1e, 0x02]); // i32.atomic.rmw.add
        let mut enc = Vec::new();
        push_uleb(&mut enc, bar_off);
        p.raw(&enc);
        p.drop_top();
        // loop { if i32.atomic.load(base + bar_off) < parties { br 0 } }
        p.raw(&[0x03, 0x40]);
        emit_i32_atomic_load(p, base, bar_off);
        p.i32_const(parties);
        p.raw(&[0x48, 0x0d, 0x00, 0x0b]); // i32.lt_s; br_if 0; end
    }

    fn emit_atomic_stress(p: &mut WasmProg, base: u32, sum64_off: u64, sum32_off: u64, iters: i64) {
        let i = p.local_i64();
        let old = p.local_i32();
        p.i64_const(iters);
        p.local_set(i);
        // block $exit, loop $outer
        p.raw(&[0x02, 0x40, 0x03, 0x40]);
        p.local_get(i);
        p.raw(&[0x50, 0x0d, 0x01]); // i64.eqz; br_if $exit
        // i64.atomic.rmw.add(base + sum64_off, 1)
        p.local_get(base);
        p.i64_const(1);
        p.raw(&[0xfe, 0x1f, 0x03]);
        let mut enc64 = Vec::new();
        push_uleb(&mut enc64, sum64_off);
        p.raw(&enc64);
        p.drop_top();
        // CAS loop on i32 at base + sum32_off
        p.raw(&[0x03, 0x40]);
        emit_i32_atomic_load(p, base, sum32_off);
        p.local_set(old);
        p.local_get(base);
        p.local_get(old);
        p.local_get(old);
        p.i32_const(1);
        p.raw(&[0x6a, 0xfe, 0x48, 0x02]); // i32.add; i32.atomic.rmw.cmpxchg
        let mut enc32 = Vec::new();
        push_uleb(&mut enc32, sum32_off);
        p.raw(&enc32);
        p.local_get(old);
        p.raw(&[0x47, 0x0d, 0x00, 0x0b]); // i32.ne; br_if $retry; end
        // i -= 1; br $outer
        p.local_get(i);
        p.i64_const(1);
        p.raw(&[0x7d]);
        p.local_set(i);
        p.raw(&[0x0c, 0x00, 0x0b, 0x0b]);
    }

    /// M6-03 "Done when": parent and child see each other's writes and parallel atomic updates on
    /// two vCPUs through a `MAP_SHARED | MAP_ANONYMOUS` mapping kept shared across `fork`.
    #[test]
    fn parent_and_child_see_each_others_writes_and_atomics_on_two_vcpus() {
        const ROUNDS: i64 = 500;
        const ITERS: i64 = 25_000;
        const MAGIC0: i64 = 0x1122_3344_5566_7788;
        const MAGIC1: i64 = 0x55AA_1234_9876_CAFE;
        const TURN_OFF: u64 = 8;
        const P_MSG_OFF: u64 = 16;
        const C_MSG_OFF: u64 = 24;
        const BAR_OFF: u64 = 32;
        const SUM64_OFF: u64 = 40;
        const SUM32_OFF: u64 = 48;
        const PAGE1_OFF: u64 = P;

        let mut p = WasmProg::new()
            .with_mem_pages(4)
            .with_flags(TargetHeader::FLAG_FORK_INSTRUMENTED)
            .with_kernel_block();
        let slot_shm = p.scratch(8);
        let wstatus = p.scratch(8);
        let _ = p.import_sys("SYS_wait4");

        let fork_res = p.fork_after(|p| {
            let shm = p.local_i64();
            p.sys(
                "SYS_mmap",
                &[
                    Arg::I64(0),
                    Arg::U64(2 * P),
                    Arg::I32(RW),
                    Arg::I32(SHARED_ANON),
                    Arg::I32(-1),
                    Arg::I64(0),
                ],
            );
            p.local_set(shm);
            p.store_local_i64_at(slot_shm, shm);
            let m0 = p.local_i64();
            p.i64_const(MAGIC0);
            p.local_set(m0);
            emit_i64_atomic_store_local(p, shm, 0, m0);
            let m1 = p.local_i64();
            p.i64_const(MAGIC1);
            p.local_set(m1);
            emit_i64_atomic_store_local(p, shm, PAGE1_OFF, m1);
        });

        p.in_child(fork_res, |p| {
            let shm = p.local_i64();
            p.load_i64_at(slot_shm);
            p.local_set(shm);
            // Verify pre-fork writes on both pages.
            emit_i64_atomic_load(p, shm, 0);
            p.i64_const(MAGIC0);
            p.raw(&[0x52, 0x04, 0x40]);
            p.exit_group(11);
            p.raw(&[0x0b]);
            emit_i64_atomic_load(p, shm, PAGE1_OFF);
            p.i64_const(MAGIC1);
            p.raw(&[0x52, 0x04, 0x40]);
            p.exit_group(12);
            p.raw(&[0x0b]);

            // 500-round ping-pong purely over shared memory (child waits for turn == 1, writes
            // reply + page-1 mirror, flips turn -> 2).
            let r = p.local_i64();
            let got = p.local_i64();
            p.i64_const(0);
            p.local_set(r);
            p.raw(&[0x02, 0x40, 0x03, 0x40]);
            p.local_get(r);
            p.i64_const(ROUNDS);
            p.raw(&[0x59, 0x0d, 0x01]);
            emit_spin_until_turn(p, shm, TURN_OFF, 1);
            emit_i64_atomic_load(p, shm, P_MSG_OFF);
            p.i64_const(1000);
            p.raw(&[0x7c]); // got = parent_msg + 1000
            p.local_set(got);
            emit_i64_atomic_store_local(p, shm, C_MSG_OFF, got);
            emit_i64_atomic_store_local(p, shm, PAGE1_OFF, got);
            emit_i32_atomic_store_const(p, shm, TURN_OFF, 2);
            p.local_get(r);
            p.i64_const(1);
            p.raw(&[0x7c]);
            p.local_set(r);
            p.raw(&[0x0c, 0x00, 0x0b, 0x0b]);

            // Barrier + parallel 2-vCPU atomic stress.
            emit_barrier_sync(p, shm, BAR_OFF, 2);
            emit_atomic_stress(p, shm, SUM64_OFF, SUM32_OFF, ITERS);
        });

        // Parent side: run 500-round ping-pong (write parent_msg, flip turn -> 1, wait for 2).
        let shm = p.local_i64();
        p.load_i64_at(slot_shm);
        p.local_set(shm);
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
        emit_i64_atomic_store_local(&mut p, shm, P_MSG_OFF, r);
        emit_i32_atomic_store_const(&mut p, shm, TURN_OFF, 1);
        emit_spin_until_turn(&mut p, shm, TURN_OFF, 2);
        emit_i64_atomic_load(&mut p, shm, C_MSG_OFF);
        p.local_get(acc);
        p.raw(&[0x7c]);
        p.local_set(acc);
        p.local_get(r);
        p.i64_const(1);
        p.raw(&[0x7c]);
        p.local_set(r);
        p.raw(&[0x0c, 0x00, 0x0b, 0x0b]);

        // Barrier + parallel 2-vCPU atomic stress, then wait4(child) and emit results.
        emit_barrier_sync(&mut p, shm, BAR_OFF, 2);
        emit_atomic_stress(&mut p, shm, SUM64_OFF, SUM32_OFF, ITERS);
        p.sys(
            "SYS_wait4",
            &[Arg::WrapLocalI64(fork_res), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)],
        );
        p.drop_top();

        let ws = p.local_i64();
        p.load_i32_sext_at(wstatus);
        p.local_set(ws);
        p.record_local_i64(ws);
        p.record_local_i64(acc);
        let s64 = p.local_i64();
        emit_i64_atomic_load(&mut p, shm, SUM64_OFF);
        p.local_set(s64);
        p.record_local_i64(s64);
        let s32 = p.local_i64();
        emit_i32_atomic_load(&mut p, shm, SUM32_OFF);
        p.raw(&[0xad]); // i64.extend_i32_u
        p.local_set(s32);
        p.record_local_i64(s32);
        let p1_val = p.local_i64();
        emit_i64_atomic_load(&mut p, shm, PAGE1_OFF);
        p.local_set(p1_val);
        p.record_local_i64(p1_val);
        p.exit_group(0);

        let (out, ran) = run_multi_vcpu(32 << 20, 2, &p.finish_raw(), "/bin/shared_anon_2vcpu");
        assert_eq!(out.outcome, OsOutcome::Exited(0));
        // sum_{r=0..500} (r + 1000) = 500*499/2 + 500*1000 = 624_750
        let expected_acc = ROUNDS.saturating_mul(ROUNDS.saturating_sub(1)) / 2
            + ROUNDS.saturating_mul(1000);
        assert_eq!(
            decode_i64s(&out.stdout),
            vec![0, expected_acc, 2 * ITERS, 2 * ITERS, ROUNDS - 1 + 1000]
        );
        assert_zero_after_run(&ran);
    }

    /// Verifies that a 4 MiB `MAP_SHARED | MAP_ANONYMOUS` object is charged once across `fork`
    /// (not duplicated in the child's private budget), reports exact `shared_bytes` vs
    /// `committed_bytes`, survives parent `munmap` while the child still maps it, and releases all
    /// budget and host resources when the last process exits.
    #[test]
    fn shared_anon_is_charged_once_across_fork_and_survives_parent_munmap() {
        const SHM_SIZE: u64 = 4 << 20; // 4 MiB (64 pages)
        const STAMP: i64 = 0x7788_99AA_BBCC_DDEE;

        let mut p = WasmProg::new()
            .with_mem_pages(4)
            .with_flags(TargetHeader::FLAG_FORK_INSTRUMENTED)
            .with_kernel_block();
        let slot_shm = p.scratch(8);
        let pipe_gate = p.scratch(8); // fds 3, 4
        let pipe_rep = p.scratch(8); // fds 5, 6
        let tmp = p.scratch(16);
        let wstatus = p.scratch(8);
        let _ = p.import_sys("SYS_pipe2");
        let _ = p.import_sys("SYS_read");
        let _ = p.import_sys("SYS_close");
        let _ = p.import_sys("SYS_munmap");
        let _ = p.import_sys("SYS_wait4");

        let fork_res = p.fork_after(|p| {
            let shm = p.local_i64();
            p.sys(
                "SYS_mmap",
                &[
                    Arg::I64(0),
                    Arg::U64(SHM_SIZE),
                    Arg::I32(RW),
                    Arg::I32(SHARED_ANON),
                    Arg::I32(-1),
                    Arg::I64(0),
                ],
            );
            p.local_set(shm);
            p.store_local_i64_at(slot_shm, shm);
            p.sys("SYS_pipe2", &[Arg::I64(pipe_gate), Arg::I32(0)]);
            p.drop_top();
            p.sys("SYS_pipe2", &[Arg::I64(pipe_rep), Arg::I32(0)]);
            p.drop_top();
        });

        p.in_child(fork_res, |p| {
            p.sys("SYS_close", &[Arg::I32(4)]);
            p.drop_top();
            p.sys("SYS_close", &[Arg::I32(5)]);
            p.drop_top();
            // Wait until observer inspects live accounting and parent writes + munmaps.
            p.sys("SYS_read", &[Arg::I32(3), Arg::I64(tmp), Arg::I64(1)]);
            p.drop_top();
            let shm = p.local_i64();
            p.load_i64_at(slot_shm);
            p.local_set(shm);
            let seen = p.local_i64();
            emit_i64_atomic_load(p, shm, SHM_SIZE.saturating_sub(8));
            p.local_set(seen);
            p.store_local_i64_at(tmp, seen);
            p.sys("SYS_write", &[Arg::I32(6), Arg::I64(tmp), Arg::I64(8)]);
            p.drop_top();
        });

        p.sys("SYS_close", &[Arg::I32(3)]);
        p.drop_top();
        p.sys("SYS_close", &[Arg::I32(6)]);
        p.drop_top();
        // Wait for observer's "go" on stdin (fd 0).
        p.sys("SYS_read", &[Arg::I32(0), Arg::I64(tmp), Arg::I64(2)]);
        p.drop_top();
        let shm = p.local_i64();
        p.load_i64_at(slot_shm);
        p.local_set(shm);
        let stamp_loc = p.local_i64();
        p.i64_const(STAMP);
        p.local_set(stamp_loc);
        emit_i64_atomic_store_local(&mut p, shm, SHM_SIZE.saturating_sub(8), stamp_loc);
        // Parent unmaps the entire 4 MiB shared region BEFORE waking the child.
        p.sys("SYS_munmap", &[Arg::LocalI64(shm), Arg::U64(SHM_SIZE)]);
        p.drop_top();
        p.sys("SYS_close", &[Arg::I32(4)]);
        p.drop_top();
        p.sys("SYS_read", &[Arg::I32(5), Arg::I64(tmp), Arg::I64(8)]);
        p.drop_top();
        p.sys(
            "SYS_wait4",
            &[Arg::WrapLocalI64(fork_res), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)],
        );
        p.drop_top();
        p.write_stdout(tmp, 8);
        p.exit_group(0);

        // 15 MiB budget: 4 MiB shm (charged once!) + 2 * 4 MiB fiber stacks + small images fits;
        // charging 4 MiB twice (8 MiB + 8 MiB fibers = 16 MiB) would OOM-kill under KillOs!
        let mut base = BaseImage::new();
        base.insert_file("/bin/shm_once", 0o755, p.finish_raw());
        let host = new_host();
        let (in_tx, in_rx) = mpsc::unbounded_channel::<VmInputEvent>();
        let cfg = OsConfig {
            rootfs: base,
            argv: strs(&["/bin/shm_once"]),
            memory_max: 15 << 20,
            vcpus: 2,
            console: Console { tty: true, raw: true, input: Some(in_rx), ..Console::default() },
            ..OsConfig::default()
        };
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap_or_else(|e| panic!("rt: {e}"));
        let (out, budget) = rt.block_on(async {
            tokio::time::timeout(Duration::from_secs(20), async {
                let handle = start_os(&host, cfg).await;
                let budget = Arc::clone(handle.budget());
                let os = Arc::clone(handle.os());
                let observer = tokio::spawn(async move {
                    loop {
                        let ready = {
                            let k = os.lock_kernel().unwrap_or_else(|e| panic!("{e}"));
                            let cpid = k.processes.keys().copied().find(|&pid| pid != 1);
                            let p_tty = k.threads.get(&1).is_some_and(|t| t.is_waiting_on(&k.tty_wq));
                            let c_pipe = cpid.is_some_and(|cp| {
                                k.threads.get(&cp).is_some_and(|t| {
                                    k.pipes.values().any(|pipe| t.is_waiting_on(&pipe.read_wq))
                                })
                            });
                            if p_tty && c_pipe {
                                cpid.and_then(|cp| {
                                    Some((
                                        cp,
                                        k.shm.live_bytes(),
                                        k.processes.get(&1)?.mm.committed_bytes(),
                                        k.processes.get(&cp)?.mm.committed_bytes(),
                                    ))
                                })
                            } else {
                                None
                            }
                        };
                        if let Some((cpid, shm_live, p_mm, c_mm)) = ready {
                            assert_eq!(shm_live, SHM_SIZE, "shm must be charged once");
                            let p_stats = os
                                .process_address_space(1)
                                .unwrap_or_else(|| panic!("parent stats"));
                            let c_stats = os
                                .process_address_space(cpid)
                                .unwrap_or_else(|| panic!("child stats"));
                            assert_eq!(p_stats.shared_bytes, SHM_SIZE);
                            assert_eq!(c_stats.shared_bytes, SHM_SIZE);
                            assert_eq!(p_stats.committed_bytes, p_mm);
                            assert_eq!(c_stats.committed_bytes, c_mm);
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(2)).await;
                    }
                    let _ = in_tx.send(VmInputEvent::Input(b"go\n".to_vec()));
                    let _ = in_tx.send(VmInputEvent::Eof);
                });
                let res = handle.wait().await.unless_faulted().unwrap_or_else(|e| panic!("wait: {e}"));
                observer.await.unwrap_or_else(|e| panic!("observer: {e}"));
                (res, budget)
            })
            .await
            .unwrap_or_else(|_| panic!("shared_anon_once test timed out"))
        });

        assert_eq!(out.outcome, OsOutcome::Exited(0));
        let tail = out.stdout.get(out.stdout.len().saturating_sub(8)..).unwrap_or(&[]);
        assert_eq!(decode_i64s(tail), vec![STAMP]);
        assert_zero_after_run(&Ran { host, budget });
    }
}

#[cfg(unix)]
mod support;
