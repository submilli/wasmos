//! M6-03 hardware-faulting protection trap tests on `MAP_SHARED | MAP_ANONYMOUS` across `fork`
//! (`docs/arch.md` §3.5, §6.2, §11.4; `docs/arch-plan.md` M6-03).
//!
//! Kept separate from `shared_anon.rs` so the main multi-vCPU suite runs cleanly under LLVM
//! ThreadSanitizer.

#![allow(clippy::panic)]

#[cfg(unix)]
mod unix_tests {
    use std::sync::Arc;
    use std::time::Duration;

    use wasmos_vm::OsOutcome;

    use super::support::{
        Arg, OsConfig, PAGE_SIZE, TargetHeader, WasmProg, decode_i64s, linux, new_host, start_os,
        wasm_config,
    };

    const P: u64 = PAGE_SIZE;
    const RW: i32 = linux::PROT_READ | linux::PROT_WRITE;
    const SHARED_ANON: i32 = linux::MAP_SHARED | linux::MAP_ANONYMOUS;
    const SIGSEGV: i64 = 11;

    /// A child that downgrades its view of a shared anonymous mapping to `PROT_READ` traps with
    /// `SIGSEGV` on store, while the parent's `RW` view of the same object stays writable and
    /// unaffected.
    #[test]
    fn child_write_to_ro_shared_anon_traps_sigsegv_without_affecting_parent() {
        const PAT: i64 = 0x2AFE_BABE_1122_3344;
        const PAT2: i64 = 0x3EAD_BEEF_5566_7788;

        let mut p = WasmProg::new()
            .with_mem_pages(4)
            .with_flags(TargetHeader::FLAG_FORK_INSTRUMENTED)
            .with_kernel_block();
        let slot_shm = p.scratch(8);
        let wstatus = p.scratch(8);
        let _ = p.import_sys("SYS_mprotect");
        let _ = p.import_sys("SYS_wait4");

        let fork_res = p.fork_after(|p| {
            let shm = p.local_i64();
            p.sys(
                "SYS_mmap",
                &[
                    Arg::I64(0),
                    Arg::U64(P),
                    Arg::I32(RW),
                    Arg::I32(SHARED_ANON),
                    Arg::I32(-1),
                    Arg::I64(0),
                ],
            );
            p.local_set(shm);
            p.store_local_i64_at(slot_shm, shm);
            p.local_get(shm);
            p.i64_const(PAT);
            p.raw(&[0x37, 0x03, 0x00]); // i64.store
        });

        p.in_child(fork_res, |p| {
            let shm = p.local_i64();
            p.load_i64_at(slot_shm);
            p.local_set(shm);
            p.sys("SYS_mprotect", &[Arg::LocalI64(shm), Arg::U64(P), Arg::I32(linux::PROT_READ)]);
            p.drop_top();
            // Load must still succeed and see PAT, then store must trap with SIGSEGV.
            p.local_get(shm);
            p.raw(&[0x29, 0x03, 0x00]); // i64.load
            p.i64_const(PAT);
            p.raw(&[0x52, 0x04, 0x40]);
            p.exit_group(77);
            p.raw(&[0x0b]);
            p.local_get(shm);
            p.i64_const(999);
            p.raw(&[0x37, 0x03, 0x00]); // i64.store -> SIGSEGV!
        });

        p.sys(
            "SYS_wait4",
            &[Arg::WrapLocalI64(fork_res), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)],
        );
        p.drop_top();
        let shm = p.local_i64();
        p.load_i64_at(slot_shm);
        p.local_set(shm);
        // Parent still holds RW access to the shared page and sees PAT unchanged.
        let before = p.local_i64();
        p.local_get(shm);
        p.raw(&[0x29, 0x03, 0x00]);
        p.local_set(before);
        p.local_get(shm);
        p.i64_const(PAT2);
        p.raw(&[0x37, 0x03, 0x00]);
        let after = p.local_i64();
        p.local_get(shm);
        p.raw(&[0x29, 0x03, 0x00]);
        p.local_set(after);

        let ws = p.local_i64();
        p.load_i32_sext_at(wstatus);
        p.local_set(ws);
        p.record_local_i64(ws);
        p.record_local_i64(before);
        p.record_local_i64(after);
        p.exit_group(0);

        let host = new_host();
        let cfg = OsConfig {
            memory_max: 32 << 20,
            vcpus: 2,
            ..wasm_config(&p.finish_raw(), &["/bin/shm_ro_trap"], &[], b"")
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
                (handle.wait().await.unless_faulted(), budget)
            })
            .await
            .unwrap_or_else(|_| panic!("shm_ro_trap timed out"))
        });
        let out = out.unwrap_or_else(|e| panic!("run failed: {e:?}"));
        assert_eq!(out.outcome, OsOutcome::Exited(0));
        assert_eq!(decode_i64s(&out.stdout), vec![SIGSEGV, PAT, PAT2]);
        assert_eq!(budget.used(), 0);
        assert_eq!(budget.vma_count(), 0);
        assert_eq!(host.live_address_spaces(), 0);
    }
}

#[cfg(unix)]
mod support;
