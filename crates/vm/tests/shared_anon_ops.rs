//! M6-03 end-to-end tests for `PROT_NONE` upgrade, `mprotect`, `mremap` relocation/growth,
//! `MADV_DONTNEED`, `MADV_DONTFORK`, and `execve` teardown on `MAP_SHARED | MAP_ANONYMOUS`
//! across `fork` (`docs/arch.md` §6.3, §7.1, §11.1, §11.4; `docs/arch-plan.md` M6-03).

#![allow(clippy::panic)]

#[cfg(unix)]
mod unix_tests {
    use std::time::Duration;

    use wasmos_vm::OsOutcome;

    use super::support::{
        Arg, BaseImage, Errno, NetworkConfig, PAGE_SIZE, TargetHeader, VmRunConfig, WasmOs,
        WasmProg, WinSize, decode_i64s, linux, push_uleb,
    };

    const P: u64 = PAGE_SIZE;
    const RW: i32 = linux::PROT_READ | linux::PROT_WRITE;
    const SHARED_ANON: i32 = linux::MAP_SHARED | linux::MAP_ANONYMOUS;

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

    fn assert_zero_after_run(os: &WasmOs) {
        assert_eq!(os.budget().used(), 0);
        assert_eq!(os.budget().vma_count(), 0);
        assert_eq!(os.host().live_address_spaces(), 0);
        assert_eq!(os.host().committed_address_space_bytes(), 0);
    }

    #[test]
    fn shared_anon_prot_none_mprotect_mremap_dontfork_and_execve_across_fork() {
        const VAL_INIT: i64 = 0x1010_2020_3030_4040;
        const VAL_DF: i64 = 0x5050_6060_7070_8080;
        const VAL_NONE_CHILD: i64 = 0x2AAA_BBBB_CCCC_DDDD;
        const VAL_MOVED_CHILD: i64 = 0x3EAD_C0DE_1234_5678;

        let mut after = WasmProg::new().with_mem_pages(2);
        after.exit_group(0);

        let mut p = WasmProg::new()
            .with_mem_pages(4)
            .with_flags(TargetHeader::FLAG_FORK_INSTRUMENTED)
            .with_kernel_block();
        let slot_rw = p.scratch(8);
        let slot_none = p.scratch(8);
        let slot_df = p.scratch(8);
        let pipe_rep = p.scratch(8); // fds 3, 4
        let rep_buf = p.scratch(24);
        let wstatus = p.scratch(8);
        let after_path = p.cstr("/bin/after");
        let after_argv = p.scratch(16);
        let after_envp = p.scratch(8);

        let _ = p.import_sys("SYS_pipe2");
        let _ = p.import_sys("SYS_read");
        let _ = p.import_sys("SYS_close");
        let _ = p.import_sys("SYS_mprotect");
        let _ = p.import_sys("SYS_madvise");
        let _ = p.import_sys("SYS_mremap");
        let _ = p.import_sys("SYS_execve");
        let _ = p.import_sys("SYS_wait4");

        let fork_res = p.fork_after(|p| {
            let s_rw = p.local_i64();
            p.sys("SYS_mmap", &[Arg::I64(0), Arg::U64(P), Arg::I32(RW), Arg::I32(SHARED_ANON), Arg::I32(-1), Arg::I64(0)]);
            p.local_set(s_rw);
            p.store_local_i64_at(slot_rw, s_rw);
            let v1 = p.local_i64();
            p.i64_const(VAL_INIT);
            p.local_set(v1);
            emit_i64_atomic_store_local(p, s_rw, 0, v1);

            let s_none = p.local_i64();
            p.sys("SYS_mmap", &[Arg::I64(0), Arg::U64(P), Arg::I32(linux::PROT_NONE), Arg::I32(SHARED_ANON), Arg::I32(-1), Arg::I64(0)]);
            p.local_set(s_none);
            p.store_local_i64_at(slot_none, s_none);

            let s_df = p.local_i64();
            p.sys("SYS_mmap", &[Arg::I64(0), Arg::U64(P), Arg::I32(RW), Arg::I32(SHARED_ANON), Arg::I32(-1), Arg::I64(0)]);
            p.local_set(s_df);
            p.store_local_i64_at(slot_df, s_df);
            let v2 = p.local_i64();
            p.i64_const(VAL_DF);
            p.local_set(v2);
            emit_i64_atomic_store_local(p, s_df, 0, v2);
            p.sys("SYS_madvise", &[Arg::LocalI64(s_df), Arg::U64(P), Arg::I32(linux::MADV_DONTFORK)]);
            p.drop_top();

            p.sys("SYS_pipe2", &[Arg::I64(pipe_rep), Arg::I32(0)]);
            p.drop_top();
        });

        p.in_child(fork_res, |p| {
            p.sys("SYS_close", &[Arg::I32(3)]);
            p.drop_top();
            let (s_rw, s_none, s_df) = (p.local_i64(), p.local_i64(), p.local_i64());
            p.load_i64_at(slot_rw);
            p.local_set(s_rw);
            p.load_i64_at(slot_none);
            p.local_set(s_none);
            p.load_i64_at(slot_df);
            p.local_set(s_df);

            // 1. Upgrade PROT_NONE shared anon to RW and write VAL_NONE_CHILD.
            p.sys("SYS_mprotect", &[Arg::LocalI64(s_none), Arg::U64(P), Arg::I32(RW)]);
            p.drop_top();
            let vn = p.local_i64();
            p.i64_const(VAL_NONE_CHILD);
            p.local_set(vn);
            emit_i64_atomic_store_local(p, s_none, 0, vn);

            // 2. MADV_DONTNEED on s_rw must preserve VAL_INIT.
            p.sys("SYS_madvise", &[Arg::LocalI64(s_rw), Arg::U64(P), Arg::I32(linux::MADV_DONTNEED)]);
            p.drop_top();
            let after_dontneed = p.local_i64();
            emit_i64_atomic_load(p, s_rw, 0);
            p.local_set(after_dontneed);
            p.store_local_i64_at(rep_buf, after_dontneed);

            // 3. mremap(MREMAP_MAYMOVE | MREMAP_FIXED) moves s_rw to s_rw + 16*P and keeps aliasing.
            let target = p.local_i64();
            p.local_get(s_rw);
            p.i64_const(i64::try_from(16 * P).unwrap_or(0));
            p.raw(&[0x7c]);
            p.local_set(target);
            let moved = p.local_i64();
            p.sys(
                "SYS_mremap",
                &[
                    Arg::LocalI64(s_rw),
                    Arg::U64(P),
                    Arg::U64(P),
                    Arg::I32(linux::MREMAP_MAYMOVE | linux::MREMAP_FIXED),
                    Arg::LocalI64(target),
                ],
            );
            p.local_set(moved);
            let vm = p.local_i64();
            p.i64_const(VAL_MOVED_CHILD);
            p.local_set(vm);
            emit_i64_atomic_store_local(p, moved, 0, vm);

            // 4. Verify MADV_DONTFORK range is unmapped in child (SYS_write returns -EFAULT).
            let df_ret = p.local_i64();
            p.sys("SYS_write", &[Arg::I32(4), Arg::LocalI64(s_df), Arg::I64(8)]);
            p.local_set(df_ret);
            p.store_local_i64_at(rep_buf.saturating_add(8), df_ret);

            // 5. Verify old s_rw address is unmapped after move (-EFAULT).
            let old_ret = p.local_i64();
            p.sys("SYS_write", &[Arg::I32(4), Arg::LocalI64(s_rw), Arg::I64(8)]);
            p.local_set(old_ret);
            p.store_local_i64_at(rep_buf.saturating_add(16), old_ret);

            p.sys("SYS_write", &[Arg::I32(4), Arg::I64(rep_buf), Arg::I64(24)]);
            p.drop_top();

            // 6. execve("/bin/after") unmaps the child's shared aliases cleanly.
            p.store_i64_at(after_argv, after_path);
            p.store_i64_at(after_argv.saturating_add(8), 0);
            p.store_i64_at(after_envp, 0);
            p.sys("SYS_execve", &[Arg::I64(after_path), Arg::I64(after_argv), Arg::I64(after_envp)]);
            p.drop_top();
            p.exit_group(99);
        });

        p.sys("SYS_close", &[Arg::I32(4)]);
        p.drop_top();
        p.sys("SYS_read", &[Arg::I32(3), Arg::I64(rep_buf), Arg::I64(24)]);
        p.drop_top();
        p.sys(
            "SYS_wait4",
            &[Arg::WrapLocalI64(fork_res), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)],
        );
        p.drop_top();
        p.write_stdout(rep_buf, 24);

        let (s_rw, s_none, s_df) = (p.local_i64(), p.local_i64(), p.local_i64());
        p.load_i64_at(slot_rw);
        p.local_set(s_rw);
        p.load_i64_at(slot_none);
        p.local_set(s_none);
        p.load_i64_at(slot_df);
        p.local_set(s_df);

        p.sys("SYS_mprotect", &[Arg::LocalI64(s_none), Arg::U64(P), Arg::I32(RW)]);
        p.drop_top();
        let p_none = p.local_i64();
        emit_i64_atomic_load(&mut p, s_none, 0);
        p.local_set(p_none);
        p.record_local_i64(p_none);
        let p_rw = p.local_i64();
        emit_i64_atomic_load(&mut p, s_rw, 0);
        p.local_set(p_rw);
        p.record_local_i64(p_rw);
        let p_df = p.local_i64();
        emit_i64_atomic_load(&mut p, s_df, 0);
        p.local_set(p_df);
        p.record_local_i64(p_df);
        let ws = p.local_i64();
        p.load_i32_sext_at(wstatus);
        p.local_set(ws);
        p.record_local_i64(ws);
        p.exit_group(0);

        let mut base = BaseImage::new();
        base.insert_file("/bin/main", 0o755, p.finish_raw());
        base.insert_file("/bin/after", 0o755, after.finish_raw());
        let os = WasmOs::new(32 << 20)
            .unwrap_or_else(|e| panic!("WasmOs::new: {e:?}"))
            .with_vcpus(2);
        let cfg = VmRunConfig {
            base_image: base,
            binds: Vec::new(),
            argv: vec!["/bin/main".to_string()],
            env: Vec::new(),
            workdir: "/".to_string(),
            interactive_tty: false,
            raw_host_tty: false,
            initial_winsize: WinSize::default(),
            initial_stdin: Vec::new(),
            network: NetworkConfig::default(),
        };
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap_or_else(|e| panic!("rt: {e}"));
        let out = rt.block_on(async {
            tokio::time::timeout(Duration::from_secs(20), os.run_vm(cfg, None, None))
                .await
                .unwrap_or_else(|_| panic!("mprotect/mremap/execve test timed out"))
                .unwrap_or_else(|e| panic!("run_vm failed: {e:?}"))
        });
        assert_eq!(out.outcome, OsOutcome::Exited(0));
        let efault = Errno::Efault.to_syscall_ret();
        assert_eq!(
            decode_i64s(&out.stdout),
            vec![
                VAL_INIT,
                efault,
                efault,
                VAL_NONE_CHILD,
                VAL_MOVED_CHILD,
                VAL_DF,
                0,
            ]
        );
        assert_zero_after_run(&os);
    }
}

#[cfg(unix)]
mod support;
