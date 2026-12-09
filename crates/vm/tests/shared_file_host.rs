//! M6-09 end to end: a shared mapping of a bind-mounted file is the host file itself, on a
//! real temporary host directory (`docs/arch.md` I10, §11.5; `docs/arch-plan.md` M6-09).
//!
//! - Two processes on 2 vCPUs, one after `fork` and one through its own `open`, share one
//!   mapping: stores, atomics and the file's `read`/`write` all meet in the same pages, and
//!   the host sees them in the file without `msync`.
//! - A mapped file does not get shorter (`ETXTBSY`), and does once it is unmapped.
//! - A page past the end of the file: the kernel reads zeros from it, and a process that
//!   touches it dies alone.

#![allow(clippy::panic)]

#[cfg(any(target_os = "linux", target_vendor = "apple"))]
mod host_file_tests {
    use std::os::unix::fs::FileExt;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::Duration;

    use wasmos_vm::{OsOutcome, RunOutput};

    use super::support::{
        Arg, BaseImage, BindMount, Errno, NetworkConfig, PAGE_SIZE, TargetHeader, VmRunConfig,
        WasmOs, WasmProg, WinSize, decode_i64s, linux, push_uleb,
    };

    const P: u64 = PAGE_SIZE;
    const RW: i32 = linux::PROT_READ | linux::PROT_WRITE;
    const SHARED: i32 = linux::MAP_SHARED;

    fn host_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("wasmos-e2e-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir {}: {e}", dir.display()));
        dir
    }

    /// Runs `wasm` as `/bin/test` on 2 vCPUs with `dir` mounted at `/host`, and checks that
    /// nothing of the run is left charged or reserved.
    fn run(wasm: &[u8], dir: &Path, budget: u64) -> RunOutput {
        let os = WasmOs::new(budget).unwrap_or_else(|e| panic!("WasmOs::new: {e:?}")).with_vcpus(2);
        let mut base = BaseImage::new();
        base.insert_file("/bin/test", 0o755, Arc::<[u8]>::from(wasm));
        let cfg = VmRunConfig {
            base_image: base,
            binds: vec![BindMount { guest_prefix: "/host".into(), host_root: dir.to_path_buf(), read_only: false }],
            argv: vec!["/bin/test".to_string()],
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
            .unwrap_or_else(|e| panic!("tokio runtime: {e}"));
        let out = rt.block_on(async {
            tokio::time::timeout(Duration::from_secs(60), os.run_vm(cfg, None, None))
                .await
                .unwrap_or_else(|_| panic!("run timed out"))
                .unwrap_or_else(|e| panic!("run_vm failed: {e:?}"))
        });
        assert_eq!(os.budget().used(), 0, "budget must return to 0 after the run");
        assert_eq!(os.budget().vma_count(), 0, "no VMA may stay counted");
        assert_eq!(os.host().live_address_spaces(), 0, "every reservation must be dropped");
        assert_eq!(os.host().committed_address_space_bytes(), 0);
        out
    }

    fn word_at(file: &std::fs::File, offset: u64) -> i64 {
        let mut b = [0_u8; 8];
        file.read_exact_at(&mut b, offset).unwrap_or_else(|e| panic!("pread {offset}: {e}"));
        i64::from_le_bytes(b)
    }

    fn memarg(p: &mut WasmProg, op: &[u8], off: u64) {
        p.raw(op);
        let mut enc = Vec::new();
        push_uleb(&mut enc, off);
        p.raw(&enc);
    }

    fn open(p: &mut WasmProg, path: i64, flags: i32) -> u32 {
        let fd = p.local_i64();
        p.sys("SYS_openat", &[Arg::I32(linux::AT_FDCWD), Arg::I64(path), Arg::I32(flags), Arg::I32(0o644)]);
        p.local_set(fd);
        fd
    }

    fn mmap(p: &mut WasmProg, len: u64, prot: i32, fd: u32, offset: u64) -> u32 {
        let map = p.local_i64();
        p.sys(
            "SYS_mmap",
            &[Arg::I64(0), Arg::U64(len), Arg::I32(prot), Arg::I32(SHARED), Arg::WrapLocalI64(fd), Arg::U64(offset)],
        );
        p.local_set(map);
        map
    }

    /// Records the 8 bytes at `base + off`, loaded by guest code.
    fn record_load(p: &mut WasmProg, base: u32, off: u64) {
        let v = p.local_i64();
        p.local_get(base);
        memarg(p, &[0x29, 0x03], off);
        p.local_set(v);
        p.record_local_i64(v);
    }

    fn store(p: &mut WasmProg, base: u32, off: u64, val: i64) {
        p.local_get(base);
        p.i64_const(val);
        memarg(p, &[0x37, 0x03], off);
    }

    /// `memory.copy` of 8 bytes from `base + off` to `dst`: the engine copies in host code.
    fn bulk_copy(p: &mut WasmProg, dst: i64, base: u32, off: u64) {
        p.i64_const(dst);
        p.local_get(base);
        p.u64_const(off);
        p.raw(&[0x7c]);
        p.i64_const(8);
        p.raw(&[0xfc, 0x0a, 0x00, 0x00]);
    }

    /// Records the 8 bytes of the file at `off`, read with `pread64`.
    fn record_pread(p: &mut WasmProg, fd: u32, buf: i64, off: u64) {
        p.sys("SYS_pread64", &[Arg::WrapLocalI64(fd), Arg::I64(buf), Arg::I64(8), Arg::U64(off)]);
        p.drop_top();
        let v = p.local_i64();
        p.load_i64_at(buf);
        p.local_set(v);
        p.record_local_i64(v);
    }

    fn atomic_load32(p: &mut WasmProg, base: u32, off: u64) {
        p.local_get(base);
        memarg(p, &[0xfe, 0x10, 0x02], off);
    }

    fn atomic_store32(p: &mut WasmProg, base: u32, off: u64, val: i32) {
        p.local_get(base);
        p.i32_const(val);
        memarg(p, &[0xfe, 0x17, 0x02], off);
    }

    fn spin_until32(p: &mut WasmProg, base: u32, off: u64, want: i32) {
        p.raw(&[0x03, 0x40]);
        atomic_load32(p, base, off);
        p.i32_const(want);
        p.raw(&[0x47, 0x0d, 0x00, 0x0b]);
    }

    /// Adds 1 to the 32-bit word at `bar` and waits until it is `parties`, then adds 1 to the
    /// 64-bit word at `sum` `iters` times.
    fn barrier_then_add(p: &mut WasmProg, base: u32, (bar, sum): (u64, u64), parties: i32, iters: i64) {
        p.local_get(base);
        p.i32_const(1);
        memarg(p, &[0xfe, 0x1e, 0x02], bar);
        p.drop_top();
        p.raw(&[0x03, 0x40]);
        atomic_load32(p, base, bar);
        p.i32_const(parties);
        p.raw(&[0x48, 0x0d, 0x00, 0x0b]);
        let i = p.local_i64();
        p.i64_const(iters);
        p.local_set(i);
        p.raw(&[0x02, 0x40, 0x03, 0x40]);
        p.local_get(i);
        p.raw(&[0x50, 0x0d, 0x01]);
        p.local_get(base);
        p.i64_const(1);
        memarg(p, &[0xfe, 0x1f, 0x03], sum);
        p.drop_top();
        p.local_get(i);
        p.i64_const(1);
        p.raw(&[0x7d]);
        p.local_set(i);
        p.raw(&[0x0c, 0x00, 0x0b, 0x0b]);
    }

    /// The parent maps a 4 MiB host file and forks. The child opens the file again and maps
    /// it at an address of its own. The parent writes with `pwrite64` and the child sees it
    /// through its mapping; the child stores and the parent sees it with `pread64`; then both
    /// add to one word 20 000 times each, on two vCPUs. The budget is 11 MiB, which two
    /// processes nearly fill (a fiber stack is 4 MiB): the file's 4 MiB are the host's pages
    /// and are charged to no one.
    #[test]
    fn two_processes_on_two_vcpus_share_a_mapping_of_a_host_file() {
        const FILE_SIZE: u64 = 4 << 20;
        const ROUNDS: i64 = 200;
        const ITERS: i64 = 20_000;
        const TURN: u64 = 0;
        const P_VAL: u64 = 8;
        const C_VAL: u64 = 16;
        const BAR: u64 = 24;
        const SUM: u64 = 32;
        let dir = host_dir("m609-share");

        let mut p = WasmProg::new()
            .with_mem_pages(4)
            .with_flags(TargetHeader::FLAG_FORK_INSTRUMENTED)
            .with_kernel_block();
        let path = p.cstr("/host/ipc.bin");
        let (slot_fd, slot_map) = (p.scratch(8), p.scratch(8));
        let (io_buf, wstatus) = (p.scratch(16), p.scratch(8));
        for name in ["SYS_openat", "SYS_ftruncate", "SYS_pwrite64", "SYS_pread64", "SYS_wait4", "SYS_mmap"] {
            let _ = p.import_sys(name);
        }
        let fork_res = p.fork_after(|p| {
            let fd = open(p, path, linux::O_CREAT | linux::O_RDWR);
            p.store_local_i64_at(slot_fd, fd);
            p.sys("SYS_ftruncate", &[Arg::WrapLocalI64(fd), Arg::U64(FILE_SIZE)]);
            p.drop_top();
            let map = mmap(p, FILE_SIZE, RW, fd, 0);
            p.store_local_i64_at(slot_map, map);
        });
        p.in_child(fork_res, |p| {
            let cfd = open(p, path, linux::O_RDWR);
            let cmap = mmap(p, FILE_SIZE, RW, cfd, 0);
            let (r, v) = (p.local_i64(), p.local_i64());
            p.i64_const(0);
            p.local_set(r);
            p.raw(&[0x02, 0x40, 0x03, 0x40]);
            p.local_get(r);
            p.i64_const(ROUNDS);
            p.raw(&[0x59, 0x0d, 0x01]);
            spin_until32(p, cmap, TURN, 1);
            p.local_get(cmap);
            memarg(p, &[0xfe, 0x11, 0x03], P_VAL);
            p.i64_const(500);
            p.raw(&[0x7c]);
            p.local_set(v);
            p.local_get(cmap);
            p.local_get(v);
            memarg(p, &[0xfe, 0x18, 0x03], C_VAL);
            atomic_store32(p, cmap, TURN, 2);
            p.local_get(r);
            p.i64_const(1);
            p.raw(&[0x7c]);
            p.local_set(r);
            p.raw(&[0x0c, 0x00, 0x0b, 0x0b]);
            barrier_then_add(p, cmap, (BAR, SUM), 2, ITERS);
        });

        let (pfd, pmap) = (p.local_i64(), p.local_i64());
        p.load_i64_at(slot_fd);
        p.local_set(pfd);
        p.load_i64_at(slot_map);
        p.local_set(pmap);
        let (r, acc) = (p.local_i64(), p.local_i64());
        p.i64_const(0);
        p.local_set(r);
        p.i64_const(0);
        p.local_set(acc);
        p.raw(&[0x02, 0x40, 0x03, 0x40]);
        p.local_get(r);
        p.i64_const(ROUNDS);
        p.raw(&[0x59, 0x0d, 0x01]);
        p.store_local_i64_at(io_buf, r);
        p.sys("SYS_pwrite64", &[Arg::WrapLocalI64(pfd), Arg::I64(io_buf), Arg::I64(8), Arg::U64(P_VAL)]);
        p.drop_top();
        atomic_store32(&mut p, pmap, TURN, 1);
        spin_until32(&mut p, pmap, TURN, 2);
        p.sys("SYS_pread64", &[Arg::WrapLocalI64(pfd), Arg::I64(io_buf), Arg::I64(8), Arg::U64(C_VAL)]);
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
        barrier_then_add(&mut p, pmap, (BAR, SUM), 2, ITERS);
        p.sys("SYS_wait4", &[Arg::WrapLocalI64(fork_res), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)]);
        p.drop_top();
        let ws = p.local_i64();
        p.load_i32_sext_at(wstatus);
        p.local_set(ws);
        p.record_local_i64(ws);
        p.record_local_i64(acc);
        record_pread(&mut p, pfd, io_buf, SUM);
        p.exit_group(0);

        let out = run(&p.finish_raw(), &dir, 11 << 20);
        assert_eq!(out.outcome, OsOutcome::Exited(0), "crashes: {:?}", out.crashes);
        let expected_acc = ROUNDS * (ROUNDS - 1) / 2 + ROUNDS * 500;
        assert_eq!(decode_i64s(&out.stdout), vec![0, expected_acc, 2 * ITERS]);
        // No `msync` and no `munmap` ran: what the guests stored is in the host's file.
        let file = std::fs::File::open(dir.join("ipc.bin")).unwrap_or_else(|e| panic!("open: {e}"));
        assert_eq!(file.metadata().map(|m| m.len()).ok(), Some(FILE_SIZE));
        assert_eq!(word_at(&file, SUM), 2 * ITERS);
        assert_eq!(word_at(&file, C_VAL), ROUNDS - 1 + 500);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// One process, a file of two pages the host wrote, mapped three pages long.
    #[test]
    fn a_mapped_host_file_is_coherent_does_not_shrink_and_reads_zeros_past_its_end() {
        let (w_host, w_map, w_write, w_grown) = (
            i64::from_le_bytes(*b"HOSTDATA"),
            i64::from_le_bytes(*b"FROM_MAP"),
            i64::from_le_bytes(*b"BY_WRITE"),
            i64::from_le_bytes(*b"GROWN_OK"),
        );
        let dir = host_dir("m609-one");
        let host_path = dir.join("f.bin");
        std::fs::write(&host_path, vec![0_u8; 2 * P as usize]).unwrap_or_else(|e| panic!("write: {e}"));
        let file = std::fs::OpenOptions::new().read(true).write(true).open(&host_path).unwrap_or_else(|e| panic!("open: {e}"));
        file.write_all_at(b"HOSTDATA", 0).unwrap_or_else(|e| panic!("pwrite: {e}"));

        let mut p = WasmProg::new().with_mem_pages(4);
        let path = p.cstr("/host/f.bin");
        let io_buf = p.scratch(16);
        // Mapped first through a read-only descriptor, then through a writable one: the
        // same pages, and the second mapping can store to them.
        let ro = open(&mut p, path, linux::O_RDONLY);
        let ro_map = mmap(&mut p, P, linux::PROT_READ, ro, P);
        let fd = open(&mut p, path, linux::O_RDWR);
        let map = mmap(&mut p, 3 * P, RW, fd, 0);
        record_load(&mut p, map, 0); // what the host wrote
        bulk_copy(&mut p, io_buf, map, 0); // and a bulk copy out of the file's pages
        let copied = p.local_i64();
        p.load_i64_at(io_buf);
        p.local_set(copied);
        p.record_local_i64(copied);
        store(&mut p, map, 8, w_map);
        record_pread(&mut p, fd, io_buf, 8); // a store is in the file at once
        p.store_i64_at(io_buf, w_write);
        p.sys("SYS_pwrite64", &[Arg::WrapLocalI64(fd), Arg::I64(io_buf), Arg::I64(8), Arg::U64(P + 16)]);
        p.drop_top();
        record_load(&mut p, map, P + 16); // and a write is in the mapping
        // The kernel copies from the page past the end of the file: zeros, and no fault.
        let tail = p.local_i64();
        p.local_get(map);
        p.u64_const(2 * P);
        p.raw(&[0x7c]);
        p.local_set(tail);
        p.sys("SYS_write", &[Arg::I32(1), Arg::LocalI64(tail), Arg::I64(8)]);
        p.drop_top();
        // A mapped file does not get shorter, by `ftruncate` or by `O_TRUNC`; it may grow.
        let _ = p.record_sys("SYS_ftruncate", &[Arg::WrapLocalI64(fd), Arg::U64(P)]);
        let _ = p.record_sys(
            "SYS_openat",
            &[Arg::I32(linux::AT_FDCWD), Arg::I64(path), Arg::I32(linux::O_WRONLY | linux::O_TRUNC), Arg::I32(0)],
        );
        let _ = p.record_sys("SYS_ftruncate", &[Arg::WrapLocalI64(fd), Arg::U64(3 * P)]);
        store(&mut p, map, 2 * P, w_grown); // the page that was past the end is the file's now
        record_pread(&mut p, fd, io_buf, 2 * P);
        let _ = p.record_sys("SYS_msync", &[Arg::LocalI64(map), Arg::U64(3 * P), Arg::I32(linux::MS_SYNC)]);
        // The read-only mapping shows the same pages and cannot be made writable.
        record_load(&mut p, ro_map, 16);
        let _ = p.record_sys("SYS_mprotect", &[Arg::LocalI64(ro_map), Arg::U64(P), Arg::I32(RW)]);
        // Unmapped everywhere, the file can be cut again.
        let _ = p.record_sys("SYS_munmap", &[Arg::LocalI64(ro_map), Arg::U64(P)]);
        let _ = p.record_sys("SYS_munmap", &[Arg::LocalI64(map), Arg::U64(3 * P)]);
        let _ = p.record_sys("SYS_ftruncate", &[Arg::WrapLocalI64(fd), Arg::U64(P)]);

        let out = run(&p.finish(), &dir, 32 << 20);
        assert_eq!(out.outcome, OsOutcome::Exited(0), "crashes: {:?}", out.crashes);
        let busy = Errno::Etxtbsy.to_syscall_ret();
        assert_eq!(
            decode_i64s(&out.stdout),
            vec![w_host, w_host, w_map, w_write, 0, busy, busy, 0, w_grown, 0, w_write, Errno::Eacces.to_syscall_ret(), 0, 0, 0]
        );
        assert_eq!(file.metadata().map(|m| m.len()).ok(), Some(P));
        assert_eq!((word_at(&file, 0), word_at(&file, 8)), (w_host, w_map));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A child maps two pages of a one-page file and touches the second, with a load or with
    /// a bulk copy the engine does in host code. Either way it dies of the fault, as it would
    /// of `SIGBUS` on Linux; its parent, which maps the same file, goes on.
    #[test]
    fn touching_a_page_past_the_end_of_the_file_ends_that_process_only() {
        for (tag, bulk) in [("m609-past-load", false), ("m609-past-copy", true)] {
            let dir = host_dir(tag);
            std::fs::write(dir.join("short.bin"), vec![7_u8; P as usize]).unwrap_or_else(|e| panic!("write: {e}"));

            let mut p = WasmProg::new()
                .with_mem_pages(4)
                .with_flags(TargetHeader::FLAG_FORK_INSTRUMENTED)
                .with_kernel_block();
            let path = p.cstr("/host/short.bin");
            let (slot_map, wstatus, buf) = (p.scratch(8), p.scratch(8), p.scratch(8));
            for name in ["SYS_openat", "SYS_wait4", "SYS_mmap"] {
                let _ = p.import_sys(name);
            }
            let fork_res = p.fork_after(|p| {
                let fd = open(p, path, linux::O_RDWR);
                let map = mmap(p, 2 * P, RW, fd, 0);
                p.store_local_i64_at(slot_map, map);
            });
            p.in_child(fork_res, |p| {
                let cmap = p.local_i64();
                p.load_i64_at(slot_map);
                p.local_set(cmap);
                record_load(p, cmap, 0); // the file's own page is fine
                if bulk {
                    bulk_copy(p, buf, cmap, P - 4); // four bytes of it are past the end
                }
                record_load(p, cmap, P); // this one is past its end
            });
            p.sys("SYS_wait4", &[Arg::WrapLocalI64(fork_res), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)]);
            p.drop_top();
            let ws = p.local_i64();
            p.load_i32_sext_at(wstatus);
            p.local_set(ws);
            p.record_local_i64(ws);
            let pmap = p.local_i64();
            p.load_i64_at(slot_map);
            p.local_set(pmap);
            record_load(&mut p, pmap, 8);
            // What the child's copy would have written, had it not been refused whole.
            let copied = p.local_i64();
            p.load_i64_at(buf);
            p.local_set(copied);
            p.record_local_i64(copied);
            p.exit_group(0);

            let out = run(&p.finish_raw(), &dir, 32 << 20);
            assert_eq!(out.outcome, OsOutcome::Exited(0), "{tag}: crashes: {:?}", out.crashes);
            let sevens = i64::from_le_bytes([7; 8]);
            let rec = decode_i64s(&out.stdout);
            let segv = i64::from(wasmos_kernel::signal::SIGSEGV);
            match rec.as_slice() {
                [child, status, parent, copied] => {
                    assert_eq!((*child, *status & 0x7f, *parent, *copied), (sevens, segv, sevens, 0), "{tag}");
                }
                _ => panic!("{tag}: the child records one load and dies: {rec:?}"),
            }
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

#[cfg(any(target_os = "linux", target_vendor = "apple"))]
mod support;
