//! M3-04: the address space is mirrored into the pages behind a process memory
//! (`docs/arch.md` §6.2).
//!
//! - Only what is mapped with access is committed on the host: `munmap`, `brk` and
//!   `madvise(MADV_DONTNEED)` give pages back, and a `PROT_NONE` mapping costs none.
//! - A mapping keeps or loses its content as on Linux, whatever its protection.
//! - A forked child inherits both the content and the protection of every mapping.

#![allow(clippy::panic)]

mod support;

use std::sync::Arc;
use std::time::Duration;

use support::{
    Arg, BaseImage, BindMount, NetworkConfig, PAGE_SIZE, TargetHeader, VmInputEvent, VmRunConfig,
    WasmOs, WasmProg, WinSize, decode_i64s, linux, run_wasm, run_wasm_with_env,
};
use tokio::sync::mpsc;
use wasmos_abi::signal::SIGSEGV;
use wasmos_vm::Os;

const RW: i32 = linux::PROT_READ | linux::PROT_WRITE;
const ANON: i32 = linux::MAP_PRIVATE | linux::MAP_ANONYMOUS;
const PAGE: i64 = 65_536;

fn mmap(p: &mut WasmProg, addr: Arg, pages: u64, prot: i32, flags: i32) {
    let len = Arg::U64(pages.saturating_mul(PAGE_SIZE));
    p.sys("SYS_mmap", &[addr, len, Arg::I32(prot), Arg::I32(flags), Arg::I32(-1), Arg::I64(0)]);
}

/// A new local holding `base + off`.
fn at(p: &mut WasmProg, base: u32, off: i64) -> u32 {
    let loc = p.local_i64();
    p.local_get(base);
    p.i64_const(off);
    p.raw(&[0x7c]);
    p.local_set(loc);
    loc
}

fn store(p: &mut WasmProg, addr: u32, val: i64) {
    p.local_get(addr);
    p.i64_const(val);
    p.raw(&[0x37, 0x03, 0x00]);
}

/// Records the `i64` at `addr` on stdout.
fn record_load(p: &mut WasmProg, addr: u32) {
    let val = p.local_i64();
    p.local_get(addr);
    p.raw(&[0x29, 0x03, 0x00]);
    p.local_set(val);
    p.record_local_i64(val);
}

fn call(p: &mut WasmProg, name: &'static str, args: &[Arg]) {
    p.sys(name, args);
    p.drop_top();
}

fn pages(n: u64) -> Arg {
    Arg::U64(n.saturating_mul(PAGE_SIZE))
}

#[test]
fn a_mapping_keeps_or_loses_its_content_as_on_linux_whatever_its_protection() {
    let mut p = WasmProg::new();
    let (pat, none) = (0x0123_4567_89ab_cdef_i64, Arg::I32(linux::PROT_NONE));
    let a = p.local_i64();

    // 0. The heap, before any mapping is in its way: shrunk and grown again, it is empty.
    let brk0 = p.local_i64();
    p.sys("SYS_brk", &[Arg::I64(0)]);
    p.local_set(brk0);
    let brk1 = at(&mut p, brk0, PAGE);
    call(&mut p, "SYS_brk", &[Arg::LocalI64(brk1)]);
    store(&mut p, brk0, pat);
    record_load(&mut p, brk0);
    call(&mut p, "SYS_brk", &[Arg::LocalI64(brk0)]);
    call(&mut p, "SYS_brk", &[Arg::LocalI64(brk1)]);
    record_load(&mut p, brk0);

    // 1. `PROT_NONE` and back: the content is still there.
    mmap(&mut p, Arg::I64(0), 2, RW, ANON);
    p.local_set(a);
    store(&mut p, a, pat);
    call(&mut p, "SYS_mprotect", &[Arg::LocalI64(a), pages(2), none]);
    call(&mut p, "SYS_mprotect", &[Arg::LocalI64(a), pages(2), Arg::I32(RW)]);
    record_load(&mut p, a);

    // 2. Unmapped and mapped again at the same address: the pages are new.
    call(&mut p, "SYS_munmap", &[Arg::LocalI64(a), pages(2)]);
    let again = p.local_i64();
    mmap(&mut p, Arg::I64(0), 2, RW, ANON);
    p.local_set(again);
    let same = p.local_i64();
    p.local_get(again);
    p.local_get(a);
    p.raw(&[0x51, 0xad]);
    p.local_set(same);
    p.record_local_i64(same);
    record_load(&mut p, again);

    // 3. `MAP_FIXED` over a mapping replaces its pages.
    store(&mut p, again, pat);
    mmap(&mut p, Arg::LocalI64(again), 2, RW, ANON | linux::MAP_FIXED);
    p.drop_top();
    record_load(&mut p, again);

    // 4. `MADV_DONTNEED` empties a mapping the process cannot even write to.
    store(&mut p, again, pat);
    call(&mut p, "SYS_mprotect", &[Arg::LocalI64(again), pages(2), Arg::I32(linux::PROT_READ)]);
    let _ = p.record_sys(
        "SYS_madvise",
        &[Arg::LocalI64(again), pages(2), Arg::I32(linux::MADV_DONTNEED)],
    );
    record_load(&mut p, again);

    // 5. `mremap` moves a read-only mapping with its content; what it grows by is empty.
    let (src, blocker) = (p.local_i64(), p.local_i64());
    mmap(&mut p, Arg::I64(0), 1, RW, ANON);
    p.local_set(src);
    mmap(&mut p, Arg::I64(0), 1, RW, ANON);
    p.local_set(blocker);
    store(&mut p, src, pat);
    call(&mut p, "SYS_mprotect", &[Arg::LocalI64(src), pages(1), Arg::I32(linux::PROT_READ)]);
    let moved = p.record_sys(
        "SYS_mremap",
        &[Arg::LocalI64(src), pages(1), pages(3), Arg::I32(linux::MREMAP_MAYMOVE), Arg::I64(0)],
    );
    record_load(&mut p, moved);
    let grown = at(&mut p, moved, 2 * PAGE);
    record_load(&mut p, grown);

    let out = run_wasm(&p.finish(), &["/bin/content"], &[], b"");
    assert_eq!(out.exit_code, 0, "{:?}", out.crashes);
    let rets = decode_i64s(&out.stdout);
    let &[heap, heap_again, kept, same, fresh, replaced, dontneed, emptied, moved, moved_val, grown] =
        rets.as_slice()
    else {
        panic!("unexpected results: {rets:?}");
    };
    assert_eq!(kept, pat, "PROT_NONE keeps the content");
    assert_eq!((same, fresh), (1, 0), "a new mapping at the old address is empty");
    assert_eq!(replaced, 0, "MAP_FIXED replaces the pages");
    assert_eq!((dontneed, emptied), (0, 0), "MADV_DONTNEED empties a read-only mapping");
    assert!(moved > 0 && moved % PAGE == 0, "mremap moved the mapping (got {moved})");
    assert_eq!((moved_val, grown), (pat, 0));
    assert_eq!((heap, heap_again), (pat, 0), "the heap is empty after shrinking and growing");
}

#[test]
fn a_forked_child_inherits_the_content_and_the_protection_of_every_mapping() {
    let mut p = WasmProg::new()
        .with_mem_pages(8)
        .with_flags(TargetHeader::FLAG_FORK_INSTRUMENTED)
        .with_kernel_block();
    let (slot, wstatus) = (p.scratch(8), p.scratch(8));
    let pats = [0x1111_i64, 0x2222, 0x3333];

    let fork_res = p.fork_after(|p| {
        // Three pages: read-only, no access, read-write, each holding its own value.
        let m = p.local_i64();
        mmap(p, Arg::I64(0), 3, RW, ANON);
        p.local_set(m);
        p.store_local_i64_at(slot, m);
        for (page, pat) in (0_i64..).zip(pats) {
            let addr = at(p, m, page * PAGE);
            store(p, addr, pat);
        }
        call(p, "SYS_mprotect", &[Arg::LocalI64(m), pages(1), Arg::I32(linux::PROT_READ)]);
        let second = at(p, m, PAGE);
        call(p, "SYS_mprotect", &[Arg::LocalI64(second), pages(1), Arg::I32(linux::PROT_NONE)]);
    });

    let m = p.local_i64();
    p.load_i64_at(slot);
    p.local_set(m);
    let (second, third) = (at(&mut p, m, PAGE), at(&mut p, m, 2 * PAGE));
    // Both processes: read the three pages, opening the second one first.
    let report = |p: &mut WasmProg| {
        call(p, "SYS_mprotect", &[Arg::LocalI64(second), pages(1), Arg::I32(linux::PROT_READ)]);
        for addr in [m, second, third] {
            record_load(p, addr);
        }
    };
    p.in_child(fork_res, |p| {
        report(p);
        // The child's first page is read-only too, so this store ends it.
        store(p, m, 7);
    });
    call(&mut p, "SYS_wait4", &[Arg::I32(-1), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)]);
    let status = p.local_i64();
    p.load_i32_sext_at(wstatus);
    p.local_set(status);
    p.record_local_i64(status);
    report(&mut p);

    let out = run_wasm(&p.finish(), &["/bin/forkprot"], &[], b"");
    assert_eq!(out.exit_code, 0);
    let mut expected = pats.to_vec();
    expected.push(i64::from(SIGSEGV));
    expected.extend_from_slice(&pats);
    assert_eq!(decode_i64s(&out.stdout), expected);
}

/// The pages of a shared mapping of a host file are written back when the mapping goes away,
/// even if the guest has taken its own access to them away: on `munmap`, and at exit, where
/// the writeback reads the dead process's memory in place.
#[test]
fn a_shared_file_mapping_is_written_back_even_with_prot_none() {
    let root = std::env::temp_dir().join(format!("wasmos-m3-04-shared-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap_or_else(|e| panic!("mkdir: {e}"));
    for name in ["unmapped.bin", "exited.bin"] {
        std::fs::write(root.join(name), [b'.'; 64]).unwrap_or_else(|e| panic!("write: {e}"));
    }

    let mut p = WasmProg::new();
    let none = Arg::I32(linux::PROT_NONE);
    for (path, text) in [("/mnt/unmapped.bin", *b"UNMAPPED"), ("/mnt/exited.bin", *b"EXITED!!")] {
        let path = p.cstr(path);
        let (fd, m) = (p.local_i64(), p.local_i64());
        let open = [Arg::I32(linux::AT_FDCWD), Arg::I64(path), Arg::I32(linux::O_RDWR), Arg::I32(0)];
        p.sys("SYS_openat", &open);
        p.local_set(fd);
        let map = [
            Arg::I64(0),
            pages(1),
            Arg::I32(RW),
            Arg::I32(linux::MAP_SHARED),
            Arg::WrapLocalI64(fd),
            Arg::I64(0),
        ];
        p.sys("SYS_mmap", &map);
        p.local_set(m);
        store(&mut p, m, i64::from_le_bytes(text));
        call(&mut p, "SYS_mprotect", &[Arg::LocalI64(m), pages(1), none]);
        if &text == b"UNMAPPED" {
            let _ = p.record_sys("SYS_munmap", &[Arg::LocalI64(m), pages(1)]);
        }
    }
    let binds = vec![BindMount {
        guest_prefix: "/mnt".to_string(),
        host_root: root.clone(),
        read_only: false,
    }];
    let out = run_wasm_with_env(
        &p.finish(),
        BaseImage::new(),
        binds,
        NetworkConfig::default(),
        vec!["/bin/shared".to_string()],
        Vec::new(),
    );
    assert_eq!(out.exit_code, 0, "{:?}", out.crashes);
    assert_eq!(decode_i64s(&out.stdout), vec![0]);
    for (name, text) in [("unmapped.bin", b"UNMAPPED"), ("exited.bin", b"EXITED!!")] {
        let disk = std::fs::read(root.join(name)).unwrap_or_else(|e| panic!("read {name}: {e}"));
        assert_eq!(disk.get(..8), Some(text.as_slice()), "{name}");
        assert_eq!(disk.get(8..64), Some([b'.'; 56].as_slice()), "{name}: the rest is untouched");
    }
    let _ = std::fs::remove_dir_all(&root);
}

/// PID 1 walks through the stages below, stopping on the TTY after each with its umask set to
/// the stage number so the test can tell where it is.
fn build_staged_wasm() -> Vec<u8> {
    let mut p = WasmProg::new().with_mem_pages(16);
    let tty_buf = p.scratch(8);
    let mut stage = 0;
    let mut stop = |p: &mut WasmProg| {
        stage = i32::saturating_add(stage, 1);
        call(p, "SYS_umask", &[Arg::I32(stage)]);
        call(p, "SYS_read", &[Arg::I32(0), Arg::I64(tty_buf), Arg::I64(2)]);
    };
    let none = Arg::I32(linux::PROT_NONE);
    let (m, brk0) = (p.local_i64(), p.local_i64());

    stop(&mut p); // 1: the image alone
    mmap(&mut p, Arg::I64(0), 64, RW, ANON);
    p.local_set(m);
    let last = at(&mut p, m, 64 * PAGE - 8);
    store(&mut p, last, 1);
    stop(&mut p); // 2: 64 pages mapped read-write
    call(&mut p, "SYS_munmap", &[Arg::LocalI64(m), pages(64)]);
    stop(&mut p); // 3: unmapped
    mmap(&mut p, Arg::I64(0), 64, linux::PROT_NONE, ANON);
    p.local_set(m);
    stop(&mut p); // 4: 64 pages reserved with PROT_NONE
    call(&mut p, "SYS_mprotect", &[Arg::LocalI64(m), pages(16), Arg::I32(RW)]);
    store(&mut p, m, 1);
    stop(&mut p); // 5: 16 of them made read-write
    call(&mut p, "SYS_mprotect", &[Arg::LocalI64(m), pages(16), none]);
    stop(&mut p); // 6: and PROT_NONE again, which keeps their content
    call(&mut p, "SYS_madvise", &[Arg::LocalI64(m), pages(64), Arg::I32(linux::MADV_DONTNEED)]);
    stop(&mut p); // 7: content dropped
    call(&mut p, "SYS_munmap", &[Arg::LocalI64(m), pages(64)]);
    p.sys("SYS_brk", &[Arg::I64(0)]);
    p.local_set(brk0);
    let brk1 = at(&mut p, brk0, 32 * PAGE);
    call(&mut p, "SYS_brk", &[Arg::LocalI64(brk1)]);
    stop(&mut p); // 8: heap grown by 32 pages
    call(&mut p, "SYS_brk", &[Arg::LocalI64(brk0)]);
    stop(&mut p); // 9: heap shrunk again
    p.finish()
}

/// Waits until PID 1 is blocked on the TTY in stage `stage`, then returns the bytes committed
/// in its reservation and the bytes its address space maps with access.
async fn committed_at_stage(os: &Os, stage: u32) -> (u64, u64) {
    loop {
        {
            let k = os.lock_kernel().unwrap_or_else(|e| panic!("{e}"));
            let stopped = k.threads.get(&1).is_some_and(|t| t.is_waiting_on(&k.tty_wq));
            if let Some(proc) = k.processes.get(&1).filter(|p| stopped && p.umask == stage) {
                let mapped = proc.mm.committed_bytes();
                drop(k);
                let host = os
                    .process_address_space(1)
                    .unwrap_or_else(|| panic!("PID 1 has a reservation"));
                return (host.committed_bytes, mapped);
            }
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

#[test]
fn only_what_is_mapped_with_access_is_committed_and_munmap_returns_it() {
    let wasm_os = Arc::new(WasmOs::new(128 << 20).unwrap_or_else(|e| panic!("WasmOs::new: {e:?}")));
    let mut base = BaseImage::new();
    base.insert_file("/bin/staged", 0o755, build_staged_wasm());
    let (in_tx, in_rx) = mpsc::unbounded_channel::<VmInputEvent>();
    let cfg = VmRunConfig {
        base_image: base,
        binds: Vec::new(),
        argv: vec!["/bin/staged".to_string()],
        env: Vec::new(),
        workdir: "/".to_string(),
        interactive_tty: true,
        raw_host_tty: true,
        initial_winsize: WinSize::default(),
        initial_stdin: Vec::new(),
        network: NetworkConfig::default(),
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("tokio runtime: {e}"));
    let driver_os = Arc::clone(&wasm_os);
    let out = rt.block_on(async {
        let observer = tokio::spawn(async move {
            let os = loop {
                if let Some(os) = driver_os.active_os() {
                    break os;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            };
            let (image, image_mapped) = committed_at_stage(&os, 1).await;
            // The null page is unmapped (`NULL_PAGE_PERM == PagePerm::NONE`, M3-10), so
            // committed host bytes equal mapped VMA bytes.
            assert_eq!(image, image_mapped);
            assert_eq!(driver_os.host().committed_address_space_bytes(), image);
            // Pages each later stage holds beyond the image.
            for (stage, extra) in [(2, 64), (3, 0), (4, 0), (5, 16), (6, 16), (7, 0), (8, 32), (9, 0)]
            {
                let _ = in_tx.send(VmInputEvent::Input(b"n\n".to_vec()));
                let (host, mapped) = committed_at_stage(&os, stage).await;
                let extra_bytes = PAGE_SIZE.saturating_mul(extra);
                assert_eq!(host, image.saturating_add(extra_bytes), "stage {stage}");
                // Stage 6 holds content without access: the host keeps it and commit accounting
                // keeps it charged until unmapped or dropped with MADV_DONTNEED (M3-05).
                assert_eq!(mapped, image_mapped.saturating_add(extra_bytes), "stage {stage}");
            }
            let _ = in_tx.send(VmInputEvent::Input(b"n\n".to_vec()));
            let _ = in_tx.send(VmInputEvent::Eof);
        });
        let res = wasm_os
            .run_vm(cfg, Some(in_rx), None)
            .await
            .unwrap_or_else(|e| panic!("run_vm: {e:?}"));
        observer.await.unwrap_or_else(|e| panic!("observer: {e}"));
        res
    });
    assert_eq!(out.exit_code, 0);
    assert_eq!(wasm_os.host().committed_address_space_bytes(), 0);
    assert_eq!(wasm_os.budget().used(), 0);
}
