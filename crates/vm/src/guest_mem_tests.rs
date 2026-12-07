//! Unit and concurrency tests for [`super::ProcMem`], [`super::GuestView`], and
//! [`crate::dyncall::bus::GuestBus`] over `hostmem`'s race-tolerant copies and atomic word
//! operations (`docs/arch.md` I6, §5.3, §11.3; `docs/arch-plan.md` M6-02).

#![allow(clippy::panic, clippy::arithmetic_side_effects)]

use std::sync::{Arc, Barrier};
use std::thread;

use wasmos_abi::{Errno, PAGE_SIZE, TargetHeader};
use wasmos_hostmem::Access;
#[cfg(unix)]
use wasmos_hostmem::SharedObject;
use wasmos_kernel::mem::{GuestMem, PagePerm};
use wasmtime::{Memory, Module, Store};

use super::{GuestView, ProcMem};
#[cfg(unix)]
use crate::dyncall::GuestBus;
use crate::memory::allocate_process_memory;
use crate::os::{Os, WasmOs};
use crate::process_vm::new_process_store;
use crate::session::{SessionInit, build_os};
use crate::state::StoreData;

const PAGE: u64 = PAGE_SIZE;

fn test_os() -> Arc<Os> {
    let wasm_os = WasmOs::with_cache_and_task_size(64 << 20, 32 << 20, None)
        .unwrap_or_else(|e| panic!("WasmOs: {e:?}"));
    let wasm = Arc::<[u8]>::from(&b"\0asm\x01\0\0\0"[..]);
    let module = Module::new(wasm_os.host.engine(), &*wasm)
        .unwrap_or_else(|e| panic!("dummy module: {e:?}"));
    let hdr = TargetHeader {
        major: 2,
        minor: 2,
        profile: 0,
        flags: TargetHeader::FLAG_FORK_INSTRUMENTED,
    };
    let argv = ["/init"];
    let mut init = SessionInit::batch("/init", wasm, module, hdr, &argv, &[], b"");
    build_os(&wasm_os, &mut init)
        .unwrap_or_else(|e| panic!("build_os: {e:?}"))
        .os
}

fn proc_store_and_mem(os: &Arc<Os>, pid: i32) -> (Store<StoreData>, Memory) {
    let (mut store, _) = new_process_store(os, pid, pid);
    let mem = allocate_process_memory(&mut store, 1)
        .unwrap_or_else(|e| panic!("allocate_process_memory: {e:?}"));
    (store, mem)
}

#[test]
fn proc_mem_and_guest_view_enforce_null_page_permissions_exec_and_atomics() {
    let os = test_os();
    let (mut store, mem) = proc_store_and_mem(&os, 10);

    {
        let mut pm = ProcMem::new(&mut store, mem).unwrap_or_else(|e| panic!("ProcMem: {e}"));
        // Page 1: RW, Page 2: RO, Page 3: NONE (committed after RW), Page 4: RX.
        assert_eq!(pm.protect_pages(PAGE, PAGE, PagePerm::RW), Ok(()));
        assert_eq!(pm.protect_pages(2 * PAGE, PAGE, PagePerm::RO), Ok(()));
        assert_eq!(pm.protect_pages(3 * PAGE, PAGE, PagePerm::RW), Ok(()));
        assert_eq!(pm.write_u64(3 * PAGE + 24, 0xCAFE_BABE_1234_5678), Ok(()));
        assert_eq!(pm.protect_pages(3 * PAGE, PAGE, PagePerm::NONE), Ok(()));
        assert_eq!(pm.protect_pages(4 * PAGE, PAGE, PagePerm::RW), Ok(()));
        assert_eq!(pm.write_u32(4 * PAGE, 0x0000_0013), Ok(()));
        assert_eq!(pm.protect_pages(4 * PAGE, PAGE, PagePerm::RX), Ok(()));

        // Null page (`[0, PAGE_SIZE)`) is always EFAULT for non-empty accesses, even if committed
        // read-only, while zero-length accesses at 0 succeed.
        assert_eq!(pm.protect_pages(0, PAGE, PagePerm::RO), Ok(()));
        assert_eq!(pm.read_into(0, &mut []), Ok(()));
        assert_eq!(pm.write_bytes(0, &[]), Ok(()));
        assert_eq!(pm.read_u8(0), Err(Errno::Efault));
        assert_eq!(pm.read_u8(PAGE - 1), Err(Errno::Efault));
        assert_eq!(pm.is_zero(0, 16), Err(Errno::Efault));
        assert_eq!(pm.atomic_load_u32(0), Err(Errno::Efault));
        assert_eq!(pm.atomic_cmpxchg_u32(4, 0, 1), Err(Errno::Efault));
        assert_eq!(pm.atomic_cmpxchg_u64(8, 0, 1), Err(Errno::Efault));

        // Misaligned atomics report EINVAL even in page 0 or past the reservation.
        assert_eq!(pm.atomic_load_u32(2), Err(Errno::Einval));
        assert_eq!(pm.atomic_cmpxchg_u32(PAGE + 1, 0, 1), Err(Errno::Einval));
        assert_eq!(pm.atomic_cmpxchg_u64(PAGE + 4, 0, 1), Err(Errno::Einval));

        // RW page 1 supports unaligned copies, C-strings, `is_zero`, and 32/64-bit atomics.
        assert_eq!(pm.is_zero(PAGE, PAGE), Ok(true));
        assert_eq!(pm.write_bytes(PAGE + 3, b"hello\0"), Ok(()));
        assert_eq!(pm.is_zero(PAGE, 16), Ok(false));
        assert_eq!(pm.read_cstr(PAGE + 3), Ok(String::from("hello")));
        assert_eq!(pm.write_u32(PAGE + 64, 17), Ok(()));
        assert_eq!(pm.atomic_load_u32(PAGE + 64), Ok(17));
        assert_eq!(pm.atomic_cmpxchg_u32(PAGE + 64, 0, 99), Ok(Err(17)));
        assert_eq!(pm.atomic_cmpxchg_u32(PAGE + 64, 17, 42), Ok(Ok(17)));
        assert_eq!(pm.atomic_load_u32(PAGE + 64), Ok(42));
        assert_eq!(pm.write_u64(PAGE + 128, 100), Ok(()));
        assert_eq!(pm.atomic_cmpxchg_u64(PAGE + 128, 99, 200), Ok(Err(100)));
        assert_eq!(pm.atomic_cmpxchg_u64(PAGE + 128, 100, 200), Ok(Ok(100)));
        assert_eq!(pm.read_u64(PAGE + 128), Ok(200));

        // RO page 2 allows reads and `atomic_load_u32`, but refuses writes and `atomic_cmpxchg_*`
        // without faulting the host even when `expected != actual`.
        assert_eq!(pm.read_u32(2 * PAGE), Ok(0));
        assert_eq!(pm.atomic_load_u32(2 * PAGE), Ok(0));
        assert_eq!(pm.write_u32(2 * PAGE, 1), Err(Errno::Efault));
        assert_eq!(pm.atomic_cmpxchg_u32(2 * PAGE, 99, 1), Err(Errno::Efault));
        assert_eq!(pm.atomic_cmpxchg_u64(2 * PAGE, 99, 1), Err(Errno::Efault));

        // `fetch_into` requires `PERM_EXEC` (page 4 succeeds; RW page 1 and RO page 2 fail).
        let mut inst = [0_u8; 4];
        assert_eq!(pm.fetch_into(PAGE, &mut inst), Err(Errno::Efault));
        assert_eq!(pm.fetch_into(2 * PAGE, &mut inst), Err(Errno::Efault));
        assert_eq!(pm.fetch_into(4 * PAGE, &mut inst), Ok(()));
        assert_eq!(u32::from_le_bytes(inst), 0x0000_0013);
    }

    // `GuestView` reads committed readable pages and temporarily exposes `PROT_NONE` pages in
    // `with_readable` without ever returning a guest slice.
    let view = GuestView::new(&store, mem).unwrap_or_else(|| panic!("GuestView::new"));
    let mut got = [0_u8; 5];
    assert_eq!(view.read_into(PAGE + 3, &mut got), Ok(()));
    assert_eq!(&got, b"hello");
    assert_eq!(view.check_read(3 * PAGE, PAGE), Err(Errno::Efault));
    let hidden_word = view
        .with_readable(3 * PAGE, PAGE, Access::None, |v| {
            let mut raw = [0_u8; 8];
            v.read_into(3 * PAGE + 24, &mut raw).map(|()| u64::from_le_bytes(raw))
        })
        .unwrap_or_else(|e| panic!("with_readable: {e:?}"));
    assert_eq!(hidden_word, Ok(0xCAFE_BABE_1234_5678));
    assert_eq!(view.check_read(3 * PAGE, PAGE), Err(Errno::Efault));
}

#[cfg(unix)]
fn rv_r(op: u32, f3: u32, f7: u32, rd: u8, rs1: u8, rs2: u8) -> u32 {
    (f7 << 25) | (u32::from(rs2) << 20) | (u32::from(rs1) << 15) | (f3 << 12) | (u32::from(rd) << 7) | op
}

#[cfg(unix)]
fn rv_i(op: u32, f3: u32, rd: u8, rs1: u8, imm: i32) -> u32 {
    (((imm as u32) & 0xfff) << 20) | (u32::from(rs1) << 15) | (f3 << 12) | (u32::from(rd) << 7) | op
}

#[cfg(unix)]
fn rv_b(f3: u32, rs1: u8, rs2: u8, off: i32) -> u32 {
    let imm = off as u32;
    ((imm >> 12 & 1) << 31)
        | ((imm >> 5 & 0x3f) << 25)
        | (u32::from(rs2) << 20)
        | (u32::from(rs1) << 15)
        | (f3 << 12)
        | ((imm >> 1 & 0xf) << 8)
        | ((imm >> 11 & 1) << 7)
        | 0x63
}

#[cfg(unix)]
#[test]
fn rv64_guest_bus_atomics_and_proc_mem_race_cleanly_across_two_aliased_stores() {
    let os = test_os();
    let (mut store_a, mem_a) = proc_store_and_mem(&os, 21);
    let (mut store_b, mem_b) = proc_store_and_mem(&os, 22);

    let shm = SharedObject::new(usize::try_from(PAGE).unwrap_or(65_536))
        .unwrap_or_else(|e| panic!("shm: {e}"));
    let page_usize = usize::try_from(PAGE).unwrap_or(65_536);
    let code_addr = 0x0100_0000_u64;
    let shm_a = code_addr + PAGE;
    let shm_b = code_addr + 2 * PAGE;

    store_a
        .data()
        .address_space()
        .unwrap_or_else(|| panic!("res_a"))
        .map_shared(usize::try_from(shm_a).unwrap_or(0), page_usize, &shm, 0, Access::ReadWrite)
        .unwrap_or_else(|e| panic!("map_shared A: {e}"));
    store_b
        .data()
        .address_space()
        .unwrap_or_else(|| panic!("res_b"))
        .map_shared(usize::try_from(shm_b).unwrap_or(0), page_usize, &shm, 0, Access::ReadWrite)
        .unwrap_or_else(|e| panic!("map_shared B: {e}"));

    // Build an RV64A program in Store A's executable page `code_addr` that loops `a2` times:
    //   0x00: amoadd.w x0, t1, (a0)     ; +1 to shared u32 at shm+0
    //   0x04: amoadd.d x0, t1, (a1)     ; +1 to shared u64 at shm+8
    //   0x08: lr.w     t0, (a3)         ; LR/SC +1 to shared u32 at shm+16
    //   0x0c: addi     t0, t0, 1
    //   0x10: sc.w     t2, t0, (a3)
    //   0x14: bne      t2, x0, -12      ; retry LR/SC on contention
    //   0x18: addi     a2, a2, -1
    //   0x1c: bne      a2, x0, -28
    //   0x20: ecall
    let prog: [u32; 9] = [
        rv_r(0x2f, 2, 0x00 << 2, 0, 10, 6),
        rv_r(0x2f, 3, 0x00 << 2, 0, 11, 6),
        rv_r(0x2f, 2, 0x02 << 2, 5, 13, 0),
        rv_i(0x13, 0, 5, 5, 1),
        rv_r(0x2f, 2, 0x03 << 2, 7, 13, 5),
        rv_b(1, 7, 0, -12),
        rv_i(0x13, 0, 12, 12, -1),
        rv_b(1, 12, 0, -28),
        0x0000_0073,
    ];
    let mut prog_bytes = Vec::with_capacity(prog.len() * 4);
    for w in prog {
        prog_bytes.extend_from_slice(&w.to_le_bytes());
    }
    {
        let mut pm_a = ProcMem::new(&mut store_a, mem_a).unwrap_or_else(|e| panic!("pm_a: {e}"));
        assert_eq!(pm_a.protect_pages(code_addr, PAGE, PagePerm::RW), Ok(()));
        assert_eq!(pm_a.write_bytes(code_addr, &prog_bytes), Ok(()));
        assert_eq!(pm_a.protect_pages(code_addr, PAGE, PagePerm::RX), Ok(()));
    }

    let iters: u64 = 4_000;
    let barrier = Arc::new(Barrier::new(2));
    let os_a = Arc::clone(&os);

    thread::scope(|s| {
        let bar_a = Arc::clone(&barrier);
        s.spawn(move || {
            let pm_a = ProcMem::new(&mut store_a, mem_a).unwrap_or_else(|e| panic!("pm_a: {e}"));
            let mut bus = GuestBus::new(pm_a, &*os_a.clock);
            let mut cpu = wasmos_rv64::Cpu::new(code_addr);
            cpu.set_pc(code_addr);
            cpu.set_x(6, 1); // t1 = 1
            cpu.set_x(10, shm_a); // a0 = &u32 counter 1
            cpu.set_x(11, shm_a + 8); // a1 = &u64 counter
            cpu.set_x(12, iters); // a2 = loop count
            cpu.set_x(13, shm_a + 16); // a3 = &u32 LR/SC counter
            bar_a.wait();
            let ev = wasmos_rv64::run(&mut cpu, &mut bus, 1_000_000);
            assert_eq!(ev, wasmos_rv64::Event::Ecall);
        });

        let bar_b = Arc::clone(&barrier);
        s.spawn(move || {
            let mut pm_b =
                ProcMem::new(&mut store_b, mem_b).unwrap_or_else(|e| panic!("pm_b: {e}"));
            let mut buf = [0_u8; 32];
            bar_b.wait();
            for i in 0..iters {
                // Concurrent kernel-side `ProcMem` CAS increments on all three counters +
                // overlapping C-string / raw copies on `[shm_b + 64, shm_b + 96)`.
                for off in [0_u64, 16_u64] {
                    let mut cur = pm_b
                        .atomic_load_u32(shm_b + off)
                        .unwrap_or_else(|e| panic!("load32: {e:?}"));
                    loop {
                        match pm_b
                            .atomic_cmpxchg_u32(shm_b + off, cur, cur.wrapping_add(1))
                            .unwrap_or_else(|e| panic!("cas32: {e:?}"))
                        {
                            Ok(_) => break,
                            Err(actual) => cur = actual,
                        }
                    }
                }
                let mut cur64 = pm_b.read_u64(shm_b + 8).unwrap_or_else(|e| panic!("r64: {e:?}"));
                loop {
                    match pm_b
                        .atomic_cmpxchg_u64(shm_b + 8, cur64, cur64.wrapping_add(1))
                        .unwrap_or_else(|e| panic!("cas64: {e:?}"))
                    {
                        Ok(_) => break,
                        Err(actual) => cur64 = actual,
                    }
                }
                let tag = if i % 2 == 0 { b"alpha-path\0" } else { b"bravo-path\0" };
                assert_eq!(pm_b.write_bytes(shm_b + 64, tag), Ok(()));
                assert!(pm_b.read_cstr(shm_b + 64).is_ok());
                assert_eq!(pm_b.read_into(shm_b, &mut buf), Ok(()));
            }
        });
    });

    let expected32 = u32::try_from(2 * iters).unwrap_or(0);
    let expected64 = 2 * iters;
    assert_eq!(shm.mapped_bytes(), 0);
    // Re-map `shm` once to verify all three counters have zero lost updates.
    let (mut check_store, check_mem) = proc_store_and_mem(&os, 23);
    check_store
        .data()
        .address_space()
        .unwrap_or_else(|| panic!("res_check"))
        .map_shared(page_usize, page_usize, &shm, 0, Access::Read)
        .unwrap_or_else(|e| panic!("map check: {e}"));
    let pm_check =
        ProcMem::new(&mut check_store, check_mem).unwrap_or_else(|e| panic!("pm_check: {e}"));
    assert_eq!(pm_check.atomic_load_u32(PAGE), Ok(expected32));
    assert_eq!(pm_check.read_u64(PAGE + 8), Ok(expected64));
    assert_eq!(pm_check.atomic_load_u32(PAGE + 16), Ok(expected32));
}
