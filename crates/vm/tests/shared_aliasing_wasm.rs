//! Compiled Wasm execution across two process memories aliasing one [`SharedObject`], including
//! scalar loads/stores, bulk memory instructions, and parallel cross-Store atomic RMW increments
//! (`docs/arch.md` §11.1, Appendix A `[S1]`; `docs/arch-plan.md` M6-01).
//!
//! Hardware-faulting trap cases live in `shared_aliasing_traps.rs` so this suite runs cleanly
//! under LLVM ThreadSanitizer, which a fault handler that does not return the way it came
//! confuses.

#![allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::arithmetic_side_effects
)]

#[cfg(unix)]
mod engine_rig;

#[cfg(unix)]
mod unix_tests {
    use std::sync::{Arc, Barrier};

    use wasmos_hostmem::{
        Access, HostMemoryProvider, PageState, Reservation, ReservationRegistry, SharedObject,
    };
    use wasmos_wasm_engine::{Engine, Extern, Instance, Module};

    use crate::engine_rig::{self, Proc};

    const PAGE: usize = 65_536;
    const PAGES: u64 = 16;

    fn uleb(out: &mut Vec<u8>, mut val: u64) {
        loop {
            let byte = u8::try_from(val & 0x7f).unwrap_or(0);
            val >>= 7;
            out.push(if val == 0 { byte } else { byte | 0x80 });
            if val == 0 {
                return;
            }
        }
    }

    fn section(wasm: &mut Vec<u8>, id: u8, body: &[u8]) {
        wasm.push(id);
        uleb(wasm, body.len() as u64);
        wasm.extend_from_slice(body);
    }

    fn vector(items: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        uleb(&mut out, items.len() as u64);
        for item in items {
            out.extend_from_slice(item);
        }
        out
    }

    fn build_wasm_module() -> Vec<u8> {
        let mut wasm = b"\0asm\x01\0\0\0".to_vec();
        let types = vec![
            vec![0x60, 1, 0x7e, 1, 0x7e],       // 0: (i64) -> i64
            vec![0x60, 2, 0x7e, 0x7e, 0],       // 1: (i64, i64) -> ()
            vec![0x60, 3, 0x7e, 0x7e, 0x7e, 0], // 2: (i64, i64, i64) -> ()
        ];
        section(&mut wasm, 1, &vector(&types));

        let mut import = vec![3];
        import.extend_from_slice(b"env");
        import.push(6);
        import.extend_from_slice(b"memory");
        import.extend_from_slice(&[0x02, 0x04]);
        uleb(&mut import, PAGES);
        section(&mut wasm, 2, &vector(&[import]));

        let funcs: Vec<(u8, &str, Vec<u8>, Vec<u8>)> = vec![
            (0, "load64", vec![0x00], vec![0x20, 0x00, 0x29, 0x03, 0x00]),
            (
                1,
                "store64",
                vec![0x00],
                vec![0x20, 0x00, 0x20, 0x01, 0x37, 0x03, 0x00],
            ),
            (
                2,
                "fill",
                vec![0x00],
                vec![0x20, 0x00, 0x20, 0x01, 0xa7, 0x20, 0x02, 0xfc, 0x0b, 0x00],
            ),
            (
                2,
                "copy",
                vec![0x00],
                vec![0x20, 0x00, 0x20, 0x01, 0x20, 0x02, 0xfc, 0x0a, 0x00, 0x00],
            ),
            (
                1,
                "atomic_add64_loop",
                vec![0x00],
                vec![
                    0x02, 0x40, 0x03, 0x40, // block, loop
                    0x20, 0x01, 0x50, 0x0d, 0x01, // if iters == 0: br $exit
                    0x20, 0x00, 0x42, 0x01, 0xfe, 0x1f, 0x03, 0x00, 0x1a, // drop(atomic.rmw.add(1))
                    0x20, 0x01, 0x42, 0x01, 0x7d, 0x21, 0x01, // iters -= 1
                    0x0c, 0x00, // br $lp
                    0x0b, 0x0b,
                ],
            ),
            (
                1,
                "cas_inc32_loop",
                vec![0x01, 0x01, 0x7f],
                vec![
                    0x02, 0x40, 0x03, 0x40, // block $exit, loop $outer
                    0x20, 0x01, 0x50, 0x0d, 0x01, // br_if $exit (i64.eqz iters)
                    0x03, 0x40, // loop $retry
                    0x20, 0x00, 0xfe, 0x10, 0x02, 0x00, 0x21, 0x02, // old = i32.atomic.load(addr)
                    0x20, 0x00, 0x20, 0x02, 0x20, 0x02, 0x41, 0x01, 0x6a, // addr, old, old + 1
                    0xfe, 0x48, 0x02, 0x00, // i32.atomic.rmw.cmpxchg
                    0x20, 0x02, 0x47, 0x0d, 0x00, // br_if $retry (got != old)
                    0x0b,
                    0x20, 0x01, 0x42, 0x01, 0x7d, 0x21, 0x01, // iters -= 1
                    0x0c, 0x00,
                    0x0b, 0x0b,
                ],
            ),
        ];

        let type_indices: Vec<Vec<u8>> = funcs.iter().map(|f| vec![f.0]).collect();
        section(&mut wasm, 3, &vector(&type_indices));

        let exports: Vec<Vec<u8>> = (0_u64..)
            .zip(&funcs)
            .map(|(idx, (_, name, _, _))| {
                let mut e = Vec::new();
                uleb(&mut e, name.len() as u64);
                e.extend_from_slice(name.as_bytes());
                e.push(0x00);
                uleb(&mut e, idx);
                e
            })
            .collect();
        section(&mut wasm, 7, &vector(&exports));

        let bodies: Vec<Vec<u8>> = funcs
            .iter()
            .map(|(_, _, locals, body)| {
                let mut b = Vec::new();
                uleb(&mut b, (locals.len() + body.len() + 1) as u64);
                b.extend_from_slice(locals);
                b.extend_from_slice(body);
                b.push(0x0b);
                b
            })
            .collect();
        section(&mut wasm, 10, &vector(&bodies));
        wasm
    }

    fn engine() -> Engine {
        engine_rig::engine((32 * PAGE) as u64, (4 * PAGE) as u64, false)
    }

    /// A store whose one memory is a reservation the kernel commits nothing of, recorded in
    /// `registry`: the memory of a process. Returns the reservation and the instance.
    fn spawn_proc(engine: &Engine, module: &Module, registry: &Arc<ReservationRegistry>) -> (Proc, Arc<Reservation>, Instance) {
        let mut proc = Proc::on(engine, HostMemoryProvider::kernel_managed_in(Arc::clone(registry)));
        let mem = proc.memory64(PAGES);
        let reservation = proc.reservation();
        let inst = proc.instantiate(module, &[Extern::Memory(mem)]);
        (proc, reservation, inst)
    }

    #[test]
    fn wasm_loads_stores_and_bulk_ops_alias_across_two_process_memories() {
        let registry = Arc::new(ReservationRegistry::new());
        let eng = engine();
        let module = engine_rig::module(&eng, &build_wasm_module());

        let (mut a, res_a, inst_a) = spawn_proc(&eng, &module, &registry);
        let (mut b, res_b, inst_b) = spawn_proc(&eng, &module, &registry);

        res_a.commit(PAGE, PAGE, Access::ReadWrite).unwrap();
        res_b.commit(PAGE, PAGE, Access::ReadWrite).unwrap();

        let shm = SharedObject::new(2 * PAGE).unwrap();
        res_a.map_shared(2 * PAGE, 2 * PAGE, &shm, 0, Access::ReadWrite).unwrap();
        res_b.map_shared(6 * PAGE, 2 * PAGE, &shm, 0, Access::Read).unwrap();

        let magic = 0x0102_0304_0506_0708_u64.cast_signed();
        a.ok_i64(inst_a, "store64", &[(2 * PAGE + 64) as i64, magic]);
        assert_eq!(b.ok_i64(inst_b, "load64", &[(6 * PAGE + 64) as i64]), magic);

        a.ok_i64(inst_a, "fill", &[(3 * PAGE) as i64, 0x5A, 512]);
        assert_eq!(
            b.ok_i64(inst_b, "load64", &[(7 * PAGE + 256) as i64]),
            0x5A5A_5A5A_5A5A_5A5A_u64.cast_signed()
        );
        b.ok_i64(inst_b, "copy", &[PAGE as i64, (7 * PAGE) as i64, 512]);
        assert_eq!(
            b.ok_i64(inst_b, "load64", &[(PAGE + 8) as i64]),
            0x5A5A_5A5A_5A5A_5A5A_u64.cast_signed()
        );

        // Unmapping in B leaves A's view intact.
        res_b.unmap_shared(6 * PAGE, 2 * PAGE).unwrap();
        assert_eq!(res_b.page_state(6 * PAGE).ok(), Some(PageState::Reserved));
        assert_eq!(a.ok_i64(inst_a, "load64", &[(2 * PAGE + 64) as i64]), magic);
    }

    #[test]
    fn parallel_wasm_atomics_across_two_stores_on_aliased_pages_lose_no_updates() {
        const ITERS: i64 = 50_000;
        let registry = Arc::new(ReservationRegistry::new());
        let eng = engine();
        let module = engine_rig::module(&eng, &build_wasm_module());
        let shm = Arc::new(SharedObject::new(PAGE).unwrap());
        let barrier = Arc::new(Barrier::new(2));

        let handles: Vec<_> = [(2 * PAGE) as i64, (9 * PAGE) as i64]
            .into_iter()
            .map(|guest_base| {
                let (eng, module) = (eng.clone(), module.clone());
                let (registry, shm, barrier) =
                    (Arc::clone(&registry), Arc::clone(&shm), Arc::clone(&barrier));
                std::thread::spawn(move || {
                    let (mut proc, res, inst) = spawn_proc(&eng, &module, &registry);
                    res.map_shared(guest_base as usize, PAGE, &shm, 0, Access::ReadWrite)
                        .unwrap();
                    barrier.wait();
                    proc.ok_i64(inst, "atomic_add64_loop", &[guest_base + 64, ITERS]);
                    proc.ok_i64(inst, "cas_inc32_loop", &[guest_base + 128, ITERS]);
                    barrier.wait();
                    let sum64 = proc.ok_i64(inst, "load64", &[guest_base + 64]);
                    let sum32 = proc.ok_i64(inst, "load64", &[guest_base + 128]);
                    (sum64, sum32)
                })
            })
            .collect();

        for h in handles {
            let (sum64, sum32) = h.join().unwrap_or_else(|_| panic!("worker panicked"));
            assert_eq!(sum64, 2 * ITERS, "i64.atomic.rmw.add lost updates");
            assert_eq!(sum32, 2 * ITERS, "i32.atomic.rmw.cmpxchg lost updates");
        }
        assert_eq!(registry.live_count(), 0);
        assert_eq!(shm.mapped_bytes(), 0);
    }

    /// M6-02: `hostmem`'s race-tolerant copies and atomic word operations on one process's
    /// `Reservation` interoperate concurrently with compiled Wasm `0xFE` atomics and stores in a
    /// second process's `Store` over the same `SharedObject`, with zero lost updates or word
    /// tearing.
    #[test]
    fn hostmem_copies_and_atomics_interoperate_with_compiled_wasm_on_aliased_pages() {
        const ITERS: u64 = 25_000;
        let registry = Arc::new(ReservationRegistry::new());
        let eng = engine();
        let module = engine_rig::module(&eng, &build_wasm_module());
        let shm = Arc::new(SharedObject::new(PAGE).unwrap());
        let barrier = Arc::new(Barrier::new(2));

        // Worker 1: compiled Wasm in Store A mapped at `2 * PAGE`.
        let wasm_worker = {
            let (eng, module) = (eng.clone(), module.clone());
            let (registry, shm, barrier) =
                (Arc::clone(&registry), Arc::clone(&shm), Arc::clone(&barrier));
            std::thread::spawn(move || {
                let (mut proc, res, inst) = spawn_proc(&eng, &module, &registry);
                let base = (2 * PAGE) as i64;
                res.map_shared(2 * PAGE, PAGE, &shm, 0, Access::ReadWrite).unwrap();
                barrier.wait();
                proc.ok_i64(inst, "atomic_add64_loop", &[base + 64, ITERS as i64]);
                proc.ok_i64(inst, "cas_inc32_loop", &[base + 128, ITERS as i64]);
                for i in 0..1_000_u64 {
                    let pat = if i % 2 == 0 {
                        0x1111_1111_1111_1111_u64.cast_signed()
                    } else {
                        0xEEEE_EEEE_EEEE_EEEE_u64.cast_signed()
                    };
                    proc.ok_i64(inst, "store64", &[base + 192, pat]);
                    proc.ok_i64(inst, "fill", &[base + 256, (i & 0xFF) as i64, 97]);
                }
                barrier.wait();
            })
        };

        // Worker 2: host-side `Reservation` copies & atomics in Store B mapped at `9 * PAGE`.
        let host_worker = {
            let (eng, module) = (eng.clone(), module.clone());
            let (registry, shm, barrier) =
                (Arc::clone(&registry), Arc::clone(&shm), Arc::clone(&barrier));
            std::thread::spawn(move || {
                let (proc, res, _inst) = spawn_proc(&eng, &module, &registry);
                let base = 9 * PAGE;
                res.map_shared(base, PAGE, &shm, 0, Access::ReadWrite).unwrap();
                let pat_a = 0x1111_1111_1111_1111_u64.to_le_bytes();
                let pat_b = 0xEEEE_EEEE_EEEE_EEEE_u64.to_le_bytes();
                let mut word = [0_u8; 8];
                let mut blob = [0_u8; 97];
                // Initialize `+192` before starting so every observed 8-byte load is one of the two patterns.
                res.write_from(base + 192, &pat_a).unwrap();
                barrier.wait();
                for i in 0..ITERS {
                    let mut cur64 = res.atomic_load_u64(base + 64).unwrap();
                    loop {
                        match res.atomic_cmpxchg_u64(base + 64, cur64, cur64 + 1).unwrap() {
                            Ok(_) => break,
                            Err(actual) => cur64 = actual,
                        }
                    }
                    let mut cur32 = res.atomic_load_u32(base + 128).unwrap();
                    loop {
                        match res.atomic_cmpxchg_u32(base + 128, cur32, cur32 + 1).unwrap() {
                            Ok(_) => break,
                            Err(actual) => cur32 = actual,
                        }
                    }
                    if i % 8 == 0 {
                        let chosen = if (i / 8) % 2 == 0 { &pat_a } else { &pat_b };
                        res.write_from(base + 192, chosen).unwrap();
                        res.read_into(base + 192, &mut word).unwrap();
                        assert!(
                            word == pat_a || word == pat_b,
                            "torn 8-byte aligned load against Wasm store64: {word:x?}"
                        );
                        res.read_into(base + 256, &mut blob).unwrap();
                        let _ = res.is_zero(base + 256, 97).unwrap();
                    }
                }
                barrier.wait();
                let final64 = res.atomic_load_u64(base + 64).unwrap();
                let final32 = res.atomic_load_u32(base + 128).unwrap();
                drop((res, proc));
                (final64, final32)
            })
        };

        wasm_worker.join().unwrap_or_else(|_| panic!("wasm_worker panicked"));
        let (final64, final32) =
            host_worker.join().unwrap_or_else(|_| panic!("host_worker panicked"));
        assert_eq!(final64, 2 * ITERS, "hostmem <-> Wasm u64 atomics lost updates");
        assert_eq!(final32, (2 * ITERS) as u32, "hostmem <-> Wasm u32 atomics lost updates");
        assert_eq!(registry.live_count(), 0);
        assert_eq!(shm.mapped_bytes(), 0);
    }
}
