//! Compiled Wasm execution across two process memories aliasing one [`SharedObject`], including
//! scalar loads/stores, fault-safe bulk memory instructions, and parallel cross-Store atomic RMW
//! increments (`docs/arch.md` §11.1, Appendix A `[S1]`; `docs/arch-plan.md` M6-01).

#![allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::arithmetic_side_effects
)]

#[cfg(unix)]
mod unix_tests {
    use std::sync::{Arc, Barrier};

    use wasmos_hostmem::{Access, HostMemoryCreator, PageState, SharedObject};
    use wasmtime::{
        Config, Engine, Extern, Instance, Memory, MemoryCreator, MemoryType, Module, Store, Trap,
    };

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

    /// Encodes a Wasm64 module importing `(memory "env" "memory" i64 PAGES)` and exporting:
    /// - `load64(addr: i64) -> i64`
    /// - `store64(addr: i64, val: i64)`
    /// - `fill(dst: i64, byte: i64, len: i64)`
    /// - `copy(dst: i64, src: i64, len: i64)`
    /// - `atomic_add64_loop(addr: i64, iters: i64)`
    /// - `cas_inc32_loop(addr: i64, iters: i64)`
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
            // load64(addr) -> i64.load
            (0, "load64", vec![0x00], vec![0x20, 0x00, 0x29, 0x03, 0x00]),
            // store64(addr, val)
            (
                1,
                "store64",
                vec![0x00],
                vec![0x20, 0x00, 0x20, 0x01, 0x37, 0x03, 0x00],
            ),
            // fill(dst, byte, len)
            (
                2,
                "fill",
                vec![0x00],
                vec![0x20, 0x00, 0x20, 0x01, 0xa7, 0x20, 0x02, 0xfc, 0x0b, 0x00],
            ),
            // copy(dst, src, len)
            (
                2,
                "copy",
                vec![0x00],
                vec![0x20, 0x00, 0x20, 0x01, 0x20, 0x02, 0xfc, 0x0a, 0x00, 0x00],
            ),
            // atomic_add64_loop(addr, iters):
            //   block $exit { loop $lp {
            //     br_if $exit (i64.eqz (local.get 1))
            //     drop (i64.atomic.rmw.add (local.get 0) (i64.const 1))
            //     local.set 1 (i64.sub (local.get 1) (i64.const 1))
            //     br $lp
            //   }}
            (
                1,
                "atomic_add64_loop",
                vec![0x00],
                vec![
                    0x02, 0x40, // block
                    0x03, 0x40, // loop
                    0x20, 0x01, 0x50, 0x0d, 0x01, // if iters == 0: br $exit
                    0x20, 0x00, 0x42, 0x01, 0xfe, 0x1f, 0x03, 0x00, 0x1a, // drop(atomic.rmw.add(1))
                    0x20, 0x01, 0x42, 0x01, 0x7d, 0x21, 0x01, // iters -= 1
                    0x0c, 0x00, // br $lp
                    0x0b, 0x0b, // end loop, end block
                ],
            ),
            // cas_inc32_loop(addr, iters) with local 2: i32 (`old`):
            //   block $exit { loop $outer {
            //     br_if $exit (i64.eqz (local.get 1))
            //     loop $retry {
            //       local.set 2 (i32.atomic.load (local.get 0))
            //       br_if $retry (i32.ne (i32.atomic.rmw.cmpxchg (local.get 0) (local.get 2)
            //                            (i32.add (local.get 2) (i32.const 1))) (local.get 2))
            //     }
            //     local.set 1 (i64.sub (local.get 1) (i64.const 1))
            //     br $outer
            //   }}
            (
                1,
                "cas_inc32_loop",
                vec![0x01, 0x01, 0x7f], // 1 local of type i32 -> local 2
                vec![
                    0x02, 0x40, // block $exit
                    0x03, 0x40, // loop $outer
                    0x20, 0x01, 0x50, 0x0d, 0x01, // br_if $exit (i64.eqz iters)
                    0x03, 0x40, // loop $retry
                    0x20, 0x00, 0xfe, 0x10, 0x02, 0x00, 0x21, 0x02, // old = i32.atomic.load(addr)
                    0x20, 0x00, 0x20, 0x02, 0x20, 0x02, 0x41, 0x01, 0x6a, // addr, old, old + 1
                    0xfe, 0x48, 0x02, 0x00, // i32.atomic.rmw.cmpxchg
                    0x20, 0x02, 0x47, 0x0d, 0x00, // br_if $retry (got != old)
                    0x0b, // end $retry
                    0x20, 0x01, 0x42, 0x01, 0x7d, 0x21, 0x01, // iters -= 1
                    0x0c, 0x00, // br $outer
                    0x0b, 0x0b, // end $outer, end $exit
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

    fn engine(creator: &Arc<HostMemoryCreator>) -> Engine {
        let mut cfg = Config::new();
        cfg.wasm_memory64(true);
        cfg.wasm_bulk_memory(true);
        cfg.wasm_threads(true);
        cfg.memory_reservation((32 * PAGE) as u64);
        cfg.memory_guard_size((4 * PAGE) as u64);
        cfg.memory_may_move(false);
        cfg.with_host_memory(Arc::clone(creator) as Arc<dyn MemoryCreator>);
        Engine::new(&cfg).unwrap_or_else(|e| panic!("engine: {e:?}"))
    }

    fn spawn_proc(engine: &Engine, module: &Module) -> (Store<()>, Memory, Instance) {
        let mut store = Store::new(engine, ());
        let mem = Memory::new(&mut store, MemoryType::new64(PAGES, None))
            .unwrap_or_else(|e| panic!("Memory::new: {e:?}"));
        let inst = Instance::new(&mut store, module, &[Extern::Memory(mem)])
            .unwrap_or_else(|e| panic!("Instance::new: {e:?}"));
        (store, mem, inst)
    }

    fn assert_oob<T: std::fmt::Debug>(res: wasmtime::Result<T>) {
        let err = res.expect_err("expected MemoryOutOfBounds trap");
        assert_eq!(err.downcast_ref::<Trap>(), Some(&Trap::MemoryOutOfBounds), "{err:?}");
    }

    #[test]
    fn wasm_loads_stores_bulk_ops_and_traps_work_across_aliased_process_memories() {
        let creator = Arc::new(HostMemoryCreator::kernel_managed());
        let eng = engine(&creator);
        let module = Module::new(&eng, build_wasm_module()).unwrap_or_else(|e| panic!("mod: {e:?}"));

        let (mut store_a, mem_a, inst_a) = spawn_proc(&eng, &module);
        let (mut store_b, mem_b, inst_b) = spawn_proc(&eng, &module);
        let res_a = creator.registry().lookup(mem_a.data_ptr(&store_a)).unwrap();
        let res_b = creator.registry().lookup(mem_b.data_ptr(&store_b)).unwrap();

        res_a.commit(PAGE, PAGE, Access::ReadWrite).unwrap();
        res_b.commit(PAGE, PAGE, Access::ReadWrite).unwrap();

        let shm = SharedObject::new(2 * PAGE).unwrap();
        res_a.map_shared(2 * PAGE, 2 * PAGE, &shm, 0, Access::ReadWrite).unwrap();
        res_b.map_shared(6 * PAGE, 2 * PAGE, &shm, 0, Access::Read).unwrap();

        let load_a = inst_a.get_typed_func::<i64, i64>(&mut store_a, "load64").unwrap();
        let store_a_fn = inst_a.get_typed_func::<(i64, i64), ()>(&mut store_a, "store64").unwrap();
        let fill_a = inst_a.get_typed_func::<(i64, i64, i64), ()>(&mut store_a, "fill").unwrap();

        let load_b = inst_b.get_typed_func::<i64, i64>(&mut store_b, "load64").unwrap();
        let store_b_fn = inst_b.get_typed_func::<(i64, i64), ()>(&mut store_b, "store64").unwrap();
        let fill_b = inst_b.get_typed_func::<(i64, i64, i64), ()>(&mut store_b, "fill").unwrap();
        let copy_b = inst_b.get_typed_func::<(i64, i64, i64), ()>(&mut store_b, "copy").unwrap();
        let add_b = inst_b
            .get_typed_func::<(i64, i64), ()>(&mut store_b, "atomic_add64_loop")
            .unwrap();

        // Scalar store + bulk fill in Process A are seen at Process B's distinct guest address.
        let magic = 0x0102_0304_0506_0708_u64.cast_signed();
        store_a_fn.call(&mut store_a, ((2 * PAGE + 64) as i64, magic)).unwrap();
        assert_eq!(load_b.call(&mut store_b, (6 * PAGE + 64) as i64).unwrap(), magic);

        fill_a.call(&mut store_a, ((3 * PAGE) as i64, 0x5A, 512)).unwrap();
        assert_eq!(
            load_b.call(&mut store_b, (7 * PAGE + 256) as i64).unwrap(),
            0x5A5A_5A5A_5A5A_5A5A_u64.cast_signed()
        );
        // Bulk copy out of B's read-only shared page into B's private page succeeds.
        copy_b.call(&mut store_b, (PAGE as i64, (7 * PAGE) as i64, 512)).unwrap();
        assert_eq!(
            load_b.call(&mut store_b, (PAGE + 8) as i64).unwrap(),
            0x5A5A_5A5A_5A5A_5A5A_u64.cast_signed()
        );

        // Writes (scalar, atomic, inlined copy, and host-call fill/copy) in B's read-only alias
        // trap cleanly without altering the shared object or breaking either Store.
        assert_oob(store_b_fn.call(&mut store_b, ((6 * PAGE + 64) as i64, 99)));
        assert_oob(add_b.call(&mut store_b, ((6 * PAGE + 64) as i64, 1)));
        assert_oob(fill_b.call(&mut store_b, ((6 * PAGE) as i64, 0xFF, 512)));
        assert_oob(copy_b.call(&mut store_b, ((6 * PAGE) as i64, PAGE as i64, 32)));
        assert_oob(copy_b.call(&mut store_b, ((6 * PAGE) as i64, PAGE as i64, 512)));
        assert_eq!(load_a.call(&mut store_a, (2 * PAGE + 64) as i64).unwrap(), magic);

        // Unmapping in B traps even on reads while A keeps full access.
        res_b.unmap_shared(6 * PAGE, 2 * PAGE).unwrap();
        assert_eq!(res_b.page_state(6 * PAGE).ok(), Some(PageState::Reserved));
        assert_oob(load_b.call(&mut store_b, (6 * PAGE + 64) as i64));
        assert_oob(copy_b.call(&mut store_b, (PAGE as i64, (6 * PAGE) as i64, 512)));
        assert_eq!(load_a.call(&mut store_a, (2 * PAGE + 64) as i64).unwrap(), magic);
    }

    #[test]
    fn parallel_wasm_atomics_across_two_stores_on_aliased_pages_lose_no_updates() {
        const ITERS: i64 = 50_000;
        let creator = Arc::new(HostMemoryCreator::kernel_managed());
        let eng = engine(&creator);
        let module = Module::new(&eng, build_wasm_module()).unwrap_or_else(|e| panic!("mod: {e:?}"));
        let shm = Arc::new(SharedObject::new(PAGE).unwrap());
        let barrier = Arc::new(Barrier::new(2));

        let handles: Vec<_> = [(2 * PAGE) as i64, (9 * PAGE) as i64]
            .into_iter()
            .map(|guest_base| {
                let (eng, module) = (eng.clone(), module.clone());
                let (creator, shm, barrier) =
                    (Arc::clone(&creator), Arc::clone(&shm), Arc::clone(&barrier));
                std::thread::spawn(move || {
                    let (mut store, mem, inst) = spawn_proc(&eng, &module);
                    let res = creator.registry().lookup(mem.data_ptr(&store)).unwrap();
                    res.map_shared(guest_base as usize, PAGE, &shm, 0, Access::ReadWrite)
                        .unwrap();
                    let add64 = inst
                        .get_typed_func::<(i64, i64), ()>(&mut store, "atomic_add64_loop")
                        .unwrap();
                    let cas32 = inst
                        .get_typed_func::<(i64, i64), ()>(&mut store, "cas_inc32_loop")
                        .unwrap();
                    barrier.wait();
                    add64.call(&mut store, (guest_base + 64, ITERS)).unwrap();
                    cas32.call(&mut store, (guest_base + 128, ITERS)).unwrap();
                    barrier.wait();
                    let load64 = inst.get_typed_func::<i64, i64>(&mut store, "load64").unwrap();
                    let sum64 = load64.call(&mut store, guest_base + 64).unwrap();
                    let sum32 = load64.call(&mut store, guest_base + 128).unwrap();
                    (sum64, sum32)
                })
            })
            .collect();

        for h in handles {
            let (sum64, sum32) = h.join().unwrap_or_else(|_| panic!("worker panicked"));
            assert_eq!(sum64, 2 * ITERS, "i64.atomic.rmw.add lost updates");
            assert_eq!(sum32, 2 * ITERS, "i32.atomic.rmw.cmpxchg lost updates");
        }
        assert_eq!(creator.registry().live_count(), 0);
        assert_eq!(shm.mapped_bytes(), 0);
    }
}
