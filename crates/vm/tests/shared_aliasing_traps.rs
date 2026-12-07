//! Protection and unmap fault tests on shared-object mappings across two process memories
//! (`docs/arch.md` §6.2, §11.1, §11.4; `docs/arch-plan.md` M6-01).
//!
//! Separated from `shared_aliasing_wasm.rs` so hardware `SIGSEGV` -> `siglongjmp` traps run in the
//! main `kernel` CI job (alongside `protected_pages.rs`) while `shared_aliasing_wasm.rs` runs
//! under LLVM ThreadSanitizer.

#![allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::arithmetic_side_effects
)]

#[cfg(unix)]
mod unix_tests {
    use std::sync::Arc;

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

    fn build_trap_module() -> Vec<u8> {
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

        let funcs: Vec<(u8, &str, Vec<u8>)> = vec![
            (0, "load64", vec![0x20, 0x00, 0x29, 0x03, 0x00]),
            (1, "store64", vec![0x20, 0x00, 0x20, 0x01, 0x37, 0x03, 0x00]),
            (
                1,
                "atomic_add64",
                vec![0x20, 0x00, 0x20, 0x01, 0xfe, 0x1f, 0x03, 0x00, 0x1a],
            ),
            (
                2,
                "fill",
                vec![0x20, 0x00, 0x20, 0x01, 0xa7, 0x20, 0x02, 0xfc, 0x0b, 0x00],
            ),
            (
                2,
                "copy",
                vec![0x20, 0x00, 0x20, 0x01, 0x20, 0x02, 0xfc, 0x0a, 0x00, 0x00],
            ),
            // Inlined constant-length 32-byte `memory.copy`: `(dst, src) -> ()`.
            (
                1,
                "copy32",
                vec![0x20, 0x00, 0x20, 0x01, 0x42, 0x20, 0xfc, 0x0a, 0x00, 0x00],
            ),
        ];

        let type_indices: Vec<Vec<u8>> = funcs.iter().map(|f| vec![f.0]).collect();
        section(&mut wasm, 3, &vector(&type_indices));

        let exports: Vec<Vec<u8>> = (0_u64..)
            .zip(&funcs)
            .map(|(idx, (_, name, _))| {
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
            .map(|(_, _, body)| {
                let mut b = Vec::new();
                uleb(&mut b, (body.len() + 2) as u64);
                b.push(0x00);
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
    fn wasm_traps_on_read_only_no_access_and_unmapped_shared_pages_without_harming_peer() {
        let creator = Arc::new(HostMemoryCreator::kernel_managed());
        let eng = engine(&creator);
        let module = Module::new(&eng, build_trap_module()).unwrap_or_else(|e| panic!("mod: {e:?}"));

        let (mut store_a, mem_a, inst_a) = spawn_proc(&eng, &module);
        let (mut store_b, mem_b, inst_b) = spawn_proc(&eng, &module);
        let res_a = creator.registry().lookup(mem_a.data_ptr(&store_a)).unwrap();
        let res_b = creator.registry().lookup(mem_b.data_ptr(&store_b)).unwrap();

        res_b.commit(PAGE, PAGE, Access::ReadWrite).unwrap();
        let shm = SharedObject::new(2 * PAGE).unwrap();
        res_a.map_shared(2 * PAGE, 2 * PAGE, &shm, 0, Access::ReadWrite).unwrap();
        res_b.map_shared(6 * PAGE, 2 * PAGE, &shm, 0, Access::Read).unwrap();

        let load_a = inst_a.get_typed_func::<i64, i64>(&mut store_a, "load64").unwrap();
        let store_a_fn = inst_a.get_typed_func::<(i64, i64), ()>(&mut store_a, "store64").unwrap();

        let load_b = inst_b.get_typed_func::<i64, i64>(&mut store_b, "load64").unwrap();
        let store_b_fn = inst_b.get_typed_func::<(i64, i64), ()>(&mut store_b, "store64").unwrap();
        let add_b = inst_b.get_typed_func::<(i64, i64), ()>(&mut store_b, "atomic_add64").unwrap();
        let fill_b = inst_b.get_typed_func::<(i64, i64, i64), ()>(&mut store_b, "fill").unwrap();
        let copy_b = inst_b.get_typed_func::<(i64, i64, i64), ()>(&mut store_b, "copy").unwrap();
        let copy32_b = inst_b.get_typed_func::<(i64, i64), ()>(&mut store_b, "copy32").unwrap();

        let magic = 0x0102_0304_0506_0708_u64.cast_signed();
        store_a_fn.call(&mut store_a, ((2 * PAGE + 64) as i64, magic)).unwrap();
        assert_eq!(load_b.call(&mut store_b, (6 * PAGE + 64) as i64).unwrap(), magic);

        // Read-only alias traps on scalar, atomic, inlined copy, and host-call fill/copy writes.
        assert_oob(store_b_fn.call(&mut store_b, ((6 * PAGE + 64) as i64, 99)));
        assert_oob(add_b.call(&mut store_b, ((6 * PAGE + 64) as i64, 1)));
        assert_oob(copy32_b.call(&mut store_b, ((6 * PAGE) as i64, PAGE as i64)));
        assert_oob(fill_b.call(&mut store_b, ((6 * PAGE) as i64, 0xFF, 512)));
        assert_oob(copy_b.call(&mut store_b, ((6 * PAGE) as i64, PAGE as i64, 512)));
        assert_eq!(load_a.call(&mut store_a, (2 * PAGE + 64) as i64).unwrap(), magic);

        // Protecting to `Access::None` and unmapping trap on reads as well.
        res_b.protect(6 * PAGE, 2 * PAGE, Access::None).unwrap();
        assert_oob(load_b.call(&mut store_b, (6 * PAGE + 64) as i64));
        assert_oob(copy32_b.call(&mut store_b, (PAGE as i64, (6 * PAGE) as i64)));

        res_b.unmap_shared(6 * PAGE, 2 * PAGE).unwrap();
        assert_eq!(res_b.page_state(6 * PAGE).ok(), Some(PageState::Reserved));
        assert_oob(load_b.call(&mut store_b, (6 * PAGE + 64) as i64));
        assert_oob(copy_b.call(&mut store_b, (PAGE as i64, (6 * PAGE) as i64, 512)));
        assert_eq!(load_a.call(&mut store_a, (2 * PAGE + 64) as i64).unwrap(), magic);
    }
}
