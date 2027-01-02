//! Protection and unmap fault tests on shared-object mappings across two process memories
//! (`docs/arch.md` §6.2, §11.1, §11.4; `docs/arch-plan.md` M6-01).
//!
//! Separated from `shared_aliasing_wasm.rs` so traps that start as a hardware `SIGSEGV` run in the
//! main `kernel` CI job (alongside `protected_pages.rs`) while `shared_aliasing_wasm.rs` runs
//! under LLVM ThreadSanitizer.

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
    use std::sync::Arc;

    use wasmos_hostmem::{
        Access, HostMemoryProvider, PageState, Reservation, ReservationRegistry, SharedObject,
    };
    use wasmos_wasm_engine::{Engine, Extern, Instance, Module};

    use crate::engine_rig::{self, Proc, assert_oob};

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
    fn wasm_traps_on_read_only_no_access_and_unmapped_shared_pages_without_harming_peer() {
        let registry = Arc::new(ReservationRegistry::new());
        let eng = engine_rig::engine((32 * PAGE) as u64, (4 * PAGE) as u64, false);
        let module = engine_rig::module(&eng, &build_trap_module());

        let (mut a, res_a, inst_a) = spawn_proc(&eng, &module, &registry);
        let (mut b, res_b, inst_b) = spawn_proc(&eng, &module, &registry);

        res_b.commit(PAGE, PAGE, Access::ReadWrite).unwrap();
        let shm = SharedObject::new(2 * PAGE).unwrap();
        res_a.map_shared(2 * PAGE, 2 * PAGE, &shm, 0, Access::ReadWrite).unwrap();
        res_b.map_shared(6 * PAGE, 2 * PAGE, &shm, 0, Access::Read).unwrap();

        let magic = 0x0102_0304_0506_0708_u64.cast_signed();
        a.ok_i64(inst_a, "store64", &[(2 * PAGE + 64) as i64, magic]);
        assert_eq!(b.ok_i64(inst_b, "load64", &[(6 * PAGE + 64) as i64]), magic);

        // Read-only alias traps on scalar, atomic, inlined copy, and host-call fill/copy writes.
        let mut oob_b = |name: &str, args: &[i64]| assert_oob(&b.call_i64(inst_b, name, args), name);
        oob_b("store64", &[(6 * PAGE + 64) as i64, 99]);
        oob_b("atomic_add64", &[(6 * PAGE + 64) as i64, 1]);
        oob_b("copy32", &[(6 * PAGE) as i64, PAGE as i64]);
        oob_b("fill", &[(6 * PAGE) as i64, 0xFF, 512]);
        oob_b("copy", &[(6 * PAGE) as i64, PAGE as i64, 512]);
        assert_eq!(a.ok_i64(inst_a, "load64", &[(2 * PAGE + 64) as i64]), magic);

        // Protecting to `Access::None` and unmapping trap on reads as well.
        res_b.protect(6 * PAGE, 2 * PAGE, Access::None).unwrap();
        oob_b("load64", &[(6 * PAGE + 64) as i64]);
        oob_b("copy32", &[PAGE as i64, (6 * PAGE) as i64]);

        res_b.unmap_shared(6 * PAGE, 2 * PAGE).unwrap();
        assert_eq!(res_b.page_state(6 * PAGE).ok(), Some(PageState::Reserved));
        oob_b("load64", &[(6 * PAGE + 64) as i64]);
        oob_b("copy", &[PAGE as i64, (6 * PAGE) as i64, 512]);
        assert_eq!(a.ok_i64(inst_a, "load64", &[(2 * PAGE + 64) as i64]), magic);
        // The store that trapped still runs code on the page it may write.
        b.ok_i64(inst_b, "store64", &[(PAGE + 8) as i64, 7]);
        assert_eq!(b.ok_i64(inst_b, "load64", &[(PAGE + 8) as i64]), 7);
    }
}
