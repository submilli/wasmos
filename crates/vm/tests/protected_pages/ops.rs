//! One function per instruction that touches memory, each taking the address to touch.

use wasmos_wasm_engine::TrapCode;

use super::encode::{i32c, i64c, local};
use super::{PAGE, SCRATCH};

#[derive(Clone, Copy, Debug)]
pub(crate) enum Effect {
    Read,
    Write,
    /// Looks at its address first, as a load of its width there would, and then succeeds.
    Probe,
    /// Looks at its address first, as a load would, then traps for a reason of its own.
    Traps(TrapCode),
}

#[derive(Clone, Copy)]
pub(crate) enum Ty {
    I32,
    I64,
    F32,
    F64,
    V128,
}

/// A constant of `ty`. Atomic compare-exchange passes `zero` as the expected value: the pages
/// hold zeros, so the exchange happens and the page is written on every architecture.
pub(crate) fn konst(ty: Ty, zero: bool) -> Vec<u8> {
    let small = if zero { 0x00 } else { 0x2a };
    match ty {
        Ty::I32 => vec![0x41, small],
        Ty::I64 => vec![0x42, small],
        Ty::F32 => vec![0x43, 0, 0, 0x80, 0x3f],
        Ty::F64 => vec![0x44, 0, 0, 0, 0, 0, 0, 0xf0, 0x3f],
        Ty::V128 => [&[0xfd, 0x0c][..], &[0x11; 16]].concat(),
    }
}

pub(crate) const DROP: u8 = 0x1a;
pub(crate) const DATA_LEN: u32 = 256;
/// Lengths of the constant-length copies: around every chunk width of the inline expansion, its
/// 128-byte limit, and beyond it, where the copy is a host call.
pub(crate) const CONST_LENS: [u64; 12] = [1, 2, 3, 8, 15, 16, 17, 31, 64, 128, 129, 4096];

pub(crate) fn single_address_ops() -> Vec<(String, Vec<u8>, Effect)> {
    let mut ops: Vec<(String, Vec<u8>, Effect)> = Vec::new();
    let mut add = |name: String, parts: &[&[u8]], effect: Effect| {
        ops.push((name, [&local(0)[..], &parts.concat()].concat(), effect));
    };

    // Plain loads and stores. An alignment hint of 0 is valid for every width.
    let loads = [
        "i32.load", "i64.load", "f32.load", "f64.load", "i32.load8_s", "i32.load8_u",
        "i32.load16_s", "i32.load16_u", "i64.load8_s", "i64.load8_u", "i64.load16_s",
        "i64.load16_u", "i64.load32_s", "i64.load32_u",
    ];
    for (opcode, name) in (0x28_u8..).zip(loads) {
        add(name.to_string(), &[&[opcode, 0, 0, DROP]], Effect::Read);
    }
    let stores = [
        ("i32.store", Ty::I32), ("i64.store", Ty::I64), ("f32.store", Ty::F32),
        ("f64.store", Ty::F64), ("i32.store8", Ty::I32), ("i32.store16", Ty::I32),
        ("i64.store8", Ty::I64), ("i64.store16", Ty::I64), ("i64.store32", Ty::I64),
    ];
    for (opcode, (name, ty)) in (0x36_u8..).zip(stores) {
        add(name.to_string(), &[&konst(ty, false), &[opcode, 0, 0]], Effect::Write);
    }
    // The same through a static offset: the page is reached by the immediate, not the operand.
    let back = [&i64c(PAGE)[..], &[0x7d]].concat();
    let offset = [&[0x80, 0x80, 0x04][..]].concat(); // uleb(PAGE)
    add("i64.load offset".to_string(), &[&back, &[0x29, 0], &offset, &[DROP]], Effect::Read);
    add("i64.store offset".to_string(), &[&back, &konst(Ty::I64, false), &[0x37, 0], &offset], Effect::Write);

    // SIMD.
    let simd_loads = [
        "v128.load", "v128.load8x8_s", "v128.load8x8_u", "v128.load16x4_s", "v128.load16x4_u",
        "v128.load32x2_s", "v128.load32x2_u", "v128.load8_splat", "v128.load16_splat",
        "v128.load32_splat", "v128.load64_splat",
    ];
    for (sub, name) in (0x00_u8..).zip(simd_loads) {
        add(name.to_string(), &[&[0xfd, sub, 0, 0, DROP]], Effect::Read);
    }
    for (sub, name) in [(0x5c_u8, "v128.load32_zero"), (0x5d, "v128.load64_zero")] {
        add(name.to_string(), &[&[0xfd, sub, 0, 0, DROP]], Effect::Read);
    }
    let v128 = konst(Ty::V128, false);
    add("v128.store".to_string(), &[&v128, &[0xfd, 0x0b, 0, 0]], Effect::Write);
    for (sub, bits) in (0x54_u8..).zip([8, 16, 32, 64]) {
        add(format!("v128.load{bits}_lane"), &[&v128, &[0xfd, sub, 0, 0, 0, DROP]], Effect::Read);
    }
    for (sub, bits) in (0x58_u8..).zip([8, 16, 32, 64]) {
        add(format!("v128.store{bits}_lane"), &[&v128, &[0xfd, sub, 0, 0, 0]], Effect::Write);
    }

    // Atomics. Each family has the same seven widths, and the alignment must be the natural one.
    let widths = [
        ("i32", Ty::I32, 2_u8), ("i64", Ty::I64, 3), ("i32.8", Ty::I32, 0), ("i32.16", Ty::I32, 1),
        ("i64.8", Ty::I64, 0), ("i64.16", Ty::I64, 1), ("i64.32", Ty::I64, 2),
    ];
    for (i, (width, ty, align)) in (0_u8..).zip(widths) {
        let value = konst(ty, false);
        add(format!("{width} atomic.load"), &[&[0xfe, 0x10 + i, align, 0, DROP]], Effect::Read);
        add(format!("{width} atomic.store"), &[&value, &[0xfe, 0x17 + i, align, 0]], Effect::Write);
        for (base, rmw) in [(0x1e, "add"), (0x25, "sub"), (0x2c, "and"), (0x33, "or"), (0x3a, "xor"), (0x41, "xchg")] {
            add(format!("{width} atomic.rmw.{rmw}"), &[&value, &[0xfe, base + i, align, 0, DROP]], Effect::Write);
        }
        add(
            format!("{width} atomic.rmw.cmpxchg"),
            &[&konst(ty, true), &value, &[0xfe, 0x48 + i, align, 0, DROP]],
            Effect::Write,
        );
    }
    // On a memory that is not shared these wake nobody and cannot wait, but each looks at
    // its address first, as an access of 4 or 8 bytes there would (`docs/wasm-engine.md` §3.4).
    add("memory.atomic.notify".to_string(), &[&i32c(1), &[0xfe, 0x00, 2, 0, DROP]], Effect::Probe);
    let wait = Effect::Traps(TrapCode::ExpectedSharedMemory);
    add("memory.atomic.wait32".to_string(), &[&i32c(0), &i64c(0), &[0xfe, 0x01, 2, 0, DROP]], wait);
    add("memory.atomic.wait64".to_string(), &[&i64c(0), &i64c(0), &[0xfe, 0x02, 3, 0, DROP]], wait);

    // Bulk memory, the whole range inside the page. Copies run from and to scratch space.
    let scratch = i64c(SCRATCH);
    for len in CONST_LENS {
        let n = i64c(len);
        ops.push((
            format!("memory.copy from, {len} bytes"),
            [&scratch[..], &local(0), &n, &[0xfc, 0x0a, 0, 0]].concat(),
            Effect::Read,
        ));
        ops.push((
            format!("memory.copy to, {len} bytes"),
            [&local(0)[..], &scratch, &n, &[0xfc, 0x0a, 0, 0]].concat(),
            Effect::Write,
        ));
        ops.push((
            format!("memory.fill, {len} bytes"),
            [&local(0)[..], &i32c(0x55), &n, &[0xfc, 0x0b, 0]].concat(),
            Effect::Write,
        ));
    }
    for len in [1, 16, 100, 128, 129, DATA_LEN] {
        ops.push((
            format!("memory.init, {len} bytes"),
            [&local(0)[..], &i32c(0), &i32c(len), &[0xfc, 0x08, 0, 0]].concat(),
            Effect::Write,
        ));
    }
    ops
}
