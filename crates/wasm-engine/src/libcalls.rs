//! The functions compiled code calls where the host has no instruction for an operation
//! (`docs/wasm-engine.md` §5.3): rounding a float, on an x86-64 without SSE4.1.
//!
//! They take the host's C convention and are reached by address, which the publisher of
//! the code writes into it.

use wasmos_wasm_compile::Libcall;

extern "C" fn ceil_f32(x: f32) -> f32 {
    x.ceil()
}

extern "C" fn ceil_f64(x: f64) -> f64 {
    x.ceil()
}

extern "C" fn floor_f32(x: f32) -> f32 {
    x.floor()
}

extern "C" fn floor_f64(x: f64) -> f64 {
    x.floor()
}

extern "C" fn trunc_f32(x: f32) -> f32 {
    x.trunc()
}

extern "C" fn trunc_f64(x: f64) -> f64 {
    x.trunc()
}

extern "C" fn nearest_f32(x: f32) -> f32 {
    x.round_ties_even()
}

extern "C" fn nearest_f64(x: f64) -> f64 {
    x.round_ties_even()
}

/// The address of a libcall.
pub(crate) fn address(libcall: Libcall) -> usize {
    type F32 = extern "C" fn(f32) -> f32;
    type F64 = extern "C" fn(f64) -> f64;
    match libcall {
        Libcall::CeilF32 => ceil_f32 as F32 as usize,
        Libcall::CeilF64 => ceil_f64 as F64 as usize,
        Libcall::FloorF32 => floor_f32 as F32 as usize,
        Libcall::FloorF64 => floor_f64 as F64 as usize,
        Libcall::TruncF32 => trunc_f32 as F32 as usize,
        Libcall::TruncF64 => trunc_f64 as F64 as usize,
        Libcall::NearestF32 => nearest_f32 as F32 as usize,
        Libcall::NearestF64 => nearest_f64 as F64 as usize,
    }
}
