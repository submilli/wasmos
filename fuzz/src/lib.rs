//! Fuzz harnesses for `wasmos-aarch64` (`docs/arch.md` §8.15), in [`a64`]:
//! - [`fuzz_a64_decode`]: every word decodes, and the decoder and the SIMD unit agree.
//! - [`fuzz_a64_execute`]: what an instruction changes is what the decoder says it writes, a
//!   fault changes nothing, and `step` is `run` of one instruction.
//! - [`fuzz_a64_run_vs_cached`] ([`a64_cached`]): `run`, `run_cached` and `run_profiled` do
//!   the same, on generated programs that rewrite themselves, with the code and its
//!   protection changed from outside (`docs/arch.md` §8.16).
//!
//! And one for the Wasm engine (`docs/wasm-engine.md` §9.2), in [`wasm_diff`]:
//! - [`fuzz_wasm_diff`]: a generated module of what the engine has (WebAssembly 1.0,
//!   `memory64`, tail calls, the atomic instructions) does the same in
//!   `wasmos-wasm-engine` and in upstream Wasmtime.

#![forbid(unsafe_code)]

mod a64;
mod a64_cached;
mod wasm_diff;

pub use a64::{fuzz_a64_decode, fuzz_a64_execute};
pub use a64_cached::fuzz_a64_run_vs_cached;
pub use wasm_diff::{compare_wasm_engines, fuzz_wasm_diff, Compared};

/// Aborts immediately with `msg` if `ok` is false so both `libFuzzer` and `cargo test` fail
/// cleanly without relying on `panic!` or `unwrap`.
#[inline]
pub(crate) fn check(ok: bool, msg: &str) {
    if !ok {
        eprintln!("fuzz invariant failed: {msg}");
        std::process::abort();
    }
}

/// Deterministic reader over fuzzer input bytes with SplitMix64 fallback once input runs out.
pub(crate) struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
    state: u64,
}

impl<'a> Cursor<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        for &b in bytes.iter().take(32) {
            seed = seed.rotate_left(7) ^ u64::from(b).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        }
        Self { bytes, pos: 0, state: seed }
    }

    pub(crate) fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn fallback_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub(crate) fn u8(&mut self) -> u8 {
        if let Some(&b) = self.bytes.get(self.pos) {
            self.pos = self.pos.saturating_add(1);
            b
        } else {
            self.fallback_u64() as u8
        }
    }

    pub(crate) fn u16(&mut self) -> u16 {
        u16::from_le_bytes([self.u8(), self.u8()])
    }

    pub(crate) fn u32(&mut self) -> u32 {
        u32::from_le_bytes([self.u8(), self.u8(), self.u8(), self.u8()])
    }

    pub(crate) fn u64(&mut self) -> u64 {
        let mut buf = [0_u8; 8];
        for slot in &mut buf {
            *slot = self.u8();
        }
        u64::from_le_bytes(buf)
    }

    pub(crate) fn fill(&mut self, out: &mut [u8]) {
        let avail = self.remaining().min(out.len());
        let end = self.pos.saturating_add(avail);
        if let (Some(src), Some(dst)) = (self.bytes.get(self.pos..end), out.get_mut(..avail)) {
            dst.copy_from_slice(src);
            self.pos = end;
        }
        if let Some(rest) = out.get_mut(avail..) {
            for chunk in rest.chunks_mut(8) {
                let bytes = self.fallback_u64().to_le_bytes();
                if let Some(src) = bytes.get(..chunk.len()) {
                    chunk.copy_from_slice(src);
                }
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use super::{fuzz_a64_decode, fuzz_a64_execute, fuzz_a64_run_vs_cached, Cursor};

    fn make_input(seed: u64, len: usize) -> Vec<u8> {
        let seed_bytes = seed.to_le_bytes();
        let mut cur = Cursor::new(&seed_bytes);
        let mut out = vec![0_u8; len];
        cur.fill(&mut out);
        out
    }

    #[test]
    fn a64_run_cached_and_run_profiled_match_run_on_self_modifying_programs() {
        fuzz_a64_run_vs_cached(&[]);
        for i in 0_u64..4_000 {
            let len = usize::try_from(16_u64.wrapping_add((i.wrapping_mul(71)) & 1023)).unwrap_or(128);
            fuzz_a64_run_vs_cached(&make_input(0xa64c_ac4e_u64.wrapping_add(i), len));
        }
    }

    #[test]
    fn a64_decode_and_execute_hold_their_invariants_on_random_streams() {
        fuzz_a64_decode(&[]);
        fuzz_a64_decode(&[0x1f, 0x20, 0x03, 0xd5]);
        fuzz_a64_execute(&[]);
        for i in 0_u64..3_000 {
            let len = usize::try_from(16_u64.wrapping_add((i.wrapping_mul(61)) & 511)).unwrap_or(128);
            fuzz_a64_decode(&make_input(0xa64d_ec0d_u64.wrapping_add(i), len));
            fuzz_a64_execute(&make_input(0xa64e_8ec0_u64.wrapping_add(i), len));
        }
    }
}
