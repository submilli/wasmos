//! What the tests of generated AArch64 code share (`docs/abi.md` §12.9): A64 functions
//! written out as instruction words, and a guest that says its code is AArch64, maps it
//! executable and calls it through `submilli.dyncall_<sig>` imports, as a gate would.
//!
//! Everything about the guest that does not depend on the instruction set is what the tests
//! of RV64 code use (`rv64_dyncall`): the page of code, the gate calls, the signal poll.

// Each test binary uses its own part of this.
#![allow(dead_code)]

pub mod asm;
#[path = "../rv64_dyncall/mod.rs"]
pub mod shared;

#[allow(unused_imports)]
pub use shared::{
    CODE, Code, INTERPRETED, RW, RX, STACK_POINTER, TRANSLATED, V, call, dump_counts, forking, map,
    record_stack_pointer, run_wasm, with_signal_poll,
};
use wasmos_abi::linux::{EM_AARCH64, PR_SET_DYNCODE_ARCH};

use crate::support::{Arg, PAGE_SIZE, WasmProg, linux};

/// `prctl(PR_SET_DYNCODE_ARCH, EM_AARCH64)`: what the process generates from here on is
/// AArch64 code.
pub fn generates_aarch64(p: &mut WasmProg) {
    let args = [Arg::I32(PR_SET_DYNCODE_ARCH), Arg::U64(EM_AARCH64), Arg::I64(0), Arg::I64(0), Arg::I64(0)];
    p.sys("SYS_prctl", &args);
    p.drop_top();
}

/// A program that has its AArch64 code mapped at [`CODE`] and calls into it.
pub struct Guest {
    pub p: WasmProg,
}

impl Guest {
    /// The code is written to a writable mapping, which is then made executable.
    pub fn new(code: &Code) -> Self {
        Self::from_prog(WasmProg::new(), code)
    }

    /// [`Self::new`] in a program that already has something: the functions of its table,
    /// whose indices the code was written with.
    pub fn from_prog(p: WasmProg, code: &Code) -> Self {
        Self::in_prog(p, code, RX)
    }

    /// The code in a mapping that ends up with the protection `prot`.
    pub fn with_prot(code: &Code, prot: i32) -> Self {
        Self::in_prog(WasmProg::new(), code, prot)
    }

    fn in_prog(mut p: WasmProg, code: &Code, prot: i32) -> Self {
        generates_aarch64(&mut p);
        map(&mut p, code, prot | linux::PROT_WRITE);
        let mut guest = Self { p };
        if prot & linux::PROT_WRITE == 0 {
            guest.protect(prot);
        }
        guest
    }

    pub fn protect(&mut self, prot: i32) {
        self.p.sys("SYS_mprotect", &[Arg::U64(CODE), Arg::U64(PAGE_SIZE), Arg::I32(prot)]);
        self.p.drop_top();
    }

    /// [`call`] in this guest.
    pub fn call(&mut self, sig: &str, args: &[V], target: u64) {
        call(&mut self.p, sig, args, target);
    }

    pub fn finish(self) -> Vec<u8> {
        self.p.finish()
    }
}
