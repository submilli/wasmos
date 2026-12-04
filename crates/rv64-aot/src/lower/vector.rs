//! Vector instructions and the vector CSRs (`docs/abi.md` §16.9).
//!
//! The vector registers are not globals: a thread's are 544 bytes of its memory, in the layout
//! of `wasmos_rv64::vector::Vregs`, at the address in `rv64.vstate`. The first vector
//! instruction of a thread maps a page for them, with `vtype.vill` set, as Linux gives a
//! thread its vector state on first use. Every vector instruction is then a call of the
//! imported `submilli.__rv64_vector`, which runs it on the vector unit the interpreter has:
//! the two cannot differ.
//!
//! Nothing here reads or writes the register file. The import takes the scalar registers the
//! instruction reads as arguments and returns the one it writes; a fault in it ends the
//! process.

use cranelift_codegen::ir::condcodes::IntCC;
use cranelift_codegen::ir::types::{F64, I32, I64};
use cranelift_codegen::ir::{InstBuilder, MemFlagsData, Value};
use wasmos_rv64::vector::{Vregs, VILL};
use wasmtime_environ::WasmResult;

use super::glue::{call_import, store};
use super::{Layout, Lower};
use crate::decode::{fbit, xbit, Inst, Op};
use crate::envelope::PAGE;

const PROT_READ_WRITE: u64 = 3;
const MAP_PRIVATE_ANONYMOUS: u64 = 0x22;
/// The lowest value of a failed system call, read as unsigned: `-4095`.
const FIRST_ERROR: i64 = -4095;
const VTYPE: u32 = Vregs::VTYPE_OFFSET as u32;
const _: () = assert!(Vregs::STATE_BYTES as u64 <= PAGE);

impl Lower<'_, '_, '_, '_> {
    /// `vset*`, an arithmetic instruction, a load or a store.
    pub(super) fn vector(&mut self, inst: &Inst) -> WasmResult<()> {
        let (uses, _) = inst.uses_defs();
        let zero = self.iconst(0);
        let x1 = if uses & xbit(inst.rs1) != 0 { self.x(inst.rs1) } else { zero };
        let x2 = if uses & xbit(inst.rs2) != 0 { self.x(inst.rs2) } else { zero };
        let f1 = if uses & fbit(inst.rs1) != 0 {
            let f = self.f(inst.rs1);
            self.cx.builder.ins().bitcast(I64, MemFlagsData::new(), f)
        } else {
            zero
        };
        let out = self.call_vector(inst.imm as u32, x1, x2, f1)?;
        match inst.op {
            Op::VtoF => {
                let bits = self.cx.builder.ins().bitcast(F64, MemFlagsData::new(), out);
                self.set_f(inst.rd, bits);
            }
            Op::Vsetvli | Op::Vsetivli | Op::Vsetvl | Op::VtoX => self.set_x(inst.rd, out),
            _ => {}
        }
        Ok(())
    }

    /// A `csrr*` of a vector CSR: the import runs the instruction itself, rebuilt from its
    /// fields, with the source operand (the immediate of the `i` forms) in `x1`.
    pub(super) fn vector_csr(&mut self, inst: &Inst) -> WasmResult<()> {
        let (funct3, immediate) = match inst.op {
            Op::Csrrw => (1, false),
            Op::Csrrs => (2, false),
            Op::Csrrc => (3, false),
            Op::Csrrwi => (5, true),
            Op::Csrrsi => (6, true),
            _ => (7, true),
        };
        let word = ((inst.imm as u32 & 0xfff) << 20)
            | (u32::from(inst.rs1 & 31) << 15)
            | (funct3 << 12)
            | (u32::from(inst.rd & 31) << 7)
            | 0x73;
        let source = if immediate { self.iconst(u64::from(inst.rs1)) } else { self.x(inst.rs1) };
        let zero = self.iconst(0);
        let out = self.call_vector(word, source, zero, zero)?;
        self.set_x(inst.rd, out);
        Ok(())
    }

    fn call_vector(&mut self, word: u32, x1: Value, x2: Value, f1: Value) -> WasmResult<Value> {
        let state = self.vector_state()?;
        let word = self.cx.builder.ins().iconst(I32, i64::from(word as i32));
        let results = self.cx.call(self.layout.vector_func, &[state, word, x1, x2, f1])?;
        match results.and_then(|results| results.first().copied()) {
            Some(out) => Ok(out),
            None => Ok(self.resume_after_trap()),
        }
    }

    /// The address of the thread's vector state, mapped on first use. A thread that cannot
    /// have it ends with `SIGILL`, as on Linux.
    fn vector_state(&mut self) -> WasmResult<Value> {
        let current = self.cx.global_get(Layout::VSTATE)?;
        let ready = self.cx.builder.create_block();
        let state = self.cx.builder.append_block_param(ready, I64);
        let allocate = self.cx.builder.create_block();
        self.cx.builder.set_cold_block(allocate);
        self.cx.builder.ins().brif(current, ready, &[current.into()], allocate, &[]);

        self.cx.builder.switch_to_block(allocate);
        let Some(mmap) = self.layout.threads.mmap else {
            self.cx.trap_unreachable();
            self.cx.builder.switch_to_block(ready);
            return Ok(state);
        };
        let zero = self.iconst(0);
        let page = self.iconst(PAGE);
        let prot = self.iconst(PROT_READ_WRITE);
        let flags = self.iconst(MAP_PRIVATE_ANONYMOUS);
        let no_fd = self.iconst(u64::MAX);
        if let Some(page) = call_import(self.cx, mmap, &[zero, page, prot, flags, no_fd, zero])? {
            let failed = self.cx.builder.ins().icmp_imm_s(IntCC::UnsignedGreaterThanOrEqual, page, FIRST_ERROR);
            let mapped = self.cx.builder.create_block();
            let refused = self.cx.builder.create_block();
            self.cx.builder.set_cold_block(refused);
            self.cx.builder.ins().brif(failed, refused, &[], mapped, &[]);
            self.cx.builder.switch_to_block(refused);
            self.cx.trap_unreachable();
            self.cx.builder.switch_to_block(mapped);
            let vill = self.iconst(VILL);
            store(self.cx, page, VTYPE, vill);
            self.cx.global_set(Layout::VSTATE, page)?;
            self.cx.builder.ins().jump(ready, &[page.into()]);
        }
        self.cx.builder.switch_to_block(ready);
        Ok(state)
    }

    /// After a call that was lowered to a trap: a fresh, unreachable block to go on in.
    fn resume_after_trap(&mut self) -> Value {
        let dead = self.cx.builder.create_block();
        self.cx.builder.switch_to_block(dead);
        self.iconst(0)
    }
}
