//! Between the engine and the guest's code.
//!
//! The guest's code keeps the thread's registers in host registers, and compiled code keeps
//! them in the module's globals. A thunk is where they change places:
//!
//! - [`enter`] is a function of the module like any other, `(address) -> address`: it
//!   loads the registers, runs the guest's code from the address, stores them, and returns
//!   the address the code gave back to its caller (a compiled guest function waiting for
//!   its call to return, or unwinding on another address).
//! - [`run`] is the same for the loop at the top of a thread (`__a64_enter`), where no
//!   guest frame waits below it: when the code gives back an address to go on at (a
//!   goroutine switch, `longjmp`, or dropping records when they reach their limit via
//!   `slot::RETURN`), it runs the code from there itself until `UNWOUND` or the engine's
//!   deadline (`Thunk::go_on`).
//! - [`helper`] is what the guest's code calls for something only compiled code does. It
//!   stores the registers, calls the function, and loads them again: whatever the function
//!   did to the thread (a system call, a signal's frame) is what the code goes on with.
//!
//! [`enter`] and [`run`] also make the frame the guest's code runs in (`slot`), and all
//! three keep the host's frame pointer on it, so that the engine walks the stack past the
//! guest's code. While the guest's code runs, `FPCR` holds what the model of floating point
//! assumes (`wasmos_aarch64::fp`): default NaNs and nothing else.

use wasmos_aarch64::decode::sysreg::SysReg;
use wasmos_aarch64::encode::{asm, mov_imm};

use super::buffer::{Blob, Callee, Code, Helper, Label, Trap};
use super::plan::{Home, Regs};
use super::{slot, Host, NULL_PAGES};
use crate::decode::SP;
use crate::lower::{Layout, UNWOUND};

/// Where the engine keeps what the thunks use: offsets in bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vm {
    /// From the context to each global of the register file, by its index in the module. In
    /// a module that imports them (`imported`), from the first of them.
    pub globals: Vec<u32>,
    /// In a module that imports the register file, an object's: from the context to the
    /// address of its first global.
    pub imported: Option<u32>,
    /// In a module of a process of several: where the code directory's definition is
    /// (`far`), and in it, the address of its slots and how many there are.
    pub code_directory: Option<Table>,
    /// From the context to the address of the memory's definition, and from there to the
    /// address of its bytes.
    pub memory: u32,
    pub memory_base: u32,
    /// From the context to the address of the store's part, and to that of the epoch.
    pub store: u32,
    pub epoch: u32,
    /// In the store's part.
    pub deadline: u32,
    pub stack_limit: u32,
}

/// Where a table's definition is, and what it holds where.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Table {
    /// From the context: the definition itself, or with `imported`, its address.
    pub at: u32,
    pub imported: bool,
    pub base: u32,
    pub length: u32,
}

/// `FPCR.DN`.
const DEFAULT_NAN: u16 = 1 << (25 - 16);
/// The engine's convention: the context, the caller's, the arguments; one result.
const VMCTX: u8 = 2;
const CALLER: u8 = 3;
const ARG: u8 = 4;
const ARG2: u8 = 5;
const RESULT: u8 = 2;
/// Free on entry in that convention.
const SCRATCH: [u8; 3] = [9, 10, 11];
const FRAME: u16 = slot::FRAME;
/// What the code's records leave of the host stack above the engine's limit, for what the
/// code calls: a helper, and the compiled code it runs, which may enter the code again.
const RESERVE: u32 = 64 << 10;
/// The least of the host stack the code's records get. With less the stack is used up. With
/// as much, the code makes progress every time it drops its records and starts again here,
/// which it does when they reach their limit.
const HEADROOM: u32 = 16 << 10;

#[path = "thunk_clock.rs"]
mod clock;

#[cfg(test)]
#[path = "thunk_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "thunk_far_tests.rs"]
mod far_tests;

#[cfg(test)]
#[path = "thunk_clock_tests.rs"]
mod clock_tests;

struct Thunk<'a> {
    code: Code,
    regs: &'a Regs,
    vm: &'a Vm,
    /// The addresses of an address space, as a mask, and how many bits they have.
    space: u64,
    bits: u8,
}

impl<'a> Thunk<'a> {
    fn new(regs: &'a Regs, vm: &'a Vm, host: Host) -> Self {
        Self { code: Code::default(), regs, vm, space: host.space(), bits: host.address_bits as u8 }
    }
}

impl Thunk<'_> {
    /// `rt` = the 64 bits at `base + offset`. `base` may be `rt`.
    fn load(&mut self, rt: u8, base: u8, offset: u32) -> Option<()> {
        self.code.emit(asm::ldr(rt, base, small(offset)?));
        Some(())
    }

    fn slot_load(&mut self, rt: u8, slot: u8) {
        self.code.emit(asm::ldur(rt, 29, slot::offset(slot)));
    }

    fn slot_store(&mut self, rt: u8, slot: u8) {
        self.code.emit(asm::stur(rt, 29, slot::offset(slot)));
    }

    /// `x30` = the address of the register file's first global, which the others are
    /// counted from.
    fn globals(&mut self) -> Option<u32> {
        self.slot_load(30, slot::VMCTX);
        self.first_global(30, 30, self.regs.t0)
    }

    /// `rd` = the address of the register file's first global, from the context in `ctx`;
    /// with the offset of that global in `globals`, which the others are counted from.
    /// Uses `scratch`.
    fn first_global(&mut self, rd: u8, ctx: u8, scratch: u8) -> Option<u32> {
        let first = *self.vm.globals.get(Layout::FIRST_DEFINED_GLOBAL as usize)?;
        match self.vm.imported {
            Some(import) => self.load(rd, ctx, import)?,
            None => {
                self.code.emit_all(mov_imm(scratch, u64::from(first)).as_slice());
                self.code.emit(asm::add_reg(rd, ctx, scratch));
            }
        }
        Some(first)
    }

    /// Where the code directory is now, into its slots of the frame (`far`): it grows when
    /// the process maps code, which is only ever in a helper. Uses the code's registers.
    fn code_directory(&mut self) -> Option<()> {
        let Some(table) = self.vm.code_directory else { return Some(()) };
        let (t0, t1) = (self.regs.t0, self.regs.t1);
        self.slot_load(t0, slot::VMCTX);
        if table.imported {
            self.load(t0, t0, table.at)?;
        } else {
            self.code.emit_all(mov_imm(t1, u64::from(table.at)).as_slice());
            self.code.emit(asm::add_reg(t0, t0, t1));
        }
        self.load(t1, t0, table.base)?;
        self.slot_store(t1, slot::CODE_DIRECTORY);
        self.load(t1, t0, table.length)?;
        self.code.emit(asm::sub_imm(t1, t1, 1, false));
        self.slot_store(t1, slot::CODE_DIRECTORY_LAST);
        Some(())
    }

    /// The offset of global `index` from the first, for an access of `bytes`.
    fn global(&self, first: u32, index: u32, bytes: u32) -> Option<u16> {
        let offset = self.vm.globals.get(index as usize)?.checked_sub(first)?;
        (offset.is_multiple_of(bytes)).then_some(small(offset)?)
    }

    /// The thread's registers, from the globals to where the guest's code has them.
    /// Uses `x30`. With `tested = Some((lost_sp, lost_base))`, an out-of-range stack pointer
    /// or [`Home::Base`] register branches there; without, both were tested before.
    /// With `set_fpcr`, sets `FPCR` to `DEFAULT_NAN`; `Helper::Syscall` leaves `FPCR` in
    /// guest mode across its integer-only kernel call and passes `false`.
    fn load_registers(&mut self, tested: Option<(Label, Label)>, set_fpcr: bool) -> Option<()> {
        let (t0, mem) = (self.regs.t0, self.regs.mem);
        // What the engine wants the code to stop at may have moved.
        self.slot_load(t0, slot::VMCTX);
        self.load(t0, t0, self.vm.store)?;
        self.load(t0, t0, self.vm.deadline)?;
        self.slot_store(t0, slot::DEADLINE);
        let first = self.globals()?;
        self.code.emit(asm::ldr(t0, 30, self.global(first, Layout::NZCV, 8)?));
        self.code.emit(asm::msr(SysReg::NZCV, t0));
        for (global, slot) in [(Layout::FPCR, slot::FPCR), (Layout::FPSR, slot::FPSR), (Layout::TPIDR, slot::TPIDR)] {
            self.code.emit(asm::ldr(t0, 30, self.global(first, global, 8)?));
            self.slot_store(t0, slot);
        }
        if set_fpcr {
            self.code.emit(asm::movz(t0, DEFAULT_NAN, 1));
            self.code.emit(asm::msr(SysReg::FPCR, t0));
        }
        for reg in 0..32_u8 {
            self.code.emit(asm::ldr_q(reg, 30, self.global(first, Layout::v_global(reg), 16)?));
        }
        self.slot_load(mem, slot::MEM);
        // Load all plain/frame registers first so that if `Base` or `SP` fails its range
        // check on helper return, every other register is already loaded for `bail`.
        for reg in 0..31_u8 {
            let offset = self.global(first, Layout::x_global(reg), 8)?;
            match self.regs.home(reg) {
                Home::Reg(host) => self.code.emit(asm::ldr(host, 30, offset)),
                Home::Frame(n) => {
                    self.code.emit(asm::ldr(t0, 30, offset));
                    self.slot_store(t0, slot::GUEST.checked_add(n)?);
                }
                Home::Base(_) | Home::Stack(_) => {}
            }
        }
        if let Some((base_reg, host)) = self.regs.base() {
            let offset = self.global(first, Layout::x_global(base_reg), 8)?;
            self.code.emit(asm::ldr(t0, 30, offset));
            if let Some((_, lost_base)) = tested {
                self.code.emit(asm::lsr(self.regs.t1, t0, self.bits));
                self.code.cbz(true, true, self.regs.t1, lost_base);
            }
            self.code.emit(asm::and_imm(host, t0, self.space)?);
            self.code.emit(asm::add_reg(host, mem, host));
        }
        let sp_offset = self.global(first, Layout::x_global(SP), 8)?;
        if let Home::Stack(host) = self.regs.home(SP) {
            // As the code keeps it (`value`): the address of the memory and its
            // null page, plus the stack pointer less the null page, cut to the size
            // of the address space.
            self.code.emit(asm::ldr(t0, 30, sp_offset));
            self.code.emit(asm::sub_imm(t0, t0, NULL_PAGES, true));
            if let Some((lost_sp, _)) = tested {
                self.code.emit(asm::lsr(self.regs.t1, t0, self.bits));
                self.code.cbz(true, true, self.regs.t1, lost_sp);
            }
            self.code.emit(asm::and_imm(host, t0, self.space)?);
            self.code.emit(asm::add_reg(host, mem, host));
            self.code.emit(asm::add_imm(host, host, NULL_PAGES, true));
        }
        Some(())
    }

    /// The other way. Uses `x30` and `t0` (leaving `t1` untouched). With `from_bail`, the
    /// guest stack pointer is taken from `slot::ADDR` and any [`Home::Base`] guest value is
    /// taken from `t1`. With `restore_fpcr`, restores `slot::HOST_FPCR` for the host/engine.
    fn store_registers(&mut self, from_bail: bool, restore_fpcr: bool) -> Option<()> {
        let t0 = self.regs.t0;
        let first = self.globals()?;
        self.code.emit(asm::mrs(t0, SysReg::NZCV));
        self.code.emit(asm::str(t0, 30, self.global(first, Layout::NZCV, 8)?));
        for (global, slot) in [(Layout::FPCR, slot::FPCR), (Layout::FPSR, slot::FPSR), (Layout::TPIDR, slot::TPIDR)] {
            self.slot_load(t0, slot);
            self.code.emit(asm::str(t0, 30, self.global(first, global, 8)?));
        }
        for reg in 0..32_u8 {
            self.code.emit(asm::str_q(reg, 30, self.global(first, Layout::v_global(reg), 16)?));
        }
        for reg in (0..31).chain([SP]) {
            let offset = self.global(first, Layout::x_global(reg), 8)?;
            match self.regs.home(reg) {
                Home::Reg(host) => self.code.emit(asm::str(host, 30, offset)),
                Home::Frame(n) => {
                    self.slot_load(t0, slot::GUEST.checked_add(n)?);
                    self.code.emit(asm::str(t0, 30, offset));
                }
                Home::Stack(host) => {
                    if from_bail {
                        self.slot_load(t0, slot::ADDR);
                    } else {
                        self.code.emit(asm::sub_reg(t0, host, self.regs.mem));
                    }
                    self.code.emit(asm::str(t0, 30, offset));
                }
                Home::Base(host) => {
                    if from_bail {
                        self.code.emit(asm::str(self.regs.t1, 30, offset));
                    } else {
                        self.code.emit(asm::sub_reg(t0, host, self.regs.mem));
                        self.code.emit(asm::str(t0, 30, offset));
                    }
                }
            }
        }
        if restore_fpcr {
            // The host's own code runs next.
            self.slot_load(t0, slot::HOST_FPCR);
            self.code.emit(asm::msr(SysReg::FPCR, t0));
        }
        Some(())
    }

    /// After the code returned the address in `t0` that the program goes on at: goes on
    /// there at `again`, the call of the code, with the registers where they are. That is
    /// what the loop of `__a64_enter` would do, with a store and a load of every register
    /// and two writes of `FPCR` in between (a goroutine switch comes back here every time):
    /// it asks for the preemption check, and then calls this function with the address. So
    /// this returns to it only for what it does more than that: a deadline that has come,
    /// and `UNWOUND`, which ends it. Touches no flag, which are the guest's.
    fn go_on(&mut self, again: Label) -> Option<()> {
        let (t0, t1) = (self.regs.t0, self.regs.t1);
        let out = self.code.label();
        self.code.emit(asm::sub_imm(30, t0, u16::try_from(UNWOUND).ok()?, false));
        self.code.cbz(false, true, 30, out);
        // The check of the code's own (`Emit::poll`), with the deadline as `load_registers`
        // reads it.
        self.slot_load(t1, slot::VMCTX);
        self.load(t1, t1, self.vm.store)?;
        self.load(t1, t1, self.vm.deadline)?;
        self.slot_store(t1, slot::DEADLINE);
        self.slot_load(30, slot::EPOCH);
        self.code.emit(asm::ldr(30, 30, 0));
        self.code.emit(asm::sub_reg(30, 30, t1));
        // Not negative: the deadline has come.
        self.code.tbz(false, 30, 63, out);
        self.code.b(again);
        self.code.bind(out);
        Some(())
    }

    /// The registers the engine's convention has a callee keep, to or from the bottom of
    /// the frame.
    fn callee_saved(&mut self, save: bool) {
        for pair in 0..5_u8 {
            let (first, offset) = (pair.saturating_mul(2).saturating_add(19), i16::from(pair).saturating_mul(16));
            let pair = if save { asm::stp } else { asm::ldp };
            self.code.emit(pair(asm::Index::Offset, first, first.saturating_add(1), asm::SP, offset));
        }
        for pair in 0..4_u8 {
            let (first, offset) = (pair.saturating_mul(2).saturating_add(8), i16::from(pair).saturating_mul(16).saturating_add(80));
            let pair = if save { asm::stp_d } else { asm::ldp_d };
            self.code.emit(pair(asm::Index::Offset, first, first.saturating_add(1), asm::SP, offset));
        }
    }
}

/// An offset an instruction holds.
fn small(offset: u32) -> Option<u16> {
    u16::try_from(offset).ok().filter(|&offset| offset < 0x7ff8)
}

/// `bytes` as an immediate shifted by twelve.
fn pages(bytes: u32) -> Option<u16> {
    u16::try_from(bytes >> 12).ok().filter(|&pages| pages < 0x1000 && bytes.trailing_zeros() >= 12)
}

/// The function compiled guest code calls to run native code from an address and return
/// the address it gives back.
#[must_use]
pub fn enter(regs: &Regs, vm: &Vm, host: Host) -> Option<Blob> {
    entry(regs, vm, host, false)
}

/// The function `__a64_enter` calls at the top of a thread: like [`enter`], except when
/// the code returns an address to go on at, it runs the code from there itself until
/// `UNWOUND` or the engine's deadline (`Thunk::go_on`).
#[must_use]
pub fn run(regs: &Regs, vm: &Vm, host: Host) -> Option<Blob> {
    entry(regs, vm, host, true)
}

fn entry(regs: &Regs, vm: &Vm, host: Host, loop_back: bool) -> Option<Blob> {
    let mut thunk = Thunk::new(regs, vm, host);
    let [limit, store, other] = SCRATCH;
    let (overflow, compiled) = (thunk.code.label(), thunk.code.label());
    // The guest's code has the stack pointer (and any `Home::Base` register) as an address
    // of the memory. With one that is out of range, compiled code runs instead.
    let stack = *vm.globals.get(Layout::x_global(SP) as usize)?;
    let first = thunk.first_global(other, VMCTX, limit)?;
    thunk.code.emit_all(mov_imm(limit, u64::from(stack.checked_sub(first)?)).as_slice());
    thunk.code.emit(asm::add_reg(other, other, limit));
    thunk.load(other, other, 0)?;
    thunk.code.emit(asm::sub_imm(other, other, NULL_PAGES, true));
    thunk.code.emit(asm::lsr(other, other, thunk.bits));
    thunk.code.cbz(true, true, other, compiled);
    if let Some((base_reg, _)) = regs.base() {
        let base = *vm.globals.get(Layout::x_global(base_reg) as usize)?;
        let first = thunk.first_global(other, VMCTX, limit)?;
        thunk.code.emit_all(mov_imm(limit, u64::from(base.checked_sub(first)?)).as_slice());
        thunk.code.emit(asm::add_reg(other, other, limit));
        thunk.load(other, other, 0)?;
        thunk.code.emit(asm::lsr(other, other, thunk.bits));
        thunk.code.cbz(true, true, other, compiled);
    }
    thunk.code.emit(asm::stp(asm::Index::Pre, 29, 30, asm::SP, -16));
    thunk.code.emit(asm::add_imm(29, asm::SP, 0, false));
    thunk.code.emit(asm::sub_imm(asm::SP, asm::SP, FRAME, false));
    thunk.load(store, VMCTX, vm.store)?;
    thunk.load(limit, store, vm.stack_limit)?;
    thunk.code.emit(asm::sub_ext(other, asm::SP, limit, 3, 0));
    thunk.code.emit(asm::sub_imm(other, other, pages(HEADROOM)?, true));
    thunk.code.tbz(true, other, 63, overflow);
    // The code's records go down to `RESERVE` above the engine's limit, or to `HEADROOM`
    // below here if that is higher: when a helper called deep in the stack enters the code.
    let reserved = thunk.code.label();
    thunk.code.emit(asm::sub_imm(other, other, pages(RESERVE)?, true));
    thunk.code.emit(asm::add_imm(limit, limit, pages(RESERVE)?, true));
    thunk.code.tbz(false, other, 63, reserved);
    thunk.code.emit(asm::sub_imm(limit, asm::SP, pages(HEADROOM)?, true));
    thunk.code.bind(reserved);
    thunk.callee_saved(true);
    thunk.slot_store(VMCTX, slot::VMCTX);
    thunk.slot_store(limit, slot::LIMIT);
    thunk.slot_store(ARG, slot::ARG);
    let (back, bail) = (thunk.code.label(), thunk.code.label());
    thunk.code.near(other, back);
    thunk.slot_store(other, slot::RETURN);
    thunk.code.near(other, bail);
    thunk.slot_store(other, slot::BAIL);
    thunk.load(other, VMCTX, vm.epoch)?;
    thunk.slot_store(other, slot::EPOCH);
    // The memory never moves, so where it is can be kept.
    thunk.load(other, VMCTX, vm.memory)?;
    thunk.load(other, other, vm.memory_base)?;
    thunk.slot_store(other, slot::MEM);
    thunk.code.emit(asm::mrs(other, SysReg::FPCR));
    thunk.slot_store(other, slot::HOST_FPCR);
    thunk.code_directory()?;

    thunk.load_registers(None, true)?;
    thunk.slot_load(regs.t0, slot::ARG);
    let again = thunk.code.label();
    thunk.code.bind(again);
    thunk.code.call(Callee::Code);
    thunk.code.bind(back);
    if loop_back {
        thunk.go_on(again)?;
    }
    thunk.code.emit(asm::sub_reg(regs.t1, regs.stack(), regs.mem));
    thunk.slot_store(regs.t1, slot::ADDR);
    if let Some((_, base_host)) = regs.base() {
        thunk.code.emit(asm::sub_reg(regs.t1, base_host, regs.mem));
    }
    thunk.code.bind(bail);
    thunk.slot_store(regs.t0, slot::ARG);
    thunk.store_registers(true, true)?;

    thunk.slot_load(RESULT, slot::ARG);
    thunk.callee_saved(false);
    thunk.code.emit(asm::add_imm(asm::SP, 29, 0, false));
    thunk.code.emit(asm::ldp(asm::Index::Post, 29, 30, asm::SP, 16));
    thunk.code.emit(asm::RET);
    thunk.code.bind(overflow);
    thunk.code.trap(Trap::Stack);
    thunk.code.emit(asm::UDF);
    thunk.code.bind(compiled);
    thunk.code.tail(Callee::Compiled(Helper::Fallback));
    thunk.code.finish().ok()
}

/// The function the guest's code calls for `helper`: the argument in the first of the
/// code's registers, and the result. A fault's address is in its slot.
#[must_use]
pub fn helper(regs: &Regs, vm: &Vm, host: Host, helper: Helper) -> Option<Blob> {
    let mut thunk = Thunk::new(regs, vm, host);
    thunk.code.emit(asm::stp(asm::Index::Pre, 30, asm::ZR, asm::SP, -16));
    thunk.slot_store(regs.t0, slot::ARG);
    if helper == Helper::Syscall {
        thunk.fast_clock_gettime()?;
    }
    let switch_fpcr = helper != Helper::Syscall;
    thunk.store_registers(false, switch_fpcr)?;
    thunk.slot_load(VMCTX, slot::VMCTX);
    thunk.code.emit(asm::mov_reg(CALLER, VMCTX));
    thunk.slot_load(ARG, slot::ARG);
    if matches!(helper, Helper::Fault | Helper::Trap) {
        thunk.slot_load(ARG2, slot::ADDR);
    }
    thunk.code.call(Callee::Compiled(helper));
    thunk.slot_store(RESULT, slot::ARG);
    thunk.code_directory()?;
    // The function may have changed the stack pointer or `Home::Base` register, as
    // `rt_sigreturn` or a compiled function can. If either is outside the process, leave
    // own code via `slot::BAIL` with exact guest `sp` in `slot::ADDR`, exact guest `base`
    // in `t1` (if active), and the returned guest PC in `t0`.
    let (lost_sp, lost_base) = (thunk.code.label(), thunk.code.label());
    thunk.load_registers(Some((lost_sp, lost_base)), switch_fpcr)?;
    thunk.slot_load(regs.t0, slot::ARG);
    thunk.code.emit(asm::ldp(asm::Index::Post, 30, regs.t1, asm::SP, 16));
    thunk.code.emit(asm::RET);
    thunk.code.bind(lost_sp);
    thunk.code.emit(asm::add_imm(regs.t0, regs.t0, NULL_PAGES, true));
    thunk.slot_store(regs.t0, slot::ADDR);
    if let Some((_, base_host)) = regs.base() {
        thunk.code.emit(asm::sub_reg(regs.t1, base_host, regs.mem));
    }
    thunk.slot_load(regs.t0, slot::ARG);
    thunk.code.emit(asm::sub_imm(asm::SP, 29, FRAME, false));
    thunk.slot_load(30, slot::BAIL);
    thunk.code.emit(asm::RET);
    if regs.base().is_some() {
        let first = *vm.globals.get(Layout::FIRST_DEFINED_GLOBAL as usize)?;
        let sp_offset = thunk.global(first, Layout::x_global(SP), 8)?;
        thunk.code.bind(lost_base);
        thunk.code.emit(asm::mov_reg(regs.t1, regs.t0));
        thunk.code.emit(asm::ldr(regs.t0, 30, sp_offset));
        thunk.slot_store(regs.t0, slot::ADDR);
        thunk.slot_load(regs.t0, slot::ARG);
        thunk.code.emit(asm::sub_imm(asm::SP, 29, FRAME, false));
        thunk.slot_load(30, slot::BAIL);
        thunk.code.emit(asm::RET);
    }
    thunk.code.finish().ok()
}

/// A single tail call to the target the relocation resolves to (`machine::resume_stub`,
/// [`enter_compiled`]).
#[must_use]
pub fn tail_stub() -> Blob {
    let mut code = Code::default();
    code.tail(Callee::Compiled(Helper::Fallback));
    code.finish().unwrap_or_default()
}

/// What [`enter`] is for a program no code was built for: compiled code runs from the
/// address, which is what `fallback` does.
#[must_use]
pub fn enter_compiled() -> Blob {
    tail_stub()
}
