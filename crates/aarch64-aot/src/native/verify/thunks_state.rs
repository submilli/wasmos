//! Abstract state for verifying the entry and helper thunks (`thunks`).
//!
//! Tracks pointer provenance (the instance's context, the thread's, linear memory, the code
//! directory, the register file), stack-limit and guest-SP proofs, host frame slots, callee-saved registers,
//! `FPCR` mode, and host stack discipline across the thunk's control-flow graph.

use crate::native::{slot, Helper};

/// Which thunk a finished blob is supposed to be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThunkKind {
    /// Entry thunk called by compiled guest code (`Role::Enter`).
    Enter,
    /// Top-level entry thunk that loops while deadline has not passed (`Role::Run`).
    Run,
    /// Helper thunk called by native code (`Callee::Thunk(helper)`).
    Helper(Helper),
}

/// Where the engine keeps what a thunk reads and writes (offsets in bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThunkVm<'a> {
    /// From the first global of the register file to each, by its index in the module.
    pub globals: &'a [u32],
    /// In the instance's context: the word that holds where the register file's first
    /// global is in a thread's block.
    pub first_global: u32,
    /// In the thread's context: the address of its block of globals.
    pub block: u32,
    /// In the instance's context: the address of the code directory's slots, and in the
    /// next word the address of how many there are.
    pub code_directory: Option<u32>,
    /// In the instance's context: the address of the memory's bytes.
    pub memory: u32,
    /// In the thread's context.
    pub epoch: u32,
    pub deadline: u32,
    pub stack_limit: u32,
    /// Guest general register (`0..30`) kept as `Home::Base`, if any.
    pub base_reg: Option<u8>,
}

/// Abstract value of a general-purpose host register (`x0`..`x30`) or frame slot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Val {
    #[default]
    Any,
    /// A known 64-bit constant (built by `movz`/`movk`).
    Const(u64),
    /// The instance's context, as the engine passed it.
    VmCtx,
    /// The thread's context, as the engine passed it.
    Thread,
    /// The address of the thread's block of globals (`*[Thread + block]`).
    Block,
    /// Where the register file's first global is in such a block
    /// (`*[VmCtx + first_global]`).
    FileOffset,
    /// The address of the first global of the thread's register file (`Block + FileOffset`).
    Globals,
    /// Base address of linear memory (`*[VmCtx + memory]`).
    MemBase,
    /// Address of the engine's epoch counter (`*[Thread + epoch]`).
    EpochPtr,
    /// Code directory base pointer (`*[VmCtx + code_directory]`).
    CodeDirBase,
    /// The address of the code directory's length (`*[VmCtx + code_directory + 8]`).
    CodeDirLenPtr,
    /// Code directory length (`*[CodeDirLenPtr]`).
    CodeDirLen,
    /// `CodeDirLen - 1` (`u64::MAX` when empty).
    CodeDirLast,
    /// Engine host stack limit (`*[Thread + stack_limit]`).
    StackLimit,
    /// `StackLimit + reserve`: valid as `slot::LIMIT` once `sp - headroom >= StackLimit + reserve`.
    ReserveLimit(u64),
    /// Proven `>= StackLimit` and `<= sp - headroom` (with `headroom > 0`).
    CheckedLimit,
    /// `sp - StackLimit`.
    StackRoom,
    /// `sp - StackLimit - headroom` (bit 63 == 0 iff `sp - headroom >= StackLimit`).
    HeadroomTest(u64),
    /// `sp - StackLimit - headroom - reserve` (bit 63 == 0 iff `sp - headroom >= StackLimit + reserve`).
    ReserveTest { headroom: u64, reserve: u64 },
    /// Raw guest stack pointer read from the `SP` global.
    GuestSp,
    /// `GuestSp - NULL_PAGE`.
    GuestSpLowered,
    /// `(GuestSp - NULL_PAGE) >> address_bits` (0 iff `GuestSp` is in bounds).
    GuestSpTest,
    /// `(GuestSp - NULL_PAGE) & space` (after `GuestSp` was tested).
    GuestSpCut,
    /// `MemBase + ((GuestSp - NULL_PAGE) & space)`.
    GuestSpBased,
    /// `MemBase + ((GuestSp - NULL_PAGE) & space) + NULL_PAGE`.
    ValidStack,
    /// Raw guest base register read from its global.
    GuestBase,
    /// `GuestBase >> address_bits` (0 iff `GuestBase` is in `[0, 2^address_bits)`).
    GuestBaseTest,
    /// `GuestBase & space` (after `GuestBase` was tested).
    GuestBaseCut,
    /// `MemBase + (GuestBase & space)`.
    ValidBase,
    /// Host `FPCR` saved before switching to the guest floating-point model.
    HostFpcr,
    /// Address of word `target` in this thunk (`adr`).
    CodeAddr(u32),
    /// Immutable bailout return address in the entry thunk (`slot::BAIL`), for helper thunks.
    BailAddr,
    /// Frame pointer established by the entry thunk (`x29`).
    FramePtr,
    /// Untouched entry value of host register `reg`.
    EntryReg(u8),
    /// Immutable engine slot already populated when a helper thunk is entered.
    EntrySlot,
}

/// Abstract value of a callee-saved double register (`d8`..`d15`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum DVal {
    #[default]
    Any,
    EntryD(u8),
}

/// Host stack discipline state within a thunk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SpState {
    /// Entry thunk: `sp` at caller's entry value.
    Entry,
    /// Entry thunk: `stp x29, x30, [sp, #-16]!` executed; `x29` not yet moved.
    PushedFpLr,
    /// Entry thunk: `x29 == sp` (above the frame allocation).
    FrameBase,
    /// Entry thunk: `sp == x29 - slot::FRAME` (full frame allocated).
    Framed,
    /// Helper thunk: `sp` at native caller's value (no helper record pushed).
    HelperEntry,
    /// Helper thunk: 16-byte helper record pushed (`stp x30, xzr, [sp, #-16]!`).
    HelperRecord,
    /// Syscall helper fast path: caller-saved save frame allocated below the helper record.
    HelperFast,
}

/// Which `FPCR` value is currently loaded in the host processor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Fpcr {
    Host,
    Guest,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ThunkState {
    pub x: [Val; 31],
    pub d_saved: [DVal; 8],
    pub slots: [Val; slot::COUNT as usize],
    pub saved_x: [Val; 10],
    pub saved_d: [DVal; 8],
    pub fast_x: [Val; 18],
    pub sp: SpState,
    pub fpcr: Fpcr,
    pub guest_sp_checked: bool,
    pub guest_base_checked: bool,
    pub headroom_checked: Option<u64>,
    pub called: bool,
}

impl ThunkState {
    /// State at word 0 of `kind`.
    pub fn initial(kind: ThunkKind, mem: u8, stack: u8, base: Option<u8>, has_code_directory: bool) -> Self {
        let mut x = [Val::Any; 31];
        let mut d_saved = [DVal::Any; 8];
        let mut slots = [Val::Any; slot::COUNT as usize];
        match kind {
            ThunkKind::Enter | ThunkKind::Run => {
                x[2] = Val::VmCtx;
                x[3] = Val::Thread;
                x[4] = Val::EntryReg(4);
                for r in 19..=28_u8 {
                    if let Some(cell) = x.get_mut(usize::from(r)) {
                        *cell = Val::EntryReg(r);
                    }
                }
                x[29] = Val::EntryReg(29);
                x[30] = Val::EntryReg(30);
                for i in 0..8_u8 {
                    if let Some(cell) = d_saved.get_mut(usize::from(i)) {
                        *cell = DVal::EntryD(i.saturating_add(8));
                    }
                }
                Self {
                    x,
                    d_saved,
                    slots,
                    saved_x: [Val::Any; 10],
                    saved_d: [DVal::Any; 8],
                    fast_x: [Val::Any; 18],
                    sp: SpState::Entry,
                    fpcr: Fpcr::Host,
                    guest_sp_checked: false,
                    guest_base_checked: base.is_none(),
                    headroom_checked: None,
                    called: false,
                }
            }
            ThunkKind::Helper(_) => {
                x[29] = Val::FramePtr;
                x[30] = Val::EntryReg(30);
                if let Some(cell) = x.get_mut(usize::from(mem)) {
                    *cell = Val::MemBase;
                }
                if let Some(cell) = x.get_mut(usize::from(stack)) {
                    *cell = Val::ValidStack;
                }
                if let Some(base) = base {
                    if let Some(cell) = x.get_mut(usize::from(base)) {
                        *cell = Val::ValidBase;
                    }
                }
                let set = |slots: &mut [Val], s: u8, v: Val| {
                    if let Some(cell) = slots.get_mut(usize::from(s)) {
                        *cell = v;
                    }
                };
                set(&mut slots, slot::VMCTX, Val::VmCtx);
                set(&mut slots, slot::GLOBALS, Val::Globals);
                set(&mut slots, slot::THREAD, Val::Thread);
                set(&mut slots, slot::LIMIT, Val::CheckedLimit);
                set(&mut slots, slot::MEM, Val::MemBase);
                set(&mut slots, slot::HOST_FPCR, Val::HostFpcr);
                set(&mut slots, slot::RETURN, Val::EntrySlot);
                set(&mut slots, slot::HELPERS, Val::EntrySlot);
                set(&mut slots, slot::BAIL, Val::BailAddr);
                if has_code_directory {
                    set(&mut slots, slot::CODE_DIRECTORY, Val::CodeDirBase);
                    set(&mut slots, slot::CODE_DIRECTORY_LAST, Val::CodeDirLast);
                }
                Self {
                    x,
                    d_saved,
                    slots,
                    saved_x: [Val::Any; 10],
                    saved_d: [DVal::Any; 8],
                    fast_x: [Val::Any; 18],
                    sp: SpState::HelperEntry,
                    fpcr: Fpcr::Guest,
                    guest_sp_checked: true,
                    guest_base_checked: true,
                    headroom_checked: None,
                    called: false,
                }
            }
        }
    }

    /// Joins two states at a control-flow merge. Returns `None` if `sp` or `fpcr` disagree.
    pub fn join(self, other: Self) -> Option<Self> {
        if self.sp != other.sp || self.fpcr != other.fpcr {
            return None;
        }
        let join_val = |a: Val, b: Val| if a == b { a } else { Val::Any };
        let join_d = |a: DVal, b: DVal| if a == b { a } else { DVal::Any };
        let mut x = self.x;
        for (a, &b) in x.iter_mut().zip(&other.x) {
            *a = join_val(*a, b);
        }
        let mut d_saved = self.d_saved;
        for (a, &b) in d_saved.iter_mut().zip(&other.d_saved) {
            *a = join_d(*a, b);
        }
        let mut slots = self.slots;
        for (a, &b) in slots.iter_mut().zip(&other.slots) {
            *a = join_val(*a, b);
        }
        let mut saved_x = self.saved_x;
        for (a, &b) in saved_x.iter_mut().zip(&other.saved_x) {
            *a = join_val(*a, b);
        }
        let mut saved_d = self.saved_d;
        for (a, &b) in saved_d.iter_mut().zip(&other.saved_d) {
            *a = join_d(*a, b);
        }
        let mut fast_x = self.fast_x;
        for (a, &b) in fast_x.iter_mut().zip(&other.fast_x) {
            *a = join_val(*a, b);
        }
        let headroom_checked = match (self.headroom_checked, other.headroom_checked) {
            (Some(a), Some(b)) => Some(a.min(b)),
            _ => None,
        };
        Some(Self {
            x,
            d_saved,
            slots,
            saved_x,
            saved_d,
            fast_x,
            sp: self.sp,
            fpcr: self.fpcr,
            guest_sp_checked: self.guest_sp_checked && other.guest_sp_checked,
            guest_base_checked: self.guest_base_checked && other.guest_base_checked,
            headroom_checked,
            called: self.called && other.called,
        })
    }

    /// State after `bl Callee::Code` returns in an entry thunk.
    pub fn after_code_call(&self, mem: u8, stack: u8, base: Option<u8>) -> Self {
        let mut x = [Val::Any; 31];
        x[29] = Val::FramePtr;
        if let Some(cell) = x.get_mut(usize::from(mem)) {
            *cell = Val::MemBase;
        }
        if let Some(cell) = x.get_mut(usize::from(stack)) {
            *cell = Val::ValidStack;
        }
        if let Some(base) = base {
            if let Some(cell) = x.get_mut(usize::from(base)) {
                *cell = Val::ValidBase;
            }
        }
        let mut slots = [Val::Any; slot::COUNT as usize];
        for keep in [
            slot::VMCTX,
            slot::GLOBALS,
            slot::THREAD,
            slot::LIMIT,
            slot::MEM,
            slot::HOST_FPCR,
            slot::RETURN,
            slot::BAIL,
            slot::CODE_DIRECTORY,
            slot::CODE_DIRECTORY_LAST,
        ] {
            if let (Some(dst), Some(&src)) = (slots.get_mut(usize::from(keep)), self.slots.get(usize::from(keep))) {
                *dst = src;
            }
        }
        Self {
            x,
            d_saved: [DVal::Any; 8],
            slots,
            saved_x: self.saved_x,
            saved_d: self.saved_d,
            fast_x: [Val::Any; 18],
            sp: SpState::Framed,
            fpcr: Fpcr::Guest,
            guest_sp_checked: self.guest_sp_checked,
            guest_base_checked: self.guest_base_checked,
            headroom_checked: self.headroom_checked,
            called: true,
        }
    }

    /// State after `bl Callee::Compiled(helper)` returns in a helper thunk.
    pub fn after_helper_call(&self, has_base: bool, fpcr: Fpcr) -> Self {
        let mut x = [Val::Any; 31];
        x[29] = Val::FramePtr;
        let mut slots = [Val::Any; slot::COUNT as usize];
        // The helper may grow the code directory, so that must be reloaded.
        for keep in [
            slot::VMCTX,
            slot::GLOBALS,
            slot::THREAD,
            slot::LIMIT,
            slot::MEM,
            slot::HOST_FPCR,
            slot::RETURN,
            slot::HELPERS,
            slot::BAIL,
        ] {
            if let (Some(dst), Some(&src)) = (slots.get_mut(usize::from(keep)), self.slots.get(usize::from(keep))) {
                *dst = src;
            }
        }
        Self {
            x,
            d_saved: [DVal::Any; 8],
            slots,
            saved_x: [Val::Any; 10],
            saved_d: [DVal::Any; 8],
            fast_x: [Val::Any; 18],
            sp: SpState::HelperRecord,
            fpcr,
            guest_sp_checked: false,
            guest_base_checked: !has_base,
            headroom_checked: None,
            called: true,
        }
    }

    /// State after `bl Callee::ClockGettime` returns in the syscall helper fast path.
    ///
    /// Clobbers AAPCS64 caller-saved `x0..x17` and `x30`, preserving callee-saved `x19..x29`,
    /// the frame slots (clock reads never suspend or grow the code directory), `fast_x`, and
    /// `Fpcr::Guest`.
    pub fn after_clock_call(&self) -> Self {
        let mut x = self.x;
        for slot in x.iter_mut().take(18) {
            *slot = Val::Any;
        }
        x[30] = Val::Any;
        Self {
            x,
            d_saved: [DVal::Any; 8],
            slots: self.slots,
            saved_x: self.saved_x,
            saved_d: self.saved_d,
            fast_x: self.fast_x,
            sp: SpState::HelperFast,
            fpcr: Fpcr::Guest,
            guest_sp_checked: self.guest_sp_checked,
            guest_base_checked: self.guest_base_checked,
            headroom_checked: None,
            called: true,
        }
    }

    pub fn get_x(&self, reg: u8) -> Val {
        self.x.get(usize::from(reg)).copied().unwrap_or(Val::Any)
    }

    pub fn set_x(&mut self, reg: u8, val: Val) {
        if let Some(cell) = self.x.get_mut(usize::from(reg)) {
            *cell = val;
        }
    }

    pub fn get_slot(&self, idx: u8) -> Val {
        self.slots.get(usize::from(idx)).copied().unwrap_or(Val::Any)
    }

    pub fn set_slot(&mut self, idx: u8, val: Val) {
        if let Some(cell) = self.slots.get_mut(usize::from(idx)) {
            *cell = val;
        }
    }

    /// Promotes `ReserveLimit(reserve)` to `CheckedLimit` across all registers when the
    /// reserve check succeeds.
    pub fn promote_reserve(&mut self, reserve: u64) {
        for val in &mut self.x {
            if *val == Val::ReserveLimit(reserve) {
                *val = Val::CheckedLimit;
            }
        }
    }
}
