//! The names the modules of a dynamically linked process are bound to each other by
//! (`docs/abi.md` §18.10). The executable exports each as `a64.<name>`; an object imports
//! `<name>` from the module `a64`, and exports its own [`BIAS`] and
//! [`ARRIVE`] under the same `a64.` prefix.

use crate::lower::Layout;

/// The import module of an object, and with a `.` the prefix of the export names.
pub const MODULE: &str = "a64";
/// The table that holds, for each 64 KiB of the address space, `arrive` of the module
/// whose code is there.
pub const DIRECTORY: &str = "directory";
/// `(pc) -> pc`: continues in the module's function that contains `pc`.
pub const ARRIVE: &str = "arrive";
/// In a process whose modules have code of their own instructions (`docs/arch.md` §8.17):
/// the table that holds, for each 64 KiB of the address space, [`CODE`] of the module
/// whose code is there, and that function of each module.
pub const CODE_DIRECTORY: &str = "code_directory";
pub const CODE: &str = "code";
/// `(pc) -> pc`, of the executable: starts the handler of a signal that is waiting, with the
/// registers and `pc` in its frame, and returns the handler's address; `pc` if none is. What
/// runs code the process generated calls it for that code (`docs/arch.md` §8.16).
pub const SIGNAL: &str = "signal";
/// `(pc) -> ()`, of the executable: delivers a queued fault signal for `pc` and enters the
/// handler on a fresh fiber (`docs/abi.md` §18.6).
pub const FAULT_RESUME: &str = "fault_resume";
/// Immutable `i64` global exported by every translated module holding the guest virtual
/// address of its first guest function (`program.functions[0].start`), before dynamic-object
/// `bias`. Together with that function's `ModuleFunction::module_offset` it inverts `srcloc`
/// back to a guest `pc` identically on cold compiles and warm `.cwasm` cache hits.
pub const BASE_PC: &str = "base_pc";
/// Defined function index of the first guest function (`program.functions[0]`), immediately
/// after the module's synthetic runtime functions.
pub const FIRST_GUEST_DEFINED: usize = crate::envelope::SYNTHETIC_FUNCS as usize;
/// The address a signal handler returns to.
pub const SIGRETURN: &str = "sigreturn";
/// The address, of the executable, whose slot makes the `svc` at `a64.pc` with the registers
/// in the globals and goes on after it, as translated code makes one: what runs code the
/// process generated sends the calls it cannot make itself there (`docs/abi.md` §18.12).
pub const SVC: &str = "svc";
/// Where an object is loaded, less the address it was translated for.
pub const BIAS: &str = "bias";
/// The globals of the register file, by index: an executable's own, which an object
/// imports. Global 0 is `submilli.__kernel_block` in both.
pub const REGISTERS: core::ops::Range<u32> = Layout::FIRST_DEFINED_GLOBAL..Layout::GLOBAL_END;
/// Of those, the stack pointer, the address a thread continues at, and the page its SIMD
/// registers travel in or zero.
pub const SP: u32 = Layout::SP;
pub const PC: u32 = Layout::PC;
pub const VSTATE: u32 = Layout::VSTATE;
/// The address of a reservation, which is -1 when there is none.
pub const RESERVED_ADDR: u32 = Layout::RESERVED_ADDR;
/// The condition flags, as `NZCV` has them, and the other registers of a thread.
pub const NZCV: u32 = Layout::NZCV;
pub const FPCR: u32 = Layout::FPCR;
pub const FPSR: u32 = Layout::FPSR;
pub const TPIDR: u32 = Layout::TPIDR;

/// The global of general register `x<reg>`, for `reg` below 31.
#[must_use]
pub const fn x(reg: u8) -> u32 {
    Layout::x_global(reg)
}

/// The global of SIMD register `v<reg>`.
#[must_use]
pub const fn v(reg: u8) -> u32 {
    Layout::v_global(reg)
}

/// The name of register-file global `index`, without the `a64.` prefix.
#[must_use]
pub fn register_name(index: u32) -> String {
    match index {
        Layout::SP => "sp".into(),
        Layout::NZCV => "nzcv".into(),
        Layout::FPCR => "fpcr".into(),
        Layout::FPSR => "fpsr".into(),
        Layout::TPIDR => "tpidr".into(),
        Layout::RESERVED_ADDR => "reserved_addr".into(),
        Layout::RESERVED_VALUE => "reserved_value".into(),
        Layout::RESERVED_VALUE2 => "reserved_value2".into(),
        Layout::PC => "pc".into(),
        Layout::CHILD_SP => "child_sp".into(),
        Layout::VSTATE => "vstate".into(),
        vector if vector >= Layout::V0 => format!("v{}", vector.saturating_sub(Layout::V0)),
        general => format!("x{}", general.saturating_sub(1)),
    }
}

/// Whether register-file global `index` is a SIMD register, a `v128`.
#[must_use]
pub fn is_vector(index: u32) -> bool {
    (Layout::V0..Layout::GLOBAL_END).contains(&index)
}
