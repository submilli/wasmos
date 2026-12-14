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
/// The address a signal handler returns to.
pub const SIGRETURN: &str = "sigreturn";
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
