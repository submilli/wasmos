//! Telling the processor that memory now holds new instructions.
//!
//! x86-64 needs nothing. On arm64 the instruction cache is separate from the data the code
//! was written through, and every host has its own way to bring them together.

use std::ptr::NonNull;

/// After this, every processor executes what was last written to the range.
#[cfg(target_arch = "x86_64")]
pub(super) fn flush(_base: NonNull<u8>, _len: usize) {}

#[cfg(all(target_arch = "aarch64", target_vendor = "apple"))]
pub(super) fn flush(base: NonNull<u8>, len: usize) {
    unsafe extern "C" {
        fn sys_icache_invalidate(start: *mut core::ffi::c_void, len: usize);
    }
    // SAFETY: the range is a mapping of the caller's; the call changes no data.
    unsafe { sys_icache_invalidate(base.as_ptr().cast(), len) };
}

#[cfg(all(target_arch = "aarch64", windows))]
pub(super) fn flush(base: NonNull<u8>, len: usize) {
    use windows_sys::Win32::System::Diagnostics::Debug::FlushInstructionCache;
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    // SAFETY: the pseudo-handle of this process is always valid.
    let process = unsafe { GetCurrentProcess() };
    // SAFETY: the range is a mapping of the caller's; the call changes no data.
    let _ = unsafe { FlushInstructionCache(process, base.as_ptr().cast(), len) };
}

/// Linux has no call for this, so the instructions the architecture defines are used: clean
/// each line of the data cache to the point of unification, invalidate each line of the
/// instruction cache, and synchronise (`dsb ish`, `isb`), as the ARM ARM prescribes
/// (B2.4.4 in DDI 0487).
#[cfg(all(target_arch = "aarch64", not(target_vendor = "apple"), not(windows)))]
pub(super) fn flush(base: NonNull<u8>, len: usize) {
    let ctr: u64;
    // SAFETY: reading `CTR_EL0` is allowed at EL0 on Linux and has no effect.
    unsafe {
        core::arch::asm!("mrs {ctr}, ctr_el0", ctr = out(reg) ctr, options(nomem, nostack));
    }
    let data_line = 4usize << ((ctr >> 16) & 0xf);
    let code_line = 4usize << (ctr & 0xf);
    let start = base.as_ptr() as usize;
    let end = start.saturating_add(len);

    let mut line = start & !(data_line.saturating_sub(1));
    while line < end {
        // SAFETY: `dc cvau` writes back a cache line of the caller's mapping, which is
        // readable; it changes no data.
        unsafe {
            core::arch::asm!("dc cvau, {line}", line = in(reg) line, options(nostack));
        }
        line = line.saturating_add(data_line);
    }
    // SAFETY: a barrier; it changes no state a program can observe.
    unsafe {
        core::arch::asm!("dsb ish", options(nostack));
    }
    let mut line = start & !(code_line.saturating_sub(1));
    while line < end {
        // SAFETY: `ic ivau` drops a line from the instruction cache; it changes no data.
        unsafe {
            core::arch::asm!("ic ivau, {line}", line = in(reg) line, options(nostack));
        }
        line = line.saturating_add(code_line);
    }
    // SAFETY: two barriers; they change no state a program can observe.
    unsafe {
        core::arch::asm!("dsb ish", "isb", options(nostack));
    }
}
