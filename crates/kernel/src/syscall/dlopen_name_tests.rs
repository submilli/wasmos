//! `SYS_dlopen` with a file name the kernel cannot use: the caller still gets a `dlerror`
//! text, with the name in it (`docs/arch-plan.md` M4-14).

#![forbid(unsafe_code)]

use wasmos_abi::Errno;

use super::SyscallHarness;
use super::process::sys_dlopen;
use super::seam::SyscallOutcome;
use crate::dylink::RTLD_NOW;
use crate::mem::GuestMem;

const ERR_CAP: u64 = 256;

/// Calls `dlopen` on the bytes of `name` in a dynamic process and returns the outcome and
/// the text left in the error buffer.
fn dlopen_named(name: &[u8]) -> (SyscallOutcome, Vec<u8>) {
    let mut h = SyscallHarness::new();
    if let Some(p) = h.kernel.processes.get_mut(&1) {
        p.is_dynamic = true;
    }
    let path_ptr = h.alloc(u64::try_from(name.len()).unwrap_or(0).saturating_add(1));
    let _ = h.mem.write_bytes(path_ptr, name);
    let err_buf = h.alloc(ERR_CAP);
    h.begin();
    let out = h.call(|c| sys_dlopen(c, path_ptr, RTLD_NOW, 0, 0, err_buf, ERR_CAP));
    let text = h.mem.read_cstr_bytes_bounded(err_buf, 256).unwrap_or_default();
    (out, text)
}

#[test]
fn a_name_that_is_not_utf8_is_reported_as_missing_with_its_bytes() {
    let (out, text) = dlopen_named(b"missing\xff.so");
    assert_eq!(out, SyscallOutcome::err(Errno::Einval));
    assert_eq!(
        text,
        b"Error loading shared library missing\xff.so: No such file or directory".to_vec()
    );
}

#[test]
fn a_long_name_that_is_not_utf8_fits_the_error_buffer() {
    let mut name = vec![0xff_u8; 250];
    name.extend_from_slice(b".so");
    let (out, text) = dlopen_named(&name);
    assert_eq!(out, SyscallOutcome::err(Errno::Einval));
    assert_eq!(text.len(), 255, "the text is cut to the buffer, less its NUL");
    assert!(text.starts_with(b"Error loading shared library \xff\xff"));
}

#[test]
fn an_unreadable_name_still_sets_a_text() {
    let mut h = SyscallHarness::new();
    if let Some(p) = h.kernel.processes.get_mut(&1) {
        p.is_dynamic = true;
    }
    let err_buf = h.alloc(ERR_CAP);
    let beyond = h.mem.mem_len().saturating_add(4096);
    h.begin();
    let out = h.call(|c| sys_dlopen(c, beyond, RTLD_NOW, 0, 0, err_buf, ERR_CAP));
    assert_eq!(out, SyscallOutcome::err(Errno::Efault));
    let text = h.mem.read_cstr(err_buf).unwrap_or_default();
    assert_eq!(text, "Error loading shared library (unreadable name): Bad address");
}
