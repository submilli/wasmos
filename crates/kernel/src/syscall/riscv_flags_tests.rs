//! The open flags of calls from RISC-V code, which riscv64 numbers differently from this ABI
//! (`docs/abi.md` §12.4, §16.3): `openat`, `openat2` and `fcntl(F_SETFL)` take them, and
//! `fcntl(F_GETFL)` returns them.

#![allow(clippy::panic)]

use wasmos_abi::linux::{AT_FDCWD, F_GETFL, F_SETFL, O_CREAT, O_NONBLOCK, O_RDONLY, O_WRONLY};
use wasmos_abi::{Errno, linux, riscv64};

use super::fs::{sys_mkdirat, sys_openat, sys_openat2, sys_symlinkat};
use super::io::{sys_close, sys_fcntl, sys_read, sys_write};
use super::{SyscallHarness, SyscallOutcome};
use crate::fork_policy::ProcessForkInfo;
use crate::mem::GuestMem;

/// How the call reaches the kernel.
#[derive(Clone, Copy, Debug)]
enum From {
    /// A WebAssembly program.
    Wasm,
    /// An `ecall` of RV64 code in a WebAssembly program.
    Ecall,
    /// A translated RISC-V executable.
    Executable,
}

fn harness(from: From) -> SyscallHarness {
    let mut h = SyscallHarness::new();
    let (fd, buf) = (open(&mut h, From::Wasm, "/tmp/file", O_CREAT | O_WRONLY), h.alloc_cstr("text"));
    assert_eq!(h.call(|c| sys_write(c, fd, buf, 4)), SyscallOutcome::ok(4));
    let _ = h.call(|c| sys_close(c, fd));
    let (dir, target, link) = (h.alloc_cstr("/tmp/dir"), h.alloc_cstr("/tmp/file"), h.alloc_cstr("/tmp/link"));
    assert_eq!(h.call(|c| sys_mkdirat(c, AT_FDCWD, dir, 0o755)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_symlinkat(c, target, AT_FDCWD, link)), SyscallOutcome::ok(0));
    if let (From::Executable, Some(p)) = (from, h.kernel.processes.get_mut(&h.pid)) {
        p.fork_info = ProcessForkInfo::static_module("/bin/rv64".into(), 0, true);
    }
    h
}

fn call(h: &mut SyscallHarness, from: From, f: impl FnOnce(&mut super::SyscallCtx<'_>) -> SyscallOutcome) -> SyscallOutcome {
    h.call(|c| {
        c.rv64_ecall = matches!(from, From::Ecall);
        f(c)
    })
}

fn result(out: SyscallOutcome) -> Result<i32, Errno> {
    match out {
        SyscallOutcome::Done(n) if n >= 0 => Ok(i32::try_from(n).unwrap_or(-1)),
        SyscallOutcome::Done(n) => Err(Errno::from_raw(i32::try_from(n.saturating_neg()).unwrap_or(0)).unwrap_or(Errno::Eio)),
        other => panic!("{other:?}"),
    }
}

fn try_open(h: &mut SyscallHarness, from: From, path: &str, flags: i32) -> Result<i32, Errno> {
    let p = h.alloc_cstr(path);
    result(call(h, from, |c| sys_openat(c, AT_FDCWD, p, flags, 0o644)))
}

fn open(h: &mut SyscallHarness, from: From, path: &str, flags: i32) -> i32 {
    try_open(h, from, path, flags).unwrap_or_else(|e| panic!("open {path}: {e:?}"))
}

fn try_openat2(h: &mut SyscallHarness, from: From, path: &str, flags: i32) -> Result<i32, Errno> {
    let (p, how) = (h.alloc_cstr(path), h.alloc(24));
    let flags = u64::from(flags.cast_unsigned());
    assert!(h.mem.write_bytes(how, &[flags.to_le_bytes(), [0; 8], [0; 8]].concat()).is_ok());
    result(call(h, from, |c| sys_openat2(c, AT_FDCWD, p, how, 24)))
}

#[test]
fn riscv64_flags_are_read_as_riscv64_numbers_them() {
    for from in [From::Ecall, From::Executable] {
        let mut h = harness(from);
        // musl adds O_LARGEFILE to every open; it is not this ABI's O_NOFOLLOW.
        let fd = open(&mut h, from, "/tmp/link", O_RDONLY | riscv64::O_LARGEFILE);
        let buf = h.alloc(8);
        assert_eq!(h.call(|c| sys_read(c, fd, buf, 8)), SyscallOutcome::ok(4), "{from:?}");
        for open in [try_open, try_openat2] {
            assert_eq!(open(&mut h, from, "/tmp/file", riscv64::O_DIRECTORY), Err(Errno::Enotdir), "{from:?}");
            assert_eq!(open(&mut h, from, "/tmp/link", riscv64::O_NOFOLLOW), Err(Errno::Eloop), "{from:?}");
            assert!(open(&mut h, from, "/tmp/dir", riscv64::O_DIRECTORY | riscv64::O_LARGEFILE).is_ok());
            // riscv64's O_DIRECT is this ABI's O_DIRECTORY.
            assert!(open(&mut h, from, "/tmp/file", riscv64::O_DIRECT).is_ok(), "{from:?}");
        }
    }
}

#[test]
fn f_getfl_and_f_setfl_speak_the_callers_numbers() {
    for from in [From::Wasm, From::Ecall, From::Executable] {
        let mut h = harness(from);
        let (large, other) = match from {
            From::Wasm => (linux::O_LARGEFILE, riscv64::O_LARGEFILE),
            From::Ecall | From::Executable => (riscv64::O_LARGEFILE, linux::O_LARGEFILE),
        };
        let fd = open(&mut h, from, "/tmp/file", O_RDONLY | large);
        let flags = result(call(&mut h, from, |c| sys_fcntl(c, fd, F_GETFL, 0)));
        assert_eq!(flags.map(|f| (f & large != 0, f & other != 0)), Ok((true, false)), "{from:?}");
        let set = u64::from((O_NONBLOCK | large).cast_unsigned());
        assert_eq!(call(&mut h, from, |c| sys_fcntl(c, fd, F_SETFL, set)), SyscallOutcome::ok(0));
        let flags = result(call(&mut h, from, |c| sys_fcntl(c, fd, F_GETFL, 0)));
        assert_eq!(flags.map(|f| f & O_NONBLOCK != 0), Ok(true), "{from:?}");
    }
}

#[test]
fn a_webassembly_program_keeps_this_abis_numbers() {
    let mut h = harness(From::Wasm);
    assert_eq!(try_open(&mut h, From::Wasm, "/tmp/link", linux::O_NOFOLLOW), Err(Errno::Eloop));
    assert_eq!(try_open(&mut h, From::Wasm, "/tmp/file", linux::O_DIRECTORY), Err(Errno::Enotdir));
    assert_eq!(try_openat2(&mut h, From::Wasm, "/tmp/link", linux::O_NOFOLLOW), Err(Errno::Eloop));
    // O_DIRECT is not part of O_TMPFILE, which is `__O_TMPFILE | O_DIRECTORY`.
    assert!(try_openat2(&mut h, From::Wasm, "/tmp/file", linux::O_DIRECT).is_ok());
    // The same bits from RISC-V code are O_LARGEFILE and O_DIRECT, which open the file.
    assert!(try_open(&mut h, From::Ecall, "/tmp/link", linux::O_NOFOLLOW).is_ok());
    assert!(try_openat2(&mut h, From::Ecall, "/tmp/file", linux::O_DIRECTORY).is_ok());
}
