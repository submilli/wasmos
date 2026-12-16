//! `fork` under generated AArch64 code in a dynamically linked process (`docs/abi.md` §8.3,
//! §12.6; SUB-2622). What decides is the module that called into the code: its frames are
//! below the code, and they unwind if it has `DYNCALL_MAY_FORK`, whatever the other loaded
//! modules have. A program linked with the flag forks under its code though `libc.so`, which
//! has no flag, is loaded beside it.

// A failed step in a test should stop it with a message; offsets are computed freely.
#![allow(clippy::panic, clippy::arithmetic_side_effects, clippy::indexing_slicing)]

mod a64_dyncall;
mod support;

use a64_dyncall::asm::{RET, SVC, movz};
use a64_dyncall::{INTERPRETED, RW, RX, TRANSLATED};
use support::{
    BaseImage, DynMod, Errno, OsConfig, PAGE_SIZE, TargetHeader, WasmScalar, decode_i64s, kernel_block, linux,
    lookup_by_import_name, new_host, nr, push_sleb, push_uleb, run_os_blocking, strs,
};
use wasmos_abi::linux::{EM_AARCH64, PR_SET_DYNCODE_ARCH};
use wasmos_abi::signal::SIGCHLD;
use wasmos_kernel::fork_policy::{ForkClass, ForkRefusalReason};
use wasmos_vm::{RunOutput, StoreResourceLimits};

const FI: u32 = TargetHeader::FLAG_FORK_INSTRUMENTED;
const FFT: u32 = TargetHeader::FLAG_FORK_FROM_TABLE;
const DMF: u32 = TargetHeader::FLAG_DYNCALL_MAY_FORK;

/// Where the program keeps things, from its `__memory_base`: the code it copies out, the
/// address it mapped the code at, what the code returned, and the status `wait4` gave.
const CODE_BYTES: i64 = 0;
const CODE_AT: i64 = 64;
const RESULT: i64 = 72;
const STATUS: i64 = 80;

/// `global.get` of `__memory_base` and of the kernel block's address (`DynMod`'s imports).
const MEMORY_BASE: [u8; 2] = [0x23, 0x00];
const KERNEL_BLOCK: [u8; 2] = [0x23, 0x03];
const I64: u8 = 0x7e;
const END: u8 = 0x0b;

/// `long code(void)`: `clone(SIGCHLD)` with `svc`, returning what it returned.
fn code() -> Vec<u8> {
    let words = [
        movz(8, nr::CLONE as u16, 0),
        movz(0, SIGCHLD as u16, 0),
        movz(1, 0, 0),
        movz(2, 0, 0),
        movz(3, 0, 0),
        movz(4, 0, 0),
        SVC,
        RET,
    ];
    words.iter().flat_map(|word| word.to_le_bytes()).collect()
}

/// An argument of a system call: a constant, an address from `__memory_base`, or the 8 bytes
/// the program keeps at one.
enum A {
    K(i64),
    At(i64),
    Load(i64),
}

/// The address `__memory_base + off`.
fn at(off: i64) -> Vec<u8> {
    let mut b = MEMORY_BASE.to_vec();
    b.push(0x42);
    push_sleb(&mut b, off);
    b.push(0x7c);
    b
}

/// `i64.load` of what the program keeps at `off`.
fn load(off: i64) -> Vec<u8> {
    [&at(off)[..], &[0x29, 0x03, 0x00]].concat()
}

/// `kernel_block->state == state`.
fn state_is(state: u32) -> Vec<u8> {
    let mut b = KERNEL_BLOCK.to_vec();
    b.extend_from_slice(&[0x28, 0x02]);
    push_uleb(&mut b, kernel_block::STATE_OFFSET);
    b.push(0x41);
    push_sleb(&mut b, i64::from(state));
    b.push(0x46);
    b
}

/// Calls the system call `name` with `args`, as `pie` imports it, leaving its result.
fn sys(pie: &mut DynMod, b: &mut Vec<u8>, name: &'static str, args: &[A]) {
    let spec = lookup_by_import_name(name).unwrap_or_else(|| panic!("unknown syscall `{name}`"));
    for (arg, ty) in args.iter().zip(spec.params) {
        match (arg, *ty == WasmScalar::I32) {
            (A::K(v), true) => {
                b.push(0x41);
                push_sleb(b, *v);
            }
            (A::K(v), false) => {
                b.push(0x42);
                push_sleb(b, *v);
            }
            (A::At(off), _) => b.extend_from_slice(&at(*off)),
            (A::Load(off), _) => b.extend_from_slice(&load(*off)),
        }
    }
    b.push(0x10);
    push_uleb(b, u64::from(pie.import_sys(name)));
}

/// [`sys`], dropping the result.
fn sys_drop(pie: &mut DynMod, b: &mut Vec<u8>, name: &'static str, args: &[A]) {
    sys(pie, b, name, args);
    b.push(0x1a);
}

/// The program: a PIE whose `_start` maps the code, calls it through its gate as code that
/// `postlink --dyncall-may-fork` instrumented would, and writes what it returned. A thread
/// that comes back from the gate unwinding returns; entered again rewinding, `_start` makes
/// the gate call again, which takes up the code where it forked.
fn program(flags: u32) -> DynMod {
    let mut pie = DynMod { needed: vec!["libplug.so"], target_flags: flags, mem_size: 128, ..DynMod::default() };
    let gate_ty = pie.add_ty(&[I64], &[I64]);
    let gate = pie.import_fn("submilli", "dyncall_j_v", gate_ty);
    let mut b = Vec::new();

    // The first time in: say the code is AArch64, map it and make it executable.
    b.extend_from_slice(&[&state_is(kernel_block::STATE_REWINDING)[..], &[0x45, 0x04, 0x40]].concat());
    let arch = [A::K(i64::from(PR_SET_DYNCODE_ARCH)), A::K(EM_AARCH64 as i64), A::K(0), A::K(0), A::K(0)];
    sys_drop(&mut pie, &mut b, "SYS_prctl", &arch);
    b.extend_from_slice(&at(CODE_AT));
    let anon = i64::from(linux::MAP_PRIVATE | linux::MAP_ANONYMOUS);
    let mmap = [A::K(0), A::K(PAGE_SIZE as i64), A::K(i64::from(RW)), A::K(anon), A::K(-1), A::K(0)];
    sys(&mut pie, &mut b, "SYS_mmap", &mmap);
    b.extend_from_slice(&[0x37, 0x03, 0x00]);
    // memory.copy(code_at, &code_bytes, len)
    b.extend_from_slice(&[&load(CODE_AT)[..], &at(CODE_BYTES)].concat());
    b.push(0x42);
    push_sleb(&mut b, code().len() as i64);
    b.extend_from_slice(&[0xfc, 0x0a, 0x00, 0x00]);
    let protect = [A::Load(CODE_AT), A::K(PAGE_SIZE as i64), A::K(i64::from(RX))];
    sys_drop(&mut pie, &mut b, "SYS_mprotect", &protect);
    b.push(END);

    // res = code(), through the gate; an unwinding thread returns.
    b.extend_from_slice(&load(CODE_AT));
    b.push(0x10);
    push_uleb(&mut b, u64::from(gate));
    b.extend_from_slice(&[0x21, 0x00]);
    b.extend_from_slice(&[&state_is(kernel_block::STATE_UNWINDING)[..], &[0x04, 0x40, 0x0f, END]].concat());

    // The parent waits for the child, so that the child writes first; then both write `res`.
    b.extend_from_slice(&[&at(RESULT)[..], &[0x20, 0x00, 0x37, 0x03, 0x00]].concat());
    b.extend_from_slice(&[0x20, 0x00, 0x42, 0x00, 0x55, 0x04, 0x40]);
    sys_drop(&mut pie, &mut b, "SYS_wait4", &[A::K(-1), A::At(STATUS), A::K(0), A::K(0)]);
    b.push(END);
    sys_drop(&mut pie, &mut b, "SYS_write", &[A::K(1), A::At(RESULT), A::K(8)]);
    sys_drop(&mut pie, &mut b, "SYS_exit_group", &[A::K(0)]);

    let start_ty = pie.add_ty(&[], &[]);
    pie.add_fn(start_ty, &[(1, I64)], "_start", b);
    pie.rodata.push((CODE_BYTES, code()));
    pie
}

/// A library the program needs, which calls no code: `libc.so` in a real program.
fn library(flags: u32) -> Vec<u8> {
    let mut lib = DynMod { target_flags: flags, ..DynMod::default() };
    let ty = lib.add_ty(&[], &[]);
    lib.add_fn(ty, &[], "plug_fn", Vec::new());
    lib.encode()
}

/// Runs the program with its code interpreted and with it translated; both must do the same.
fn run(program_flags: u32, library_flags: u32) -> RunOutput {
    let go = |limits: StoreResourceLimits| {
        let mut rootfs = BaseImage::new();
        rootfs.insert_file("/lib/libplug.so", 0o755, library(library_flags));
        rootfs.insert_file("/bin/app", 0o755, program(program_flags).encode());
        let config = OsConfig {
            rootfs,
            argv: strs(&["/bin/app"]),
            env: strs(&["LD_LIBRARY_PATH=/lib"]),
            memory_max: 128 << 20,
            store_limits: limits,
            ..OsConfig::default()
        };
        run_os_blocking(&new_host(), config).unwrap_or_else(|e| panic!("run failed: {e:?}"))
    };
    let (interpreted, translated) = (go(INTERPRETED), go(TRANSLATED));
    assert_eq!(interpreted.exit_code, translated.exit_code, "translated code ended differently");
    assert_eq!(interpreted.stdout, translated.stdout, "translated code wrote something else");
    translated
}

#[test]
fn code_a_module_with_the_flag_called_forks_though_a_library_has_none() {
    let out = run(FI | FFT | DMF, FI);
    assert_eq!(out.exit_code, 0, "crashes: {:#?}", out.crashes);
    assert!(out.fork_refusals.is_empty(), "{:?}", out.fork_refusals);
    let words = decode_i64s(&out.stdout);
    assert_eq!(words.len(), 2, "the child's result, then the parent's: {words:?}");
    assert_eq!(words.first().copied(), Some(0), "the child: {words:?}");
    assert!(words.get(1).is_some_and(|&pid| pid > 1), "the parent has the child's pid: {words:?}");
}

#[test]
fn code_a_module_without_the_flag_called_cannot_fork_though_the_library_has_it() {
    let out = run(FI | FFT, FI | DMF);
    assert_eq!(out.exit_code, 0, "crashes: {:#?}", out.crashes);
    assert_eq!(decode_i64s(&out.stdout), vec![Errno::Enosys.to_syscall_ret()]);
    assert_eq!(out.fork_refusals.len(), 1);
    for rec in &out.fork_refusals {
        assert_eq!(rec.reason, ForkRefusalReason::DyncallWithoutFlag { dyncall_depth: 1 });
        assert_eq!(rec.fork_class, ForkClass::ReachableNotInstrumented);
        assert_eq!(rec.modules, vec!["/bin/app".to_string()]);
    }
}
