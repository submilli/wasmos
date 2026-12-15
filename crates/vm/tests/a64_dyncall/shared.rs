//! What the dynamic-call tests share: guest helpers that map generated code executable,
//! call it through `submilli.dyncall_<sig>` imports, poll signals, and compare interpreted
//! vs translated runs (`docs/abi.md` §12.1, §12.9).

// Each test binary uses its own part of this.
#![allow(dead_code)]

use wasmos_abi::EXPORT_SIGNAL_POLL;
use wasmos_vm::{DEFAULT_PROCESS_STORE_LIMITS, StoreResourceLimits};

use crate::support::{
    Arg, DYN_BASE, PAGE_SIZE, RunOutput, WasmProg, linux, push_uleb, run_wasm_with_limits,
};

/// Limits under which generated code only ever runs on the interpreter.
pub const INTERPRETED: StoreResourceLimits = StoreResourceLimits { regions: 0, ..DEFAULT_PROCESS_STORE_LIMITS };
/// Limits under which every block of generated code is translated before it first runs
/// (`docs/arch.md` §8.16).
pub const TRANSLATED: StoreResourceLimits = StoreResourceLimits { region_heat: 0, ..DEFAULT_PROCESS_STORE_LIMITS };

/// Runs `wasm` at `/bin/test` twice, with its generated code interpreted and with it translated,
/// and returns what the second run did, which must be what the first did: the two run the
/// same instructions.
pub fn run_wasm(wasm: &[u8], argv: &[&str], env: &[&str], stdin: &[u8]) -> RunOutput {
    assert!(argv == ["/bin/test"] && env.is_empty() && stdin.is_empty(), "only the plain run is done twice");
    let (interpreted, translated) = run_both(wasm);
    assert_eq!(interpreted.stdout, translated.stdout, "translated code wrote something else");
    translated
}

fn run_both(wasm: &[u8]) -> (RunOutput, RunOutput) {
    let interpreted = run_wasm_with_limits(wasm, INTERPRETED);
    let translated = run_wasm_with_limits(wasm, TRANSLATED);
    assert_eq!(interpreted.exit_code, translated.exit_code, "translated code ended differently");
    (interpreted, translated)
}

/// Reads `/proc/self/dyncall` (`docs/abi.md` §12.7) and writes it to stdout. `path` is the
/// name as a C string, `buf` 256 bytes to read into.
pub fn dump_counts(p: &mut WasmProg, path: i64, buf: i64) {
    let fd = p.local_i64();
    p.sys("SYS_openat", &[Arg::I32(linux::AT_FDCWD), Arg::I64(path), Arg::I32(linux::O_RDONLY), Arg::I32(0)]);
    p.local_set(fd);
    let n = p.local_i64();
    p.sys("SYS_read", &[Arg::WrapLocalI64(fd), Arg::I64(buf), Arg::I64(256)]);
    p.local_set(n);
    p.sys("SYS_write", &[Arg::I32(1), Arg::I64(buf), Arg::LocalI64(n)]);
    p.drop_top();
    p.sys("SYS_close", &[Arg::WrapLocalI64(fd)]);
    p.drop_top();
}

/// Where a guest's code is: the first mapping the kernel places is at `DYN_BASE`.
pub const CODE: u64 = DYN_BASE;

pub const RW: i32 = linux::PROT_READ | linux::PROT_WRITE;
pub const RX: i32 = linux::PROT_READ | linux::PROT_EXEC;

/// Generated functions, one after another from [`CODE`].
#[derive(Default)]
pub struct Code {
    words: Vec<u32>,
}

impl Code {
    /// Adds a function and returns its address.
    pub fn func(&mut self, words: &[u32]) -> u64 {
        let addr = CODE + 4 * self.words.len() as u64;
        self.words.extend_from_slice(words);
        addr
    }

    fn bytes(&self) -> Vec<u8> {
        self.words.iter().flat_map(|word| word.to_le_bytes()).collect()
    }
}

/// An argument of a call.
#[derive(Clone, Copy)]
pub enum V {
    I32(i32),
    I64(i64),
    F32(f32),
    F64(f64),
    /// A single-precision value given as its bits.
    F32Bits(u32),
}

/// The Wasm value type of a letter of an import name.
fn val_type(letter: char) -> u8 {
    match letter {
        'i' => 0x7f,
        'j' => 0x7e,
        'f' => 0x7d,
        'd' => 0x7c,
        other => panic!("`{other}` is not a type letter"),
    }
}

/// Maps one page at [`CODE`] with protection `prot` and copies `code` into it.
pub fn map(p: &mut WasmProg, code: &Code, prot: i32) {
    let bytes = code.bytes();
    let src = p.data(&bytes);
    let anon = linux::MAP_PRIVATE | linux::MAP_ANONYMOUS;
    let args = [Arg::I64(0), Arg::U64(PAGE_SIZE), Arg::I32(prot), Arg::I32(anon), Arg::I32(-1), Arg::I64(0)];
    p.sys("SYS_mmap", &args);
    p.drop_top();
    // memory.copy(CODE, src, len)
    p.u64_const(CODE);
    p.i64_const(src);
    p.i64_const(bytes.len() as i64);
    p.raw(&[0xfc, 0x0a, 0x00, 0x00]);
}

/// Calls `target` with `args` through the import `submilli.dyncall_<sig>`; `sig` is the result
/// letter, `_`, and a letter per parameter. A result is written to stdout as 8 bytes: an
/// `i32` sign-extended, a float as its bits.
pub fn call(p: &mut WasmProg, sig: &str, args: &[V], target: u64) {
    let (result, params) = sig.split_once('_').unwrap_or_else(|| panic!("bad signature `{sig}`"));
    let params = if params == "v" { "" } else { params };
    assert_eq!(params.len(), args.len(), "`{sig}` and its arguments");
    let mut types: Vec<u8> = params.chars().map(val_type).collect();
    types.push(0x7e);
    let results: Vec<u8> = if result == "v" { Vec::new() } else { result.chars().map(val_type).collect() };
    let import = p.import_func("submilli", &format!("dyncall_{sig}"), &types, &results);

    for (&arg, letter) in args.iter().zip(params.chars()) {
        match (arg, letter) {
            (V::I32(v), 'i') => p.i32_const(v),
            (V::I64(v), 'j') => p.i64_const(v),
            (V::F32(v), 'f') => p.raw(&[&[0x43][..], &v.to_le_bytes()].concat()),
            (V::F32Bits(v), 'f') => p.raw(&[&[0x43][..], &v.to_le_bytes()].concat()),
            (V::F64(v), 'd') => p.raw(&[&[0x44][..], &v.to_le_bytes()].concat()),
            _ => panic!("an argument of `{sig}` has the wrong type"),
        }
    }
    p.u64_const(target);
    p.call(import);
    // The result as an i64: extend_i32_s, reinterpret and extend_i32_u, or reinterpret.
    match result {
        "v" => return,
        "i" => p.raw(&[0xac]),
        "j" => {}
        "f" => p.raw(&[0xbc, 0xad]),
        "d" => p.raw(&[0xbd]),
        other => panic!("`{other}` is not a result letter"),
    }
    let loc = p.local_i64();
    p.local_set(loc);
    p.record_local_i64(loc);
}

/// The global a program with a kernel block has its `__stack_pointer` in.
pub const STACK_POINTER: u8 = 1;

/// Records the `__stack_pointer` of a program with a kernel block.
pub fn record_stack_pointer(p: &mut WasmProg) {
    let loc = p.local_i64();
    p.raw(&[0x23, STACK_POINTER]);
    p.local_set(loc);
    p.record_local_i64(loc);
}

/// `block (result i64) try_table (catch tag 0)`: what follows is left through the block, with
/// the tag's `i64`, when something below it throws `tag`.
pub fn try_catching(tag: u32) -> [u8; 8] {
    [0x02, 0x7e, 0x1f, 0x40, 0x01, 0x00, tag as u8, 0x00]
}

/// The end of what [`try_catching`] opened. It leaves what was thrown on the stack, or `-1`
/// if the code in between came to its end.
pub const CAUGHT: [u8; 4] = [0x0b, 0x42, 0x7f, 0x0b];

/// [`CAUGHT`] in `_start`, recorded.
pub fn record_caught(p: &mut WasmProg) {
    p.raw(&CAUGHT);
    let loc = p.local_i64();
    p.local_set(loc);
    p.record_local_i64(loc);
}

/// The body of a function that throws `tag` with `value`, the instructions of an `i64`: what
/// `longjmp` ends in (`docs/abi.md` §11).
pub fn throwing(tag: u32, value: &[u8]) -> Vec<u8> {
    [value, &[0x08, tag as u8]].concat()
}

/// Gives a program with a kernel block a `__submilli_signal_poll` that does what libc's does
/// (`docs/abi.md` §10.3), for handlers of type `void(void)`: each frame `SYS_sigdeliver`
/// returns becomes the stack while its handler runs, and goes to `SYS_rt_sigreturn` after.
pub fn with_signal_poll(p: &mut WasmProg) {
    let deliver = p.import_sys("SYS_sigdeliver");
    let sigreturn = p.import_sys("SYS_rt_sigreturn");
    let call = |b: &mut Vec<u8>, func: u32| {
        b.push(0x10);
        push_uleb(b, u64::from(func));
    };
    // Locals: 0 is the frame, 1 the stack pointer of the poll's caller.
    // loop { frame = SYS_sigdeliver(sp); if (frame == 0) return;
    let mut b = vec![0x03, 0x40, 0x23, STACK_POINTER];
    call(&mut b, deliver);
    b.extend_from_slice(&[0x22, 0x00, 0x50, 0x04, 0x40, 0x0f, 0x0b]);
    // saved = sp; sp = frame; frame->handler(); sp = saved;
    b.extend_from_slice(&[0x23, STACK_POINTER, 0x21, 0x01, 0x20, 0x00, 0x24, STACK_POINTER]);
    b.extend_from_slice(&[0x20, 0x00, 0x29, 0x03, 0x00, 0x11, 0x00, 0x00]);
    b.extend_from_slice(&[0x20, 0x01, 0x24, STACK_POINTER]);
    // SYS_rt_sigreturn(frame); }
    b.extend_from_slice(&[0x20, 0x00]);
    call(&mut b, sigreturn);
    b.extend_from_slice(&[0x1a, 0x0c, 0x00, 0x0b]);
    let _ = p.add_exported_func(EXPORT_SIGNAL_POLL, &[], &[], &[(2, 0x7e)], b);
}
