//! M4-15: `/proc/<pid>/dyncall` counts what a process did in RV64 code (`docs/abi.md` §12.7):
//! calls into it through a gate, the instructions the interpreter completed, calls out to
//! function-table entries, and `ecall`s. A benchmark reads it around the part it measures.

// A failed step in a test should stop it with a message; offsets are computed freely.
#![allow(clippy::panic, clippy::arithmetic_side_effects, clippy::indexing_slicing)]

mod rv64_dyncall;
mod support;

use rv64_dyncall::asm::{ECALL, addi};
use rv64_dyncall::{A0, A7, Code, Guest, RET, bne, calling};
use support::{Arg, WasmProg, linux, nr, run_wasm};

/// Reads `/proc/self/dyncall` and writes it to stdout.
fn dump_counts(p: &mut WasmProg, path: i64, buf: i64) {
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

#[test]
fn proc_dyncall_counts_entries_instructions_callouts_and_ecalls() {
    let mut p = WasmProg::new();
    let nothing = p.add_table_func(&[], &[], &[], Vec::new());
    let path = p.cstr("/proc/self/dyncall");
    let buf = p.scratch(256);

    let mut code = Code::default();
    // 1 + 10 × 2 + 1 = 22 instructions.
    let count_down = code.func(&[addi(A0, 0, 10), addi(A0, A0, -1), bne(A0, 0, -4), RET]);
    // Seven instructions, the jump to the table entry among them, and one call out.
    let via_table = code.func(&calling(nothing, 16, &[], &[]));
    // Three instructions, the `ecall` among them, and one `ecall`.
    let getpid = code.func(&[addi(A7, 0, nr::GETPID as i32), ECALL, RET]);

    let mut guest = Guest::from_prog(p, &code);
    dump_counts(&mut guest.p, path, buf);
    guest.call("v_v", &[], count_down);
    guest.call("v_v", &[], count_down);
    guest.call("v_v", &[], via_table);
    guest.call("v_v", &[], getpid);
    dump_counts(&mut guest.p, path, buf);

    let out = run_wasm(&guest.p.finish(), &["/bin/test"], &[], b"");
    assert_eq!(out.exit_code, 0, "crashes: {:#?}", out.crashes);
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "entries 0\ninstructions 0\ncallouts 0\necalls 0\n\
         entries 4\ninstructions 54\ncallouts 1\necalls 1\n"
    );
}
