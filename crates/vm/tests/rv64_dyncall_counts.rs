//! M4-15: `/proc/<pid>/dyncall` counts what a process did in RV64 code (`docs/abi.md` §12.7):
//! calls into it through a gate, the instructions the interpreter completed, calls out to
//! function-table entries, and `ecall`s. A benchmark reads it around the part it measures.

// A failed step in a test should stop it with a message; offsets are computed freely.
#![allow(clippy::panic, clippy::arithmetic_side_effects, clippy::indexing_slicing)]

mod rv64_dyncall;
mod support;

use rv64_dyncall::asm::{ECALL, addi};
use rv64_dyncall::{A0, A7, Code, Guest, RET, bne, calling, dump_counts};
use support::{WasmProg, nr, run_wasm};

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
    // What ran as translated code depends on the tier's setting, and so do those lines.
    let stdout = String::from_utf8_lossy(&out.stdout);
    let of_the_gate: Vec<&str> = stdout
        .lines()
        .filter(|line| ["entries", "instructions", "callouts", "ecalls"].iter().any(|name| line.starts_with(name)))
        .collect();
    assert_eq!(
        of_the_gate,
        ["entries 0", "instructions 0", "callouts 0", "ecalls 0", "entries 4", "instructions 54", "callouts 1", "ecalls 1"]
    );
    assert_eq!(stdout.lines().count(), 16, "eight counts in each: {stdout}");
}
