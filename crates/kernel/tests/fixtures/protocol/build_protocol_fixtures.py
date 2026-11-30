#!/usr/bin/env python3
"""Build real ABI v2 Wasm executables from postlink's protocol.rs fork fixtures.

Each fixture mirrors the corresponding WAT body in
`wasmos-toolchain/postlink/0.1.0/src/crates/postlink/tests/protocol.rs`, wrapped
with real Linux syscalls (`SYS_fork`, `SYS_wait4`, `SYS_write`, `SYS_exit_group`)
so that every unwind/rewind case runs under the real WasmOS kernel rather than
only under postlink's mock host.
"""

from __future__ import annotations

import argparse
import pathlib
import shutil
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent

PARENT_RESULT = 4242
CHILD_RESULT = 0

HARNESS_HEADER = r"""(module
  (import "submilli" "memory" (memory i64 6))
  (import "linux" "SYS_fork" (func $sys_fork (result i64)))
  (import "linux" "SYS_wait4" (func $sys_wait4 (param i32 i64 i32 i64) (result i64)))
  (import "linux" "SYS_write" (func $sys_write (param i32 i64 i64) (result i64)))
  (import "linux" "SYS_exit_group" (func $sys_exit_group (param i32) (result i64)))
  (global $__stack_pointer (export "__stack_pointer") (mut i64) (i64.const 0x30000))
  (global $__tls_base (export "__tls_base") (mut i64) (i64.const 0x20000))

  ;; Linear memory layout (all inside the 6-page static image):
  ;;   0x10000..0x10100: result slots 0..31 (8 bytes each)
  ;;   0x10100..0x10200: scratch for atomic fixture
  ;;   0x103F0:          max_slot + 1 (i64)
  ;;   0x10400:          log count (i64)
  ;;   0x10408..0x10800: log entries (i64 each)
  ;;   0x10800:          wait4 wstatus scratch
  ;;   0x11000..0x12000: ASCII output buffer
  ;;   0x12000..0x12040: decimal digit scratch

  (func $fork (result i64)
    (local $pid i64)
    (local $st i32)
    (local.set $pid (call $sys_fork))
    (if (i64.lt_s (local.get $pid) (i64.const 0))
      (then (drop (call $sys_exit_group (i32.const 2)))))
    (if (i64.eqz (local.get $pid))
      (then (return (i64.const 0))))
    (drop (call $sys_wait4 (i32.wrap_i64 (local.get $pid)) (i64.const 0x10800) (i32.const 0) (i64.const 0)))
    (local.set $st (i32.load (i64.const 0x10800)))
    (if (i32.ne (local.get $st) (i32.const 0))
      (then (drop (call $sys_exit_group (i32.const 3)))))
    (i64.const 4242))

  (func $put (param $slot i64) (param $v i64)
    (local $n i64)
    (i64.store
      (i64.add (i64.const 0x10000) (i64.mul (local.get $slot) (i64.const 8)))
      (local.get $v))
    (local.set $n (i64.add (local.get $slot) (i64.const 1)))
    (if (i64.gt_u (local.get $n) (i64.load (i64.const 0x103F0)))
      (then (i64.store (i64.const 0x103F0) (local.get $n)))))

  (func $log (param $v i64)
    (local $cnt i64)
    (local.set $cnt (i64.load (i64.const 0x10400)))
    (i64.store
      (i64.add (i64.const 0x10408) (i64.mul (local.get $cnt) (i64.const 8)))
      (local.get $v))
    (i64.store (i64.const 0x10400) (i64.add (local.get $cnt) (i64.const 1))))

  (func $emit_byte (param $pos i64) (param $b i32) (result i64)
    (i32.store8 (i64.add (i64.const 0x11000) (local.get $pos)) (local.get $b))
    (i64.add (local.get $pos) (i64.const 1)))

  (func $emit_i64 (param $pos i64) (param $val i64) (result i64)
    (local $u i64)
    (local $n i64)
    (local $i i64)
    (if (i64.lt_s (local.get $val) (i64.const 0))
      (then
        (local.set $pos (call $emit_byte (local.get $pos) (i32.const 45))) ;; '-'
        (local.set $u (i64.sub (i64.const 0) (local.get $val))))
      (else
        (local.set $u (local.get $val))))
    (if (i64.eqz (local.get $u))
      (then
        (return (call $emit_byte (local.get $pos) (i32.const 48))))) ;; '0'
    (loop $digits
      (i32.store8
        (i64.add (i64.const 0x12000) (local.get $n))
        (i32.add (i32.const 48) (i32.wrap_i64 (i64.rem_u (local.get $u) (i64.const 10)))))
      (local.set $u (i64.div_u (local.get $u) (i64.const 10)))
      (local.set $n (i64.add (local.get $n) (i64.const 1)))
      (br_if $digits (i64.ne (local.get $u) (i64.const 0))))
    (local.set $i (local.get $n))
    (loop $rev
      (local.set $i (i64.sub (local.get $i) (i64.const 1)))
      (local.set $pos
        (call $emit_byte (local.get $pos)
          (i32.load8_u (i64.add (i64.const 0x12000) (local.get $i)))))
      (br_if $rev (i64.ne (local.get $i) (i64.const 0))))
    (local.get $pos))

  ;; Emit "log=a,b slots=x,y\n"
  (func $emit_summary
    (local $pos i64)
    (local $i i64)
    (local $cnt i64)
    ;; "log="
    (local.set $pos (call $emit_byte (local.get $pos) (i32.const 108)))
    (local.set $pos (call $emit_byte (local.get $pos) (i32.const 111)))
    (local.set $pos (call $emit_byte (local.get $pos) (i32.const 103)))
    (local.set $pos (call $emit_byte (local.get $pos) (i32.const 61)))
    (local.set $cnt (i64.load (i64.const 0x10400)))
    (local.set $i (i64.const 0))
    (block $log_done
      (loop $log_loop
        (br_if $log_done (i64.ge_u (local.get $i) (local.get $cnt)))
        (if (i64.ne (local.get $i) (i64.const 0))
          (then (local.set $pos (call $emit_byte (local.get $pos) (i32.const 44)))))
        (local.set $pos
          (call $emit_i64 (local.get $pos)
            (i64.load (i64.add (i64.const 0x10408) (i64.mul (local.get $i) (i64.const 8))))))
        (local.set $i (i64.add (local.get $i) (i64.const 1)))
        (br $log_loop)))
    ;; " slots="
    (local.set $pos (call $emit_byte (local.get $pos) (i32.const 32)))
    (local.set $pos (call $emit_byte (local.get $pos) (i32.const 115)))
    (local.set $pos (call $emit_byte (local.get $pos) (i32.const 108)))
    (local.set $pos (call $emit_byte (local.get $pos) (i32.const 111)))
    (local.set $pos (call $emit_byte (local.get $pos) (i32.const 116)))
    (local.set $pos (call $emit_byte (local.get $pos) (i32.const 115)))
    (local.set $pos (call $emit_byte (local.get $pos) (i32.const 61)))
    (local.set $cnt (i64.load (i64.const 0x103F0)))
    (local.set $i (i64.const 0))
    (block $slot_done
      (loop $slot_loop
        (br_if $slot_done (i64.ge_u (local.get $i) (local.get $cnt)))
        (if (i64.ne (local.get $i) (i64.const 0))
          (then (local.set $pos (call $emit_byte (local.get $pos) (i32.const 44)))))
        (local.set $pos
          (call $emit_i64 (local.get $pos)
            (i64.load (i64.add (i64.const 0x10000) (i64.mul (local.get $i) (i64.const 8))))))
        (local.set $i (i64.add (local.get $i) (i64.const 1)))
        (br $slot_loop)))
    (local.set $pos (call $emit_byte (local.get $pos) (i32.const 10)))
    (drop (call $sys_write (i32.const 1) (i64.const 0x11000) (local.get $pos))))
"""

HARNESS_FOOTER = r"""
  (func $_entry (export "_start")
    (call $body_start)
    (call $emit_summary)
    (drop (call $sys_exit_group (i32.const 0))))
  (@custom "submilli.target" "smli\02\00\00\00\00\00\00\00\00\00\00\00")
)
"""

# All 14 fork unwind/rewind fixtures from postlink/0.1.0/src/crates/postlink/tests/protocol.rs.
# Every function body mirrors protocol.rs verbatim, renaming only `$start` -> `$body_start`.
FIXTURES: list[tuple[str, str, list[str]]] = [
    (
        "straight_line",
        r"""  (func $body_start
    (call $log (i64.const 1))
    (call $put (i64.const 0) (call $fork))
    (call $log (i64.const 2)))""",
        [
            "log=1,2 slots=0",
            "log=1,2 slots=4242",
        ],
    ),
    (
        "operand_stack",
        r"""  (func $body_start (local $x i64)
    (local.set $x (i64.const 7))
    (call $put (i64.const 0)
      (i64.add (i64.mul (local.get $x) (i64.const 6)) (call $fork)))
    (call $put (i64.const 1) (local.get $x)))""",
        [
            "log= slots=42,7",
            "log= slots=4284,7",
        ],
    ),
    (
        "nested_scalar_locals",
        r"""  (func $leaf (param $a i64) (result i64)
    (local $f f64) (local $g f32) (local $i i32)
    (local.set $f (f64.const 1.5))
    (local.set $g (f32.const 2.5))
    (local.set $i (i32.const 9))
    (call $log (i64.const 10))
    (local.set $a (i64.add (local.get $a) (call $fork)))
    (call $log (i64.const 11))
    (call $put (i64.const 4) (i64.trunc_f64_s (f64.mul (local.get $f) (f64.const 2))))
    (call $put (i64.const 5) (i64.trunc_f32_s (local.get $g)))
    (call $put (i64.const 6) (i64.extend_i32_s (local.get $i)))
    (local.get $a))
  (func $mid (param $a i64) (result i64)
    (local $t i64)
    (local.set $t (i64.const 100))
    (call $log (i64.const 20))
    (i64.add (local.get $t) (call $leaf (i64.add (local.get $a) (i64.const 1)))))
  (func $body_start
    (call $put (i64.const 0) (call $mid (i64.const 5)))
    (call $log (i64.const 30)))""",
        [
            "log=20,10,11,30 slots=106,0,0,0,3,2,9",
            "log=20,10,11,30 slots=4348,0,0,0,3,2,9",
        ],
    ),
    (
        "fork_in_loop",
        r"""  (func $body_start (local $i i64) (local $acc i64)
    (loop $l
      (call $log (local.get $i))
      (local.set $acc
        (i64.add (i64.mul (local.get $acc) (i64.const 3)) (call $fork)))
      (local.set $i (i64.add (local.get $i) (i64.const 1)))
      (br_if $l (i64.lt_u (local.get $i) (i64.const 3))))
    (call $put (i64.const 0) (local.get $acc)))""",
        # Child-first DFS over 3 forks (d0, d1, d2) in {0, 4242}: acc = ((d0*3 + d1)*3 + d2)
        [
            f"log=0,1,2 slots={((d0 * 3 + d1) * 3 + d2)}"
            for d0 in (0, 4242)
            for d1 in (0, 4242)
            for d2 in (0, 4242)
        ],
    ),
    (
        "fork_in_if",
        r"""  (func $branchy (param $sel i64) (result i64)
    (if (result i64) (i64.eqz (local.get $sel))
      (then (call $log (i64.const 1)) (i64.add (i64.const 1000) (call $fork)))
      (else (call $log (i64.const 2)) (i64.sub (i64.const 2000) (call $fork)))))
  (func $body_start
    (call $put (i64.const 0) (call $branchy (i64.const 0)))
    (call $put (i64.const 1) (call $branchy (i64.const 1))))""",
        [
            f"log=1,2 slots={1000 + d0},{2000 - d1}"
            for d0 in (0, 4242)
            for d1 in (0, 4242)
        ],
    ),
    (
        "fork_br_table",
        r"""  (func $sw (param $k i32) (result i64)
    (local $r i64)
    (block $out
      (block $b2
        (block $b1
          (block $b0
            (br_table $b0 $b1 $b2 (local.get $k)))
          (local.set $r (i64.add (i64.const 10) (call $fork)))
          (br $out))
        (local.set $r (i64.const 77))
        (br $out))
      (local.set $r (i64.sub (i64.const 5) (call $fork))))
    (local.get $r))
  (func $body_start
    (call $put (i64.const 0) (call $sw (i32.const 0)))
    (call $put (i64.const 1) (call $sw (i32.const 1)))
    (call $put (i64.const 2) (call $sw (i32.const 2))))""",
        [
            f"log= slots={10 + d0},77,{5 - d1}"
            for d0 in (0, 4242)
            for d1 in (0, 4242)
        ],
    ),
    (
        "fork_indirect_call",
        r"""  (type $cb (func (param i64) (result i64)))
  (table $t i64 4 4 funcref)
  (elem (table $t) (i64.const 2) func $forker $plain)
  (func $forker (type $cb) (i64.add (local.get 0) (call $fork)))
  (func $plain (type $cb) (i64.mul (local.get 0) (i64.const 2)))
  (func $apply (param $f i64) (param $x i64) (result i64)
    (call $log (local.get $f))
    (call_indirect $t (type $cb) (local.get $x) (local.get $f)))
  (func $body_start
    (call $put (i64.const 0) (call $apply (i64.const 2) (i64.const 50)))
    (call $put (i64.const 1) (call $apply (i64.const 3) (i64.const 50))))""",
        [
            "log=2,3 slots=50,100",
            "log=2,3 slots=4292,100",
        ],
    ),
    (
        "fork_try_table",
        r"""  (tag $e (param i64))
  (func $thrower (param $x i64)
    (call $log (i64.const 5))
    (throw $e (i64.add (local.get $x) (call $fork))))
  (func $body_start (local $v i64)
    (local.set $v
      (block $h (result i64)
        (try_table (catch $e $h)
          (call $log (i64.const 1))
          (call $thrower (i64.const 300)))
        (i64.const -1)))
    (call $put (i64.const 0) (local.get $v))
    (drop
      (block $h2 (result i64)
        (try_table (catch $e $h2)
          (call $put (i64.const 1) (i64.add (i64.const 9) (call $fork))))
        (i64.const 0))))""",
        [
            f"log=1,5 slots={300 + d0},{9 + d1}"
            for d0 in (0, 4242)
            for d1 in (0, 4242)
        ],
    ),
    (
        "tail_call_fork",
        r"""  (func $forker (param $x i64) (result i64)
    (i64.add (local.get $x) (call $fork)))
  (func $tail (param $x i64) (result i64)
    (call $log (i64.const 3))
    (return_call $forker (i64.mul (local.get $x) (i64.const 2))))
  (func $body_start
    (call $put (i64.const 0) (call $tail (i64.const 21))))""",
        [
            "log=3 slots=42",
            "log=3 slots=4284",
        ],
    ),
    (
        "recursive_fork",
        r"""  (func $rec (param $n i64) (result i64)
    (if (result i64) (i64.eqz (local.get $n))
      (then (i64.const 1))
      (else
        (i64.add
          (i64.mul (local.get $n) (call $fork))
          (call $rec (i64.sub (local.get $n) (i64.const 1)))))))
  (func $body_start
    (call $put (i64.const 0) (call $rec (i64.const 3))))""",
        [
            f"log= slots={3 * d3 + 2 * d2 + 1 * d1 + 1}"
            for d3 in (0, 4242)
            for d2 in (0, 4242)
            for d1 in (0, 4242)
        ],
    ),
    (
        "atomics_in_fork",
        r"""  (func $body_start (local $old i64)
    (i64.atomic.store (i64.const 0x10100) (i64.const 5))
    (local.set $old (i64.atomic.rmw.add (i64.const 0x10100) (i64.const 3)))
    (call $put (i64.const 0)
      (i64.add (i64.atomic.load (i64.const 0x10100)) (call $fork)))
    (drop (i64.atomic.rmw.cmpxchg (i64.const 0x10100) (i64.const 8) (i64.const 99)))
    (call $put (i64.const 1) (i64.atomic.load (i64.const 0x10100)))
    (call $put (i64.const 2)
      (i64.extend_i32_u (i32.atomic.rmw8.xchg_u (i64.const 0x10108) (i32.const 7))))
    (i32.atomic.store16 (i64.const 0x10110) (i32.const 513))
    (call $put (i64.const 3)
      (i64.add
        (i64.atomic.load32_u (i64.const 0x10110))
        (i64.atomic.rmw16.sub_u (i64.const 0x10110) (i64.const 1))))
    (atomic.fence)
    (call $put (i64.const 4) (local.get $old)))""",
        [
            "log= slots=8,99,0,1026,5",
            "log= slots=4250,99,0,1026,5",
        ],
    ),
    (
        "vector_across_fork",
        r"""  (func $body_start (local $v v128)
    (local.set $v (i64x2.splat (i64.const 11)))
    (call $put (i64.const 0) (call $fork))
    (call $put (i64.const 1) (i64x2.extract_lane 1 (local.get $v)))
    (call $put (i64.const 2)
      (i64x2.extract_lane 0
        (i64x2.add (local.get $v) (i64x2.splat (call $fork))))))""",
        [
            f"log= slots={d0},11,{11 + d1}"
            for d0 in (0, 4242)
            for d1 in (0, 4242)
        ],
    ),
    (
        "block_if_params",
        r"""  (type $two (func (param i64 i64) (result i64)))
  (func $body_start
    i64.const 0
    i64.const 6
    i64.const 7
    block (type $two)
      i64.mul
      call $fork
      i64.add
    end
    call $put
    i64.const 1
    i64.const 100
    i32.const 1
    if (param i64) (result i64)
      call $fork
      i64.add
    else
      i64.const 1
      i64.add
    end
    call $put)""",
        [
            f"log= slots={42 + d0},{100 + d1}"
            for d0 in (0, 4242)
            for d1 in (0, 4242)
        ],
    ),
    (
        "shifted_globals",
        r"""  (global $counter (mut i64) (i64.const 100))
  (global $step i64 (i64.const 3))
  (export "counter" (global $counter))
  (func $bump (result i64)
    (global.set $counter (i64.add (global.get $counter) (global.get $step)))
    (global.get $counter))
  (func $body_start
    (drop (call $bump))
    (call $put (i64.const 0) (i64.add (global.get $counter) (call $fork)))
    (call $put (i64.const 1) (call $bump)))""",
        [
            "log= slots=103,106",
            "log= slots=4345,106",
        ],
    ),
]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--postlink",
        type=pathlib.Path,
        required=True,
        help="Path to `wasmos-postlink` binary.",
    )
    parser.add_argument(
        "--wasm-tools",
        type=pathlib.Path,
        default=None,
        help="Path to `wasm-tools` binary (defaults to PATH lookup).",
    )
    args = parser.parse_args()

    wasm_tools = str(args.wasm_tools) if args.wasm_tools else shutil.which("wasm-tools")
    if not wasm_tools:
        raise SystemExit("`wasm-tools` not found in PATH; install with `cargo install wasm-tools`.")

    postlink = str(args.postlink.resolve())
    for name, body, expected_lines in FIXTURES:
        wat_path = HERE / f"{name}.wat"
        raw_wasm = HERE / f"{name}.raw.wasm"
        out_wasm = HERE / f"{name}.wasm"
        exp_path = HERE / f"{name}.expected"

        wat_source = HARNESS_HEADER + "\n" + body + "\n" + HARNESS_FOOTER
        wat_path.write_text(wat_source, encoding="utf-8")

        subprocess.run([wasm_tools, "parse", str(wat_path), "-o", str(raw_wasm)], check=True)
        subprocess.run([postlink, str(raw_wasm), "-o", str(out_wasm)], check=True)
        raw_wasm.unlink(missing_ok=True)

        exp_text = "\n".join(expected_lines) + "\nstatus 0\n"
        exp_path.write_text(exp_text, encoding="utf-8")
        print(f"Built protocol/{name}.wasm ({out_wasm.stat().st_size} bytes)")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
