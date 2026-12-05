# Upstream `riscv-tests` binaries (`arch-plan.md` M4-05)

User-mode RV64GC ISA conformance binaries built from
[`riscv-software-src/riscv-tests`](https://github.com/riscv-software-src/riscv-tests) at
commit `fbf2e99730936310d54ed356467d2178d05d3328` with Zig 0.16.0.

| Suite | Count | ISA |
| --- | ---: | --- |
| `rv64ui` | 54 | Base integer (64-bit) |
| `rv64um` | 13 | Integer multiply/divide |
| `rv64ua` | 19 | Atomics (`lr`/`sc`, `amo*`) |
| `rv64uf` | 11 | Single-precision floating point |
| `rv64ud` | 12 | Double-precision floating point |
| `rv64uc` | 1 | Compressed instructions (`rvc`) |

## User-mode environment (`env/`)

- `env/riscv_test.h` defines `RVTEST_PASS` as Linux `exit(0)` (syscall 93) and `RVTEST_FAIL`
  as `exit(TESTNUM)` (clamped to 1 if `TESTNUM` is 0 or a multiple of 256).
- `env/link.ld` places `.text` at `0x10000` (above `MIN_IMAGE_START`, `docs/abi.md` §3) so
  the same binaries run both in the interpreter (`crates/rv64/tests/riscv_tests.rs`) and
  ahead-of-time translated under the kernel (`crates/vm/tests/rv64_riscv_tests.rs`).
- Every suite is assembled with `-mcpu=baseline_rv64-c` (`rv64g`, matching upstream
  `isa/Makefile`) so 32-bit instructions stay uncompressed while `rv64uc/rvc.S` enables
  `.option rvc` explicitly.
- The four `fflags` comparisons (`bne a1, a2, fail;`) in upstream
  `isa/macros/scalar/test_macros.h` are stripped at build time because WasmOS uses
  WebAssembly's floating-point model with canonical NaNs and no accrued exception flags
  (`docs/arch.md` §8.4, M4-03).

## Rebuilding

```sh
git clone https://github.com/riscv-software-src/riscv-tests /tmp/riscv-tests
git -C /tmp/riscv-tests checkout fbf2e99730936310d54ed356467d2178d05d3328
python3 crates/rv64/tests/riscv-tests/build.py /tmp/riscv-tests
```

`build.py` regenerates every `.elf` and updates `manifest.json` with exact byte sizes and
SHA-256 digests.
