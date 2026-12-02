# Dynamic-call gate fixtures

Programs for `tests/dyncall_gate.rs`: ABI v2 binaries in which `postlink` has replaced every
indirect call with a call to a gate (`docs/abi.md` section 12.1).

| Fixture | What it checks |
|---|---|
| `dyncall` | a function pointer below `DYN_BASE` is called through the table; one at or above it is RV64 code, which the gate hands to the kernel's interpreter. Nothing is mapped at the address the program calls, so the process ends with `SIGSEGV` |
| `fork_through_pointer` | `fork` called through a function pointer: the call is gated and is a fork call site, and both the parent and the child come back through it |
| `busybox-v2.wasm` | a whole program. The test runs a shell script with a pipeline, a command substitution and a subshell |

The binaries were built the same way as the signal fixtures; see `../signals/README.md`.
`busybox-v2.wasm` is BusyBox 1.37.0 built by the `busybox` recipe of the packages repository
with that toolchain: 1867 functions, of which postlink instrumented 335 for `fork`, and 25
gates for 113 indirect calls.

These are stand-ins, to be rebuilt by the pipeline (plan issues M0-16 and M0-19).
