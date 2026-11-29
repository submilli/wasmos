# ABI v2 signal fixtures

Small C programs that exercise signal delivery (`docs/abi.md` section 10), with the output each
must produce. `tests/signals_v2.rs` runs every `NAME.wasm` under the kernel and compares its
output and exit status with `NAME.expected`.

| Program | What it checks |
|---|---|
| `raise` | a handler runs before `raise` returns |
| `siginfo` | a three-argument handler gets `siginfo_t` and a `ucontext_t` describing the interrupted stack |
| `mask` | a blocked signal stays pending and is delivered when unblocked, under the handler's mask |
| `resethand` | `SA_NODEFER` and `SA_RESETHAND`; the second signal takes the default action |
| `nested` | a handler interrupted by another handler |
| `altstack` | `SA_ONSTACK`, and `sigaltstack` reporting and refusing changes while on the stack |
| `longjmp` | `siglongjmp` out of a handler restores the mask |
| `sigsuspend` | the handler runs under the temporary mask and the original mask comes back |
| `ucmask` | a handler changes the mask it returns to by editing `uc_sigmask` |
| `restart_thread` | a blocked `read` interrupted from another thread restarts with `SA_RESTART` and fails with `EINTR` without it |
| `fork_in_handler` | `fork` inside a handler fails with `ENOSYS` |

## Where the binaries come from

All but the last two are the programs of `musl/1.2.5/tests/sigtest` in the toolchain repository,
where they also pass against a test host that plays the kernel's part. The lines that host
prints (`[kernel sees sig_depth=N]`) are removed from the expected output here.

The binaries are built statically via `scripts/rebuild-fixtures.py` against the published `wasmos-pkgs/toolchain` ABI v2 release (`0.2.0`, pinned to `abi-v2.0.0`). Provenance (toolchain release digest and per-fixture SHA-256) is recorded in `../manifest.json` and enforced by `scripts/check-fixtures.py --require-sha256-digest`.
