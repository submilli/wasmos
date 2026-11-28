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

The binaries were built on 2026-11-28, statically, with:

- libc: toolchain commit `743c26f` (signals v2 in libc, plan issue M0-09, with the signal poll
  kept out of line);
- postlink: toolchain commit `6068ac2` (plan issue M0-12), so every indirect call in them goes
  through a dynamic-call gate, the calls libc makes to signal handlers included;
- compiler and linker: the released `0.1` toolchain, because no toolchain with the M0-05
  compiler had been released yet.

That linker writes a version 1 target header, which the current postlink rejects. The major
version in each module's `submilli.target` section was changed from 1 to 2 between the linker
and postlink. Nothing else in the header differs.

These are stand-ins. When the pipeline can build fixtures (plan issues M0-16 and M0-19) they
should be rebuilt there and this note replaced by the toolchain digest.
