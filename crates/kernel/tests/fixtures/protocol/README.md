# Postlink Fork-Protocol Fixtures

Real ABI v2 WebAssembly executables built from the 14 fork unwind/rewind fixtures in `wasmos-pkgs/toolchain`'s `postlink/0.1.0/src/crates/postlink/tests/protocol.rs` (plan issue M0-17).

Whereas `postlink`'s unit tests execute these fixtures against a single-Store mock host, these executables wrap the exact same WAT function bodies with real Linux syscalls (`linux.SYS_fork`, `linux.SYS_wait4`, `linux.SYS_write`, `linux.SYS_exit_group`), rewrite them through `wasmos-postlink`, and run them end-to-end under the real WasmOS kernel. Each parent waits for its child before returning `4242` (child returns `0`), producing a deterministic child-first traversal of all $2^k$ process-tree branches.

## Rebuilding

```sh
python3 crates/kernel/tests/fixtures/protocol/build_protocol_fixtures.py \
  --postlink /path/to/toolchain/bin/wasmos-postlink
```

`scripts/rebuild-fixtures.py` invokes this script automatically when rebuilding committed fixtures.
