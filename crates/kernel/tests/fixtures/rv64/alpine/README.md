# Files of a stock distribution

Two files of Alpine Linux 3.22.0 for riscv64, exactly as the distribution ships them. Nothing
here was built or changed for the tests: that is the point of them (`docs/arch-plan.md`
M4-23).

| File | In the image | What it is |
| --- | --- | --- |
| `ld-musl-riscv64.elf` | `/lib/ld-musl-riscv64.so.1` | musl 1.2.5: the dynamic linker, which is also `libc.so` |
| `busybox.elf` | `/bin/busybox` | BusyBox 1.37.0, dynamically linked against it |

They are named `.elf` here because that is what the fixture checks take a RISC-V file to be
called; `crates/vm/tests/rv64_dynamic.rs` puts them in a root file system under their own
names. `crates/rv64-aot/tests/dynamic.rs` reads them too.

## Where they come from

`alpine-minirootfs-3.22.0-riscv64.tar.gz`, from
`https://dl-cdn.alpinelinux.org/alpine/v3.22/releases/riscv64/`, sha256
`ae050812fadcde048e9553004d0d037b2b9c0ec6be09f303db95768a2e35551b` (the digest
`../../manifest.json` records for the `alpine-3.22.0-riscv64` toolchain). To take them again:

```sh
tar -xzf alpine-minirootfs-3.22.0-riscv64.tar.gz ./lib/ld-musl-riscv64.so.1 ./bin/busybox
cp lib/ld-musl-riscv64.so.1 ld-musl-riscv64.elf
cp bin/busybox busybox.elf
```

musl is under the MIT license. BusyBox is under the GNU General Public License, version 2;
its source and Alpine's build recipe are in Alpine's `aports` repository (`main/busybox`,
branch `3.22-stable`).
