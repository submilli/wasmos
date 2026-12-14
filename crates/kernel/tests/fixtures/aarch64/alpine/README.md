# Files of a stock distribution

Two files of Alpine Linux 3.22.0 for aarch64, exactly as the distribution ships them. Nothing
here was built or changed for the tests: that is the point of them.

| File | In the image | What it is |
| --- | --- | --- |
| `ld-musl-aarch64.elf` | `/lib/ld-musl-aarch64.so.1` | musl 1.2.5: the dynamic linker, which is also `libc.so` |
| `busybox.elf` | `/bin/busybox` | BusyBox 1.37.0, dynamically linked against it |

They are named `.elf` here because that is what the fixture checks take an AArch64 file to be
called; `crates/vm/tests/aarch64_dynamic.rs` puts them in a root file system under their own
names. `crates/aarch64-aot/tests/dynamic.rs` reads them too.

## Where they come from

`alpine-minirootfs-3.22.0-aarch64.tar.gz`, from
`https://dl-cdn.alpinelinux.org/alpine/v3.22/releases/aarch64/`, sha256
`74eaa1f80aceb35a69f26a7772cd22848a51921323a32b2ae057b2a4c8188fd5` (the digest
`../../manifest.json` records for the `alpine-3.22.0-aarch64` toolchain). To take them again:

```sh
tar -xzf alpine-minirootfs-3.22.0-aarch64.tar.gz ./lib/ld-musl-aarch64.so.1 ./bin/busybox
cp lib/ld-musl-aarch64.so.1 ld-musl-aarch64.elf
cp bin/busybox busybox.elf
```

musl is under the MIT license. BusyBox is under the GNU General Public License, version 2;
its source and Alpine's build recipe are in Alpine's `aports` repository (`main/busybox`,
branch `3.22-stable`).
