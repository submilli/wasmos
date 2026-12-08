#!/bin/sh
# Rebuilds the RISC-V fixtures in this directory. Needs Zig 0.16.0, whose bundled clang, lld and
# musl are the whole toolchain: the output depends on nothing installed on the host.
#
# After a rebuild, update each binary's sha256 and size in ../manifest.json
# (python3 scripts/check-fixtures.py prints what it found) and re-run the tests.
set -eu
cd "$(dirname "$0")"
FLAGS="-target riscv64-linux-musl -O2 -s -w -fno-sanitize=undefined"
zig cc $FLAGS -static -o torture.elf torture.c
# Position-independent, so the image is loaded at an address the linker did not choose.
zig cc $FLAGS -static -fPIE -pie -o process.elf process.c
zig c++ $FLAGS -static -o exceptions.elf exceptions.cpp
zig cc $FLAGS -static -o crash.elf crash.c
zig cc $FLAGS -static -o signals.elf signals.c
zig cc $FLAGS -static -o threads.elf threads.c
zig cc $FLAGS -static -o goruntime.elf goruntime.c
zig cc $FLAGS -static -o openflags.elf openflags.c
zig cc $FLAGS -static -o tables.elf tables.c
# The same program with its `.far` section 64 MiB above the rest.
zig cc $FLAGS -static -Wl,-T,tables-far.ld -o tablesfar.elf tables.c
# With the vector extension, which the compiler also uses for loops of its own and in musl.
zig cc $FLAGS -mcpu=baseline_rv64+v -static -o vector.elf vector.c
