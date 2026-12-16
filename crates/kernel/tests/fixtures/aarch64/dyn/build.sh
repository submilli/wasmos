#!/bin/sh
# Rebuilds the dynamically linked AArch64 fixtures in this directory. Needs Zig 0.16.0, as
# ../build.sh does. The shared objects are named `.elf` here, which is what the fixture
# checks take a AArch64 file to be called; the tests install them under their sonames.
#
# After a rebuild, update each binary's sha256 and size in ../../manifest.json.
set -eu
cd "$(dirname "$0")"
FLAGS="-target aarch64-linux-musl -O2 -s -w -fno-sanitize=undefined"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
zig cc $FLAGS -shared -fPIC -Wl,-soname,libgreet.so -o "$work/libgreet.so" libgreet.c
zig cc $FLAGS -shared -fPIC -Wl,-soname,plugin.so -o "$work/plugin.so" plugin.c "$work/libgreet.so"
# Position-independent, as a distribution builds its programs.
zig cc $FLAGS -fPIE -pie -rdynamic -o dynamic.elf dynamic.c "$work/libgreet.so"
# And at the address the linker chose, with copy relocations for the library's data.
zig cc $FLAGS -fno-pie -no-pie -rdynamic -o dynamicfixed.elf dynamic.c "$work/libgreet.so"
# A program that generates code and runs it (`docs/arch.md` section 8.16), some of it next to
# the code of `libgreet.so`, which it opens.
zig cc $FLAGS -fPIE -pie -dynamic -rdynamic -o jit.elf jit.c
# The same program linked statically, which has no library to open.
zig cc $FLAGS -static -o jitstatic.elf jit.c
cp "$work/libgreet.so" libgreet.elf
cp "$work/plugin.so" plugin.elf
