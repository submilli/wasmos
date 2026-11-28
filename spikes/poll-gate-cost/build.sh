#!/bin/sh
# Build the experiment variants of busybox and of the Python libraries.
#
#   POLLS_WORK   scratch directory. Expects the original guest binaries in $POLLS_WORK/in:
#                busybox, python3.13, libpython3.13.so.1.0, libc.so (extracted from the image layers).
#
# Writes the variants to $POLLS_WORK/out, which hostbench.py mounts into the guest at /x.
W="${POLLS_WORK:?set POLLS_WORK to a scratch directory}"
HERE="$(cd "$(dirname "$0")" && pwd)"
R="python3 $HERE/rewrite.py"
set -e

mkdir -p "$W/wat" "$W/out"
for pair in busybox:busybox python:python3.13 libpython:libpython3.13.so.1.0 libc:libc.so; do
  m="${pair%%:*}"; f="${pair##*:}"
  [ -f "$W/wat/$m.wat" ] || wasm-tools print "$W/in/$f" -o "$W/wat/$m.wat"
done

# variant <module> <name> <rewrite args...>
variant() {
  m="$1"; name="$2"; shift 2
  mkdir -p "$W/out/$name"
  $R "$W/wat/$m.wat" "$W/out/$name/$m.wat" "$@"
  wasm-tools parse "$W/out/$name/$m.wat" -o "$W/out/$name/$m.wasm"
  wasm-tools validate --features all "$W/out/$name/$m.wasm"
  rm "$W/out/$name/$m.wat"
}

# busybox (static): round trip, engine safepoint export, polls in five addressing forms, gates, both
variant busybox base
variant busybox safepoint  --safepoint export
variant busybox poll-tls   --poll tls
variant busybox poll-const --poll const:160000
variant busybox poll-imp   --poll addimport
variant busybox poll-gimp  --poll gimp
variant busybox poll-gdef  --poll gdef
variant busybox gate       --gate
variant busybox both-imp   --poll addimport --gate

# python (dynamic): launcher, libpython and libc; the run path points at the variant directory
pyvariant() {
  name="$1"; shift
  variant python $name --rpath /x/$name
  variant libpython $name --rpath /x/$name "$@"
  variant libc $name "$@"
}
pyvariant py-base
variant python py-safepoint --rpath /x/py-safepoint --safepoint import
variant libpython py-safepoint --rpath /x/py-safepoint --safepoint import
variant libc py-safepoint --safepoint export
pyvariant py-poll --poll import
pyvariant py-gimp --poll gimp
pyvariant py-gdef --poll gdef
pyvariant py-gate --gate
pyvariant py-both --poll import --gate

for d in "$W"/out/*; do
  if [ -f "$d/busybox.wasm" ]; then
    # busybox picks its applet from argv[0], so the file must be named "busybox"
    cp "$d/busybox.wasm" "$d/busybox"
    chmod +x "$d/busybox"
  fi
  if [ -f "$d/libpython.wasm" ]; then
    cp "$d/libpython.wasm" "$d/libpython3.13.so.1.0"
    ln -sf libpython3.13.so.1.0 "$d/libpython3.13.so"
    cp "$d/libc.wasm" "$d/libc.so"
    cp "$d/python.wasm" "$d/python3.13"
    chmod +x "$d/python3.13"
  fi
done
cp "$HERE/bench.py" "$W/out/bench.py"
ls "$W/out"
