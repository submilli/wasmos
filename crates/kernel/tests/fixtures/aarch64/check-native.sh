#!/bin/sh
# Runs the AArch64 fixtures on Linux arm64 and compares what they print with what
# crates/vm/tests/aarch64_elf.rs expects of their translations, so that an expectation is
# what Linux does and not what someone thought it does. See README.md.
#
#   sh check-native.sh            in an Alpine container (`docker run --platform linux/arm64`)
#   sh check-native.sh --native   here, on Linux arm64 with busybox or another /bin/sh
#
# A container on an Apple silicon Mac runs Docker's Linux kernel, not an emulator, which is
# what the signal frames and the counter need; `qemu-user` would not do. It runs without
# Docker's seccomp profile, which answers `clone3` with ENOSYS where the kernel does not. Everything runs on
# one CPU: on more, two threads that spin run at the same time instead of taking turns, and
# a new thread runs before its creator can fork. As in the tests, each program is
# /bin/<name> with an empty environment, and `system` and `popen` get busybox's shell.
set -eu
cd "$(dirname "$0")"

if [ "${1:-}" != --native ]; then
    exec docker run --rm --platform linux/arm64 --cpuset-cpus=0 --security-opt seccomp=unconfined -v "$PWD:/f:ro" \
        alpine:3.21 sh /f/check-native.sh --native
fi

if [ "$(uname -sm)" != "Linux aarch64" ]; then
    echo "check-native.sh: --native needs Linux on arm64, not $(uname -sm)" >&2
    exit 2
fi
ONE_CPU=
if [ "$(nproc)" != 1 ]; then
    command -v taskset >/dev/null || { echo "check-native.sh: more than one CPU and no taskset" >&2; exit 2; }
    ONE_CPU="taskset -c 0"
fi

BIN=$(mktemp -d)
OUT=$(mktemp -d)
trap 'rm -rf "$BIN" "$OUT"' EXIT
for elf in *.elf; do
    cp "$elf" "$BIN/${elf%.elf}"
done

# Lines where Linux and a translated program differ for a reason README.md gives: the
# program, Linux's line and the line the test expects.
KNOWN='process|clone3 with a pidfd: Bad address, tid-stored=0|clone3 with a pidfd: Function not implemented, tid-stored=0
threads|a thread has to share descriptors 0|a thread has to share descriptors 1
threads|a fork before a new thread ran: the child exited with 100|a fork before a new thread ran: the child exited with 0'

failed=0

# check NAME EXPECTED-FILE [ENV=VALUE...] -- ARGS...: runs NAME and compares its output and
# a last line "status N" with EXPECTED-FILE. A program killed by a signal may write to stderr
# (the shell's report of it); any other may not.
check() {
    name=$1 expected=$2
    shift 2
    envs=
    while [ "$1" != -- ]; do
        envs="$envs $1"
        shift
    done
    shift
    label="$name${1:+ $*}"
    status=0
    # shellcheck disable=SC2086
    env -i $envs $ONE_CPU "$BIN/$name" "$@" >"$OUT/stdout" 2>"$OUT/stderr" || status=$?
    echo "status $status" >>"$OUT/stdout"
    printf '%s\n' "$KNOWN" | while IFS='|' read -r program linux translated; do
        if [ "$program" = "$name" ] && grep -qxF "$linux" "$OUT/stdout"; then
            echo "  $label: known difference: Linux prints \"$linux\""
            awk -v from="$linux" -v to="$translated" '$0 == from { print to; next } { print }' \
                "$OUT/stdout" >"$OUT/mapped" && mv "$OUT/mapped" "$OUT/stdout"
        fi
    done
    if [ "$status" -lt 128 ] && [ -s "$OUT/stderr" ]; then
        echo "FAIL $label wrote to stderr:"
        cat "$OUT/stderr"
        failed=1
    elif diff -u "$expected" "$OUT/stdout" >"$OUT/diff"; then
        echo "ok   $label"
    else
        echo "FAIL $label (--- expected, +++ Linux):"
        cat "$OUT/diff"
        failed=1
    fi
}

# with_status FILE: FILE followed by "status 0", what a program that exits 0 prints.
with_status() {
    cat "$1" >"$OUT/$1.expected"
    echo "status 0" >>"$OUT/$1.expected"
    echo "$OUT/$1.expected"
}

# literal TEXT: a file with TEXT and a newline.
literal() {
    file=$(mktemp "$OUT/literal.XXXXXX")
    printf '%s\n' "$1" >"$file"
    echo "$file"
}

check torture "$(with_status torture.expected)" A64_MODE=fixture -- one two
check exceptions "$(with_status exceptions.expected)" --
check process process.expected PATH=/bin --
check signals "$(with_status signals.expected)" --
check threads "$(with_status threads.expected)" --
check simd "$(with_status simd.expected)" --
check goruntime "$(with_status goruntime.expected)" --
check goruntime "$(literal 'about to skip
skipped: 2 faults at 0x28 and 0x30, pc and registers right 2, returned 0x777
status 0')" -- skip
check goruntime "$(literal 'retried: 2 faults at 0x10 and 0x18, pc and registers right 2, returned 0x5533, stored 0x5533
resethand: ran 1, signaled 1, signal 11
status 0')" -- retry
check tables "$(with_status tables.expected)" --
check tablesfar "$(with_status tables.expected)" --
check tables "$(literal 'about to jump
status 139')" -- wild
check records "$(with_status records.expected)" --
check traps "$(with_status traps.expected)" --
check traps "$(literal 'about to brk
status 133')" -- brk
check traps "$(literal 'about to udf
status 132')" -- udf
check crash "$(literal 'about to crash
status 139')" --

if [ "$failed" != 0 ]; then
    echo "Linux and the expectations differ"
    exit 1
fi
echo "Linux prints what the expectations say"
