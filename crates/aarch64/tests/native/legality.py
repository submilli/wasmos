#!/usr/bin/env python3
"""Compares which SIMD and floating-point words the processor executes with which the
decoder accepts, on an arm64 Mac.

    python3 crates/aarch64/tests/native/legality.py [--work DIR] [--scale F] [--target-dir DIR]

The suites test what the decoder accepts. This looks at the rest: it draws random words from
the encoding groups the SIMD unit decodes (and the scalar floating-point instructions that
share them), runs each on the processor to see whether it is an instruction at all, and
asks the decoder the same question. There are three outcomes besides agreement:

- the decoder accepts a word the processor refuses: a bug, listed;
- the processor executes a word the decoder refuses, and its mnemonic is one of the
  extensions left out on purpose (`LEFT_OUT`): counted;
- the same with any other mnemonic: a missing instruction, listed.

Every word the processor refused is written to `tests/vectors/simd_refused.a64w` (32-bit
little-endian words, sorted), which `tests/simd_refused.rs` holds the decoder to on any host.
"""

import argparse
import collections
import pathlib
import random
import re
import struct
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import gen  # noqa: E402
import harness  # noqa: E402

REFUSED = gen.VECTORS / "simd_refused.a64w"
SIGILL = 4

# (name, mask, value, count): random words with the bits of `mask` set to `value`. The first
# is the whole group; the others give the narrow encodings as many draws as the wide ones.
DATA = 0x0E000000
STRATA = [
    ("group", 0x0E000000, DATA, 10000),
    ("vector or scalar", 0x8E000000, DATA, 7000),
    ("three same", 0x8F200400, 0x0E200400, 5000),
    ("three different", 0x8F200C00, 0x0E200000, 3000),
    ("two registers", 0x8F3E0C00, 0x0E200800, 5000),
    ("across", 0x8F3E0C00, 0x0E300800, 2000),
    ("other one-source", 0x8F200C00, 0x0E200800, 3000),
    ("copy, permute, table", 0x8F200000, 0x0E000000, 5000),
    ("shift, constant", 0x8F000400, 0x0F000400, 5000),
    ("constant", 0x8FF80400, 0x0F000400, 2000),
    ("by element", 0x8F000400, 0x0F000000, 5000),
    ("structures", 0xBF000000, 0x0C000000, 3000),
    ("one structure", 0xBF000000, 0x0D000000, 4000),
]

# What the processor of a recent Mac executes and the decoder leaves out on purpose: the
# cryptographic extensions, half-precision arithmetic, the rounding doubling multiply
# accumulate, dot products, complex numbers, the widening multiply accumulate of halves,
# rounding to 32 and 64 bits, and JavaScript's conversion. The disassembler writes an
# element arrangement after the mnemonic (`sqrdmlah.4s`).
LEFT_OUT = re.compile(
    r"^(aes\w+|sha\w+|sm3\w+|sm4\w+|eor3|rax1|xar|bcax|sqrdmlah|sqrdmlsh|[su]dot|usdot|sudot|fcmla|fcadd"
    r"|fml[as]l2?|frint(32|64)[xz]|fjcvtzs|bf\w+|[su]mmla|usmmla)$"
)
# Floating-point arithmetic on halves; the conversions between a half and the wider
# formats are not part of that extension.
HALF = re.compile(r"\bh\d+\b|\.[248]h\b|\.h\[")
HALF_ARITHMETIC = re.compile(r"^(f(?!cvt[nl]?2?$)\w+|[su]cvtf)$")
POLYNOMIAL_128 = re.compile(r"^pmull2?\.1q")
OWN = (16, 17, 18, 29, 30)


def draw(r, scale):
    """The words, each with the general register values it needs."""
    tests = []
    for _, mask, value, count in STRATA:
        for _ in range(max(1, round(count * scale))):
            word = (r.getrandbits(32) & ~mask) | value
            if word >> 25 & 7 == 7:
                # Some of these write the general register `Rd`.
                while word & 31 in OWN:
                    word = (word & ~31) | r.randrange(32)
                tests.append(harness.Test(word, place=False))
            else:
                # A load or store: of the window, through a base the trampoline does not own.
                while word >> 5 & 31 in OWN + (31,):
                    word = (word & ~(31 << 5)) | r.randrange(31) << 5
                tests.append(harness.Test(word, regs={word >> 5 & 31: harness.WINDOW_ADDR}, place=False))
    return tests


def run(tests, work):
    """Runs the words natively. Returns the signal each raised, by index."""
    header = b"A64V" + struct.pack("<IQI", gen.FORMAT_VERSION, harness.seed_of("simd_legality"), len(tests))
    tests_in = work / "legality.in"
    tests_in.write_bytes(header + b"".join(harness.input_record(test) for test in tests))
    lines = ["    .text", "    .globl _a64_stubs", "    .p2align 2", "_a64_stubs:"]
    for test in tests:
        lines += [f"    .inst 0x{test.words[0]:08x}", f"    .inst 0x{harness.BR_X17:08x}"]
    stubs = work / "legality.S"
    stubs.write_text("\n".join(lines) + "\n")
    binary = work / "legality.run"
    subprocess.run(["cc", "-O1", "-o", str(binary), str(HERE / "runner.c"), str(HERE / "tramp.S"), str(stubs)], check=True)
    report = work / "legality.report"
    subprocess.run(
        [str(binary), str(tests_in), str(work / "legality.a64v"), str(report)], check=True, stdout=subprocess.DEVNULL
    )
    raised = {}
    for line in report.read_text().splitlines():
        why, index, signal, *_ = line.split()
        raised[int(index)] = int(signal) if why == "trap" else -1
    return raised


def disassemble(words, work):
    """What the assembler's disassembler calls each word."""
    if not words:
        return {}
    source = work / "names.S"
    source.write_text("    .text\n" + "".join(f"    .inst 0x{word:08x}\n" for word in words))
    obj = work / "names.o"
    subprocess.run(["cc", "-c", "-o", str(obj), str(source)], check=True)
    out = subprocess.run(
        ["xcrun", "llvm-objdump", "-d", "--no-show-raw-insn", "--mattr=+all", str(obj)],
        check=True, capture_output=True, text=True,
    ).stdout
    names = [line.split(":", 1)[1].strip() for line in out.splitlines() if re.match(r"^\s*[0-9a-f]+:\s", line)]
    if len(names) != len(words):
        raise RuntimeError("the disassembler answered for a different number of words")
    return dict(zip(words, names))


def mnemonic(text):
    return text.split()[0].split(".")[0] if text else ""


def left_out(text):
    name = mnemonic(text)
    half = HALF_ARITHMETIC.match(name) and HALF.search(text)
    return bool(LEFT_OUT.match(name) or half or POLYNOMIAL_128.match(text))


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--work", type=pathlib.Path, help="directory for generated assembly and binaries")
    parser.add_argument("--scale", type=float, default=1.0, help="multiplies the number of words drawn")
    parser.add_argument("--target-dir", type=pathlib.Path, help="CARGO_TARGET_DIR for building the decoder helper")
    args = parser.parse_args()
    work = args.work or pathlib.Path(tempfile.mkdtemp(prefix="a64-legality-"))
    work.mkdir(parents=True, exist_ok=True)
    helper = gen.build_helper(args.target_dir)

    tests = draw(random.Random(harness.seed_of("simd_legality")), args.scale)
    words = [test.words[0] for test in tests]
    raised = run(tests, work)
    accepted = [info.op != "Illegal" for info in harness.decode(helper, words)]

    refused, wrongly_accepted, missing, other = set(), set(), set(), collections.Counter()
    for index, word in enumerate(words):
        signal = raised.get(index)
        if signal == SIGILL:
            refused.add(word)
            if accepted[index]:
                wrongly_accepted.add(word)
        elif signal is not None:
            other[signal] += 1
        elif not accepted[index]:
            missing.add(word)

    names = disassemble(sorted(missing | wrongly_accepted), work)
    by_design = collections.Counter()
    unexpected = []
    for word in sorted(missing):
        if left_out(names[word]):
            by_design[mnemonic(names[word])] += 1
        else:
            unexpected.append(word)

    REFUSED.write_bytes(b"".join(struct.pack("<I", word) for word in sorted(refused)))
    gen.write_manifest({}, gen.selfcheck(work))
    print(f"{len(words)} words: the processor refused {len(refused)} ({REFUSED.name}, {4 * len(refused)} bytes)")
    print(f"left out on purpose, {sum(by_design.values())} words: " + ", ".join(sorted(by_design)))
    for signal, count in sorted(other.items()):
        print(f"{count} words raised signal {signal} or were not stable, and are not compared")
    for word in sorted(wrongly_accepted):
        print(f"  accepted, but refused by the processor: {word:08x} {names[word]}")
    for word in unexpected:
        print(f"  refused, but executed by the processor: {word:08x} {names[word]}")
    return 1 if wrongly_accepted or unexpected else 0


if __name__ == "__main__":
    sys.exit(main())
