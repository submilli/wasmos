"""Scalar floating point on chosen operands: more templates of `base_fp` and `base_fpconv`.

The seeded states reach special values one operand at a time. These templates set the
operand registers themselves, to cover what chance does not: every pairing of zeros,
infinities and NaNs, and the exact values where a conversion saturates or a rounding ties.
"""

import math
import struct

from harness import XREGS, Test, template
from suites_base_int import bit, x

FP = "base_fp"
CONV = "base_fpconv"

QNAN64, SNAN64 = 0x7FF8000000000000, 0x7FF0000000000001
QNAN32, SNAN32 = 0x7FC00000, 0x7F800001


def d(value):
    """The bits of a double."""
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def s(value):
    """The bits of the single nearest to `value`."""
    return struct.unpack("<I", struct.pack("<f", value))[0]


def around(bits):
    """A value's bits with those of its two neighbours."""
    return [bits - 1, bits, bits + 1]


# Operands whose every pairing matters to an arithmetic instruction or a comparison.
PAIR64 = [
    d(0.0), d(-0.0), d(1.0), d(-1.0), d(math.inf), d(-math.inf), QNAN64, 0xFFF8000000000123, SNAN64,
    1, 0x8000000000000001, 0x7FEFFFFFFFFFFFFF, d(2.0),
]
PAIR32 = [
    s(0.0), s(-0.0), s(1.0), s(-1.0), s(math.inf), s(-math.inf), QNAN32, 0xFFC00123, SNAN32,
    1, 0x80000001, 0x7F7FFFFF, s(2.0),
]


def operands(r, count):
    """Distinct vector registers for `count` operands, and a destination."""
    return r.sample(range(32), count), r.randrange(32)


@template(FP, count=3042, ops={"Fmul", "Fdiv", "Fadd", "Fsub", "Fmax", "Fmin", "Fmaxnm", "Fminnm", "Fnmul"})
def two_source_special_pairs(r):
    for opcode in range(9):
        for double, values in ((0, PAIR32), (1, PAIR64)):
            for a in values:
                for b in values:
                    (rn, rm), rd = operands(r, 2)
                    yield Test(0x1E200800 | double << 22 | rm << 16 | opcode << 12 | rn << 5 | rd, vregs={rn: a, rm: b})


@template(FP, count=1200, ops={"Fmadd", "Fmsub", "Fnmadd", "Fnmsub"})
def three_source_special(r):
    while True:
        double = r.getrandbits(1)
        values = PAIR64 if double else PAIR32
        (rn, rm, ra), rd = operands(r, 3)
        word = 0x1F000000 | double << 22 | bit(r, 21) | rm << 16 | bit(r, 15) | ra << 10 | rn << 5 | rd
        yield Test(word, vregs={rn: r.choice(values), rm: r.choice(values), ra: r.choice(values)})


@template(FP, count=364, ops={"Fcmp"})
def compare_special_pairs(r):
    for double, values in ((0, PAIR32), (1, PAIR64)):
        for a in values:
            (rn,), _ = operands(r, 1)
            yield Test(0x1E202008 | double << 22 | rn << 5 | bit(r, 4), vregs={rn: a})
            for b in values:
                (rn, rm), _ = operands(r, 2)
                yield Test(0x1E202000 | double << 22 | rm << 16 | rn << 5 | bit(r, 4), vregs={rn: a, rm: b})


@template(FP, count=400, ops={"Fccmp"})
def conditional_compare_special(r):
    while True:
        double = r.getrandbits(1)
        values = PAIR64 if double else PAIR32
        (rn, rm), _ = operands(r, 2)
        word = 0x1E200400 | double << 22 | rm << 16 | r.getrandbits(4) << 12 | rn << 5 | r.getrandbits(5)
        yield Test(word, vregs={rn: r.choice(values), rm: r.choice(values)})


# Where rounding to an integral value decides something.
FRACTIONS = [0.0, 0.25, 0.5, 0.75, 1.0, 1.25, 1.5, 1.75, 2.5, 3.5, 0.49999999999999994, 1e300]
INTEGRAL64 = (
    [d(sign * value) for value in FRACTIONS for sign in (1, -1)]
    + [d(2.0**51 - 0.5), d(2.0**51 + 0.5), d(2.0**52 - 0.5), d(-(2.0**52) + 0.5), d(2.0**52 + 1)]
    + [d(math.inf), d(-math.inf), QNAN64, SNAN64, 0xFFF0000000000001, 1, 0x8000000000000001]
)
INTEGRAL32 = (
    [s(sign * value) for value in FRACTIONS[:10] for sign in (1, -1)]
    + [s(0.5) - 1, s(-0.5) - 1, s(2.0**22 - 0.5), s(2.0**22 + 0.5), s(2.0**23 - 0.5), s(-(2.0**23) + 0.5), s(2.0**23 + 1)]
    + [s(1e30), s(-1e30), s(math.inf), s(-math.inf), QNAN32, SNAN32, 0xFF800001, 1, 0x80000001]
)


@template(FP, count=469, ops={"Frint"})
def round_to_integral_special(r):
    for mode in (0, 1, 2, 3, 4, 6, 7):
        for double, values in ((0, INTEGRAL32), (1, INTEGRAL64)):
            for value in values:
                (rn,), rd = operands(r, 1)
                yield Test(0x1E244000 | double << 22 | mode << 15 | rn << 5 | rd, vregs={rn: value})


@template(FP, count=28, ops={"Fsqrt"})
def square_root_special(r):
    roots64 = [d(0.0), d(-0.0), d(1.0), d(4.0), d(2.0), d(-1.0), d(math.inf), d(-math.inf), QNAN64, SNAN64, 0xFFF0000000000001, 1, 0x7FEFFFFFFFFFFFFF, 0x8000000000000001]
    roots32 = [s(0.0), s(-0.0), s(1.0), s(4.0), s(2.0), s(-1.0), s(math.inf), s(-math.inf), QNAN32, SNAN32, 0xFF800001, 1, 0x7F7FFFFF, 0x80000001]
    for double, values in ((0, roots32), (1, roots64)):
        for value in values:
            (rn,), rd = operands(r, 1)
            yield Test(0x1E21C000 | double << 22 | rn << 5 | rd, vregs={rn: value})


# Where a conversion to an integer saturates or rounds: the limits of each width, with
# their neighbours and the fractions between.
def limits64():
    values = [sign * value for value in (0.0, 0.25, 0.5, 0.75, 1.0, 1.5, 2.5, 0.49999999999999994) for sign in (1, -1)]
    for limit in (2.0**31, 2.0**32):
        values += [sign * (limit + step) for step in (-1.5, -1.0, -0.75, -0.5, -0.25, 0.0, 0.25, 0.5, 0.75, 1.0) for sign in (1, -1)]
    bits = [d(value) for value in values]
    for limit in (2.0**63, 2.0**64):
        bits += around(d(limit)) + around(d(-limit))
    return bits + [d(1e300), d(-1e300), d(math.inf), d(-math.inf), QNAN64, SNAN64, 1, 0x8000000000000001, d(2.0**52 - 0.5)]


def limits32():
    bits = [s(sign * value) for value in (0.0, 0.25, 0.5, 0.75, 1.0, 1.5, 2.5) for sign in (1, -1)]
    bits += [s(0.5) - 1, s(-0.5) - 1, s(2.0**22 + 0.5), s(2.0**23 - 0.5)]
    for limit in (2.0**31, 2.0**32, 2.0**63, 2.0**64):
        bits += around(s(limit)) + around(s(-limit))
    return bits + [0x7F7FFFFF, 0xFF7FFFFF, s(math.inf), s(-math.inf), QNAN32, SNAN32, 1, 0x80000001]


LIMITS64, LIMITS32 = limits64(), limits32()
TO_INTEGER = ((0, 0), (0, 1), (1, 0), (1, 1), (2, 0), (2, 1), (3, 0), (3, 1), (0, 4), (0, 5))


@template(CONV, count=2400, ops={"Fcvts", "Fcvtu"})
def to_integer_limits(r):
    for rmode, opcode in TO_INTEGER:
        for double, values in ((0, LIMITS32), (1, LIMITS64)):
            for value in values:
                (rn,), _ = operands(r, 1)
                word = 0x1E200000 | bit(r, 31) | double << 22 | rmode << 19 | opcode << 16 | rn << 5 | x(r)
                yield Test(word, vregs={rn: value})


@template(CONV, count=700, ops={"Fcvts", "Fcvtu"})
def to_fixed_point_limits(r):
    while True:
        double = r.getrandbits(1)
        (rn,), _ = operands(r, 1)
        word = 0x1E180000 | bit(r, 31) | double << 22 | bit(r, 16) | r.getrandbits(6) << 10 | rn << 5 | x(r)
        yield Test(word, vregs={rn: r.choice(LIMITS64 if double else LIMITS32)})


# Where narrowing a format overflows, underflows or ties.
NARROW_TO_SINGLE = (
    around(0x47EFFFFFF0000000)  # the tie between the greatest single and infinity
    + around(0x36A0000000000000)  # the least denormal single
    + around(0x3690000000000000)  # a tie between it and zero
    + around(0x36A8000000000000)  # a tie between the two least denormals
    + around(0x3810000000000000)  # the least normal single
    + around(0x3FF0000010000000)  # a tie above one, to even downwards
    + around(0x3FF0000030000000)  # the next, to even upwards
    + [d(2.0**128), d(-(2.0**128)), d(1e-320), d(0.0), d(-0.0), d(math.inf), d(-math.inf)]
    + [QNAN64, SNAN64, 0xFFF0000000000001, 0x7FF8000000000123, 0xFFF4000000000456, 0x7FFFFFFFFFFFFFFF]
)
NARROW_DOUBLE_TO_HALF = (
    around(d(65520.0)) + around(d(65504.0)) + around(d(2.0**-24)) + around(d(2.0**-25)) + around(d(3 * 2.0**-25))
    + around(d(2.0**-14)) + around(d(1 + 2.0**-11)) + around(d(1 + 3 * 2.0**-11))
    + [d(65536.0), d(-65520.0), d(1e-10), d(1e10), d(0.0), d(-0.0), d(math.inf), d(-math.inf), QNAN64, SNAN64, 0xFFF4000000000456]
)
NARROW_SINGLE_TO_HALF = (
    around(s(65520.0)) + around(s(65504.0)) + around(s(2.0**-24)) + around(s(2.0**-25)) + around(s(3 * 2.0**-25))
    + around(s(2.0**-14)) + around(s(1 + 2.0**-11)) + around(s(1 + 3 * 2.0**-11))
    + [s(65536.0), s(-65520.0), s(1e-10), s(1e10), s(0.0), s(-0.0), s(math.inf), s(-math.inf), QNAN32, SNAN32, 0xFFA00456]
)
WIDEN_SINGLE = [SNAN32, 0xFFA00456, QNAN32, 0x7FC00123, 1, 0x007FFFFF, 0x00800000, 0x7F7FFFFF, s(math.inf), s(-math.inf), 0, 0x80000000]
WIDEN_HALF = [0, 0x8000, 1, 0x03FF, 0x0400, 0x7BFF, 0x7C00, 0xFC00, 0x7C01, 0x7D55, 0x7E00, 0xFE01, 0x3C00, 0xC000, 0x3555]


@template(CONV, count=220, ops={"Fcvt"})
def between_formats_limits(r):
    # `ftype` of the source, the opcode that names the destination, and the operands.
    forms = (
        (1, 0, NARROW_TO_SINGLE), (1, 3, NARROW_DOUBLE_TO_HALF), (0, 3, NARROW_SINGLE_TO_HALF),
        (0, 1, WIDEN_SINGLE), (3, 0, WIDEN_HALF), (3, 1, WIDEN_HALF),
    )
    for ftype, to, values in forms:
        for value in values:
            (rn,), rd = operands(r, 1)
            yield Test(0x1E224000 | ftype << 22 | to << 15 | rn << 5 | rd, vregs={rn: value})


# Integers a conversion to floating point has to round: one more bit than the format
# holds, at a tie and on either side of it.
def rounded_integers():
    values = [0, 1, (1 << 64) - 1, 1 << 63, (1 << 63) - 1, 1 << 31, (1 << 31) - 1, (1 << 32) - 1, 0xFFFFFFFF00000000]
    for digits in (24, 53):
        for shift in (1, 2, 8, 64 - digits - 1):
            top = ((1 << digits) - 1) << shift
            half = 1 << (shift - 1)
            values += [top | half, (top | half) - 1, (top | half) + 1, (top - (1 << shift)) | half, (1 << (digits + shift)) | half]
    return [value & ((1 << 64) - 1) for value in values]


INTEGERS = rounded_integers()


@template(CONV, count=500, ops={"Scvtf", "Ucvtf"})
def from_integer_rounding(r):
    while True:
        rn = r.choice(XREGS)
        value = r.choice(INTEGERS)
        value = (-value) & ((1 << 64) - 1) if r.randrange(4) == 0 else value
        yield Test(0x1E220000 | bit(r, 31) | bit(r, 22) | bit(r, 16) | rn << 5 | r.randrange(32), regs={rn: value})


@template(CONV, count=300, ops={"Scvtf", "Ucvtf"})
def from_fixed_point_rounding(r):
    while True:
        rn = r.choice(XREGS)
        word = 0x1E020000 | bit(r, 31) | bit(r, 22) | bit(r, 16) | r.getrandbits(6) << 10 | rn << 5 | r.randrange(32)
        yield Test(word, regs={rn: r.choice(INTEGERS)})
