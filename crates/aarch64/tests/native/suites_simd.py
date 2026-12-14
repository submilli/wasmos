"""Advanced SIMD: the suites `simd_mem`, `simd_move`, `simd_int`, `simd_shift` and `simd_fp`.

A template here draws the fields of one encoding group at random, reserved values
included: the harness keeps the words `simd::operands` accepts, and reports any of them the
processor refuses. Most operands come from the seeded vector registers. The templates named
`*_special` set them instead, to elements at the ends of their range, shift counts near the
element width, or floating-point values whose combinations chance does not reach (zero
times infinity, NaNs beside numbers, denormals).
"""

import struct

from harness import SIMD_OPS, Test, template

MEM = "simd_mem"
MOVE = "simd_move"
INT = "simd_int"
SHIFT = "simd_shift"
FP = "simd_fp"

VECTOR = {"SimdV"}


def regs(r):
    """`rd`, `rn`, `rm`: equal to one another more often than chance makes them."""
    rd, rn, rm = r.randrange(32), r.randrange(32), r.randrange(32)
    kind = r.randrange(16)
    if kind == 0:
        rm = rn
    elif kind == 1:
        rd = rn
    elif kind == 2:
        rd = rm
    elif kind == 3:
        rd = rn = rm
    return rd, rn, rm


def form(r, scalar_share=4):
    """The bits that make a word a vector instruction (with a random `Q`) or a scalar one."""
    if r.randrange(scalar_share) == 0:
        return 0x5000_0000
    return r.getrandbits(1) << 30


def lanes(values, width):
    """A register from its elements, lowest first."""
    out = 0
    for index, value in enumerate(values):
        out |= (value & ((1 << width) - 1)) << (index * width)
    return out & ((1 << 128) - 1)


def edge_lanes(r, width):
    """A register of elements of `width` bits, most at the ends of their range."""
    top = 1 << (width - 1)
    pool = [0, 1, 2, 3, top - 1, top - 2, top, top + 1, 2 * top - 1, 2 * top - 2, top >> 1, (top >> 1) - 1, top | (top >> 1)]
    return lanes([r.choice(pool) if r.randrange(4) else r.getrandbits(width) for _ in range(128 // width)], width)


def count_lanes(r, width):
    """A register of shift counts for elements of `width` bits: the signed low byte of each
    is mostly within a few places of the width, either way."""
    def count():
        if r.randrange(6) == 0:
            return r.getrandbits(8)
        return r.randrange(-width - 2, width + 3) & 0xFF

    return lanes([r.getrandbits(width - 8) << 8 | count() for _ in range(128 // width)], width)


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def f64(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


F32_EDGES = [
    0x0000_0000, 0x8000_0000, 0x7F80_0000, 0xFF80_0000, 0x7FC0_0000, 0xFFC0_0000, 0x7F80_0001, 0xFFA0_0000,
    0x0000_0001, 0x8000_0001, 0x007F_FFFF, 0x0080_0000, 0x8080_0000, 0x7F7F_FFFF, 0xFF7F_FFFF, 0x0020_0000,
    0x001F_FFFF, 0x0040_0000, 0x7E80_0000, 0x7F00_0000,
] + [f32(value) for value in (1.0, -1.0, 2.0, -2.0, 0.5, 1.5, -1.5, 3.0, 4.0, 0.75, 2.5, -2.5, 3.5, 1e-20, 1e20, -1e30)]

F64_EDGES = [
    0x0000_0000_0000_0000, 0x8000_0000_0000_0000, 0x7FF0_0000_0000_0000, 0xFFF0_0000_0000_0000,
    0x7FF8_0000_0000_0000, 0xFFF8_0000_0000_0000, 0x7FF0_0000_0000_0001, 0xFFF4_0000_0000_0000,
    0x0000_0000_0000_0001, 0x8000_0000_0000_0001, 0x000F_FFFF_FFFF_FFFF, 0x0010_0000_0000_0000,
    0x8010_0000_0000_0000, 0x7FEF_FFFF_FFFF_FFFF, 0xFFEF_FFFF_FFFF_FFFF, 0x0004_0000_0000_0000,
    0x0003_FFFF_FFFF_FFFF, 0x0008_0000_0000_0000, 0x7FD0_0000_0000_0000, 0x7FE0_0000_0000_0000,
] + [f64(value) for value in (1.0, -1.0, 2.0, -2.0, 0.5, 1.5, -1.5, 3.0, 4.0, 0.75, 2.5, -2.5, 3.5, 1e-200, 1e200, -1e300)]


def float_lanes(r, double):
    """A register of floating-point elements, most of them special values."""
    if double:
        return lanes([r.choice(F64_EDGES) if r.randrange(5) else r.getrandbits(64) for _ in range(2)], 64)
    return lanes([r.choice(F32_EDGES) if r.randrange(5) else r.getrandbits(32) for _ in range(4)], 32)


# Loads and stores of structures.


@template(MEM, count=2200, ops={"SimdLoad", "SimdStore"})
def whole_registers(r):
    while True:
        post = r.getrandbits(1)
        rm = (31 if r.getrandbits(1) else r.randrange(32)) if post else 0
        opcode = r.choice((0, 2, 4, 6, 7, 8, 10, 7, 7, r.randrange(16)))
        yield (0x0C000000 | r.getrandbits(1) << 30 | post << 23 | r.getrandbits(1) << 22 | rm << 16 | opcode << 12
               | r.randrange(4) << 10 | r.randrange(31) << 5 | r.randrange(32))


@template(MEM, count=2200, ops={"SimdLoad", "SimdStore"})
def one_element(r):
    while True:
        post = r.getrandbits(1)
        rm = (31 if r.getrandbits(1) else r.randrange(32)) if post else 0
        # `R`, the opcode, `S` and the size together say which form it is; many are reserved.
        yield (0x0D000000 | r.getrandbits(1) << 30 | post << 23 | r.getrandbits(1) << 22 | r.getrandbits(1) << 21
               | rm << 16 | r.getrandbits(6) << 10 | r.randrange(31) << 5 | r.randrange(32))


# Copies, constants and permutations.


@template(MOVE, count=2200, ops=SIMD_OPS)
def copy(r):
    while True:
        rd, rn, _ = regs(r)
        op = r.randrange(4) == 0
        imm4 = r.getrandbits(4) if op else r.choice((0, 0, 1, 1, 3, 3, 5, 7, r.getrandbits(4)))
        yield 0x0E000400 | r.getrandbits(1) << 30 | op << 29 | r.getrandbits(5) << 16 | imm4 << 11 | rn << 5 | rd


@template(MOVE, count=250, ops=VECTOR)
def copy_scalar(r):
    while True:
        rd, rn, _ = regs(r)
        yield 0x5E000400 | r.getrandbits(5) << 16 | rn << 5 | rd


@template(MOVE, count=1500, ops=VECTOR)
def constant(r):
    while True:
        yield (0x0F000400 | r.getrandbits(2) << 29 | r.getrandbits(3) << 16 | r.getrandbits(4) << 12
               | (r.randrange(16) == 0) << 11 | r.getrandbits(5) << 5 | r.randrange(32))


@template(MOVE, count=1500, ops=VECTOR)
def unzip_transpose_zip(r):
    while True:
        rd, rn, rm = regs(r)
        yield 0x0E000800 | r.getrandbits(1) << 30 | r.randrange(4) << 22 | rm << 16 | r.randrange(8) << 12 | rn << 5 | rd


@template(MOVE, count=600, ops=VECTOR)
def extract(r):
    while True:
        rd, rn, rm = regs(r)
        yield 0x2E000000 | r.getrandbits(1) << 30 | rm << 16 | r.getrandbits(4) << 11 | rn << 5 | rd


@template(MOVE, count=1500, ops=VECTOR)
def table(r):
    while True:
        rd, rn, rm = regs(r)
        length = r.randrange(4)
        word = 0x0E000000 | r.getrandbits(1) << 30 | rm << 16 | length << 13 | r.getrandbits(1) << 12 | rn << 5 | rd
        # Indices mostly within the table, some just past it.
        reach = 16 * (length + 1)
        index = lanes([r.randrange(reach + 8) if r.randrange(8) else r.getrandbits(8) for _ in range(16)], 8)
        yield Test(word, vregs={rm: index})


# Integers.

# Every opcode below the floating-point ones, and the bitwise one (3) more often.
SAME_INTEGER = list(range(24)) + [3, 3, 3]


@template(INT, count=4800, ops=VECTOR)
def three_same(r):
    while True:
        rd, rn, rm = regs(r)
        yield (0x0E200400 | form(r, 6) | r.getrandbits(1) << 29 | r.randrange(4) << 22 | rm << 16
               | r.choice(SAME_INTEGER) << 11 | rn << 5 | rd)


@template(INT, count=1900, ops=VECTOR)
def three_same_special(r):
    while True:
        rd, rn, rm = regs(r)
        size = r.randrange(4)
        word = (0x0E200400 | form(r, 6) | r.getrandbits(1) << 29 | size << 22 | rm << 16
                | r.choice(SAME_INTEGER) << 11 | rn << 5 | rd)
        width = 8 << size
        yield Test(word, vregs={rd: edge_lanes(r, width), rn: edge_lanes(r, width), rm: edge_lanes(r, width)})


@template(INT, count=1800, ops=VECTOR)
def shift_by_register_special(r):
    while True:
        rd, rn, rm = regs(r)
        size = r.randrange(4)
        word = (0x0E204400 | form(r, 4) | r.getrandbits(1) << 29 | size << 22 | rm << 16 | r.getrandbits(2) << 11
                | rn << 5 | rd)
        width = 8 << size
        values = {rn: edge_lanes(r, width) if r.getrandbits(1) else r.getrandbits(128), rm: count_lanes(r, width)}
        yield Test(word, vregs=values)


@template(INT, count=2400, ops=VECTOR)
def three_different(r):
    while True:
        rd, rn, rm = regs(r)
        yield (0x0E200000 | form(r, 8) | r.getrandbits(1) << 29 | r.randrange(4) << 22 | rm << 16
               | r.getrandbits(4) << 12 | rn << 5 | rd)


@template(INT, count=1100, ops=VECTOR)
def three_different_special(r):
    while True:
        rd, rn, rm = regs(r)
        size = r.randrange(3)
        opcode = r.getrandbits(4)
        word = 0x0E200000 | form(r, 6) | r.getrandbits(1) << 29 | size << 22 | rm << 16 | opcode << 12 | rn << 5 | rd
        # The narrowing ones and the first source of the wide ones have elements twice as wide.
        narrow, wide = 8 << size, 16 << size
        first = wide if opcode in (1, 3, 4, 6) else narrow
        second = wide if opcode in (4, 6) else narrow
        yield Test(word, vregs={rd: edge_lanes(r, wide), rn: edge_lanes(r, first), rm: edge_lanes(r, second)})


MISC_INTEGER = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 18, 19, 20]


@template(INT, count=3400, ops=VECTOR)
def two_register(r):
    while True:
        rd, rn, _ = regs(r)
        yield (0x0E200800 | form(r, 6) | r.getrandbits(1) << 29 | r.randrange(4) << 22 | r.choice(MISC_INTEGER) << 12
               | rn << 5 | rd)


@template(INT, count=1200, ops=VECTOR)
def two_register_special(r):
    while True:
        rd, rn, _ = regs(r)
        size = r.randrange(4)
        opcode = r.choice((3, 3, 4, 7, 7, 8, 9, 10, 11, 18, 18, 20, 20, 20))
        word = 0x0E200800 | form(r, 4) | r.getrandbits(1) << 29 | size << 22 | opcode << 12 | rn << 5 | rd
        source = 8 << size if opcode < 18 or size == 3 else 16 << size
        yield Test(word, vregs={rd: edge_lanes(r, 8 << size), rn: edge_lanes(r, source)})


@template(INT, count=1000, ops=VECTOR)
def bytes_only(r):
    """The instructions that exist for bytes only, which a random size seldom gives:
    `cnt`, `not`, `rbit`, `rev16`, `rev32`, `pmul` and `pmull`."""
    while True:
        rd, rn, rm = regs(r)
        q = r.getrandbits(1) << 30
        kind = r.randrange(7)
        if kind == 0:
            yield 0x0E205800 | q | rn << 5 | rd
        elif kind == 1:
            yield 0x2E205800 | q | rn << 5 | rd
        elif kind == 2:
            yield 0x2E605800 | q | rn << 5 | rd
        elif kind == 3:
            yield 0x0E201800 | q | rn << 5 | rd
        elif kind == 4:
            yield 0x2E200800 | q | r.getrandbits(1) << 22 | rn << 5 | rd
        elif kind == 5:
            yield 0x2E209C00 | q | rm << 16 | rn << 5 | rd
        else:
            yield 0x0E20E000 | q | rm << 16 | rn << 5 | rd


@template(INT, count=1100, ops=VECTOR)
def across(r):
    while True:
        rd, rn, _ = regs(r)
        yield (0x0E300800 | r.getrandbits(2) << 29 | r.randrange(4) << 22 | r.choice((3, 10, 26, 27)) << 12
               | rn << 5 | rd)


@template(INT, count=150, ops=VECTOR)
def pairwise_scalar(r):
    while True:
        rd, rn, _ = regs(r)
        yield 0x5E300800 | r.randrange(4) << 22 | 27 << 12 | rn << 5 | rd


@template(INT, count=2600, ops=VECTOR)
def by_element(r):
    while True:
        rd, rn, _ = regs(r)
        opcode = r.choice((0, 2, 3, 4, 6, 7, 8, 10, 11, 12, 13))
        # Bits 21..16 are the element's index and register, shared out by the size.
        yield (0x0F000000 | form(r, 6) | r.getrandbits(1) << 29 | r.randrange(1, 3) << 22 | r.getrandbits(6) << 16
               | opcode << 12 | r.getrandbits(1) << 11 | rn << 5 | rd)


@template(INT, count=900, ops=VECTOR)
def by_element_special(r):
    while True:
        rd, rn, _ = regs(r)
        size = r.randrange(1, 3)
        opcode = r.choice((3, 7, 11, 12, 13, 12, 13, 2, 10))
        rm = r.randrange(16)
        word = (0x0F000000 | form(r, 4) | r.getrandbits(1) << 29 | size << 22 | r.getrandbits(2) << 20 | rm << 16
                | opcode << 12 | r.getrandbits(1) << 11 | rn << 5 | rd)
        narrow = 8 << size
        accumulator = narrow if opcode >= 12 else 2 * narrow
        # The element's register is `rm`, or with `M` on top the one sixteen above.
        values = {rd: edge_lanes(r, accumulator), rn: edge_lanes(r, narrow)}
        values.update({rm: edge_lanes(r, narrow), rm + 16: edge_lanes(r, narrow)})
        yield Test(word, vregs=values)


# Shifts by an immediate.

SHIFT_OPCODES = [0, 2, 4, 6, 8, 10, 12, 14, 16, 17, 18, 19, 20]


def shift_word(r, opcode, scalar_share):
    rd, rn, _ = regs(r)
    size = r.randrange(4)
    amount = (8 << size) | r.randrange(8 << size)
    return 0x0F000400 | form(r, scalar_share) | r.getrandbits(1) << 29 | amount << 16 | opcode << 11 | rn << 5 | rd, size


@template(SHIFT, count=9000, ops=VECTOR)
def shift_immediate(r):
    while True:
        yield shift_word(r, r.choice(SHIFT_OPCODES), 4)[0]


@template(SHIFT, count=3000, ops=VECTOR)
def shift_immediate_special(r):
    while True:
        opcode = r.choice(SHIFT_OPCODES)
        word, size = shift_word(r, opcode, 4)
        source = 16 << size if 16 <= opcode < 20 and size < 3 else 8 << size
        yield Test(word, vregs={word & 31: edge_lanes(r, 8 << size), word >> 5 & 31: edge_lanes(r, source)})


# Floating point.


@template(FP, count=5000, ops=VECTOR)
def float_three_same(r):
    while True:
        rd, rn, rm = regs(r)
        yield (0x0E200400 | form(r, 4) | r.getrandbits(1) << 29 | r.randrange(4) << 22 | rm << 16
               | r.randrange(24, 32) << 11 | rn << 5 | rd)


@template(FP, count=3500, ops=VECTOR)
def float_three_same_special(r):
    while True:
        rd, rn, rm = regs(r)
        double = r.getrandbits(1)
        word = (0x0E200400 | form(r, 4) | r.getrandbits(1) << 29 | r.getrandbits(1) << 23 | double << 22 | rm << 16
                | r.randrange(24, 32) << 11 | rn << 5 | rd)
        yield Test(word, vregs={rd: float_lanes(r, double), rn: float_lanes(r, double), rm: float_lanes(r, double)})


MISC_FLOAT = [12, 13, 14, 15, 22, 23, 24, 25, 26, 27, 28, 29, 31]


@template(FP, count=7000, ops=VECTOR)
def float_two_register(r):
    while True:
        rd, rn, _ = regs(r)
        yield (0x0E200800 | form(r, 4) | r.getrandbits(1) << 29 | r.randrange(4) << 22 | r.choice(MISC_FLOAT) << 12
               | rn << 5 | rd)


@template(FP, count=2400, ops=VECTOR)
def float_two_register_special(r):
    while True:
        rd, rn, _ = regs(r)
        double = r.getrandbits(1)
        word = (0x0E200800 | form(r, 4) | r.getrandbits(1) << 29 | r.getrandbits(1) << 23 | double << 22
                | r.choice(MISC_FLOAT) << 12 | rn << 5 | rd)
        yield Test(word, vregs={rn: float_lanes(r, double)})


@template(FP, count=1400, ops=VECTOR)
def estimate_special(r):
    """Reciprocal estimates of values whose results are at the ends of the exponent range,
    and of denormals."""
    while True:
        rd, rn, _ = regs(r)
        double = r.getrandbits(1)
        # `urecpe`/`frecpe`, `ursqrte`/`frsqrte`, `frecpx`.
        opcode, u = r.choice(((28, 0), (29, 0), (28, 1), (29, 1), (31, 0)))
        word = 0x0E200800 | form(r, 3) | u << 29 | 1 << 23 | double << 22 | opcode << 12 | rn << 5 | rd
        exponent_bits, fraction_bits = (11, 52) if double else (8, 23)
        top = (1 << exponent_bits) - 1

        def value():
            kind = r.randrange(4)
            if kind == 0:
                exponent = 0
            elif kind == 1:
                exponent = r.choice((1, 2, 3, top - 1, top - 2, top - 3, top - 4))
            else:
                exponent = r.randrange(top + 1)
            fraction = r.getrandbits(fraction_bits) >> r.choice((0, 0, 0, 1, 2, 3, r.randrange(fraction_bits + 1)))
            return r.getrandbits(1) << (exponent_bits + fraction_bits) | exponent << fraction_bits | fraction

        yield Test(word, vregs={rn: lanes([value() for _ in range(2 if double else 4)], 64 if double else 32)})


@template(FP, count=900, ops=VECTOR)
def float_across(r):
    while True:
        rd, rn, _ = regs(r)
        if r.getrandbits(1):
            yield 0x6E300800 | r.randrange(4) << 22 | r.choice((12, 15)) << 12 | rn << 5 | rd
        else:
            yield 0x7E300800 | r.randrange(4) << 22 | r.choice((12, 13, 15)) << 12 | rn << 5 | rd


@template(FP, count=550, ops=VECTOR)
def float_across_special(r):
    while True:
        rd, rn, _ = regs(r)
        double = r.getrandbits(1)
        if double or r.getrandbits(1):
            word = 0x7E300800 | r.getrandbits(1) << 23 | double << 22 | r.choice((12, 13, 15)) << 12 | rn << 5 | rd
        else:
            word = 0x6E300800 | r.getrandbits(1) << 23 | r.choice((12, 15)) << 12 | rn << 5 | rd
        yield Test(word, vregs={rn: float_lanes(r, double)})


@template(FP, count=2000, ops=VECTOR)
def float_by_element(r):
    while True:
        rd, rn, _ = regs(r)
        yield (0x0F800000 | form(r, 3) | r.getrandbits(1) << 29 | r.getrandbits(7) << 16 | r.choice((1, 5, 9)) << 12
               | r.getrandbits(1) << 11 | rn << 5 | rd)


@template(FP, count=1200, ops=VECTOR)
def float_by_element_special(r):
    while True:
        rd, rn, rm = regs(r)
        double = r.getrandbits(1)
        word = (0x0F800000 | form(r, 3) | r.getrandbits(1) << 29 | double << 22 | r.getrandbits(1) << 21 | rm << 16
                | r.choice((1, 5, 9)) << 12 | r.getrandbits(1) << 11 | rn << 5 | rd)
        yield Test(word, vregs={rd: float_lanes(r, double), rn: float_lanes(r, double), rm: float_lanes(r, double)})


@template(FP, count=3100, ops=VECTOR)
def fixed_point(r):
    while True:
        rd, rn, _ = regs(r)
        size = r.randrange(1, 4)
        amount = (8 << size) | r.randrange(8 << size)
        yield (0x0F000400 | form(r, 3) | r.getrandbits(1) << 29 | amount << 16 | r.choice((28, 31)) << 11
               | rn << 5 | rd)
