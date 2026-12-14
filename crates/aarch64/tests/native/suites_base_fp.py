"""Scalar floating point: suites `base_fp` (arithmetic, comparisons, moves) and
`base_fpconv` (conversions between formats and to and from integers).

The operands come from the seeded vector registers, which `stategen.h` biases towards the
values that matter: zeros, infinities, quiet and signalling NaNs, denormals, ties, and the
limits of each integer width and each format. The runner sets `FPCR.DN`, so what a NaN
result looks like is the model's (`src/fp.rs`).
"""

from harness import SIMD_OPS, template
from suites_base_int import bit, clear, x

FP = "base_fp"
CONV = "base_fpconv"


def v(r):
    return r.randrange(32)


def precision(r):
    """`ftype` for single or double precision."""
    return r.getrandbits(1) << 22


def any_type(r):
    return r.getrandbits(2) << 22


@template(FP, count=3000, ops={"Fmul", "Fdiv", "Fadd", "Fsub", "Fmax", "Fmin", "Fmaxnm", "Fminnm", "Fnmul"})
def two_source(r):
    while True:
        rn = v(r)
        rm = rn if r.randrange(16) == 0 else v(r)
        yield 0x1E200800 | precision(r) | rm << 16 | r.randrange(9) << 12 | rn << 5 | v(r)


@template(FP, count=800, ops={"Fmov", "Fabs", "Fneg"})
def move_abs_neg(r):
    while True:
        yield 0x1E204000 | precision(r) | r.randrange(3) << 15 | v(r) << 5 | v(r)


@template(FP, count=700, ops={"Fsqrt"})
def square_root(r):
    while True:
        yield 0x1E21C000 | precision(r) | v(r) << 5 | v(r)


@template(FP, count=2800, ops={"Frint"})
def round_to_integral(r):
    while True:
        yield 0x1E244000 | precision(r) | r.choice((0, 1, 2, 3, 4, 6, 7)) << 15 | v(r) << 5 | v(r)


@template(FP, count=2600, ops={"Fmadd", "Fmsub", "Fnmadd", "Fnmsub"})
def three_source(r):
    while True:
        yield 0x1F000000 | precision(r) | bit(r, 21) | v(r) << 16 | bit(r, 15) | v(r) << 10 | v(r) << 5 | v(r)


@template(FP, count=1400, ops={"Fcmp"})
def compare(r):
    while True:
        zero = r.getrandbits(1)
        rm = 0 if zero else v(r)
        yield 0x1E202000 | precision(r) | rm << 16 | v(r) << 5 | bit(r, 4) | zero << 3


@template(FP, count=1400, ops={"Fccmp"})
def conditional_compare(r):
    while True:
        yield 0x1E200400 | precision(r) | v(r) << 16 | r.getrandbits(4) << 12 | v(r) << 5 | r.getrandbits(5)


@template(FP, count=900, ops={"Fcsel"})
def conditional_select(r):
    while True:
        yield 0x1E200C00 | precision(r) | v(r) << 16 | r.getrandbits(4) << 12 | v(r) << 5 | v(r)


@template(FP, count=512, ops={"FmovImm"})
def immediate(r):
    for double in (0, 1):
        for imm8 in range(256):
            yield 0x1E201000 | double << 22 | imm8 << 13 | v(r)


@template(FP, count=900, ops={"FmovToInt", "FmovFromInt"})
def move_general(r):
    forms = ((0, 0, 0), (1, 1, 0), (1, 2, 1))
    while True:
        sf, ftype, rmode = r.choice(forms)
        word = 0x1E260000 | sf << 31 | ftype << 22 | rmode << 19 | bit(r, 16)
        yield word | (x(r) << 5 | v(r) if word & 0x10000 else v(r) << 5 | x(r))


@template(FP, count=2400, not_ops=SIMD_OPS)
def any_scalar_word(r):
    """Random words of the scalar floating-point group, in every `ftype`."""
    while True:
        yield r.getrandbits(32) & 0xBFFFFFFF | 0x1E000000


@template(FP, count=2000, refused=True)
def reserved_scalar_word(r):
    """Random words of the group that the decoder rejects. This machine has half-precision
    arithmetic, which the crate does not: those words run, are reported by `gen.py`, and are
    not recorded."""
    yield from clear(r.getrandbits(32) & 0xBFFFFFFF | 0x1E000000 for _ in iter(int, 1))


@template(CONV, count=1800, ops={"Fcvt"})
def between_formats(r):
    while True:
        yield 0x1E224000 | any_type(r) | r.choice((0, 1, 3)) << 15 | v(r) << 5 | v(r)


@template(CONV, count=3500, ops={"Fcvts", "Fcvtu"})
def to_integer(r):
    modes = ((0, 0), (0, 1), (1, 0), (1, 1), (2, 0), (2, 1), (3, 0), (3, 1), (0, 4), (0, 5))
    while True:
        rmode, opcode = r.choice(modes)
        yield 0x1E200000 | bit(r, 31) | precision(r) | rmode << 19 | opcode << 16 | v(r) << 5 | x(r)


@template(CONV, count=2000, ops={"Scvtf", "Ucvtf"})
def from_integer(r):
    while True:
        yield 0x1E220000 | bit(r, 31) | precision(r) | bit(r, 16) | x(r) << 5 | v(r)


@template(CONV, count=2400, ops={"Fcvts", "Fcvtu"})
def to_fixed_point(r):
    while True:
        yield 0x1E180000 | bit(r, 31) | precision(r) | bit(r, 16) | r.getrandbits(6) << 10 | v(r) << 5 | x(r)


@template(CONV, count=2000, ops={"Scvtf", "Ucvtf"})
def from_fixed_point(r):
    while True:
        yield 0x1E020000 | bit(r, 31) | precision(r) | bit(r, 16) | r.getrandbits(6) << 10 | x(r) << 5 | v(r)
