"""Integer data processing: suite `base_int`.

Every template randomises all its operand fields, both widths, and lets register 31 through
where the encoding means the zero register (where it means the stack pointer, the harness
drops the candidate). Reserved encodings are drawn too and dropped when the decoder rejects
them; one the decoder accepts and the processor refuses is reported by `gen.py`.
"""

from harness import SIMD_OPS, XREGS, Test, clear_of_trampoline, template

SUITE = "base_int"
MIN64 = 1 << 63
MIN32 = 1 << 31


def x(r):
    """A general register field: one a test may use, or 31 one time in twelve."""
    return 31 if r.randrange(12) == 0 else r.choice(XREGS)


def bit(r, at):
    return r.getrandbits(1) << at


@template(SUITE, count=900, ops={"Add", "Adds", "Sub", "Subs"})
def add_sub_immediate(r):
    while True:
        yield 0x11000000 | bit(r, 31) | r.getrandbits(2) << 29 | bit(r, 22) | r.getrandbits(12) << 10 | x(r) << 5 | x(r)


@template(SUITE, count=1400, ops={"And", "Ands", "Orr", "Eor"})
def logical_immediate(r):
    while True:
        yield 0x12000000 | bit(r, 31) | r.getrandbits(2) << 29 | r.getrandbits(13) << 10 | x(r) << 5 | x(r)


@template(SUITE, count=900, ops={"MovImm", "Movk"})
def move_wide(r):
    while True:
        yield 0x12800000 | bit(r, 31) | r.getrandbits(2) << 29 | r.getrandbits(18) << 5 | x(r)


@template(SUITE, count=2600, ops={"Sbfm", "Bfm", "Ubfm"})
def bitfield(r):
    while True:
        wide = r.getrandbits(1)
        limit = 64 if wide else 32
        word = 0x13000000 | wide << 31 | wide << 22 | r.randrange(3) << 29 | x(r) << 5 | x(r)
        yield word | r.randrange(limit) << 16 | r.randrange(limit) << 10


@template(SUITE, count=200, ops={"Sbfm", "Bfm", "Ubfm"})
def bitfield_any_fields(r):
    """Every field random, the combinations a width does not have included: the decoder is
    to reject exactly those."""
    while True:
        yield 0x13000000 | bit(r, 31) | r.getrandbits(2) << 29 | r.getrandbits(13) << 10 | x(r) << 5 | x(r)


@template(SUITE, count=600, ops={"Extr"})
def extract(r):
    while True:
        wide = r.getrandbits(1)
        rm = x(r)
        rn = rm if r.randrange(3) == 0 else x(r)
        word = 0x13800000 | wide << 31 | wide << 22 | rm << 16 | rn << 5 | x(r)
        yield word | r.randrange(64 if wide else 32) << 10


@template(SUITE, count=2000, ops={"And", "Bic", "Orr", "Orn", "Eor", "Eon", "Ands", "Bics"})
def logical_shifted(r):
    while True:
        word = 0x0A000000 | bit(r, 31) | r.getrandbits(2) << 29 | r.getrandbits(3) << 21
        yield word | x(r) << 16 | r.getrandbits(6) << 10 | x(r) << 5 | x(r)


@template(SUITE, count=1400, ops={"Add", "Adds", "Sub", "Subs"})
def add_sub_shifted(r):
    while True:
        word = 0x0B000000 | bit(r, 31) | r.getrandbits(2) << 29 | r.getrandbits(2) << 22
        yield word | x(r) << 16 | r.getrandbits(6) << 10 | x(r) << 5 | x(r)


@template(SUITE, count=1800, ops={"Add", "Adds", "Sub", "Subs"})
def add_sub_extended(r):
    while True:
        word = 0x0B200000 | bit(r, 31) | r.getrandbits(2) << 29 | x(r) << 16 | r.getrandbits(3) << 13
        yield word | r.randrange(6) << 10 | r.choice(XREGS) << 5 | x(r)


@template(SUITE, count=1000, ops={"Adc", "Adcs", "Sbc", "Sbcs"})
def add_sub_carry(r):
    while True:
        yield 0x1A000000 | bit(r, 31) | r.getrandbits(2) << 29 | x(r) << 16 | x(r) << 5 | x(r)


@template(SUITE, count=2000, ops={"Ccmn", "Ccmp"})
def conditional_compare(r):
    while True:
        word = 0x3A400000 | bit(r, 31) | bit(r, 30) | r.getrandbits(4) << 12 | bit(r, 11) | r.getrandbits(4)
        yield word | (r.getrandbits(5) if word & 0x800 else x(r)) << 16 | x(r) << 5


@template(SUITE, count=2000, ops={"Csel", "Csinc", "Csinv", "Csneg"})
def conditional_select(r):
    while True:
        word = 0x1A800000 | bit(r, 31) | bit(r, 30) | bit(r, 10) | r.getrandbits(4) << 12
        yield word | x(r) << 16 | x(r) << 5 | x(r)


@template(SUITE, count=1200, ops={"Lslv", "Lsrv", "Asrv", "Rorv"})
def variable_shift(r):
    while True:
        yield 0x1AC02000 | bit(r, 31) | r.getrandbits(2) << 10 | x(r) << 16 | x(r) << 5 | x(r)


@template(SUITE, count=1000, ops={"Udiv", "Sdiv"})
def divide(r):
    while True:
        yield 0x1AC00800 | bit(r, 31) | bit(r, 10) | x(r) << 16 | x(r) << 5 | x(r)


@template(SUITE, count=600, ops={"Udiv", "Sdiv"})
def divide_edges(r):
    """Division by zero, by one and by minus one, and of the least integer."""
    edges = [0, 1, 2, 0xFFFFFFFF, MIN32, MIN32 - 1, (1 << 64) - 1, MIN64, MIN64 - 1, (1 << 64) - 2, 0xFFFFFFFF00000000]
    while True:
        rn, rm, rd = r.sample(XREGS, 3)
        word = 0x1AC00800 | bit(r, 31) | bit(r, 10) | rm << 16 | rn << 5 | rd
        upper = r.getrandbits(32) << 32 if not word >> 31 and r.getrandbits(1) else 0
        yield Test(word, regs={rn: r.choice(edges) | upper, rm: r.choice(edges) | upper})


@template(SUITE, count=1000, ops={"Crc32", "Crc32c"})
def crc(r):
    while True:
        size = r.randrange(4)
        yield 0x1AC04000 | (size == 3) << 31 | bit(r, 12) | size << 10 | x(r) << 16 | x(r) << 5 | x(r)


@template(SUITE, count=1400, ops={"Rbit", "Rev16", "Rev32", "Rev", "Clz", "Cls"})
def one_source(r):
    while True:
        yield 0x5AC00000 | bit(r, 31) | r.randrange(6) << 10 | x(r) << 5 | x(r)


@template(SUITE, count=1000, ops={"Madd", "Msub"})
def multiply_add(r):
    while True:
        yield 0x1B000000 | bit(r, 31) | x(r) << 16 | bit(r, 15) | x(r) << 10 | x(r) << 5 | x(r)


@template(SUITE, count=1000, ops={"Smaddl", "Smsubl", "Umaddl", "Umsubl"})
def multiply_add_long(r):
    while True:
        yield 0x9B200000 | bit(r, 23) | x(r) << 16 | bit(r, 15) | x(r) << 10 | x(r) << 5 | x(r)


@template(SUITE, count=700, ops={"Smulh", "Umulh"})
def multiply_high(r):
    while True:
        yield 0x9B407C00 | bit(r, 23) | x(r) << 16 | x(r) << 5 | x(r)


@template(SUITE, count=256, ops={"Nop", "Clrex", "Dmb", "Dsb"})
def hints_and_barriers(r):
    """Every hint and every word of the barrier space: `nop`, `yield`, `bti`, `clrex`, `dsb`,
    `dmb`, `isb`, `sb` and the unallocated ones, which the decoder is to reject where the
    processor does."""
    for crm_op2 in range(128):
        yield 0xD503201F | crm_op2 << 5
    for crm_op2 in range(128):
        yield 0xD503301F | crm_op2 << 5


@template(SUITE, count=120, ops={"Mrs", "Msr"})
def flags_register(r):
    """`mrs` and `msr` of NZCV."""
    while True:
        yield 0xD51B4200 | bit(r, 21) | x(r)


@template(SUITE, count=2500, not_ops=SIMD_OPS)
def any_immediate_word(r):
    """Random words of the immediate group: whatever the decoder accepts must run."""
    while True:
        yield r.getrandbits(32) & 0xE3FFFFFF | 0x10000000


@template(SUITE, count=2500, not_ops=SIMD_OPS)
def any_register_word(r):
    """Random words of the register group."""
    while True:
        yield r.getrandbits(32) & 0xF1FFFFFF | 0x0A000000


def clear(words):
    """The words of a stream that keep off the trampoline's registers."""
    return (word for word in words if clear_of_trampoline(word))


@template(SUITE, count=500, refused=True)
def reserved_immediate_word(r):
    """Random words of the immediate group that the decoder rejects: the processor is to
    refuse them too."""
    yield from clear(r.getrandbits(32) & 0xE3FFFFFF | 0x10000000 for _ in iter(int, 1))


@template(SUITE, count=1500, refused=True)
def reserved_register_word(r):
    yield from clear(r.getrandbits(32) & 0xF1FFFFFF | 0x0A000000 for _ in iter(int, 1))


@template(SUITE, count=128, refused=True)
def reserved_barriers(r):
    """The words of the barrier space the decoder rejects."""
    for crm_op2 in range(128):
        yield 0xD503301F | crm_op2 << 5
