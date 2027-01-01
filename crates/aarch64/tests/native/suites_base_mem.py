"""Loads and stores (suite `base_mem`) and the exclusive and atomic instructions (suite
`base_atomic`).

No template here chooses an address: the harness reads the addressing mode of each decoded
instruction and points its base register, and the index register of a register-offset form,
into the test window. The templates randomise the encodings: every size, the vector
registers, the sign-extending forms, and every option of every addressing mode.
"""

from harness import SIMD_OPS, WINDOW, WINDOW_ADDR, XREGS, Test, template
from suites_base_int import bit, clear, x

MEM = "base_mem"
ATOMIC = "base_atomic"

SINGLE = {"Ldr", "Ldrs", "Str", "LdrV", "StrV"}
PAIR = {"Ldp", "Ldpsw", "Stp", "LdpV", "StpV"}


def access(r):
    """The fields that say what a single-register load or store moves: `size`, `V`, `opc`."""
    return r.getrandbits(2) << 30 | bit(r, 26) | r.getrandbits(2) << 22


def target(r):
    """A register field for the data: any vector register, or a general register."""
    return r.randrange(32)


@template(MEM, count=1600, ops=SINGLE)
def unsigned_offset(r):
    while True:
        yield 0x39000000 | access(r) | r.getrandbits(12) << 10 | r.choice(XREGS) << 5 | target(r)


@template(MEM, count=1600, ops=SINGLE)
def unscaled_offset(r):
    while True:
        yield 0x38000000 | access(r) | r.getrandbits(9) << 12 | r.choice(XREGS) << 5 | target(r)


@template(MEM, count=300, ops={"Ldr", "Ldrs", "Str"})
def unprivileged(r):
    """`ldtr` and `sttr`, which are plain loads and stores to user code."""
    while True:
        yield 0x38000800 | r.getrandbits(2) << 30 | r.getrandbits(2) << 22 | r.getrandbits(9) << 12 | r.choice(XREGS) << 5 | x(r)


@template(MEM, count=1600, ops=SINGLE)
def post_indexed(r):
    while True:
        yield 0x38000400 | access(r) | r.getrandbits(9) << 12 | r.choice(XREGS) << 5 | target(r)


@template(MEM, count=1600, ops=SINGLE)
def pre_indexed(r):
    while True:
        yield 0x38000C00 | access(r) | r.getrandbits(9) << 12 | r.choice(XREGS) << 5 | target(r)


@template(MEM, count=2200, ops=SINGLE)
def register_offset(r):
    while True:
        word = 0x38200800 | access(r) | x(r) << 16 | r.getrandbits(3) << 13 | bit(r, 12)
        yield word | r.choice(XREGS) << 5 | target(r)


@template(MEM, count=2400, ops=PAIR)
def pairs(r):
    """All four forms: no-allocate, post-indexed, signed offset and pre-indexed."""
    while True:
        word = 0x28000000 | r.getrandbits(2) << 30 | bit(r, 26) | r.getrandbits(2) << 23 | bit(r, 22)
        yield word | r.getrandbits(7) << 15 | target(r) << 10 | r.choice(XREGS) << 5 | target(r)


@template(MEM, count=500, ops={"Ldar", "Stlr"})
def ordered(r):
    """`ldar`, `stlr`, `ldlar`, `stllr` and `ldapr`."""
    while True:
        if r.randrange(4) == 0:
            yield 0x38BFC000 | r.getrandbits(2) << 30 | r.choice(XREGS) << 5 | x(r)
        else:
            yield 0x089F7C00 | r.getrandbits(2) << 30 | bit(r, 22) | bit(r, 15) | r.choice(XREGS) << 5 | x(r)


@template(MEM, count=200, ops={"Nop"})
def prefetch(r):
    while True:
        form = r.randrange(4)
        if form == 0:
            yield 0xF9800000 | r.getrandbits(12) << 10 | r.choice(XREGS) << 5 | r.getrandbits(5)
        elif form == 1:
            yield 0xF8800000 | r.getrandbits(9) << 12 | r.choice(XREGS) << 5 | r.getrandbits(5)
        elif form == 2:
            word = 0xF8A00800 | x(r) << 16 | r.getrandbits(3) << 13 | bit(r, 12)
            yield word | r.choice(XREGS) << 5 | r.getrandbits(5)
        else:
            yield 0xD8000000 | r.getrandbits(19) << 5 | r.getrandbits(5)


@template(MEM, count=200, ops={"DcZva"})
def zero_block(r):
    while True:
        yield 0xD50B7420 | r.choice(XREGS)


@template(MEM, count=2000, not_ops=SIMD_OPS)
def any_load_store_word(r):
    """Random words of the load and store group: whatever the decoder accepts must run, at
    the address the decoded instruction says."""
    while True:
        yield r.getrandbits(32) & 0xF5FFFFFF | 0x08000000


@template(MEM, count=1500, refused=True)
def reserved_load_store_word(r):
    """Random words of the group that the decoder rejects, the loads and stores of SIMD
    structures aside (bits 29..28 zero with bit 26 set), which are the SIMD unit's."""
    words = (r.getrandbits(32) & 0xF5FFFFFF | 0x08000000 for _ in iter(int, 1))
    yield from clear(word for word in words if word & 0x34000000 != 0x04000000)


ATOMIC_OPS = {"Swp", "Ldadd", "Ldclr", "Ldeor", "Ldset", "Ldsmax", "Ldsmin", "Ldumax", "Ldumin"}


@template(ATOMIC, count=2700, ops=ATOMIC_OPS)
def memory_operations(r):
    while True:
        o3_opc = r.choice((0, 1, 2, 3, 4, 5, 6, 7, 8))
        word = 0x38200000 | r.getrandbits(2) << 30 | r.getrandbits(2) << 22 | x(r) << 16 | o3_opc << 12
        yield word | r.choice(XREGS) << 5 | x(r)


def compare_and_swap(r):
    return 0x08A07C00 | r.getrandbits(2) << 30 | bit(r, 22) | bit(r, 15)


@template(ATOMIC, count=500, ops={"Cas"})
def compare_and_swap_differs(r):
    """The seeded `rs` is not what memory holds, save by chance."""
    while True:
        yield compare_and_swap(r) | x(r) << 16 | r.choice(XREGS) << 5 | x(r)


@template(ATOMIC, count=900, ops={"Cas"})
def compare_and_swap_matches(r):
    while True:
        rs, rn = r.sample(XREGS, 2)
        word = compare_and_swap(r) | rs << 16 | rn << 5 | x(r)
        size = 1 << (word >> 30)
        offset = r.randrange(0, WINDOW - 8 + 1, size)
        yield Test(word, regs={rn: WINDOW_ADDR + offset}, mem={rs: offset}, place=False)


def compare_and_swap_pair(r, rs, rt, rn):
    return 0x08207C00 | bit(r, 30) | bit(r, 22) | bit(r, 15) | rs << 16 | rn << 5 | rt


def even(r):
    return r.choice([reg for reg in XREGS if reg % 2 == 0 and reg + 1 in XREGS])


@template(ATOMIC, count=400, ops={"Casp"})
def compare_and_swap_pair_differs(r):
    while True:
        yield compare_and_swap_pair(r, even(r), even(r), r.choice(XREGS))


@template(ATOMIC, count=900, ops={"Casp"})
def compare_and_swap_pair_matches(r):
    """Both halves as memory has them, or only one of the two."""
    while True:
        rs, rn = even(r), r.choice(XREGS)
        if rn in (rs, rs + 1):
            continue
        word = compare_and_swap_pair(r, rs, even(r), rn)
        size = 8 if word >> 30 & 1 else 4
        offset = r.randrange(0, WINDOW - 16 + 1, 2 * size)
        mem = {rs: offset, rs + 1: offset + size}
        which = r.randrange(6)
        if which < 2:
            del mem[rs + which]
        yield Test(word, regs={rn: WINDOW_ADDR + offset}, mem=mem, place=False)


def load_exclusive(r, size, rn, rt):
    return 0x085F7C00 | size << 30 | bit(r, 15) | rn << 5 | rt


def store_exclusive(r, size, rs, rn, rt):
    return 0x08007C00 | size << 30 | rs << 16 | bit(r, 15) | rn << 5 | rt


def load_exclusive_pair(r, wide, rn, rt, rt2):
    return 0x887F0000 | wide << 30 | bit(r, 15) | rt2 << 10 | rn << 5 | rt


def store_exclusive_pair(r, wide, rs, rn, rt, rt2):
    return 0x88200000 | wide << 30 | rs << 16 | bit(r, 15) | rt2 << 10 | rn << 5 | rt


def aligned(r, size):
    return WINDOW_ADDR + r.randrange(0, WINDOW - size + 1, size)


@template(ATOMIC, count=400, ops={"Ldxr", "Ldxp"})
def load_exclusive_alone(r):
    while True:
        if r.getrandbits(1):
            yield load_exclusive(r, r.randrange(4), r.choice(XREGS), x(r))
        else:
            yield load_exclusive_pair(r, r.getrandbits(1), r.choice(XREGS), x(r), x(r))


@template(ATOMIC, count=400, ops={"Stxr", "Stxp"})
def store_exclusive_alone(r):
    """No exclusive load came first, so the store fails and writes nothing."""
    while True:
        if r.getrandbits(1):
            yield store_exclusive(r, r.randrange(4), x(r), r.choice(XREGS), x(r))
        else:
            yield store_exclusive_pair(r, r.getrandbits(1), x(r), r.choice(XREGS), x(r), x(r))


@template(ATOMIC, count=1000, ops={"Ldxr", "Stxr"})
def exclusive_load_then_store(r):
    while True:
        size = r.randrange(4)
        rn = r.choice(XREGS)
        rs, rt = r.choice([reg for reg in XREGS if reg != rn]), x(r)
        words = [load_exclusive(r, size, rn, r.choice([reg for reg in XREGS if reg != rn])), store_exclusive(r, size, rs, rn, rt)]
        yield Test(words, regs={rn: aligned(r, 1 << size)}, place=False)


@template(ATOMIC, count=800, ops={"Ldxp", "Stxp"})
def exclusive_pair_load_then_store(r):
    while True:
        wide = r.getrandbits(1)
        rn = r.choice(XREGS)
        others = [reg for reg in XREGS if reg != rn]
        rt, rt2 = r.sample(others, 2)
        words = [load_exclusive_pair(r, wide, rn, rt, rt2), store_exclusive_pair(r, wide, r.choice(others), rn, x(r), x(r))]
        yield Test(words, regs={rn: aligned(r, 16 if wide else 8)}, place=False)


@template(ATOMIC, count=500, ops={"Ldxr", "Stxr", "Add", "Sub", "Eor"})
def exclusive_update(r):
    """The loop body programs write: load, compute, store."""
    while True:
        size = r.randrange(4)
        rn, rt, rs, other = r.sample(XREGS, 4)
        compute = r.choice((0x8B000000, 0xCB000000, 0xCA000000)) | other << 16 | rt << 5 | rt
        words = [load_exclusive(r, size, rn, rt), compute, store_exclusive(r, size, rs, rn, rt)]
        yield Test(words, regs={rn: aligned(r, 1 << size)}, place=False)


@template(ATOMIC, count=300, ops={"Ldxr", "Stxr", "Clrex"})
def exclusive_cleared(r):
    """`clrex` between the load and the store makes the store fail."""
    while True:
        size = r.randrange(4)
        rn, rt, rs = r.sample(XREGS, 3)
        words = [load_exclusive(r, size, rn, rt), 0xD503305F, store_exclusive(r, size, rs, rn, x(r))]
        yield Test(words, regs={rn: aligned(r, 1 << size)}, place=False)
