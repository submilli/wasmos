"""The parts of the native test-vector harness that suites and `gen.py` share.

A suite is a vector file; it is made of templates. A template is a Python generator that
yields candidate tests, registered under its suite's name:

    @template("base_int", count=400, ops={"Add", "Sub"})
    def add_sub_immediate(r):
        while True:
            yield 0x11000000 | r.getrandbits(31) & 0xc0ffffff | ...

`r` is a `random.Random` seeded from the template's name, so a run is reproducible. A
candidate is an instruction word, a sequence of up to four words executed in order, or a
`Test`. The harness asks this crate's own decoder about every word and keeps a candidate
only if the decoder accepts it, it stays off the registers the trampoline owns, it can run
natively at all, and it decodes to one of the template's `ops` if the template names any.
It keeps drawing until it has `count` tests or the generator ends.

A test that accesses memory needs no help: the harness reads the addressing mode from the
decoded instruction and sets the base (and index) register so the access falls inside the
test window. A template that wants specific register values yields a `Test`.
"""

import hashlib
import random
import struct
import subprocess

# Where the runner maps test memory, and the part of it a test may touch (`runner.c`).
WINDOW_ADDR = 0x7_0000_6000
WINDOW = 256

# General registers a test may use: all but x16, x17, x18, x29 and x30.
XREGS = [n for n in range(29) if n not in (16, 17, 18)]
OWN_X = (1 << 16) | (1 << 17) | (1 << 18) | (1 << 29) | (1 << 30) | (1 << 32)
MASK64 = (1 << 64) - 1

MAX_WORDS = 4
BR_X17 = 0xD61F0220

# What cannot be compared with hardware from a stub: control flow, instructions that read
# the program counter, system calls and registers, and cache maintenance.
UNTESTABLE = {
    "B", "Bl", "Bcond", "Cbz", "Cbnz", "Tbz", "Tbnz", "Br", "Blr", "Ret", "Svc", "Brk",
    "Adr", "Adrp", "Mrs", "Msr", "IcIvau",
}

# `decode::sysreg::SysReg::NZCV`: the one system register a stub reads and writes as the
# executor does.
NZCV = 0x5A10

SINGLE_ATOMICS = {
    "Ldar", "Stlr", "Ldxr", "Stxr", "Cas", "Swp", "Ldadd", "Ldclr", "Ldeor", "Ldset",
    "Ldsmax", "Ldsmin", "Ldumax", "Ldumin",
}
PAIR_ATOMICS = {"Ldxp", "Stxp", "Casp"}
SINGLES = {"Ldr", "Ldrs", "Str", "LdrV", "StrV"}
PAIRS = {"Ldp", "Ldpsw", "Stp", "LdpV", "StpV"}
SIMD_MEMORY = {"SimdLoad", "SimdStore"}
MEMORY_OPS = SINGLE_ATOMICS | PAIR_ATOMICS | SINGLES | PAIRS | SIMD_MEMORY | {"DcZva"}

TEMPLATES = []


SIMD_OPS = {"SimdV", "SimdFromX", "SimdToX", "SimdLoad", "SimdStore"}


class Ops:
    """Which decoded operations a template accepts: the ones in `only`, or all but `but`."""

    def __init__(self, only=None, but=None):
        self.only = set(only) if only else None
        self.but = set(but) if but else set()

    def __contains__(self, op):
        return op not in self.but and (self.only is None or op in self.only)


def template(suite, count, ops=None, not_ops=None, refused=False):
    """Registers a template of `suite`.

    `ops` are the decoder's `Op` names it means to test; a candidate that decodes to another
    is dropped. `not_ops` are names it must not produce (`SIMD_OPS` for a template of random
    words that is to stay the same whatever the SIMD unit decodes).

    `refused=True` turns the template round: it keeps the words the decoder *rejects*, and
    the vector file records each one the processor refuses too, for the replay to hold the
    decoder to. One the processor executes is reported and not recorded.
    """

    def register(function):
        TEMPLATES.append((suite, function.__name__, count, Ops(ops, not_ops), refused, function))
        return function

    return register


class Test:
    """A candidate with explicit register values.

    `regs` maps a general register to its value; `mem` maps one to an offset in the window
    whose eight bytes it takes as its value (what a compare-and-swap needs to succeed);
    `vregs` maps a vector register to its 128-bit value. `place=False` keeps the harness
    from choosing an address for a memory access.
    """

    def __init__(self, words, regs=None, mem=None, vregs=None, place=True):
        self.words = [words] if isinstance(words, int) else list(words)
        self.regs = dict(regs or {})
        self.mem = dict(mem or {})
        self.vregs = dict(vregs or {})
        self.place = place
        # Set by the harness for a template of refused words.
        self.refused = False


class Info:
    """What the decoder says about one word (a line of `examples/a64_words.rs`)."""

    def __init__(self, line):
        parts = line.split()
        self.word = int(parts[0], 16)
        self.op = parts[1]
        fields = dict(part.split("=", 1) for part in parts[2:])
        self.mode = fields.get("mode", "Imm")
        self.uses = int(fields.get("uses", "0"), 16)
        self.defs = int(fields.get("defs", "0"), 16)
        for name in ("rd", "rn", "rm", "ra", "imm", "sf", "shift", "amount", "cond", "flags", "size", "bytes"):
            setattr(self, name, int(fields.get(name, "0")))


def clear_of_trampoline(word):
    """Whether none of the usual register fields of `word` names a register the trampoline
    owns (or register 31). For templates of refused words: should the processor execute
    one after all, it had better not write those."""
    return all((word >> at) & 31 not in (16, 17, 18, 29, 30, 31) for at in (0, 5, 10, 16))


def decode(helper, words):
    """Asks the decoder about `words`; returns an `Info` for each."""
    text = "".join(f"{word:08x}\n" for word in words)
    out = subprocess.run([helper], input=text, capture_output=True, text=True, check=True).stdout
    infos = [Info(line) for line in out.splitlines()]
    if len(infos) != len(words):
        raise RuntimeError("the decoder helper answered for a different number of words")
    return infos


def harmless_nop(word):
    """Whether a word the decoder takes for a `Nop` does nothing on hardware either.

    Pointer authentication is a `Nop` to the decoder and signs pointers on this machine;
    `wfe` and `wfi` wait; cache maintenance by address may be refused to user code.
    """
    if word & 0xFFFFF01F == 0xD503201F:
        # Every hint but `wfe`, `wfi` and the ones that sign, authenticate or strip x17 or x30.
        hint = (word >> 5) & 0x7F
        return hint not in (2, 3, 7, 8, 10, 12, 14) and not 24 <= hint <= 31
    if word & 0xFFFFF01F == 0xD503301F:
        return True
    # A prefetch: the load and store group.
    return (word >> 25) & 5 == 4


def unpredictable(info):
    """Encodings the architecture leaves to the implementation, which are not compared."""
    op, writeback = info.op, info.mode in ("Pre", "Post")
    if op in ("Ldr", "Ldrs", "Str") and writeback and info.rd == info.rn:
        return True
    if op in ("Ldp", "Ldpsw", "Stp") and writeback and info.rn in (info.rd, info.ra):
        return True
    if op in ("Ldp", "Ldpsw", "LdpV") and info.rd == info.ra:
        return True
    if op == "Stxr" and info.ra != 31 and info.ra in (info.rd, info.rn):
        return True
    if op == "Stxp" and info.ra != 31 and info.ra in (info.rd, info.rm, info.rn):
        return True
    if op == "Ldxp" and info.rd == info.rm:
        return True
    return False


def refusal(info, ops):
    """Why `info` cannot be a native test, or None."""
    if info.op in ("Illegal", "Invalid"):
        return "rejected by the decoder"
    if info.op not in ops:
        return "not the intended instruction"
    if info.op in ("Mrs", "Msr") and info.imm == NZCV:
        pass
    elif info.op in UNTESTABLE or info.mode == "Literal":
        return "cannot run in a stub"
    if (info.uses | info.defs) & OWN_X:
        return "uses a register of the trampoline"
    if info.op == "Nop" and not harmless_nop(info.word):
        return "a no-operation here that is not one on hardware"
    if unpredictable(info):
        return "unpredictable"
    return None


def extend(option, value):
    """`Extend::apply`: the index register of a register-offset access."""
    width = (8, 16, 32, 64)[option & 3]
    value &= (1 << width) - 1
    if option & 4 and value >> (width - 1):
        value -= 1 << width
    return value & MASK64


def interesting_index(r):
    kind = r.randrange(6)
    if kind == 0:
        return r.randrange(0, 64)
    if kind == 1:
        return (-r.randrange(1, 64)) & MASK64
    if kind == 2:
        return r.getrandbits(32)
    if kind == 3:
        return r.getrandbits(32) | 0xFFFFFFFF00000000
    return r.getrandbits(64)


def ordered(word):
    """Whether `word` is a load-acquire or store-release (`ldar`, `stlr`, `ldlar`, `stllr`,
    `ldapr`). The decoder takes them for plain loads and stores; hardware refuses one that
    is not aligned (this machine, one that crosses sixteen bytes), so they are placed
    aligned."""
    return word & 0x3F000000 == 0x08000000 or word & 0x3F20FC00 == 0x3820C000


def place(info, r):
    """Register values that put the memory access of `info` inside the window, or None if
    there are none."""
    op = info.op
    if op not in MEMORY_OPS:
        return {}
    must_align = False
    base_reg = info.rn
    if op == "DcZva":
        length, base_reg, must_align = 64, info.rd, False
    elif op in SIMD_MEMORY:
        length = info.bytes or 64
    elif op in PAIRS:
        length = 2 << info.size
    elif op in PAIR_ATOMICS:
        length, must_align = 2 << info.size, True
    elif op in SINGLE_ATOMICS:
        length, must_align = 1 << info.size, True
    else:
        length, must_align = 1 << info.size, ordered(info.word)
    if base_reg >= 31:
        return None
    offset = r.randrange(0, WINDOW - length + 1)
    if must_align or r.randrange(4) != 0:
        offset -= offset % min(length, 16)
    target = WINDOW_ADDR + offset
    if op == "DcZva":
        return {base_reg: target}
    if info.mode in ("Imm", "Pre"):
        return {base_reg: (target - info.imm) & MASK64}
    if info.mode == "Post":
        return {base_reg: target}
    # Register offset.
    option, amount = info.shift, info.amount
    if info.rm == 31:
        return {base_reg: target}
    if info.rm == base_reg:
        # base + (base << amount) = target, which is solved here for a full-width index.
        if option & 3 != 3 or (amount == 0 and target & 1):
            return None
        if amount == 0:
            return {base_reg: target >> 1}
        inverse = pow(1 + (1 << amount), -1, 1 << 64)
        return {base_reg: (target * inverse) & MASK64}
    index = interesting_index(r)
    return {base_reg: (target - (extend(option, index) << amount)) & MASK64, info.rm: index}


def literal(value):
    """A general register's value as the vector format stores it: (code, bytes)."""
    raw = struct.pack("<Q", value & MASK64).rstrip(b"\0")
    for code, length in enumerate((0, 1, 2, 3, 4, 5, 8)):
        if length >= len(raw):
            return code, raw.ljust(length, b"\0")
    raise AssertionError


def input_record(test):
    """The part of a vector record that says what to run."""
    overrides = bytearray()
    count = 0
    for reg, value in sorted(test.regs.items()):
        code, raw = literal(value)
        overrides += bytes([reg | (code << 5)]) + raw
        count += 1
    for reg, offset in sorted(test.mem.items()):
        overrides += bytes([reg | (7 << 5), offset])
        count += 1
    vectors = bytearray()
    for reg, value in sorted(test.vregs.items()):
        raw = (value & ((1 << 128) - 1)).to_bytes(16, "little").rstrip(b"\0")
        code, length = next((code, length) for code, length in enumerate((0, 2, 4, 8, 16)) if length >= len(raw))
        vectors += bytes([reg | (code << 5)]) + raw.ljust(length, b"\0")
    any_override = count or test.vregs
    # Bit 3 tells the runner that the processor is expected to refuse the word.
    header = (len(test.words) - 1) | (4 if any_override else 0) | (8 if test.refused else 0)
    record = bytes([header]) + b"".join(struct.pack("<I", word) for word in test.words)
    if any_override:
        record += bytes([count | (0x80 if test.vregs else 0)]) + bytes(overrides)
    if test.vregs:
        record += bytes([len(test.vregs)]) + bytes(vectors)
    return record


def seed_of(name):
    return int.from_bytes(hashlib.sha256(name.encode()).digest()[:8], "little")


def collect(helper, suite, name, count, ops, refused, function, log):
    """Draws from one template until `count` tests are accepted. Returns the tests."""
    r = random.Random(seed_of(f"{suite}/{name}"))
    # Placement draws from its own stream, so the tests do not depend on how many candidates
    # were looked at.
    placer = random.Random(seed_of(f"{suite}/{name}/place"))
    source = function(r)
    accepted, refused_not, drawn, exhausted = [], {}, 0, False
    while len(accepted) < count and not exhausted and drawn < 200 * count + 1000:
        batch = []
        want = max(64, 2 * (count - len(accepted)))
        for _ in range(want):
            try:
                candidate = next(source)
            except StopIteration:
                exhausted = True
                break
            batch.append(candidate if isinstance(candidate, Test) else Test(candidate))
        drawn += len(batch)
        infos = iter(decode(helper, [word for test in batch for word in test.words]))
        for test in batch:
            decoded = [next(infos) for _ in test.words]
            if len(accepted) >= count:
                continue
            if not 1 <= len(test.words) <= MAX_WORDS:
                raise ValueError(f"{suite}/{name}: a test is 1 to {MAX_WORDS} words")
            if refused:
                if len(decoded) == 1 and decoded[0].op == "Illegal":
                    test.refused = True
                    accepted.append(test)
                else:
                    refused_not["accepted by the decoder"] = refused_not.get("accepted by the decoder", 0) + 1
                continue
            why = next((reason for reason in (refusal(info, ops) for info in decoded) if reason), None)
            if why is None and test.place:
                # The first memory access decides; a sequence shares one base register.
                for info in decoded:
                    placed = place(info, placer)
                    if placed is None:
                        why = "no address puts it in the window"
                    elif placed:
                        for reg, value in placed.items():
                            if reg not in test.mem:
                                test.regs.setdefault(reg, value)
                    if placed is None or placed:
                        break
            if why is None:
                accepted.append(test)
            else:
                refused_not[why] = refused_not.get(why, 0) + 1
    note = ", ".join(f"{number} {why}" for why, number in sorted(refused_not.items()))
    log(f"  {name}: {len(accepted)}/{count}" + (f" (dropped: {note})" if note else ""))
    return accepted
