# Native test vectors for `wasmos-aarch64`

The executor in `src/interp/` and the SIMD unit in `src/simd/` are checked against a real
AArch64 processor. The checking has two halves:

- **Here** (`tests/native/`): developer tooling that runs on an arm64 Mac, never under
  `cargo test`. It executes instruction words on the host processor and records what each
  one changed.
- **`tests/vectors/*.a64v`**: the recorded results, committed. `tests/native_vectors/`
  (an ordinary integration test, any host) replays every vector through `run()` and
  compares.

A test is one instruction word (or a sequence of up to four) executed once from a
pseudo-random machine state. The state is derived from a 64-bit seed by a generator that
exists twice, bit for bit: `stategen.h` for the runner and
`tests/native_vectors/stategen.rs` for the replay. So a vector stores only the words, a few
register values the test chose itself, and the *changes*: the general registers, flags,
vector registers and memory bytes that differ afterwards.

## Regenerating

```sh
python3 crates/aarch64/tests/native/gen.py                 # every suite
python3 crates/aarch64/tests/native/gen.py base_fp 'simd*' # some (shell patterns)
python3 crates/aarch64/tests/native/gen.py --list
cargo test -p wasmos-aarch64 --test native_vectors
A64_VECTORS=simd_ cargo test -p wasmos-aarch64 --test native_vectors   # only files named simd_*
```

Needs Apple clang (`cc`), Python 3 and cargo; no other package. `--work DIR` keeps the
generated assembly, binaries and reports somewhere you can look at them, `--scale 0.1` makes
a quick small run, `--target-dir DIR` sets `CARGO_TARGET_DIR` for building the decoder
helper. A run is deterministic: the same sources give the same vector files, byte for byte.
`gen.py` rewrites `tests/vectors/manifest.json` (size, SHA-256 and test count of each file).

## The pieces

| File | What it is |
| --- | --- |
| `gen.py` | The command: draws tests, writes stubs, builds and runs the runner, writes the manifest. |
| `harness.py` | Template registry, filtering by our decoder, memory placement, record encoding. |
| `suites_*.py` | The suites. Every `suites_*.py` here is loaded; add your own next to them. |
| `legality.py` | Compares what the processor refuses with what the decoder refuses (below). |
| `runner.c` | The driver: seeds a state, runs a stub twice, records the difference. |
| `tramp.S` | Loads the registers from the state, jumps to the stub, stores them back. |
| `stategen.h` | Seed to machine state. Mirrored by `tests/native_vectors/stategen.rs`. |
| `../../examples/a64_words.rs` | Prints what `decode_word` makes of words; the filter's source of truth. |

How one test runs natively: the stub is the test's words followed by `br x17`. The
trampoline loads x0..x15, x19..x28, NZCV and v0..v31 from the state, writes `FPCR = DN`
(default NaN, round to nearest, which is the floating-point model of `src/fp.rs`), clears
the exclusive monitor, jumps to the stub and stores everything back. **x16, x17, x18, x29,
x30 and sp belong to the trampoline**; the harness drops any word whose use or def set
(`Inst::uses_defs`) names one of them. SIGILL, SIGSEGV, SIGBUS and SIGTRAP are caught: the
test is "trapped", is reported, and gets no vector. Every test runs twice, and again while
the two runs disagree (an exclusive store may fail for reasons of the machine's own).

Test memory is one 16 KiB page at `0x7_0000_4000` with unmapped pages around it. A test may
touch only the 256-byte window at `0x7_0000_6000`, which is filled from the seed; the rest
of the page is zero and must stay zero. The replay gives the executor a `Bus` with the same
page at the same address.

## Adding a suite

A suite is one vector file, made of templates. A template is a generator of candidates:

```python
# suites_simd.py
from harness import XREGS, Test, template, WINDOW_ADDR

@template("simd_int", count=400, ops={"SimdV"})
def add_vectors(r):                      # r: random.Random, seeded from the template's name
    while True:
        size, rm, rn, rd = r.randrange(4), r.randrange(32), r.randrange(32), r.randrange(32)
        yield 0x0E208400 | r.getrandbits(1) << 30 | size << 22 | rm << 16 | rn << 5 | rd
```

- A candidate is a word, a list of up to four words run in order, or a `Test`.
- The harness keeps drawing until `count` candidates are accepted, or the generator ends
  (an exhaustive template is just a finite generator). It gives up after `200 * count`
  draws.
- A candidate is dropped, and counted in the log, when our decoder rejects a word, when a
  word decodes to an `Op` that is not in `ops` (leave `ops` out to accept any), when it
  uses a register of the trampoline, when it cannot run in a stub (branches, `adr`, `svc`,
  `mrs`/`msr` of anything but NZCV, literal loads), or when it is one of the unpredictable
  encodings in `harness.unpredictable`. So a template may randomise fields freely, register
  31 included. `not_ops=` names operations a template must not produce: the base suites'
  templates of random words pass `harness.SIMD_OPS`, so that they stay the same whatever
  the SIMD unit decodes.
- **Memory needs nothing from the template.** For every load, store and atomic the harness
  reads the addressing mode from the decoded `Inst` and sets the base register (and the
  index register of a register-offset form) so that the access lies in the window. For
  `SimdLoad`/`SimdStore` it takes the access to start at `rn` and be
  `simd::transfer_bytes(word)` bytes long (64 if that is 0).
- To choose register values yourself, yield
  `Test(words, regs={reg: value}, mem={reg: offset}, vregs={reg: value}, place=False)`:
  `regs` sets general registers, `mem` sets one to the eight bytes of the window at
  `offset` (how a compare-and-swap is made to succeed), `vregs` sets vector registers to
  128-bit values, and `place=False` turns the automatic placement off. Everything else,
  the flags included, comes from the seed. The seeded values are already biased towards
  the interesting ones (`stategen.h`); use `vregs` for cross products of special values,
  which chance does not reach.
- Counts: a record is about 12 bytes for an integer instruction and about 25 for one that
  writes a whole vector register. The base suites together stay under 1.5 MB.
- `@template(suite, count=N, refused=True)` is a template of words the decoder should
  *reject*: it keeps the candidates that decode to `Illegal` and drops the rest. The runner
  executes each; if the processor raises SIGILL the word is recorded as refused, and the
  replay then holds the decoder to it (`decode_word` must give `Illegal`, and `run` a
  `Fault::Illegal` that changes nothing). A word the processor executes after all is
  reported by `gen.py` and not recorded: this machine has features the crate does not
  (half-precision arithmetic, pointer authentication, `FEAT_FlagM`, ...). Filter such a
  template's words with `harness.clear_of_trampoline`, since nothing is known about what a
  word the decoder rejects would write.

After a run `gen.py` lists the tests that were left out. "trap" means the processor refused
a word our decoder accepted: the decoder accepts a reserved encoding (fix it), or the
template produced something that should be in `harness.refusal`. "unstable" means two
native runs disagreed; "outside" means the test wrote test memory outside the window.

## What the replay checks

For every vector, `tests/native_vectors/`:

1. builds the state from the seed, applies the test's register values, runs the words with
   `run(cpu, bus, words)`, and compares every general register, the flags, every vector
   register and the whole memory page with the recorded changes;
2. checks that everything that changed is in the def set of `Inst::uses_defs` (for a
   sequence: the union of the def sets);
3. runs the test a second time with every register that is *not* in the use set replaced
   by other bits, and expects the same results: the use set is complete.

For a word recorded as refused it checks instead that the decoder rejects it.

It also checks its state generator against the runner's
(`state_generator_checksum` in the manifest, printed by `runner --selfcheck`).

## Which words are instructions

The suites test the words the decoder accepts. `legality.py` looks at the others, for the
encoding groups the SIMD unit decodes and the scalar floating-point instructions that share
them:

```sh
python3 crates/aarch64/tests/native/legality.py              # the committed list
python3 crates/aarch64/tests/native/legality.py --scale 10   # a longer look
```

It draws random words from each group (stratified, so that the narrow encodings get as many
draws as the wide ones), runs every one on the processor to see whether it raises `SIGILL`,
and asks the decoder about the same words. It fails, and lists the words, when the decoder
accepts one the processor refused, or refuses one the processor executed whose mnemonic
(from `llvm-objdump`) is not of an extension left out on purpose: the cryptographic ones,
half-precision arithmetic, `sqrdmlah`/`sqrdmlsh`, dot products, complex numbers, BF16, I8MM,
`fmlal`, `frint32x` and its kin, `fjcvtzs`. The words the processor refused are written to
`tests/vectors/simd_refused.a64w` (32-bit little-endian words, sorted), and
`tests/simd_refused.rs` checks on any host that the decoder still refuses each of them. A
run at another `--scale` rewrites that file; commit the one of the default scale.

## Vector file format (version 1)

Little-endian throughout.

```
file    = "A64V" version:u32 base_seed:u64 count:u32 record*count
record  = header:u8 word:u32*n [overrides] [x_changes] [nzcv:u8] [v_changes] [mem_changes]
```

Test `i` (from 0) has seed `base_seed + i`.

`header` bits:

| Bits | Meaning |
| --- | --- |
| 1..0 | `n - 1`: the number of words, less one |
| 2 | `overrides` present |
| 3 | `x_changes` present |
| 4 | the flags changed; `nzcv` holds the new N, Z, C, V in bits 3..0 |
| 5 | `v_changes` present |
| 6 | `mem_changes` present |
| 7 | with bit 6 clear, and then every other bit too (`0x80`): skipped. The record is this byte alone (the test trapped natively); it still has a seed |
| 7 and 6 | refused: the processor raised SIGILL. The record is the header and its words, nothing else |

```
overrides   = x_count:u8 (tag:u8 value)*(x_count & 0x7f) [v_count:u8 (tag:u8 value)*v_count]
x_changes   = count:u8 (tag:u8 value)*count
v_changes   = count:u8 (tag:u8 value)*count
mem_changes = count:u8 (offset:u8 len_less_one:u8 byte*len)*count
```

A `tag` is a register number in bits 4..0 and a code in bits 7..5 that gives the length of
the value after it. The value is little-endian and zero-extended to the register.

- General registers (`overrides`, `x_changes`): codes 0..6 are 0, 1, 2, 3, 4, 5 and 8 bytes.
  In `overrides` only, code 7 is followed by one byte, an offset in the window: the
  register is set to the eight bytes of the (seeded) window there.
- Vector registers (`v_changes`): codes 0..4 are 0, 2, 4, 8 and 16 bytes.

`overrides` are applied to the seeded state before the test runs: general registers first,
then, if bit 7 of `x_count` is set, vector registers (with the codes of `v_changes`). The changes say what is
different after it; everything not listed is as it was. `mem_changes` are runs of changed
bytes at `offset` in the window.

## Where the harness keeps away from hardware

The decoder differs from this machine on purpose in a few places, and the harness
(`harness.refusal`, `harness.place`) keeps tests off them:

- Pointer authentication decodes to `Nop` and plain branches; hardware signs pointers. No
  such word is run, nor `wfe` or `wfi`, which wait.
- `ldar`, `stlr`, `ldlar`, `stllr` and `ldapr` decode to plain loads and stores, which may
  be at any alignment. Hardware faults on one that is not aligned (this machine: on one
  that crosses sixteen bytes), so they are placed aligned.
- The LSE atomics and the exclusives are placed aligned too: the executor faults on any
  that is not (`Fault::Misaligned`), this machine only when sixteen bytes are crossed.
- An exclusive store is only run directly after its exclusive load at the same address, or
  with no load at all; what a store to another address does is the implementation's.
- Encodings the architecture calls unpredictable (`harness.unpredictable`: writeback into
  the register that is loaded or stored, a pair loaded into one register twice, a status
  register that is also an operand) are not run.
- `FPSR` is never compared, and `FPCR` is fixed by the trampoline.

## Not covered here

Branches, `adr`/`adrp`, `svc`, `brk`, system registers, literal loads, instructions that use
the stack pointer, faults and the budget cannot run in a stub; `tests/interp_*.rs` cover
them with a RAM bus. Pointer authentication is a no-operation to the decoder and is not
compared with this machine, which signs pointers.
