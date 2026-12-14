//! Says what the decoder makes of instruction words: the tool the native test-vector harness
//! (`tests/native/`) filters its candidate words with.
//!
//! Reads one hexadecimal word per line on standard input and prints one line per word: the
//! word, its `Op`, every field of the `Inst`, the use and def sets of `Inst::uses_defs` as
//! hexadecimal `RegSet`s, and the bytes a SIMD load or store of structures moves.

use std::fmt::Write as _;
use std::io::{self, BufRead, Write};

use wasmos_aarch64::decode::{decode_word, Op};
use wasmos_aarch64::simd;

fn describe(word: u32, out: &mut String) {
    let inst = decode_word(word);
    let (uses, defs) = inst.uses_defs();
    let bytes = match inst.op {
        Op::SimdLoad | Op::SimdStore => simd::transfer_bytes(word),
        _ => 0,
    };
    // Writing to a `String` cannot fail.
    let _ = writeln!(
        out,
        "{word:08x} {:?} rd={} rn={} rm={} ra={} imm={} sf={} mode={:?} shift={} amount={} cond={} flags={} size={} \
         uses={uses:x} defs={defs:x} bytes={bytes}",
        inst.op,
        inst.rd,
        inst.rn,
        inst.rm,
        inst.ra,
        inst.imm,
        u8::from(inst.sf),
        inst.mode,
        inst.shift,
        inst.amount,
        inst.cond,
        inst.flags,
        inst.size,
    );
}

fn main() -> io::Result<()> {
    let stdin = io::stdin().lock();
    let mut stdout = io::BufWriter::new(io::stdout().lock());
    let mut line_out = String::new();
    for line in stdin.lines() {
        let line = line?;
        let text = line.trim().trim_start_matches("0x");
        if text.is_empty() {
            continue;
        }
        line_out.clear();
        match u32::from_str_radix(text, 16) {
            Ok(word) => describe(word, &mut line_out),
            Err(_) => {
                let _ = writeln!(line_out, "{text} Invalid");
            }
        }
        stdout.write_all(line_out.as_bytes())?;
    }
    stdout.flush()
}
