//! The code being built: words, places in it, and what refers to a place.

use wasmos_aarch64::encode::asm;

/// A place in the code, which need not be known yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Label(u32);

/// What traps at a trap site.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trap {
    /// An access to linear memory that faults.
    Memory,
    /// The host stack is used up.
    Stack,
    /// Code that is never reached.
    Unreachable,
}

/// What the code asks of the functions compiled by Cranelift.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Helper {
    /// Runs compiled code at an address, until it returns one.
    Fallback,
    /// The engine's preemption check, and a signal's delivery.
    Poll,
    /// A fault at an address a handler may take.
    Fault,
    /// `brk` or an illegal instruction, for a handler or fatal `SIGTRAP`/`SIGILL`.
    Trap,
    /// A system call, for the `svc` at an address.
    Syscall,
    /// `ic ivau`: tells the host that generated code in a cache line changed.
    IcIvau,
}

/// A function of the module that code calls by a relocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Callee {
    /// The thunk that calls a helper: what the guest's code calls.
    Thunk(Helper),
    /// The helper itself, with the engine's calling convention: what its thunk calls.
    Compiled(Helper),
    /// Fast clock helper `(clk_id, tp_ptr) -> i64`, tail-calling `linux.SYS_clock_gettime`.
    ClockGettime,
    /// The guest's code.
    Code,
}

#[derive(Clone, Copy, Debug)]
enum Kind {
    /// `b`, `bl`: 26 bits of words.
    Jump,
    /// `b.cond`, `cbz`: 19 bits.
    Branch,
    /// `tbz`: 14 bits.
    Test,
    /// `adr`: 21 bits of bytes.
    Near,
    /// `adrp` to a 4 KiB-aligned label (`target % 1024 == 0`), needing no page-offset `add`.
    PageAligned,
    /// A 32-bit word holding `(target - base) | flag` in bytes, where `base` is the table's start.
    Offset { base: Label, flag: u32 },
}

#[derive(Clone, Copy, Debug)]
struct Fixup {
    at: u32,
    label: Label,
    kind: Kind,
}

/// How much of a [`Code`] there was at some point, to go back to.
#[derive(Clone, Copy, Debug)]
pub struct Mark {
    words: usize,
    fixups: usize,
    traps: usize,
    safepoints: usize,
    calls: usize,
    pcs: usize,
    pc: Option<(u32, Option<u64>)>,
}

/// A branch that does not reach its target, or a place that was never given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unresolved;

#[derive(Default)]
pub struct Code {
    words: Vec<u32>,
    /// Word index of each label, `u32::MAX` until it is bound.
    bound: Vec<u32>,
    fixups: Vec<Fixup>,
    traps: Vec<(u32, Trap)>,
    safepoints: Vec<(u32, Label)>,
    calls: Vec<(u32, Callee)>,
    /// From each of these words on, the guest instruction the code is built from (`Code::at`).
    pcs: Vec<(u32, Option<u64>)>,
    /// Where what is not instructions starts.
    data: Option<u32>,
}

/// Finished code. Offsets are in bytes from its start, which is the start of a page.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Blob {
    pub words: Vec<u32>,
    /// How many of the words are instructions: the first ones. The rest is the table.
    pub code: u32,
    pub traps: Vec<(u32, Trap)>,
    /// Sorted `(site_offset, stub_offset)` byte-offset pairs for hardware safepoint polls.
    pub safepoints: Vec<(u32, u32)>,
    /// `bl` and `b` instructions whose target is another function of the module.
    pub calls: Vec<(u32, Callee)>,
    /// From each of these offsets on, the address of the guest instruction the code is
    /// built from, or `None` for code of its own. In order; the first is at 0, unless the
    /// code says nothing of it.
    pub pcs: Vec<(u32, Option<u64>)>,
    /// Non-executable metadata appended after `words` in the module's text (`native::meta`).
    /// Not part of `words`, so the verifier's power-of-two table check is unaffected.
    pub meta: Vec<u32>,
}

impl Code {
    pub fn label(&mut self) -> Label {
        let label = Label(self.bound.len() as u32);
        self.bound.push(u32::MAX);
        label
    }

    /// The next word's index.
    pub fn here(&self) -> u32 {
        self.words.len() as u32
    }

    pub fn bind(&mut self, label: Label) {
        let here = self.here();
        if let Some(slot) = self.bound.get_mut(label.0 as usize) {
            *slot = here;
        }
    }

    pub fn emit(&mut self, word: u32) {
        self.words.push(word);
    }

    pub fn emit_all(&mut self, words: &[u32]) {
        self.words.extend_from_slice(words);
    }

    fn refer(&mut self, label: Label, kind: Kind, word: u32) {
        self.fixups.push(Fixup { at: self.here(), label, kind });
        self.words.push(word);
    }

    pub fn b(&mut self, label: Label) {
        self.refer(label, Kind::Jump, asm::b(0));
    }

    pub fn bl(&mut self, label: Label) {
        self.refer(label, Kind::Jump, asm::bl(0));
    }

    pub fn b_cond(&mut self, cond: u8, label: Label) {
        self.refer(label, Kind::Branch, asm::b_cond(cond, 0));
    }

    pub fn cbz(&mut self, nonzero: bool, sf: bool, rt: u8, label: Label) {
        self.refer(label, Kind::Branch, asm::cbz(nonzero, sf, rt, 0));
    }

    pub fn tbz(&mut self, nonzero: bool, rt: u8, bit: u8, label: Label) {
        self.refer(label, Kind::Test, asm::tbz(nonzero, rt, bit, 0));
    }

    /// `rd` = the address of `label`, which is near: in code that need not start a page.
    pub fn near(&mut self, rd: u8, label: Label) {
        self.refer(label, Kind::Near, asm::adr(rd, 0));
    }

    /// `rd` = the address of `label`, which must be 4 KiB-aligned (`align_page`).
    pub fn page(&mut self, rd: u8, label: Label) {
        self.refer(label, Kind::PageAligned, asm::adrp(rd, 0));
    }

    /// Pads with `pad` up to the next 4 KiB (1024-word) boundary.
    pub fn align_page(&mut self, pad: u32) {
        while !self.here().is_multiple_of(1024) {
            self.emit(pad);
        }
    }

    /// A 32-bit data word holding `(target - base) | flag` in bytes (`base` is the table start).
    pub fn offset_from(&mut self, base: Label, target: Label, flag: u32) {
        self.refer(target, Kind::Offset { base, flag }, 0);
    }

    /// `bl` to a function of the module.
    pub fn call(&mut self, callee: Callee) {
        self.calls.push((self.here(), callee));
        self.words.push(asm::bl(0));
    }

    /// `b` to a function of the module.
    pub fn tail(&mut self, callee: Callee) {
        self.calls.push((self.here(), callee));
        self.words.push(asm::b(0));
    }

    /// The next word emitted is a trap site.
    pub fn trap(&mut self, trap: Trap) {
        self.traps.push((self.here(), trap));
    }

    /// The next word emitted is a hardware safepoint poll whose fault redirects to `target`.
    pub fn safepoint(&mut self, target: Label) {
        self.safepoints.push((self.here(), target));
    }

    /// The words emitted from here on are built from the guest instruction at `pc`, or with
    /// `None`, are the code's own: what a crash report says a host address is.
    pub fn at(&mut self, pc: Option<u64>) {
        let here = self.here();
        match self.pcs.last().copied() {
            Some((_, last)) if last == pc => {}
            None if pc.is_none() => {}
            // Nothing was emitted for the one before: this one takes its place.
            Some((from, _)) if from == here => {
                self.pcs.pop();
                // With none before, the code is its own.
                if self.pcs.last().and_then(|&(_, before)| before) != pc {
                    self.pcs.push((here, pc));
                }
            }
            _ => self.pcs.push((here, pc)),
        }
    }

    /// What the words emitted next are built from (`at`).
    pub fn pc(&self) -> Option<u64> {
        self.pcs.last().and_then(|&(_, pc)| pc)
    }

    pub fn mark(&self) -> Mark {
        Mark {
            words: self.words.len(),
            fixups: self.fixups.len(),
            traps: self.traps.len(),
            safepoints: self.safepoints.len(),
            calls: self.calls.len(),
            pcs: self.pcs.len(),
            pc: self.pcs.last().copied(),
        }
    }

    /// Drops everything emitted since `mark`. Labels made since then stay, unbound unless
    /// they were bound before it.
    pub fn rollback(&mut self, mark: Mark) {
        self.words.truncate(mark.words);
        self.fixups.truncate(mark.fixups);
        self.traps.truncate(mark.traps);
        self.safepoints.truncate(mark.safepoints);
        self.calls.truncate(mark.calls);
        self.pcs.truncate(mark.pcs);
        if let (Some(last), Some(was)) = (self.pcs.last_mut(), mark.pc) {
            *last = was;
        }
        let end = mark.words as u32;
        for place in &mut self.bound {
            if *place != u32::MAX && *place > end {
                *place = u32::MAX;
            }
        }
    }

    fn place(&self, label: Label) -> Result<i64, Unresolved> {
        match self.bound.get(label.0 as usize) {
            Some(&at) if at != u32::MAX => Ok(i64::from(at)),
            _ => Err(Unresolved),
        }
    }

    /// Writes every reference and gives the code.
    /// What follows is no instructions.
    pub fn data(&mut self) {
        self.data = self.data.or(Some(self.here()));
    }

    pub fn finish(mut self) -> Result<Blob, Unresolved> {
        let fits = |value: i64, bits: u32| {
            let limit = 1_i64 << bits.saturating_sub(1);
            (value >= limit.wrapping_neg() && value < limit).then_some(value as i32).ok_or(Unresolved)
        };
        for fixup in std::mem::take(&mut self.fixups) {
            let target = self.place(fixup.label)?;
            let at = i64::from(fixup.at);
            let words = target.wrapping_sub(at);
            let Some(word) = self.words.get(fixup.at as usize).copied() else { return Err(Unresolved) };
            let patched = match fixup.kind {
                Kind::Jump => word | (asm::b(fits(words, 26)?) & 0x03ff_ffff),
                Kind::Branch => word | (asm::b_cond(0, fits(words, 19)?) & 0x00ff_ffe0),
                Kind::Test => word | (asm::tbz(false, 0, 0, fits(words, 14)?) & 0x0007_ffe0),
                Kind::Near => word | (asm::adr(0, fits(words.wrapping_mul(4), 21)?) & 0x60ff_ffe0),
                // 1024 words to a 4 KiB page.
                Kind::PageAligned => {
                    if target & 1023 != 0 {
                        return Err(Unresolved);
                    }
                    word | (asm::adrp(0, fits((target >> 10).wrapping_sub(at >> 10), 21)?) & 0x60ff_ffe0)
                }
                Kind::Offset { base, flag } => {
                    let delta = target.wrapping_sub(self.place(base)?);
                    (fits(delta.wrapping_mul(4), 32)? as u32) | flag
                }
            };
            if let Some(slot) = self.words.get_mut(fixup.at as usize) {
                *slot = patched;
            }
        }
        let code = self.data.unwrap_or(self.words.len() as u32);
        let mut safepoints = Vec::with_capacity(self.safepoints.len());
        for (at, label) in std::mem::take(&mut self.safepoints) {
            let target = u32::try_from(self.place(label)?).map_err(|_| Unresolved)?;
            safepoints.push((at.wrapping_mul(4), target.wrapping_mul(4)));
        }
        safepoints.sort_unstable_by_key(|&(site, _)| site);
        Ok(Blob {
            words: self.words,
            code,
            traps: bytes(self.traps),
            safepoints,
            calls: bytes(self.calls),
            pcs: bytes(self.pcs),
            meta: Vec::new(),
        })
    }
}

/// Word indices as byte offsets.
fn bytes<T>(list: Vec<(u32, T)>) -> Vec<(u32, T)> {
    list.into_iter().map(|(at, what)| (at.wrapping_mul(4), what)).collect()
}

#[cfg(test)]
mod pcs_tests {
    use super::Code;

    fn pcs(build: impl FnOnce(&mut Code)) -> Vec<(u32, Option<u64>)> {
        let mut code = Code::default();
        build(&mut code);
        code.finish().map(|blob| blob.pcs).unwrap_or_default()
    }

    #[test]
    fn each_run_of_words_has_the_instruction_it_was_built_from() {
        let got = pcs(|code| {
            code.at(Some(0x100));
            code.emit(0);
            code.emit(0);
            code.at(Some(0x100));
            code.emit(0);
            code.at(None);
            code.emit(0);
            code.at(Some(0x104));
            code.emit(0);
        });
        assert_eq!(got, [(0, Some(0x100)), (12, None), (16, Some(0x104))]);
    }

    #[test]
    fn a_location_with_no_words_is_replaced_by_the_next() {
        let got = pcs(|code| {
            code.emit(0);
            code.at(Some(0x100));
            code.at(Some(0x104));
            code.emit(0);
            code.at(Some(0x108));
            code.at(Some(0x104));
            code.emit(0);
            code.at(None);
            code.emit(0);
        });
        assert_eq!(got, [(4, Some(0x104)), (12, None)]);
    }

    #[test]
    fn a_rollback_takes_back_the_locations_too() {
        let got = pcs(|code| {
            code.at(Some(0x100));
            code.emit(0);
            let mark = code.mark();
            code.at(Some(0x104));
            code.emit(0);
            code.rollback(mark);
            code.emit(0);
        });
        assert_eq!(got, [(0, Some(0x100))]);
        assert_eq!(Code::default().pc(), None);
    }
}
