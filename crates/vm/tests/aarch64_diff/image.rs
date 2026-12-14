//! A static `linux/aarch64` executable that runs a batch of tests and writes what each left.
//!
//! Every test has a block of [`BLOCK`] bytes: the general registers, the flags, the vector
//! registers and the 256 bytes of test memory. A test is a function that loads the machine
//! from its block, runs its words and stores the machine back. The program then writes all
//! blocks, and the page of test memory, to standard output.
//!
//! x16, x17, x18, x29 and x30 are the program's own, as they are the native runner's
//! (`crates/aarch64/tests/native/README.md`): no test names them.

use super::stategen::{State, WINDOW};

/// The page of test memory of the native runner, and the window in it a test may touch.
pub const PAGE_ADDR: u64 = 0x7_0000_4000;
pub const PAGE: usize = 0x4000;
const WINDOW_ADDR: u64 = PAGE_ADDR + 0x2000;
/// The offset of the window in the page.
pub const WINDOW_AT: usize = 0x2000;

pub const BLOCK: usize = 1024;
const NZCV_AT: u32 = 248;
const V_AT: u32 = 256;
const WINDOW_OFF: u32 = 768;

const CODE_ADDR: u64 = 0x41_0000;
const DATA_ADDR: u64 = 0x100_0000;
/// A static executable is mapped in pages of 64 KiB.
const ALIGN: u64 = 0x1_0000;
/// Tests one function calls. The functions of a module are compiled one by one, so this
/// only keeps each of them small.
const CHUNK: usize = 64;

/// The registers a test may use: all but the program's own.
fn test_registers() -> impl Iterator<Item = u32> {
    (0..31).filter(|reg| ![16, 17, 18, 29, 30].contains(reg))
}

struct Asm {
    words: Vec<u32>,
}

impl Asm {
    fn here(&self) -> u64 {
        CODE_ADDR + 4 * self.words.len() as u64
    }

    fn put(&mut self, word: u32) {
        self.words.push(word);
    }

    /// `mov xd, #value`.
    fn constant(&mut self, rd: u32, value: u64) {
        self.put(0xd280_0000 | ((value & 0xffff) as u32) << 5 | rd);
        for hw in 1..4 {
            let part = ((value >> (16 * hw)) & 0xffff) as u32;
            if part != 0 {
                self.put(0xf280_0000 | hw << 21 | part << 5 | rd);
            }
        }
    }

    /// `ldr`/`str` of an X register at `[xn, #offset]`.
    fn x(&mut self, load: bool, rt: u32, rn: u32, offset: u32) {
        self.put(if load { 0xf940_0000 } else { 0xf900_0000 } | (offset / 8) << 10 | rn << 5 | rt);
    }

    /// `ldr`/`str` of a Q register at `[xn, #offset]`.
    fn q(&mut self, load: bool, rt: u32, rn: u32, offset: u32) {
        self.put(if load { 0x3dc0_0000 } else { 0x3d80_0000 } | (offset / 16) << 10 | rn << 5 | rt);
    }

    /// `bl target`, to code that is already there.
    fn call(&mut self, target: u64) {
        let offset = (target.wrapping_sub(self.here()) as i64 / 4) as u32;
        self.put(0x9400_0000 | (offset & 0x03ff_ffff));
    }
}

const RET: u32 = 0xd65f_03c0;
const SVC: u32 = 0xd400_0001;

/// Loads the machine from the block at x16.
fn load(asm: &mut Asm) -> u64 {
    let at = asm.here();
    asm.constant(17, WINDOW_ADDR);
    for part in (0..WINDOW as u32).step_by(16) {
        asm.q(true, 0, 16, WINDOW_OFF + part);
        asm.q(false, 0, 17, part);
    }
    asm.x(true, 17, 16, NZCV_AT);
    asm.put(0xd51b_4200 | 17); // msr nzcv, x17
    for reg in test_registers() {
        asm.x(true, reg, 16, 8 * reg);
    }
    for reg in 0..32 {
        asm.q(true, reg, 16, V_AT + 16 * reg);
    }
    asm.put(0xd503_3f5f); // clrex
    asm.put(RET);
    at
}

/// Stores the machine to the block at x16 and moves x16 to the next block.
fn save(asm: &mut Asm) -> u64 {
    let at = asm.here();
    for reg in test_registers() {
        asm.x(false, reg, 16, 8 * reg);
    }
    asm.put(0xd53b_4200 | 17); // mrs x17, nzcv
    asm.x(false, 17, 16, NZCV_AT);
    for reg in 0..32 {
        asm.q(false, reg, 16, V_AT + 16 * reg);
    }
    asm.constant(17, WINDOW_ADDR);
    for part in (0..WINDOW as u32).step_by(16) {
        asm.q(true, 0, 17, part);
        asm.q(false, 0, 16, WINDOW_OFF + part);
    }
    asm.put(0x9100_0000 | (BLOCK as u32) << 10 | 16 << 5 | 16); // add x16, x16, #BLOCK
    asm.put(RET);
    at
}

/// Writes the x20 bytes at x19 to standard output, however many calls that takes.
fn emit(asm: &mut Asm) -> u64 {
    let at = asm.here();
    asm.put(0xd280_0020); // again: mov x0, #1
    asm.put(0xaa13_03e1); // mov x1, x19
    asm.put(0xaa14_03e2); // mov x2, x20
    asm.put(0xd280_0808); // mov x8, #64 (write)
    asm.put(SVC);
    asm.put(0xf100_001f); // cmp x0, #0
    asm.put(0x5400_00ad); // b.le failed
    asm.put(0x8b00_0273); // add x19, x19, x0
    asm.put(0xcb00_0294); // sub x20, x20, x0
    asm.put(0xb5ff_fef4); // cbnz x20, again
    asm.put(RET);
    asm.put(0xd280_0020); // failed: mov x0, #1
    asm.put(0xd280_0bc8); // mov x8, #94 (exit_group)
    asm.put(SVC);
    at
}

fn block(state: &State) -> [u8; BLOCK] {
    let mut block = [0_u8; BLOCK];
    for (reg, value) in state.x.iter().enumerate() {
        block[8 * reg..8 * reg + 8].copy_from_slice(&value.to_le_bytes());
    }
    block[NZCV_AT as usize..NZCV_AT as usize + 8].copy_from_slice(&(u64::from(state.nzcv) << 28).to_le_bytes());
    for (reg, value) in state.v.iter().enumerate() {
        let at = V_AT as usize + 16 * reg;
        block[at..at + 16].copy_from_slice(&value.to_le_bytes());
    }
    block[WINDOW_OFF as usize..].copy_from_slice(&state.memory);
    block
}

/// The state in a block the program wrote. The program's own registers are as in `start`.
pub fn state_of(block: &[u8], start: &State) -> State {
    let mut state = start.clone();
    let word = |at: usize| u64::from_le_bytes(block[at..at + 8].try_into().unwrap_or_default());
    for reg in test_registers() {
        state.x[reg as usize] = word(8 * reg as usize);
    }
    state.nzcv = (word(NZCV_AT as usize) >> 28) as u8;
    for (reg, slot) in state.v.iter_mut().enumerate() {
        let at = V_AT as usize + 16 * reg;
        *slot = u128::from_le_bytes(block[at..at + 16].try_into().unwrap_or_default());
    }
    state.memory.copy_from_slice(&block[WINDOW_OFF as usize..]);
    state
}

fn segment(elf: &mut Vec<u8>, flags: u32, offset: u64, vaddr: u64, file_size: u64, mem_size: u64) {
    elf.extend(1_u32.to_le_bytes()); // PT_LOAD
    elf.extend(flags.to_le_bytes());
    for value in [offset, vaddr, vaddr, file_size, mem_size, ALIGN] {
        elf.extend(value.to_le_bytes());
    }
}

/// A function for each of `tests`, and the functions that call [`CHUNK`] of them each, which
/// are returned. They run on the blocks from x16 on.
fn chunks(asm: &mut Asm, tests: &[(State, Vec<u32>)]) -> Vec<u64> {
    let (load, save) = (load(asm), save(asm));
    let mut functions = Vec::new();
    for (_, words) in tests {
        functions.push(asm.here());
        asm.put(0xaa1e_03f2); // mov x18, x30
        asm.call(load);
        asm.words.extend(words);
        asm.call(save);
        asm.put(0xd65f_0240); // ret x18
    }
    let mut chunks = Vec::new();
    for chunk in functions.chunks(CHUNK) {
        chunks.push(asm.here());
        asm.put(0xaa1e_03fd); // mov x29, x30
        for function in chunk {
            asm.call(*function);
        }
        asm.put(0xd65f_03a0); // ret x29
    }
    chunks
}

/// The blocks `tests` start from, one after another.
fn blocks(tests: &[(State, Vec<u32>)]) -> Vec<u8> {
    tests.iter().flat_map(|(state, _)| block(state)).collect()
}

/// The same tests as code a program generates: words that run at any address, the offset
/// among them of a function that runs every test on the blocks its argument points to, and
/// those blocks as the tests start from them. The caller maps the page of test memory.
pub fn generated(tests: &[(State, Vec<u32>)]) -> (Vec<u32>, u64, Vec<u8>) {
    let mut asm = Asm { words: Vec::new() };
    let chunks = chunks(&mut asm, tests);
    let entry = asm.here() - CODE_ADDR;
    asm.put(0xa9bf_7bfd); // stp x29, x30, [sp, #-16]!
    asm.put(0xaa00_03f0); // mov x16, x0
    asm.constant(17, 1 << 25);
    asm.put(0xd51b_4400 | 17); // msr fpcr, x17
    for chunk in chunks {
        asm.call(chunk);
    }
    asm.put(0xa8c1_7bfd); // ldp x29, x30, [sp], #16
    asm.put(RET);
    (asm.words, entry, blocks(tests))
}

/// The executable for `tests`: each the state it starts from and its words.
pub fn executable(tests: &[(State, Vec<u32>)]) -> Vec<u8> {
    let mut asm = Asm { words: Vec::new() };
    let chunks = chunks(&mut asm, tests);
    let emit = emit(&mut asm);

    let entry = asm.here();
    // Default NaN and round to nearest, the floating-point model of the vectors.
    asm.constant(17, 1 << 25);
    asm.put(0xd51b_4400 | 17); // msr fpcr, x17
    // The page of test memory is far above the program, where only a mapping can put it.
    asm.constant(0, PAGE_ADDR & !(ALIGN - 1));
    asm.constant(1, ALIGN);
    asm.put(0xd280_0062); // mov x2, #3 (PROT_READ | PROT_WRITE)
    asm.put(0xd280_0643); // mov x3, #0x32 (MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS)
    asm.put(0x9280_0004); // mov x4, #-1
    asm.put(0xd280_0005); // mov x5, #0
    asm.put(0xd280_1bc8); // mov x8, #222 (mmap)
    asm.put(SVC);
    asm.constant(16, DATA_ADDR);
    for chunk in chunks {
        asm.call(chunk);
    }
    let data_len = (tests.len() * BLOCK) as u64;
    for (addr, len) in [(DATA_ADDR, data_len), (PAGE_ADDR, PAGE as u64)] {
        asm.constant(19, addr);
        asm.constant(20, len);
        asm.call(emit);
    }
    asm.put(0xd280_0000); // mov x0, #0
    asm.put(0xd280_0bc8); // mov x8, #94 (exit_group)
    asm.put(SVC);

    let code_len = 4 * asm.words.len() as u64;
    let data_offset = (ALIGN + code_len).next_multiple_of(ALIGN);
    let mut elf = b"\x7fELF\x02\x01\x01".to_vec();
    elf.resize(16, 0);
    elf.extend(2_u16.to_le_bytes()); // ET_EXEC
    elf.extend(183_u16.to_le_bytes()); // EM_AARCH64
    elf.extend(1_u32.to_le_bytes());
    elf.extend(entry.to_le_bytes());
    elf.extend(64_u64.to_le_bytes()); // e_phoff
    elf.extend(0_u64.to_le_bytes()); // no section headers
    elf.extend(0_u32.to_le_bytes());
    for value in [64_u16, 56, 2, 0, 0, 0] {
        elf.extend(value.to_le_bytes());
    }
    segment(&mut elf, 5, ALIGN, CODE_ADDR, code_len, code_len);
    segment(&mut elf, 6, data_offset, DATA_ADDR, data_len, data_len);
    elf.resize(ALIGN as usize, 0);
    elf.extend(asm.words.iter().flat_map(|word| word.to_le_bytes()));
    elf.resize(data_offset as usize, 0);
    elf.extend(blocks(tests));
    elf
}
