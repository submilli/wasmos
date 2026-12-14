//! The vector file format (`tests/native/README.md`).

/// A general register a test sets before it runs.
pub enum Override {
    Value(u64),
    /// The eight bytes of the seeded window at this offset.
    Memory(u8),
}

/// One test and what the processor did with it.
pub struct Vector {
    /// Its place in the file; its seed is the file's base seed plus this.
    pub index: u32,
    pub words: Vec<u32>,
    /// The processor refused the words as undefined; nothing else is recorded.
    pub refused: bool,
    pub overrides: Vec<(u8, Override)>,
    /// Vector registers the test sets before it runs.
    pub v_overrides: Vec<(u8, u128)>,
    /// General registers that changed, with their new values.
    pub x: Vec<(u8, u64)>,
    /// The new flags, if they changed.
    pub nzcv: Option<u8>,
    pub v: Vec<(u8, u128)>,
    /// Runs of changed bytes: offset in the window, new bytes.
    pub memory: Vec<(u8, Vec<u8>)>,
}

pub struct VectorFile {
    pub base_seed: u64,
    /// The tests that have a result; skipped records are left out.
    pub vectors: Vec<Vector>,
}

const X_LEN: [usize; 7] = [0, 1, 2, 3, 4, 5, 8];
const V_LEN: [usize; 5] = [0, 2, 4, 8, 16];

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn take(&mut self, len: usize) -> &[u8] {
        let part = self.bytes.get(self.at..self.at + len).unwrap_or_else(|| panic!("vector file ends at {}", self.at));
        self.at += len;
        part
    }

    fn byte(&mut self) -> u8 {
        self.take(1)[0]
    }

    /// `len` little-endian bytes, zero-extended.
    fn value(&mut self, len: usize) -> u128 {
        let mut bytes = [0_u8; 16];
        bytes[..len].copy_from_slice(self.take(len));
        u128::from_le_bytes(bytes)
    }
}

pub fn parse(bytes: &[u8]) -> VectorFile {
    let mut reader = Reader { bytes, at: 0 };
    assert_eq!(reader.take(4), b"A64V", "not a vector file");
    assert_eq!(reader.value(4), 1, "unknown vector file version");
    let base_seed = reader.value(8) as u64;
    let count = reader.value(4) as u32;
    let mut vectors = Vec::new();
    for index in 0..count {
        let header = reader.byte();
        if header == 0x80 {
            continue;
        }
        let words = (0..=(header & 3)).map(|_| reader.value(4) as u32).collect();
        let mut vector = Vector {
            index,
            words,
            refused: header & 0xc0 == 0xc0,
            overrides: Vec::new(),
            v_overrides: Vec::new(),
            x: Vec::new(),
            nzcv: None,
            v: Vec::new(),
            memory: Vec::new(),
        };
        if vector.refused {
            vectors.push(vector);
            continue;
        }
        if header & 0x04 != 0 {
            let counts = reader.byte();
            for _ in 0..counts & 0x7f {
                let tag = reader.byte();
                let value = match tag >> 5 {
                    7 => Override::Memory(reader.byte()),
                    code => Override::Value(reader.value(X_LEN[usize::from(code)]) as u64),
                };
                vector.overrides.push((tag & 31, value));
            }
            if counts & 0x80 != 0 {
                for _ in 0..reader.byte() {
                    let tag = reader.byte();
                    vector.v_overrides.push((tag & 31, reader.value(V_LEN[usize::from(tag >> 5)])));
                }
            }
        }
        if header & 0x08 != 0 {
            for _ in 0..reader.byte() {
                let tag = reader.byte();
                vector.x.push((tag & 31, reader.value(X_LEN[usize::from(tag >> 5)]) as u64));
            }
        }
        if header & 0x10 != 0 {
            vector.nzcv = Some(reader.byte());
        }
        if header & 0x20 != 0 {
            for _ in 0..reader.byte() {
                let tag = reader.byte();
                vector.v.push((tag & 31, reader.value(V_LEN[usize::from(tag >> 5)])));
            }
        }
        if header & 0x40 != 0 {
            for _ in 0..reader.byte() {
                let offset = reader.byte();
                let len = usize::from(reader.byte()) + 1;
                vector.memory.push((offset, reader.take(len).to_vec()));
            }
        }
        vectors.push(vector);
    }
    assert_eq!(reader.at, bytes.len(), "bytes after the last record");
    VectorFile { base_seed, vectors }
}
