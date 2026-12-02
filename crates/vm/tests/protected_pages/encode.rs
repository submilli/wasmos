//! A small encoder for the modules of the protected-page tests: each imports the test memory
//! as memory 0 and exports every function by name.

use super::PAGES;

pub(crate) fn uleb(out: &mut Vec<u8>, mut val: u64) {
    loop {
        let byte = u8::try_from(val & 0x7f).unwrap_or(0);
        val >>= 7;
        out.push(if val == 0 { byte } else { byte | 0x80 });
        if val == 0 {
            return;
        }
    }
}

pub(crate) fn sleb(out: &mut Vec<u8>, mut val: i64) {
    loop {
        let byte = u8::try_from(val & 0x7f).unwrap_or(0);
        val >>= 7;
        let done = (val == 0 && byte & 0x40 == 0) || (val == -1 && byte & 0x40 != 0);
        out.push(if done { byte } else { byte | 0x80 });
        if done {
            return;
        }
    }
}

/// `i64.const val`
pub(crate) fn i64c(val: u64) -> Vec<u8> {
    let mut out = vec![0x42];
    sleb(&mut out, val.cast_signed());
    out
}

/// `i32.const val`
pub(crate) fn i32c(val: u32) -> Vec<u8> {
    let mut out = vec![0x41];
    sleb(&mut out, i64::from(val.cast_signed()));
    out
}

/// `local.get n`
pub(crate) const fn local(n: u8) -> [u8; 2] {
    [0x20, n]
}

pub(crate) fn section(wasm: &mut Vec<u8>, id: u8, body: &[u8]) {
    wasm.push(id);
    uleb(wasm, body.len() as u64);
    wasm.extend_from_slice(body);
}

pub(crate) fn vector(items: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    uleb(&mut out, items.len() as u64);
    for item in items {
        out.extend_from_slice(item);
    }
    out
}

/// Function types every test module starts with.
pub(crate) const T_ADDR: u8 = 0; // (i64)
pub(crate) const T_2: u8 = 1; // (i64 i64)
pub(crate) const T_3: u8 = 2; // (i64 i64 i64)
pub(crate) const T_PEEK: u8 = 3; // (i64) -> i64
pub(crate) const T_GET: u8 = 4; // () -> i64

/// A module that imports the test memory as memory 0 and exports every function by name.
#[derive(Default)]
pub(crate) struct TestModule {
    /// Types after the five `T_*` ones, already encoded.
    pub(crate) extra_types: Vec<Vec<u8>>,
    /// A second memory of one page, defined by the module.
    pub(crate) own_memory: bool,
    /// `(type, name, local declarations, body without its `end`)`
    pub(crate) funcs: Vec<(u8, String, Vec<u8>, Vec<u8>)>,
    pub(crate) passive_data: Vec<Vec<u8>>,
    /// `(offset, bytes)` of active segments in memory 0.
    pub(crate) active_data: Vec<(u64, Vec<u8>)>,
}

impl TestModule {
    pub(crate) fn func(&mut self, ty: u8, name: impl Into<String>, body: Vec<u8>) {
        self.funcs.push((ty, name.into(), vec![0x00], body));
    }

    /// `peek(addr) -> i64.load`, `poke(addr, value)` and `poke8(addr, value)`.
    pub(crate) fn with_peek_and_poke(mut self) -> Self {
        self.func(T_PEEK, "peek", [&local(0)[..], &[0x29, 0, 0]].concat());
        self.func(T_2, "poke", [&local(0)[..], &local(1), &[0x37, 0, 0]].concat());
        self.func(T_2, "poke8", [&local(0)[..], &local(1), &[0x3c, 0, 0]].concat());
        self
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut wasm = b"\0asm\x01\0\0\0".to_vec();
        let mut types: Vec<Vec<u8>> = vec![
            vec![0x60, 1, 0x7e, 0],
            vec![0x60, 2, 0x7e, 0x7e, 0],
            vec![0x60, 3, 0x7e, 0x7e, 0x7e, 0],
            vec![0x60, 1, 0x7e, 1, 0x7e],
            vec![0x60, 0, 1, 0x7e],
        ];
        types.extend(self.extra_types.iter().cloned());
        section(&mut wasm, 1, &vector(&types));

        let mut import = vec![3];
        import.extend_from_slice(b"env");
        import.push(6);
        import.extend_from_slice(b"memory");
        import.extend_from_slice(&[0x02, 0x04]);
        uleb(&mut import, PAGES);
        section(&mut wasm, 2, &vector(&[import]));

        let type_indices: Vec<Vec<u8>> = self.funcs.iter().map(|f| vec![f.0]).collect();
        section(&mut wasm, 3, &vector(&type_indices));
        if self.own_memory {
            section(&mut wasm, 5, &vector(&[vec![0x04, 1]]));
        }

        let exports: Vec<Vec<u8>> = (0_u64..)
            .zip(&self.funcs)
            .map(|(index, (_, name, _, _))| {
                let mut export = Vec::new();
                uleb(&mut export, name.len() as u64);
                export.extend_from_slice(name.as_bytes());
                export.push(0x00);
                uleb(&mut export, index);
                export
            })
            .collect();
        section(&mut wasm, 7, &vector(&exports));

        let segments = self.passive_data.len() + self.active_data.len();
        let mut data_count = Vec::new();
        uleb(&mut data_count, segments as u64);
        section(&mut wasm, 12, &data_count);

        let bodies: Vec<Vec<u8>> = self
            .funcs
            .iter()
            .map(|(_, _, locals, body)| {
                let mut out = Vec::new();
                uleb(&mut out, (locals.len() + body.len() + 1) as u64);
                out.extend_from_slice(locals);
                out.extend_from_slice(body);
                out.push(0x0b);
                out
            })
            .collect();
        section(&mut wasm, 10, &vector(&bodies));

        let mut data: Vec<Vec<u8>> = Vec::new();
        for bytes in &self.passive_data {
            let mut segment = vec![0x01];
            uleb(&mut segment, bytes.len() as u64);
            segment.extend_from_slice(bytes);
            data.push(segment);
        }
        for (offset, bytes) in &self.active_data {
            let mut segment = vec![0x00];
            segment.extend_from_slice(&i64c(*offset));
            segment.push(0x0b);
            uleb(&mut segment, bytes.len() as u64);
            segment.extend_from_slice(bytes);
            data.push(segment);
        }
        if segments > 0 {
            section(&mut wasm, 11, &vector(&data));
        }
        wasm
    }
}
