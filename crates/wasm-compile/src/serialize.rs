//! An [`Artifact`] as bytes, but for its text (`docs/wasm-engine.md` §5.4).
//!
//! The text is kept apart so that whoever stores an artifact can put it where it can be
//! mapped. The format is this build's own: what reads it checks a fingerprint first
//! ([`crate::Compiler::fingerprint`]), so there is one version and no other to be read.
//! The bytes are still read as untrusted in form: a length is checked against what is
//! left before anything is allocated for it, and what cannot be read is an error.

use crate::artifact::{
    Artifact, Code, Handler, Libcall, LibcallSite, Location, Redirect, TrapSite,
};
use crate::error::CompileError;
use crate::layout::InstanceLayout;
use crate::module::{
    ConstExpr, ConstOp, DataKind, DataSegment, ElementItems, ElementKind, ElementSegment, Export,
    Extensions, ExternKind, Import, ImportKind, ModuleDesc,
};
use crate::trap::TrapCode;
use crate::types::{AddrType, FuncType, GlobalType, Limits, MemoryType, RefType, TableType, ValType};

mod trampolines;

const BROKEN: CompileError = CompileError::Internal("a stored artifact that cannot be read");

#[derive(Default)]
struct Writer(Vec<u8>);

impl Writer {
    fn u8(&mut self, value: u8) {
        self.0.push(value);
    }
    fn u32(&mut self, value: u32) {
        self.0.extend_from_slice(&value.to_le_bytes());
    }
    fn u64(&mut self, value: u64) {
        self.0.extend_from_slice(&value.to_le_bytes());
    }
    fn bytes(&mut self, bytes: &[u8]) {
        self.u64(bytes.len() as u64);
        self.0.extend_from_slice(bytes);
    }
    fn list<T>(&mut self, items: &[T], mut each: impl FnMut(&mut Self, &T)) {
        self.u64(items.len() as u64);
        items.iter().for_each(|item| each(self, item));
    }
    fn u32s(&mut self, items: &[u32]) {
        self.list(items, |w, item| w.u32(*item));
    }
    fn option(&mut self, value: Option<u64>) {
        self.u8(u8::from(value.is_some()));
        self.u64(value.unwrap_or(0));
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], CompileError> {
        let (head, rest) = self.0.split_at_checked(len).ok_or(BROKEN)?;
        self.0 = rest;
        Ok(head)
    }
    fn u8(&mut self) -> Result<u8, CompileError> {
        self.take(1)?.first().copied().ok_or(BROKEN)
    }
    fn u32(&mut self) -> Result<u32, CompileError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().map_err(|_| BROKEN)?))
    }
    fn u64(&mut self) -> Result<u64, CompileError> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().map_err(|_| BROKEN)?))
    }
    fn bytes(&mut self) -> Result<&'a [u8], CompileError> {
        let len = usize::try_from(self.u64()?).map_err(|_| BROKEN)?;
        self.take(len)
    }
    fn string(&mut self) -> Result<String, CompileError> {
        String::from_utf8(self.bytes()?.to_vec()).map_err(|_| BROKEN)
    }
    /// A list whose every item takes at least one byte, so its length is bounded by what
    /// is left to read.
    fn list<T>(
        &mut self,
        mut each: impl FnMut(&mut Self) -> Result<T, CompileError>,
    ) -> Result<Vec<T>, CompileError> {
        let len = usize::try_from(self.u64()?).map_err(|_| BROKEN)?;
        if len > self.0.len() {
            return Err(BROKEN);
        }
        (0..len).map(|_| each(self)).collect()
    }
    fn u32s(&mut self) -> Result<Vec<u32>, CompileError> {
        self.records(|record: &[u8; 4]| Ok(u32::from_le_bytes(*record)))
    }
    /// A list of items of `N` bytes each, taken in one piece: a module has hundreds of
    /// thousands of such records, and they are read at every load.
    fn records<const N: usize, T>(
        &mut self,
        each: impl Fn(&[u8; N]) -> Result<T, CompileError>,
    ) -> Result<Vec<T>, CompileError> {
        let len = usize::try_from(self.u64()?).map_err(|_| BROKEN)?;
        let bytes = self.take(len.checked_mul(N).ok_or(BROKEN)?)?;
        let (records, rest) = bytes.as_chunks::<N>();
        if !rest.is_empty() {
            return Err(BROKEN);
        }
        let mut items = Vec::with_capacity(len);
        for record in records {
            items.push(each(record)?);
        }
        Ok(items)
    }
    fn option(&mut self) -> Result<Option<u64>, CompileError> {
        let (some, value) = (self.u8()?, self.u64()?);
        Ok((some != 0).then_some(value))
    }
}

const VAL_TYPES: [ValType; 8] = [
    ValType::I32,
    ValType::I64,
    ValType::F32,
    ValType::F64,
    ValType::V128,
    ValType::FuncRef,
    ValType::ExternRef,
    ValType::ExnRef,
];
const REF_TYPES: [RefType; 3] = [RefType::FuncRef, RefType::ExternRef, RefType::ExnRef];
const LIBCALLS: [Libcall; 8] = [
    Libcall::CeilF32,
    Libcall::CeilF64,
    Libcall::FloorF32,
    Libcall::FloorF64,
    Libcall::TruncF32,
    Libcall::TruncF64,
    Libcall::NearestF32,
    Libcall::NearestF64,
];

/// The place of `item` in a table of the values of its type.
fn tag<T: PartialEq>(table: &[T], item: &T) -> u8 {
    let at = table.iter().position(|entry| entry == item).unwrap_or(usize::MAX);
    u8::try_from(at).unwrap_or(u8::MAX)
}

fn untag<T: Copy>(table: &[T], tag: u8) -> Result<T, CompileError> {
    table.get(usize::from(tag)).copied().ok_or(BROKEN)
}

fn ref_type(ty: RefType) -> u8 {
    tag(&REF_TYPES, &ty)
}

fn read_ref_type(r: &mut Reader<'_>) -> Result<RefType, CompileError> {
    untag(&REF_TYPES, r.u8()?)
}

fn limits(w: &mut Writer, limits: &Limits, addr: AddrType) {
    w.u64(limits.min);
    w.option(limits.max);
    w.u8(u8::from(addr == AddrType::I64));
}

fn read_limits(r: &mut Reader<'_>) -> Result<(Limits, AddrType), CompileError> {
    let limits = Limits { min: r.u64()?, max: r.option()? };
    Ok((limits, if r.u8()? == 0 { AddrType::I32 } else { AddrType::I64 }))
}

fn table(w: &mut Writer, ty: &TableType) {
    w.u8(ref_type(ty.element));
    limits(w, &ty.limits, ty.addr);
}

fn read_table(r: &mut Reader<'_>) -> Result<TableType, CompileError> {
    let element = read_ref_type(r)?;
    let (limits, addr) = read_limits(r)?;
    Ok(TableType { element, limits, addr })
}

fn read_memory(r: &mut Reader<'_>) -> Result<MemoryType, CompileError> {
    let (limits, addr) = read_limits(r)?;
    Ok(MemoryType { limits, addr })
}

fn global(w: &mut Writer, ty: &GlobalType) {
    w.u8(tag(&VAL_TYPES, &ty.content));
    w.u8(u8::from(ty.mutable));
}

fn read_global(r: &mut Reader<'_>) -> Result<GlobalType, CompileError> {
    Ok(GlobalType { content: untag(&VAL_TYPES, r.u8()?)?, mutable: r.u8()? != 0 })
}

fn expr(w: &mut Writer, expr: &ConstExpr) {
    w.list(&expr.ops, |w, op| {
        let (code, low, high): (u8, u64, u64) = match *op {
            ConstOp::I32Const(v) => (0, u64::from(v.cast_unsigned()), 0),
            ConstOp::I64Const(v) => (1, v.cast_unsigned(), 0),
            ConstOp::F32Const(v) => (2, u64::from(v), 0),
            ConstOp::F64Const(v) => (3, v, 0),
            ConstOp::V128Const(v) => (4, v as u64, (v >> 64) as u64),
            ConstOp::GlobalGet(v) => (5, u64::from(v), 0),
            ConstOp::RefNull(ty) => (6, u64::from(ref_type(ty)), 0),
            ConstOp::RefFunc(v) => (7, u64::from(v), 0),
            ConstOp::I32Add => (8, 0, 0),
            ConstOp::I32Sub => (9, 0, 0),
            ConstOp::I32Mul => (10, 0, 0),
            ConstOp::I64Add => (11, 0, 0),
            ConstOp::I64Sub => (12, 0, 0),
            ConstOp::I64Mul => (13, 0, 0),
        };
        w.u8(code);
        w.u64(low);
        w.u64(high);
    });
}

fn read_expr(r: &mut Reader<'_>) -> Result<ConstExpr, CompileError> {
    let ops = r.list(|r| {
        let (code, low, high) = (r.u8()?, r.u64()?, r.u64()?);
        let low32 = u32::try_from(low).map_err(|_| BROKEN);
        Ok(match code {
            0 => ConstOp::I32Const(low32?.cast_signed()),
            1 => ConstOp::I64Const(low.cast_signed()),
            2 => ConstOp::F32Const(low32?),
            3 => ConstOp::F64Const(low),
            4 => ConstOp::V128Const(u128::from(low) | (u128::from(high) << 64)),
            5 => ConstOp::GlobalGet(low32?),
            6 => ConstOp::RefNull(untag(&REF_TYPES, u8::try_from(low).map_err(|_| BROKEN)?)?),
            7 => ConstOp::RefFunc(low32?),
            8 => ConstOp::I32Add,
            9 => ConstOp::I32Sub,
            10 => ConstOp::I32Mul,
            11 => ConstOp::I64Add,
            12 => ConstOp::I64Sub,
            13 => ConstOp::I64Mul,
            _ => return Err(BROKEN),
        })
    })?;
    Ok(ConstExpr { ops })
}

const KINDS: [ExternKind; 5] =
    [ExternKind::Func, ExternKind::Table, ExternKind::Memory, ExternKind::Global, ExternKind::Tag];

fn desc(w: &mut Writer, desc: &ModuleDesc) {
    w.list(&desc.types, |w, ty| {
        w.list(ty.params(), |w, ty| w.u8(tag(&VAL_TYPES, ty)));
        w.list(ty.results(), |w, ty| w.u8(tag(&VAL_TYPES, ty)));
    });
    w.list(&desc.imports, |w, import| {
        w.bytes(import.module.as_bytes());
        w.bytes(import.name.as_bytes());
        match &import.kind {
            ImportKind::Func(ty) => {
                w.u8(0);
                w.u32(*ty);
            }
            ImportKind::Table(ty) => {
                w.u8(1);
                table(w, ty);
            }
            ImportKind::Memory(ty) => {
                w.u8(2);
                limits(w, &ty.limits, ty.addr);
            }
            ImportKind::Global(ty) => {
                w.u8(3);
                global(w, ty);
            }
            ImportKind::Tag(ty) => {
                w.u8(4);
                w.u32(*ty);
            }
        }
    });
    w.u32s(&desc.funcs);
    w.list(&desc.tables, table);
    w.list(&desc.memories, |w, ty| limits(w, &ty.limits, ty.addr));
    w.list(&desc.globals, global);
    w.list(&desc.global_inits, expr);
    w.list(&desc.exports, |w, export| {
        w.bytes(export.name.as_bytes());
        w.u8(tag(&KINDS, &export.kind));
        w.u32(export.index);
    });
    w.option(desc.start.map(u64::from));
    w.list(&desc.elements, |w, segment| {
        match &segment.kind {
            ElementKind::Active { table, offset } => {
                w.u8(0);
                w.u32(*table);
                expr(w, offset);
            }
            ElementKind::Passive => w.u8(1),
            ElementKind::Declared => w.u8(2),
        }
        w.u8(ref_type(segment.ty));
        match &segment.items {
            ElementItems::Funcs(funcs) => {
                w.u8(0);
                w.u32s(funcs);
            }
            ElementItems::Exprs(exprs) => {
                w.u8(1);
                w.list(exprs, expr);
            }
        }
    });
    w.list(&desc.data, |w, segment| {
        match &segment.kind {
            DataKind::Active { memory, offset } => {
                w.u8(0);
                w.u32(*memory);
                expr(w, offset);
            }
            DataKind::Passive => w.u8(1),
        }
        w.bytes(&segment.bytes);
    });
    let counts =
        [desc.imported_funcs, desc.imported_tables, desc.imported_memories, desc.imported_globals];
    counts.into_iter().for_each(|count| w.u32(count));
    w.u32s(&desc.tags);
    w.u32(desc.imported_tags);
    w.u32s(&desc.extensions.thread_globals);
    let run = desc.extensions.thread_run;
    w.option(run.map(|(first, _)| u64::from(first)));
    w.option(run.map(|(_, end)| u64::from(end)));
    let cell = desc.extensions.thread_cell;
    w.option(cell.map(|(global, _)| u64::from(global)));
    w.option(cell.map(|(_, cell)| u64::from(cell)));
    w.option(desc.extensions.poll.map(u64::from));
    w.u32s(&desc.extensions.unpolled);
    w.u32s(&desc.extensions.lazy_tables);
}

fn index(value: Option<u64>) -> Result<Option<u32>, CompileError> {
    value.map(|value| u32::try_from(value).map_err(|_| BROKEN)).transpose()
}

fn read_desc(r: &mut Reader<'_>) -> Result<ModuleDesc, CompileError> {
    let types = r.list(|r| {
        let params = r.list(|r| untag(&VAL_TYPES, r.u8()?))?;
        Ok(FuncType::new(params, r.list(|r| untag(&VAL_TYPES, r.u8()?))?))
    })?;
    let imports = r.list(|r| {
        let (module, name) = (r.string()?, r.string()?);
        let kind = match r.u8()? {
            0 => ImportKind::Func(r.u32()?),
            1 => ImportKind::Table(read_table(r)?),
            2 => ImportKind::Memory(read_memory(r)?),
            3 => ImportKind::Global(read_global(r)?),
            4 => ImportKind::Tag(r.u32()?),
            _ => return Err(BROKEN),
        };
        Ok(Import { module, name, kind })
    })?;
    let funcs = r.u32s()?;
    let tables = r.list(read_table)?;
    let memories = r.list(read_memory)?;
    let globals = r.list(read_global)?;
    let global_inits = r.list(read_expr)?;
    let exports = r.list(|r| {
        Ok(Export { name: r.string()?, kind: untag(&KINDS, r.u8()?)?, index: r.u32()? })
    })?;
    let start = index(r.option()?)?;
    let elements = r.list(|r| {
        let kind = match r.u8()? {
            0 => ElementKind::Active { table: r.u32()?, offset: read_expr(r)? },
            1 => ElementKind::Passive,
            2 => ElementKind::Declared,
            _ => return Err(BROKEN),
        };
        let ty = read_ref_type(r)?;
        let items = match r.u8()? {
            0 => ElementItems::Funcs(r.u32s()?),
            _ => ElementItems::Exprs(r.list(read_expr)?),
        };
        Ok(ElementSegment { kind, ty, items })
    })?;
    let data = r.list(|r| {
        let kind = match r.u8()? {
            0 => DataKind::Active { memory: r.u32()?, offset: read_expr(r)? },
            _ => DataKind::Passive,
        };
        Ok(DataSegment { kind, bytes: r.bytes()?.to_vec() })
    })?;
    let (imported_funcs, imported_tables) = (r.u32()?, r.u32()?);
    let (imported_memories, imported_globals) = (r.u32()?, r.u32()?);
    let (tags, imported_tags) = (r.u32s()?, r.u32()?);
    let thread_globals = r.u32s()?;
    let thread_run = index(r.option()?)?.zip(index(r.option()?)?);
    let thread_cell = index(r.option()?)?.zip(index(r.option()?)?);
    let poll = index(r.option()?)?;
    let (unpolled, lazy_tables) = (r.u32s()?, r.u32s()?);
    let extensions = Extensions { thread_globals, thread_run, thread_cell, poll, unpolled, lazy_tables };
    Ok(ModuleDesc {
        types,
        imports,
        funcs,
        tables,
        memories,
        globals,
        global_inits,
        exports,
        start,
        elements,
        data,
        imported_funcs,
        imported_tables,
        imported_memories,
        imported_globals,
        tags,
        imported_tags,
        extensions,
    })
}

impl Artifact {
    /// Everything of the artifact but its text, as bytes for [`Artifact::decode`].
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        desc(&mut w, &self.desc);
        w.u32s(&self.funcs);
        w.u32(self.code.align);
        w.list(&self.code.traps, |w, trap| {
            w.u32(trap.offset);
            w.u8(tag(&TrapCode::ALL, &trap.code));
        });
        w.list(&self.code.libcalls, |w, site| {
            w.u32(site.offset);
            w.u8(tag(&LIBCALLS, &site.libcall));
        });
        w.list(&self.code.redirects, |w, redirect| {
            w.u32(redirect.from);
            w.u32(redirect.to);
        });
        w.list(&self.code.locations, |w, location| {
            w.u32(location.start);
            w.u32(location.end);
            w.u32(location.loc);
        });
        w.list(&self.code.handlers, |w, site| {
            w.u32(site.ret);
            w.u32(site.frame);
            w.u32(site.handler);
        });
        w.0
    }

    /// An artifact from the bytes of [`Artifact::encode`]. Its text is empty: whoever
    /// stored the text has it.
    pub fn decode(bytes: &[u8]) -> Result<Self, CompileError> {
        let mut r = Reader(bytes);
        let desc = read_desc(&mut r)?;
        // The description indexes the compiler's and the runtime's tables, whoever wrote
        // the bytes.
        desc.validate()?;
        let funcs = r.u32s()?;
        let align = r.u32()?;
        let word = |bytes: [u8; 4]| u32::from_le_bytes(bytes);
        let traps = r.records(|&[a, b, c, d, code]: &[u8; 5]| {
            Ok(TrapSite { offset: word([a, b, c, d]), code: untag(&TrapCode::ALL, code)? })
        })?;
        let libcalls = r.records(|&[a, b, c, d, libcall]: &[u8; 5]| {
            Ok(LibcallSite { offset: word([a, b, c, d]), libcall: untag(&LIBCALLS, libcall)? })
        })?;
        let redirects = r.records(|&[a, b, c, d, e, f, g, h]: &[u8; 8]| {
            Ok(Redirect { from: word([a, b, c, d]), to: word([e, f, g, h]) })
        })?;
        let three = |&[a, b, c, d, e, f, g, h, i, j, k, l]: &[u8; 12]| {
            (word([a, b, c, d]), word([e, f, g, h]), word([i, j, k, l]))
        };
        let locations = r.records(|record| {
            let (start, end, loc) = three(record);
            Ok(Location { start, end, loc })
        })?;
        let handlers = r.records(|record| {
            let (ret, frame, handler) = three(record);
            Ok(Handler { ret, frame, handler })
        })?;
        if !r.0.is_empty() || usize::try_from(desc.defined_funcs()).ok() != Some(funcs.len()) {
            return Err(BROKEN);
        }
        let layout = InstanceLayout::new(&desc)?;
        let text = Vec::new();
        let code = Code { text, traps, libcalls, align, redirects, locations, handlers };
        Ok(Self { desc, layout, code, funcs })
    }
}
