//! Validation of a module that is described by a structure, not by a Wasm binary
//! (`docs/wasm-engine.md` §2.2).
//!
//! The parser's modules were validated by `wasmparser`. One an embedder builds was not, and
//! is as little trusted: everything the compiler and the runtime will index with is checked
//! here, by the rules the specification has for a module without its code section, and an
//! error is returned for anything else.

use crate::error::CompileError;
use crate::module::{
    ConstExpr, ConstOp, DataKind, ElementItems, ElementKind, ElementSegment, ExternKind, ImportKind,
    ModuleDesc,
};
use crate::types::{FuncType, GlobalType, Limits, RefType, ValType};

fn invalid(message: impl Into<String>) -> CompileError {
    CompileError::Invalid { message: message.into(), offset: 0 }
}

fn at<T>(items: &[T], index: u32) -> Option<&T> {
    items.get(usize::try_from(index).ok()?)
}

fn limits(what: &str, limits: &Limits, most: u64) -> Result<(), CompileError> {
    if limits.min > most || limits.max.is_some_and(|max| max < limits.min || max > most) {
        return Err(invalid(format!("the limits of a {what} are not valid")));
    }
    Ok(())
}

/// Whether `list` is sorted with no index twice.
fn sorted(list: &[u32]) -> bool {
    list.windows(2).all(|pair| matches!(pair, [a, b] if a < b))
}

impl ModuleDesc {
    fn func_exists(&self, func: u32) -> Result<(), CompileError> {
        self.func_type(func).map(|_| ()).ok_or_else(|| invalid(format!("unknown function {func}")))
    }

    /// The type a constant expression leaves, checked as the specification checks one.
    fn const_type(&self, expr: &ConstExpr) -> Result<ValType, CompileError> {
        let bad = || invalid("a constant expression is not valid");
        let mut stack: Vec<ValType> = Vec::new();
        for op in &expr.ops {
            let pushed = match *op {
                ConstOp::I32Const(_) => ValType::I32,
                ConstOp::I64Const(_) => ValType::I64,
                ConstOp::F32Const(_) => ValType::F32,
                ConstOp::F64Const(_) => ValType::F64,
                ConstOp::V128Const(_) => ValType::V128,
                ConstOp::GlobalGet(global) => {
                    // Only a global that exists before the module's own: an imported one.
                    let ty = at(&self.globals, global).filter(|_| global < self.imported_globals);
                    let ty = ty.ok_or_else(|| invalid(format!("unknown global {global}")))?;
                    if ty.mutable {
                        return Err(invalid("a constant expression reads a mutable global"));
                    }
                    ty.content
                }
                ConstOp::RefNull(ty) => ty.val_type(),
                ConstOp::RefFunc(func) => {
                    self.func_exists(func)?;
                    ValType::FuncRef
                }
                ConstOp::I32Add | ConstOp::I32Sub | ConstOp::I32Mul => {
                    if stack.pop() != Some(ValType::I32) || stack.pop() != Some(ValType::I32) {
                        return Err(bad());
                    }
                    ValType::I32
                }
                ConstOp::I64Add | ConstOp::I64Sub | ConstOp::I64Mul => {
                    if stack.pop() != Some(ValType::I64) || stack.pop() != Some(ValType::I64) {
                        return Err(bad());
                    }
                    ValType::I64
                }
            };
            stack.push(pushed);
        }
        match stack.as_slice() {
            [ty] => Ok(*ty),
            _ => Err(bad()),
        }
    }

    fn expect_const(&self, expr: &ConstExpr, ty: ValType) -> Result<(), CompileError> {
        if self.const_type(expr)? != ty {
            return Err(invalid(format!("a constant expression is not of type {ty}")));
        }
        Ok(())
    }

    /// The imports against the index spaces: each space starts with its imports, in order.
    fn validate_imports(&self) -> Result<(), CompileError> {
        let (mut funcs, mut tables, mut memories, mut globals) = (0u32, 0u32, 0u32, 0u32);
        let mut tags = 0u32;
        let differs = || invalid("an index space does not start with the module's imports");
        for import in &self.imports {
            let counter = match &import.kind {
                ImportKind::Func(ty) => {
                    if at(&self.funcs, funcs) != Some(ty) {
                        return Err(differs());
                    }
                    &mut funcs
                }
                ImportKind::Table(ty) => {
                    if at(&self.tables, tables) != Some(ty) {
                        return Err(differs());
                    }
                    &mut tables
                }
                ImportKind::Memory(ty) => {
                    if at(&self.memories, memories) != Some(ty) {
                        return Err(differs());
                    }
                    &mut memories
                }
                ImportKind::Global(ty) => {
                    if at(&self.globals, globals) != Some(ty) {
                        return Err(differs());
                    }
                    &mut globals
                }
                ImportKind::Tag(ty) => {
                    if at(&self.tags, tags) != Some(ty) {
                        return Err(differs());
                    }
                    &mut tags
                }
            };
            *counter = counter.checked_add(1).ok_or(CompileError::TooLarge("module"))?;
        }
        let counts = (self.imported_funcs, self.imported_tables, self.imported_memories);
        let rest = (self.imported_globals, self.imported_tags);
        if counts != (funcs, tables, memories) || rest != (globals, tags) {
            return Err(invalid("the counts of imports do not match the imports"));
        }
        Ok(())
    }

    fn validate_segments(&self) -> Result<(), CompileError> {
        for segment in &self.elements {
            if let ElementKind::Active { table, offset } = &segment.kind {
                let ty = at(&self.tables, *table)
                    .ok_or_else(|| invalid(format!("unknown table {table}")))?;
                if ty.element != segment.ty {
                    return Err(invalid("an element segment of another type than its table"));
                }
                self.expect_const(offset, ty.addr.val_type())?;
            }
            match &segment.items {
                ElementItems::Funcs(funcs) => {
                    if segment.ty != RefType::FuncRef {
                        return Err(invalid("function indices in a segment that is not funcref"));
                    }
                    funcs.iter().try_for_each(|func| self.func_exists(*func))?;
                }
                ElementItems::Exprs(exprs) => {
                    let ty = segment.ty.val_type();
                    exprs.iter().try_for_each(|expr| self.expect_const(expr, ty))?;
                }
            }
        }
        for segment in &self.data {
            if let DataKind::Active { memory, offset } = &segment.kind {
                let ty = at(&self.memories, *memory)
                    .ok_or_else(|| invalid(format!("unknown memory {memory}")))?;
                self.expect_const(offset, ty.addr.val_type())?;
            }
            if u32::try_from(segment.bytes.len()).is_err() {
                return Err(CompileError::TooLarge("a data segment"));
            }
        }
        Ok(())
    }

    fn validate_extensions(&self) -> Result<(), CompileError> {
        let ext = &self.extensions;
        if !sorted(&ext.thread_globals) || !sorted(&ext.unpolled) || !sorted(&ext.lazy_tables) {
            return Err(invalid("an extension's list of indices is not sorted"));
        }
        for global in &ext.thread_globals {
            let ty: Option<&GlobalType> = at(&self.globals, *global);
            if !ty.is_some_and(|ty| ty.mutable) {
                return Err(invalid(format!("global {global} cannot be thread-scoped")));
            }
        }
        if let Some((first, end)) = ext.thread_run {
            let imported = first < end && end <= self.imported_globals;
            if !imported || !(first..end).all(|global| ext.thread_globals.binary_search(&global).is_ok()) {
                return Err(invalid("a run of thread-scoped globals that are not all imported and thread-scoped"));
            }
        }
        let scoped = |global: &u32| ext.thread_globals.binary_search(global).is_ok();
        if let Some((global, _)) = ext.thread_cell.filter(|(global, _)| !scoped(global)) {
            return Err(invalid(format!("global {global} has a cell and is not thread-scoped")));
        }
        if let Some(poll) = ext.poll {
            let ty = self.func_type(poll).ok_or_else(|| invalid("the poll function is unknown"))?;
            if !ty.params().is_empty() || !ty.results().is_empty() {
                return Err(invalid("the poll function is not of type [] -> []"));
            }
        }
        self.validate_lazy_tables()?;
        ext.unpolled.iter().try_for_each(|func| self.func_exists(*func))
    }

    /// A table that is filled lazily is one nothing reaches but an indirect call of the
    /// module's own code, and what each of its elements will hold is known from the module
    /// alone: so the runtime can apply its segments to an element the first time that
    /// element is called (`docs/wasm-engine.md` §4.4).
    fn validate_lazy_tables(&self) -> Result<(), CompileError> {
        for table in &self.extensions.lazy_tables {
            let ty = at(&self.tables, *table);
            let own = *table >= self.imported_tables && ty.is_some_and(|ty| ty.element == RefType::FuncRef);
            let exported = self.exports.iter().any(|export| export.kind == ExternKind::Table && export.index == *table);
            if !own || exported {
                return Err(invalid(format!("table {table} cannot be filled lazily")));
            }
        }
        let mut constant = 0_usize;
        for (table, first, funcs, _) in self.lazy_segments() {
            let min = at(&self.tables, table).map_or(0, |ty| ty.limits.min);
            if !first.checked_add(funcs.len() as u64).is_some_and(|end| end <= min) {
                return Err(invalid(format!("a segment does not fit table {table}, which is filled lazily")));
            }
            constant = constant.saturating_add(1);
        }
        let for_lazy = |segment: &&ElementSegment| {
            matches!(&segment.kind, ElementKind::Active { table, .. } if self.is_lazy_table(*table))
        };
        if self.elements.iter().filter(for_lazy).count() != constant {
            let why = "a segment for a table that is filled lazily is not a list of functions at a constant offset";
            return Err(invalid(why));
        }
        Ok(())
    }

    /// Where a reference to an exception may not be (`docs/wasm-engine.md` §2.3).
    ///
    /// The engine frees an exception when the function that caught it has returned. That
    /// is right only if no reference to the exception is left by then, so one may be the
    /// type of a local and of a block's parameters and results, which end with the
    /// function, and of nothing that outlives it: not a global, not a table, not a
    /// function's parameters or results, not the values another exception carries. A
    /// module that is valid and has one there is refused with
    /// [`CompileError::ExceptionEscapes`].
    pub fn restriction(&self) -> Result<(), CompileError> {
        let typed = |ty: &u32| at(&self.types, *ty).is_some_and(FuncType::has_exception);
        let place = if self.globals.iter().any(|ty| ty.content.is_exception()) {
            "a global"
        } else if self.tables.iter().any(|ty| ty.element == RefType::ExnRef) {
            "a table"
        } else if self.elements.iter().any(|segment| segment.ty == RefType::ExnRef) {
            "an element segment"
        } else if self.funcs.iter().any(typed) {
            "a function's parameters or results"
        } else if self.tags.iter().any(typed) {
            "a tag's parameters"
        } else {
            return Ok(());
        };
        Err(CompileError::ExceptionEscapes(place))
    }

    /// Checks a description that did not come from the parser: every index names
    /// something, every index space starts with the imports, every constant expression has
    /// the type its place wants, the extensions name what they may, and no reference to
    /// an exception is where it could outlive its function.
    pub fn validate(&self) -> Result<(), CompileError> {
        let lens = [self.types.len(), self.funcs.len(), self.tables.len(), self.globals.len()];
        for len in lens.into_iter().chain([self.tags.len()]) {
            u32::try_from(len).map_err(|_| CompileError::TooLarge("module"))?;
        }
        self.validate_imports()?;
        for ty in &self.funcs {
            at(&self.types, *ty).ok_or_else(|| invalid(format!("unknown type {ty}")))?;
        }
        for ty in &self.tags {
            let ty = at(&self.types, *ty).ok_or_else(|| invalid(format!("unknown type {ty}")))?;
            if !ty.results().is_empty() {
                return Err(invalid("a tag whose type has results"));
            }
        }
        for ty in &self.tables {
            limits("table", &ty.limits, ty.max_elements())?;
        }
        // One memory: more is the multi-memory proposal, which the engine does not have.
        if self.memories.len() > 1 {
            return Err(invalid("multiple memories"));
        }
        for ty in &self.memories {
            limits("memory", &ty.limits, ty.max_pages())?;
        }
        let defined = self.globals.get(usize::try_from(self.imported_globals).unwrap_or(0)..);
        let defined = defined.ok_or_else(|| invalid("more imported globals than globals"))?;
        if defined.len() != self.global_inits.len() {
            return Err(invalid("a global without an initializer, or one without a global"));
        }
        for (ty, init) in defined.iter().zip(&self.global_inits) {
            self.expect_const(init, ty.content)?;
        }
        let mut names: Vec<&str> = self.exports.iter().map(|export| export.name.as_str()).collect();
        names.sort_unstable();
        if names.windows(2).any(|pair| matches!(pair, [a, b] if a == b)) {
            return Err(invalid("duplicate export name"));
        }
        for export in &self.exports {
            let exists = match export.kind {
                ExternKind::Func => self.func_type(export.index).is_some(),
                ExternKind::Table => at(&self.tables, export.index).is_some(),
                ExternKind::Memory => at(&self.memories, export.index).is_some(),
                ExternKind::Global => at(&self.globals, export.index).is_some(),
                ExternKind::Tag => at(&self.tags, export.index).is_some(),
            };
            if !exists {
                return Err(invalid(format!("the export {} names nothing", export.name)));
            }
        }
        if let Some(start) = self.start {
            let ty = self.func_type(start).ok_or_else(|| invalid("unknown start function"))?;
            if !ty.params().is_empty() || !ty.results().is_empty() {
                return Err(invalid("the start function is not of type [] -> []"));
            }
        }
        self.validate_segments()?;
        self.validate_extensions()?;
        self.restriction()
    }
}
