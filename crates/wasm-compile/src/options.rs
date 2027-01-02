//! What an embedder asks of a module that it gives as a Wasm binary, by name
//! (`docs/wasm-engine.md` §2.1).
//!
//! A binary says nothing of a thread or a poll, so the embedder says which of the names in
//! it mean one. [`ModuleOptions::resolve`] turns the names into the indices of
//! [`Extensions`], which is what the compiler reads. A name the module does not have asks
//! for nothing: one set of options serves every module an embedder loads.

use crate::error::CompileError;
use crate::module::{Extensions, ExternKind, ImportKind, ModuleDesc};

/// The extensions of a module, by the names in its binary.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ModuleOptions {
    /// Every mutable global the module defines is thread-scoped.
    pub thread_globals: bool,
    /// The imported globals that are thread-scoped, by module name and name. One the module
    /// imports has to be a mutable global.
    pub thread_imports: Vec<(String, String)>,
    /// Module names whose every mutable global is thread-scoped where the module imports
    /// it: for a namespace of globals whose names the embedder does not know beforehand. An
    /// immutable global imported from one stays an ordinary global.
    pub thread_import_modules: Vec<String>,
    /// The name of the function to call when a poll is asked for at a safepoint: an export
    /// of the module, or the name of a function it imports. It counts only with the type
    /// `[] -> []`.
    pub poll: Option<String>,
    /// The exported functions whose entry runs no poll.
    pub unpolled: Vec<String>,
}

impl ModuleOptions {
    /// The indices these names have in `desc`.
    pub fn resolve(&self, desc: &ModuleDesc) -> Result<Extensions, CompileError> {
        let mut thread_globals = Vec::new();
        let mut global = 0u32;
        for import in &desc.imports {
            let ImportKind::Global(ty) = &import.kind else { continue };
            let named = self
                .thread_imports
                .iter()
                .any(|(module, name)| *module == import.module && *name == import.name);
            if !named && ty.mutable && self.thread_import_modules.contains(&import.module) {
                thread_globals.push(global);
            } else if named {
                if !ty.mutable {
                    return Err(CompileError::Invalid {
                        message: format!(
                            "{}.{} is immutable and cannot be thread-scoped",
                            import.module, import.name
                        ),
                        offset: 0,
                    });
                }
                thread_globals.push(global);
            }
            global = global.saturating_add(1);
        }
        if self.thread_globals {
            let defined = desc.globals.iter().enumerate().skip(usize::try_from(global).unwrap_or(0));
            for (index, ty) in defined {
                if ty.mutable {
                    thread_globals.push(u32::try_from(index).unwrap_or(u32::MAX));
                }
            }
        }

        let export = |name: &str| {
            let found = desc.exports.iter().find(|e| e.kind == ExternKind::Func && e.name == name);
            found.map(|export| export.index)
        };
        let import = |name: &str| {
            let funcs = desc.imports.iter().filter(|i| matches!(i.kind, ImportKind::Func(_)));
            let at = funcs.enumerate().find(|(_, import)| import.name == name)?.0;
            u32::try_from(at).ok()
        };
        let poll = self.poll.as_deref().and_then(|name| export(name).or_else(|| import(name)));
        let poll = poll.filter(|func| {
            desc.func_type(*func).is_some_and(|ty| ty.params().is_empty() && ty.results().is_empty())
        });
        let mut unpolled: Vec<u32> = self.unpolled.iter().filter_map(|name| export(name)).collect();
        unpolled.sort_unstable();
        unpolled.dedup();
        // A table of a Wasm binary is filled as the specification says.
        let lazy_tables = Vec::new();
        Ok(Extensions { thread_globals, thread_run: None, thread_cell: None, poll, unpolled, lazy_tables })
    }
}
