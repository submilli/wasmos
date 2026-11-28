//! WebAssembly dynamic linker (`dylink.0`) metadata parser and runtime loader helpers.
//!
//! Supports `-pie` position-independent executables, `libc.so`, `DT_NEEDED` shared
//! libraries, runtime `dlopen`/`dlsym`/`dlclose`/`dladdr`, per-thread DSO TLS blocks,
//! shared Wasm exception tags (`__c_longjmp`), and deterministic `fork()` cloning
//! inside our `1 OS = 1 vCPU = 1 wasmtime::Store` architecture.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use wasmos_abi::Errno;
use wasmtime::{Func, Global, Instance, Module, Table, Tag, TypedFunc};

use crate::vfs::{normalize_lexical, ProcView, Vfs};

pub use wasmos_abi::linux::{
    DYLINK0_SECTION_NAME, RTLD_DEFAULT_HANDLE, RTLD_GLOBAL, RTLD_LAZY, RTLD_NEXT_HANDLE,
    RTLD_NODELETE, RTLD_NOLOAD, RTLD_NOW, WASM_SYM_BINDING_WEAK, WASM_SYM_TLS, WASM_SYM_UNDEFINED,
};
const NAME_SECTION_NAME: &[u8] = b"name";

const WASM_DYLINK_MEM_INFO: u8 = 1;
const WASM_DYLINK_NEEDED: u8 = 2;
const WASM_DYLINK_EXPORT_INFO: u8 = 3;
const WASM_DYLINK_IMPORT_INFO: u8 = 4;
const WASM_DYLINK_RUNTIME_PATH: u8 = 5;

/// Parsed WebAssembly `dylink.0` custom section metadata.
#[derive(Clone, Debug, Default)]
pub struct DylinkMetadata {
    pub mem_size: u64,
    pub mem_align_p2: u32,
    pub table_size: u64,
    pub table_align_p2: u32,
    pub needed: Vec<String>,
    pub export_flags: BTreeMap<String, u32>,
    pub import_flags: BTreeMap<(String, String), u32>,
    pub rpaths: Vec<String>,
}

impl DylinkMetadata {
    #[must_use]
    pub fn mem_align_bytes(&self) -> u64 {
        let shift = self.mem_align_p2.min(20);
        1_u64.checked_shl(shift).unwrap_or(16).max(16)
    }

    #[must_use]
    pub fn is_weak_export(&self, name: &str) -> bool {
        self.export_flags
            .get(name)
            .is_some_and(|&f| (f & WASM_SYM_BINDING_WEAK) != 0)
    }

    #[must_use]
    pub fn is_tls_export(&self, name: &str) -> bool {
        self.export_flags
            .get(name)
            .is_some_and(|&f| (f & WASM_SYM_TLS) != 0)
    }

    #[must_use]
    pub fn is_weak_import(&self, module: &str, name: &str) -> bool {
        let check = |m: &str| {
            self.import_flags
                .get(&(m.to_string(), name.to_string()))
                .is_some_and(|&f| (f & WASM_SYM_BINDING_WEAK) != 0)
        };
        // Note: `wasm-ld` records `WASM_DYLINK_IMPORT_INFO` flags under module `"env"`
        // even when address-taken weak symbols are imported via `"GOT.mem"` or `"GOT.func"`.
        check(module) || ((module == "GOT.mem" || module == "GOT.func") && check("env"))
    }
}

/// Request queued by `SYS_dlopen` when loading a new shared object requires async instantiation.
#[derive(Clone, Debug)]
pub struct DlopenRequest {
    pub path: Option<String>,
    pub flags: i32,
    pub ctors_buf: u64,
    pub ctors_cap: u64,
    pub err_buf: u64,
    pub err_cap: u64,
}

/// A single instantiated PIC module (`-pie` main executable or `-shared` `.so` library)
/// inside a dynamic process's shared address space.
pub struct LoadedDso {
    pub handle: u64,
    pub path: String,
    pub soname: String,
    pub wasm_bytes: Arc<[u8]>,
    pub module: Module,
    pub dylink: DylinkMetadata,
    pub instance: Instance,
    pub mem_base: u64,
    pub mem_size: u64,
    pub table_base: u64,
    pub table_size: u64,
    pub global_scope: bool,
    pub ctors_ran: bool,
    pub ctor_slot: Option<u64>,
    pub deps: Vec<usize>,
    pub tls_base: Option<Global>,
    pub tls_size: u64,
    pub tls_align: u64,
    pub init_tls_fn: Option<TypedFunc<i64, ()>>,
    pub apply_global_tls_relocs_fn: Option<TypedFunc<(), ()>>,
    pub exported_funcs: BTreeMap<String, (Func, bool)>,
    pub exported_data: BTreeMap<String, (u64, bool, bool)>,
    pub func_slots: BTreeMap<String, u64>,
}

/// Per-process dynamic linker state for `dylink.0` (`-pie` + `.so`) processes.
pub struct DynamicProcessState {
    pub stack_pointer: Global,
    pub kernel_block_ptr: Global,
    pub indirect_table: Table,
    pub tags: BTreeMap<String, Tag>,
    pub modules: Vec<LoadedDso>,
    pub global_order: Vec<usize>,
    pub next_handle: u64,
    pub ld_library_path: String,
    pub exe_dir: String,
    pub got_mem: BTreeMap<String, Global>,
    pub got_func: BTreeMap<String, Global>,
    pub tls_got_relocs: Vec<(String, Global, usize, u64)>,
    pub dladdr_strings: BTreeMap<String, u64>,
    pub extra_table_slots: Vec<(u64, usize, String)>,
}

impl DynamicProcessState {
    /// Finds an already-loaded DSO matching either canonical `path` or `soname`.
    #[must_use]
    pub fn find_loaded(&self, path: &str, soname: &str) -> Option<usize> {
        self.modules
            .iter()
            .position(|m| m.path == path || (!soname.is_empty() && m.soname == soname))
    }

    /// Finds the loaded DSO index for a `dlopen` handle (`1..`).
    #[must_use]
    pub fn find_by_handle(&self, handle: u64) -> Option<usize> {
        self.modules.iter().position(|m| m.handle == handle)
    }

    /// Returns the index of `libc.so` (or whichever loaded DSO exports `__submilli_thread_start`).
    #[must_use]
    pub fn find_thread_entry_dso(&self) -> Option<usize> {
        self.modules
            .iter()
            .position(|m| m.exported_funcs.contains_key("__submilli_thread_start"))
    }

    /// Returns `__submilli_signal_poll` from `libc.so` (or whichever loaded DSO exports it).
    #[must_use]
    pub fn find_signal_poll_func(&self) -> Option<Func> {
        self.modules.iter().find_map(|m| {
            m.exported_funcs
                .get(wasmos_abi::EXPORT_SIGNAL_POLL)
                .map(|&(f, _)| f)
        })
    }

    /// Resolves an exported function across `search_order` respecting ELF strong-over-weak rules.
    #[must_use]
    pub fn resolve_func_in_order(
        &self,
        name: &str,
        search_order: &[usize],
    ) -> Option<(usize, Func)> {
        let mut weak_fallback: Option<(usize, Func)> = None;
        for &idx in search_order {
            let Some(dso) = self.modules.get(idx) else {
                continue;
            };
            if let Some((func, is_weak)) = dso.exported_funcs.get(name) {
                if !*is_weak {
                    return Some((idx, *func));
                }
                if weak_fallback.is_none() {
                    weak_fallback = Some((idx, *func));
                }
            }
        }
        weak_fallback
    }

    /// Resolves an exported data/TLS symbol across `search_order` respecting ELF strong-over-weak rules.
    /// Returns `(dso_idx, offset, is_tls)`.
    #[must_use]
    pub fn resolve_data_in_order(
        &self,
        name: &str,
        search_order: &[usize],
    ) -> Option<(usize, u64, bool)> {
        let mut weak_fallback: Option<(usize, u64, bool)> = None;
        for &idx in search_order {
            let Some(dso) = self.modules.get(idx) else {
                continue;
            };
            if let Some(&(offset, is_weak, is_tls)) = dso.exported_data.get(name) {
                if !is_weak {
                    return Some((idx, offset, is_tls));
                }
                if weak_fallback.is_none() {
                    weak_fallback = Some((idx, offset, is_tls));
                }
            }
        }
        weak_fallback
    }

    /// Builds the local BFS dependency search order starting at `root_idx`.
    #[must_use]
    pub fn build_local_search_order(&self, root_idx: usize) -> Vec<usize> {
        let mut order = Vec::new();
        let mut visited = BTreeSet::new();
        let mut queue = std::collections::VecDeque::new();
        queue.push_back(root_idx);
        visited.insert(root_idx);
        while let Some(cur) = queue.pop_front() {
            order.push(cur);
            if let Some(dso) = self.modules.get(cur) {
                for &dep in &dso.deps {
                    if visited.insert(dep) {
                        queue.push_back(dep);
                    }
                }
            }
        }
        order
    }
}

/// Returns `true` if `wasm` begins with `\0asm\x01\0\0\0` and contains a `dylink.0` custom section.
#[must_use]
pub fn has_dylink_section(wasm: &[u8]) -> bool {
    if wasm.get(..8) != Some(b"\0asm\x01\0\0\0".as_slice()) {
        return false;
    }
    let mut pos = 8_usize;
    while let Some(&sec_id) = wasm.get(pos) {
        pos = pos.saturating_add(1);
        let Ok((sec_len_u64, next_pos)) = read_uleb128(wasm, pos) else {
            return false;
        };
        let Ok(sec_len) = usize::try_from(sec_len_u64) else {
            return false;
        };
        let Some(sec_end) = next_pos.checked_add(sec_len) else {
            return false;
        };
        if sec_end > wasm.len() {
            return false;
        }
        if sec_id == 0 {
            if let Ok((name_bytes, _payload_pos)) = read_bytes_prefixed(wasm, next_pos, sec_end) {
                if name_bytes == DYLINK0_SECTION_NAME {
                    return true;
                }
            }
        } else {
            // Per the WebAssembly Dynamic Linking spec, `dylink.0` appears before non-custom sections.
            return false;
        }
        pos = sec_end;
    }
    false
}

/// Parses the `dylink.0` custom section from `wasm`.
pub fn parse_dylink0(wasm: &[u8]) -> Result<DylinkMetadata, Errno> {
    if wasm.get(..8) != Some(b"\0asm\x01\0\0\0".as_slice()) {
        return Err(Errno::Enoexec);
    }
    let mut pos = 8_usize;
    while let Some(&sec_id) = wasm.get(pos) {
        pos = pos.saturating_add(1);
        let (sec_len_u64, next_pos) = read_uleb128(wasm, pos)?;
        let sec_len = usize::try_from(sec_len_u64).map_err(|_| Errno::Enoexec)?;
        let sec_end = next_pos.checked_add(sec_len).ok_or(Errno::Enoexec)?;
        if sec_end > wasm.len() {
            return Err(Errno::Enoexec);
        }
        if sec_id == 0 {
            let (name_bytes, payload_start) = read_bytes_prefixed(wasm, next_pos, sec_end)?;
            if name_bytes == DYLINK0_SECTION_NAME {
                let payload = wasm.get(payload_start..sec_end).ok_or(Errno::Enoexec)?;
                return parse_dylink0_payload(payload);
            }
        }
        pos = sec_end;
    }
    Err(Errno::Enoexec)
}

/// Extracts the module name (SONAME) from the WebAssembly `"name"` custom section, if present.
#[must_use]
pub fn parse_module_soname(wasm: &[u8]) -> Option<String> {
    if wasm.get(..8) != Some(b"\0asm\x01\0\0\0".as_slice()) {
        return None;
    }
    let mut pos = 8_usize;
    while let Some(&sec_id) = wasm.get(pos) {
        pos = pos.saturating_add(1);
        let (sec_len_u64, next_pos) = read_uleb128(wasm, pos).ok()?;
        let sec_len = usize::try_from(sec_len_u64).ok()?;
        let sec_end = next_pos.checked_add(sec_len)?;
        if sec_end > wasm.len() {
            return None;
        }
        if sec_id == 0 {
            let (sec_name, mut sub_pos) = read_bytes_prefixed(wasm, next_pos, sec_end).ok()?;
            if sec_name == NAME_SECTION_NAME {
                while sub_pos < sec_end {
                    let &sub_id = wasm.get(sub_pos)?;
                    sub_pos = sub_pos.saturating_add(1);
                    let (sub_len_u64, sub_body) = read_uleb128(wasm, sub_pos).ok()?;
                    let sub_len = usize::try_from(sub_len_u64).ok()?;
                    let sub_end = sub_body.checked_add(sub_len)?;
                    if sub_end > sec_end {
                        return None;
                    }
                    if sub_id == 0 {
                        let (mod_name, _) = read_bytes_prefixed(wasm, sub_body, sub_end).ok()?;
                        if let Ok(s) = std::str::from_utf8(mod_name) {
                            if !s.is_empty() {
                                return Some(s.to_string());
                            }
                        }
                    }
                    sub_pos = sub_end;
                }
            }
        }
        pos = sec_end;
    }
    None
}

fn parse_dylink0_payload(payload: &[u8]) -> Result<DylinkMetadata, Errno> {
    let mut meta = DylinkMetadata::default();
    let mut pos = 0_usize;
    while let Some(&sub_ty) = payload.get(pos) {
        pos = pos.saturating_add(1);
        let (sub_len_u64, sub_start) = read_uleb128(payload, pos)?;
        let sub_len = usize::try_from(sub_len_u64).map_err(|_| Errno::Enoexec)?;
        let sub_end = sub_start.checked_add(sub_len).ok_or(Errno::Enoexec)?;
        if sub_end > payload.len() {
            return Err(Errno::Enoexec);
        }
        match sub_ty {
            WASM_DYLINK_MEM_INFO => {
                let (mem_size, p1) = read_uleb128(payload, sub_start)?;
                let (mem_align, p2) = read_uleb128(payload, p1)?;
                let (table_size, p3) = read_uleb128(payload, p2)?;
                let (table_align, p4) = read_uleb128(payload, p3)?;
                if p4 > sub_end {
                    return Err(Errno::Enoexec);
                }
                meta.mem_size = mem_size;
                meta.mem_align_p2 = u32::try_from(mem_align).unwrap_or(4);
                meta.table_size = table_size;
                meta.table_align_p2 = u32::try_from(table_align).unwrap_or(0);
            }
            WASM_DYLINK_NEEDED => {
                let (count_u64, mut cur) = read_uleb128(payload, sub_start)?;
                let count = usize::try_from(count_u64.min(4096)).unwrap_or(0);
                for _ in 0..count {
                    let (raw, next) = read_bytes_prefixed(payload, cur, sub_end)?;
                    let s = std::str::from_utf8(raw).map_err(|_| Errno::Enoexec)?;
                    meta.needed.push(s.to_string());
                    cur = next;
                }
            }
            WASM_DYLINK_EXPORT_INFO => {
                let (count_u64, mut cur) = read_uleb128(payload, sub_start)?;
                let count = usize::try_from(count_u64.min(262_144)).unwrap_or(0);
                for _ in 0..count {
                    let (raw_name, next_name) = read_bytes_prefixed(payload, cur, sub_end)?;
                    let (flags_u64, next_flags) = read_uleb128(payload, next_name)?;
                    if next_flags > sub_end {
                        return Err(Errno::Enoexec);
                    }
                    let sym_name = std::str::from_utf8(raw_name).map_err(|_| Errno::Enoexec)?;
                    meta.export_flags.insert(
                        sym_name.to_string(),
                        u32::try_from(flags_u64 & 0xffff_ffff).unwrap_or(0),
                    );
                    cur = next_flags;
                }
            }
            WASM_DYLINK_IMPORT_INFO => {
                let (count_u64, mut cur) = read_uleb128(payload, sub_start)?;
                let count = usize::try_from(count_u64.min(262_144)).unwrap_or(0);
                for _ in 0..count {
                    let (raw_mod, next_mod) = read_bytes_prefixed(payload, cur, sub_end)?;
                    let (raw_name, next_name) = read_bytes_prefixed(payload, next_mod, sub_end)?;
                    let (flags_u64, next_flags) = read_uleb128(payload, next_name)?;
                    if next_flags > sub_end {
                        return Err(Errno::Enoexec);
                    }
                    let mod_str = std::str::from_utf8(raw_mod).map_err(|_| Errno::Enoexec)?;
                    let sym_str = std::str::from_utf8(raw_name).map_err(|_| Errno::Enoexec)?;
                    meta.import_flags.insert(
                        (mod_str.to_string(), sym_str.to_string()),
                        u32::try_from(flags_u64 & 0xffff_ffff).unwrap_or(0),
                    );
                    cur = next_flags;
                }
            }
            WASM_DYLINK_RUNTIME_PATH => {
                let (count_u64, mut cur) = read_uleb128(payload, sub_start)?;
                let count = usize::try_from(count_u64.min(1024)).unwrap_or(0);
                for _ in 0..count {
                    let (raw, next) = read_bytes_prefixed(payload, cur, sub_end)?;
                    let s = std::str::from_utf8(raw).map_err(|_| Errno::Enoexec)?;
                    meta.rpaths.push(s.to_string());
                    cur = next;
                }
            }
            _ => {}
        }
        pos = sub_end;
    }
    Ok(meta)
}

fn read_bytes_prefixed(
    bytes: &[u8],
    pos: usize,
    limit: usize,
) -> Result<(&[u8], usize), Errno> {
    let (len_u64, start) = read_uleb128(bytes, pos)?;
    let len = usize::try_from(len_u64).map_err(|_| Errno::Enoexec)?;
    let end = start.checked_add(len).ok_or(Errno::Enoexec)?;
    if end > limit {
        return Err(Errno::Enoexec);
    }
    let slice = bytes.get(start..end).ok_or(Errno::Enoexec)?;
    Ok((slice, end))
}

fn read_uleb128(bytes: &[u8], mut pos: usize) -> Result<(u64, usize), Errno> {
    let mut val = 0_u64;
    let mut shift = 0_u32;
    loop {
        if shift >= 64 {
            return Err(Errno::Enoexec);
        }
        let &byte = bytes.get(pos).ok_or(Errno::Enoexec)?;
        pos = pos.saturating_add(1);
        val |= u64::from(byte & 0x7f) << shift;
        if (byte & 0x80) == 0 {
            return Ok((val, pos));
        }
        shift = shift.saturating_add(7);
    }
}

/// Expands `$ORIGIN` / `${ORIGIN}` in an `RPATH`/`RUNPATH` entry.
#[must_use]
pub fn expand_rpath_origin(entry: &str, origin_dir: &str) -> String {
    entry
        .replace("${ORIGIN}", origin_dir)
        .replace("$ORIGIN", origin_dir)
}

/// Returns the parent directory of a normalized VFS path (`"/usr/bin/python"` -> `"/usr/bin"`).
#[must_use]
pub fn parent_dir_of(norm_path: &str) -> String {
    match norm_path.rsplit_once('/') {
        Some(("", _)) | None => "/".to_string(),
        Some((dir, _)) => dir.to_string(),
    }
}

/// Returns the basename of a path (`"/usr/lib/libfoo.so"` -> `"libfoo.so"`).
#[must_use]
pub fn basename_of(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Resolves a shared library from `Vfs` following ELF / musl search order:
/// 1. Direct/relative path if `requested` contains `'/'`
/// 2. `rpaths` (expanding `$ORIGIN`)
/// 3. `LD_LIBRARY_PATH` colon-separated directories
/// 4. Default system library directories (`/lib`, `/usr/lib`, `/usr/local/lib`)
pub fn resolve_shared_library(
    vfs: &Vfs,
    cwd: &str,
    origin_dir: &str,
    rpaths: &[String],
    ld_library_path: &str,
    requested: &str,
    view: &ProcView,
) -> Result<(String, Vec<u8>), String> {
    if requested.is_empty() {
        return Err("Error loading shared library: empty path".to_string());
    }
    if requested.contains('/') {
        let norm = vfs
            .resolve_path(cwd, requested, true, view)
            .map_err(|e| format!("Error loading shared library {requested}: {e:?}"))?;
        let bytes = vfs
            .read_all(&norm, view)
            .map_err(|e| format!("Error loading shared library {requested}: {e:?}"))?;
        if !bytes.starts_with(b"\0asm") {
            return Err(format!(
                "Error loading shared library {requested}: Exec format error"
            ));
        }
        return Ok((norm, bytes));
    }

    let mut search_dirs: Vec<String> = Vec::new();
    for rp in rpaths {
        for part in rp.split(':') {
            if !part.is_empty() {
                search_dirs.push(normalize_lexical(&expand_rpath_origin(part, origin_dir)));
            }
        }
    }
    for part in ld_library_path.split(':') {
        if !part.is_empty() {
            search_dirs.push(normalize_lexical(part));
        }
    }
    for sys_dir in ["/lib", "/usr/lib", "/usr/local/lib"] {
        search_dirs.push(sys_dir.to_string());
    }

    for dir in search_dirs {
        let candidate = if dir == "/" {
            format!("/{requested}")
        } else {
            format!("{dir}/{requested}")
        };
        if let Ok(norm) = vfs.resolve_path("/", &candidate, true, view) {
            if let Ok(bytes) = vfs.read_all(&norm, view) {
                if bytes.starts_with(b"\0asm") {
                    return Ok((norm, bytes));
                }
            }
        }
    }

    Err(format!(
        "Error loading shared library {requested}: No such file or directory"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_uleb(out: &mut Vec<u8>, mut val: u64) {
        loop {
            let mut b = u8::try_from(val & 0x7f).unwrap_or(0);
            val >>= 7;
            if val != 0 {
                b |= 0x80;
            }
            out.push(b);
            if val == 0 {
                break;
            }
        }
    }

    fn push_str(out: &mut Vec<u8>, s: &str) {
        push_uleb(out, u64::try_from(s.len()).unwrap_or(0));
        out.extend_from_slice(s.as_bytes());
    }

    #[test]
    fn parses_dylink0_subsections_cleanly() {
        let mut payload = Vec::new();
        // MEM_INFO
        let mut mem_sub = Vec::new();
        push_uleb(&mut mem_sub, 4096);
        push_uleb(&mut mem_sub, 4);
        push_uleb(&mut mem_sub, 12);
        push_uleb(&mut mem_sub, 0);
        payload.push(WASM_DYLINK_MEM_INFO);
        push_uleb(&mut payload, u64::try_from(mem_sub.len()).unwrap_or(0));
        payload.extend_from_slice(&mem_sub);

        // NEEDED
        let mut needed_sub = Vec::new();
        push_uleb(&mut needed_sub, 2);
        push_str(&mut needed_sub, "libc.so");
        push_str(&mut needed_sub, "libz.so.1");
        payload.push(WASM_DYLINK_NEEDED);
        push_uleb(&mut payload, u64::try_from(needed_sub.len()).unwrap_or(0));
        payload.extend_from_slice(&needed_sub);

        let mut sec = Vec::new();
        push_str(&mut sec, "dylink.0");
        sec.extend_from_slice(&payload);

        let mut wasm = b"\0asm\x01\0\0\0".to_vec();
        wasm.push(0);
        push_uleb(&mut wasm, u64::try_from(sec.len()).unwrap_or(0));
        wasm.extend_from_slice(&sec);

        assert!(has_dylink_section(&wasm));
        let parsed = parse_dylink0(&wasm);
        assert!(parsed.is_ok());
        if let Ok(meta) = parsed {
            assert_eq!(meta.mem_size, 4096);
            assert_eq!(meta.mem_align_bytes(), 16);
            assert_eq!(meta.table_size, 12);
            assert_eq!(meta.needed, vec!["libc.so".to_string(), "libz.so.1".to_string()]);
        }
    }

    #[test]
    fn got_weak_import_matches_env_import_info() {
        let mut meta = DylinkMetadata::default();
        meta.import_flags.insert(
            ("env".to_string(), "__cxa_thread_atexit_impl".to_string()),
            WASM_SYM_UNDEFINED | WASM_SYM_BINDING_WEAK,
        );
        assert!(meta.is_weak_import("env", "__cxa_thread_atexit_impl"));
        assert!(meta.is_weak_import("GOT.mem", "__cxa_thread_atexit_impl"));
        assert!(meta.is_weak_import("GOT.func", "__cxa_thread_atexit_impl"));
        assert!(!meta.is_weak_import("GOT.func", "strong_symbol"));
    }
}
